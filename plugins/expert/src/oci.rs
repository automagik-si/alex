//! Directory-form OCI Image Layout v1.0.0 writer and strict verifier.
//!
//! Layout of `<release_dir>`:
//! ```text
//! oci-layout                     {"imageLayoutVersion":"1.0.0"}
//! index.json                     OCI Image Index referencing 1 manifest
//! blobs/sha256/<manifest_hex>    OCI Image Manifest
//! blobs/sha256/<config_hex>      Signature envelope JSON (`DualPqcSignature` + statement binding)
//! blobs/sha256/<statement_hex>   Layer 0: raw canonical `ExpertStatement` binary
//! blobs/sha256/<plan_hex>        Layer 1: `SplicePlan` JSON
//! blobs/sha256/<slot_i_hex>      Layers 2..: per-slot `.safetensors` payload blobs
//! ```
//!
//! Enforces:
//! - Strict `sha256:<64-lowercase-hex>` digest validation (zero path traversal)
//! - Exact blob size and SHA-256 verification for manifest, config, statement, plan, and every payload
//! - Exact OCI layer ↔ statement bijection (no extra, missing, swapped, or mismatched layers).

use crate::statement::{
    ExpertStatement, MAX_PLAN_BYTES, MAX_STATEMENT_BYTES, StatementError, decode_hex_32,
};
use alex_vault::canon::sha3_256;
use alex_vault::crypto::{DualPqcSignature, hex_lower};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const OCI_LAYOUT_VERSION: &str = "1.0.0";
pub const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const EXPERT_ARTIFACT_TYPE: &str = "application/vnd.alex.expert.release.v1";
pub const EXPERT_SIGNATURE_MEDIA_TYPE: &str = "application/vnd.alex.expert.signature.v1+json";
pub const EXPERT_STATEMENT_MEDIA_TYPE: &str = "application/vnd.alex.expert.statement.v1+bin";
pub const EXPERT_PLAN_MEDIA_TYPE: &str = "application/vnd.alex.expert.plan.v1+json";
pub const EXPERT_SLOT_MEDIA_TYPE: &str = "application/vnd.alex.expert.slot.safetensors.v1";

pub const ANN_SLOT_LAYER: &str = "ai.alex.expert.layer";
pub const ANN_SLOT_EXPERT: &str = "ai.alex.expert.expert";

pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAX_SIGNATURE_CONFIG_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OciLayoutFile {
    pub image_layout_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OciDescriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OciIndex {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    pub manifests: Vec<OciDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OciManifest {
    pub schema_version: u32,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
}

/// Config blob holding the dual PQC signature envelope over the raw canonical statement bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEnvelopeConfig {
    pub format_version: u32,
    pub sig_domain: String,
    pub statement_digest: String,
    pub statement_size: u64,
    pub signature: DualPqcSignature,
}

/// Output summary produced when writing an OCI release directory.
#[derive(Debug, Clone)]
pub struct OciWriteSummary {
    pub manifest_digest: String,
    pub statement_digest: String,
    pub plan_digest: String,
    pub layer_count: usize,
}

/// Verified OCI release artifacts loaded from disk.
#[derive(Debug, Clone)]
pub struct VerifiedOciRelease {
    pub manifest: OciManifest,
    pub raw_statement: Vec<u8>,
    pub statement: ExpertStatement,
    pub signature: DualPqcSignature,
    pub raw_plan: Vec<u8>,
    /// Verified on-disk path under `blobs/sha256/` for each slot payload layer (matching `statement.payload_layers`).
    pub payload_blob_paths: Vec<PathBuf>,
}

#[derive(Debug, Error)]
pub enum OciError {
    #[error("I/O error in OCI layout: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid OCI JSON ({file}): {reason}")]
    InvalidJson { file: String, reason: String },
    #[error("invalid oci-layout version: expected `{OCI_LAYOUT_VERSION}`, found `{0}`")]
    InvalidLayoutVersion(String),
    #[error("invalid OCI index: {0}")]
    InvalidIndex(String),
    #[error("invalid OCI manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid OCI sha256 digest `{0}`")]
    InvalidDigest(String),
    #[error("OCI blob `{digest}` exceeds size cap ({size} > {cap})")]
    BlobCapExceeded {
        digest: String,
        size: u64,
        cap: usize,
    },
    #[error("OCI blob `{digest}` size mismatch: descriptor says {expected}, disk has {actual}")]
    BlobSizeMismatch {
        digest: String,
        expected: u64,
        actual: u64,
    },
    #[error("OCI blob `{digest}` SHA-256 verification failed: computed `{actual}`")]
    BlobDigestMismatch { digest: String, actual: String },
    #[error("OCI layer <-> statement bijection violation: {0}")]
    BijectionViolation(String),
    #[error("output release directory `{0}` already exists and is not empty")]
    OutputNotEmpty(PathBuf),
    #[error(transparent)]
    Statement(#[from] StatementError),
}

/// Compute raw SHA-256 of an in-memory slice.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Format raw 32-byte SHA-256 as OCI digest `"sha256:<64-hex>"`.
pub fn format_sha256_digest(bytes: &[u8; 32]) -> String {
    format!("sha256:{}", hex_lower(bytes))
}

/// Strictly parse `"sha256:<64-lowercase-hex>"` and return `(raw_bytes, hex_str)`.
pub fn parse_sha256_digest(digest: &str) -> Result<([u8; 32], &str), OciError> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| OciError::InvalidDigest(digest.to_string()))?;
    let raw = decode_hex_32(hex).map_err(|_| OciError::InvalidDigest(digest.to_string()))?;
    Ok((raw, hex))
}

/// Stream-hash a file on disk with SHA-256 and return `(digest, byte_len)`.
pub fn sha256_file(path: &Path) -> Result<([u8; 32], u64), OciError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().into(), total))
}

fn blob_path_for_digest(release_dir: &Path, digest: &str) -> Result<(PathBuf, [u8; 32]), OciError> {
    let (raw, hex) = parse_sha256_digest(digest)?;
    Ok((release_dir.join("blobs").join("sha256").join(hex), raw))
}

fn read_verified_blob(
    release_dir: &Path,
    desc: &OciDescriptor,
    max_cap: usize,
) -> Result<Vec<u8>, OciError> {
    if desc.size > max_cap as u64 {
        return Err(OciError::BlobCapExceeded {
            digest: desc.digest.clone(),
            size: desc.size,
            cap: max_cap,
        });
    }
    let (path, expected_raw) = blob_path_for_digest(release_dir, &desc.digest)?;
    let meta = fs::metadata(&path)?;
    if meta.len() != desc.size {
        return Err(OciError::BlobSizeMismatch {
            digest: desc.digest.clone(),
            expected: desc.size,
            actual: meta.len(),
        });
    }
    let bytes = fs::read(&path)?;
    if bytes.len() as u64 != desc.size {
        return Err(OciError::BlobSizeMismatch {
            digest: desc.digest.clone(),
            expected: desc.size,
            actual: bytes.len() as u64,
        });
    }
    let actual_raw = sha256_bytes(&bytes);
    if actual_raw != expected_raw {
        return Err(OciError::BlobDigestMismatch {
            digest: desc.digest.clone(),
            actual: format_sha256_digest(&actual_raw),
        });
    }
    Ok(bytes)
}

fn verify_blob_file_streaming(
    release_dir: &Path,
    desc: &OciDescriptor,
) -> Result<(PathBuf, [u8; 32]), OciError> {
    let (path, expected_raw) = blob_path_for_digest(release_dir, &desc.digest)?;
    let (actual_raw, actual_len) = sha256_file(&path)?;
    if actual_len != desc.size {
        return Err(OciError::BlobSizeMismatch {
            digest: desc.digest.clone(),
            expected: desc.size,
            actual: actual_len,
        });
    }
    if actual_raw != expected_raw {
        return Err(OciError::BlobDigestMismatch {
            digest: desc.digest.clone(),
            actual: format_sha256_digest(&actual_raw),
        });
    }
    Ok((path, actual_raw))
}

fn write_blob_bytes(blobs_dir: &Path, data: &[u8]) -> Result<([u8; 32], String, u64), OciError> {
    let raw = sha256_bytes(data);
    let hex = hex_lower(&raw);
    let digest = format!("sha256:{hex}");
    let target = blobs_dir.join(&hex);
    if !target.exists() {
        let mut f = File::create(&target)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    Ok((raw, digest, data.len() as u64))
}

fn write_blob_from_file(blobs_dir: &Path, src: &Path) -> Result<([u8; 32], String, u64), OciError> {
    let (raw, len) = sha256_file(src)?;
    let hex = hex_lower(&raw);
    let digest = format!("sha256:{hex}");
    let target = blobs_dir.join(&hex);
    if !target.exists() {
        fs::copy(src, &target)?;
        let f = File::open(&target)?;
        f.sync_all()?;
    }
    Ok((raw, digest, len))
}

/// Write a complete directory-form OCI release bundle into `out_dir`.
pub fn write_oci_release(
    out_dir: &Path,
    raw_statement: &[u8],
    signature: &DualPqcSignature,
    raw_plan: &[u8],
    slot_payloads: &[(u32, u32, PathBuf)],
) -> Result<OciWriteSummary, OciError> {
    if out_dir.exists() && fs::read_dir(out_dir)?.next().is_some() {
        return Err(OciError::OutputNotEmpty(out_dir.to_path_buf()));
    }
    let blobs_dir = out_dir.join("blobs").join("sha256");
    fs::create_dir_all(&blobs_dir)?;

    let (_stmt_raw, stmt_digest, stmt_size) = write_blob_bytes(&blobs_dir, raw_statement)?;
    let (_plan_raw, plan_digest, plan_size) = write_blob_bytes(&blobs_dir, raw_plan)?;

    let sig_cfg = SignatureEnvelopeConfig {
        format_version: 1,
        sig_domain: "alex-expert.v1.release".into(),
        statement_digest: stmt_digest.clone(),
        statement_size: stmt_size,
        signature: signature.clone(),
    };
    let sig_cfg_bytes = serde_json::to_vec_pretty(&sig_cfg).map_err(|e| OciError::InvalidJson {
        file: "config".into(),
        reason: e.to_string(),
    })?;
    let (_cfg_raw, cfg_digest, cfg_size) = write_blob_bytes(&blobs_dir, &sig_cfg_bytes)?;

    let mut layers = Vec::with_capacity(2 + slot_payloads.len());
    layers.push(OciDescriptor {
        media_type: EXPERT_STATEMENT_MEDIA_TYPE.into(),
        digest: stmt_digest.clone(),
        size: stmt_size,
        annotations: None,
    });
    layers.push(OciDescriptor {
        media_type: EXPERT_PLAN_MEDIA_TYPE.into(),
        digest: plan_digest.clone(),
        size: plan_size,
        annotations: None,
    });

    for (slot_layer, slot_expert, payload_path) in slot_payloads {
        let (_raw, digest, size) = write_blob_from_file(&blobs_dir, payload_path)?;
        let mut anns = BTreeMap::new();
        anns.insert(ANN_SLOT_LAYER.into(), slot_layer.to_string());
        anns.insert(ANN_SLOT_EXPERT.into(), slot_expert.to_string());
        layers.push(OciDescriptor {
            media_type: EXPERT_SLOT_MEDIA_TYPE.into(),
            digest,
            size,
            annotations: Some(anns),
        });
    }

    let manifest = OciManifest {
        schema_version: 2,
        media_type: OCI_MANIFEST_MEDIA_TYPE.into(),
        artifact_type: Some(EXPERT_ARTIFACT_TYPE.into()),
        config: OciDescriptor {
            media_type: EXPERT_SIGNATURE_MEDIA_TYPE.into(),
            digest: cfg_digest,
            size: cfg_size,
            annotations: None,
        },
        layers,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| OciError::InvalidJson {
            file: "manifest".into(),
            reason: e.to_string(),
        })?;
    let (_m_raw, manifest_digest, manifest_size) = write_blob_bytes(&blobs_dir, &manifest_bytes)?;

    let index = OciIndex {
        schema_version: 2,
        media_type: Some(OCI_INDEX_MEDIA_TYPE.into()),
        manifests: vec![OciDescriptor {
            media_type: OCI_MANIFEST_MEDIA_TYPE.into(),
            digest: manifest_digest.clone(),
            size: manifest_size,
            annotations: None,
        }],
    };
    let index_bytes = serde_json::to_vec_pretty(&index).map_err(|e| OciError::InvalidJson {
        file: "index.json".into(),
        reason: e.to_string(),
    })?;
    let mut index_f = File::create(out_dir.join("index.json"))?;
    index_f.write_all(&index_bytes)?;
    index_f.sync_all()?;

    let layout = OciLayoutFile {
        image_layout_version: OCI_LAYOUT_VERSION.into(),
    };
    let layout_bytes = serde_json::to_vec_pretty(&layout).map_err(|e| OciError::InvalidJson {
        file: "oci-layout".into(),
        reason: e.to_string(),
    })?;
    let mut layout_f = File::create(out_dir.join("oci-layout"))?;
    layout_f.write_all(&layout_bytes)?;
    layout_f.sync_all()?;

    Ok(OciWriteSummary {
        manifest_digest,
        statement_digest: stmt_digest,
        plan_digest,
        layer_count: manifest.layers.len(),
    })
}

fn load_oci_manifest_and_envelope(
    release_dir: &Path,
) -> Result<(OciManifest, SignatureEnvelopeConfig, Vec<u8>), OciError> {
    let layout_raw = fs::read_to_string(release_dir.join("oci-layout"))?;
    let layout: OciLayoutFile =
        serde_json::from_str(&layout_raw).map_err(|e| OciError::InvalidJson {
            file: "oci-layout".into(),
            reason: e.to_string(),
        })?;
    if layout.image_layout_version != OCI_LAYOUT_VERSION {
        return Err(OciError::InvalidLayoutVersion(layout.image_layout_version));
    }

    let index_raw = fs::read_to_string(release_dir.join("index.json"))?;
    let index: OciIndex = serde_json::from_str(&index_raw).map_err(|e| OciError::InvalidJson {
        file: "index.json".into(),
        reason: e.to_string(),
    })?;
    if index.schema_version != 2 {
        return Err(OciError::InvalidIndex(format!(
            "unsupported index schemaVersion {}",
            index.schema_version
        )));
    }
    if index.manifests.len() != 1 {
        return Err(OciError::InvalidIndex(format!(
            "expected exactly 1 manifest descriptor, found {}",
            index.manifests.len()
        )));
    }
    let manifest_desc = &index.manifests[0];
    if manifest_desc.media_type != OCI_MANIFEST_MEDIA_TYPE {
        return Err(OciError::InvalidIndex(format!(
            "unexpected manifest mediaType `{}`",
            manifest_desc.media_type
        )));
    }

    let manifest_bytes = read_verified_blob(release_dir, manifest_desc, MAX_MANIFEST_BYTES)?;
    let manifest: OciManifest =
        serde_json::from_slice(&manifest_bytes).map_err(|e| OciError::InvalidJson {
            file: "manifest".into(),
            reason: e.to_string(),
        })?;
    if manifest.schema_version != 2 {
        return Err(OciError::InvalidManifest(format!(
            "unsupported manifest schemaVersion {}",
            manifest.schema_version
        )));
    }
    if manifest.media_type != OCI_MANIFEST_MEDIA_TYPE {
        return Err(OciError::InvalidManifest(format!(
            "unexpected manifest mediaType `{}`",
            manifest.media_type
        )));
    }
    if manifest.config.media_type != EXPERT_SIGNATURE_MEDIA_TYPE {
        return Err(OciError::InvalidManifest(format!(
            "unexpected config mediaType `{}`",
            manifest.config.media_type
        )));
    }
    if manifest.layers.len() < 3 {
        return Err(OciError::BijectionViolation(format!(
            "expected at least 3 OCI layers (statement + plan + >=1 slot), found {}",
            manifest.layers.len()
        )));
    }

    let cfg_bytes = read_verified_blob(release_dir, &manifest.config, MAX_SIGNATURE_CONFIG_BYTES)?;
    let cfg: SignatureEnvelopeConfig =
        serde_json::from_slice(&cfg_bytes).map_err(|e| OciError::InvalidJson {
            file: "signature config".into(),
            reason: e.to_string(),
        })?;
    if cfg.format_version != 1 || cfg.sig_domain != "alex-expert.v1.release" {
        return Err(OciError::InvalidManifest(
            "invalid signature envelope version or domain".into(),
        ));
    }

    let stmt_desc = &manifest.layers[0];
    if stmt_desc.media_type != EXPERT_STATEMENT_MEDIA_TYPE {
        return Err(OciError::BijectionViolation(format!(
            "layer[0] must be `{EXPERT_STATEMENT_MEDIA_TYPE}`, found `{}`",
            stmt_desc.media_type
        )));
    }
    if stmt_desc.digest != cfg.statement_digest || stmt_desc.size != cfg.statement_size {
        return Err(OciError::BijectionViolation(
            "signature envelope statement binding does not match layer[0]".into(),
        ));
    }
    let raw_statement = read_verified_blob(release_dir, stmt_desc, MAX_STATEMENT_BYTES)?;
    Ok((manifest, cfg, raw_statement))
}

/// Lightweight OCI reader for Step 0 idempotence checks: validates manifest, signature config,
/// and statement blob SHA-256 without scanning multi-GB payload blobs.
pub fn read_oci_statement_and_sig(
    release_dir: &Path,
) -> Result<(Vec<u8>, DualPqcSignature), OciError> {
    let (_manifest, cfg, raw_statement) = load_oci_manifest_and_envelope(release_dir)?;
    Ok((raw_statement, cfg.signature))
}

/// Fully verify an OCI directory release:
/// - validates `oci-layout`, `index.json`, manifest, signature config, statement, plan, and every payload blob SHA-256 & size;
/// - strictly decodes the canonical statement;
/// - enforces the **exact OCI layer ↔ statement bijection**.
pub fn load_and_verify_oci_release(release_dir: &Path) -> Result<VerifiedOciRelease, OciError> {
    let (manifest, cfg, raw_statement) = load_oci_manifest_and_envelope(release_dir)?;
    let statement = ExpertStatement::decode_strict(&raw_statement)?;

    let expected_layer_count = 2 + statement.payload_layers.len();
    if manifest.layers.len() != expected_layer_count {
        return Err(OciError::BijectionViolation(format!(
            "OCI layer count {} does not match 2 + statement.payload_layers ({})",
            manifest.layers.len(),
            statement.payload_layers.len()
        )));
    }

    // Layer 1: SplicePlan binding (tag 15)
    let plan_desc = &manifest.layers[1];
    if plan_desc.media_type != EXPERT_PLAN_MEDIA_TYPE {
        return Err(OciError::BijectionViolation(format!(
            "layer[1] must be `{EXPERT_PLAN_MEDIA_TYPE}`, found `{}`",
            plan_desc.media_type
        )));
    }
    let expected_plan_sha = format_sha256_digest(&statement.plan_layer.sha256);
    if plan_desc.digest != expected_plan_sha || plan_desc.size != statement.plan_layer.size {
        return Err(OciError::BijectionViolation(format!(
            "plan layer descriptor ({}, {}B) does not match statement tag 15 ({}, {}B)",
            plan_desc.digest, plan_desc.size, expected_plan_sha, statement.plan_layer.size
        )));
    }
    let raw_plan = read_verified_blob(release_dir, plan_desc, MAX_PLAN_BYTES)?;
    let plan_sha3 = sha3_256(&raw_plan);
    if plan_sha3 != statement.plan_layer.content_digest {
        return Err(OciError::BijectionViolation(format!(
            "plan blob SHA3-256 {} does not match statement tag 15 content_digest {}",
            hex_lower(&plan_sha3),
            hex_lower(&statement.plan_layer.content_digest)
        )));
    }

    // Layers 2..: Exact 1-to-1 bijection with statement tag 16 payload_layers
    let mut payload_blob_paths = Vec::with_capacity(statement.payload_layers.len());
    for (idx, (desc, binding)) in manifest.layers[2..]
        .iter()
        .zip(statement.payload_layers.iter())
        .enumerate()
    {
        if desc.media_type != binding.media_type || desc.media_type != EXPERT_SLOT_MEDIA_TYPE {
            return Err(OciError::BijectionViolation(format!(
                "payload layer {idx} mediaType `{}` != statement binding `{}`",
                desc.media_type, binding.media_type
            )));
        }
        let expected_sha = format_sha256_digest(&binding.sha256);
        if desc.digest != expected_sha || desc.size != binding.size {
            return Err(OciError::BijectionViolation(format!(
                "payload layer {idx} descriptor ({}, {}B) != statement binding ({}, {}B)",
                desc.digest, desc.size, expected_sha, binding.size
            )));
        }
        let anns = desc.annotations.as_ref().ok_or_else(|| {
            OciError::BijectionViolation(format!(
                "payload layer {idx} missing slot coordinate annotations"
            ))
        })?;
        let ann_layer = anns
            .get(ANN_SLOT_LAYER)
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| {
                OciError::BijectionViolation(format!(
                    "payload layer {idx} missing or invalid `{ANN_SLOT_LAYER}` annotation"
                ))
            })?;
        let ann_expert = anns
            .get(ANN_SLOT_EXPERT)
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| {
                OciError::BijectionViolation(format!(
                    "payload layer {idx} missing or invalid `{ANN_SLOT_EXPERT}` annotation"
                ))
            })?;
        if (ann_layer, ann_expert) != (binding.slot_layer, binding.slot_expert) {
            return Err(OciError::BijectionViolation(format!(
                "payload layer {idx} annotations ({ann_layer}, {ann_expert}) != statement slot ({}, {})",
                binding.slot_layer, binding.slot_expert
            )));
        }

        let (blob_path, _actual_sha) = verify_blob_file_streaming(release_dir, desc)?;
        payload_blob_paths.push(blob_path);
    }

    Ok(VerifiedOciRelease {
        manifest,
        raw_statement,
        statement,
        signature: cfg.signature,
        raw_plan,
        payload_blob_paths,
    })
}
