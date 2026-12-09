//! Per-tensor shard resolution and `SlotMap` offset calculation.
//!
//! **Critical invariant (Shaka Job 52C §2.2):**
//! Resolve the shard **per tensor** from `model.safetensors.index.json`'s `weight_map`.
//! NEVER assume a slot lives in a single shard (e.g., Layer 5 of Qwen4-35B-A3B-NVFP4 spans
//! shards 6 and 7).

use crate::adapter::{AdapterError, AdapterSpec, validate_tensor_match};
use crate::st_header::{ParsedHeader, StHeaderError, abs_offset, read_and_validate_header};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};
use thiserror::Error;

/// Parsed HuggingFace `model.safetensors.index.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct SafetensorsIndex {
    pub weight_map: BTreeMap<String, String>,
}

/// Exact on-disk location of one tensor in the base checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorLocation {
    pub name: String,
    pub shard_file: String,
    pub abs_offset: u64,
    pub byte_len: u64,
    pub dtype: String,
    pub shape: Vec<u64>,
}

/// Resolved 12-tensor offset map for one `(layer, expert)` slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotMap {
    pub layer: u32,
    pub expert: u32,
    pub entries: Vec<TensorLocation>,
}

impl SlotMap {
    /// Total bytes across all tensors in this slot.
    pub fn total_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.byte_len).sum()
    }

    /// Unique shard filenames touched by this slot.
    pub fn touched_shards(&self) -> BTreeSet<String> {
        self.entries.iter().map(|e| e.shard_file.clone()).collect()
    }
}

#[derive(Debug, Error)]
pub enum OffsetError {
    #[error("I/O error reading model index: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse model.safetensors.index.json: {0}")]
    InvalidIndex(String),
    #[error("unsafe shard filename `{0}` in weight_map")]
    UnsafeShardFilename(String),
    #[error("tensor `{0}` not found in model.safetensors.index.json weight_map")]
    TensorNotInIndex(String),
    #[error("shard `{shard}` header missing expected tensor `{tensor}`")]
    TensorMissingInShard { shard: String, tensor: String },
    #[error("header for shard `{0}` was not provided")]
    MissingShardHeader(String),
    #[error(transparent)]
    Adapter(#[from] AdapterError),
    #[error(transparent)]
    Header(#[from] StHeaderError),
}

/// Validate that a shard filename from `weight_map` is a plain `.safetensors` filename
/// with no directory separators, `..`, or path traversal.
pub fn validate_shard_filename(shard: &str) -> Result<(), OffsetError> {
    if shard.is_empty() || !shard.ends_with(".safetensors") || shard.contains(['/', '\\', '\0']) {
        return Err(OffsetError::UnsafeShardFilename(shard.to_string()));
    }
    let mut comps = Path::new(shard).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(OffsetError::UnsafeShardFilename(shard.to_string())),
    }
}

/// Read and validate `model.safetensors.index.json` inside `base_dir`.
pub fn load_index(base_dir: &Path) -> Result<SafetensorsIndex, OffsetError> {
    let index_path = base_dir.join("model.safetensors.index.json");
    let raw = fs::read_to_string(&index_path)?;
    let idx: SafetensorsIndex =
        serde_json::from_str(&raw).map_err(|e| OffsetError::InvalidIndex(e.to_string()))?;
    if idx.weight_map.is_empty() {
        return Err(OffsetError::InvalidIndex(
            "weight_map must not be empty".into(),
        ));
    }
    for shard in idx.weight_map.values() {
        validate_shard_filename(shard)?;
    }
    Ok(idx)
}

/// Resolve a `(layer, expert)` slot using pre-parsed shard headers (supports trimmed headers
/// for golden unit tests without requiring multi-GB shard files on disk).
pub fn resolve_slot_from_headers(
    adapter: &AdapterSpec,
    layer: u32,
    expert: u32,
    weight_map: &BTreeMap<String, String>,
    shard_headers: &BTreeMap<String, ParsedHeader>,
) -> Result<SlotMap, OffsetError> {
    let expected_tensors = adapter.slot_tensors(layer, expert)?;
    let mut entries = Vec::with_capacity(expected_tensors.len());

    for exp in expected_tensors {
        let shard_file = weight_map
            .get(&exp.full_name)
            .ok_or_else(|| OffsetError::TensorNotInIndex(exp.full_name.clone()))?;
        validate_shard_filename(shard_file)?;

        let header = shard_headers
            .get(shard_file)
            .ok_or_else(|| OffsetError::MissingShardHeader(shard_file.clone()))?;

        let info = header.tensors.get(&exp.full_name).ok_or_else(|| {
            OffsetError::TensorMissingInShard {
                shard: shard_file.clone(),
                tensor: exp.full_name.clone(),
            }
        })?;

        validate_tensor_match(&exp, info)?;
        let abs = abs_offset(header.header_len, info.data_offsets[0])?;

        entries.push(TensorLocation {
            name: exp.full_name,
            shard_file: shard_file.clone(),
            abs_offset: abs,
            byte_len: info.byte_len(),
            dtype: info.dtype.clone(),
            shape: info.shape.clone(),
        });
    }

    Ok(SlotMap {
        layer,
        expert,
        entries,
    })
}

/// Resolve a `(layer, expert)` slot directly against a base HuggingFace directory on disk,
/// validating contiguity of every touched shard header.
pub fn resolve_slot_from_dir(
    base_dir: &Path,
    adapter: &AdapterSpec,
    layer: u32,
    expert: u32,
    index: &SafetensorsIndex,
    header_cache: &mut BTreeMap<String, ParsedHeader>,
) -> Result<SlotMap, OffsetError> {
    let expected_tensors = adapter.slot_tensors(layer, expert)?;
    for exp in &expected_tensors {
        let shard_file = index
            .weight_map
            .get(&exp.full_name)
            .ok_or_else(|| OffsetError::TensorNotInIndex(exp.full_name.clone()))?;
        validate_shard_filename(shard_file)?;
        if !header_cache.contains_key(shard_file) {
            let (parsed, _len) = read_and_validate_header(&base_dir.join(shard_file))?;
            header_cache.insert(shard_file.clone(), parsed);
        }
    }
    resolve_slot_from_headers(adapter, layer, expert, &index.weight_map, header_cache)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::QWEN4_MOE_NVFP4_V1;
    use crate::st_header::parse_header_bytes;

    /// Exact 12-row golden test from Shaka Job 52C §2.2
    /// (`RadixArk/Qwen4-35B-A3B-NVFP4` @ `b5e5f103d041`, `model-00006-of-00011.safetensors`,
    /// `header_len = 2_352_152`, Layer 5 Expert 0, total = `1_769_496` B).
    #[test]
    fn golden_12_row_qwen4_nvfp4_layer5_expert0_offsets() {
        const HEADER_LEN: u64 = 2_352_152;
        const SHARD: &str = "model-00006-of-00011.safetensors";
        const PREFIX: &str = "model.language_model.layers.5.mlp.experts.0.";

        type GoldenRow<'a> = (&'a str, &'a str, &'a [u64], u64, u64, u64);
        let rows: [GoldenRow<'_>; 12] = [
            ("down_proj.input_scale", "F32", &[], 4, 31_004, 2_383_164),
            ("down_proj.weight_scale_2", "F32", &[], 4, 31_008, 2_383_168),
            ("gate_proj.input_scale", "F32", &[], 4, 31_012, 2_383_172),
            ("gate_proj.weight_scale_2", "F32", &[], 4, 31_016, 2_383_176),
            ("up_proj.input_scale", "F32", &[], 4, 31_020, 2_383_180),
            ("up_proj.weight_scale_2", "F32", &[], 4, 31_024, 2_383_184),
            (
                "down_proj.weight_scale",
                "F8_E4M3",
                &[2048, 32],
                65_536,
                2_720_819_852,
                2_723_172_012,
            ),
            (
                "gate_proj.weight_scale",
                "F8_E4M3",
                &[512, 128],
                65_536,
                2_720_885_388,
                2_723_237_548,
            ),
            (
                "up_proj.weight_scale",
                "F8_E4M3",
                &[512, 128],
                65_536,
                2_720_950_924,
                2_723_303_084,
            ),
            (
                "down_proj.weight",
                "U8",
                &[2048, 256],
                524_288,
                4_763_576_972,
                4_765_929_132,
            ),
            (
                "gate_proj.weight",
                "U8",
                &[512, 1024],
                524_288,
                4_764_101_260,
                4_766_453_420,
            ),
            (
                "up_proj.weight",
                "U8",
                &[512, 1024],
                524_288,
                4_764_625_548,
                4_766_977_708,
            ),
        ];

        let mut header_obj = serde_json::Map::new();
        let mut weight_map = BTreeMap::new();
        for (suffix, dtype, shape, bytes, off0, _expected_abs) in rows {
            let full = format!("{PREFIX}{suffix}");
            weight_map.insert(full.clone(), SHARD.to_string());
            let mut entry = serde_json::Map::new();
            entry.insert("dtype".into(), serde_json::Value::String(dtype.into()));
            entry.insert(
                "shape".into(),
                serde_json::Value::Array(
                    shape.iter().map(|&d| serde_json::Value::from(d)).collect(),
                ),
            );
            entry.insert(
                "data_offsets".into(),
                serde_json::Value::Array(vec![
                    serde_json::Value::from(off0),
                    serde_json::Value::from(off0 + bytes),
                ]),
            );
            header_obj.insert(full, serde_json::Value::Object(entry));
        }
        let trimmed_json = serde_json::to_vec(&serde_json::Value::Object(header_obj)).unwrap();
        // Feed parsed entries directly into offsets.rs, bypassing st_header::validate_contiguity
        let parsed = parse_header_bytes(HEADER_LEN, &trimmed_json).unwrap();
        let mut shard_headers = BTreeMap::new();
        shard_headers.insert(SHARD.to_string(), parsed);

        let slot_map =
            resolve_slot_from_headers(&QWEN4_MOE_NVFP4_V1, 5, 0, &weight_map, &shard_headers)
                .unwrap();

        assert_eq!(slot_map.entries.len(), 12);
        assert_eq!(slot_map.total_bytes(), 1_769_496);
        for (entry, (suffix, dtype, shape, bytes, _off0, expected_abs)) in
            slot_map.entries.iter().zip(rows.iter())
        {
            assert_eq!(entry.name, format!("{PREFIX}{suffix}"));
            assert_eq!(entry.shard_file, SHARD);
            assert_eq!(entry.dtype, *dtype);
            assert_eq!(entry.shape.as_slice(), *shape);
            assert_eq!(entry.byte_len, *bytes);
            assert_eq!(entry.abs_offset, *expected_abs);
        }
    }

    #[test]
    fn split_slot_across_two_shards_resolves_shard_per_tensor() {
        const PREFIX: &str = "model.language_model.layers.5.mlp.experts.128.";
        let shard6 = "model-00006-of-00011.safetensors";
        let shard7 = "model-00007-of-00011.safetensors";

        let mut h6 = serde_json::Map::new();
        let mut h7 = serde_json::Map::new();
        let mut weight_map = BTreeMap::new();
        let mut off6 = 0u64;
        let mut off7 = 0u64;

        for (i, t) in QWEN4_MOE_NVFP4_V1.tensors.iter().enumerate() {
            let full = format!("{PREFIX}{}", t.suffix);
            let mut entry = serde_json::Map::new();
            entry.insert("dtype".into(), serde_json::Value::String(t.dtype.into()));
            entry.insert(
                "shape".into(),
                serde_json::Value::Array(
                    t.shape
                        .iter()
                        .map(|&d| serde_json::Value::from(d))
                        .collect(),
                ),
            );
            if i < 6 {
                weight_map.insert(full.clone(), shard6.to_string());
                entry.insert(
                    "data_offsets".into(),
                    serde_json::Value::Array(vec![
                        serde_json::Value::from(off6),
                        serde_json::Value::from(off6 + t.byte_len),
                    ]),
                );
                off6 += t.byte_len;
                h6.insert(full, serde_json::Value::Object(entry));
            } else {
                weight_map.insert(full.clone(), shard7.to_string());
                entry.insert(
                    "data_offsets".into(),
                    serde_json::Value::Array(vec![
                        serde_json::Value::from(off7),
                        serde_json::Value::from(off7 + t.byte_len),
                    ]),
                );
                off7 += t.byte_len;
                h7.insert(full, serde_json::Value::Object(entry));
            }
        }

        let j6 = serde_json::to_vec(&serde_json::Value::Object(h6)).unwrap();
        let j7 = serde_json::to_vec(&serde_json::Value::Object(h7)).unwrap();
        let mut shard_headers = BTreeMap::new();
        shard_headers.insert(shard6.to_string(), parse_header_bytes(1000, &j6).unwrap());
        shard_headers.insert(shard7.to_string(), parse_header_bytes(2000, &j7).unwrap());

        let map =
            resolve_slot_from_headers(&QWEN4_MOE_NVFP4_V1, 5, 128, &weight_map, &shard_headers)
                .unwrap();
        assert_eq!(map.touched_shards().len(), 2);
        assert!(map.touched_shards().contains(shard6));
        assert!(map.touched_shards().contains(shard7));
        assert_eq!(map.total_bytes(), 1_769_496);
        assert_eq!(map.entries[0].shard_file, shard6);
        assert_eq!(map.entries[0].abs_offset, 8 + 1000);
        assert_eq!(map.entries[6].shard_file, shard7);
        assert_eq!(map.entries[6].abs_offset, 8 + 2000);
    }
}
