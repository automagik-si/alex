//! Static Rust-const model slot adapters (no TOML parser dependency).
//!
//! Production adapter: `qwen4_moe.nvfp4.v1` (`RadixArk/Qwen4-35B-A3B-NVFP4` @ `b5e5f103d041`):
//! - 40 MoE layers (`layer < 40`), 256 routed experts per layer (`expert < 256`)
//! - Exactly 12 tensors per `(layer, expert)` slot totaling `1,769,496` bytes.
//!
//! Test/synthetic adapter: `qwen4_moe.nvfp4.mini.v1`:
//! - Exact same 12 tensor names and dtypes (`F32`, `F8_E4M3`, `U8`), with compact dimensions
//!   (`1,752` bytes/slot) for fast property/crash/rejection tests without weakening the
//!   production `qwen4_moe.nvfp4.v1` shape constraints.

use crate::st_header::{ParsedHeader, TensorInfo, expected_tensor_bytes};
use std::collections::BTreeSet;
use thiserror::Error;

/// Exact number of tensors in a Qwen4 NVFP4 MoE expert slot.
pub const NVFP4_SLOT_TENSOR_COUNT: usize = 12;

/// Production Qwen4 NVFP4 slot total size in bytes (`24 + 3*65536 + 3*524288 = 1,769,496`).
pub const QWEN4_NVFP4_SLOT_TOTAL_BYTES: u64 = 1_769_496;

/// One tensor template inside a MoE expert slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotTensorTemplate {
    pub suffix: &'static str,
    pub dtype: &'static str,
    pub shape: &'static [u64],
    pub byte_len: u64,
}

/// Static model adapter specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterSpec {
    pub id: &'static str,
    pub num_layers: u32,
    pub num_experts: u32,
    pub tensors: &'static [SlotTensorTemplate; NVFP4_SLOT_TENSOR_COUNT],
}

/// Exact 12-tensor specification for `qwen4_moe.nvfp4.v1` (Shaka Job 52C §2.2).
pub const QWEN4_MOE_NVFP4_V1_TENSORS: [SlotTensorTemplate; NVFP4_SLOT_TENSOR_COUNT] = [
    SlotTensorTemplate {
        suffix: "down_proj.input_scale",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "down_proj.weight_scale_2",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "gate_proj.input_scale",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "gate_proj.weight_scale_2",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "up_proj.input_scale",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "up_proj.weight_scale_2",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "down_proj.weight_scale",
        dtype: "F8_E4M3",
        shape: &[2048, 32],
        byte_len: 65_536,
    },
    SlotTensorTemplate {
        suffix: "gate_proj.weight_scale",
        dtype: "F8_E4M3",
        shape: &[512, 128],
        byte_len: 65_536,
    },
    SlotTensorTemplate {
        suffix: "up_proj.weight_scale",
        dtype: "F8_E4M3",
        shape: &[512, 128],
        byte_len: 65_536,
    },
    SlotTensorTemplate {
        suffix: "down_proj.weight",
        dtype: "U8",
        shape: &[2048, 256],
        byte_len: 524_288,
    },
    SlotTensorTemplate {
        suffix: "gate_proj.weight",
        dtype: "U8",
        shape: &[512, 1024],
        byte_len: 524_288,
    },
    SlotTensorTemplate {
        suffix: "up_proj.weight",
        dtype: "U8",
        shape: &[512, 1024],
        byte_len: 524_288,
    },
];

/// Production `qwen4_moe.nvfp4.v1` adapter (`layer < 40`, `expert < 256`, `1,769,496` B/slot).
pub const QWEN4_MOE_NVFP4_V1: AdapterSpec = AdapterSpec {
    id: "qwen4_moe.nvfp4.v1",
    num_layers: 40,
    num_experts: 256,
    tensors: &QWEN4_MOE_NVFP4_V1_TENSORS,
};

/// Compact synthetic NVFP4 adapter with identical 12 tensor names and dtypes for fast test fixtures.
pub const QWEN4_MOE_NVFP4_MINI_V1_TENSORS: [SlotTensorTemplate; NVFP4_SLOT_TENSOR_COUNT] = [
    SlotTensorTemplate {
        suffix: "down_proj.input_scale",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "down_proj.weight_scale_2",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "gate_proj.input_scale",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "gate_proj.weight_scale_2",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "up_proj.input_scale",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "up_proj.weight_scale_2",
        dtype: "F32",
        shape: &[],
        byte_len: 4,
    },
    SlotTensorTemplate {
        suffix: "down_proj.weight_scale",
        dtype: "F8_E4M3",
        shape: &[16, 4],
        byte_len: 64,
    },
    SlotTensorTemplate {
        suffix: "gate_proj.weight_scale",
        dtype: "F8_E4M3",
        shape: &[8, 8],
        byte_len: 64,
    },
    SlotTensorTemplate {
        suffix: "up_proj.weight_scale",
        dtype: "F8_E4M3",
        shape: &[8, 8],
        byte_len: 64,
    },
    SlotTensorTemplate {
        suffix: "down_proj.weight",
        dtype: "U8",
        shape: &[16, 32],
        byte_len: 512,
    },
    SlotTensorTemplate {
        suffix: "gate_proj.weight",
        dtype: "U8",
        shape: &[8, 64],
        byte_len: 512,
    },
    SlotTensorTemplate {
        suffix: "up_proj.weight",
        dtype: "U8",
        shape: &[8, 64],
        byte_len: 512,
    },
];

/// Synthetic mini-NVFP4 adapter (`layer < 8`, `expert < 8`, `1,752` B/slot).
pub const QWEN4_MOE_NVFP4_MINI_V1: AdapterSpec = AdapterSpec {
    id: "qwen4_moe.nvfp4.mini.v1",
    num_layers: 8,
    num_experts: 8,
    tensors: &QWEN4_MOE_NVFP4_MINI_V1_TENSORS,
};

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("unknown adapter `{0}`")]
    UnknownAdapter(String),
    #[error("layer {layer} out of bounds for adapter `{adapter}` (must be < {num_layers})")]
    LayerOutOfBounds {
        adapter: &'static str,
        layer: u32,
        num_layers: u32,
    },
    #[error("expert {expert} out of bounds for adapter `{adapter}` (must be < {num_experts})")]
    ExpertOutOfBounds {
        adapter: &'static str,
        expert: u32,
        num_experts: u32,
    },
    #[error("slot ({layer}, {expert}) tensor count mismatch: expected {expected}, found {found}")]
    TensorCountMismatch {
        layer: u32,
        expert: u32,
        expected: usize,
        found: usize,
    },
    #[error("slot ({layer}, {expert}) missing required tensor `{tensor}`")]
    MissingTensor {
        layer: u32,
        expert: u32,
        tensor: String,
    },
    #[error("slot ({layer}, {expert}) contains unexpected or duplicate tensor `{tensor}`")]
    UnexpectedTensor {
        layer: u32,
        expert: u32,
        tensor: String,
    },
    #[error("tensor `{tensor}` dtype mismatch: expected `{expected}`, found `{found}`")]
    DtypeMismatch {
        tensor: String,
        expected: String,
        found: String,
    },
    #[error("tensor `{tensor}` shape mismatch: expected {expected:?}, found {found:?}")]
    ShapeMismatch {
        tensor: String,
        expected: Vec<u64>,
        found: Vec<u64>,
    },
    #[error("tensor `{tensor}` byte length mismatch: expected {expected}, found {found}")]
    ByteLenMismatch {
        tensor: String,
        expected: u64,
        found: u64,
    },
}

/// Resolved expectation for one tensor of a concrete `(layer, expert)` slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedTensor {
    pub full_name: String,
    pub suffix: &'static str,
    pub dtype: &'static str,
    pub shape: &'static [u64],
    pub byte_len: u64,
}

/// Validated tensor entry resolved inside a slot `.safetensors` payload file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSlotTensor {
    pub expected: ExpectedTensor,
    /// Name key as stored in the slot payload's safetensors header (either full name or suffix).
    pub payload_key: String,
    pub info: TensorInfo,
}

/// Look up a supported static adapter by ID. Fails closed on unknown IDs.
pub fn lookup_adapter(id: &str) -> Result<&'static AdapterSpec, AdapterError> {
    match id {
        "qwen4_moe.nvfp4.v1" => Ok(&QWEN4_MOE_NVFP4_V1),
        "qwen4_moe.nvfp4.mini.v1" => Ok(&QWEN4_MOE_NVFP4_MINI_V1),
        other => Err(AdapterError::UnknownAdapter(other.to_string())),
    }
}

impl AdapterSpec {
    /// Validate `(layer, expert)` coordinates against adapter bounds.
    pub fn validate_slot_coords(&self, layer: u32, expert: u32) -> Result<(), AdapterError> {
        if layer >= self.num_layers {
            return Err(AdapterError::LayerOutOfBounds {
                adapter: self.id,
                layer,
                num_layers: self.num_layers,
            });
        }
        if expert >= self.num_experts {
            return Err(AdapterError::ExpertOutOfBounds {
                adapter: self.id,
                expert,
                num_experts: self.num_experts,
            });
        }
        Ok(())
    }

    /// Canonical prefix for a `(layer, expert)` slot in Qwen4 MoE HF checkpoints.
    pub fn slot_prefix(&self, layer: u32, expert: u32) -> Result<String, AdapterError> {
        self.validate_slot_coords(layer, expert)?;
        Ok(format!(
            "model.language_model.layers.{layer}.mlp.experts.{expert}."
        ))
    }

    /// Return the exact 12 expected tensors for `(layer, expert)`.
    pub fn slot_tensors(
        &self,
        layer: u32,
        expert: u32,
    ) -> Result<Vec<ExpectedTensor>, AdapterError> {
        let prefix = self.slot_prefix(layer, expert)?;
        Ok(self
            .tensors
            .iter()
            .map(|t| ExpectedTensor {
                full_name: format!("{prefix}{}", t.suffix),
                suffix: t.suffix,
                dtype: t.dtype,
                shape: t.shape,
                byte_len: t.byte_len,
            })
            .collect())
    }

    /// Total expected payload bytes across all 12 tensors in one slot.
    pub fn total_slot_bytes(&self) -> u64 {
        self.tensors.iter().map(|t| t.byte_len).sum()
    }

    /// Validate that a slot `.safetensors` header contains **exactly** the 12 expected tensors
    /// for `(layer, expert)` with exact dtype, shape, and byte length.
    ///
    /// Accepts either full model names (`model.language_model.layers.L.mlp.experts.E.<suffix>`)
    /// or short suffixes (`<suffix>`), rejecting missing tensors (e.g., 11 of 12), extra tensors,
    /// duplicates, or dtype/shape mismatches.
    pub fn validate_slot_header(
        &self,
        layer: u32,
        expert: u32,
        header: &ParsedHeader,
    ) -> Result<Vec<ResolvedSlotTensor>, AdapterError> {
        let expected_list = self.slot_tensors(layer, expert)?;
        if header.tensors.len() != expected_list.len() {
            return Err(AdapterError::TensorCountMismatch {
                layer,
                expert,
                expected: expected_list.len(),
                found: header.tensors.len(),
            });
        }

        let mut consumed = BTreeSet::new();
        let mut resolved = Vec::with_capacity(expected_list.len());

        for exp in expected_list {
            let full_hit = header.tensors.get(&exp.full_name);
            let short_hit = header.tensors.get(exp.suffix);
            let (payload_key, info) = match (full_hit, short_hit) {
                (Some(info), None) => (exp.full_name.clone(), info),
                (None, Some(info)) => (exp.suffix.to_string(), info),
                (Some(_), Some(_)) => {
                    return Err(AdapterError::UnexpectedTensor {
                        layer,
                        expert,
                        tensor: exp.full_name,
                    });
                }
                (None, None) => {
                    return Err(AdapterError::MissingTensor {
                        layer,
                        expert,
                        tensor: exp.full_name,
                    });
                }
            };

            validate_tensor_match(&exp, info)?;
            if !consumed.insert(payload_key.clone()) {
                return Err(AdapterError::UnexpectedTensor {
                    layer,
                    expert,
                    tensor: payload_key,
                });
            }

            resolved.push(ResolvedSlotTensor {
                expected: exp,
                payload_key,
                info: info.clone(),
            });
        }

        for key in header.tensors.keys() {
            if !consumed.contains(key) {
                return Err(AdapterError::UnexpectedTensor {
                    layer,
                    expert,
                    tensor: key.clone(),
                });
            }
        }

        Ok(resolved)
    }
}

/// Validate one `TensorInfo` against an [`ExpectedTensor`] template.
pub fn validate_tensor_match(
    expected: &ExpectedTensor,
    actual: &TensorInfo,
) -> Result<(), AdapterError> {
    if actual.dtype != expected.dtype {
        return Err(AdapterError::DtypeMismatch {
            tensor: expected.full_name.clone(),
            expected: expected.dtype.to_string(),
            found: actual.dtype.clone(),
        });
    }
    if actual.shape.as_slice() != expected.shape {
        return Err(AdapterError::ShapeMismatch {
            tensor: expected.full_name.clone(),
            expected: expected.shape.to_vec(),
            found: actual.shape.clone(),
        });
    }
    let byte_len = actual.byte_len();
    if byte_len != expected.byte_len {
        return Err(AdapterError::ByteLenMismatch {
            tensor: expected.full_name.clone(),
            expected: expected.byte_len,
            found: byte_len,
        });
    }
    let calc =
        expected_tensor_bytes(&expected.full_name, &actual.dtype, &actual.shape).map_err(|_| {
            AdapterError::ByteLenMismatch {
                tensor: expected.full_name.clone(),
                expected: expected.byte_len,
                found: byte_len,
            }
        })?;
    if calc != expected.byte_len {
        return Err(AdapterError::ByteLenMismatch {
            tensor: expected.full_name.clone(),
            expected: expected.byte_len,
            found: calc,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qwen4_nvfp4_v1_constants_match_blueprint_exactly() {
        let spec = lookup_adapter("qwen4_moe.nvfp4.v1").unwrap();
        assert_eq!(spec.num_layers, 40);
        assert_eq!(spec.num_experts, 256);
        assert_eq!(spec.tensors.len(), 12);
        assert_eq!(spec.total_slot_bytes(), QWEN4_NVFP4_SLOT_TOTAL_BYTES);
        assert_eq!(spec.total_slot_bytes(), 1_769_496);

        for t in spec.tensors {
            let calc = expected_tensor_bytes(t.suffix, t.dtype, t.shape).unwrap();
            assert_eq!(calc, t.byte_len, "mismatch for {}", t.suffix);
        }

        assert!(spec.validate_slot_coords(39, 255).is_ok());
        assert!(matches!(
            spec.validate_slot_coords(40, 0),
            Err(AdapterError::LayerOutOfBounds { .. })
        ));
        assert!(matches!(
            spec.validate_slot_coords(0, 256),
            Err(AdapterError::ExpertOutOfBounds { .. })
        ));
    }

    #[test]
    fn mini_adapter_shares_exact_tensor_names_and_dtypes() {
        let prod = &QWEN4_MOE_NVFP4_V1;
        let mini = &QWEN4_MOE_NVFP4_MINI_V1;
        for (p, m) in prod.tensors.iter().zip(mini.tensors.iter()) {
            assert_eq!(p.suffix, m.suffix);
            assert_eq!(p.dtype, m.dtype);
            assert_eq!(p.shape.len(), m.shape.len());
            let calc = expected_tensor_bytes(m.suffix, m.dtype, m.shape).unwrap();
            assert_eq!(calc, m.byte_len);
        }
    }
}
