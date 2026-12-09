//! Bounded `safetensors` header parser and strict contiguous-span validator.
//!
//! Layout of a `.safetensors` file:
//! - Bytes `0..8`: little-endian `u64` header length `header_len` (`1 <= header_len <= 100_000_000`)
//! - Bytes `8..(8 + header_len)`: UTF-8 JSON object mapping tensor names to
//!   `{"dtype": str, "shape": [u64...], "data_offsets": [begin, end]}` (plus optional `"__metadata__"`)
//! - Bytes `(8 + header_len)..file_len`: contiguous raw tensor payload bytes
//! - Absolute file offset for any tensor: `8 + header_len + data_offsets[0]`.

use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use thiserror::Error;

/// Hard upper bound on `safetensors` JSON header size (100 MB, matching upstream safetensors).
pub const MAX_HEADER_LEN: u64 = 100_000_000;

/// Maximum tensor rank accepted during header parsing.
pub const MAX_SHAPE_RANK: usize = 16;

#[derive(Debug, Error)]
pub enum StHeaderError {
    #[error("I/O error reading safetensors file: {0}")]
    Io(#[from] std::io::Error),
    #[error("safetensors file too short ({len} bytes, need at least 8)")]
    FileTooShort { len: u64 },
    #[error("safetensors header length {len} is invalid (must be 1..={MAX_HEADER_LEN})")]
    HeaderLenOutOfBounds { len: u64 },
    #[error("safetensors header (8 + {header_len}) exceeds file length {file_len}")]
    HeaderExceedsFile { header_len: u64, file_len: u64 },
    #[error("safetensors header is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("safetensors header JSON error: {0}")]
    InvalidJson(String),
    #[error("unknown or unsupported safetensors dtype `{0}`")]
    UnknownDtype(String),
    #[error("invalid tensor `{name}` entry: {reason}")]
    InvalidTensorEntry { name: String, reason: String },
    #[error("tensor `{name}` byte span {span} != dtype/shape expected {expected}")]
    TensorSizeMismatch {
        name: String,
        span: u64,
        expected: u64,
    },
    #[error("integer overflow computing tensor `{name}` size or offset")]
    Overflow { name: String },
    #[error("safetensors span contiguity violation: {0}")]
    Contiguity(String),
}

/// Metadata for one tensor parsed from a `safetensors` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorInfo {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub data_offsets: [u64; 2],
}

impl TensorInfo {
    /// Byte length of this tensor's raw payload (`data_offsets[1] - data_offsets[0]`).
    pub fn byte_len(&self) -> u64 {
        self.data_offsets[1] - self.data_offsets[0]
    }
}

/// Parsed `safetensors` header without assuming full-file contiguity yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHeader {
    pub header_len: u64,
    pub tensors: BTreeMap<String, TensorInfo>,
}

/// Byte width of one element for a known `safetensors` dtype.
pub fn dtype_byte_size(dtype: &str) -> Result<u64, StHeaderError> {
    match dtype {
        "BOOL" | "U8" | "I8" | "F8_E4M3" | "F8_E5M2" => Ok(1),
        "I16" | "U16" | "F16" | "BF16" => Ok(2),
        "I32" | "U32" | "F32" => Ok(4),
        "I64" | "U64" | "F64" => Ok(8),
        other => Err(StHeaderError::UnknownDtype(other.to_string())),
    }
}

/// Compute the expected byte length of a tensor from its `dtype` and `shape`.
pub fn expected_tensor_bytes(name: &str, dtype: &str, shape: &[u64]) -> Result<u64, StHeaderError> {
    let elem_size = dtype_byte_size(dtype)?;
    let mut elems: u64 = 1;
    for &dim in shape {
        elems = elems
            .checked_mul(dim)
            .ok_or_else(|| StHeaderError::Overflow {
                name: name.to_string(),
            })?;
    }
    elems
        .checked_mul(elem_size)
        .ok_or_else(|| StHeaderError::Overflow {
            name: name.to_string(),
        })
}

/// Compute absolute file byte offset `8 + header_len + data_offset_start`.
pub fn abs_offset(header_len: u64, data_offset_start: u64) -> Result<u64, StHeaderError> {
    8u64.checked_add(header_len)
        .and_then(|base| base.checked_add(data_offset_start))
        .ok_or_else(|| StHeaderError::Overflow {
            name: "<offset>".into(),
        })
}

/// Parse raw header JSON bytes with declared `header_len`.
///
/// Validates per-tensor `dtype`, `shape`, `data_offsets`, and exact dtype/shape byte length.
/// Does **not** require full-file span contiguity (call [`validate_contiguity`] for whole files);
/// separating parsing from contiguity allows trimmed-header offset golden tests.
pub fn parse_header_bytes(
    header_len: u64,
    json_bytes: &[u8],
) -> Result<ParsedHeader, StHeaderError> {
    if header_len == 0 || header_len > MAX_HEADER_LEN {
        return Err(StHeaderError::HeaderLenOutOfBounds { len: header_len });
    }
    let text = std::str::from_utf8(json_bytes)?;
    let root: Value =
        serde_json::from_str(text).map_err(|e| StHeaderError::InvalidJson(e.to_string()))?;
    let obj = root
        .as_object()
        .ok_or_else(|| StHeaderError::InvalidJson("header root must be a JSON object".into()))?;

    let mut tensors = BTreeMap::new();
    for (key, val) in obj {
        if key == "__metadata__" {
            let meta = val.as_object().ok_or_else(|| {
                StHeaderError::InvalidJson("__metadata__ must be a JSON object".into())
            })?;
            for (mk, mv) in meta {
                if !mv.is_string() {
                    return Err(StHeaderError::InvalidJson(format!(
                        "__metadata__.{mk} must be a string"
                    )));
                }
            }
            continue;
        }
        let info = parse_tensor_entry(key, val)?;
        tensors.insert(key.clone(), info);
    }

    Ok(ParsedHeader {
        header_len,
        tensors,
    })
}

fn parse_tensor_entry(name: &str, val: &Value) -> Result<TensorInfo, StHeaderError> {
    let entry = val
        .as_object()
        .ok_or_else(|| StHeaderError::InvalidTensorEntry {
            name: name.to_string(),
            reason: "tensor entry must be a JSON object".into(),
        })?;

    for k in entry.keys() {
        if !matches!(k.as_str(), "dtype" | "shape" | "data_offsets") {
            return Err(StHeaderError::InvalidTensorEntry {
                name: name.to_string(),
                reason: format!("unexpected field `{k}`"),
            });
        }
    }

    let dtype = entry
        .get("dtype")
        .and_then(Value::as_str)
        .ok_or_else(|| StHeaderError::InvalidTensorEntry {
            name: name.to_string(),
            reason: "missing string `dtype`".into(),
        })?
        .to_string();
    let _ = dtype_byte_size(&dtype)?;

    let shape_arr = entry
        .get("shape")
        .and_then(Value::as_array)
        .ok_or_else(|| StHeaderError::InvalidTensorEntry {
            name: name.to_string(),
            reason: "missing array `shape`".into(),
        })?;
    if shape_arr.len() > MAX_SHAPE_RANK {
        return Err(StHeaderError::InvalidTensorEntry {
            name: name.to_string(),
            reason: format!(
                "shape rank {} exceeds max {MAX_SHAPE_RANK}",
                shape_arr.len()
            ),
        });
    }
    let mut shape = Vec::with_capacity(shape_arr.len());
    for dim_val in shape_arr {
        let dim = dim_val
            .as_u64()
            .ok_or_else(|| StHeaderError::InvalidTensorEntry {
                name: name.to_string(),
                reason: "shape dimension must be a non-negative integer".into(),
            })?;
        shape.push(dim);
    }

    let offs_arr = entry
        .get("data_offsets")
        .and_then(Value::as_array)
        .ok_or_else(|| StHeaderError::InvalidTensorEntry {
            name: name.to_string(),
            reason: "missing array `data_offsets`".into(),
        })?;
    if offs_arr.len() != 2 {
        return Err(StHeaderError::InvalidTensorEntry {
            name: name.to_string(),
            reason: format!("`data_offsets` must have length 2, got {}", offs_arr.len()),
        });
    }
    let begin = offs_arr[0]
        .as_u64()
        .ok_or_else(|| StHeaderError::InvalidTensorEntry {
            name: name.to_string(),
            reason: "data_offsets[0] must be a non-negative integer".into(),
        })?;
    let end = offs_arr[1]
        .as_u64()
        .ok_or_else(|| StHeaderError::InvalidTensorEntry {
            name: name.to_string(),
            reason: "data_offsets[1] must be a non-negative integer".into(),
        })?;
    if begin > end {
        return Err(StHeaderError::InvalidTensorEntry {
            name: name.to_string(),
            reason: format!("data_offsets begin ({begin}) > end ({end})"),
        });
    }

    let span = end - begin;
    let expected = expected_tensor_bytes(name, &dtype, &shape)?;
    if span != expected {
        return Err(StHeaderError::TensorSizeMismatch {
            name: name.to_string(),
            span,
            expected,
        });
    }

    Ok(TensorInfo {
        name: name.to_string(),
        dtype,
        shape,
        data_offsets: [begin, end],
    })
}

/// Enforce strict non-overlapping contiguous tensor spans covering `[0, data_len)` exactly.
pub fn validate_contiguity(header: &ParsedHeader, file_len: u64) -> Result<(), StHeaderError> {
    let data_start =
        8u64.checked_add(header.header_len)
            .ok_or_else(|| StHeaderError::Overflow {
                name: "<header>".into(),
            })?;
    if data_start > file_len {
        return Err(StHeaderError::HeaderExceedsFile {
            header_len: header.header_len,
            file_len,
        });
    }
    let data_len = file_len - data_start;

    let mut spans: Vec<(u64, u64, &str)> = header
        .tensors
        .values()
        .map(|t| (t.data_offsets[0], t.data_offsets[1], t.name.as_str()))
        .collect();
    spans.sort_unstable_by_key(|&(b, e, _)| (b, e));

    let mut cursor: u64 = 0;
    for (begin, end, name) in spans {
        if begin < cursor {
            return Err(StHeaderError::Contiguity(format!(
                "tensor `{name}` starts at {begin}, overlapping previous end {cursor}"
            )));
        }
        if begin > cursor {
            return Err(StHeaderError::Contiguity(format!(
                "gap before tensor `{name}`: expected offset {cursor}, found {begin}"
            )));
        }
        if end > data_len {
            return Err(StHeaderError::Contiguity(format!(
                "tensor `{name}` ends at {end}, exceeding data section length {data_len}"
            )));
        }
        cursor = end;
    }

    if cursor != data_len {
        return Err(StHeaderError::Contiguity(format!(
            "trailing unreferenced bytes in data section: tensor spans end at {cursor}, file data length is {data_len}"
        )));
    }
    Ok(())
}

/// Read a `.safetensors` file header from disk (bounded `<= 100_000_000` B) and validate
/// strict contiguity against the file's total length.
pub fn read_and_validate_header(path: &Path) -> Result<(ParsedHeader, u64), StHeaderError> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 8 {
        return Err(StHeaderError::FileTooShort { len: file_len });
    }

    let mut len_buf = [0u8; 8];
    file.read_exact(&mut len_buf)?;
    let header_len = u64::from_le_bytes(len_buf);
    if header_len == 0 || header_len > MAX_HEADER_LEN {
        return Err(StHeaderError::HeaderLenOutOfBounds { len: header_len });
    }
    let data_start = 8u64
        .checked_add(header_len)
        .ok_or_else(|| StHeaderError::Overflow {
            name: "<header>".into(),
        })?;
    if data_start > file_len {
        return Err(StHeaderError::HeaderExceedsFile {
            header_len,
            file_len,
        });
    }

    let mut header_bytes = vec![0u8; header_len as usize];
    file.read_exact(&mut header_bytes)?;
    let header = parse_header_bytes(header_len, &header_bytes)?;
    validate_contiguity(&header, file_len)?;
    Ok((header, file_len))
}

/// Raw tensor specification for encoding a `.safetensors` file deterministically.
pub struct TensorWriteSpec<'a> {
    pub name: &'a str,
    pub dtype: &'a str,
    pub shape: &'a [u64],
    pub data: &'a [u8],
}

/// Encode a set of tensors into a valid contiguous `.safetensors` byte buffer.
pub fn encode_safetensors(tensors: &[TensorWriteSpec<'_>]) -> Result<Vec<u8>, StHeaderError> {
    let mut header_map = Map::new();
    let mut offset: u64 = 0;
    let mut total_data: usize = 0;

    for t in tensors {
        let expected = expected_tensor_bytes(t.name, t.dtype, t.shape)?;
        let actual = t.data.len() as u64;
        if actual != expected {
            return Err(StHeaderError::TensorSizeMismatch {
                name: t.name.to_string(),
                span: actual,
                expected,
            });
        }
        let end = offset
            .checked_add(actual)
            .ok_or_else(|| StHeaderError::Overflow {
                name: t.name.to_string(),
            })?;
        let mut entry = Map::new();
        entry.insert("dtype".into(), Value::String(t.dtype.to_string()));
        entry.insert(
            "shape".into(),
            Value::Array(t.shape.iter().map(|&d| Value::from(d)).collect()),
        );
        entry.insert(
            "data_offsets".into(),
            Value::Array(vec![Value::from(offset), Value::from(end)]),
        );
        if header_map
            .insert(t.name.to_string(), Value::Object(entry))
            .is_some()
        {
            return Err(StHeaderError::InvalidTensorEntry {
                name: t.name.to_string(),
                reason: "duplicate tensor name".into(),
            });
        }
        offset = end;
        total_data += t.data.len();
    }

    let header_json = serde_json::to_vec(&Value::Object(header_map))
        .map_err(|e| StHeaderError::InvalidJson(e.to_string()))?;
    let header_len = header_json.len() as u64;
    if header_len == 0 || header_len > MAX_HEADER_LEN {
        return Err(StHeaderError::HeaderLenOutOfBounds { len: header_len });
    }

    let mut out = Vec::with_capacity(8 + header_json.len() + total_data);
    out.extend_from_slice(&header_len.to_le_bytes());
    out.extend_from_slice(&header_json);
    for t in tensors {
        out.extend_from_slice(t.data);
    }
    Ok(out)
}

/// Write a `.safetensors` file to `path` and flush to disk.
pub fn write_safetensors_file(
    path: &Path,
    tensors: &[TensorWriteSpec<'_>],
) -> Result<(), StHeaderError> {
    let bytes = encode_safetensors(tensors)?;
    let mut f = File::create(path)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguity_accepts_valid_and_rejects_gaps_overlaps_and_trailing_bytes() {
        let raw = encode_safetensors(&[
            TensorWriteSpec {
                name: "a",
                dtype: "F32",
                shape: &[],
                data: &[1, 2, 3, 4],
            },
            TensorWriteSpec {
                name: "b",
                dtype: "U8",
                shape: &[4],
                data: &[5, 6, 7, 8],
            },
        ])
        .unwrap();
        let header_len = u64::from_le_bytes(raw[..8].try_into().unwrap());
        let parsed = parse_header_bytes(header_len, &raw[8..8 + header_len as usize]).unwrap();
        assert!(validate_contiguity(&parsed, raw.len() as u64).is_ok());

        // Trailing extra byte -> rejected
        assert!(matches!(
            validate_contiguity(&parsed, raw.len() as u64 + 1),
            Err(StHeaderError::Contiguity(_))
        ));

        // Gap between tensors -> rejected
        let gap_json = br#"{"a":{"dtype":"F32","shape":[],"data_offsets":[0,4]},"b":{"dtype":"U8","shape":[4],"data_offsets":[8,12]}}"#;
        let gap_hdr = parse_header_bytes(gap_json.len() as u64, gap_json).unwrap();
        assert!(matches!(
            validate_contiguity(&gap_hdr, 8 + gap_json.len() as u64 + 12),
            Err(StHeaderError::Contiguity(_))
        ));

        // Overlap between tensors -> rejected
        let ov_json = br#"{"a":{"dtype":"F32","shape":[],"data_offsets":[0,4]},"b":{"dtype":"U8","shape":[4],"data_offsets":[2,6]}}"#;
        let ov_hdr = parse_header_bytes(ov_json.len() as u64, ov_json).unwrap();
        assert!(matches!(
            validate_contiguity(&ov_hdr, 8 + ov_json.len() as u64 + 6),
            Err(StHeaderError::Contiguity(_))
        ));

        // Header > MAX_HEADER_LEN -> rejected
        assert!(matches!(
            parse_header_bytes(MAX_HEADER_LEN + 1, b"{}"),
            Err(StHeaderError::HeaderLenOutOfBounds { .. })
        ));
    }
}
