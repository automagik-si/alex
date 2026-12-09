//! Base checkpoint admission: single-pass SHA3-256 tensor hashing -> read-only `table.bin`
//! and domain-separated Merkle `base_root`.
//!
//! Security & performance contract (Shaka Job 52C §2.4):
//! - `admit` hashes every tensor of the base checkpoint once and writes a read-only
//!   `store/bases/<base_root>/table.bin`.
//! - `pack` and `splice` load `table.bin`, verify its Merkle root equals `base_root`, and
//!   **refuse** if missing (NEVER triggering a silent 47 GB rehash!).
//! - `admit --recheck` re-hashes the base checkpoint and verifies every entry against the
//!   stored `table.bin`.

use crate::adapter::{AdapterError, lookup_adapter};
use crate::offsets::{OffsetError, load_index, validate_shard_filename};
use crate::st_header::{StHeaderError, abs_offset, read_and_validate_header};
use crate::statement::{DigestAlg, StatementError, decode_hex_32};
use alex_vault::canon::{CanonEncoder, merkle_root_sha3_256, sha3_256};
use alex_vault::crypto::{hex_lower, random_bytes_32};
use memmap2::MmapOptions;
use serde::Serialize;
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const BASE_TABLE_DOMAIN: &str = "alex-expert.v1.base-table";
pub const TENSOR_LEAF_DOMAIN: &str = "alex-expert.v1.tensor-leaf";
pub const BASE_TABLE_FORMAT_VERSION: u32 = 1;
pub const MAX_BASE_TABLE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_BASE_TENSORS: usize = 2_000_000;

/// One sorted tensor record stored inside `table.bin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseTensorRecord {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub byte_len: u64,
    pub digest: [u8; 32],
}

/// Admitted base model tensor table and its verified Merkle root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseTable {
    pub format_version: u32,
    pub adapter_id: String,
    pub digest_alg: DigestAlg,
    pub base_root: [u8; 32],
    /// Strictly sorted ascending by `name` with unique keys.
    pub records: Vec<BaseTensorRecord>,
}

/// Summary returned by [`admit_base`].
#[derive(Debug, Clone, Serialize)]
pub struct AdmitReport {
    pub base_root: String,
    pub adapter_id: String,
    pub shard_count: usize,
    pub tensor_count: usize,
    pub total_tensor_bytes: u64,
    pub table_path: String,
    pub rechecked: bool,
}

#[derive(Debug, Error)]
pub enum AdmitError {
    #[error("I/O error during base admission: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Adapter(#[from] AdapterError),
    #[error(transparent)]
    Offset(#[from] OffsetError),
    #[error(transparent)]
    Header(#[from] StHeaderError),
    #[error(transparent)]
    Statement(#[from] StatementError),
    #[error("weight_map / shard consistency error: {0}")]
    Consistency(String),
    #[error(
        "base model `{base_root}` is not admitted in store `{store}` (run `alex-expert admit` first; refusing silent rehash)"
    )]
    BaseNotAdmitted { base_root: String, store: String },
    #[error(
        "multiple admitted bases found in store `{store}`; pass `--base-root <hex>` explicitly"
    )]
    AmbiguousAdmittedBase { store: String },
    #[error("no admitted bases found in store `{store}` (run `alex-expert admit` first)")]
    NoAdmittedBases { store: String },
    #[error("corrupted or tampered base table `{path}`: {reason}")]
    CorruptTable { path: String, reason: String },
    #[error("recheck failed for base `{base_root}`: {reason}")]
    RecheckMismatch { base_root: String, reason: String },
    #[error("tensor `{0}` not found in admitted base table")]
    TensorNotInTable(String),
}

/// Compute domain-separated SHA3-256 leaf digest committing `(name, dtype, shape, byte_len, digest)`.
pub fn tensor_leaf_digest(rec: &BaseTensorRecord) -> [u8; 32] {
    let mut enc = CanonEncoder::new(TENSOR_LEAF_DOMAIN);
    enc.field_str(1, &rec.name);
    enc.field_str(2, &rec.dtype);
    let mut shape_buf = Vec::with_capacity(4 + rec.shape.len() * 8);
    let dim_count: u32 = rec
        .shape
        .len()
        .try_into()
        .expect("tensor rank exceeds u32::MAX");
    shape_buf.extend_from_slice(&dim_count.to_be_bytes());
    for &d in &rec.shape {
        shape_buf.extend_from_slice(&d.to_be_bytes());
    }
    enc.field_bytes(3, &shape_buf);
    enc.field_u64(4, rec.byte_len);
    enc.field_bytes(5, &rec.digest);
    sha3_256(&enc.into_bytes())
}

/// Compute the Merkle root over an already-sorted slice of [`BaseTensorRecord`]s.
pub fn compute_records_merkle_root(records: &[BaseTensorRecord]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = records.iter().map(tensor_leaf_digest).collect();
    merkle_root_sha3_256(&leaves)
}

/// Stream-hash an exact byte range `[abs_off, abs_off + byte_len)` of a file using SHA3-256.
pub fn hash_file_range_sha3_256(
    path: &Path,
    abs_off: u64,
    byte_len: u64,
) -> Result<[u8; 32], AdmitError> {
    let mut file = File::open(path)?;
    hash_open_file_range_sha3_256(&mut file, abs_off, byte_len)
}

/// Stream-hash an exact byte range `[abs_off, abs_off + byte_len)` of an open `File` using SHA3-256.
pub fn hash_open_file_range_sha3_256(
    file: &mut File,
    abs_off: u64,
    byte_len: u64,
) -> Result<[u8; 32], AdmitError> {
    file.seek(SeekFrom::Start(abs_off))?;
    let mut hasher = Sha3_256::new();
    let mut remaining = byte_len;
    let mut buf = vec![0u8; 1024 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        file.read_exact(&mut buf[..to_read])?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(hasher.finalize().into())
}

/// Compute a full [`BaseTable`] by hashing every tensor across all shards referenced by
/// `model.safetensors.index.json` in `base_dir` (read-only).
pub fn compute_table_from_dir(
    base_dir: &Path,
    adapter_id: &str,
) -> Result<(BaseTable, usize), AdmitError> {
    let adapter = lookup_adapter(adapter_id)?;
    let index = load_index(base_dir)?;

    let mut shards_to_tensors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (tensor_name, shard_name) in &index.weight_map {
        validate_shard_filename(shard_name)?;
        shards_to_tensors
            .entry(shard_name.clone())
            .or_default()
            .push(tensor_name.clone());
    }

    let mut records = Vec::with_capacity(index.weight_map.len());
    for (shard_name, expected_names) in &shards_to_tensors {
        let shard_path = base_dir.join(shard_name);
        let (header, file_len) = read_and_validate_header(&shard_path)?;

        let expected_set: BTreeSet<&str> = expected_names.iter().map(String::as_str).collect();
        let actual_set: BTreeSet<&str> = header.tensors.keys().map(String::as_str).collect();
        if expected_set != actual_set {
            return Err(AdmitError::Consistency(format!(
                "shard `{shard_name}` tensor set ({} tensors) does not match weight_map ({} tensors)",
                actual_set.len(),
                expected_set.len()
            )));
        }

        let file = File::open(&shard_path)?;
        // SAFETY: Base shards are opened read-only for admission / from-scratch verification;
        // we validate every slice bound against `file_len` before hashing.
        let mmap = if file_len > 0 {
            Some(unsafe { MmapOptions::new().map(&file)? })
        } else {
            None
        };

        for (name, info) in &header.tensors {
            let abs = abs_offset(header.header_len, info.data_offsets[0])?;
            let len = info.byte_len();
            let end = abs.checked_add(len).ok_or_else(|| {
                AdmitError::Consistency(format!("offset overflow for tensor `{name}`"))
            })?;
            if end > file_len {
                return Err(AdmitError::Consistency(format!(
                    "tensor `{name}` span [{abs}, {end}) exceeds shard `{shard_name}` len {file_len}"
                )));
            }
            let digest = if len == 0 {
                sha3_256(&[])
            } else {
                let slice =
                    &mmap.as_ref().expect("non-empty shard mmap")[abs as usize..end as usize];
                sha3_256(slice)
            };
            records.push(BaseTensorRecord {
                name: name.clone(),
                dtype: info.dtype.clone(),
                shape: info.shape.clone(),
                byte_len: len,
                digest,
            });
        }
    }

    records.sort_by(|a, b| a.name.cmp(&b.name));
    for w in records.windows(2) {
        if w[0].name == w[1].name {
            return Err(AdmitError::Consistency(format!(
                "duplicate tensor `{}` across shards",
                w[0].name
            )));
        }
    }

    let base_root = compute_records_merkle_root(&records);
    let table = BaseTable {
        format_version: BASE_TABLE_FORMAT_VERSION,
        adapter_id: adapter.id.to_string(),
        digest_alg: DigestAlg::Sha3_256,
        base_root,
        records,
    };
    Ok((table, shards_to_tensors.len()))
}

impl BaseTable {
    /// Recompute the Merkle root from `self.records`.
    pub fn recompute_root(&self) -> [u8; 32] {
        compute_records_merkle_root(&self.records)
    }

    /// Look up one tensor record by exact name (binary search on sorted records).
    pub fn get(&self, name: &str) -> Option<&BaseTensorRecord> {
        self.records
            .binary_search_by(|r| r.name.as_str().cmp(name))
            .ok()
            .map(|idx| &self.records[idx])
    }

    /// Total raw tensor bytes recorded in the table.
    pub fn total_tensor_bytes(&self) -> u64 {
        self.records.iter().map(|r| r.byte_len).sum()
    }

    /// Recompute `output_root` by substituting new digests for replaced tensors while
    /// preserving all untouched base tensor records.
    pub fn compute_output_root(
        &self,
        replaced_digests: &BTreeMap<String, [u8; 32]>,
    ) -> Result<[u8; 32], AdmitError> {
        for name in replaced_digests.keys() {
            if self.get(name).is_none() {
                return Err(AdmitError::TensorNotInTable(name.clone()));
            }
        }
        let leaves: Vec<[u8; 32]> = self
            .records
            .iter()
            .map(|rec| {
                if let Some(&new_digest) = replaced_digests.get(&rec.name) {
                    let mut updated = rec.clone();
                    updated.digest = new_digest;
                    tensor_leaf_digest(&updated)
                } else {
                    tensor_leaf_digest(rec)
                }
            })
            .collect();
        Ok(merkle_root_sha3_256(&leaves))
    }

    /// Encode canonically into binary `table.bin` format.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = CanonEncoder::new(BASE_TABLE_DOMAIN);
        enc.field_u32(1, self.format_version);
        enc.field_str(2, &self.adapter_id);
        enc.field_bytes(3, &[self.digest_alg.as_u8()]);
        enc.field_bytes(4, &self.base_root);

        let mut recs_buf = Vec::new();
        let count: u32 = self
            .records
            .len()
            .try_into()
            .expect("base tensor count exceeds u32::MAX");
        recs_buf.extend_from_slice(&count.to_be_bytes());
        for rec in &self.records {
            let nb = rec.name.as_bytes();
            recs_buf.extend_from_slice(&(nb.len() as u32).to_be_bytes());
            recs_buf.extend_from_slice(nb);

            let db = rec.dtype.as_bytes();
            recs_buf.extend_from_slice(&(db.len() as u32).to_be_bytes());
            recs_buf.extend_from_slice(db);

            recs_buf.extend_from_slice(&(rec.shape.len() as u32).to_be_bytes());
            for &dim in &rec.shape {
                recs_buf.extend_from_slice(&dim.to_be_bytes());
            }

            recs_buf.extend_from_slice(&rec.byte_len.to_be_bytes());
            recs_buf.extend_from_slice(&rec.digest);
        }
        enc.field_bytes(5, &recs_buf);
        enc.into_bytes()
    }

    /// Strictly decode `table.bin`, enforce sorted unique tensor names, and verify Merkle root.
    pub fn decode_and_verify(bytes: &[u8], path_label: &str) -> Result<Self, AdmitError> {
        if bytes.len() > MAX_BASE_TABLE_BYTES {
            return Err(AdmitError::CorruptTable {
                path: path_label.into(),
                reason: format!("size {} exceeds cap {MAX_BASE_TABLE_BYTES}", bytes.len()),
            });
        }

        let err = |reason: String| AdmitError::CorruptTable {
            path: path_label.into(),
            reason,
        };

        let mut cursor = 0usize;
        let read_tlv = |c: &mut usize| -> Result<(u16, &[u8]), AdmitError> {
            if bytes.len().saturating_sub(*c) < 6 {
                return Err(err(format!("truncated TLV at offset {}", *c)));
            }
            let tag = u16::from_be_bytes([bytes[*c], bytes[*c + 1]]);
            let len =
                u32::from_be_bytes([bytes[*c + 2], bytes[*c + 3], bytes[*c + 4], bytes[*c + 5]])
                    as usize;
            *c += 6;
            let end = c
                .checked_add(len)
                .ok_or_else(|| err("TLV len overflow".into()))?;
            if end > bytes.len() {
                return Err(err(format!("truncated TLV payload at offset {}", *c)));
            }
            let p = &bytes[*c..end];
            *c = end;
            Ok((tag, p))
        };

        let (t0, p0) = read_tlv(&mut cursor)?;
        if t0 != 0 || p0 != BASE_TABLE_DOMAIN.as_bytes() {
            return Err(err("invalid table.bin domain header".into()));
        }

        let (t1, p1) = read_tlv(&mut cursor)?;
        if t1 != 1 || p1.len() != 4 {
            return Err(err("invalid format_version field".into()));
        }
        let format_version = u32::from_be_bytes(p1.try_into().unwrap());
        if format_version != BASE_TABLE_FORMAT_VERSION {
            return Err(err(format!(
                "unsupported table format_version {format_version}"
            )));
        }

        let (t2, p2) = read_tlv(&mut cursor)?;
        if t2 != 2 {
            return Err(err("missing adapter_id field".into()));
        }
        let adapter_id = std::str::from_utf8(p2)
            .map_err(|e| err(format!("invalid adapter_id utf8: {e}")))?
            .to_string();

        let (t3, p3) = read_tlv(&mut cursor)?;
        if t3 != 3 || p3.len() != 1 {
            return Err(err("invalid digest_alg field".into()));
        }
        let digest_alg = DigestAlg::from_u8(p3[0]).map_err(|e| err(e.to_string()))?;

        let (t4, p4) = read_tlv(&mut cursor)?;
        if t4 != 4 || p4.len() != 32 {
            return Err(err("invalid base_root field".into()));
        }
        let mut base_root = [0u8; 32];
        base_root.copy_from_slice(p4);

        let (t5, p5) = read_tlv(&mut cursor)?;
        if t5 != 5 || p5.len() < 4 {
            return Err(err("invalid records field".into()));
        }
        if cursor != bytes.len() {
            return Err(err("trailing bytes after records field".into()));
        }

        let count = u32::from_be_bytes(p5[0..4].try_into().unwrap()) as usize;
        if count > MAX_BASE_TENSORS {
            return Err(err(format!(
                "record count {count} exceeds cap {MAX_BASE_TENSORS}"
            )));
        }

        let mut rc = 4usize;
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            let name = read_len_prefixed_str(p5, &mut rc, 4096)
                .map_err(|r| err(format!("record name: {r}")))?;
            let dtype = read_len_prefixed_str(p5, &mut rc, 32)
                .map_err(|r| err(format!("record dtype: {r}")))?;

            if p5.len().saturating_sub(rc) < 4 {
                return Err(err("truncated shape dim count".into()));
            }
            let dims = u32::from_be_bytes(p5[rc..rc + 4].try_into().unwrap()) as usize;
            rc += 4;
            if dims > 16 || p5.len().saturating_sub(rc) < dims * 8 + 8 + 32 {
                return Err(err("invalid or truncated shape/len/digest".into()));
            }
            let mut shape = Vec::with_capacity(dims);
            for _ in 0..dims {
                shape.push(u64::from_be_bytes(p5[rc..rc + 8].try_into().unwrap()));
                rc += 8;
            }
            let byte_len = u64::from_be_bytes(p5[rc..rc + 8].try_into().unwrap());
            rc += 8;
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&p5[rc..rc + 32]);
            rc += 32;

            if let Some(prev) = records.last() {
                let prev_rec: &BaseTensorRecord = prev;
                if name <= prev_rec.name {
                    return Err(err(format!(
                        "records not strictly sorted: `{name}` after `{}`",
                        prev_rec.name
                    )));
                }
            }
            records.push(BaseTensorRecord {
                name,
                dtype,
                shape,
                byte_len,
                digest,
            });
        }
        if rc != p5.len() {
            return Err(err("trailing bytes inside records payload".into()));
        }

        let computed = compute_records_merkle_root(&records);
        if computed != base_root {
            return Err(err(format!(
                "Merkle root mismatch: stored {}, recomputed {}",
                hex_lower(&base_root),
                hex_lower(&computed)
            )));
        }

        Ok(Self {
            format_version,
            adapter_id,
            digest_alg,
            base_root,
            records,
        })
    }
}

fn read_len_prefixed_str(buf: &[u8], cursor: &mut usize, max_len: usize) -> Result<String, String> {
    if buf.len().saturating_sub(*cursor) < 4 {
        return Err("truncated string length".into());
    }
    let len = u32::from_be_bytes(buf[*cursor..*cursor + 4].try_into().unwrap()) as usize;
    *cursor += 4;
    if len == 0 || len > max_len {
        return Err(format!("string length {len} out of bounds (1..={max_len})"));
    }
    if buf.len().saturating_sub(*cursor) < len {
        return Err("truncated string bytes".into());
    }
    let s = std::str::from_utf8(&buf[*cursor..*cursor + len])
        .map_err(|e| format!("invalid utf8: {e}"))?
        .to_string();
    *cursor += len;
    Ok(s)
}

/// Path to `store/bases/<base_root_hex>/table.bin`.
pub fn base_table_path(store_dir: &Path, base_root: &[u8; 32]) -> PathBuf {
    store_dir
        .join("bases")
        .join(hex_lower(base_root))
        .join("table.bin")
}

/// Admit a base checkpoint into `store/bases/<base_root>/table.bin` (read-only).
///
/// When `recheck` is `true`, verifies that the stored `table.bin` exists and matches the
/// freshly re-hashed base directory record-for-record.
pub fn admit_base(
    base_dir: &Path,
    adapter_id: &str,
    store_dir: &Path,
    recheck: bool,
) -> Result<AdmitReport, AdmitError> {
    let (table, shard_count) = compute_table_from_dir(base_dir, adapter_id)?;
    let root_hex = hex_lower(&table.base_root);
    let target = base_table_path(store_dir, &table.base_root);

    if recheck {
        if !target.exists() {
            return Err(AdmitError::BaseNotAdmitted {
                base_root: root_hex,
                store: store_dir.display().to_string(),
            });
        }
        let stored = load_admitted_table(store_dir, &table.base_root)?;
        if stored != table {
            return Err(AdmitError::RecheckMismatch {
                base_root: root_hex,
                reason: "stored table.bin differs from freshly hashed base checkpoint".into(),
            });
        }
    } else if target.exists() {
        let stored = load_admitted_table(store_dir, &table.base_root)?;
        if stored != table {
            return Err(AdmitError::RecheckMismatch {
                base_root: root_hex,
                reason: "existing admitted table.bin differs from computed base table".into(),
            });
        }
    } else {
        let parent = target.parent().expect("table.bin has parent dir");
        fs::create_dir_all(parent)?;
        let encoded = table.encode();
        let nonce = hex_lower(&random_bytes_32()[..8]);
        let tmp_path = parent.join(format!(".table.bin.tmp.{nonce}"));

        let write_res = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)?;
            f.write_all(&encoded)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(AdmitError::Io(e));
        }

        // Make table.bin read-only before atomic rename into place
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444))?;
        }
        #[cfg(not(unix))]
        {
            let mut perms = fs::metadata(&tmp_path)?.permissions();
            perms.set_readonly(true);
            fs::set_permissions(&tmp_path, perms)?;
        }

        if let Err(e) = fs::rename(&tmp_path, &target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(AdmitError::Io(e));
        }
        if let Ok(dir_f) = File::open(parent) {
            let _ = dir_f.sync_all();
        }
    }

    Ok(AdmitReport {
        base_root: root_hex,
        adapter_id: table.adapter_id.clone(),
        shard_count,
        tensor_count: table.records.len(),
        total_tensor_bytes: table.total_tensor_bytes(),
        table_path: target.display().to_string(),
        rechecked: recheck,
    })
}

/// Load and Merkle-verify `store/bases/<base_root>/table.bin`.
///
/// Refuses with [`AdmitError::BaseNotAdmitted`] if missing (never triggers a silent rehash!).
pub fn load_admitted_table(
    store_dir: &Path,
    expected_base_root: &[u8; 32],
) -> Result<BaseTable, AdmitError> {
    let target = base_table_path(store_dir, expected_base_root);
    if !target.exists() {
        return Err(AdmitError::BaseNotAdmitted {
            base_root: hex_lower(expected_base_root),
            store: store_dir.display().to_string(),
        });
    }
    let bytes = fs::read(&target)?;
    let label = target.display().to_string();
    let table = BaseTable::decode_and_verify(&bytes, &label)?;
    if &table.base_root != expected_base_root {
        return Err(AdmitError::CorruptTable {
            path: label,
            reason: format!(
                "table base_root {} != requested {}",
                hex_lower(&table.base_root),
                hex_lower(expected_base_root)
            ),
        });
    }
    Ok(table)
}

/// List all admitted `base_root` hex IDs currently stored under `<store>/bases/`.
pub fn list_admitted_bases(store_dir: &Path) -> Result<Vec<String>, AdmitError> {
    let bases_dir = store_dir.join("bases");
    if !bases_dir.exists() {
        return Ok(Vec::new());
    }
    let mut roots = Vec::new();
    for entry in fs::read_dir(&bases_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && let Some(name) = entry.file_name().to_str()
            && decode_hex_32(name).is_ok()
            && entry.path().join("table.bin").is_file()
        {
            roots.push(name.to_string());
        }
    }
    roots.sort();
    Ok(roots)
}

/// Load an admitted base table either by explicit `--base-root` or by auto-selecting the sole
/// admitted base in `store_dir`. Never silently rehashes!
pub fn resolve_admitted_table(
    store_dir: &Path,
    explicit_base_root: Option<[u8; 32]>,
) -> Result<BaseTable, AdmitError> {
    if let Some(root) = explicit_base_root {
        return load_admitted_table(store_dir, &root);
    }
    let roots = list_admitted_bases(store_dir)?;
    match roots.as_slice() {
        [] => Err(AdmitError::NoAdmittedBases {
            store: store_dir.display().to_string(),
        }),
        [only] => {
            let root = decode_hex_32(only)?;
            load_admitted_table(store_dir, &root)
        }
        _ => Err(AdmitError::AmbiguousAdmittedBase {
            store: store_dir.display().to_string(),
        }),
    }
}
