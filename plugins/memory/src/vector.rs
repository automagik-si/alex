//! Read-only `memmap2` vector index seam (`AXMK` v1) for StemKey-256 embeddings.
//!
//! Binary layout (all integers little-endian, rows 64-byte aligned):
//! - Header (64 bytes):
//!   - `0..4`:   magic `"AXMK"`
//!   - `4..6`:   version `u16` (`1`)
//!   - `6..7`:   dtype `u8` (`0 = f16`, `1 = i8`, `2 = bit`)
//!   - `7..8`:   reserved `u8` (`0`)
//!   - `8..10`:  dim `u16`
//!   - `10..12`: reserved `u16` (`0`)
//!   - `12..16`: count `u32`
//!   - `16..48`: `model_digest: [u8; 32]`
//!   - `48..56`: `id_table_offset: u64` (`64 + count * row_stride`)
//!   - `56..64`: reserved `[u8; 8]` (`[0; 8]`)
//! - Rows (starting at offset `64`, each row padded to 64-byte alignment):
//!   - `count * row_stride` bytes
//! - ID Table (starting at `id_table_offset`):
//!   - `(count + 1)` little-endian `u32` byte offsets into the UTF-8 string pool
//!   - concatenated UTF-8 card docid bytes

use crate::store::atomic_write;
use anyhow::{Context, Result, bail};
use memmap2::Mmap;
use std::fs::File;
use std::path::Path;

pub const AXMK_MAGIC: [u8; 4] = *b"AXMK";
pub const AXMK_VERSION: u16 = 1;
pub const AXMK_HEADER_BYTES: usize = 64;
pub const AXMK_ROW_ALIGN: usize = 64;

pub const DTYPE_F16: u8 = 0;
pub const DTYPE_I8: u8 = 1;
pub const DTYPE_BIT: u8 = 2;

pub trait VectorIndex {
    fn dim(&self) -> usize;
    fn search(&self, q: &[f32], k: usize) -> Vec<(u32 /*row*/, f32)>;
}

/// No-op placeholder index when no embedding file is mounted.
#[derive(Debug, Clone, Copy)]
pub struct NullIndex {
    dim: usize,
}

impl NullIndex {
    pub fn new(dim: usize) -> Self {
        Self { dim }
    }
}

impl Default for NullIndex {
    fn default() -> Self {
        Self { dim: 256 }
    }
}

impl VectorIndex for NullIndex {
    fn dim(&self) -> usize {
        self.dim
    }

    fn search(&self, _q: &[f32], _k: usize) -> Vec<(u32, f32)> {
        Vec::new()
    }
}

#[derive(Debug)]
enum Backing {
    Owned(Box<[u8]>),
    Mapped(Mmap),
}

impl AsRef<[u8]> for Backing {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Owned(buf) => buf,
            Self::Mapped(mmap) => mmap,
        }
    }
}

/// Read-only brute-force IEEE-754 `f16` (`dtype = 0`) reference index.
///
/// [`BruteF16::open`] safely reads an owned immutable snapshot (zero `unsafe`, immune to
/// concurrent file modification). Callers that strictly guarantee the mapped file will never
/// be modified or truncated in place may use [`BruteF16::open_mmap`] for zero-copy `memmap2`.
#[derive(Debug)]
pub struct BruteF16 {
    backing: Backing,
    dim: usize,
    count: u32,
    row_stride: usize,
    model_digest: [u8; 32],
    id_table_offset: usize,
}

impl BruteF16 {
    /// Safely open an `AXMK` v1 `f16` index into an owned immutable snapshot.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading AXMK index: {}", path.display()))?;
        Self::from_backing(Backing::Owned(bytes.into_boxed_slice()))
    }

    /// Open an `AXMK` v1 `f16` index zero-copy via `memmap2::Mmap`.
    ///
    /// # Safety
    /// The caller must guarantee that the underlying file is not modified or truncated
    /// in place by any handle or external process for the entire lifetime of the returned
    /// [`BruteF16`] (atomic replace-by-rename to a new inode is safe; in-place writes are UB).
    pub unsafe fn open_mmap(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = File::open(path)
            .with_context(|| format!("opening AXMK index read-only: {}", path.display()))?;
        // SAFETY: Caller upholds the immutability invariant documented on `open_mmap`.
        let mmap = unsafe {
            Mmap::map(&file)
                .with_context(|| format!("memory-mapping AXMK index {}", path.display()))?
        };
        Self::from_backing(Backing::Mapped(mmap))
    }

    fn from_backing(backing: Backing) -> Result<Self> {
        let buf: &[u8] = backing.as_ref();
        if buf.len() < AXMK_HEADER_BYTES {
            bail!(
                "AXMK file too small: {} bytes (minimum header is {AXMK_HEADER_BYTES})",
                buf.len()
            );
        }
        if buf[0..4] != AXMK_MAGIC {
            bail!("invalid AXMK magic bytes");
        }
        let ver = u16::from_le_bytes([buf[4], buf[5]]);
        if ver != AXMK_VERSION {
            bail!("unsupported AXMK version {ver} (expected {AXMK_VERSION})");
        }
        let dtype = buf[6];
        if dtype != DTYPE_F16 {
            bail!("BruteF16 requires dtype={DTYPE_F16} (f16), found dtype={dtype}");
        }
        let dim = usize::from(u16::from_le_bytes([buf[8], buf[9]]));
        if dim == 0 {
            bail!("AXMK index dim must be > 0");
        }
        let count = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let mut model_digest = [0u8; 32];
        model_digest.copy_from_slice(&buf[16..48]);
        let id_table_offset_u64 = u64::from_le_bytes([
            buf[48], buf[49], buf[50], buf[51], buf[52], buf[53], buf[54], buf[55],
        ]);
        let id_table_offset = usize::try_from(id_table_offset_u64)
            .context("AXMK id_table_offset exceeds addressable usize")?;

        let row_stride = align_up(dim * 2, AXMK_ROW_ALIGN);
        let rows_bytes = (count as usize)
            .checked_mul(row_stride)
            .context("AXMK rows byte length overflow")?;
        let min_id_offset = AXMK_HEADER_BYTES
            .checked_add(rows_bytes)
            .context("AXMK rows end overflow")?;
        if id_table_offset < min_id_offset || id_table_offset > buf.len() {
            bail!(
                "invalid AXMK id_table_offset {id_table_offset} (expected >= {min_id_offset}, file len {})",
                buf.len()
            );
        }

        // Validate ID offset table bounds & UTF-8 integrity up front (fail closed).
        let offsets_count = (count as usize)
            .checked_add(1)
            .context("AXMK offset table count overflow")?;
        let offsets_bytes = offsets_count
            .checked_mul(4)
            .context("AXMK offset table byte size overflow")?;
        let str_pool_start = id_table_offset
            .checked_add(offsets_bytes)
            .context("AXMK string pool start overflow")?;
        if str_pool_start > buf.len() {
            bail!("truncated AXMK id offset table");
        }
        let str_pool = &buf[str_pool_start..];
        let mut prev_off = 0usize;
        for i in 0..offsets_count {
            let p = id_table_offset + i * 4;
            let off = u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]) as usize;
            if i == 0 && off != 0 {
                bail!("AXMK id table first offset must be 0, got {off}");
            }
            if off < prev_off || off > str_pool.len() {
                bail!("invalid AXMK id table offset {off} at index {i}");
            }
            if i > 0 {
                std::str::from_utf8(&str_pool[prev_off..off])
                    .with_context(|| format!("non-UTF-8 card id at AXMK row {}", i - 1))?;
            }
            prev_off = off;
        }

        Ok(Self {
            backing,
            dim,
            count,
            row_stride,
            model_digest,
            id_table_offset,
        })
    }

    pub fn count(&self) -> u32 {
        self.count
    }

    pub fn model_digest(&self) -> &[u8; 32] {
        &self.model_digest
    }

    pub fn row_stride(&self) -> usize {
        self.row_stride
    }

    /// Zero-copy lookup of the card docid stored for `row`.
    pub fn card_id(&self, row: u32) -> Option<&str> {
        if row >= self.count {
            return None;
        }
        let buf: &[u8] = self.backing.as_ref();
        let idx = row as usize;
        let p0 = self.id_table_offset + idx * 4;
        let p1 = p0 + 4;
        let start = u32::from_le_bytes([buf[p0], buf[p0 + 1], buf[p0 + 2], buf[p0 + 3]]) as usize;
        let end = u32::from_le_bytes([buf[p1], buf[p1 + 1], buf[p1 + 2], buf[p1 + 3]]) as usize;
        let pool_start = self.id_table_offset + (self.count as usize + 1) * 4;
        std::str::from_utf8(&buf[pool_start + start..pool_start + end]).ok()
    }
}

impl VectorIndex for BruteF16 {
    fn dim(&self) -> usize {
        self.dim
    }

    fn search(&self, q: &[f32], k: usize) -> Vec<(u32, f32)> {
        if k == 0 || self.count == 0 || q.len() != self.dim {
            return Vec::new();
        }
        let q_norm_sq: f32 = q.iter().map(|&x| x * x).sum();
        if q_norm_sq <= 0.0 || !q_norm_sq.is_finite() {
            return Vec::new();
        }
        let q_norm = q_norm_sq.sqrt();
        let buf: &[u8] = self.backing.as_ref();

        let mut scored: Vec<(u32, f32)> = Vec::with_capacity(self.count as usize);
        for row in 0..self.count {
            let row_off = AXMK_HEADER_BYTES + (row as usize) * self.row_stride;
            let mut dot = 0.0f32;
            let mut v_norm_sq = 0.0f32;
            for (d, &qv) in q.iter().enumerate() {
                let p = row_off + d * 2;
                let bits = u16::from_le_bytes([buf[p], buf[p + 1]]);
                let v = f16_to_f32(bits);
                dot += qv * v;
                v_norm_sq += v * v;
            }
            let score = if v_norm_sq > 0.0 && v_norm_sq.is_finite() {
                dot / (q_norm * v_norm_sq.sqrt())
            } else {
                0.0
            };
            scored.push((
                row,
                if score.is_finite() {
                    score
                } else {
                    f32::NEG_INFINITY
                },
            ));
        }

        scored.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        scored.truncate(k);
        scored
    }
}

/// Atomically write an `AXMK` v1 `f16` index from `(card_id, &[f32])` rows.
pub fn write_axmk_f16(
    path: impl AsRef<Path>,
    dim: u16,
    model_digest: [u8; 32],
    rows: &[(&str, &[f32])],
) -> Result<()> {
    let dim_usize = usize::from(dim);
    if dim_usize == 0 {
        bail!("AXMK dim must be > 0");
    }
    let mut raw_f16 = Vec::with_capacity(rows.len() * dim_usize);
    let mut ids = Vec::with_capacity(rows.len());
    for (id, vec) in rows {
        if vec.len() != dim_usize {
            bail!(
                "vector for card `{id}` has length {}, expected dim {dim_usize}",
                vec.len()
            );
        }
        ids.push(*id);
        for &val in *vec {
            raw_f16.push(f32_to_f16(val));
        }
    }
    write_axmk_f16_raw(path, dim, model_digest, &ids, &raw_f16)
}

/// Atomically write an `AXMK` v1 `f16` index from pre-encoded IEEE-754 `u16` f16 words.
pub fn write_axmk_f16_raw(
    path: impl AsRef<Path>,
    dim: u16,
    model_digest: [u8; 32],
    card_ids: &[&str],
    f16_matrix: &[u16],
) -> Result<()> {
    let dim_usize = usize::from(dim);
    if dim_usize == 0 {
        bail!("AXMK dim must be > 0");
    }
    let count = u32::try_from(card_ids.len()).context("too many AXMK rows (> u32::MAX)")?;
    let expected_elems = card_ids
        .len()
        .checked_mul(dim_usize)
        .context("AXMK matrix size overflow")?;
    if f16_matrix.len() != expected_elems {
        bail!(
            "AXMK f16 matrix has {} elements, expected {} ({} rows x {} dim)",
            f16_matrix.len(),
            expected_elems,
            card_ids.len(),
            dim_usize
        );
    }

    let row_stride = align_up(dim_usize * 2, AXMK_ROW_ALIGN);
    let rows_bytes = card_ids
        .len()
        .checked_mul(row_stride)
        .context("AXMK rows bytes overflow")?;
    let id_table_offset = AXMK_HEADER_BYTES
        .checked_add(rows_bytes)
        .context("AXMK id_table_offset overflow")?;

    let mut str_pool = Vec::new();
    let mut offsets: Vec<u32> = Vec::with_capacity(card_ids.len() + 1);
    offsets.push(0);
    for id in card_ids {
        str_pool.extend_from_slice(id.as_bytes());
        offsets.push(u32::try_from(str_pool.len()).context("AXMK id string pool > 4 GiB")?);
    }

    let total_size = id_table_offset + offsets.len() * 4 + str_pool.len();
    let mut out = vec![0u8; total_size];

    // Header (64 bytes, LE)
    out[0..4].copy_from_slice(&AXMK_MAGIC);
    out[4..6].copy_from_slice(&AXMK_VERSION.to_le_bytes());
    out[6] = DTYPE_F16;
    out[7] = 0;
    out[8..10].copy_from_slice(&dim.to_le_bytes());
    out[10..12].copy_from_slice(&0u16.to_le_bytes());
    out[12..16].copy_from_slice(&count.to_le_bytes());
    out[16..48].copy_from_slice(&model_digest);
    out[48..56].copy_from_slice(&(id_table_offset as u64).to_le_bytes());

    // Rows (64-byte aligned stride)
    for r in 0..card_ids.len() {
        let dst_off = AXMK_HEADER_BYTES + r * row_stride;
        let src_start = r * dim_usize;
        for d in 0..dim_usize {
            let le = f16_matrix[src_start + d].to_le_bytes();
            out[dst_off + d * 2] = le[0];
            out[dst_off + d * 2 + 1] = le[1];
        }
    }

    // ID offset table + UTF-8 string pool
    let mut cursor = id_table_offset;
    for off in offsets {
        out[cursor..cursor + 4].copy_from_slice(&off.to_le_bytes());
        cursor += 4;
    }
    out[cursor..cursor + str_pool.len()].copy_from_slice(&str_pool);

    atomic_write(path.as_ref(), &out)
}

/// Parse a 64-character hex SHA-256 model digest into `[u8; 32]`.
pub fn parse_model_digest_hex(hex: &str) -> Result<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        bail!(
            "model digest must be 64 hex characters (32 bytes), got {} chars",
            trimmed.len()
        );
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("invalid hex byte at offset {}", i * 2))?;
    }
    Ok(out)
}

fn align_up(value: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    (value + (align - 1)) & !(align - 1)
}

/// Pure-Rust IEEE-754 binary16 (`f16`) -> `f32` conversion (zero external crate).
pub fn f16_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = u32::from((bits >> 10) & 0x1f);
    let mant = u32::from(bits & 0x03ff);

    let f32_bits = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            // Subnormal f16 -> normalize into f32.
            let mut m = mant;
            let mut e: i32 = -14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03ff;
            let f32_exp = ((e + 127) as u32) << 23;
            sign | f32_exp | (m << 13)
        }
    } else if exp == 0x1f {
        // Inf or NaN
        let f32_mant = if mant == 0 {
            0
        } else {
            (mant << 13) | 0x0040_0000
        };
        sign | 0x7f80_0000 | f32_mant
    } else {
        let f32_exp = (exp + 112) << 23;
        sign | f32_exp | (mant << 13)
    };

    f32::from_bits(f32_bits)
}

/// Pure-Rust IEEE-754 `f32` -> binary16 (`f16`) with round-to-nearest-even.
pub fn f32_to_f16(val: f32) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x007f_ffff;

    if exp == 0xff {
        // Inf / NaN
        return if mant == 0 {
            sign | 0x7c00
        } else {
            sign | 0x7e00 | ((mant >> 13) as u16)
        };
    }

    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7c00; // overflow to Inf
    }
    if unbiased < -24 {
        return sign; // underflow to signed zero
    }
    if unbiased < -14 {
        // Subnormal f16
        let full_mant = mant | 0x0080_0000;
        let shift = (-14 - unbiased) as u32 + 13;
        let rounded = round_shift_right(full_mant, shift);
        return sign | (rounded as u16);
    }

    // Normal f16
    let h_exp = ((unbiased + 15) as u32) << 10;
    let h_mant = round_shift_right(mant, 13);
    let combined = h_exp + h_mant;
    if combined >= 0x7c00 {
        sign | 0x7c00
    } else {
        sign | (combined as u16)
    }
}

fn round_shift_right(val: u32, shift: u32) -> u32 {
    if shift == 0 {
        return val;
    }
    let q = val >> shift;
    let half = 1u32 << (shift - 1);
    let rem = val & ((1u32 << shift) - 1);
    if rem > half || (rem == half && (q & 1) == 1) {
        q + 1
    } else {
        q
    }
}
