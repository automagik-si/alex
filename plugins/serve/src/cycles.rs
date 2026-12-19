//! Escape Velocity Track 2 — Self-Shedding Cycle Blobs, `alex.trace.v1` Lossless Capture,
//! Single-Allowlist [`SplitFirewall`], and [`lean_for_projection`].
//!
//! Directory layout under `$ALEX_DIR/runtime/`:
//! ```text
//! runtime/
//! ├── cycles/<cycle_id>/
//! │   ├── blobs/<aa>/<sha256>.zst   # Lossless zstd raw payloads (SHA-256 of uncompressed bytes)
//! │   ├── reports/                  # Distilled closeout reports & receipts
//! │   └── vectors/                  # Reserved for model-separated AXMK latents at seal
//! ├── retained/<aa>/<sha256>.zst    # Hardlinked blobs kept alive across cycle shedding
//! └── trash/.shed-<cycle_id>        # Atomic rename-then-sweep recovery staging
//! ```
//!
//! Lifecycle: `Open -> Sealing -> Sealed -> Harvested -> Shed`.

use std::fmt;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use alex_protocol::utc_ms;
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::state_db::{CycleRow, EpisodeRow, EpisodeStepRow, StateDb};

pub const TRACE_SCHEMA_V1: &str = "alex.trace.v1";
/// Default inline payload threshold (4 KiB): payloads `<= 4 KiB` may be represented inline
/// when callers opt into [`CycleStore::put_blob_or_inline`]; larger payloads are always stored
/// as content-addressed zstd blobs.
pub const INLINE_BLOB_THRESHOLD_BYTES: usize = 4 * 1024;
/// Default zstd compression level (fast, high ratio for text/JSON/tool outputs).
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

/// Explicit self-shedding cycle lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CycleState {
    Open,
    Sealing,
    Sealed,
    Harvested,
    Shed,
}

impl CycleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Sealing => "sealing",
            Self::Sealed => "sealed",
            Self::Harvested => "harvested",
            Self::Shed => "shed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "open" => Ok(Self::Open),
            "sealing" => Ok(Self::Sealing),
            "sealed" => Ok(Self::Sealed),
            "harvested" => Ok(Self::Harvested),
            "shed" => Ok(Self::Shed),
            other => bail!("unknown cycle state `{other}`"),
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Open, Self::Sealing)
                | (Self::Sealing, Self::Sealed)
                | (Self::Sealed, Self::Harvested)
                | (Self::Harvested, Self::Shed)
        )
    }
}

impl fmt::Display for CycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Receipt recorded when a sealed cycle has been distilled/harvested and is eligible for shedding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestReceipt {
    pub schema: String,
    pub cycle_id: String,
    pub harvested_at_ms: i64,
    pub distilled_insights: usize,
    pub exported_episodes: usize,
    pub retained_blobs: usize,
    pub export_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

impl HarvestReceipt {
    pub fn validate(&self, expected_cycle_id: &str) -> Result<()> {
        if self.cycle_id != expected_cycle_id {
            bail!(
                "harvest receipt cycle_id `{}` does not match `{expected_cycle_id}`",
                self.cycle_id
            );
        }
        if self.harvested_at_ms <= 0 {
            bail!("harvest receipt missing valid harvested_at_ms");
        }
        if self.export_status.trim().is_empty() {
            bail!("harvest receipt missing export_status");
        }
        Ok(())
    }
}

/// Metadata returned when writing a content-addressed zstd blob into a cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobDescriptor {
    /// 64-char lowercase hex SHA-256 of the **uncompressed** bytes.
    pub sha256: String,
    pub raw_bytes_len: usize,
    pub compressed_bytes_len: usize,
    pub rel_path: String,
}

impl BlobDescriptor {
    /// Canonical `state.db` blob reference string (`sha256:<64hex>`).
    pub fn blob_ref(&self) -> String {
        format!("sha256:{}", self.sha256)
    }
}

/// Reference to either an inline small payload (`<= 4 KiB`) or an external cycle zstd blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "storage", rename_all = "snake_case")]
pub enum BlobRef {
    Inline {
        sha256: String,
        raw_bytes_len: usize,
        data_b64: String,
    },
    Blob {
        sha256: String,
        raw_bytes_len: usize,
        compressed_bytes_len: usize,
    },
}

impl BlobRef {
    pub fn sha256(&self) -> &str {
        match self {
            Self::Inline { sha256, .. } | Self::Blob { sha256, .. } => sha256,
        }
    }

    pub fn raw_bytes_len(&self) -> usize {
        match self {
            Self::Inline { raw_bytes_len, .. } | Self::Blob { raw_bytes_len, .. } => *raw_bytes_len,
        }
    }

    /// Compact string suitable for `episode_steps.*_blob` columns (`<= 4 KiB`).
    pub fn to_column_ref(&self) -> String {
        format!("sha256:{}", self.sha256())
    }
}

/// Report from `sweep_trash_on_boot()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashSweepReport {
    pub removed_entries: Vec<String>,
    pub marked_shed_cycles: Vec<String>,
    pub freed_bytes: u64,
}

/// Provenance tag for `alex.trace.v1` episodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceProvenance {
    User,
    Trainer,
    Benchmark,
    #[serde(rename = "self")]
    SelfWork,
}

impl TraceProvenance {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Trainer => "trainer",
            Self::Benchmark => "benchmark",
            Self::SelfWork => "self",
        }
    }
}

/// Input to start recording an `alex.trace.v1` episode.
#[derive(Debug, Clone)]
pub struct TraceEpisodeStart {
    pub id: Option<String>,
    pub cycle_id: String,
    pub task_id: Option<String>,
    pub parent_episode_id: Option<String>,
    pub session_id: Option<String>,
    pub harness_commit_before: Option<String>,
    pub binary_sha256: Option<String>,
    pub model: Option<String>,
    pub checkpoint_gen_id: Option<String>,
    pub sampling_json: Option<String>,
    pub system_prompt_sha256: Option<String>,
    pub tools_sha256: Option<String>,
    pub attempt_id: Option<String>,
    pub seed: Option<i64>,
    pub split: String,
    pub provenance: TraceProvenance,
}

/// Lossless step payload captured into content-addressed cycle blobs + `episode_steps` row.
#[derive(Debug, Clone)]
pub struct TraceStepInput {
    pub id: Option<String>,
    pub episode_id: String,
    pub seq: i64,
    pub obs_before_raw: Option<Vec<u8>>,
    pub action_json: Option<String>,
    pub tool_result_raw: Option<Vec<u8>>,
    pub obs_after_raw: Option<Vec<u8>>,
    pub media_hashes: Vec<String>,
    pub latent_model_digest: Option<String>,
    pub axmk_row_id: Option<i64>,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub tokens_cached: i64,
    pub duration_ms: i64,
}

/// Single default-deny Split Allowlist for agent/MCP trace access.
///
/// ONLY `train` and `dev*` are readable by agents or MCP inspection tools.
/// Everything else (`holdout`, `heldout`, `promotion`, `probe`, `test`, `eval`, unknown, empty,
/// uppercase, traversal, etc.) is denied fail-closed.
pub struct SplitFirewall;

impl SplitFirewall {
    /// Returns `true` ONLY for `train` and `dev*` (lowercase ASCII `[a-z0-9._-]`).
    pub fn is_agent_readable(split: &str) -> bool {
        if split == "train" {
            return true;
        }
        if let Some(rest) = split.strip_prefix("dev") {
            return rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'));
        }
        false
    }

    /// Fail-closed check rejecting any split outside `train` / `dev*`.
    pub fn assert_agent_readable(split: &str) -> Result<()> {
        if Self::is_agent_readable(split) {
            Ok(())
        } else {
            bail!(
                "split firewall denied access to split `{split}` (only `train` and `dev*` are agent-readable)"
            );
        }
    }
}

/// Bounded projection returned by [`lean_for_projection`] for UI and canonical session previews
/// while raw payloads remain byte-identical inside `runtime/cycles/<id>/blobs/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanProjection {
    pub preview: String,
    pub truncated: bool,
    pub original_bytes: usize,
    pub preview_bytes: usize,
    pub sha256: String,
}

/// Pure helper that projects arbitrary raw payload bytes into a bounded, UTF-8-safe preview
/// without ever mutating or truncating the lossless archive blob.
pub fn lean_for_projection(raw_bytes: &[u8], max_bytes: usize) -> LeanProjection {
    let sha256 = sha256_hex(raw_bytes);
    let original_bytes = raw_bytes.len();
    let text = String::from_utf8_lossy(raw_bytes);

    if text.len() <= max_bytes {
        let preview = text.into_owned();
        let preview_bytes = preview.len();
        return LeanProjection {
            preview,
            truncated: false,
            original_bytes,
            preview_bytes,
            sha256,
        };
    }

    // Slice strictly on a valid UTF-8 char boundary <= max_bytes.
    let mut cut = max_bytes.min(text.len());
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let preview = text[..cut].to_string();
    let preview_bytes = preview.len();
    LeanProjection {
        preview,
        truncated: true,
        original_bytes,
        preview_bytes,
        sha256,
    }
}

/// Manager for `$ALEX_DIR/runtime/{cycles,retained,trash}` backed by [`StateDb`].
#[derive(Clone, Debug)]
pub struct CycleStore {
    runtime_dir: PathBuf,
    db: StateDb,
}

impl CycleStore {
    pub fn new(alex_dir: &Path, db: StateDb) -> Result<Self> {
        let runtime_dir = alex_dir.join("runtime");
        fs::create_dir_all(runtime_dir.join("cycles"))?;
        fs::create_dir_all(runtime_dir.join("retained"))?;
        fs::create_dir_all(runtime_dir.join("trash"))?;
        Ok(Self { runtime_dir, db })
    }

    pub fn cycles_dir(&self) -> PathBuf {
        self.runtime_dir.join("cycles")
    }

    pub fn retained_dir(&self) -> PathBuf {
        self.runtime_dir.join("retained")
    }

    pub fn trash_dir(&self) -> PathBuf {
        self.runtime_dir.join("trash")
    }

    pub fn cycle_dir(&self, cycle_id: &str) -> Result<PathBuf> {
        validate_cycle_id(cycle_id)?;
        Ok(self.cycles_dir().join(cycle_id))
    }

    /// Open a new cycle (`Open` state) with configurable cadence (e.g. `"24h"`, `"7d"`, `"manual"`).
    pub fn open_cycle(&self, cadence: &str, custom_id: Option<&str>) -> Result<CycleRow> {
        if cadence.trim().is_empty() {
            bail!("cycle cadence must not be empty");
        }
        let now_ms = utc_ms() as i64;
        let id = match custom_id {
            Some(cid) => {
                validate_cycle_id(cid)?;
                cid.to_string()
            }
            None => format!("cyc-{now_ms:013}-{}", &Uuid::new_v4().simple().to_string()[..8]),
        };

        let cdir = self.cycle_dir(&id)?;
        fs::create_dir_all(cdir.join("blobs"))?;
        fs::create_dir_all(cdir.join("reports"))?;
        fs::create_dir_all(cdir.join("vectors"))?;

        let row = CycleRow {
            id,
            state: CycleState::Open.as_str().to_string(),
            cadence: cadence.trim().to_string(),
            opened_at_ms: now_ms,
            sealed_at_ms: None,
            harvested_at_ms: None,
            receipt_json: None,
        };
        self.db.insert_cycle(&row)?;
        Ok(row)
    }

    /// Transition `Open -> Sealing`.
    pub fn begin_seal(&self, cycle_id: &str) -> Result<CycleRow> {
        let mut row = self.require_cycle(cycle_id)?;
        self.assert_transition(&row, CycleState::Sealing)?;
        row.state = CycleState::Sealing.as_str().to_string();
        self.db.update_cycle(&row)?;
        Ok(row)
    }

    /// Transition `Sealing -> Sealed`.
    pub fn mark_sealed(&self, cycle_id: &str) -> Result<CycleRow> {
        let mut row = self.require_cycle(cycle_id)?;
        self.assert_transition(&row, CycleState::Sealed)?;
        row.state = CycleState::Sealed.as_str().to_string();
        row.sealed_at_ms = Some(utc_ms() as i64);
        self.db.update_cycle(&row)?;
        Ok(row)
    }

    /// Transition `Sealed -> Harvested` and persist the validated [`HarvestReceipt`].
    pub fn mark_harvested(&self, cycle_id: &str, receipt: &HarvestReceipt) -> Result<CycleRow> {
        receipt.validate(cycle_id)?;
        let mut row = self.require_cycle(cycle_id)?;
        self.assert_transition(&row, CycleState::Harvested)?;
        let receipt_json = serde_json::to_string(receipt)?;
        row.state = CycleState::Harvested.as_str().to_string();
        row.harvested_at_ms = Some(receipt.harvested_at_ms);
        row.receipt_json = Some(receipt_json);
        self.db.update_cycle(&row)?;
        Ok(row)
    }

    /// Store raw bytes as a lossless content-addressed zstd blob under
    /// `runtime/cycles/<cycle_id>/blobs/<aa>/<sha256>.zst` using atomic temp -> fsync -> rename.
    pub fn put_blob(&self, cycle_id: &str, raw_bytes: &[u8]) -> Result<BlobDescriptor> {
        let row = self.require_cycle(cycle_id)?;
        let state = CycleState::parse(&row.state)?;
        if !matches!(state, CycleState::Open | CycleState::Sealing) {
            bail!("cannot write blob to cycle `{cycle_id}` in state `{state}`");
        }

        let digest = sha256_hex(raw_bytes);
        let shard = &digest[..2];
        let blobs_shard_dir = self.cycle_dir(cycle_id)?.join("blobs").join(shard);
        fs::create_dir_all(&blobs_shard_dir)?;

        let final_path = blobs_shard_dir.join(format!("{digest}.zst"));
        let rel_path = format!("cycles/{cycle_id}/blobs/{shard}/{digest}.zst");

        if final_path.is_file() {
            let compressed_bytes_len = fs::metadata(&final_path)?.len() as usize;
            return Ok(BlobDescriptor {
                sha256: digest,
                raw_bytes_len: raw_bytes.len(),
                compressed_bytes_len,
                rel_path,
            });
        }

        let compressed = zstd::bulk::compress(raw_bytes, DEFAULT_ZSTD_LEVEL)
            .context("zstd compression failed")?;
        let compressed_bytes_len = compressed.len();

        atomic_write_file(&blobs_shard_dir, &final_path, &compressed)?;

        Ok(BlobDescriptor {
            sha256: digest,
            raw_bytes_len: raw_bytes.len(),
            compressed_bytes_len,
            rel_path,
        })
    }

    /// Store small payloads (`<= 4 KiB`) inline or larger payloads as a content-addressed zstd blob.
    pub fn put_blob_or_inline(&self, cycle_id: &str, raw_bytes: &[u8]) -> Result<BlobRef> {
        if raw_bytes.len() <= INLINE_BLOB_THRESHOLD_BYTES {
            let sha256 = sha256_hex(raw_bytes);
            let data_b64 = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
            return Ok(BlobRef::Inline {
                sha256,
                raw_bytes_len: raw_bytes.len(),
                data_b64,
            });
        }
        let desc = self.put_blob(cycle_id, raw_bytes)?;
        Ok(BlobRef::Blob {
            sha256: desc.sha256,
            raw_bytes_len: desc.raw_bytes_len,
            compressed_bytes_len: desc.compressed_bytes_len,
        })
    }

    /// Read and integrity-verify a blob by SHA-256 digest (accepting optional `sha256:` prefix).
    /// Looks in `cycles/<cycle_id>/blobs/` when `cycle_id` is given, then falls back to
    /// `runtime/retained/` so blobs retained for the live Eternal Session remain readable even
    /// after their originating cycle has been shed.
    pub fn read_blob(&self, cycle_id: Option<&str>, digest_or_ref: &str) -> Result<Vec<u8>> {
        let digest = normalize_sha256(digest_or_ref)?;
        let shard = &digest[..2];
        let filename = format!("{digest}.zst");

        let mut candidates = Vec::new();
        if let Some(cid) = cycle_id {
            candidates.push(self.cycle_dir(cid)?.join("blobs").join(shard).join(&filename));
        }
        candidates.push(self.retained_dir().join(shard).join(&filename));

        let path = candidates
            .into_iter()
            .find(|p| p.is_file())
            .ok_or_else(|| anyhow::anyhow!("blob `{digest}` not found in cycle or retained store"))?;

        let compressed = fs::read(&path)
            .with_context(|| format!("failed to read blob file {}", path.display()))?;
        let raw = zstd::stream::decode_all(compressed.as_slice())
            .with_context(|| format!("zstd decompression failed for {}", path.display()))?;
        let actual = sha256_hex(&raw);
        if actual != digest {
            bail!(
                "blob integrity mismatch for `{}`: expected {digest}, got {actual}",
                path.display()
            );
        }
        Ok(raw)
    }

    /// Retain a blob from `runtime/cycles/<cycle_id>/blobs/<aa>/<sha256>.zst` into
    /// `runtime/retained/<aa>/<sha256>.zst` via hardlink (with atomic copy fallback on EXDEV).
    ///
    /// Guarantees that shedding `<cycle_id>` NEVER breaks blobs referenced by the live session.
    pub fn retain_blob(&self, cycle_id: &str, digest_or_ref: &str) -> Result<PathBuf> {
        let digest = normalize_sha256(digest_or_ref)?;
        let shard = &digest[..2];
        let filename = format!("{digest}.zst");
        let src = self.cycle_dir(cycle_id)?.join("blobs").join(shard).join(&filename);
        if !src.is_file() {
            bail!(
                "cannot retain missing blob `{digest}` from cycle `{cycle_id}` ({})",
                src.display()
            );
        }

        let dst_dir = self.retained_dir().join(shard);
        fs::create_dir_all(&dst_dir)?;
        let dst = dst_dir.join(&filename);
        if dst.is_file() {
            return Ok(dst);
        }

        match fs::hard_link(&src, &dst) {
            Ok(()) => {
                sync_dir(&dst_dir);
                Ok(dst)
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(dst),
            Err(_) => {
                // Cross-device link (EXDEV) or filesystem without hardlinks: atomic copy fallback.
                let bytes = fs::read(&src)?;
                atomic_write_file(&dst_dir, &dst, &bytes)?;
                Ok(dst)
            }
        }
    }

    /// Shed a `Harvested` cycle folder atomically:
    /// 1. Verifies `Harvested` state + valid [`HarvestReceipt`] in `state.db`.
    /// 2. Atomically renames `runtime/cycles/<cycle_id>` into `runtime/trash/.shed-<cycle_id>`.
    /// 3. Recursively removes the trash directory idempotently.
    /// 4. Marks the cycle `Shed` in `state.db`.
    pub fn shed_cycle(&self, cycle_id: &str) -> Result<CycleRow> {
        let mut row = self.require_cycle(cycle_id)?;
        let state = CycleState::parse(&row.state)?;
        if state == CycleState::Shed {
            // Idempotent: ensure any leftover trash dir is cleaned up.
            let trash_target = self.trash_dir().join(format!(".shed-{cycle_id}"));
            if trash_target.exists() {
                fs::remove_dir_all(&trash_target)?;
            }
            return Ok(row);
        }
        if state != CycleState::Harvested {
            bail!(
                "refusing to shed cycle `{cycle_id}` in state `{state}` (must be `harvested` with a valid receipt)"
            );
        }

        let receipt_str = row.receipt_json.as_deref().ok_or_else(|| {
            anyhow::anyhow!("refusing to shed cycle `{cycle_id}`: missing harvest receipt")
        })?;
        let receipt: HarvestReceipt = serde_json::from_str(receipt_str)
            .with_context(|| format!("invalid harvest receipt JSON for cycle `{cycle_id}`"))?;
        receipt.validate(cycle_id)?;

        let src = self.cycle_dir(cycle_id)?;
        let trash_target = self.trash_dir().join(format!(".shed-{cycle_id}"));

        if src.exists() {
            if trash_target.exists() {
                fs::remove_dir_all(&trash_target)?;
            }
            fs::rename(&src, &trash_target).with_context(|| {
                format!(
                    "failed atomic rename {} -> {}",
                    src.display(),
                    trash_target.display()
                )
            })?;
        }

        if trash_target.exists() {
            fs::remove_dir_all(&trash_target).with_context(|| {
                format!("failed to remove shed trash dir {}", trash_target.display())
            })?;
        }

        row.state = CycleState::Shed.as_str().to_string();
        self.db.update_cycle(&row)?;
        Ok(row)
    }

    /// Recover from crashes that occurred between atomic rename into `runtime/trash/` and
    /// recursive directory deletion.
    pub fn sweep_trash_on_boot(&self) -> Result<TrashSweepReport> {
        let trash = self.trash_dir();
        fs::create_dir_all(&trash)?;
        let mut removed_entries = Vec::new();
        let mut marked_shed_cycles = Vec::new();
        let mut freed_bytes = 0u64;

        for entry in fs::read_dir(&trash)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            freed_bytes = freed_bytes.saturating_add(dir_size_bytes(&path));

            if path.is_dir() {
                fs::remove_dir_all(&path)
                    .with_context(|| format!("failed to sweep trash dir {}", path.display()))?;
            } else {
                fs::remove_file(&path)
                    .with_context(|| format!("failed to sweep trash file {}", path.display()))?;
            }
            removed_entries.push(name.clone());

            if let Some(cycle_id) = name.strip_prefix(".shed-")
                && let Some(mut row) = self.db.get_cycle(cycle_id)?
                && row.state == CycleState::Harvested.as_str()
            {
                row.state = CycleState::Shed.as_str().to_string();
                self.db.update_cycle(&row)?;
                marked_shed_cycles.push(cycle_id.to_string());
            }
        }

        Ok(TrashSweepReport {
            removed_entries,
            marked_shed_cycles,
            freed_bytes,
        })
    }

    // ── alex.trace.v1 capture & firewall-protected agent queries ─────────────

    pub fn start_episode(&self, req: TraceEpisodeStart) -> Result<EpisodeRow> {
        let _ = self.require_cycle(&req.cycle_id)?;
        let id = req
            .id
            .unwrap_or_else(|| format!("ep-{}", Uuid::new_v4().simple()));
        let row = EpisodeRow {
            id,
            cycle_id: req.cycle_id,
            task_id: req.task_id,
            parent_episode_id: req.parent_episode_id,
            session_id: req.session_id,
            harness_commit_before: req.harness_commit_before,
            harness_commit_after: None,
            binary_sha256: req.binary_sha256,
            model: req.model,
            checkpoint_gen_id: req.checkpoint_gen_id,
            sampling_json: req.sampling_json,
            system_prompt_sha256: req.system_prompt_sha256,
            tools_sha256: req.tools_sha256,
            attempt_id: req.attempt_id,
            seed: req.seed,
            split: req.split,
            provenance: req.provenance.as_str().to_string(),
            status: "running".to_string(),
            created_at_ms: utc_ms() as i64,
        };
        self.db.insert_episode(&row)?;
        Ok(row)
    }

    /// Capture one lossless `alex.trace.v1` step: writes raw observation & tool result bytes to
    /// content-addressed cycle zstd blobs and stores only compact `sha256:<hex>` refs in `state.db`.
    pub fn record_step(&self, cycle_id: &str, req: TraceStepInput) -> Result<EpisodeStepRow> {
        let obs_before_blob = match req.obs_before_raw.as_deref() {
            Some(bytes) => Some(self.put_blob(cycle_id, bytes)?.blob_ref()),
            None => None,
        };
        let tool_result_blob = match req.tool_result_raw.as_deref() {
            Some(bytes) => Some(self.put_blob(cycle_id, bytes)?.blob_ref()),
            None => None,
        };
        let obs_after_blob = match req.obs_after_raw.as_deref() {
            Some(bytes) => Some(self.put_blob(cycle_id, bytes)?.blob_ref()),
            None => None,
        };
        let media_hashes_json = if req.media_hashes.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&req.media_hashes)?)
        };

        let row = EpisodeStepRow {
            id: req
                .id
                .unwrap_or_else(|| format!("step-{}", Uuid::new_v4().simple())),
            episode_id: req.episode_id,
            seq: req.seq,
            obs_before_blob,
            action_json: req.action_json,
            tool_result_blob,
            obs_after_blob,
            media_hashes_json,
            latent_model_digest: req.latent_model_digest,
            axmk_row_id: req.axmk_row_id,
            tokens_in: req.tokens_in,
            tokens_out: req.tokens_out,
            tokens_cached: req.tokens_cached,
            duration_ms: req.duration_ms,
            created_at_ms: utc_ms() as i64,
        };
        self.db.insert_episode_step(&row)?;
        Ok(row)
    }

    pub fn finish_episode(
        &self,
        episode_id: &str,
        status: &str,
        harness_commit_after: Option<&str>,
    ) -> Result<()> {
        if !self
            .db
            .update_episode_status(episode_id, status, harness_commit_after)?
        {
            bail!("episode `{episode_id}` not found");
        }
        Ok(())
    }

    /// Agent/MCP-safe episode query strictly gated by [`SplitFirewall`].
    ///
    /// - If `split_filter` is `Some(s)`, fails closed if `s` is not in `train` / `dev*`.
    /// - Regardless of filter, strips every episode whose split is not allowed by [`SplitFirewall`].
    pub fn query_episodes_for_agent(
        &self,
        cycle_id: Option<&str>,
        split_filter: Option<&str>,
    ) -> Result<Vec<EpisodeRow>> {
        if let Some(split) = split_filter {
            SplitFirewall::assert_agent_readable(split)?;
        }
        let rows = match cycle_id {
            Some(cid) => self.db.list_episodes_by_cycle(cid)?,
            None => self.db.list_all_episodes()?,
        };
        Ok(rows
            .into_iter()
            .filter(|ep| SplitFirewall::is_agent_readable(&ep.split))
            .filter(|ep| split_filter.is_none_or(|s| ep.split == s))
            .collect())
    }

    /// Agent/MCP-safe single-episode fetch strictly gated by [`SplitFirewall`].
    pub fn get_episode_for_agent(&self, episode_id: &str) -> Result<Option<EpisodeRow>> {
        let Some(ep) = self.db.get_episode(episode_id)? else {
            return Ok(None);
        };
        SplitFirewall::assert_agent_readable(&ep.split)?;
        Ok(Some(ep))
    }

    fn require_cycle(&self, cycle_id: &str) -> Result<CycleRow> {
        validate_cycle_id(cycle_id)?;
        self.db
            .get_cycle(cycle_id)?
            .ok_or_else(|| anyhow::anyhow!("cycle `{cycle_id}` not found"))
    }

    fn assert_transition(&self, row: &CycleRow, target: CycleState) -> Result<()> {
        let current = CycleState::parse(&row.state)?;
        if !current.can_transition_to(target) {
            bail!(
                "invalid cycle state transition for `{}`: `{current}` -> `{target}`",
                row.id
            );
        }
        Ok(())
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn normalize_sha256(raw: &str) -> Result<String> {
    let hex = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        bail!("invalid sha256 blob digest `{raw}`");
    }
    Ok(hex.to_string())
}

fn validate_cycle_id(cycle_id: &str) -> Result<()> {
    if cycle_id.is_empty()
        || cycle_id.len() > 64
        || !cycle_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || cycle_id.starts_with('.')
        || cycle_id.contains("..")
    {
        bail!("invalid cycle_id `{cycle_id}`");
    }
    Ok(())
}

fn atomic_write_file(parent_dir: &Path, final_path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp_path = parent_dir.join(format!(".tmp-{}", Uuid::new_v4().simple()));
    let mut f = File::create(&tmp_path)
        .with_context(|| format!("failed to create temp blob {}", tmp_path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_path, final_path).with_context(|| {
        format!(
            "failed atomic rename {} -> {}",
            tmp_path.display(),
            final_path.display()
        )
    })?;
    sync_dir(parent_dir);
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    }
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_alex_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "alex-cycles-test-{label}-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cycle_open_seal_harvest_shed_and_retained_hardlink_survives() {
        let dir = temp_alex_dir("lifecycle");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let store = CycleStore::new(&dir, db.clone()).unwrap();

        let cyc = store.open_cycle("24h", Some("cyc-001")).unwrap();
        assert_eq!(cyc.state, "open");

        let payload_retained = b"eternal-session-pinned-screenshot-and-context-".repeat(200);
        let payload_ephemeral = b"ephemeral-tool-output-to-be-shed-".repeat(200);

        let desc_keep = store.put_blob("cyc-001", &payload_retained).unwrap();
        let desc_drop = store.put_blob("cyc-001", &payload_ephemeral).unwrap();
        assert!(desc_keep.compressed_bytes_len < desc_keep.raw_bytes_len);

        // Retain one blob into runtime/retained/<aa>/<sha256>.zst via hardlink.
        let retained_path = store.retain_blob("cyc-001", &desc_keep.sha256).unwrap();
        assert!(retained_path.is_file());

        // Cannot shed an open/sealed cycle without harvest receipt.
        assert!(store.shed_cycle("cyc-001").is_err());

        let cyc = store.begin_seal("cyc-001").unwrap();
        assert_eq!(cyc.state, "sealing");
        assert!(store.shed_cycle("cyc-001").is_err());

        let cyc = store.mark_sealed("cyc-001").unwrap();
        assert_eq!(cyc.state, "sealed");
        assert!(cyc.sealed_at_ms.is_some());
        assert!(store.shed_cycle("cyc-001").is_err());

        let receipt = HarvestReceipt {
            schema: "alex.harvest.v1".into(),
            cycle_id: "cyc-001".into(),
            harvested_at_ms: utc_ms() as i64,
            distilled_insights: 3,
            exported_episodes: 5,
            retained_blobs: 1,
            export_status: "completed".into(),
            summary: Some("distilled into repo/memory/".into()),
        };
        let cyc = store.mark_harvested("cyc-001", &receipt).unwrap();
        assert_eq!(cyc.state, "harvested");

        // Shedding succeeds, deletes runtime/cycles/cyc-001, and keeps retained blob intact!
        let cyc = store.shed_cycle("cyc-001").unwrap();
        assert_eq!(cyc.state, "shed");
        assert!(!store.cycle_dir("cyc-001").unwrap().exists());

        // Idempotent re-shed succeeds cleanly.
        let cyc_again = store.shed_cycle("cyc-001").unwrap();
        assert_eq!(cyc_again.state, "shed");

        // Retained blob survives shedding and round-trips byte-identically!
        let read_back = store.read_blob(Some("cyc-001"), &desc_keep.blob_ref()).unwrap();
        assert_eq!(read_back, payload_retained);

        // Non-retained ephemeral blob is genuinely gone.
        assert!(store.read_blob(Some("cyc-001"), &desc_drop.blob_ref()).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sweep_trash_on_boot_recovers_interrupted_shed() {
        let dir = temp_alex_dir("trash-sweep");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let store = CycleStore::new(&dir, db.clone()).unwrap();

        let _ = store.open_cycle("24h", Some("cyc-crash")).unwrap();
        store.begin_seal("cyc-crash").unwrap();
        store.mark_sealed("cyc-crash").unwrap();
        let receipt = HarvestReceipt {
            schema: "alex.harvest.v1".into(),
            cycle_id: "cyc-crash".into(),
            harvested_at_ms: utc_ms() as i64,
            distilled_insights: 1,
            exported_episodes: 1,
            retained_blobs: 0,
            export_status: "completed".into(),
            summary: None,
        };
        store.mark_harvested("cyc-crash", &receipt).unwrap();

        // Simulate crash immediately after atomic rename into runtime/trash/.shed-cyc-crash.
        let src = store.cycle_dir("cyc-crash").unwrap();
        let crashed_trash = store.trash_dir().join(".shed-cyc-crash");
        fs::write(src.join("reports/junk.txt"), "leftover").unwrap();
        fs::rename(&src, &crashed_trash).unwrap();

        let report = store.sweep_trash_on_boot().unwrap();
        assert_eq!(report.removed_entries, vec![".shed-cyc-crash".to_string()]);
        assert_eq!(report.marked_shed_cycles, vec!["cyc-crash".to_string()]);
        assert!(report.freed_bytes > 0);
        assert!(!crashed_trash.exists());
        assert_eq!(db.get_cycle("cyc-crash").unwrap().unwrap().state, "shed");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_firewall_allows_only_train_and_dev_star_and_blocks_sensitive_splits() {
        for allowed in ["train", "dev", "dev-1", "dev_small", "dev.v2", "dev2"] {
            assert!(
                SplitFirewall::is_agent_readable(allowed),
                "`{allowed}` should be allowed"
            );
            assert!(SplitFirewall::assert_agent_readable(allowed).is_ok());
        }

        for blocked in [
            "holdout",
            "heldout",
            "promotion",
            "probe",
            "test",
            "eval",
            "unknown",
            "",
            "TRAIN",
            "DEV",
            "holdout_v1",
            "dev/holdout",
            "dev holdout",
            "../train",
        ] {
            assert!(
                !SplitFirewall::is_agent_readable(blocked),
                "`{blocked}` MUST be blocked by SplitFirewall"
            );
            assert!(SplitFirewall::assert_agent_readable(blocked).is_err());
        }

        // Verify query_episodes_for_agent & get_episode_for_agent enforce the firewall end-to-end.
        let dir = temp_alex_dir("firewall");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let store = CycleStore::new(&dir, db).unwrap();
        store.open_cycle("24h", Some("cyc-fw")).unwrap();

        for (id, split) in [
            ("ep-train", "train"),
            ("ep-dev", "dev-smoke"),
            ("ep-holdout", "holdout"),
            ("ep-heldout", "heldout"),
            ("ep-promo", "promotion"),
            ("ep-probe", "probe"),
        ] {
            store
                .start_episode(TraceEpisodeStart {
                    id: Some(id.into()),
                    cycle_id: "cyc-fw".into(),
                    task_id: None,
                    parent_episode_id: None,
                    session_id: None,
                    harness_commit_before: None,
                    binary_sha256: None,
                    model: None,
                    checkpoint_gen_id: None,
                    sampling_json: None,
                    system_prompt_sha256: None,
                    tools_sha256: None,
                    attempt_id: None,
                    seed: None,
                    split: split.into(),
                    provenance: TraceProvenance::Benchmark,
                })
                .unwrap();
        }

        let visible = store.query_episodes_for_agent(Some("cyc-fw"), None).unwrap();
        let mut ids: Vec<&str> = visible.iter().map(|e| e.id.as_str()).collect();
        ids.sort();
        assert_eq!(ids, vec!["ep-dev", "ep-train"]);

        assert!(store.query_episodes_for_agent(Some("cyc-fw"), Some("holdout")).is_err());
        assert!(store.query_episodes_for_agent(Some("cyc-fw"), Some("promotion")).is_err());
        assert!(store.get_episode_for_agent("ep-holdout").is_err());
        assert!(store.get_episode_for_agent("ep-probe").is_err());
        assert!(store.get_episode_for_agent("ep-train").unwrap().is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lean_for_projection_bounds_preview_utf8_safely_while_trace_blob_stays_lossless() {
        let dir = temp_alex_dir("projection");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let store = CycleStore::new(&dir, db).unwrap();
        store.open_cycle("24h", Some("cyc-proj")).unwrap();

        let raw = format!("Olá 🌍 {}", "payload-".repeat(1000));
        let proj = lean_for_projection(raw.as_bytes(), 11);
        assert!(proj.truncated);
        assert!(proj.preview_bytes <= 11);
        assert_eq!(proj.original_bytes, raw.len());
        assert_eq!(proj.sha256, sha256_hex(raw.as_bytes()));
        assert!(std::str::from_utf8(proj.preview.as_bytes()).is_ok());

        let ep = store
            .start_episode(TraceEpisodeStart {
                id: Some("ep-lossless".into()),
                cycle_id: "cyc-proj".into(),
                task_id: None,
                parent_episode_id: None,
                session_id: None,
                harness_commit_before: None,
                binary_sha256: None,
                model: Some("qwen4".into()),
                checkpoint_gen_id: None,
                sampling_json: None,
                system_prompt_sha256: None,
                tools_sha256: None,
                attempt_id: None,
                seed: Some(7),
                split: "train".into(),
                provenance: TraceProvenance::User,
            })
            .unwrap();

        let step = store
            .record_step(
                "cyc-proj",
                TraceStepInput {
                    id: None,
                    episode_id: ep.id.clone(),
                    seq: 0,
                    obs_before_raw: Some(raw.as_bytes().to_vec()),
                    action_json: Some(r#"{"tool":"read_file"}"#.into()),
                    tool_result_raw: Some(raw.as_bytes().to_vec()),
                    obs_after_raw: None,
                    media_hashes: vec!["sha256:abc".into()],
                    latent_model_digest: None,
                    axmk_row_id: None,
                    tokens_in: 120,
                    tokens_out: 45,
                    tokens_cached: 80,
                    duration_ms: 210,
                },
            )
            .unwrap();

        let stored_ref = step.tool_result_blob.as_deref().unwrap();
        assert!(stored_ref.starts_with("sha256:"));
        let lossless = store.read_blob(Some("cyc-proj"), stored_ref).unwrap();
        assert_eq!(lossless, raw.as_bytes());

        let _ = fs::remove_dir_all(&dir);
    }
}
