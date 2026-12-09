//! Pinned Knowledge Dataset Registry & Recorded `khal-os/brain` Baselines (Exp K0).
//!
//! All pins, SHA-256 digests, byte sizes, epochs, URLs, license metadata, and recorded
//! LongMemEval-S repeats are transcribed verbatim from `khal-os/brain` `dev @ addd8d00`
//! (`src/lib/bench/datasets.ts`, `docs/benchmarks/brainbench/results.d/longmemeval-s-3repeats.json`,
//! `src/lib/bench/fixtures/brainy-load396/SHA256SUMS`).
//!
//! Strict policy invariants enforced in code:
//! - Zero upstream dataset payloads are bundled in this repository.
//! - `locomo` (`CC BY-NC 4.0`) is INTERNAL ONLY and NEVER allowed on a public ranking board.
//! - `scifact` is QUARANTINED (Brain issue `#262` license conflict) — fails closed unless
//!   explicit `--allow-quarantined-internal` is passed, and is NEVER publishable.
//! - Recorded Brain baselines exist ONLY for `longmemeval_s` (3 unpooled repeats); every other
//!   dataset explicitly returns `None` until measured.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::receipt::is_valid_sha256_hex;
use crate::util::sha256_hex;

/// Canonical dataset identifiers absorbed from `khal-os/brain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DatasetId {
    #[serde(rename = "longmemeval_s")]
    LongMemEvalS,
    #[serde(rename = "2wiki")]
    TwoWiki,
    #[serde(rename = "hotpotqa")]
    HotpotQa,
    #[serde(rename = "locomo")]
    Locomo,
    #[serde(rename = "scifact")]
    SciFact,
}

impl DatasetId {
    pub const ALL: &'static [DatasetId] = &[
        DatasetId::LongMemEvalS,
        DatasetId::TwoWiki,
        DatasetId::HotpotQa,
        DatasetId::Locomo,
        DatasetId::SciFact,
    ];

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "longmemeval_s" | "longmemeval-s" | "lme-s" | "lme-s-qa" => Ok(Self::LongMemEvalS),
            "2wiki" | "2wikimultihopqa" | "twowiki" => Ok(Self::TwoWiki),
            "hotpotqa" | "hotpot" | "hotpot_qa" => Ok(Self::HotpotQa),
            "locomo" | "locomo10" | "locomo_10" | "locomo-j" | "locomo_j" => Ok(Self::Locomo),
            "scifact" | "beir-scifact" | "beir_scifact" => Ok(Self::SciFact),
            other => bail!(
                "unknown knowledge dataset `{other}` (expected: longmemeval_s, 2wiki, hotpotqa, locomo, scifact)"
            ),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LongMemEvalS => "longmemeval_s",
            Self::TwoWiki => "2wiki",
            Self::HotpotQa => "hotpotqa",
            Self::Locomo => "locomo",
            Self::SciFact => "scifact",
        }
    }

    pub fn pin(self) -> &'static DatasetPin {
        dataset_pin(self)
    }
}

/// Additional pinned file belonging to a multi-file dataset (e.g. SciFact corpus + queries).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExtraFilePin {
    pub file: &'static str,
    pub bytes: u64,
    pub sha256: &'static str,
    pub url: &'static str,
}

/// Expected `(dev, holdout, total)` split counts verified on the pinned dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedSplitCounts {
    pub dev: usize,
    pub holdout: usize,
    pub total: usize,
}

/// Pinned dataset specification matching `khal-os/brain` `src/lib/bench/datasets.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DatasetPin {
    pub id: DatasetId,
    pub file: &'static str,
    pub bytes: u64,
    pub epoch: u64,
    pub sha256: &'static str,
    pub url: &'static str,
    pub license: &'static str,
    pub non_commercial: bool,
    pub quarantined: bool,
    pub quarantine_reason: Option<&'static str>,
    pub public_board_allowed: bool,
    pub leaderboard_id: &'static str,
    pub scorer: &'static str,
    pub extra_files: &'static [ExtraFilePin],
    pub expected_cluster_map_sha256: Option<&'static str>,
    pub expected_counts: Option<(usize, usize, usize)>,
}

impl DatasetPin {
    /// Enforce strict lowercase 64-hex SHA-256 and public-board license invariants (`assertPinnedSpec`).
    pub fn assert_pinned_spec(&self) -> Result<()> {
        if self.file.trim().is_empty() {
            bail!("dataset {}: empty primary filename", self.id.as_str());
        }
        if self.bytes == 0 {
            bail!("dataset {}: primary byte count must be > 0", self.id.as_str());
        }
        if self.epoch == 0 {
            bail!("dataset {}: epoch must be >= 1", self.id.as_str());
        }
        if !is_valid_sha256_hex(self.sha256) {
            bail!(
                "dataset {}: invalid primary sha256 `{}` (must be 64 lowercase hex chars)",
                self.id.as_str(),
                self.sha256
            );
        }
        for extra in self.extra_files {
            if extra.file.trim().is_empty() {
                bail!("dataset {}: empty extra filename", self.id.as_str());
            }
            if extra.bytes == 0 {
                bail!(
                    "dataset {}: extra file `{}` byte count must be > 0",
                    self.id.as_str(),
                    extra.file
                );
            }
            if !is_valid_sha256_hex(extra.sha256) {
                bail!(
                    "dataset {}: extra file `{}` invalid sha256 `{}` (must be 64 lowercase hex chars)",
                    self.id.as_str(),
                    extra.file,
                    extra.sha256
                );
            }
        }
        if let Some(cmap) = self.expected_cluster_map_sha256
            && !is_valid_sha256_hex(cmap)
        {
            bail!(
                "dataset {}: invalid expected_cluster_map_sha256 `{cmap}`",
                self.id.as_str()
            );
        }
        if (self.non_commercial || self.quarantined) && self.public_board_allowed {
            bail!(
                "dataset {}: non-commercial or quarantined dataset must NEVER set public_board_allowed=true",
                self.id.as_str()
            );
        }
        if self.quarantined && self.quarantine_reason.is_none() {
            bail!("dataset {}: quarantined dataset must record quarantine_reason", self.id.as_str());
        }
        if let Some((dev, holdout, total)) = self.expected_counts
            && dev.checked_add(holdout) != Some(total)
        {
            bail!(
                "dataset {}: expected_counts mismatch or overflow ({dev} + {holdout} != {total})",
                self.id.as_str()
            );
        }
        Ok(())
    }

    /// Brain's exact `datasetPinSha256` rule (`datasets.ts` lines 190–198):
    /// primary `sha256` when `extra_files` is empty, otherwise SHA-256 of compact JSON array
    /// `[primary_sha256, ...extra_sha256s]`.
    pub fn dataset_pin_sha256(&self) -> Result<String> {
        self.assert_pinned_spec()?;
        if self.extra_files.is_empty() {
            return Ok(self.sha256.to_string());
        }
        let mut shas = Vec::with_capacity(1 + self.extra_files.len());
        shas.push(self.sha256);
        for extra in self.extra_files {
            shas.push(extra.sha256);
        }
        let payload = serde_json::to_string(&shas)?;
        Ok(sha256_hex(payload.as_bytes()))
    }

    /// Fail closed if the dataset is quarantined and the caller did not pass explicit internal opt-in.
    pub fn ensure_usable(&self, allow_quarantined_internal: bool) -> Result<()> {
        if self.quarantined && !allow_quarantined_internal {
            let reason = self.quarantine_reason.unwrap_or("dataset quarantined");
            bail!(
                "dataset `{}` is QUARANTINED ({reason}). Refusing to run (fail-closed). Pass `--allow-quarantined-internal` ONLY for internal non-publishable evaluation.",
                self.id.as_str()
            );
        }
        Ok(())
    }

    /// Fail closed if someone attempts to publish a public leaderboard / ranking receipt for a
    /// non-commercial or quarantined dataset (`locomo` CC BY-NC 4.0 or quarantined `scifact`).
    pub fn ensure_public_board_allowed(&self) -> Result<()> {
        if self.non_commercial {
            bail!(
                "dataset `{}` ({}) is non-commercial (INTERNAL ONLY): public board / public_ranking_allowed is strictly forbidden",
                self.id.as_str(),
                self.license
            );
        }
        if self.quarantined {
            let reason = self.quarantine_reason.unwrap_or("quarantined");
            bail!(
                "dataset `{}` is QUARANTINED ({reason}): public board / publishable output is strictly forbidden",
                self.id.as_str()
            );
        }
        if !self.public_board_allowed {
            bail!(
                "dataset `{}` is not permitted on public boards",
                self.id.as_str()
            );
        }
        Ok(())
    }
}

const SCIFACT_EXTRA_FILES: &[ExtraFilePin] = &[
    ExtraFilePin {
        file: "scifact-corpus.jsonl.gz",
        bytes: 2_758_600,
        sha256: "2f4a2a264485e5b5b95ae9cd5534817447757423991a4767d6da811539c0853e",
        url: "https://huggingface.co/datasets/BeIR/scifact/resolve/984eed826375f18d27936c4a32bf0f8491e3f414/corpus.jsonl.gz",
    },
    ExtraFilePin {
        file: "scifact-queries.jsonl.gz",
        bytes: 49_271,
        sha256: "c29574b9cb8fdf043df8494f689de15f4604ac4b585eb34bda9b6a389aa6c4d3",
        url: "https://huggingface.co/datasets/BeIR/scifact/resolve/984eed826375f18d27936c4a32bf0f8491e3f414/queries.jsonl.gz",
    },
];

/// Frozen registry of all 5 `khal-os/brain` public benchmark dataset pins (`dev @ addd8d00`).
pub const DATASET_PINS: &[DatasetPin] = &[
    DatasetPin {
        id: DatasetId::LongMemEvalS,
        file: "longmemeval_s_cleaned.json",
        bytes: 277_383_467,
        epoch: 2,
        sha256: "d6f21ea9d60a0d56f34a05b609c79c88a451d2ae03597821ea3d5a9678c3a442",
        url: "https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/98d7416c24c778c2fee6e6f3006e7a073259d48f/longmemeval_s_cleaned.json",
        license: "MIT",
        non_commercial: false,
        quarantined: false,
        quarantine_reason: None,
        public_board_allowed: true,
        leaderboard_id: "lme-s-qa",
        scorer: "comparison-judge (qa_accuracy_pct); recall_all_at_5 retrieval",
        extra_files: &[],
        expected_cluster_map_sha256: Some(
            "77751cf4a143e53b980ce2ca4e91a8c4c28d558d273107d31ad82cbef287e6db",
        ),
        expected_counts: Some((396, 104, 500)),
    },
    DatasetPin {
        id: DatasetId::TwoWiki,
        file: "2wiki-dev.parquet",
        bytes: 30_056_098,
        epoch: 1,
        sha256: "c0d8b60b9026b728fb07ad74c5252a0f188f6942e8ba5c02df4dfa369502ea8d",
        url: "https://huggingface.co/datasets/xanhho/2WikiMultihopQA/resolve/612bc5039a457880d9e7d84c3b0a4cf154b70e4f/dev.parquet",
        license: "Apache-2.0",
        non_commercial: false,
        quarantined: false,
        quarantine_reason: None,
        public_board_allowed: true,
        leaderboard_id: "2wiki",
        scorer: "qa-f1 (headline: EM)",
        extra_files: &[],
        expected_cluster_map_sha256: None,
        expected_counts: None,
    },
    DatasetPin {
        id: DatasetId::HotpotQa,
        file: "hotpotqa-distractor-dev.parquet",
        bytes: 27_452_575,
        epoch: 1,
        sha256: "c20b638ca82b21d04fe12e14ff417ad05153d4d215a65de54497fca4e972f7c6",
        url: "https://huggingface.co/datasets/hotpotqa/hotpot_qa/resolve/1908d6afbbead072334abe2965f91bd2709910ab/distractor/validation-00000-of-00001.parquet",
        license: "CC BY-SA 4.0",
        non_commercial: false,
        quarantined: false,
        quarantine_reason: None,
        public_board_allowed: true,
        leaderboard_id: "hotpotqa",
        scorer: "qa-f1 (headline: EM)",
        extra_files: &[],
        expected_cluster_map_sha256: None,
        expected_counts: None,
    },
    DatasetPin {
        id: DatasetId::Locomo,
        file: "locomo10.json",
        bytes: 2_805_274,
        epoch: 1,
        sha256: "79fa87e90f04081343b8c8debecb80a9a6842b76a7aa537dc9fdf651ea698ff4",
        url: "https://raw.githubusercontent.com/snap-research/locomo/cbfbc1dba6bc53d00625212a0f22d55ffee7c1fc/data/locomo10.json",
        license: "CC BY-NC 4.0",
        non_commercial: true,
        quarantined: false,
        quarantine_reason: None,
        public_board_allowed: false,
        leaderboard_id: "locomo-j",
        scorer: "comparison-judge (locomo-j, internal only)",
        extra_files: &[],
        expected_cluster_map_sha256: None,
        expected_counts: None,
    },
    DatasetPin {
        id: DatasetId::SciFact,
        file: "scifact-test.tsv",
        bytes: 5_389,
        epoch: 1,
        sha256: "0864bb985e0ca2367ba217977e72004d549054b2b06666ed9d4825ac7c21284c",
        url: "https://huggingface.co/datasets/BeIR/scifact-qrels/resolve/2938d17dc3b09882fdb8c12bbbe2e2dc0e75a029/test.tsv",
        license: "License conflict (#262): BeIR CC BY-SA 4.0 vs upstream CC BY 4.0 / ODC-By 1.0 / Apache-2.0 vs allenai HF CC BY-NC 2.0",
        non_commercial: false,
        quarantined: true,
        quarantine_reason: Some(
            "Brain issue #262 license conflict (BeIR CC BY-SA 4.0 vs upstream CC BY 4.0 / ODC-By 1.0 / Apache-2.0 vs allenai HF CC BY-NC 2.0); internal use requires explicit --allow-quarantined-internal and is never publishable",
        ),
        public_board_allowed: false,
        leaderboard_id: "scifact",
        scorer: "ndcg_at_10 (recall_at_100 secondary; retrieval-only)",
        extra_files: SCIFACT_EXTRA_FILES,
        expected_cluster_map_sha256: None,
        expected_counts: None,
    },
];

pub fn dataset_pin(id: DatasetId) -> &'static DatasetPin {
    DATASET_PINS
        .iter()
        .find(|p| p.id == id)
        .expect("every DatasetId variant has an entry in DATASET_PINS")
}

/// Verified file verification report returned by [`verify_pin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedFilePin {
    pub file: String,
    pub path: PathBuf,
    pub expected_bytes: u64,
    pub actual_bytes: u64,
    pub expected_sha256: String,
    pub actual_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinVerificationReport {
    pub dataset_id: DatasetId,
    pub epoch: u64,
    pub dataset_pin_sha256: String,
    pub quarantined: bool,
    pub public_board_allowed: bool,
    pub files: Vec<VerifiedFilePin>,
}

/// Stream-hash a file in 64 KiB chunks so 277 MB dataset verification uses O(1) RAM.
pub fn stream_sha256_and_bytes(path: &Path) -> Result<(String, u64)> {
    let mut file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

/// Verify local dataset file(s) against the frozen pin (exact bytes + strict lowercase 64-hex SHA-256).
///
/// `dir_or_file` may be either the directory containing `pin.file` (and all `extra_files`) OR,
/// for single-file datasets, a direct file path.
pub fn verify_pin(
    id: DatasetId,
    dir_or_file: &Path,
    allow_quarantined_internal: bool,
) -> Result<PinVerificationReport> {
    verify_pin_spec(dataset_pin(id), dir_or_file, allow_quarantined_internal)
}

/// Verify local dataset file(s) against an arbitrary [`DatasetPin`] spec (used by [`verify_pin`]
/// and offline tests exercising both single-file and multi-file happy/tampered paths).
pub fn verify_pin_spec(
    pin: &DatasetPin,
    dir_or_file: &Path,
    allow_quarantined_internal: bool,
) -> Result<PinVerificationReport> {
    pin.ensure_usable(allow_quarantined_internal)?;
    pin.assert_pinned_spec()?;

    let mut verified = Vec::with_capacity(1 + pin.extra_files.len());
    let primary_path = if dir_or_file.is_file() {
        if !pin.extra_files.is_empty() {
            bail!(
                "dataset `{}` requires {} files; pass the containing directory rather than a single file",
                pin.id.as_str(),
                1 + pin.extra_files.len()
            );
        }
        dir_or_file.to_path_buf()
    } else {
        dir_or_file.join(pin.file)
    };

    verified.push(verify_single_file(pin.file, &primary_path, pin.bytes, pin.sha256)?);

    for extra in pin.extra_files {
        let path = dir_or_file.join(extra.file);
        verified.push(verify_single_file(extra.file, &path, extra.bytes, extra.sha256)?);
    }

    Ok(PinVerificationReport {
        dataset_id: pin.id,
        epoch: pin.epoch,
        dataset_pin_sha256: pin.dataset_pin_sha256()?,
        quarantined: pin.quarantined,
        public_board_allowed: pin.public_board_allowed,
        files: verified,
    })
}

/// Hash a reader while capping reads at `expected_bytes.saturating_add(1)` bytes so an
/// oversized stream is rejected immediately without reading multi-GB files in full.
pub fn stream_sha256_bounded_reader<R: Read>(
    reader: R,
    expected_bytes: u64,
) -> Result<(String, u64, bool)> {
    let limit = expected_bytes.saturating_add(1);
    let mut bounded = reader.take(limit);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total: u64 = 0;
    loop {
        let n = bounded.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
        if total > expected_bytes {
            return Ok((String::new(), total, true));
        }
    }
    Ok((format!("{:x}", hasher.finalize()), total, false))
}

fn verify_single_file(
    logical_name: &str,
    path: &Path,
    expected_bytes: u64,
    expected_sha256: &str,
) -> Result<VerifiedFilePin> {
    if !is_valid_sha256_hex(expected_sha256) {
        bail!("pinned sha256 for `{logical_name}` is not lowercase 64-hex");
    }
    if !path.is_file() {
        bail!(
            "pinned dataset file missing: `{logical_name}` not found at {}",
            path.display()
        );
    }
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    if meta.is_file() && meta.len() != expected_bytes {
        bail!(
            "pinned byte size mismatch for `{logical_name}` at {}: expected {expected_bytes} bytes, got {} bytes",
            path.display(),
            meta.len()
        );
    }
    let (actual_sha256, actual_bytes, exceeded) = stream_sha256_bounded_reader(file, expected_bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    if exceeded || actual_bytes != expected_bytes {
        bail!(
            "pinned byte size mismatch for `{logical_name}` at {}: expected {expected_bytes} bytes, got {}{} bytes",
            path.display(),
            if exceeded { ">" } else { "" },
            if exceeded { expected_bytes } else { actual_bytes }
        );
    }
    if actual_sha256 != expected_sha256 {
        bail!(
            "pinned SHA-256 mismatch for `{logical_name}` at {}: expected {expected_sha256}, got {actual_sha256}",
            path.display()
        );
    }
    Ok(VerifiedFilePin {
        file: logical_name.to_string(),
        path: path.to_path_buf(),
        expected_bytes,
        actual_bytes,
        expected_sha256: expected_sha256.to_string(),
        actual_sha256,
    })
}

/// Single split cell within an unpooled Brain repeat (`results.d/longmemeval-s-3repeats.json`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BaselineSplitCell {
    pub value_pct: f64,
    pub ci95_low_pct: f64,
    pub ci95_high_pct: f64,
    pub n: usize,
}

/// One unpooled LongMemEval-S repeat recorded in `khal-os/brain`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BrainBaselineRepeat {
    pub repeat_id: &'static str,
    pub label: &'static str,
    pub dev: BaselineSplitCell,
    pub holdout: BaselineSplitCell,
    pub full: BaselineSplitCell,
    pub spend_usd: f64,
    pub note: &'static str,
}

/// Honest beat bar derived from ALL 3 unpooled repeats (R3 is the highest full & holdout repeat;
/// `92.31%` is R1 holdout ONLY and MUST NOT be misrepresented as the sole headline target).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct HonestBeatBar {
    pub full_gt_pct: f64,
    pub full_n: usize,
    pub holdout_gt_pct: f64,
    pub holdout_n: usize,
    pub caveat: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct RecordedBrainBaseline {
    pub dataset_id: DatasetId,
    pub system: &'static str,
    pub version: &'static str,
    pub commit: &'static str,
    pub metric: &'static str,
    pub as_of: &'static str,
    pub who_ran: &'static str,
    pub judge_model: &'static str,
    pub reader_model: &'static str,
    pub embedding_model: &'static str,
    pub arm: &'static str,
    pub public_ranking_allowed: bool,
    pub repeats_pooled: bool,
    pub repeats: &'static [BrainBaselineRepeat],
    pub honest_beat_bar: HonestBeatBar,
}

const LONGMEMEVAL_S_REPEATS: &[BrainBaselineRepeat] = &[
    BrainBaselineRepeat {
        repeat_id: "R1",
        label: "configured-r1",
        dev: BaselineSplitCell {
            value_pct: 88.89,
            ci95_low_pct: 85.53,
            ci95_high_pct: 91.81,
            n: 396,
        },
        holdout: BaselineSplitCell {
            value_pct: 92.31,
            ci95_low_pct: 87.38,
            ci95_high_pct: 97.12,
            n: 104,
        },
        full: BaselineSplitCell {
            value_pct: 89.60,
            ci95_low_pct: 86.52,
            ci95_high_pct: 92.06,
            n: 500,
        },
        spend_usd: 16.168,
        note: "cold start, partially warmed after a failed attempt (R1 holdout 92.31% is one repeat only)",
    },
    BrainBaselineRepeat {
        repeat_id: "R2",
        label: "configured-r2",
        dev: BaselineSplitCell {
            value_pct: 90.66,
            ci95_low_pct: 87.59,
            ci95_high_pct: 93.60,
            n: 396,
        },
        holdout: BaselineSplitCell {
            value_pct: 89.42,
            ci95_low_pct: 82.69,
            ci95_high_pct: 95.15,
            n: 104,
        },
        full: BaselineSplitCell {
            value_pct: 90.40,
            ci95_low_pct: 87.70,
            ci95_high_pct: 92.93,
            n: 500,
        },
        spend_usd: 2.364,
        note: "warm public-text embedding cache",
    },
    BrainBaselineRepeat {
        repeat_id: "R3",
        label: "configured-r3",
        dev: BaselineSplitCell {
            value_pct: 91.41,
            ci95_low_pct: 88.41,
            ci95_high_pct: 93.94,
            n: 396,
        },
        holdout: BaselineSplitCell {
            value_pct: 93.27,
            ci95_low_pct: 88.24,
            ci95_high_pct: 97.17,
            n: 104,
        },
        full: BaselineSplitCell {
            value_pct: 91.80,
            ci95_low_pct: 89.29,
            ci95_high_pct: 93.98,
            n: 500,
        },
        spend_usd: 2.391,
        note: "warm cache",
    },
];

/// Verbatim `khal-os/brain` LongMemEval-S baseline (all 3 unpooled repeats from `dev @ addd8d00`).
pub const LONGMEMEVAL_S_BRAIN_BASELINE: RecordedBrainBaseline = RecordedBrainBaseline {
    dataset_id: DatasetId::LongMemEvalS,
    system: "brain",
    version: "dev-ec7c2e9",
    commit: "ec7c2e9a80ae3bc03315fe350449e498f17dfe8e",
    metric: "qa_accuracy_pct",
    as_of: "2026-11-05T02:18:15.100907Z",
    who_ran: "brain-lab",
    judge_model: "openai/gpt-4o-2024-08-06",
    reader_model: "deepseek/deepseek-v4-flash",
    embedding_model: "gemini-embedding-2",
    arm: "ask@configured",
    public_ranking_allowed: false,
    repeats_pooled: false,
    repeats: LONGMEMEVAL_S_REPEATS,
    honest_beat_bar: HonestBeatBar {
        full_gt_pct: 91.80,
        full_n: 500,
        holdout_gt_pct: 93.27,
        holdout_n: 104,
        caveat: "Repeats are unpooled; board headline is full (n=500). 92.31% is R1 holdout only (CI 87.38-97.12). Beat bar requires > 91.80% full AND > 93.27% holdout.",
    },
};

/// Returns the recorded `khal-os/brain` baseline if one exists in `docs/benchmarks/brainbench/`.
///
/// Explicitly returns `None` for `locomo`, `2wiki`, `hotpotqa`, and `scifact` — no Brain board
/// score exists for those suites as of `khal-os/brain @ addd8d00`.
pub const fn recorded_brain_baseline(id: DatasetId) -> Option<&'static RecordedBrainBaseline> {
    match id {
        DatasetId::LongMemEvalS => Some(&LONGMEMEVAL_S_BRAIN_BASELINE),
        DatasetId::TwoWiki | DatasetId::HotpotQa | DatasetId::Locomo | DatasetId::SciFact => None,
    }
}

/// Pure-Rust zero-Postgres `brain-*` rlib crates verified in `khal-os/brain @ addd8d00` as ready
/// for future `plugins/memory` reuse without adding Postgres, NAPI, or Core binary edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PureRustBrainCrate {
    pub name: &'static str,
    pub crate_type: &'static str,
    pub direct_deps: &'static [&'static str],
    pub role: &'static str,
}

pub const PURE_RUST_BRAIN_RLIBS: &[PureRustBrainCrate] = &[
    PureRustBrainCrate {
        name: "brain-autokb-grade",
        crate_type: "rlib",
        direct_deps: &["serde", "serde_json", "sha2", "num-bigint", "num-traits"],
        role: "Pure auto-kb grading rules: exact split kernel (BOOT_SEED=20260926) and bootstrap statistics.",
    },
    PureRustBrainCrate {
        name: "brain-chunking",
        crate_type: "rlib",
        direct_deps: &["brain-protocol", "serde", "serde_json"],
        role: "Standalone UTF-16 chunker candidate.",
    },
    PureRustBrainCrate {
        name: "brain-docid",
        crate_type: "rlib",
        direct_deps: &["sha2", "serde", "serde_json"],
        role: "Pure standalone document ID generator (no I/O or product attachment).",
    },
    PureRustBrainCrate {
        name: "brain-path-weights",
        crate_type: "rlib",
        direct_deps: &["serde", "serde_json"],
        role: "Standalone scalar path weights and builder state.",
    },
    PureRustBrainCrate {
        name: "brain-previews",
        crate_type: "rlib",
        direct_deps: &["serde_json"],
        role: "Standalone UTF-16 preview helpers.",
    },
    PureRustBrainCrate {
        name: "brain-protocol",
        crate_type: "rlib",
        direct_deps: &["serde", "serde_json"],
        role: "Standalone RFC 0031 section 3 wire message codec (no transport; callers must never log credential payloads).",
    },
    PureRustBrainCrate {
        name: "brain-ranking",
        crate_type: "rlib",
        direct_deps: &["serde", "serde_json"],
        role: "Standalone baseline Reciprocal Rank Fusion (RRF) prototype.",
    },
    PureRustBrainCrate {
        name: "brain-table",
        crate_type: "rlib",
        direct_deps: &["sha2", "serde", "serde_json"],
        role: "Standalone valid-UTF-8 comma/tab table parser subset (no I/O or workbooks).",
    },
    PureRustBrainCrate {
        name: "brain-title-boost",
        crate_type: "rlib",
        direct_deps: &["serde", "serde_json"],
        role: "Standalone title TEXT normalization/boost helpers.",
    },
];

/// Brain crates explicitly EXCLUDED from zero-Postgres `alex` / `plugins/memory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExcludedBrainCrate {
    pub name: &'static str,
    pub reason: &'static str,
}

pub const EXCLUDED_BRAIN_CRATES: &[ExcludedBrainCrate] = &[
    ExcludedBrainCrate {
        name: "brain-core",
        reason: "NAPI cdylib addon (crate-type = [\"cdylib\"], pulls napi/napi-derive/libc); reuse the 9 pure-Rust rlibs instead.",
    },
    ExcludedBrainCrate {
        name: "omni-rs-pg",
        reason: "Depends on tokio-postgres + tokio-postgres-rustls (violates zero-Postgres constraint).",
    },
    ExcludedBrainCrate {
        name: "omni-rs-jetstream",
        reason: "Depends transitively on omni-rs-pg / tokio-postgres.",
    },
    ExcludedBrainCrate {
        name: "omni-rs-relay",
        reason: "Depends on omni-rs-pg and tokio-postgres.",
    },
    ExcludedBrainCrate {
        name: "omni-rs-brain-lifecycle",
        reason: "Depends on omni-rs-pg and tokio-postgres.",
    },
];

/// Metadata for `fixtures/brainy-load396/` verified in `khal-os/brain @ addd8d00`.
/// Explicitly records `measured: false` (zero recorded supersession or citation score).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BrainyLoad396FixtureMeta {
    pub fixture_id: &'static str,
    pub question_count: usize,
    pub load_induced_count: usize,
    pub measured: bool,
    pub measurement_status: &'static str,
    pub metadata_json_sha256: &'static str,
    pub queries_jsonl_sha256: &'static str,
    pub test_tsv_sha256: &'static str,
    pub base_commit: &'static str,
    pub source_fixture_commit: &'static str,
}

pub const BRAINY_LOAD396_FIXTURE: BrainyLoad396FixtureMeta = BrainyLoad396FixtureMeta {
    fixture_id: "brainy-load396",
    question_count: 72,
    load_induced_count: 4,
    measured: false,
    measurement_status: "Unmeasured: newly authored synthetic BEIR-shaped baseline; no recorded supersession or citation score.",
    metadata_json_sha256: "6e46cc77e9d074a4b52f18a830493491f36d87bb283e008d15f72adbb4832de5",
    queries_jsonl_sha256: "119cf1b7a6650d01fb6fb9b6153f5245bf6f8e4645d108f3d69950c250f0a111",
    test_tsv_sha256: "1b01ada1ae453b1c284fbcbb609cd9a9665a460254cbffe464fff4ff797fd834",
    base_commit: "e760193efeda4978eab9f1bfb8fb35f473fe5da9",
    source_fixture_commit: "f373f342ae92713c49613e0fc1042359ac6536dc",
};
