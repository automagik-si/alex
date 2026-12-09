//! Exact `brain-autokb-grade` deterministic Dev/Holdout split kernel & dataset cluster builders.
//!
//! Matches `khal-os/brain` `native/brain-autokb-grade/src/lib.rs` (lines 68–98) and
//! `src/lib/bench/holdout.ts` / `datasets.ts` / `scifact.ts`:
//! - `BOOT_SEED = 20260926`, `HOLDOUT_SHARE = 0.2`
//! - Key: `brainbench-split\0{seed}\0{epoch}\0{cluster}`
//! - SHA-256(key) -> first 8 bytes big-endian `u64 >> 12` (top 52 bits)
//! - `(top52 as f64) / 4503599627370496.0 < 0.2` => `Holdout`, else `Dev`
//! - Family is validated and NOT mixed into the hash draw so two families over one cluster always
//!   land on the same side of the split.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::knowledge::registry::{DatasetId, dataset_pin};
use crate::util::sha256_hex;

/// Default split seed (`src/lib/statistics/stats.ts` line 10 & `brain-autokb-grade/src/lib.rs`).
pub const BOOT_SEED: u64 = 20260926;

/// Holdout share (`holdout.ts`: `HOLDOUT_SHARE = 0.2`).
pub const HOLDOUT_SHARE: f64 = 0.2;

/// Exact `2^52` denominator used by `brain-autokb-grade` for top-52-bit uniform `f64` draw.
pub const SPLIT_DENOMINATOR: f64 = 4_503_599_627_370_496.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeSplit {
    Dev,
    Holdout,
}

impl KnowledgeSplit {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Holdout => "holdout",
        }
    }
}

/// Validated Brain benchmark question family.
///
/// Validated at `assign_split` entry, intentionally NOT mixed into the hash draw so two families
/// sharing one cluster ALWAYS land on the same split side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SplitFamily {
    SingleFact,
    SourceLookup,
    MultiHop,
    Temporal,
    KnowledgeUpdate,
    Preference,
    Abstention,
    Synthesis,
    OpenDomain,
    Adversarial,
    SingleSession,
    MultiSession,
}

impl SplitFamily {
    /// Strict parser rejecting empty or unknown family names (matching `holdout.ts`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "single-fact" | "single_fact" => Ok(Self::SingleFact),
            "source-lookup" | "source_lookup" | "retrieval" => Ok(Self::SourceLookup),
            "multi-hop" | "multi_hop" | "multihop" => Ok(Self::MultiHop),
            "temporal" | "temporal-reasoning" | "temporal_reasoning" => Ok(Self::Temporal),
            "knowledge-update" | "knowledge_update" | "supersession" => Ok(Self::KnowledgeUpdate),
            "preference" | "single-session-preference" | "single_session_preference" => {
                Ok(Self::Preference)
            }
            "abstention" | "abs" => Ok(Self::Abstention),
            "synthesis" => Ok(Self::Synthesis),
            "open-domain" | "open_domain" => Ok(Self::OpenDomain),
            "adversarial" => Ok(Self::Adversarial),
            "single-session" | "single-session-user" | "single-session-assistant" => {
                Ok(Self::SingleSession)
            }
            "multi-session" | "multi_session" => Ok(Self::MultiSession),
            other => bail!("unknown split family `{other}` (refused before hash draw)"),
        }
    }

    /// Map a LongMemEval-S question (`question_id`, `question_type`) to its validated `SplitFamily`.
    /// Abstention items (`question_id` ending in `_abs`) always use `SplitFamily::Abstention`.
    pub fn from_longmemeval(question_id: &str, question_type: &str) -> Result<Self> {
        if question_id.ends_with("_abs") {
            return Ok(Self::Abstention);
        }
        Self::parse(question_type)
    }

    /// Map official `2wiki` / `hotpotqa` question classes to `SplitFamily::MultiHop`.
    pub fn from_multihop_class(class: &str) -> Result<Self> {
        if class.trim().is_empty() {
            bail!("empty multihop question class");
        }
        Ok(Self::MultiHop)
    }

    /// Map SciFact class (`"retrieval"`) to `SplitFamily::SourceLookup`.
    pub fn from_scifact_class(class: &str) -> Result<Self> {
        match class.trim().to_ascii_lowercase().as_str() {
            "retrieval" | "source-lookup" => Ok(Self::SourceLookup),
            other => bail!("unknown scifact class `{other}` (expected `retrieval`)"),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleFact => "single-fact",
            Self::SourceLookup => "source-lookup",
            Self::MultiHop => "multi-hop",
            Self::Temporal => "temporal",
            Self::KnowledgeUpdate => "knowledge-update",
            Self::Preference => "preference",
            Self::Abstention => "abstention",
            Self::Synthesis => "synthesis",
            Self::OpenDomain => "open-domain",
            Self::Adversarial => "adversarial",
            Self::SingleSession => "single-session",
            Self::MultiSession => "multi-session",
        }
    }
}

/// Result of one `brain-autokb-grade` split draw, exposing the exact 52-bit draw value for audits.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SplitDraw {
    pub split: KnowledgeSplit,
    pub top52: u64,
    pub draw: f64,
    pub seed: u64,
    pub epoch: u64,
    pub family: SplitFamily,
}

/// Require a non-empty cluster identifier (matching `requirePublicCluster` in `datasets.ts`).
pub fn require_public_cluster(cluster: &str) -> Result<String> {
    if cluster.trim().is_empty() {
        bail!("cluster identifier must not be empty");
    }
    Ok(cluster.to_string())
}

/// Core `brain-autokb-grade` split assignment returning both split side and uniform `[0, 1)` draw.
///
/// Key: `brainbench-split\0{seed}\0{epoch}\0{cluster}` -> SHA-256 -> first 8 bytes BE `u64 >> 12`
/// -> `(top52 as f64) / 4503599627370496.0 < 0.2` => `Holdout`, else `Dev`.
pub fn assign_split_with_draw(
    cluster: &str,
    epoch: u64,
    family: SplitFamily,
    seed: u64,
) -> Result<SplitDraw> {
    if cluster.is_empty() {
        bail!("assign_split refuses empty cluster");
    }
    if epoch == 0 {
        bail!("assign_split refuses epoch=0 (expected positive integer epoch >= 1)");
    }
    // `family` is validated by type (`SplitFamily`) and deliberately NOT mixed into `key`.
    let key = format!("brainbench-split\0{seed}\0{epoch}\0{cluster}");
    let digest = Sha256::digest(key.as_bytes());
    let first8: [u8; 8] = digest[0..8]
        .try_into()
        .expect("SHA-256 output is always 32 bytes");
    let top52 = u64::from_be_bytes(first8) >> 12;
    let draw = (top52 as f64) / SPLIT_DENOMINATOR;
    let split = if draw < HOLDOUT_SHARE {
        KnowledgeSplit::Holdout
    } else {
        KnowledgeSplit::Dev
    };
    Ok(SplitDraw {
        split,
        top52,
        draw,
        seed,
        epoch,
        family,
    })
}

/// Convenience wrapper matching `assignSplit(cluster, epoch, family, seed)` in `holdout.ts`.
pub fn assign_split(
    cluster: &str,
    epoch: u64,
    family: SplitFamily,
    seed: u64,
) -> Result<KnowledgeSplit> {
    Ok(assign_split_with_draw(cluster, epoch, family, seed)?.split)
}

/// UTF-16 code-unit variant matching `native/brain-autokb-grade/src/lib.rs` verbatim:
/// unpaired UTF-16 surrogates become `U+FFFD` before UTF-8 hashing.
pub fn assign_split_utf16(
    cluster_units: &[u16],
    epoch: u64,
    family: SplitFamily,
    seed: u64,
) -> Result<SplitDraw> {
    if cluster_units.is_empty() {
        bail!("assign_split_utf16 refuses empty cluster_units");
    }
    let decoded = String::from_utf16_lossy(cluster_units);
    assign_split_with_draw(&decoded, epoch, family, seed)
}

/// Validate a string family name and run [`assign_split`], rejecting unknown families.
pub fn assign_split_named_family(
    cluster: &str,
    epoch: u64,
    family: &str,
    seed: u64,
) -> Result<KnowledgeSplit> {
    let parsed_family = SplitFamily::parse(family)?;
    assign_split(cluster, epoch, parsed_family, seed)
}

// ---------------------------------------------------------------------------
// Dataset-specific cluster ID builders
// ---------------------------------------------------------------------------

/// `2wiki` / `hotpotqa` cluster ID: SHA-256 of compact JSON of sorted unique supporting-fact titles.
pub fn supporting_facts_cluster_id<S: AsRef<str>>(titles: &[S]) -> Result<String> {
    let unique: BTreeSet<&str> = titles
        .iter()
        .map(AsRef::as_ref)
        .filter(|t| !t.is_empty())
        .collect();
    if unique.is_empty() {
        bail!("supporting-fact titles must contain at least one non-empty title");
    }
    let sorted: Vec<&str> = unique.into_iter().collect();
    let json = serde_json::to_string(&sorted)?;
    Ok(sha256_hex(json.as_bytes()))
}

/// `scifact` cluster ID: SHA-256 of compact JSON of sorted unique qrel document IDs.
pub fn scifact_cluster_id<S: AsRef<str>>(qrel_doc_ids: &[S]) -> Result<String> {
    let unique: BTreeSet<&str> = qrel_doc_ids
        .iter()
        .map(AsRef::as_ref)
        .filter(|d| !d.is_empty())
        .collect();
    if unique.is_empty() {
        bail!("scifact qrel doc IDs must contain at least one non-empty doc id");
    }
    let sorted: Vec<&str> = unique.into_iter().collect();
    let json = serde_json::to_string(&sorted)?;
    Ok(sha256_hex(json.as_bytes()))
}

/// `locomo` cluster ID: sample ID validated through `require_public_cluster`.
pub fn locomo_cluster_id(sample_id: &str) -> Result<String> {
    require_public_cluster(sample_id)
}

/// Compute the deterministic `cluster_map_sha256` matching `khal-os/brain`'s `selectPublicSplit`
/// (`src/lib/bench/public-split.ts`): `sha256(JSON.stringify([[unit_id, cluster, split], ...]))`
/// in unit order.
pub fn compute_cluster_map_sha256(clusters: &[(&str, &str, KnowledgeSplit)]) -> Result<String> {
    let rows: Vec<(&str, &str, &str)> = clusters
        .iter()
        .map(|(id, cluster, split)| (*id, *cluster, split.as_str()))
        .collect();
    let json = serde_json::to_string(&rows)?;
    Ok(sha256_hex(json.as_bytes()))
}

// ---------------------------------------------------------------------------
// LongMemEval-S Union-Find Cluster Builder
// ---------------------------------------------------------------------------

/// Minimal LongMemEval-S record fields required for leak-free union-find clustering.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LongMemEvalItem {
    pub question_id: String,
    #[serde(default)]
    pub question_type: String,
    #[serde(default)]
    pub answer_session_ids: Vec<String>,
    #[serde(default)]
    pub haystack_session_ids: Vec<String>,
    #[serde(default)]
    pub haystack_sessions: Vec<Value>,
}

/// Assigned cluster + split for one LongMemEval-S item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongMemEvalSplitEntry {
    pub question_id: String,
    pub family: SplitFamily,
    pub cluster_id: String,
    pub split: KnowledgeSplit,
}

/// Summary returned by [`build_longmemeval_splits`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongMemEvalSplitReport {
    pub dataset_id: DatasetId,
    pub seed: u64,
    pub epoch: u64,
    pub total: usize,
    pub dev_count: usize,
    pub holdout_count: usize,
    pub component_count: usize,
    pub cluster_map_sha256: String,
    pub matches_expected_counts: Option<bool>,
    pub matches_expected_cluster_map_sha256: Option<bool>,
    pub entries: Vec<LongMemEvalSplitEntry>,
}

struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            rank: vec![0; n],
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let p = self.parent[x];
            self.parent[x] = self.parent[p];
            x = p;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        if self.rank[ra] < self.rank[rb] {
            self.parent[ra] = rb;
        } else if self.rank[ra] > self.rank[rb] {
            self.parent[rb] = ra;
        } else {
            self.parent[rb] = ra;
            self.rank[ra] += 1;
        }
    }
}

/// Build leak-free LongMemEval-S clusters via union-find over:
/// 1) every `answer_session_id` of each item, AND
/// 2) SHA-256 of compact JSON of each answer session's haystack entry (`haystack_sessions[idx]`).
///
/// Each connected component gets `cluster_id = sha256(JSON(sorted question_ids in component))`.
/// Abstention items (`_abs`) use `SplitFamily::Abstention` when calling [`assign_split`].
pub fn build_longmemeval_splits(
    items: &[LongMemEvalItem],
    seed: u64,
    epoch: u64,
    check_pinned_expectations: bool,
) -> Result<LongMemEvalSplitReport> {
    if items.is_empty() {
        bail!("LongMemEval-S item list is empty");
    }

    let mut uf = UnionFind::new(items.len());
    let mut sid_owner: HashMap<String, usize> = HashMap::new();
    let mut hash_owner: HashMap<String, usize> = HashMap::new();
    let mut seen_qids: BTreeSet<&str> = BTreeSet::new();

    for (idx, item) in items.iter().enumerate() {
        if item.question_id.trim().is_empty() {
            bail!("LongMemEval-S item at index {idx} has empty question_id");
        }
        if !seen_qids.insert(item.question_id.as_str()) {
            bail!("duplicate LongMemEval-S question_id `{}`", item.question_id);
        }

        if item.haystack_session_ids.len() != item.haystack_sessions.len() {
            bail!(
                "LongMemEval-S item `{}` has mismatched haystack_session_ids ({}) and haystack_sessions ({}) lengths",
                item.question_id,
                item.haystack_session_ids.len(),
                item.haystack_sessions.len()
            );
        }

        // Index this item's haystack sessions by session id for answer-session lookup.
        let mut session_by_id: HashMap<&str, &Value> = HashMap::new();
        for (sid, sess) in item
            .haystack_session_ids
            .iter()
            .zip(item.haystack_sessions.iter())
        {
            session_by_id.entry(sid.as_str()).or_insert(sess);
        }

        for ans_sid in &item.answer_session_ids {
            if ans_sid.is_empty() {
                continue;
            }
            let Some(sess_val) = session_by_id.get(ans_sid.as_str()) else {
                bail!(
                    "LongMemEval-S item `{}` references answer_session_id `{ans_sid}` missing from haystack_session_ids",
                    item.question_id
                );
            };
            if let Some(&prev) = sid_owner.get(ans_sid) {
                uf.union(idx, prev);
            } else {
                sid_owner.insert(ans_sid.clone(), idx);
            }
            let sess_json = serde_json::to_string(sess_val)?;
            let sess_hash = sha256_hex(sess_json.as_bytes());
            if let Some(&prev) = hash_owner.get(&sess_hash) {
                uf.union(idx, prev);
            } else {
                hash_owner.insert(sess_hash, idx);
            }
        }
    }

    // Group indices by connected component root.
    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..items.len() {
        let root = uf.find(idx);
        components.entry(root).or_default().push(idx);
    }

    // Compute cluster_id = sha256(JSON(sorted question_ids in component)).
    let mut item_cluster = vec![String::new(); items.len()];
    for members in components.values() {
        let mut qids: Vec<&str> = members
            .iter()
            .map(|&i| items[i].question_id.as_str())
            .collect();
        qids.sort_unstable();
        let cluster_id = sha256_hex(serde_json::to_string(&qids)?.as_bytes());
        for &i in members {
            item_cluster[i] = cluster_id.clone();
        }
    }

    let mut entries = Vec::with_capacity(items.len());
    let mut dev_count = 0usize;
    let mut holdout_count = 0usize;
    let mut cluster_sides: HashMap<&str, KnowledgeSplit> = HashMap::new();

    for (idx, item) in items.iter().enumerate() {
        let family = if item.question_id.ends_with("_abs") {
            SplitFamily::Abstention
        } else if item.question_type.trim().is_empty() {
            SplitFamily::SingleSession
        } else {
            SplitFamily::from_longmemeval(&item.question_id, &item.question_type)?
        };
        let cid = &item_cluster[idx];
        let split = assign_split(cid, epoch, family, seed)?;
        if let Some(&prev_side) = cluster_sides.get(cid.as_str())
            && prev_side != split
        {
            bail!(
                "split invariant violated: cluster `{cid}` landed on both Dev and Holdout!"
            );
        }
        cluster_sides.insert(cid.as_str(), split);
        match split {
            KnowledgeSplit::Dev => dev_count += 1,
            KnowledgeSplit::Holdout => holdout_count += 1,
        }
        entries.push(LongMemEvalSplitEntry {
            question_id: item.question_id.clone(),
            family,
            cluster_id: cid.clone(),
            split,
        });
    }

    let cluster_tuples: Vec<(&str, &str, KnowledgeSplit)> = entries
        .iter()
        .map(|e| (e.question_id.as_str(), e.cluster_id.as_str(), e.split))
        .collect();
    let cluster_map_sha256 = compute_cluster_map_sha256(&cluster_tuples)?;

    let pin = dataset_pin(DatasetId::LongMemEvalS);
    let matches_expected_counts = pin
        .expected_counts
        .map(|(exp_dev, exp_holdout, exp_total)| {
            dev_count == exp_dev && holdout_count == exp_holdout && items.len() == exp_total
        });
    let matches_expected_cluster_map_sha256 = pin
        .expected_cluster_map_sha256
        .map(|exp| cluster_map_sha256 == exp);

    if check_pinned_expectations && seed == BOOT_SEED && epoch == pin.epoch {
        if let Some((exp_dev, exp_holdout, exp_total)) = pin.expected_counts
            && (dev_count != exp_dev || holdout_count != exp_holdout || items.len() != exp_total)
        {
            bail!(
                "LongMemEval-S split count mismatch: expected dev={exp_dev}/holdout={exp_holdout}/total={exp_total}, got dev={dev_count}/holdout={holdout_count}/total={}",
                items.len()
            );
        }
        if let Some(exp_sha) = pin.expected_cluster_map_sha256
            && cluster_map_sha256 != exp_sha
        {
            bail!(
                "LongMemEval-S cluster_map_sha256 mismatch: expected {exp_sha}, got {cluster_map_sha256}"
            );
        }
    }

    Ok(LongMemEvalSplitReport {
        dataset_id: DatasetId::LongMemEvalS,
        seed,
        epoch,
        total: items.len(),
        dev_count,
        holdout_count,
        component_count: components.len(),
        cluster_map_sha256,
        matches_expected_counts,
        matches_expected_cluster_map_sha256,
        entries,
    })
}

/// Generic cluster-split verification record for `2wiki`, `hotpotqa`, `locomo`, `scifact`, or raw clusters.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GenericSplitInputItem {
    pub id: String,
    #[serde(default)]
    pub family: Option<String>,
    #[serde(default)]
    pub cluster: Option<String>,
    #[serde(default)]
    pub supporting_fact_titles: Vec<String>,
    #[serde(default)]
    pub qrel_doc_ids: Vec<String>,
    #[serde(default)]
    pub sample_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenericSplitReport {
    pub dataset_id: DatasetId,
    pub seed: u64,
    pub epoch: u64,
    pub total: usize,
    pub dev_count: usize,
    pub holdout_count: usize,
    pub unique_clusters: usize,
    pub cluster_map_sha256: String,
}

/// Compute and verify deterministic Dev/Holdout splits for `2wiki`, `hotpotqa`, `locomo`, or `scifact`.
pub fn build_generic_dataset_splits(
    dataset_id: DatasetId,
    items: &[GenericSplitInputItem],
    seed: u64,
    epoch: u64,
    allow_quarantined_internal: bool,
) -> Result<GenericSplitReport> {
    let pin = dataset_pin(dataset_id);
    pin.ensure_usable(allow_quarantined_internal)?;
    if items.is_empty() {
        bail!("dataset `{}` split input is empty", dataset_id.as_str());
    }

    let mut cluster_tuples: Vec<(String, String, KnowledgeSplit)> = Vec::with_capacity(items.len());
    let mut cluster_sides: HashMap<String, KnowledgeSplit> = HashMap::new();
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    let mut dev_count = 0usize;
    let mut holdout_count = 0usize;

    for (idx, item) in items.iter().enumerate() {
        if item.id.trim().is_empty() {
            bail!("item at index {idx} has empty id");
        }
        if !seen_ids.insert(item.id.as_str()) {
            bail!(
                "duplicate {} split item id `{}`",
                dataset_id.as_str(),
                item.id
            );
        }
        let cluster = if let Some(explicit) = &item.cluster {
            require_public_cluster(explicit)?
        } else {
            match dataset_id {
                DatasetId::TwoWiki | DatasetId::HotpotQa => {
                    supporting_facts_cluster_id(&item.supporting_fact_titles)?
                }
                DatasetId::SciFact => scifact_cluster_id(&item.qrel_doc_ids)?,
                DatasetId::Locomo => locomo_cluster_id(
                    item.sample_id
                        .as_deref()
                        .unwrap_or(item.id.as_str()),
                )?,
                DatasetId::LongMemEvalS => {
                    bail!("use build_longmemeval_splits for longmemeval_s items")
                }
            }
        };

        let family = match (&item.family, dataset_id) {
            (Some(f), _) => SplitFamily::parse(f)?,
            (None, DatasetId::TwoWiki | DatasetId::HotpotQa) => SplitFamily::MultiHop,
            (None, DatasetId::SciFact) => SplitFamily::SourceLookup,
            (None, DatasetId::Locomo) => SplitFamily::SingleSession,
            (None, DatasetId::LongMemEvalS) => SplitFamily::SingleSession,
        };

        let split = assign_split(&cluster, epoch, family, seed)?;
        if let Some(&prev) = cluster_sides.get(&cluster)
            && prev != split
        {
            bail!("cluster `{cluster}` straddled Dev and Holdout");
        }
        cluster_sides.insert(cluster.clone(), split);
        cluster_tuples.push((item.id.clone(), cluster, split));
        match split {
            KnowledgeSplit::Dev => dev_count += 1,
            KnowledgeSplit::Holdout => holdout_count += 1,
        }
    }

    let tuple_refs: Vec<(&str, &str, KnowledgeSplit)> = cluster_tuples
        .iter()
        .map(|(id, cl, sp)| (id.as_str(), cl.as_str(), *sp))
        .collect();
    let cluster_map_sha256 = compute_cluster_map_sha256(&tuple_refs)?;
    Ok(GenericSplitReport {
        dataset_id,
        seed,
        epoch,
        total: items.len(),
        dev_count,
        holdout_count,
        unique_clusters: cluster_sides.len(),
        cluster_map_sha256,
    })
}
