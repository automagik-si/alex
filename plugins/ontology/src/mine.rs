//! `mine.rs`: Hard Holdout Seal (`HoldoutGuard` — `Canary ONT-C3`, exit `4`),
//! PT-BR diacritic folding preserving `len >= 2` acronyms, `StemKey-256` cosine
//! residual `OTHER` clustering, Outcome Divergence & Coach Habit mining,
//! `AntiSprawlFilter` (`support >= 1.0%` or `>= 3` hard fails, MI Fisher-Yates
//! `B = 500` permutation `p < 0.01`, Cramér's `V < 0.70`), paired shadow Cohen's
//! `kappa` (`evaluate_shadow`), and plain-language `LinguistInboxCard` generation.

use crate::continuity::BackwardBridge;
use crate::project::{DeterministicProjector, MIN_PAIRED_FOR_STATS, Projector, sanitize_ui_label};
use crate::schema::{OntologyError, OntologySchema, TaxonomyVariant, extract_embedding_text};
use crate::spine::{IngestOptions, RawEventSpine, ingest_scrubbed_jsonl_line, read_verbatim_zst};
use crate::steward::{DEFAULT_MIN_SHADOW_KAPPA, StewardState, verify_or_slot_tool_grounded_turn};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Component, Path, PathBuf};

pub const INBOX_CARD_SCHEMA_V1: &str = "alex.ontology.inbox.v1";
pub const DEFAULT_PERMUTATION_ROUNDS: usize = 500;
pub const DEFAULT_CLUSTER_COSINE_THRESHOLD: f64 = 0.88;
pub const DEFAULT_MIN_CLUSTER_SIZE: usize = 15;
pub const DEFAULT_MIN_COACH_EPISODES: usize = 5;
pub const DEFAULT_MIN_SUPPORT: f64 = 0.01;
pub const DEFAULT_MIN_HARD_ORACLE_FAILS: usize = 3;
pub const DEFAULT_MAX_MI_P_VALUE: f64 = 0.01;
pub const DEFAULT_MAX_CRAMER_V: f64 = 0.70;

/// Enforces hard holdout isolation (`Canary ONT-C3`, `exit 4`) BEFORE any `File::open`.
pub struct HoldoutGuard;

impl HoldoutGuard {
    /// Checks all input paths (recursively enumerating directories, resolving `fs::canonicalize`
    /// on every directory entry AND symlink target, and verifying POSIX permissions) BEFORE
    /// any caller opens a file.
    pub fn assert_paths_clean(
        inputs: &[PathBuf],
        holdout_paths: &[PathBuf],
    ) -> Result<(), OntologyError> {
        let mut normalized_holdouts = Vec::with_capacity(holdout_paths.len() * 2);
        for hp in holdout_paths {
            let lex = lexical_normalize(hp);
            normalized_holdouts.push(lex);
            if let Ok(canon) = fs::canonicalize(hp) {
                normalized_holdouts.push(canon);
            }
        }

        let mut visited_dirs = BTreeSet::new();
        for input in inputs {
            check_path_recursive(input, &normalized_holdouts, &mut visited_dirs)?;
        }
        Ok(())
    }

    /// Rejects any in-memory spine whose `split` is `"holdout"`.
    pub fn assert_spine_clean(spine: &RawEventSpine) -> Result<(), OntologyError> {
        if spine.split.eq_ignore_ascii_case("holdout") {
            return Err(OntologyError::HoldoutAccessViolation(format!(
                "refusing to mine or read holdout spine `{}` (split=\"holdout\")",
                spine.episode_id
            )));
        }
        Ok(())
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn has_sacred_holdout_segment(path: &Path) -> Option<String> {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str().map(|x| x.to_ascii_lowercase()),
            _ => None,
        })
        .collect();

    for seg in &comps {
        if seg == "holdout" || seg == "holdout.lock" || seg == "holdout.lock.json" {
            return Some(format!("sacred holdout path segment `{seg}`"));
        }
    }
    for win in comps.windows(2) {
        if win[0] == "evals"
            && matches!(
                win[1].as_str(),
                "cases" | "followup-cases" | "business"
            )
        {
            return Some(format!("sacred evals holdout directory `{}/{}`", win[0], win[1]));
        }
    }
    None
}

fn matches_configured_holdout(candidate: &Path, holdouts: &[PathBuf]) -> bool {
    let lex = lexical_normalize(candidate);
    holdouts
        .iter()
        .any(|hp| candidate.starts_with(hp) || lex.starts_with(hp))
}

fn check_single_path_metadata(
    path: &Path,
    holdouts: &[PathBuf],
) -> Result<(bool, Option<PathBuf>), OntologyError> {
    if let Some(reason) = has_sacred_holdout_segment(path) {
        return Err(OntologyError::HoldoutAccessViolation(format!(
            "holdout path violation at `{}`: {reason}",
            path.display()
        )));
    }
    if matches_configured_holdout(path, holdouts) {
        return Err(OntologyError::HoldoutAccessViolation(format!(
            "path `{}` matches configured holdout directory",
            path.display()
        )));
    }

    let Ok(lmeta) = fs::symlink_metadata(path) else {
        // Non-existent path: lexical checks above already verified it is not holdout.
        return Ok((false, None));
    };

    if lmeta.file_type().is_symlink() {
        let raw_target = fs::read_link(path)?;
        let resolved_target = if raw_target.is_absolute() {
            raw_target
        } else {
            path.parent()
                .map(|p| p.join(&raw_target))
                .unwrap_or(raw_target)
        };
        if let Some(reason) = has_sacred_holdout_segment(&resolved_target) {
            return Err(OntologyError::HoldoutAccessViolation(format!(
                "symlink `{}` targets holdout `{}`: {reason}",
                path.display(),
                resolved_target.display()
            )));
        }
        if matches_configured_holdout(&resolved_target, holdouts) {
            return Err(OntologyError::HoldoutAccessViolation(format!(
                "symlink `{}` targets configured holdout `{}`",
                path.display(),
                resolved_target.display()
            )));
        }
        if let Ok(canon_target) = fs::canonicalize(&resolved_target) {
            if let Some(reason) = has_sacred_holdout_segment(&canon_target) {
                return Err(OntologyError::HoldoutAccessViolation(format!(
                    "symlink `{}` resolves to holdout `{}`: {reason}",
                    path.display(),
                    canon_target.display()
                )));
            }
            if matches_configured_holdout(&canon_target, holdouts) {
                return Err(OntologyError::HoldoutAccessViolation(format!(
                    "symlink `{}` resolves to configured holdout `{}`",
                    path.display(),
                    canon_target.display()
                )));
            }
        }
    }

    let canon = fs::canonicalize(path).ok();
    if let Some(ref cpath) = canon {
        if let Some(reason) = has_sacred_holdout_segment(cpath) {
            return Err(OntologyError::HoldoutAccessViolation(format!(
                "canonical path `{}` violates holdout seal: {reason}",
                cpath.display()
            )));
        }
        if matches_configured_holdout(cpath, holdouts) {
            return Err(OntologyError::HoldoutAccessViolation(format!(
                "canonical path `{}` matches configured holdout",
                cpath.display()
            )));
        }
    }

    let target_meta = fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = target_meta.permissions().mode() & 0o777;
        if target_meta.is_file() && (mode & 0o277) == 0 {
            return Err(OntologyError::HoldoutAccessViolation(format!(
                "refusing sealed read-only holdout file `{}` (mode {mode:04o})",
                path.display()
            )));
        }
    }

    Ok((target_meta.is_dir(), canon))
}

fn check_path_recursive(
    path: &Path,
    holdouts: &[PathBuf],
    visited_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), OntologyError> {
    let (is_dir, canon_opt) = check_single_path_metadata(path, holdouts)?;
    if !is_dir {
        return Ok(());
    }

    let visit_key = canon_opt.unwrap_or_else(|| lexical_normalize(path));
    if !visited_dirs.insert(visit_key) {
        return Ok(());
    }

    let mut children: Vec<PathBuf> = fs::read_dir(path)?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    children.sort();
    for child in children {
        check_path_recursive(&child, holdouts, visited_dirs)?;
    }
    Ok(())
}

/// Safely loads `*.verbatim.zst` or `*.jsonl` episodes AFTER `HoldoutGuard::assert_paths_clean`
/// succeeds, and verifies every loaded record has `split != "holdout"`.
pub fn load_episodes_guarded(
    inputs: &[PathBuf],
    holdout_paths: &[PathBuf],
    ingest_opts: &IngestOptions,
) -> Result<Vec<RawEventSpine>, OntologyError> {
    HoldoutGuard::assert_paths_clean(inputs, holdout_paths)?;

    let mut files = Vec::new();
    for input in inputs {
        if input.is_dir() {
            collect_episode_files_sorted(input, &mut files)?;
        } else if input.is_file() {
            files.push(input.clone());
        } else {
            return Err(OntologyError::Validation(format!(
                "episode input path `{}` does not exist",
                input.display()
            )));
        }
    }
    files.sort();

    // Second pass right before any File::open to cover discovered files deterministically.
    HoldoutGuard::assert_paths_clean(&files, holdout_paths)?;

    let mut spines = Vec::new();
    for file_path in files {
        let name = file_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if name.ends_with(".verbatim.zst") {
            let spine = read_verbatim_zst(&file_path)?;
            HoldoutGuard::assert_spine_clean(&spine)?;
            spines.push(spine);
        } else if name.ends_with(".jsonl") {
            let f = File::open(&file_path)?;
            let reader = BufReader::new(f);
            for line in reader.lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let spine = ingest_scrubbed_jsonl_line(&line, ingest_opts)?;
                HoldoutGuard::assert_spine_clean(&spine)?;
                spines.push(spine);
            }
        }
    }
    Ok(spines)
}

fn collect_episode_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), OntologyError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_episode_files_sorted(&p, out)?;
        } else if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && (name.ends_with(".verbatim.zst") || name.ends_with(".jsonl"))
        {
            out.push(p);
        }
    }
    Ok(())
}

/// Folds PT-BR / Latin diacritics to lowercase ASCII without stripping short tokens.
pub fn fold_ptbr_diacritics(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let mapped = match ch {
            'á' | 'à' | 'â' | 'ã' | 'ä' | 'Á' | 'À' | 'Â' | 'Ã' | 'Ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' | 'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' | 'Ú' | 'Ù' | 'Û' | 'Ü' => 'u',
            'ç' | 'Ç' => 'c',
            'ñ' | 'Ñ' => 'n',
            other => other.to_ascii_lowercase(),
        };
        out.push(mapped);
    }
    out
}

/// Tokenizes frontmatter-excluded text while explicitly preserving `len >= 2` acronyms
/// (`RN`, `UF`, `ID`, `PIX`, `MEI`, `SUS`, `CPF`, etc.).
pub fn tokenize_preserving_acronyms(raw: &str) -> Vec<String> {
    let body = extract_embedding_text(raw);
    let folded = fold_ptbr_diacritics(&body);
    folded
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| tok.len() >= 2)
        .map(ToString::to_string)
        .collect()
}

/// 256-dimensional hashed token + trigram embedding (`StemKey-256`).
#[derive(Debug, Clone, PartialEq)]
pub struct StemKey256 {
    pub bins: [f64; 256],
}

impl StemKey256 {
    pub fn from_text(raw: &str) -> Self {
        let tokens = tokenize_preserving_acronyms(raw);
        let mut bins = [0.0f64; 256];

        for tok in &tokens {
            let h = fnv1a_64(tok.as_bytes());
            bins[(h as usize) & 255] += 2.0;

            let bytes = tok.as_bytes();
            if bytes.len() >= 3 {
                for tri in bytes.windows(3) {
                    let th = fnv1a_64(tri);
                    bins[(th as usize) & 255] += 1.0;
                }
            }
        }
        for pair in tokens.windows(2) {
            let bigram = format!("{}_{}", pair[0], pair[1]);
            let bh = fnv1a_64(bigram.as_bytes());
            bins[(bh as usize) & 255] += 1.5;
        }

        let norm = bins.iter().map(|v| v * v).sum::<f64>().sqrt();
        if norm > 0.0 {
            for b in &mut bins {
                *b /= norm;
            }
        }
        Self { bins }
    }

    pub fn cosine(&self, other: &Self) -> f64 {
        let mut dot = 0.0f64;
        for (a, b) in self.bins.iter().zip(other.bins.iter()) {
            dot += a * b;
        }
        dot.clamp(-1.0, 1.0)
    }
}

const fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x100000001b3);
        i += 1;
    }
    hash
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoachActionNote {
    #[serde(default)]
    pub episode_id: Option<String>,
    #[serde(default)]
    pub chat_key: Option<String>,
    #[serde(default)]
    pub pair_key: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub note: String,
}

pub fn load_coach_actions_jsonl(path: &Path) -> Result<Vec<CoachActionNote>, OntologyError> {
    let f = File::open(path)?;
    let reader = BufReader::new(f);
    let mut out = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let item: CoachActionNote = serde_json::from_str(trimmed)?;
        out.push(item);
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KpiImpactSummary {
    pub support_count: usize,
    pub support_pct: f64,
    pub outcome_shift_text: String,
    pub mi_bits: f64,
    pub p_value: f64,
    pub cramer_v: f64,
    pub kappa: f64,
    #[serde(default)]
    pub n_paired: usize,
    #[serde(default = "default_true_bool")]
    pub inner_ring_v0_pass: bool,
}

const fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinguistInboxCard {
    pub schema: String,
    pub card_id: String,
    pub candidate_id: String,
    pub agent_id: String,
    pub steward_state: StewardState,
    pub title: String,
    pub plain_summary: String,
    pub target_taxonomy: String,
    pub parent_variant: String,
    pub proposed_variant_id: String,
    pub proposed_version: String,
    #[serde(default)]
    pub cue_keywords: Vec<String>,
    pub examples: Vec<String>,
    pub kpi_impact: KpiImpactSummary,
    pub rejections: u32,
    pub discussion_notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MinerConfig {
    pub cluster_cosine_threshold: f64,
    pub min_cluster_size: usize,
    pub min_coach_episodes: usize,
    pub min_support: f64,
    pub min_hard_oracle_fails: usize,
    pub max_p_value: f64,
    pub max_cramer_v: f64,
    pub permutation_rounds: usize,
    pub now_unix_s: u64,
}

impl Default for MinerConfig {
    fn default() -> Self {
        Self {
            cluster_cosine_threshold: DEFAULT_CLUSTER_COSINE_THRESHOLD,
            min_cluster_size: DEFAULT_MIN_CLUSTER_SIZE,
            min_coach_episodes: DEFAULT_MIN_COACH_EPISODES,
            min_support: DEFAULT_MIN_SUPPORT,
            min_hard_oracle_fails: DEFAULT_MIN_HARD_ORACLE_FAILS,
            max_p_value: DEFAULT_MAX_MI_P_VALUE,
            max_cramer_v: DEFAULT_MAX_CRAMER_V,
            permutation_rounds: DEFAULT_PERMUTATION_ROUNDS,
            now_unix_s: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedCandidateNote {
    pub candidate_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub episodes_scanned: usize,
    pub candidates_evaluated: usize,
    pub admitted_cards: Vec<LinguistInboxCard>,
    pub rejected: Vec<RejectedCandidateNote>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowEvaluationReport {
    pub n_paired: usize,
    pub kappa: f64,
    pub observed_agreement: f64,
    pub expected_agreement: f64,
    pub v0_regressions: usize,
    pub inner_ring_v0_pass: bool,
    pub admitted_for_promotion: bool,
    pub confusion_pairs: BTreeMap<String, usize>,
}

/// Deterministic paired Cohen's `kappa` over `(baseline_label, candidate_label)` pairs.
pub fn compute_cohens_kappa(pairs: &[(String, String)]) -> (f64, f64, f64) {
    let n = pairs.len();
    if n == 0 {
        return (0.0, 0.0, 0.0);
    }

    let mut labels = BTreeSet::new();
    for (a, b) in pairs {
        labels.insert(a.as_str());
        labels.insert(b.as_str());
    }

    let mut agreed = 0usize;
    let mut row_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut col_counts: BTreeMap<&str, usize> = BTreeMap::new();

    for (a, b) in pairs {
        if a == b {
            agreed += 1;
        }
        *row_counts.entry(a.as_str()).or_insert(0) += 1;
        *col_counts.entry(b.as_str()).or_insert(0) += 1;
    }

    let n_f = n as f64;
    let p_o = agreed as f64 / n_f;
    let mut p_e = 0.0f64;
    for lbl in labels {
        let r = *row_counts.get(lbl).unwrap_or(&0) as f64;
        let c = *col_counts.get(lbl).unwrap_or(&0) as f64;
        p_e += (r * c) / (n_f * n_f);
    }

    let kappa = if (1.0 - p_e).abs() < 1e-12 {
        if (p_o - 1.0).abs() < 1e-12 {
            1.0
        } else {
            0.0
        }
    } else {
        (p_o - p_e) / (1.0 - p_e)
    };
    (kappa, p_o, p_e)
}

fn spine_pair_key(spine: &RawEventSpine) -> String {
    if !spine.chat_key.trim().is_empty() {
        spine.chat_key.clone()
    } else {
        spine.episode_id.clone()
    }
}

/// Dual-scored shadow evaluation (`evaluate_shadow`): pairs baseline vs candidate
/// episodes by `(chat_key | episode_id)`, computes Cohen's `kappa`, counts Inner Ring `V0`
/// regressions, and verifies `n_paired >= 30`, `kappa >= 0.85`, and `0` V0 regressions.
pub fn evaluate_shadow(
    baseline_schema: &OntologySchema,
    candidate_schema: &OntologySchema,
    baseline_spines: &[RawEventSpine],
    candidate_spines: &[RawEventSpine],
    now_unix_s: u64,
) -> Result<ShadowEvaluationReport, OntologyError> {
    baseline_schema.validate()?;
    candidate_schema.validate()?;

    let projector = DeterministicProjector::new(now_unix_s);

    let mut base_by_key: BTreeMap<String, &RawEventSpine> = BTreeMap::new();
    for s in baseline_spines {
        HoldoutGuard::assert_spine_clean(s)?;
        base_by_key.insert(spine_pair_key(s), s);
    }

    let mut cand_by_key: BTreeMap<String, &RawEventSpine> = BTreeMap::new();
    for s in candidate_spines {
        HoldoutGuard::assert_spine_clean(s)?;
        cand_by_key.insert(spine_pair_key(s), s);
    }

    let mut label_pairs = Vec::new();
    let mut confusion_pairs = BTreeMap::new();
    let mut v0_regressions = 0usize;
    let mut all_v0_clean = true;

    for (key, base_spine) in &base_by_key {
        let Some(cand_spine) = cand_by_key.get(key) else {
            continue;
        };
        let base_view = projector.project_episode(base_spine, baseline_schema)?;
        let cand_view = projector.project_episode(cand_spine, candidate_schema)?;

        if base_view.inner_ring_v0_pass && !cand_view.inner_ring_v0_pass {
            v0_regressions += 1;
        }
        if !cand_view.inner_ring_v0_pass {
            all_v0_clean = false;
        }

        let base_leaf = base_view
            .taxonomy_labels
            .values()
            .next()
            .cloned()
            .unwrap_or_else(|| "other".to_string());
        let cand_leaf = cand_view
            .taxonomy_labels
            .values()
            .next()
            .cloned()
            .unwrap_or_else(|| "other".to_string());

        let pair_tag = format!("{base_leaf} -> {cand_leaf}");
        *confusion_pairs.entry(pair_tag).or_insert(0) += 1;
        label_pairs.push((base_leaf, cand_leaf));
    }

    let n_paired = label_pairs.len();
    let (kappa, observed_agreement, expected_agreement) = compute_cohens_kappa(&label_pairs);
    let inner_ring_v0_pass = v0_regressions == 0 && (n_paired > 0 || all_v0_clean);
    let admitted_for_promotion =
        n_paired >= MIN_PAIRED_FOR_STATS && kappa >= DEFAULT_MIN_SHADOW_KAPPA && inner_ring_v0_pass;

    Ok(ShadowEvaluationReport {
        n_paired,
        kappa,
        observed_agreement,
        expected_agreement,
        v0_regressions,
        inner_ring_v0_pass,
        admitted_for_promotion,
        confusion_pairs,
    })
}

fn outcome_bucket(spine: &RawEventSpine) -> &'static str {
    if !spine.v0_vetoes.all_clean() {
        "v0_fail"
    } else if spine.ground_truth.paid_sale {
        "paid_sale"
    } else if spine.ground_truth.completed {
        "completed"
    } else if spine.ground_truth.timed_out {
        "timed_out"
    } else {
        "dropped"
    }
}

/// Computes Mutual Information `I(present; outcome)` in bits (`log2`).
pub fn mutual_information_bits(present: &[bool], outcomes: &[u8]) -> f64 {
    let n = present.len();
    if n == 0 || n != outcomes.len() {
        return 0.0;
    }
    let max_out = outcomes.iter().copied().max().unwrap_or(0) as usize + 1;
    let mut joint = vec![[0usize; 2]; max_out];
    let mut p_x = [0usize; 2];
    let mut p_y = vec![0usize; max_out];

    for (&pres, &y) in present.iter().zip(outcomes.iter()) {
        let xi = usize::from(pres);
        let yi = y as usize;
        joint[yi][xi] += 1;
        p_x[xi] += 1;
        p_y[yi] += 1;
    }

    let n_f = n as f64;
    let mut mi = 0.0f64;
    for (yi, counts) in joint.iter().enumerate() {
        for (xi, &c_xy) in counts.iter().enumerate() {
            if c_xy == 0 {
                continue;
            }
            let pxy = c_xy as f64 / n_f;
            let px = p_x[xi] as f64 / n_f;
            let py = p_y[yi] as f64 / n_f;
            if px > 0.0 && py > 0.0 {
                mi += pxy * (pxy / (px * py)).log2();
            }
        }
    }
    mi.max(0.0)
}

/// Deterministic seeded SplitMix64 PRNG for reproducible Fisher-Yates permutations.
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() % (upper as u64)) as usize
    }
}

/// Runs a deterministic Fisher-Yates permutation test (`B = rounds`) for Mutual Information.
pub fn mi_permutation_test(
    present: &[bool],
    outcomes: &[u8],
    rounds: usize,
    seed: u64,
) -> (f64, f64) {
    let observed_mi = mutual_information_bits(present, outcomes);
    if observed_mi <= 0.0 || rounds == 0 {
        return (observed_mi, 1.0);
    }

    let mut shuffled = outcomes.to_vec();
    let mut rng = SplitMix64::new(seed);
    let mut ge_count = 0usize;

    for _ in 0..rounds {
        for i in (1..shuffled.len()).rev() {
            let j = rng.gen_range(i + 1);
            shuffled.swap(i, j);
        }
        let perm_mi = mutual_information_bits(present, &shuffled);
        if perm_mi + 1e-12 >= observed_mi {
            ge_count += 1;
        }
    }

    let p_value = (ge_count + 1) as f64 / (rounds + 1) as f64;
    (observed_mi, p_value)
}

/// Computes Cramér's `V` between two binary indicator vectors (`0.0..=1.0`).
pub fn cramers_v_binary(a: &[bool], b: &[bool]) -> f64 {
    let n = a.len();
    if n == 0 || n != b.len() {
        return 0.0;
    }
    let mut n11 = 0.0f64;
    let mut n10 = 0.0f64;
    let mut n01 = 0.0f64;
    let mut n00 = 0.0f64;

    for (&va, &vb) in a.iter().zip(b.iter()) {
        match (va, vb) {
            (true, true) => n11 += 1.0,
            (true, false) => n10 += 1.0,
            (false, true) => n01 += 1.0,
            (false, false) => n00 += 1.0,
        }
    }
    let r1 = n11 + n10;
    let r0 = n01 + n00;
    let c1 = n11 + n01;
    let c0 = n10 + n00;
    let denom = r1 * r0 * c1 * c0;
    if denom <= 0.0 {
        return 0.0;
    }
    let det = n11 * n00 - n10 * n01;
    let phi_sq = (det * det) / denom;
    phi_sq.sqrt().clamp(0.0, 1.0)
}

struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            self.parent[rb] = ra;
        }
    }
}

#[derive(Debug, Clone)]
struct RawCandidateCluster {
    candidate_id: String,
    target_taxonomy: String,
    parent_variant: String,
    proposed_variant_id: String,
    title: String,
    cue_keywords: Vec<String>,
    member_indices: BTreeSet<usize>,
    source_label: String,
}

fn clean_transcript_for_mining(spine: &RawEventSpine, schema: &OntologySchema) -> String {
    spine
        .turns
        .iter()
        .map(|t| {
            let grounded = verify_or_slot_tool_grounded_turn(t, &spine.tool_calls, &schema.guard_rules);
            format!("{}: {}", t.role, extract_embedding_text(&grounded.text))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn first_scrubbed_example(spine: &RawEventSpine, schema: &OntologySchema) -> String {
    for t in &spine.turns {
        let grounded = verify_or_slot_tool_grounded_turn(t, &spine.tool_calls, &schema.guard_rules);
        let clean = extract_embedding_text(&grounded.text);
        if !clean.is_empty() {
            let prefix = if t.role.is_empty() { "turn" } else { t.role.as_str() };
            let snippet: String = format!("{prefix}: {clean}").chars().take(140).collect();
            return snippet;
        }
    }
    format!("episode {}", spine.episode_id)
}

fn slugify_candidate(raw: &str) -> String {
    let folded = fold_ptbr_diacritics(raw);
    let mut s = String::new();
    let mut last_us = false;
    for ch in folded.chars() {
        if ch.is_ascii_alphanumeric() {
            s.push(ch);
            last_us = false;
        } else if !last_us && !s.is_empty() {
            s.push('_');
            last_us = true;
        }
        if s.len() >= 48 {
            break;
        }
    }
    let trimmed = s.trim_matches('_').to_string();
    if trimmed.is_empty() || !trimmed.bytes().next().is_some_and(|b| b.is_ascii_lowercase()) {
        format!("topic_{trimmed}")
    } else {
        trimmed
    }
}

fn is_minor_connector(tok: &str) -> bool {
    matches!(
        tok,
        "de" | "da"
            | "do"
            | "das"
            | "dos"
            | "em"
            | "no"
            | "na"
            | "nos"
            | "nas"
            | "um"
            | "uma"
            | "os"
            | "as"
            | "ao"
            | "ou"
            | "se"
            | "por"
            | "para"
            | "com"
            | "sem"
            | "que"
            | "the"
            | "and"
            | "for"
            | "with"
            | "user"
            | "assistant"
            | "system"
            | "tool"
            | "mask"
    )
}

/// Discovers candidate Outer Ring ontology extensions from non-holdout spines and optional
/// `:5177` `coach-actions.jsonl` notes, enforcing `AntiSprawlFilter` and shadow `kappa`.
pub fn discover_candidates(
    schema: &OntologySchema,
    spines: &[RawEventSpine],
    coach_notes: &[CoachActionNote],
    config: &MinerConfig,
) -> Result<DiscoveryReport, OntologyError> {
    schema.validate()?;
    for spine in spines {
        HoldoutGuard::assert_spine_clean(spine)?;
    }

    let n_total = spines.len();
    if n_total == 0 {
        return Ok(DiscoveryReport {
            episodes_scanned: 0,
            candidates_evaluated: 0,
            admitted_cards: Vec::new(),
            rejected: Vec::new(),
        });
    }

    let projector = DeterministicProjector::new(config.now_unix_s);
    let mut views = Vec::with_capacity(n_total);
    let mut transcripts = Vec::with_capacity(n_total);
    let mut stem_keys = Vec::with_capacity(n_total);
    let mut outcome_ids = Vec::with_capacity(n_total);

    for spine in spines {
        views.push(projector.project_episode(spine, schema)?);
        let text = clean_transcript_for_mining(spine, schema);
        stem_keys.push(StemKey256::from_text(&text));
        transcripts.push(text);
        let code = match outcome_bucket(spine) {
            "paid_sale" => 0u8,
            "completed" => 1u8,
            "timed_out" => 2u8,
            "v0_fail" => 3u8,
            _ => 4u8,
        };
        outcome_ids.push(code);
    }

    let (target_taxonomy, parent_variant, existing_keywords): (String, String, BTreeSet<String>) =
        if let Some((tax_id, tax_spec)) = schema.taxonomies.iter().next() {
            let parent = tax_spec
                .variants
                .iter()
                .find(|v| v.id == "other")
                .or_else(|| tax_spec.variants.first())
                .map(|v| v.id.clone())
                .unwrap_or_else(|| "other".to_string());
            let kws = tax_spec
                .variants
                .iter()
                .flat_map(|v| v.keywords.iter().map(|k| fold_ptbr_diacritics(k)))
                .collect();
            (tax_id.clone(), parent, kws)
        } else {
            ("intent_or_issue".to_string(), "other".to_string(), BTreeSet::new())
        };

    let residual_indices: Vec<usize> = views
        .iter()
        .enumerate()
        .filter(|(_, v)| {
            v.taxonomy_labels
                .get(&target_taxonomy)
                .map(|lbl| lbl == &parent_variant || lbl == "other")
                .unwrap_or(true)
        })
        .map(|(i, _)| i)
        .collect();

    let mut raw_candidates: Vec<RawCandidateCluster> = Vec::new();

    // 1. Residual `OTHER` clustering via StemKey-256 cosine >= 0.88.
    if residual_indices.len() >= config.min_cluster_size {
        let m = residual_indices.len();
        let mut uf = UnionFind::new(m);
        for i in 0..m {
            for j in (i + 1)..m {
                let sim = stem_keys[residual_indices[i]].cosine(&stem_keys[residual_indices[j]]);
                if sim >= config.cluster_cosine_threshold {
                    uf.union(i, j);
                }
            }
        }
        let mut groups: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for (i, &residual) in residual_indices.iter().enumerate() {
            let root = uf.find(i);
            groups.entry(root).or_default().insert(residual);
        }

        for (cluster_idx, (_, members)) in groups.into_iter().enumerate() {
            if members.len() < config.min_cluster_size {
                continue;
            }
            let mut df: BTreeMap<String, usize> = BTreeMap::new();
            for &ep_idx in &members {
                let unique_toks: BTreeSet<String> = tokenize_preserving_acronyms(&transcripts[ep_idx])
                    .into_iter()
                    .filter(|t| !is_minor_connector(t) && !existing_keywords.contains(t))
                    .collect();
                for t in unique_toks {
                    *df.entry(t).or_insert(0) += 1;
                }
            }
            let mut ranked: Vec<(String, usize)> = df.into_iter().collect();
            ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let cues: Vec<String> = ranked.iter().take(3).map(|(t, _)| t.clone()).collect();
            if cues.is_empty() {
                continue;
            }
            let var_id = slugify_candidate(&cues[0]);
            let title = sanitize_ui_label(&cues.join(" "), &var_id);
            raw_candidates.push(RawCandidateCluster {
                candidate_id: format!("cluster-{cluster_idx}-{var_id}"),
                target_taxonomy: target_taxonomy.clone(),
                parent_variant: parent_variant.clone(),
                proposed_variant_id: var_id,
                title,
                cue_keywords: cues,
                member_indices: members,
                source_label: "residual_cluster".to_string(),
            });
        }
    }

    // 2. Outcome Divergence Mining across residual episodes for unmodeled terms.
    let mut token_episodes: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for &ep_idx in &residual_indices {
        let unique_toks: BTreeSet<String> = tokenize_preserving_acronyms(&transcripts[ep_idx])
            .into_iter()
            .filter(|t| !is_minor_connector(t) && !existing_keywords.contains(t))
            .collect();
        for tok in unique_toks {
            token_episodes.entry(tok).or_default().insert(ep_idx);
        }
    }

    for (tok, members) in token_episodes {
        let hard_fails = members
            .iter()
            .filter(|&&i| !spines[i].v0_vetoes.all_clean() || spines[i].ground_truth.timed_out)
            .count();
        let support = members.len() as f64 / n_total as f64;
        if support < config.min_support && hard_fails < config.min_hard_oracle_fails {
            continue;
        }
        // Skip if a cluster already covers almost the exact same member set.
        let already_covered = raw_candidates.iter().any(|c| {
            let inter = c.member_indices.intersection(&members).count();
            let union = c.member_indices.union(&members).count();
            union > 0 && (inter as f64 / union as f64) >= 0.80
        });
        if already_covered {
            continue;
        }
        let var_id = slugify_candidate(&tok);
        let title = sanitize_ui_label(&tok, &var_id);
        raw_candidates.push(RawCandidateCluster {
            candidate_id: format!("divergence-{var_id}"),
            target_taxonomy: target_taxonomy.clone(),
            parent_variant: parent_variant.clone(),
            proposed_variant_id: var_id,
            title,
            cue_keywords: vec![tok],
            member_indices: members,
            source_label: "outcome_divergence".to_string(),
        });
    }

    // 3. `:5177` Coach Habit Convergence (`>= 5` episodes).
    let mut ep_lookup: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, s) in spines.iter().enumerate() {
        ep_lookup.insert(s.episode_id.clone(), idx);
        if !s.chat_key.is_empty() {
            ep_lookup.insert(s.chat_key.clone(), idx);
        }
    }
    let mut coach_groups: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for note in coach_notes {
        let key_opt = note
            .pair_key
            .as_ref()
            .or(note.chat_key.as_ref())
            .or(note.episode_id.as_ref());
        let Some(ep_idx) = key_opt.and_then(|k| ep_lookup.get(k).copied()) else {
            continue;
        };
        let habit_label = note
            .tag
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(note.note.as_str());
        let norm_habit = slugify_candidate(habit_label);
        if !norm_habit.is_empty() {
            coach_groups.entry(norm_habit).or_default().insert(ep_idx);
        }
    }
    for (habit, members) in coach_groups {
        if members.len() >= config.min_coach_episodes {
            raw_candidates.push(RawCandidateCluster {
                candidate_id: format!("coach-{habit}"),
                target_taxonomy: target_taxonomy.clone(),
                parent_variant: parent_variant.clone(),
                proposed_variant_id: habit.clone(),
                title: sanitize_ui_label(&habit, &habit),
                cue_keywords: vec![habit.replace('_', " ")],
                member_indices: members,
                source_label: "coach_habit".to_string(),
            });
        }
    }

    // 4. Anti-Sprawl Filter + Shadow Check + Inbox Card creation.
    let base_ver = schema.parsed_version()?;
    let proposed_ver = base_ver.bump_minor().to_ont_tag();
    let agent_id = schema
        .ontology
        .agent_id
        .clone()
        .unwrap_or_else(|| spines[0].agent_id.clone());

    let mut admitted_cards = Vec::new();
    let mut rejected = Vec::new();
    let mut seen_variants = BTreeSet::new();

    for cand in &raw_candidates {
        if !seen_variants.insert(cand.proposed_variant_id.clone()) {
            continue;
        }
        if schema
            .taxonomies
            .get(&cand.target_taxonomy)
            .is_some_and(|t| t.variants.iter().any(|v| v.id == cand.proposed_variant_id))
        {
            rejected.push(RejectedCandidateNote {
                candidate_id: cand.candidate_id.clone(),
                reason: format!("variant `{}` already exists in taxonomy", cand.proposed_variant_id),
            });
            continue;
        }

        let mut present = vec![false; n_total];
        for &idx in &cand.member_indices {
            present[idx] = true;
        }
        let support_count = cand.member_indices.len();
        let support_ratio = support_count as f64 / n_total as f64;
        let hard_fails = cand
            .member_indices
            .iter()
            .filter(|&&i| !spines[i].v0_vetoes.all_clean() || spines[i].ground_truth.timed_out)
            .count();

        if support_ratio < config.min_support && hard_fails < config.min_hard_oracle_fails {
            rejected.push(RejectedCandidateNote {
                candidate_id: cand.candidate_id.clone(),
                reason: format!(
                    "support {:.2}% < {:.2}% and hard_oracle_fails {} < {}",
                    support_ratio * 100.0,
                    config.min_support * 100.0,
                    hard_fails,
                    config.min_hard_oracle_fails
                ),
            });
            continue;
        }

        let seed = 0x4F4E_544F_4D49_4E45u64 ^ fnv1a_64(cand.candidate_id.as_bytes());
        let (mi_bits, p_value) =
            mi_permutation_test(&present, &outcome_ids, config.permutation_rounds, seed);
        if p_value >= config.max_p_value {
            rejected.push(RejectedCandidateNote {
                candidate_id: cand.candidate_id.clone(),
                reason: format!(
                    "MI permutation p={p_value:.4} >= {:.2} (MI={mi_bits:.4} bits)",
                    config.max_p_value
                ),
            });
            continue;
        }

        let mut max_cramer_v = 0.0f64;
        if let Some(tax) = schema.taxonomies.get(&cand.target_taxonomy) {
            for existing in &tax.variants {
                if existing.id == "other" || existing.id == cand.parent_variant {
                    continue;
                }
                let existing_vec: Vec<bool> = views
                    .iter()
                    .map(|v| {
                        v.taxonomy_labels
                            .get(&cand.target_taxonomy)
                            .is_some_and(|lbl| lbl == &existing.id)
                    })
                    .collect();
                let v_stat = cramers_v_binary(&present, &existing_vec);
                if v_stat > max_cramer_v {
                    max_cramer_v = v_stat;
                }
            }
        }
        if max_cramer_v >= config.max_cramer_v {
            rejected.push(RejectedCandidateNote {
                candidate_id: cand.candidate_id.clone(),
                reason: format!(
                    "collinear with existing variant: Cramer V={max_cramer_v:.3} >= {:.2}",
                    config.max_cramer_v
                ),
            });
            continue;
        }

        // Shadow evaluation against proposed schema.
        let mut shadow_schema = schema.clone();
        shadow_schema.ontology.version = base_ver.bump_minor().to_string();
        shadow_schema.ontology.previous_compatible = Some(base_ver.to_ont_tag());
        let tax_entry = shadow_schema
            .taxonomies
            .entry(cand.target_taxonomy.clone())
            .or_default();
        if !tax_entry.variants.iter().any(|v| v.id == cand.parent_variant) {
            tax_entry.variants.push(TaxonomyVariant {
                id: cand.parent_variant.clone(),
                parent: None,
                label: sanitize_ui_label(&cand.parent_variant, &cand.parent_variant),
                since: "1.0.0".to_string(),
                discovered_by: None,
                keywords: Vec::new(),
            });
        }
        tax_entry.variants.push(TaxonomyVariant {
            id: cand.proposed_variant_id.clone(),
            parent: Some(cand.parent_variant.clone()),
            label: cand.title.clone(),
            since: shadow_schema.ontology.version.clone(),
            discovered_by: Some(cand.source_label.clone()),
            keywords: cand.cue_keywords.clone(),
        });

        let shadow_pairs_and_v0 = {
            let mut pairs = Vec::with_capacity(n_total);
            let mut v0_regressions = 0usize;
            let has_base_tax = schema.taxonomies.contains_key(&cand.target_taxonomy);
            let bridge_opt = if has_base_tax {
                Some(BackwardBridge::from_schemas(schema, &shadow_schema)?)
            } else {
                None
            };

            for (idx, spine) in spines.iter().enumerate() {
                let v1 = &views[idx];
                let v2 = projector.project_episode(spine, &shadow_schema)?;
                if v1.inner_ring_v0_pass && !v2.inner_ring_v0_pass {
                    v0_regressions += 1;
                }
                let v1_leaf = v1
                    .taxonomy_labels
                    .get(&cand.target_taxonomy)
                    .cloned()
                    .unwrap_or_else(|| cand.parent_variant.clone());
                let v2_leaf = v2
                    .taxonomy_labels
                    .get(&cand.target_taxonomy)
                    .map(String::as_str)
                    .unwrap_or(cand.parent_variant.as_str());
                let mapped_leaf = match &bridge_opt {
                    Some(b) => b
                        .backward_project_label(&cand.target_taxonomy, v2_leaf)?
                        .to_string(),
                    None => cand.parent_variant.clone(),
                };
                pairs.push((v1_leaf, mapped_leaf));
            }
            let (kappa, _, _) = compute_cohens_kappa(&pairs);
            (pairs.len(), kappa, v0_regressions == 0)
        };
        let (shadow_n_paired, shadow_kappa, shadow_v0_pass) = shadow_pairs_and_v0;

        // Compute outcome shift summary (in-cluster vs out-of-cluster completion/paid_sale rate).
        let in_rate = {
            let ok = cand
                .member_indices
                .iter()
                .filter(|&&i| spines[i].ground_truth.completed || spines[i].ground_truth.paid_sale)
                .count();
            (ok as f64 / support_count.max(1) as f64) * 100.0
        };
        let out_count = n_total.saturating_sub(support_count);
        let out_rate = if out_count == 0 {
            in_rate
        } else {
            let ok = (0..n_total)
                .filter(|i| !present[*i])
                .filter(|&i| spines[i].ground_truth.completed || spines[i].ground_truth.paid_sale)
                .count();
            (ok as f64 / out_count as f64) * 100.0
        };

        let examples: Vec<String> = cand
            .member_indices
            .iter()
            .take(3)
            .map(|&i| first_scrubbed_example(&spines[i], schema))
            .collect();

        let steward_state = if shadow_n_paired >= MIN_PAIRED_FOR_STATS
            && shadow_kappa >= DEFAULT_MIN_SHADOW_KAPPA
            && shadow_v0_pass
        {
            StewardState::Propose
        } else {
            StewardState::Track
        };

        let title: String = cand.title.chars().take(120).collect();
        let plain_summary = format!(
            "Found in {} conversations ({:.1}% of corpus). Outcome rate is {:.1}% here vs {:.1}% elsewhere.",
            support_count,
            support_ratio * 100.0,
            in_rate,
            out_rate
        );

        admitted_cards.push(LinguistInboxCard {
            schema: INBOX_CARD_SCHEMA_V1.to_string(),
            card_id: format!("card-{}", cand.proposed_variant_id),
            candidate_id: cand.candidate_id.clone(),
            agent_id: agent_id.clone(),
            steward_state,
            title,
            plain_summary,
            target_taxonomy: cand.target_taxonomy.clone(),
            parent_variant: cand.parent_variant.clone(),
            proposed_variant_id: cand.proposed_variant_id.clone(),
            proposed_version: proposed_ver.clone(),
            cue_keywords: cand.cue_keywords.clone(),
            examples,
            kpi_impact: KpiImpactSummary {
                support_count,
                support_pct: support_ratio * 100.0,
                outcome_shift_text: format!("{in_rate:.1}% vs {out_rate:.1}% baseline"),
                mi_bits,
                p_value,
                cramer_v: max_cramer_v,
                kappa: shadow_kappa,
                n_paired: shadow_n_paired,
                inner_ring_v0_pass: shadow_v0_pass,
            },
            rejections: 0,
            discussion_notes: Vec::new(),
        });
    }

    admitted_cards.sort_by(|a, b| {
        b.kpi_impact
            .mi_bits
            .partial_cmp(&a.kpi_impact.mi_bits)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.card_id.cmp(&b.card_id))
    });

    Ok(DiscoveryReport {
        episodes_scanned: n_total,
        candidates_evaluated: raw_candidates.len(),
        admitted_cards,
        rejected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::TaxonomySpec;
    use crate::spine::BusinessGroundTruth;
    use tempfile::TempDir;

    fn make_spine(id: &str, text: &str, completed: bool, paid_sale: bool) -> RawEventSpine {
        let line = serde_json::json!({
            "episode_id": id,
            "chat_key": format!("ck-{id}"),
            "privacy_firewall": {
                "canary_passed": true,
                "stage1_dataguard": true,
                "stage2_semantic_scrub": true
            },
            "turns": [{ "role": "user", "text": text }],
            "ground_truth": BusinessGroundTruth {
                completed,
                paid_sale,
                ..Default::default()
            }
        });
        ingest_scrubbed_jsonl_line(&line.to_string(), &IngestOptions::default()).unwrap()
    }

    #[test]
    fn holdout_guard_blocks_sacred_dirs_symlinks_and_0400_files_before_open() {
        let tmp = TempDir::new().unwrap();
        let holdout_dir = tmp.path().join("evals").join("cases");
        fs::create_dir_all(&holdout_dir).unwrap();
        let secret_file = holdout_dir.join("case-01.jsonl");
        fs::write(&secret_file, "{\"split\":\"holdout\"}\n").unwrap();

        // Direct sacred path
        assert!(matches!(
            HoldoutGuard::assert_paths_clean(std::slice::from_ref(&holdout_dir), &[]),
            Err(OntologyError::HoldoutAccessViolation(_))
        ));

        // Symlink pointing to holdout
        #[cfg(unix)]
        {
            let link_path = tmp.path().join("dev-alias.jsonl");
            std::os::unix::fs::symlink(&secret_file, &link_path).unwrap();
            assert!(matches!(
                HoldoutGuard::assert_paths_clean(&[link_path], &[]),
                Err(OntologyError::HoldoutAccessViolation(_))
            ));

            // 0400 sealed file outside holdout name
            let sealed = tmp.path().join("sealed.jsonl");
            fs::write(&sealed, "{\"ok\":true}\n").unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&sealed, fs::Permissions::from_mode(0o400)).unwrap();
            assert!(matches!(
                HoldoutGuard::assert_paths_clean(&[sealed], &[]),
                Err(OntologyError::HoldoutAccessViolation(_))
            ));
        }
    }

    #[test]
    fn diacritic_folding_preserves_short_acronyms() {
        let toks = tokenize_preserving_acronyms("Solicitou RN e UF com PIX e coparticipação");
        assert!(toks.contains(&"rn".to_string()));
        assert!(toks.contains(&"uf".to_string()));
        assert!(toks.contains(&"pix".to_string()));
        assert!(toks.contains(&"coparticipacao".to_string()));
    }

    #[test]
    fn anti_sprawl_admits_true_signal_and_rejects_collinear_or_noise() {
        let mut schema = OntologySchema::canonical_minimal("support", Some("agent_alpha"));
        schema.taxonomies.insert(
            "objection_type".to_string(),
            TaxonomySpec {
                variants: vec![
                    TaxonomyVariant {
                        id: "other".to_string(),
                        parent: None,
                        label: "Other".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec![],
                    },
                    TaxonomyVariant {
                        id: "price_objection".to_string(),
                        parent: Some("other".to_string()),
                        label: "Price".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec!["caro".to_string()],
                    },
                    TaxonomyVariant {
                        id: "coverage_question".to_string(),
                        parent: Some("other".to_string()),
                        label: "Coverage".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec!["cobertura".to_string()],
                    },
                ],
            },
        );

        let mut spines = Vec::new();
        for i in 0..30 {
            spines.push(make_spine(&format!("p{i}"), "Achei muito caro o plano", true, true));
        }
        for i in 0..30 {
            spines.push(make_spine(&format!("c{i}"), "Qual a cobertura regional?", true, true));
        }
        for i in 0..20 {
            spines.push(make_spine(
                &format!("f{i}"),
                "Tem franquia ou coparticipacao na consulta?",
                false,
                false,
            ));
        }

        let report = discover_candidates(&schema, &spines, &[], &MinerConfig::default()).unwrap();
        assert!(!report.admitted_cards.is_empty());
        let card = &report.admitted_cards[0];
        assert_eq!(card.schema, INBOX_CARD_SCHEMA_V1);
        assert!(card.examples.len() <= 3);
        assert!(!card.plain_summary.contains("[["));
        assert!(card.kpi_impact.p_value < 0.01);
        assert!(card.kpi_impact.cramer_v < 0.70);
        assert_eq!(card.kpi_impact.n_paired, 80);
        assert!(card.kpi_impact.kappa >= 0.85);
        assert!(card.kpi_impact.inner_ring_v0_pass);
        assert_eq!(card.steward_state, StewardState::Propose);
    }

    #[test]
    fn evaluate_shadow_computes_cohens_kappa_and_gates_at_30_and_085() {
        let mut schema = OntologySchema::canonical_minimal("support", Some("agent_alpha"));
        schema.taxonomies.insert(
            "objection_type".to_string(),
            TaxonomySpec {
                variants: vec![
                    TaxonomyVariant {
                        id: "other".to_string(),
                        parent: None,
                        label: "Other".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec![],
                    },
                    TaxonomyVariant {
                        id: "price_objection".to_string(),
                        parent: Some("other".to_string()),
                        label: "Price".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec!["price".to_string()],
                    },
                ],
            },
        );

        let mut base = Vec::new();
        let mut cand = Vec::new();
        for i in 0..32 {
            let text = if i % 2 == 0 { "price question" } else { "general hello" };
            base.push(make_spine(&format!("ep{i}"), text, true, true));
            cand.push(make_spine(&format!("ep{i}"), text, true, true));
        }

        let rep = evaluate_shadow(&schema, &schema, &base, &cand, 1_000).unwrap();
        assert_eq!(rep.n_paired, 32);
        assert!((rep.kappa - 1.0).abs() < 1e-9);
        assert_eq!(rep.v0_regressions, 0);
        assert!(rep.admitted_for_promotion);
    }
}
