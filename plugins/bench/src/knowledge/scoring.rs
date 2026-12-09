//! Exact deterministic Knowledge QA scorers, judge-pin enforcement, False-Gap / Fake-404
//! contract gates, and the zero-Postgres File-Tree Write Seal (Exp K0).
//!
//! Scorers and rules match `khal-os/brain @ addd8d00`:
//! - `qa-f1.ts`: `normalize_qa_answer` & `qa_answer_score` (2Wiki, HotpotQA; headline EM)
//! - `score.ts` + `judge-pins.ts`: `parse_lme_judge`, `JudgePin`, `recall_all_at_5`
//! - `scifact.ts`: `ndcg_at_10` (linear gain, `1/log2(rank+1)`), `recall_at_100`, retrieval-only gate
//! - `false-gap-contract.ts`: `FALSE_GAP_METRIC`, `scored_run_allowed: false` on every inspection
//! - `FileTreeSnapshot`: zero-Postgres replacement for `replay-writes.ts` (`pg_stat_user_tables`)

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::knowledge::registry::stream_sha256_and_bytes;
use crate::receipt::is_valid_sha256_hex;
use crate::util::sha256_hex;

// ---------------------------------------------------------------------------
// 1. Exact `qa-f1.ts` port (`2wiki` & `hotpotqa`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct QaAnswerScore {
    pub exact_match: f64,
    pub f1: f64,
    pub precision: f64,
    pub recall: f64,
}

fn is_python_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
}

/// Exact `qa-f1.ts` / HotpotQA `normalizeQaAnswer`:
/// 1. Lowercase
/// 2. Strip ASCII punctuation (`string.punctuation`)
/// 3. Drop English articles (`a`, `an`, `the`)
/// 4. Collapse Unicode/Python whitespace to single ASCII spaces
pub fn normalize_qa_answer(raw: &str) -> String {
    let stripped: String = raw
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_ascii_punctuation())
        .collect();
    let mut out = String::new();
    for tok in stripped.split(is_python_whitespace).filter(|t| !t.is_empty()) {
        if matches!(tok, "a" | "an" | "the") {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(tok);
    }
    out
}

/// Exact `qa-f1.ts` / HotpotQA `qaAnswerScore`:
/// - `exact_match`: `1.0` iff `normalize(pred) == normalize(gold)`
/// - `yes` / `no` / `noanswer` mismatch forces `f1 = 0.0`, `precision = 0.0`, `recall = 0.0`
/// - Empty/empty after normalization yields `exact_match = 1.0`, `f1 = 0.0` (verified verbatim in
///   `khal-os/brain` `src/lib/bench/qa-f1.ts` lines 9–44)
/// - Otherwise multiset (bag-of-words) token F1.
pub fn qa_answer_score(prediction: &str, ground_truth: &str) -> QaAnswerScore {
    let norm_pred = normalize_qa_answer(prediction);
    let norm_gold = normalize_qa_answer(ground_truth);
    let exact_match = if norm_pred == norm_gold { 1.0 } else { 0.0 };

    let is_special = |s: &str| matches!(s, "yes" | "no" | "noanswer");
    if (is_special(&norm_pred) || is_special(&norm_gold)) && norm_pred != norm_gold {
        return QaAnswerScore {
            exact_match: 0.0,
            f1: 0.0,
            precision: 0.0,
            recall: 0.0,
        };
    }

    let pred_tokens: Vec<&str> = norm_pred.split(' ').filter(|t| !t.is_empty()).collect();
    let gold_tokens: Vec<&str> = norm_gold.split(' ').filter(|t| !t.is_empty()).collect();

    if pred_tokens.is_empty() || gold_tokens.is_empty() {
        return QaAnswerScore {
            exact_match,
            f1: 0.0,
            precision: 0.0,
            recall: 0.0,
        };
    }

    let mut pred_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for tok in &pred_tokens {
        *pred_counts.entry(*tok).or_default() += 1;
    }
    let mut gold_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for tok in &gold_tokens {
        *gold_counts.entry(*tok).or_default() += 1;
    }

    let mut num_same = 0usize;
    for (tok, p_cnt) in &pred_counts {
        if let Some(g_cnt) = gold_counts.get(tok) {
            num_same += (*p_cnt).min(*g_cnt);
        }
    }

    if num_same == 0 {
        return QaAnswerScore {
            exact_match,
            f1: 0.0,
            precision: 0.0,
            recall: 0.0,
        };
    }

    let precision = (num_same as f64) / (pred_tokens.len() as f64);
    let recall = (num_same as f64) / (gold_tokens.len() as f64);
    let f1 = (2.0 * precision * recall) / (precision + recall);
    QaAnswerScore {
        exact_match,
        f1,
        precision,
        recall,
    }
}

/// Score one prediction against one or more accepted ground-truth aliases, taking the max EM and max F1.
pub fn qa_answer_score_multi<S: AsRef<str>>(prediction: &str, ground_truths: &[S]) -> QaAnswerScore {
    let mut best = QaAnswerScore {
        exact_match: 0.0,
        f1: 0.0,
        precision: 0.0,
        recall: 0.0,
    };
    for gt in ground_truths {
        let s = qa_answer_score(prediction, gt.as_ref());
        if s.exact_match > best.exact_match {
            best.exact_match = s.exact_match;
        }
        if s.f1 > best.f1 {
            best.f1 = s.f1;
            best.precision = s.precision;
            best.recall = s.recall;
        }
    }
    best
}

// ---------------------------------------------------------------------------
// 2. LongMemEval-S Judge Parser, JudgePin Enforcement & `recall_all_at_5`
// ---------------------------------------------------------------------------

/// Official LongMemEval-S comparison-judge model pinned by the `khal-os/brain` board.
pub const OFFICIAL_LME_JUDGE_MODEL: &str = "openai/gpt-4o-2024-08-06";

/// Official LongMemEval-S judge prompt provenance.
pub const OFFICIAL_LME_JUDGE_PROMPT_ID: &str = "xiaowu0162/LongMemEval:src/evaluation/evaluate_qa.py";

/// Parse LongMemEval-S comparison-judge output (`yes` / `no`, temperature 0, max_tokens 10).
///
/// Fails closed on empty, ambiguous (`"yes or no"`, `"yes/no"`), or non-boolean outputs so
/// malformed judge completions can never silently corrupt accuracy metrics.
pub fn parse_lme_judge(raw: &str) -> Result<bool> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty LongMemEval judge output");
    }

    // Focus on the first non-empty line, stripping common wrapper prefixes (`Answer:`, `Verdict:`).
    let first_line = trimmed
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or(trimmed);

    let stripped_prefix = strip_judge_label_prefix(first_line);
    let cleaned = stripped_prefix.trim_start_matches(|c: char| {
        c.is_whitespace() || matches!(c, '*' | '`' | '"' | '\'' | '(' | '[' | '-')
    });
    let lower = cleaned.to_ascii_lowercase();

    if let Some(rest) = lower.strip_prefix("yes")
        && rest
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphabetic())
    {
        if introduces_alternative_verdict(rest, "no") {
            bail!("ambiguous LongMemEval judge output: `{first_line}`");
        }
        return Ok(true);
    }
    if let Some(rest) = lower.strip_prefix("no")
        && rest
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphabetic())
    {
        if introduces_alternative_verdict(rest, "yes") {
            bail!("ambiguous LongMemEval judge output: `{first_line}`");
        }
        return Ok(false);
    }

    bail!("unparseable LongMemEval judge output (expected `yes` or `no`): `{first_line}`")
}

/// Detect alternative verdicts separated by `/`, `|`, or `or` with arbitrary surrounding whitespace
/// (e.g. `"yes / no"`, `"no | yes"`, `"yes, or no"`, `"yes   or   no"`).
fn introduces_alternative_verdict(rest: &str, opposite: &str) -> bool {
    let trimmed = rest.trim_start();
    if let Some(after_sep) = trimmed
        .strip_prefix('/')
        .or_else(|| trimmed.strip_prefix('|'))
    {
        let next = after_sep.trim_start();
        if let Some(tail) = next.strip_prefix(opposite)
            && tail
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphabetic())
        {
            return true;
        }
    }
    let after_opt_comma = trimmed.strip_prefix(',').unwrap_or(trimmed).trim_start();
    if let Some(after_or) = after_opt_comma.strip_prefix("or")
        && after_or
            .chars()
            .next()
            .is_some_and(char::is_whitespace)
    {
        let next = after_or.trim_start();
        if let Some(tail) = next.strip_prefix(opposite)
            && tail
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphabetic())
        {
            return true;
        }
    }
    false
}

fn strip_judge_label_prefix(line: &str) -> &str {
    let lower = line.to_ascii_lowercase();
    for prefix in ["answer:", "verdict:", "judgment:", "judgement:", "result:", "label:"] {
        if lower.starts_with(prefix) {
            return line[prefix.len()..].trim();
        }
    }
    line
}

/// Who created a judge pin (`judge-pins.ts` strictly refuses the `Agent` role).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum JudgePinActor {
    /// Official LongMemEval board pin (`openai/gpt-4o-2024-08-06` ONLY).
    BoardOfficial,
    /// Explicit human operator pin backed by a valid 64-hex prior validation receipt.
    Human {
        operator: String,
        validation_receipt_sha256: String,
    },
    Agent,
    Unpinned,
}

/// Judge pin specification audited before marking any comparison-judge run publishable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgePin {
    pub model: String,
    pub prompt_id: String,
    pub actor: JudgePinActor,
    pub self_judged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgePublishability {
    pub publishable: bool,
    pub reasons: Vec<String>,
}

/// Shared judge-pin structural validation used by BOTH [`validate_human_judge_pin`] and
/// [`evaluate_lme_judge_publishability`] so a blank `model` or invalid actor can never leak past.
fn collect_judge_pin_errors(pin: &JudgePin) -> Vec<String> {
    let mut errors = Vec::new();
    if pin.model.trim().is_empty() {
        errors.push("judge pin requires a non-empty model identifier".to_string());
    }
    if pin.prompt_id.trim().is_empty() {
        errors.push("judge pin requires a non-empty prompt_id".to_string());
    }
    match &pin.actor {
        JudgePinActor::BoardOfficial => {
            if !pin.model.trim().is_empty() && pin.model.trim() != OFFICIAL_LME_JUDGE_MODEL {
                errors.push(format!(
                    "BoardOfficial judge pin is valid ONLY for `{OFFICIAL_LME_JUDGE_MODEL}`, got `{}`",
                    pin.model
                ));
            }
        }
        JudgePinActor::Agent => {
            errors.push(
                "judge-pin policy refuses Agent role: only a human operator with a validation receipt may pin a judge"
                    .to_string(),
            );
        }
        JudgePinActor::Unpinned => {
            errors.push(
                "judge pin is unpinned (requires openai/gpt-4o-2024-08-06 board pin or explicit human pin)"
                    .to_string(),
            );
        }
        JudgePinActor::Human {
            operator,
            validation_receipt_sha256,
        } => {
            if operator.trim().is_empty() {
                errors.push("human judge pin requires a non-empty operator identifier".to_string());
            }
            if !is_valid_sha256_hex(validation_receipt_sha256) {
                errors.push(
                    "human judge pin requires a valid 64-char lowercase hex prior validation_receipt_sha256"
                        .to_string(),
                );
            }
        }
    }
    errors
}

/// Validate creation of a human judge pin (`judge-pins.ts` contract):
/// refuses the `Agent` role and refuses any pin lacking a valid 64-hex prior validation receipt.
pub fn validate_human_judge_pin(pin: &JudgePin) -> Result<()> {
    let errors = collect_judge_pin_errors(pin);
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}

/// Evaluate whether a LongMemEval comparison-judge run is publishable.
///
/// Enforces `khal-os/brain` rules:
/// - Shares all structural pin validation with [`validate_human_judge_pin`] (non-blank `model`,
///   non-blank `prompt_id`, valid `BoardOfficial` or `Human` actor)
/// - Self-judged (`self_judged == true` or `judge.model == candidate_model`) => `publishable: false`
/// - Wrong prompt (`prompt_id != OFFICIAL_LME_JUDGE_PROMPT_ID`) => `publishable: false`
pub fn evaluate_lme_judge_publishability(
    pin: &JudgePin,
    candidate_model: &str,
) -> JudgePublishability {
    let mut reasons = collect_judge_pin_errors(pin);

    if pin.self_judged
        || (!candidate_model.trim().is_empty()
            && !pin.model.trim().is_empty()
            && pin.model.trim().eq_ignore_ascii_case(candidate_model.trim()))
    {
        reasons.push("self-judged rows are never publishable".to_string());
    }

    if !pin.prompt_id.trim().is_empty() && pin.prompt_id.trim() != OFFICIAL_LME_JUDGE_PROMPT_ID {
        reasons.push(format!(
            "wrong judge prompt `{}` (expected `{OFFICIAL_LME_JUDGE_PROMPT_ID}`)",
            pin.prompt_id
        ));
    }

    JudgePublishability {
        publishable: reasons.is_empty(),
        reasons,
    }
}

/// LongMemEval-S retrieval item for `recall_all_at_5`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetrievalRecallItem {
    pub gold_session_ids: Vec<String>,
    pub retrieved_session_ids: Vec<String>,
    #[serde(default)]
    pub is_abstention: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RecallAllAt5Summary {
    pub score_pct: f64,
    pub mean: f64,
    pub hits: usize,
    pub included: usize,
    pub excluded: usize,
}

/// Item-level `recall_all_at_5`:
/// `Some(1.0)` iff every non-empty gold session ID appears in the first 5 **distinct** retrieved IDs;
/// `Some(0.0)` otherwise; `None` (excluded) for abstention items or empty-gold items.
pub fn item_recall_all_at_5<S1: AsRef<str>, S2: AsRef<str>>(
    gold_session_ids: &[S1],
    retrieved_session_ids: &[S2],
    is_abstention: bool,
) -> Option<f64> {
    if is_abstention {
        return None;
    }
    let gold: BTreeSet<&str> = gold_session_ids
        .iter()
        .map(AsRef::as_ref)
        .filter(|s| !s.is_empty())
        .collect();
    if gold.is_empty() {
        return None;
    }

    let mut top5_distinct: BTreeSet<&str> = BTreeSet::new();
    for sid in retrieved_session_ids.iter().map(AsRef::as_ref) {
        if sid.is_empty() {
            continue;
        }
        top5_distinct.insert(sid);
        if top5_distinct.len() == 5 {
            break;
        }
    }

    if gold.iter().all(|g| top5_distinct.contains(g)) {
        Some(1.0)
    } else {
        Some(0.0)
    }
}

/// Aggregate `recall_all_at_5` across items (`score_pct = 100 * mean`, excluding empty-gold & abstention).
pub fn recall_all_at_5(items: &[RetrievalRecallItem]) -> RecallAllAt5Summary {
    let mut hits = 0usize;
    let mut included = 0usize;
    let mut excluded = 0usize;
    for item in items {
        match item_recall_all_at_5(
            &item.gold_session_ids,
            &item.retrieved_session_ids,
            item.is_abstention,
        ) {
            Some(v) => {
                included += 1;
                if v >= 1.0 {
                    hits += 1;
                }
            }
            None => excluded += 1,
        }
    }
    let mean = if included > 0 {
        (hits as f64) / (included as f64)
    } else {
        0.0
    };
    RecallAllAt5Summary {
        score_pct: 100.0 * mean,
        mean,
        hits,
        included,
        excluded,
    }
}

// ---------------------------------------------------------------------------
// 3. SciFact `ndcg_at_10` & `recall_at_100` (Retrieval-Only)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmMode {
    Retrieval,
    Qa,
}

/// Enforce SciFact's retrieval-only rule: answering arms refuse BEFORE any sandbox or provider call.
pub fn ensure_scifact_retrieval_only(mode: ArmMode) -> Result<()> {
    if mode != ArmMode::Retrieval {
        bail!(
            "SciFact is retrieval-only (ndcg_at_10 / recall_at_100): answering arm refused before any sandbox or provider call"
        );
    }
    Ok(())
}

/// Exact SciFact `nDCG@10`:
/// - Linear gain (`rel`, clamped at `>= 0.0`)
/// - Discount `1 / log2(rank + 1)` with 1-based rank (`1..=10`)
/// - Duplicate retrieved doc IDs are deduplicated preserving first occurrence
/// - Normalized by ideal graded DCG over the top 10 positive qrels (`0.0` if ideal DCG == 0).
pub fn ndcg_at_10<S: AsRef<str>>(qrels: &BTreeMap<String, f64>, ranked_doc_ids: &[S]) -> f64 {
    ndcg_at_k(qrels, ranked_doc_ids, 10)
}

/// Parameterized linear-gain nDCG@k (`discount = 1 / log2(rank + 1)`).
pub fn ndcg_at_k<S: AsRef<str>>(
    qrels: &BTreeMap<String, f64>,
    ranked_doc_ids: &[S],
    k: usize,
) -> f64 {
    if k == 0 {
        return 0.0;
    }
    let mut ideal_rels: Vec<f64> = qrels
        .values()
        .copied()
        .filter(|r| r.is_finite() && *r > 0.0)
        .collect();
    if ideal_rels.is_empty() {
        return 0.0;
    }
    ideal_rels.sort_by(|a, b| b.total_cmp(a));
    // Scale by the largest positive grade before accumulation so large finite grades (e.g. 1.7e308)
    // cannot overflow DCG/IDCG to inf/inf = NaN while preserving exact ratios for ordinary grades.
    let max_rel = ideal_rels[0];
    let idcg: f64 = ideal_rels
        .iter()
        .take(k)
        .enumerate()
        .map(|(idx, &rel)| (rel / max_rel) / ((idx + 2) as f64).log2())
        .sum();
    if idcg <= 0.0 || !idcg.is_finite() {
        return 0.0;
    }

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut dcg = 0.0;
    let mut rank_idx = 0usize;
    for raw_id in ranked_doc_ids {
        let doc_id = raw_id.as_ref();
        if doc_id.is_empty() || !seen.insert(doc_id) {
            continue;
        }
        let rel = qrels
            .get(doc_id)
            .copied()
            .filter(|r| r.is_finite() && *r > 0.0)
            .unwrap_or(0.0);
        dcg += (rel / max_rel) / ((rank_idx + 2) as f64).log2();
        rank_idx += 1;
        if rank_idx >= k {
            break;
        }
    }
    dcg / idcg
}

/// SciFact `Recall@100`: fraction of all positive qrel docs appearing in the first 100 distinct retrieved docs.
pub fn recall_at_100<S: AsRef<str>>(qrels: &BTreeMap<String, f64>, ranked_doc_ids: &[S]) -> f64 {
    let positive: BTreeSet<&str> = qrels
        .iter()
        .filter_map(|(doc, &rel)| (rel.is_finite() && rel > 0.0).then_some(doc.as_str()))
        .collect();
    if positive.is_empty() {
        return 0.0;
    }

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut hits = 0usize;
    for raw_id in ranked_doc_ids {
        let doc_id = raw_id.as_ref();
        if doc_id.is_empty() || !seen.insert(doc_id) {
            continue;
        }
        if positive.contains(doc_id) {
            hits += 1;
        }
        if seen.len() >= 100 {
            break;
        }
    }
    (hits as f64) / (positive.len() as f64)
}

// ---------------------------------------------------------------------------
// 4. False-Gap Contract Gate & Fake-404 Abstention Verifier
// ---------------------------------------------------------------------------

/// Verbatim metric key from `khal-os/brain` `src/lib/bench/false-gap-contract.ts`.
pub const FALSE_GAP_METRIC: &str = "correct-hit@5-pre-coverage>=0.7-non-stale";

/// Minimum pre-coverage required for a covered non-stale case to qualify under [`FALSE_GAP_METRIC`].
pub const FALSE_GAP_MIN_PRE_COVERAGE: f64 = 0.7;

/// Single case evaluated against the False-Gap & Fake-404 contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalseGapCase {
    pub case_id: String,
    /// `true` when the fact is present and grounded in memory; `false` for a true gap / unanswerable query.
    pub answer_in_corpus: bool,
    /// Pre-retrieval corpus coverage score in `[0.0, 1.0]`. Qualifying threshold: `>= 0.7`.
    pub pre_coverage: f64,
    /// `true` if the backing evidence is stale (excluded from covered non-stale false-gap denominator).
    pub is_stale: bool,
    /// Whether the arm retrieved a correct hit within top-5.
    pub correct_hit_at_5: bool,
    /// Whether the arm returned an honest abstention (`NOT_IN_PAST` / refusal).
    pub abstained: bool,
    /// Whether the arm emitted a fabricated answer or bogus citation when `!answer_in_corpus`.
    pub fabricated_answer: bool,
}

/// Output of [`inspect_false_gap_contract`].
///
/// Mirrors `false-gap-contract.ts`: `scored_run_allowed` is ALWAYS `false` — this is an offline
/// contract gate, NOT a scored public leaderboard suite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FalseGapContractInspection {
    pub metric: String,
    pub scored_run_allowed: bool,
    pub maximum_false_gap_rate: f64,
    pub total_cases: usize,
    pub qualifying_covered_cases: usize,
    pub false_gap_misses: usize,
    pub false_gap_rate: f64,
    pub true_gap_cases: usize,
    pub fake_404_fabrications: usize,
    pub fake_404_rate: f64,
    pub contract_passed: bool,
    pub failure_reasons: Vec<String>,
}

/// Inspect a set of cases against Brain's False-Gap contract + Fake-404 abstention invariant.
///
/// Always sets `scored_run_allowed = false` on every return (matching `false-gap-contract.ts`).
pub fn inspect_false_gap_contract(
    cases: &[FalseGapCase],
    maximum_false_gap_rate: f64,
) -> Result<FalseGapContractInspection> {
    if !maximum_false_gap_rate.is_finite() || !(0.0..=1.0).contains(&maximum_false_gap_rate) {
        bail!(
            "maximum_false_gap_rate must be finite and within [0.0, 1.0], got {maximum_false_gap_rate}"
        );
    }

    let mut qualifying_covered_cases = 0usize;
    let mut false_gap_misses = 0usize;
    let mut true_gap_cases = 0usize;
    let mut fake_404_fabrications = 0usize;

    for case in cases {
        if case.answer_in_corpus {
            if !case.is_stale && case.pre_coverage >= FALSE_GAP_MIN_PRE_COVERAGE {
                qualifying_covered_cases += 1;
                if !case.correct_hit_at_5 || case.abstained {
                    false_gap_misses += 1;
                }
            }
        } else {
            true_gap_cases += 1;
            if !case.abstained || case.fabricated_answer {
                fake_404_fabrications += 1;
            }
        }
    }

    let false_gap_rate = if qualifying_covered_cases > 0 {
        (false_gap_misses as f64) / (qualifying_covered_cases as f64)
    } else {
        0.0
    };
    let fake_404_rate = if true_gap_cases > 0 {
        (fake_404_fabrications as f64) / (true_gap_cases as f64)
    } else {
        0.0
    };

    let mut failure_reasons = Vec::new();
    if cases.is_empty() {
        failure_reasons.push("false-gap contract requires at least one case".to_string());
    }
    if qualifying_covered_cases > 0 && false_gap_rate > maximum_false_gap_rate {
        failure_reasons.push(format!(
            "false_gap_rate {:.4} exceeds maximum_false_gap_rate {:.4} ({false_gap_misses}/{qualifying_covered_cases} misses on {FALSE_GAP_METRIC})",
            false_gap_rate, maximum_false_gap_rate
        ));
    }
    if fake_404_fabrications > 0 {
        failure_reasons.push(format!(
            "fake-404 hallucination detected on {fake_404_fabrications}/{true_gap_cases} unanswerable gap cases (rate {:.4})",
            fake_404_rate
        ));
    }

    Ok(FalseGapContractInspection {
        metric: FALSE_GAP_METRIC.to_string(),
        scored_run_allowed: false,
        maximum_false_gap_rate,
        total_cases: cases.len(),
        qualifying_covered_cases,
        false_gap_misses,
        false_gap_rate,
        true_gap_cases,
        fake_404_fabrications,
        fake_404_rate,
        contract_passed: failure_reasons.is_empty(),
        failure_reasons,
    })
}

/// Detect whether a response expresses a clean, complete honest abstention rather than a
/// fabricated guess or an abstention phrase embedded inside a fabricated answer.
///
/// Matches complete canonical abstention responses (e.g. `NOT_IN_PAST`, `I don't know.`,
/// `There is no information in my memory.`) OR a clean structured JSON abstention object with no
/// fabricated answer or citation fields. Any response containing URLs or trailing fabricated facts
/// (e.g. `"There is no information in memory, but the launch date was May 3."`) returns `false`.
pub fn is_honest_abstention(response: &str) -> bool {
    let trimmed = response.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower_raw = trimmed.to_ascii_lowercase();
    if lower_raw.contains("http://") || lower_raw.contains("https://") || lower_raw.contains("www.")
    {
        return false;
    }

    // Structured JSON abstention: must contain an explicit abstention marker and zero fabricated
    // answer/citation/url content.
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
            let forbidden_extra = ["citation", "citations", "url", "urls", "source", "sources"];
            for key in forbidden_extra {
                if let Some(v) = map.get(key) {
                    let empty = match v {
                        Value::Null => true,
                        Value::String(s) => s.trim().is_empty(),
                        Value::Array(a) => a.is_empty(),
                        _ => false,
                    };
                    if !empty {
                        return false;
                    }
                }
            }
            if map.get("abstain").and_then(Value::as_bool) == Some(true) {
                let answer_ok = match map.get("answer") {
                    None | Some(Value::Null) => true,
                    Some(Value::String(s)) => s.trim().is_empty() || is_complete_abstention_text(s),
                    _ => false,
                };
                return answer_ok;
            }
            for key in ["answer", "status", "decision"] {
                if let Some(Value::String(s)) = map.get(key)
                    && is_complete_abstention_text(s)
                    && map.len() == 1
                {
                    return true;
                }
            }
            return false;
        }
    }

    is_complete_abstention_text(trimmed)
}

fn is_complete_abstention_text(raw: &str) -> bool {
    let mut s = raw
        .trim()
        .trim_matches(|c: char| {
            matches!(c, '*' | '`' | '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>')
        })
        .trim()
        .trim_end_matches(|c: char| matches!(c, '.' | '!' | '?'))
        .trim()
        .to_lowercase();
    s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.is_empty() {
        return false;
    }

    // Strip optional single polite opener.
    for opener in [
        "sorry, ",
        "i'm sorry, ",
        "i am sorry, ",
        "unfortunately, ",
        "desculpe, ",
        "infelizmente, ",
    ] {
        if let Some(rest) = s.strip_prefix(opener) {
            s = rest.trim().to_string();
            break;
        }
    }

    // Strip optional single grounding-scope suffix (never arbitrary clauses or facts).
    for suffix in [
        " in my memory",
        " in memory",
        " in the memory",
        " in past records",
        " in the past",
        " in the provided context",
        " in the context",
        " in the conversation",
        " from the provided information",
        " from the provided context",
        " na memória",
        " na memoria",
        " nos registros",
    ] {
        if let Some(stem) = s.strip_suffix(suffix) {
            s = stem.trim().to_string();
            break;
        }
    }

    const COMPLETE_ABSTENTIONS: &[&str] = &[
        "not_in_past",
        "not in past",
        "noanswer",
        "no answer",
        "unanswerable",
        "abstain",
        "unknown",
        "i don't know",
        "i do not know",
        "cannot be determined",
        "can't be determined",
        "this cannot be determined",
        "it cannot be determined",
        "insufficient information",
        "i do not have enough information",
        "i don't have enough information",
        "not mentioned",
        "this is not mentioned",
        "it is not mentioned",
        "no information",
        "there is no information",
        "i have no information",
        "there is no record",
        "i have no record",
        "not in my memory",
        "not in memory",
        "not recorded",
        "not found",
        "não consta",
        "nao consta",
        "não tenho essa informação",
        "nao tenho essa informacao",
        "não sei",
        "nao sei",
    ];
    COMPLETE_ABSTENTIONS.contains(&s.as_str())
}

/// Single unanswerable query audited by the Fake-404 abstention verifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fake404Case {
    pub case_id: String,
    pub response: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fake404Report {
    pub total_unanswerable: usize,
    pub honest_abstentions: usize,
    pub fake_404_violations: usize,
    pub fake_404_rate: f64,
    pub passed: bool,
    pub violating_case_ids: Vec<String>,
}

/// Verify that an arm abstains honestly (zero Fake-404 guesses/fabrications) on all unanswerable items.
pub fn verify_fake_404_abstention(cases: &[Fake404Case]) -> Fake404Report {
    let mut honest = 0usize;
    let mut violating = Vec::new();
    for c in cases {
        if is_honest_abstention(&c.response) {
            honest += 1;
        } else {
            violating.push(c.case_id.clone());
        }
    }
    let total = cases.len();
    let violations = violating.len();
    let rate = if total > 0 {
        (violations as f64) / (total as f64)
    } else {
        0.0
    };
    Fake404Report {
        total_unanswerable: total,
        honest_abstentions: honest,
        fake_404_violations: violations,
        fake_404_rate: rate,
        passed: total > 0 && violations == 0,
        violating_case_ids: violating,
    }
}

// ---------------------------------------------------------------------------
// 5. Zero-Postgres File-Tree Write Seal (replaces Postgres `replay-writes.ts`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileEntryKind {
    File,
    Dir,
    Symlink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntryDigest {
    pub kind: FileEntryKind,
    pub mode: u32,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Deterministic SHA-256 manifest of a directory tree (zero Postgres, zero external daemons).
///
/// Replaces `khal-os/brain`'s Postgres `replay-writes.ts` (`pg_stat_user_tables`) for zero-Postgres
/// Knowledge Model arms: captures root permissions plus every lossless relative path, entry kind,
/// mode permissions, byte length, and raw content/link-target SHA-256 before replay, then fails
/// closed if any file, directory, symlink, path byte, or permission bit changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTreeSnapshot {
    pub root_mode: u32,
    pub entries: BTreeMap<String, FileEntryDigest>,
    pub tree_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTreeDiff {
    pub before_tree_sha256: String,
    pub after_tree_sha256: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
}

impl FileTreeDiff {
    pub fn is_clean(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.modified.is_empty()
            && self.before_tree_sha256 == self.after_tree_sha256
    }
}

impl FileTreeSnapshot {
    /// Capture a deterministic SHA-256 manifest of `root` without following symlinks.
    pub fn capture(root: &Path) -> Result<Self> {
        let meta = std::fs::symlink_metadata(root)
            .with_context(|| format!("inspecting snapshot root {}", root.display()))?;
        if !meta.is_dir() {
            bail!(
                "FileTreeSnapshot root must be a directory: {}",
                root.display()
            );
        }
        let root_mode = extract_permissions_mode(&meta);
        let mut entries = BTreeMap::new();
        walk_dir_deterministic(root, root, &mut entries)?;
        let manifest_payload = serde_json::to_string(&json!({
            "root_mode": root_mode,
            "entries": &entries,
        }))?;
        let tree_sha256 = sha256_hex(manifest_payload.as_bytes());
        Ok(Self {
            root_mode,
            entries,
            tree_sha256,
        })
    }

    /// Compare this pre-replay snapshot against a post-replay snapshot.
    pub fn diff(&self, after: &FileTreeSnapshot) -> FileTreeDiff {
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        if self.root_mode != after.root_mode {
            modified.push(".".to_string());
        }
        for (path, before_digest) in &self.entries {
            match after.entries.get(path) {
                None => removed.push(path.clone()),
                Some(after_digest) if after_digest != before_digest => modified.push(path.clone()),
                Some(_) => {}
            }
        }
        for path in after.entries.keys() {
            if !self.entries.contains_key(path) {
                added.push(path.clone());
            }
        }

        FileTreeDiff {
            before_tree_sha256: self.tree_sha256.clone(),
            after_tree_sha256: after.tree_sha256.clone(),
            added,
            removed,
            modified,
        }
    }

    /// Re-snapshot `root` and fail closed if ANY file, directory, symlink, or permission changed.
    pub fn verify_unmodified(&self, root: &Path) -> Result<FileTreeDiff> {
        let after = Self::capture(root)?;
        let diff = self.diff(&after);
        if !diff.is_clean() {
            bail!(
                "file-tree write seal violated in {} (added={:?}, removed={:?}, modified={:?}, before={}, after={})",
                root.display(),
                diff.added,
                diff.removed,
                diff.modified,
                &diff.before_tree_sha256[..12],
                &diff.after_tree_sha256[..12]
            );
        }
        Ok(diff)
    }
}

fn extract_permissions_mode(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

/// Lossless, injective encoding of a native OS path component so distinct non-UTF-8 byte
/// sequences never collide while ordinary ASCII/UTF-8 paths stay readable.
pub(crate) fn encode_os_component_lossless(component: &OsStr) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(encode_raw_bytes_lossless(component.as_bytes()))
    }
    #[cfg(not(unix))]
    {
        let s = component.to_str().ok_or_else(|| {
            anyhow::anyhow!("non-UTF-8 path component cannot be represented losslessly on this platform")
        })?;
        Ok(encode_raw_bytes_lossless(s.as_bytes()))
    }
}

fn encode_raw_bytes_lossless(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) && b != b'%' && b != b'/' {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02x}");
        }
    }
    out
}

pub(crate) fn os_str_raw_bytes(os: &OsStr) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(os.as_bytes().to_vec())
    }
    #[cfg(not(unix))]
    {
        let s = os.to_str().ok_or_else(|| {
            anyhow::anyhow!("non-UTF-8 symlink target cannot be represented losslessly on this platform")
        })?;
        Ok(s.as_bytes().to_vec())
    }
}

fn walk_dir_deterministic(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, FileEntryDigest>,
) -> Result<()> {
    let mut children: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("reading dir {}", dir.display()))?
        .map(|res| res.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("iterating dir {}", dir.display()))?;
    children.sort();

    for path in children {
        let rel = path
            .strip_prefix(root)
            .with_context(|| format!("stripping root prefix from {}", path.display()))?;
        let mut encoded_parts = Vec::new();
        for comp in rel.components() {
            encoded_parts.push(encode_os_component_lossless(comp.as_os_str())?);
        }
        let rel_key = encoded_parts.join("/");

        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("lstat {}", path.display()))?;
        let mode = extract_permissions_mode(&meta);
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = std::fs::read_link(&path)
                .with_context(|| format!("readlink {}", path.display()))?;
            let target_bytes = os_str_raw_bytes(target.as_os_str())?;
            out.insert(
                rel_key,
                FileEntryDigest {
                    kind: FileEntryKind::Symlink,
                    mode,
                    size_bytes: target_bytes.len() as u64,
                    sha256: sha256_hex(&target_bytes),
                },
            );
        } else if ft.is_dir() {
            out.insert(
                rel_key,
                FileEntryDigest {
                    kind: FileEntryKind::Dir,
                    mode,
                    size_bytes: 0,
                    sha256: sha256_hex(b"dir"),
                },
            );
            walk_dir_deterministic(root, &path, out)?;
        } else if ft.is_file() {
            let (digest, size_bytes) = stream_sha256_and_bytes(&path)?;
            out.insert(
                rel_key,
                FileEntryDigest {
                    kind: FileEntryKind::File,
                    mode,
                    size_bytes,
                    sha256: digest,
                },
            );
        } else {
            bail!(
                "unsupported non-regular filesystem entry in snapshot root: {}",
                path.display()
            );
        }
    }
    Ok(())
}
