//! Exp K0 — `alex-bench knowledge`: Absorbed `khal-os/brain` Benchmarks & Zero-Postgres Gates.
//!
//! Zero edges added to `alex` Core (`crates/alex-harness` does not depend on `alex-bench`).
//! Zero Postgres crates, zero `ring`, zero network calls in offline scoring & unit tests.
//!
//! Submodules:
//! - [`registry`]: Frozen 5-dataset pin registry (`longmemeval_s`, `2wiki`, `hotpotqa`, `locomo`,
//!   `scifact`), recorded LongMemEval-S unpooled Brain repeats, honest beat bar, pure-Rust `brain-*`
//!   rlib catalog, and `brainy-load396` unmeasured fixture metadata.
//! - [`split`]: Exact `brain-autokb-grade` split kernel (`BOOT_SEED = 20260926`, `HOLDOUT_SHARE = 0.2`),
//!   UTF-16 surrogate parity, and dataset-specific cluster builders (including LongMemEval-S union-find).
//! - [`scoring`]: Deterministic scorers (`qa-f1.ts` port, `parse_lme_judge`, `JudgePin`,
//!   `recall_all_at_5`, SciFact `ndcg_at_10` / `recall_at_100`), False-Gap + Fake-404 contract gates,
//!   and the zero-Postgres [`FileTreeSnapshot`](scoring::FileTreeSnapshot) write-immutability seal.
//! - [`canary`]: Known-Bad Canaries (Empty-Memory, Always-Guess, Grounded Oracle) & public receipt gate.

pub mod canary;
pub mod registry;
pub mod scoring;
pub mod split;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use alex_protocol::utc_ms;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::receipt::{
    BENCH_RECEIPT_SCHEMA_VERSION, BenchReceiptV2, CriticalVeto, TestType, is_valid_sha256_hex,
    validate_public_receipt_json,
};
use crate::util::sha256_hex;

pub use canary::{CanarySuiteReport, run_canary_suite};
pub use registry::{
    BRAINY_LOAD396_FIXTURE, DATASET_PINS, DatasetId, DatasetPin, EXCLUDED_BRAIN_CRATES,
    ExtraFilePin, LONGMEMEVAL_S_BRAIN_BASELINE, PURE_RUST_BRAIN_RLIBS, PinVerificationReport,
    RecordedBrainBaseline, dataset_pin, recorded_brain_baseline, stream_sha256_bounded_reader,
    verify_pin, verify_pin_spec,
};
pub use scoring::{
    ArmMode, FALSE_GAP_METRIC, Fake404Case, Fake404Report, FalseGapCase, FalseGapContractInspection,
    FileTreeDiff, FileTreeSnapshot, JudgePin, JudgePinActor, JudgePublishability,
    OFFICIAL_LME_JUDGE_MODEL, OFFICIAL_LME_JUDGE_PROMPT_ID, QaAnswerScore, RecallAllAt5Summary,
    RetrievalRecallItem, ensure_scifact_retrieval_only, evaluate_lme_judge_publishability,
    inspect_false_gap_contract, is_honest_abstention, item_recall_all_at_5, ndcg_at_10,
    normalize_qa_answer, parse_lme_judge, qa_answer_score, qa_answer_score_multi, recall_all_at_5,
    recall_at_100, validate_human_judge_pin, verify_fake_404_abstention,
};
pub use split::{
    BOOT_SEED, GenericSplitInputItem, GenericSplitReport, HOLDOUT_SHARE, KnowledgeSplit,
    LongMemEvalItem, LongMemEvalSplitEntry, LongMemEvalSplitReport, SPLIT_DENOMINATOR, SplitDraw,
    SplitFamily, assign_split, assign_split_named_family, assign_split_utf16,
    assign_split_with_draw, build_generic_dataset_splits, build_longmemeval_splits,
    compute_cluster_map_sha256, locomo_cluster_id, require_public_cluster, scifact_cluster_id,
    supporting_facts_cluster_id,
};

/// Canonical scorer ID registered in `alex-bench --alex-manifest`.
pub const SCORER_ID: &str = "alex-bench.knowledge-k0";

/// Request envelope for emitting a fail-closed `BenchReceiptV2` for a knowledge benchmark run.
#[derive(Debug, Clone)]
pub struct KnowledgeReceiptRequest {
    pub dataset_id: DatasetId,
    pub model_label: String,
    pub routing_mode: String,
    pub trace_sha256: String,
    pub request_public_board: bool,
    pub publishable: bool,
    pub allow_quarantined_internal: bool,
    pub critical_vetoes: Vec<CriticalVeto>,
    pub metrics: Value,
}

/// Build and validate a `BenchReceiptV2` (`test_type = knowledge_qa`, `scorer_id = alex-bench.knowledge-k0`).
///
/// Fail-closed invariants:
/// - Quarantined datasets (`scifact`) refuse unless `allow_quarantined_internal == true`.
/// - Non-public datasets (`locomo` CC BY-NC 4.0 and quarantined `scifact` #262) NEVER permit
///   `request_public_board == true`, `publishable == true`, or `public_ranking_allowed == true`.
/// - Every emitted receipt passes [`validate_public_receipt_json`] before returning.
pub fn build_knowledge_receipt(req: &KnowledgeReceiptRequest) -> Result<BenchReceiptV2> {
    let pin = dataset_pin(req.dataset_id);
    pin.ensure_usable(req.allow_quarantined_internal)?;
    if req.request_public_board || req.publishable {
        pin.ensure_public_board_allowed()?;
    }
    if !is_valid_sha256_hex(&req.trace_sha256) {
        bail!(
            "knowledge receipt requires 64-char lowercase hex trace_sha256, got `{}`",
            req.trace_sha256
        );
    }

    let mut metrics = req.metrics.clone();
    if let Some(obj) = metrics.as_object_mut() {
        if !pin.public_board_allowed {
            // Fail closed if caller attempted to smuggle public/publishable flags for restricted suites.
            for forbidden_flag in ["public_ranking_allowed", "public_board_allowed", "publishable"] {
                if obj.get(forbidden_flag).and_then(Value::as_bool) == Some(true) {
                    bail!(
                        "dataset `{}` forbids `{forbidden_flag}: true` (internal only)",
                        pin.id.as_str()
                    );
                }
            }
            obj.insert("public_board_allowed".into(), Value::Bool(false));
            obj.insert("public_ranking_allowed".into(), Value::Bool(false));
            obj.insert("publishable".into(), Value::Bool(false));
        } else {
            obj.entry("public_board_allowed".to_string())
                .or_insert(Value::Bool(true));
            obj.entry("publishable".to_string())
                .or_insert(Value::Bool(req.publishable));
        }
        obj.entry("dataset_id".to_string())
            .or_insert_with(|| Value::String(pin.id.as_str().to_string()));
        obj.entry("leaderboard_id".to_string())
            .or_insert_with(|| Value::String(pin.leaderboard_id.to_string()));
        obj.entry("dataset_epoch".to_string())
            .or_insert_with(|| json!(pin.epoch));
    }

    let receipt = BenchReceiptV2 {
        schema_version: BENCH_RECEIPT_SCHEMA_VERSION.to_string(),
        test_type: TestType::KnowledgeQa,
        scorer_id: SCORER_ID.to_string(),
        scorer_version: env!("CARGO_PKG_VERSION").to_string(),
        spec_sha256: Some(pin.dataset_pin_sha256()?),
        suite: pin.id.as_str().to_string(),
        routing_mode: req.routing_mode.clone(),
        alex_bench_model: req.model_label.clone(),
        harness_version: env!("CARGO_PKG_VERSION").to_string(),
        eligible: req.critical_vetoes.is_empty(),
        critical_vetoes: req.critical_vetoes.clone(),
        trace_sha256: req.trace_sha256.clone(),
        measured_utc_ms: utc_ms(),
        metrics,
    };

    let receipt_val = serde_json::to_value(&receipt)?;
    validate_public_receipt_json(&receipt_val)?;
    Ok(receipt)
}

/// Offline prediction record loaded from JSONL by `alex-bench knowledge eval-offline`.
#[derive(Debug, Clone, Deserialize)]
pub struct OfflinePredictionRecord {
    pub id: String,
    #[serde(default)]
    pub split: Option<KnowledgeSplit>,
    #[serde(default)]
    pub prediction: Option<String>,
    #[serde(default)]
    pub answer: Option<String>,
    #[serde(default)]
    pub answers: Vec<String>,
    #[serde(default)]
    pub judge_output: Option<String>,
    #[serde(default)]
    pub gold_session_ids: Vec<String>,
    #[serde(default)]
    pub retrieved_session_ids: Vec<String>,
    #[serde(default)]
    pub is_abstention: bool,
    #[serde(default)]
    pub qrels: BTreeMap<String, f64>,
    #[serde(default)]
    pub ranked_doc_ids: Vec<String>,
}

/// Options for offline deterministic scoring (`alex-bench knowledge eval-offline`).
#[derive(Debug, Clone)]
pub struct OfflineEvalOptions {
    pub dataset_id: DatasetId,
    pub predictions_path: PathBuf,
    pub split_filter: Option<KnowledgeSplit>,
    pub arm_mode: ArmMode,
    pub candidate_model: String,
    pub judge_pin: Option<JudgePin>,
    pub memory_dir: Option<PathBuf>,
    pub allow_quarantined_internal: bool,
    pub request_public_board: bool,
    pub out_dir: Option<PathBuf>,
}

/// Score an offline JSONL prediction file deterministically (ZERO network calls) and emit a
/// contamination-verified `BenchReceiptV2`.
pub fn run_offline_eval(opts: &OfflineEvalOptions) -> Result<BenchReceiptV2> {
    let pin = dataset_pin(opts.dataset_id);
    pin.ensure_usable(opts.allow_quarantined_internal)?;
    if opts.request_public_board {
        pin.ensure_public_board_allowed()?;
    }
    if opts.dataset_id == DatasetId::SciFact {
        ensure_scifact_retrieval_only(opts.arm_mode)?;
    }

    // Reject `--out-dir` equal to or inside sealed `--memory-dir` (including symlink aliases)
    // BEFORE snapshotting or writing so receipt emission can never invalidate the write seal.
    if let (Some(mem_dir), Some(out_dir)) = (&opts.memory_dir, &opts.out_dir) {
        ensure_disjoint_out_dir(mem_dir, out_dir)?;
    }

    // Zero-Postgres write-immutability seal over `--memory-dir` when provided.
    let before_seal = match &opts.memory_dir {
        Some(dir) => Some(FileTreeSnapshot::capture(dir)?),
        None => None,
    };

    let raw_bytes = std::fs::read(&opts.predictions_path)
        .with_context(|| format!("reading predictions {}", opts.predictions_path.display()))?;
    let trace_sha256 = sha256_hex(&raw_bytes);
    let raw_text = std::str::from_utf8(&raw_bytes)
        .with_context(|| format!("predictions {} must be valid UTF-8", opts.predictions_path.display()))?;

    let mut records = Vec::new();
    let mut seen_ids = std::collections::BTreeSet::new();
    for (line_no, line) in raw_text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let rec: OfflinePredictionRecord = serde_json::from_str(t).with_context(|| {
            format!(
                "{}:{} invalid offline prediction JSON",
                opts.predictions_path.display(),
                line_no + 1
            )
        })?;
        if rec.id.trim().is_empty() {
            bail!(
                "{}:{} prediction record has empty `id`",
                opts.predictions_path.display(),
                line_no + 1
            );
        }
        if !seen_ids.insert(rec.id.clone()) {
            bail!(
                "{}:{} duplicate prediction item id `{}`",
                opts.predictions_path.display(),
                line_no + 1,
                rec.id
            );
        }
        if let Some(want) = opts.split_filter
            && rec.split != Some(want)
        {
            continue;
        }
        records.push(rec);
    }
    if records.is_empty() {
        bail!(
            "no offline prediction items matched in {}",
            opts.predictions_path.display()
        );
    }

    let mut critical_vetoes = Vec::new();
    let (metrics, publishable) = match opts.dataset_id {
        DatasetId::TwoWiki | DatasetId::HotpotQa => {
            let mut em_sum = 0.0;
            let mut f1_sum = 0.0;
            let mut prec_sum = 0.0;
            let mut rec_sum = 0.0;
            for r in &records {
                let pred = r.prediction.as_deref().unwrap_or("");
                let s = if !r.answers.is_empty() {
                    if r.answers.iter().all(|a| a.trim().is_empty()) {
                        bail!(
                            "{} item `{}` has only blank reference answers in `answers`",
                            pin.id.as_str(),
                            r.id
                        );
                    }
                    qa_answer_score_multi(pred, &r.answers)
                } else if let Some(gold) = r.answer.as_deref() {
                    if gold.trim().is_empty() {
                        bail!(
                            "{} item `{}` has empty reference `answer`",
                            pin.id.as_str(),
                            r.id
                        );
                    }
                    qa_answer_score(pred, gold)
                } else {
                    bail!(
                        "{} item `{}` missing reference answer (`answer` or non-empty `answers`)",
                        pin.id.as_str(),
                        r.id
                    );
                };
                em_sum += s.exact_match;
                f1_sum += s.f1;
                prec_sum += s.precision;
                rec_sum += s.recall;
            }
            let n = records.len() as f64;
            let em_pct = round2((em_sum / n) * 100.0);
            let f1_pct = round2((f1_sum / n) * 100.0);
            (
                json!({
                    "dataset_id": pin.id.as_str(),
                    "leaderboard_id": pin.leaderboard_id,
                    "items_scored": records.len(),
                    "headline_metric": "em_pct",
                    "score_pct": em_pct,
                    "em_pct": em_pct,
                    "f1_pct": f1_pct,
                    "precision_pct": round2((prec_sum / n) * 100.0),
                    "recall_pct": round2((rec_sum / n) * 100.0),
                    "judge": "none (deterministic)",
                    "recorded_brain_baseline": Value::Null,
                    "public_ranking_allowed": false
                }),
                false,
            )
        }
        DatasetId::LongMemEvalS => {
            let mut judged_n = 0usize;
            let mut judged_correct = 0usize;
            let mut dev_judged = 0usize;
            let mut dev_correct = 0usize;
            let mut holdout_judged = 0usize;
            let mut holdout_correct = 0usize;
            let mut unsplit_judged = 0usize;
            let mut missing_verdict_ids = Vec::new();
            let mut retrieval_items = Vec::new();

            for r in &records {
                if let Some(jout) = &r.judge_output {
                    let ok = parse_lme_judge(jout)
                        .with_context(|| format!("parsing judge_output for item `{}`", r.id))?;
                    judged_n += 1;
                    if ok {
                        judged_correct += 1;
                    }
                    match r.split {
                        Some(KnowledgeSplit::Dev) => {
                            dev_judged += 1;
                            if ok {
                                dev_correct += 1;
                            }
                        }
                        Some(KnowledgeSplit::Holdout) => {
                            holdout_judged += 1;
                            if ok {
                                holdout_correct += 1;
                            }
                        }
                        None => {
                            unsplit_judged += 1;
                        }
                    }
                } else {
                    missing_verdict_ids.push(r.id.as_str());
                }
                if !r.gold_session_ids.is_empty()
                    || !r.retrieved_session_ids.is_empty()
                    || r.is_abstention
                {
                    retrieval_items.push(RetrievalRecallItem {
                        gold_session_ids: r.gold_session_ids.clone(),
                        retrieved_session_ids: r.retrieved_session_ids.clone(),
                        is_abstention: r.is_abstention,
                    });
                }
            }

            if opts.arm_mode == ArmMode::Qa && !missing_verdict_ids.is_empty() {
                let sample: Vec<&str> = missing_verdict_ids.iter().copied().take(5).collect();
                bail!(
                    "LongMemEval-S QA offline eval requires `judge_output` for EVERY selected item: missing verdicts on {}/{} items (e.g. {:?})",
                    missing_verdict_ids.len(),
                    records.len(),
                    sample
                );
            }

            let qa_complete = judged_n == records.len() && judged_n > 0;
            let judge_eval = opts
                .judge_pin
                .as_ref()
                .map(|jp| evaluate_lme_judge_publishability(jp, &opts.candidate_model));
            let is_publishable = match (&opts.arm_mode, &judge_eval) {
                (ArmMode::Retrieval, _) => false,
                (ArmMode::Qa, Some(je)) => je.publishable && qa_complete,
                (ArmMode::Qa, None) => false,
            };

            let qa_accuracy_pct =
                qa_complete.then(|| round2((judged_correct as f64 / judged_n as f64) * 100.0));
            let dev_qa_accuracy_pct = (qa_complete && dev_judged > 0)
                .then(|| round2((dev_correct as f64 / dev_judged as f64) * 100.0));
            let holdout_qa_accuracy_pct = (qa_complete && holdout_judged > 0)
                .then(|| round2((holdout_correct as f64 / holdout_judged as f64) * 100.0));

            let retrieval_summary =
                (!retrieval_items.is_empty()).then(|| recall_all_at_5(&retrieval_items));
            let baseline = LONGMEMEVAL_S_BRAIN_BASELINE;
            let (exp_dev_n, exp_holdout_n, exp_full_n) = pin
                .expected_counts
                .expect("LongMemEval-S pin defines expected_counts (396, 104, 500)");

            // Compare each Brain beat bar STRICTLY against its matching benchmark population:
            // - `beats_r3_full_91_80`: full n=500 population (396 dev + 104 holdout, or 500 unsplit when unfiltered)
            // - `beats_r3_holdout_93_27`: holdout n=104 population scored from holdout items ONLY
            let full_population_scored = opts.split_filter.is_none()
                && qa_complete
                && judged_n == exp_full_n
                && ((dev_judged == exp_dev_n && holdout_judged == exp_holdout_n)
                    || (dev_judged == 0 && holdout_judged == 0 && unsplit_judged == exp_full_n));
            let holdout_population_scored = qa_complete && holdout_judged == exp_holdout_n;

            let full_qa_accuracy_pct = full_population_scored
                .then(|| round2((judged_correct as f64 / judged_n as f64) * 100.0));
            let beats_full_bar = full_population_scored
                .then(|| ((judged_correct as f64 / judged_n as f64) * 100.0) > baseline.honest_beat_bar.full_gt_pct);
            let beats_holdout_bar = holdout_population_scored
                .then(|| ((holdout_correct as f64 / holdout_judged as f64) * 100.0) > baseline.honest_beat_bar.holdout_gt_pct);

            (
                json!({
                    "dataset_id": pin.id.as_str(),
                    "leaderboard_id": pin.leaderboard_id,
                    "items_scored": records.len(),
                    "judged_items": judged_n,
                    "dev_judged_items": dev_judged,
                    "holdout_judged_items": holdout_judged,
                    "qa_accuracy_pct": qa_accuracy_pct,
                    "dev_qa_accuracy_pct": dev_qa_accuracy_pct,
                    "holdout_qa_accuracy_pct": holdout_qa_accuracy_pct,
                    "full_qa_accuracy_pct": full_qa_accuracy_pct,
                    "recall_all_at_5": retrieval_summary,
                    "judge_publishability": judge_eval,
                    "honest_beat_bar": baseline.honest_beat_bar,
                    "beats_r3_full_91_80": beats_full_bar,
                    "beats_r3_holdout_93_27": beats_holdout_bar,
                    "public_ranking_allowed": false
                }),
                is_publishable,
            )
        }
        DatasetId::Locomo => {
            let mut judged_n = 0usize;
            let mut judged_correct = 0usize;
            let mut em_sum = 0.0;
            let mut f1_sum = 0.0;
            let mut qa_n = 0usize;
            for r in &records {
                if let Some(jout) = &r.judge_output {
                    let ok = parse_lme_judge(jout)
                        .with_context(|| format!("parsing judge_output for item `{}`", r.id))?;
                    judged_n += 1;
                    if ok {
                        judged_correct += 1;
                    }
                }
                if r.prediction.is_some() && (r.answer.is_some() || !r.answers.is_empty()) {
                    let pred = r.prediction.as_deref().unwrap_or("");
                    let s = if !r.answers.is_empty() {
                        qa_answer_score_multi(pred, &r.answers)
                    } else {
                        qa_answer_score(pred, r.answer.as_deref().unwrap_or(""))
                    };
                    em_sum += s.exact_match;
                    f1_sum += s.f1;
                    qa_n += 1;
                }
            }
            let judge_acc_pct = (judged_n > 0)
                .then(|| round2((judged_correct as f64 / judged_n as f64) * 100.0));
            let em_pct = (qa_n > 0).then(|| round2((em_sum / qa_n as f64) * 100.0));
            let f1_pct = (qa_n > 0).then(|| round2((f1_sum / qa_n as f64) * 100.0));
            (
                json!({
                    "dataset_id": pin.id.as_str(),
                    "leaderboard_id": pin.leaderboard_id,
                    "license": pin.license,
                    "non_commercial": true,
                    "internal_only": true,
                    "items_scored": records.len(),
                    "judge_accuracy_pct": judge_acc_pct,
                    "em_pct": em_pct,
                    "f1_pct": f1_pct,
                    "recorded_brain_baseline": Value::Null,
                    "public_board_allowed": false,
                    "public_ranking_allowed": false,
                    "publishable": false
                }),
                false,
            )
        }
        DatasetId::SciFact => {
            let mut ndcg_sum = 0.0;
            let mut r100_sum = 0.0;
            for r in &records {
                ndcg_sum += ndcg_at_10(&r.qrels, &r.ranked_doc_ids);
                r100_sum += recall_at_100(&r.qrels, &r.ranked_doc_ids);
            }
            let n = records.len() as f64;
            let mean_ndcg = ndcg_sum / n;
            let mean_r100 = r100_sum / n;
            (
                json!({
                    "dataset_id": pin.id.as_str(),
                    "leaderboard_id": pin.leaderboard_id,
                    "quarantined": true,
                    "internal_only": true,
                    "items_scored": records.len(),
                    "headline_metric": "ndcg_at_10_pct",
                    "score_pct": round2(mean_ndcg * 100.0),
                    "ndcg_at_10": round4(mean_ndcg),
                    "recall_at_100": round4(mean_r100),
                    "recall_at_100_pct": round2(mean_r100 * 100.0),
                    "judge": "none (retrieval-only)",
                    "recorded_brain_baseline": Value::Null,
                    "public_board_allowed": false,
                    "public_ranking_allowed": false,
                    "publishable": false
                }),
                false,
            )
        }
    };

    let mut metrics = metrics;
    if let (Some(dir), Some(before)) = (&opts.memory_dir, before_seal) {
        match before.verify_unmodified(dir) {
            Ok(diff) => {
                if let Some(obj) = metrics.as_object_mut() {
                    obj.insert("write_seal_verified".into(), Value::Bool(true));
                    obj.insert(
                        "write_seal_tree_sha256".into(),
                        Value::String(diff.after_tree_sha256),
                    );
                }
            }
            Err(err) => {
                critical_vetoes.push(CriticalVeto {
                    id: "write_seal_violated".to_string(),
                    detail: err.to_string(),
                });
                if let Some(obj) = metrics.as_object_mut() {
                    obj.insert("write_seal_verified".into(), Value::Bool(false));
                }
            }
        }
    }

    let receipt = build_knowledge_receipt(&KnowledgeReceiptRequest {
        dataset_id: opts.dataset_id,
        model_label: opts.candidate_model.clone(),
        routing_mode: "offline-deterministic".to_string(),
        trace_sha256,
        request_public_board: opts.request_public_board,
        publishable,
        allow_quarantined_internal: opts.allow_quarantined_internal,
        critical_vetoes,
        metrics,
    })?;

    if let Some(out_dir) = &opts.out_dir {
        if let Some(mem_dir) = &opts.memory_dir {
            ensure_disjoint_out_dir(mem_dir, out_dir)?;
        }
        write_receipt(out_dir, &receipt)?;
    }

    Ok(receipt)
}

/// Ensure `--out-dir` does not resolve to `--memory-dir` or any descendant (including symlink
/// aliases and not-yet-created subdirectories) so writing `receipt.json` cannot taint the seal.
fn ensure_disjoint_out_dir(memory_dir: &Path, out_dir: &Path) -> Result<()> {
    let canon_mem = std::fs::canonicalize(memory_dir)
        .with_context(|| format!("canonicalizing --memory-dir {}", memory_dir.display()))?;
    let resolved_out = resolve_path_preserving_missing(out_dir)
        .with_context(|| format!("resolving --out-dir {}", out_dir.display()))?;
    if resolved_out == canon_mem || resolved_out.starts_with(&canon_mem) {
        bail!(
            "--out-dir ({}) must not be equal to or inside sealed --memory-dir ({})",
            out_dir.display(),
            memory_dir.display()
        );
    }
    Ok(())
}

fn resolve_path_preserving_missing(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("reading current working directory")?
            .join(path)
    };
    resolve_components_with_symlinks(&abs, 0)
}

fn resolve_components_with_symlinks(abs: &Path, depth: u8) -> Result<PathBuf> {
    if depth > 40 {
        bail!(
            "too many levels of symbolic links while resolving {}",
            abs.display()
        );
    }
    let mut cur = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::Prefix(p) => cur.push(p.as_os_str()),
            std::path::Component::RootDir => cur.push(comp.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if cur.exists() {
                    cur = std::fs::canonicalize(&cur)?;
                }
                cur.pop();
            }
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        let target = std::fs::read_link(&cur)?;
                        let next = if target.is_absolute() {
                            target
                        } else {
                            cur.parent().unwrap_or_else(|| Path::new("/")).join(target)
                        };
                        cur = resolve_components_with_symlinks(&next, depth + 1)?;
                    } else if cur.exists() {
                        cur = std::fs::canonicalize(&cur)?;
                    }
                }
            }
        }
    }
    Ok(cur)
}

pub fn write_receipt(out_dir: &Path, receipt: &BenchReceiptV2) -> Result<PathBuf> {
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("creating output dir {}", out_dir.display()))?;
    let path = out_dir.join("receipt.json");
    let body = serde_json::to_string_pretty(receipt)? + "\n";
    std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// Produce a structured JSON inventory for `alex-bench knowledge list --json`.
pub fn registry_inventory_json() -> Result<Value> {
    let mut datasets = Vec::with_capacity(DATASET_PINS.len());
    for pin in DATASET_PINS {
        datasets.push(json!({
            "id": pin.id,
            "file": pin.file,
            "bytes": pin.bytes,
            "epoch": pin.epoch,
            "sha256": pin.sha256,
            "dataset_pin_sha256": pin.dataset_pin_sha256()?,
            "url": pin.url,
            "license": pin.license,
            "non_commercial": pin.non_commercial,
            "quarantined": pin.quarantined,
            "quarantine_reason": pin.quarantine_reason,
            "public_board_allowed": pin.public_board_allowed,
            "leaderboard_id": pin.leaderboard_id,
            "scorer": pin.scorer,
            "extra_files": pin.extra_files,
            "expected_cluster_map_sha256": pin.expected_cluster_map_sha256,
            "expected_counts": pin.expected_counts.map(|(dev, holdout, total)| json!({
                "dev": dev, "holdout": holdout, "total": total
            })),
            "recorded_brain_baseline": recorded_brain_baseline(pin.id),
        }));
    }
    Ok(json!({
        "scorer_id": SCORER_ID,
        "boot_seed": BOOT_SEED,
        "holdout_share": HOLDOUT_SHARE,
        "false_gap_metric": FALSE_GAP_METRIC,
        "datasets": datasets,
        "brainy_load396_fixture": BRAINY_LOAD396_FIXTURE,
        "pure_rust_brain_rlibs": PURE_RUST_BRAIN_RLIBS,
        "excluded_brain_crates": EXCLUDED_BRAIN_CRATES,
    }))
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alex-bench-k0-test-{tag}-{}-{}-{seq}",
            std::process::id(),
            utc_ms()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    // -----------------------------------------------------------------------
    // 1. Pinned Dataset Registry & Baselines
    // -----------------------------------------------------------------------

    #[test]
    fn all_five_dataset_pins_pass_strict_spec_and_match_pythagoras_verbatim() {
        assert_eq!(DATASET_PINS.len(), 5);
        for pin in DATASET_PINS {
            pin.assert_pinned_spec().expect("every pin must be valid lowercase 64-hex");
        }

        let lme = dataset_pin(DatasetId::LongMemEvalS);
        assert_eq!(lme.file, "longmemeval_s_cleaned.json");
        assert_eq!(lme.bytes, 277_383_467);
        assert_eq!(lme.epoch, 2);
        assert_eq!(
            lme.sha256,
            "d6f21ea9d60a0d56f34a05b609c79c88a451d2ae03597821ea3d5a9678c3a442"
        );
        assert_eq!(
            lme.url,
            "https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/98d7416c24c778c2fee6e6f3006e7a073259d48f/longmemeval_s_cleaned.json"
        );
        assert_eq!(lme.license, "MIT");
        assert!(!lme.non_commercial);
        assert!(!lme.quarantined);
        assert!(lme.public_board_allowed);
        assert_eq!(lme.leaderboard_id, "lme-s-qa");
        assert_eq!(
            lme.expected_cluster_map_sha256,
            Some("77751cf4a143e53b980ce2ca4e91a8c4c28d558d273107d31ad82cbef287e6db")
        );
        assert_eq!(lme.expected_counts, Some((396, 104, 500)));
        assert_eq!(lme.dataset_pin_sha256().unwrap(), lme.sha256);

        let tw = dataset_pin(DatasetId::TwoWiki);
        assert_eq!(tw.file, "2wiki-dev.parquet");
        assert_eq!(tw.bytes, 30_056_098);
        assert_eq!(tw.epoch, 1);
        assert_eq!(
            tw.sha256,
            "c0d8b60b9026b728fb07ad74c5252a0f188f6942e8ba5c02df4dfa369502ea8d"
        );
        assert!(tw.public_board_allowed);
        assert_eq!(tw.dataset_pin_sha256().unwrap(), tw.sha256);

        let hp = dataset_pin(DatasetId::HotpotQa);
        assert_eq!(hp.file, "hotpotqa-distractor-dev.parquet");
        assert_eq!(hp.bytes, 27_452_575);
        assert_eq!(hp.epoch, 1);
        assert_eq!(
            hp.sha256,
            "c20b638ca82b21d04fe12e14ff417ad05153d4d215a65de54497fca4e972f7c6"
        );
        assert!(hp.public_board_allowed);

        let lc = dataset_pin(DatasetId::Locomo);
        assert_eq!(lc.file, "locomo10.json");
        assert_eq!(lc.bytes, 2_805_274);
        assert_eq!(lc.epoch, 1);
        assert_eq!(
            lc.sha256,
            "79fa87e90f04081343b8c8debecb80a9a6842b76a7aa537dc9fdf651ea698ff4"
        );
        assert_eq!(lc.license, "CC BY-NC 4.0");
        assert!(lc.non_commercial);
        assert!(!lc.quarantined);
        assert!(!lc.public_board_allowed);
        assert!(lc.ensure_public_board_allowed().is_err());

        let sf = dataset_pin(DatasetId::SciFact);
        assert_eq!(sf.file, "scifact-test.tsv");
        assert_eq!(sf.bytes, 5_389);
        assert_eq!(sf.epoch, 1);
        assert_eq!(
            sf.sha256,
            "0864bb985e0ca2367ba217977e72004d549054b2b06666ed9d4825ac7c21284c"
        );
        assert_eq!(sf.extra_files.len(), 2);
        assert_eq!(sf.extra_files[0].file, "scifact-corpus.jsonl.gz");
        assert_eq!(sf.extra_files[0].bytes, 2_758_600);
        assert_eq!(
            sf.extra_files[0].sha256,
            "2f4a2a264485e5b5b95ae9cd5534817447757423991a4767d6da811539c0853e"
        );
        assert_eq!(sf.extra_files[1].file, "scifact-queries.jsonl.gz");
        assert_eq!(sf.extra_files[1].bytes, 49_271);
        assert_eq!(
            sf.extra_files[1].sha256,
            "c29574b9cb8fdf043df8494f689de15f4604ac4b585eb34bda9b6a389aa6c4d3"
        );
        assert!(sf.quarantined);
        assert!(!sf.public_board_allowed);

        // Multi-file pin hash matches sha256(JSON([primary, ...extra])).
        let expected_sf_pin = sha256_hex(
            serde_json::to_string(&[
                sf.sha256,
                sf.extra_files[0].sha256,
                sf.extra_files[1].sha256,
            ])
            .unwrap()
            .as_bytes(),
        );
        assert_eq!(sf.dataset_pin_sha256().unwrap(), expected_sf_pin);
        assert_ne!(expected_sf_pin, sf.sha256);
    }

    #[test]
    fn recorded_brain_baselines_cover_all_three_unpooled_lme_repeats_and_none_for_others() {
        let lme_base = recorded_brain_baseline(DatasetId::LongMemEvalS).expect("LME-S baseline");
        assert!(!lme_base.repeats_pooled);
        assert!(!lme_base.public_ranking_allowed);
        assert_eq!(lme_base.repeats.len(), 3);
        assert_eq!(
            (
                lme_base.repeats[0].dev.value_pct,
                lme_base.repeats[0].holdout.value_pct,
                lme_base.repeats[0].full.value_pct
            ),
            (88.89, 92.31, 89.60)
        );
        assert_eq!(
            (
                lme_base.repeats[1].dev.value_pct,
                lme_base.repeats[1].holdout.value_pct,
                lme_base.repeats[1].full.value_pct
            ),
            (90.66, 89.42, 90.40)
        );
        assert_eq!(
            (
                lme_base.repeats[2].dev.value_pct,
                lme_base.repeats[2].holdout.value_pct,
                lme_base.repeats[2].full.value_pct
            ),
            (91.41, 93.27, 91.80)
        );
        assert_eq!(lme_base.honest_beat_bar.full_gt_pct, 91.80);
        assert_eq!(lme_base.honest_beat_bar.full_n, 500);
        assert_eq!(lme_base.honest_beat_bar.holdout_gt_pct, 93.27);
        assert_eq!(lme_base.honest_beat_bar.holdout_n, 104);

        assert!(recorded_brain_baseline(DatasetId::Locomo).is_none());
        assert!(recorded_brain_baseline(DatasetId::TwoWiki).is_none());
        assert!(recorded_brain_baseline(DatasetId::HotpotQa).is_none());
        assert!(recorded_brain_baseline(DatasetId::SciFact).is_none());
    }

    #[test]
    fn pure_rust_brain_rlib_catalog_has_nine_crates_and_excludes_napi_and_postgres() {
        assert_eq!(PURE_RUST_BRAIN_RLIBS.len(), 9);
        for c in PURE_RUST_BRAIN_RLIBS {
            assert_eq!(c.crate_type, "rlib");
            for dep in c.direct_deps {
                assert!(
                    !dep.contains("postgres") && !dep.contains("sqlx") && !dep.contains("napi"),
                    "pure-rust rlib {} must not list forbidden dep {dep}",
                    c.name
                );
            }
        }
        let excluded_names: Vec<&str> = EXCLUDED_BRAIN_CRATES.iter().map(|c| c.name).collect();
        assert!(excluded_names.contains(&"brain-core"));
        assert!(excluded_names.contains(&"omni-rs-pg"));
        const { assert!(!BRAINY_LOAD396_FIXTURE.measured) };
        assert_eq!(BRAINY_LOAD396_FIXTURE.question_count, 72);
    }

    #[test]
    fn scifact_quarantine_fails_closed_without_explicit_opt_in() {
        let dir = unique_temp_dir("scifact-q");
        let err = verify_pin(DatasetId::SciFact, &dir, false)
            .expect_err("scifact must fail closed without --allow-quarantined-internal");
        let msg = err.to_string();
        assert!(msg.contains("QUARANTINED") && msg.contains("#262"), "{msg}");

        // Even with explicit opt-in, missing files fail closed (and public board is STILL forbidden).
        let err_missing = verify_pin(DatasetId::SciFact, &dir, true)
            .expect_err("missing files must fail verification");
        assert!(err_missing.to_string().contains("missing"), "{err_missing}");
        assert!(dataset_pin(DatasetId::SciFact).ensure_public_board_allowed().is_err());

        // SciFact answering arm refuses before any execution.
        assert!(ensure_scifact_retrieval_only(ArmMode::Qa).is_err());
        assert!(ensure_scifact_retrieval_only(ArmMode::Retrieval).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_pin_rejects_tampered_size_and_uppercase_hex() {
        let dir = unique_temp_dir("verify-pin");
        std::fs::write(dir.join("locomo10.json"), b"not-the-real-file").unwrap();
        let err = verify_pin(DatasetId::Locomo, &dir, false).expect_err("wrong size must fail");
        assert!(err.to_string().contains("byte size mismatch"), "{err}");

        let bad_pin = DatasetPin {
            sha256: "D6F21EA9D60A0D56F34A05B609C79C88A451D2AE03597821EA3D5A9678C3A442",
            ..*dataset_pin(DatasetId::LongMemEvalS)
        };
        assert!(
            bad_pin.assert_pinned_spec().is_err(),
            "uppercase SHA-256 hex must fail strict lowercase check"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // 2. Exact `brain-autokb-grade` Split Kernel & Cluster Builders
    // -----------------------------------------------------------------------

    #[test]
    fn split_kernel_matches_exact_sha256_top52_formula_and_is_invariant_across_families() {
        let cluster = "cluster-alpha-001";
        let epoch = 2u64;
        let expected_key = format!("brainbench-split\0{BOOT_SEED}\0{epoch}\0{cluster}");
        let digest = Sha256::digest(expected_key.as_bytes());
        let expected_top52 = u64::from_be_bytes(digest[0..8].try_into().unwrap()) >> 12;
        let expected_draw = (expected_top52 as f64) / 4_503_599_627_370_496.0;
        let expected_split = if expected_draw < 0.2 {
            KnowledgeSplit::Holdout
        } else {
            KnowledgeSplit::Dev
        };

        let d1 = assign_split_with_draw(cluster, epoch, SplitFamily::MultiHop, BOOT_SEED).unwrap();
        let d2 = assign_split_with_draw(cluster, epoch, SplitFamily::Abstention, BOOT_SEED).unwrap();
        let d3 =
            assign_split_with_draw(cluster, epoch, SplitFamily::SourceLookup, BOOT_SEED).unwrap();

        assert_eq!(d1.top52, expected_top52);
        assert_eq!(d1.draw, expected_draw);
        assert_eq!(d1.split, expected_split);
        // Family MUST NOT change draw or split side.
        assert_eq!(d1.top52, d2.top52);
        assert_eq!(d1.draw, d2.draw);
        assert_eq!(d1.split, d2.split);
        assert_eq!(d1.split, d3.split);

        // Reject empty cluster, epoch=0, and unknown family.
        assert!(assign_split("", 2, SplitFamily::MultiHop, BOOT_SEED).is_err());
        assert!(assign_split(cluster, 0, SplitFamily::MultiHop, BOOT_SEED).is_err());
        assert!(assign_split_named_family(cluster, 2, "bogus-family", BOOT_SEED).is_err());

        // Unpaired UTF-16 surrogate maps to U+FFFD identically to brain-autokb-grade.
        let units: &[u16] = &[b'a' as u16, 0xD800, b'b' as u16];
        let u_draw = assign_split_utf16(units, 1, SplitFamily::SingleFact, BOOT_SEED).unwrap();
        let s_draw =
            assign_split_with_draw("a\u{FFFD}b", 1, SplitFamily::SingleFact, BOOT_SEED).unwrap();
        assert_eq!(u_draw.top52, s_draw.top52);
        assert_eq!(u_draw.split, s_draw.split);
    }

    #[test]
    fn split_kernel_distribution_is_near_twenty_percent_holdout_over_synthetic_clusters() {
        let mut holdout = 0usize;
        let total = 1000usize;
        for i in 0..total {
            let cid = format!("synthetic-cluster-{i:04}");
            if assign_split(&cid, 2, SplitFamily::SingleSession, BOOT_SEED).unwrap()
                == KnowledgeSplit::Holdout
            {
                holdout += 1;
            }
        }
        assert!(
            (150..=250).contains(&holdout),
            "expected ~20% holdout over 1000 clusters, got {holdout}/{total}"
        );
    }

    #[test]
    fn longmemeval_union_find_merges_shared_session_ids_and_identical_haystack_json() {
        let shared_session_content = json!([
            {"role": "user", "content": "We deployed Meridian v2 on Tuesday."}
        ]);
        let items = vec![
            // q1 and q2 share answer_session_id "sess-1"
            LongMemEvalItem {
                question_id: "q_001".into(),
                question_type: "single-session-user".into(),
                answer_session_ids: vec!["sess-1".into()],
                haystack_session_ids: vec!["sess-1".into()],
                haystack_sessions: vec![shared_session_content.clone()],
            },
            LongMemEvalItem {
                question_id: "q_002_abs".into(),
                question_type: "single-session-user".into(),
                answer_session_ids: vec!["sess-1".into()],
                haystack_session_ids: vec!["sess-1".into()],
                haystack_sessions: vec![json!([{"role": "user", "content": "different text"}])],
            },
            // q3 has a DIFFERENT session id ("sess-99"), but IDENTICAL haystack session JSON to q1!
            LongMemEvalItem {
                question_id: "q_003".into(),
                question_type: "multi-session".into(),
                answer_session_ids: vec!["sess-99".into()],
                haystack_session_ids: vec!["sess-99".into()],
                haystack_sessions: vec![shared_session_content],
            },
            // q4 is an independent component
            LongMemEvalItem {
                question_id: "q_004".into(),
                question_type: "temporal-reasoning".into(),
                answer_session_ids: vec!["sess-other".into()],
                haystack_session_ids: vec!["sess-other".into()],
                haystack_sessions: vec![json!([{"role": "user", "content": "Unrelated turn."}])],
            },
        ];

        let report = build_longmemeval_splits(&items, BOOT_SEED, 2, false).unwrap();
        assert_eq!(report.total, 4);
        assert_eq!(report.component_count, 2);

        // q1, q2_abs, q3 must share one exact component hash = sha256(["q_001","q_002_abs","q_003"]).
        let expected_comp =
            sha256_hex(br#"["q_001","q_002_abs","q_003"]"#);
        assert_eq!(report.entries[0].cluster_id, expected_comp);
        assert_eq!(report.entries[1].cluster_id, expected_comp);
        assert_eq!(report.entries[2].cluster_id, expected_comp);
        // Abstention item q_002_abs uses SplitFamily::Abstention yet lands on the exact same split side.
        assert_eq!(report.entries[1].family, SplitFamily::Abstention);
        assert_eq!(report.entries[0].split, report.entries[1].split);
        assert_eq!(report.entries[0].split, report.entries[2].split);
        // q4 is separate.
        assert_eq!(
            report.entries[3].cluster_id,
            sha256_hex(br#"["q_004"]"#)
        );
    }

    #[test]
    fn dataset_cluster_builders_deduplicate_and_sort_deterministically() {
        let c1 = supporting_facts_cluster_id(&["Beta", "Alpha", "Beta"]).unwrap();
        let c2 = supporting_facts_cluster_id(&["Alpha", "Beta"]).unwrap();
        assert_eq!(c1, c2);
        assert_eq!(c1, sha256_hex(br#"["Alpha","Beta"]"#));
        assert!(supporting_facts_cluster_id::<&str>(&[]).is_err());

        let s1 = scifact_cluster_id(&["doc-20", "doc-10", "doc-20"]).unwrap();
        assert_eq!(s1, sha256_hex(br#"["doc-10","doc-20"]"#));
        assert!(scifact_cluster_id::<&str>(&[]).is_err());

        assert_eq!(locomo_cluster_id("conv-07").unwrap(), "conv-07");
        assert!(locomo_cluster_id("   ").is_err());
    }

    // -----------------------------------------------------------------------
    // 3. Deterministic Scorers (`qa-f1`, `parse_lme_judge`, `recall_all_at_5`, `ndcg_at_10`)
    // -----------------------------------------------------------------------

    #[test]
    fn qa_answer_score_matches_qa_f1_ts_edge_cases_verbatim() {
        // Articles, ASCII punctuation, case, and Python/Unicode whitespace.
        assert_eq!(
            normalize_qa_answer("  The  Eiffel, an Tower!\u{00a0}\t(a)  "),
            "eiffel tower"
        );
        let exact = qa_answer_score("The Eiffel Tower!", "eiffel tower");
        assert_eq!(exact.exact_match, 1.0);
        assert_eq!(exact.f1, 1.0);

        // Empty/empty => EM = 1.0, F1 = 0.0 (verified in qa-f1.ts).
        let empty = qa_answer_score("", "");
        assert_eq!(empty.exact_match, 1.0);
        assert_eq!(empty.f1, 0.0);

        let articles_only = qa_answer_score("the", "a");
        assert_eq!(articles_only.exact_match, 1.0);
        assert_eq!(articles_only.f1, 0.0);

        // `yes` / `no` / `noanswer` mismatch forces F1 = 0.0 even with token overlap!
        let yn_mismatch = qa_answer_score("yes indeed", "yes");
        assert_eq!(yn_mismatch.exact_match, 0.0);
        assert_eq!(yn_mismatch.f1, 0.0);

        let no_mismatch = qa_answer_score("no", "no way");
        assert_eq!(no_mismatch.exact_match, 0.0);
        assert_eq!(no_mismatch.f1, 0.0);

        let na_mismatch = qa_answer_score("noanswer", "noanswer found");
        assert_eq!(na_mismatch.exact_match, 0.0);
        assert_eq!(na_mismatch.f1, 0.0);

        let yes_exact = qa_answer_score("Yes!", "yes");
        assert_eq!(yes_exact.exact_match, 1.0);
        assert_eq!(yes_exact.f1, 1.0);

        // Multiset token F1: pred = "cat cat dog" (3), gold = "cat dog dog" (3) -> overlap = 2 -> F1 = 2/3.
        let ms = qa_answer_score("cat cat dog", "cat dog dog");
        assert_eq!(ms.exact_match, 0.0);
        assert!((ms.precision - (2.0 / 3.0)).abs() < 1e-9);
        assert!((ms.recall - (2.0 / 3.0)).abs() < 1e-9);
        assert!((ms.f1 - (2.0 / 3.0)).abs() < 1e-9);
    }

    #[test]
    fn parse_lme_judge_and_judge_pin_enforcement() {
        assert!(parse_lme_judge("yes").unwrap());
        assert!(parse_lme_judge("YES.").unwrap());
        assert!(parse_lme_judge("Answer: Yes, correct.").unwrap());
        assert!(!parse_lme_judge("no").unwrap());
        assert!(!parse_lme_judge("No, wrong date.").unwrap());
        assert!(!parse_lme_judge("Verdict: NO").unwrap());

        assert!(parse_lme_judge("").is_err());
        assert!(parse_lme_judge("yesterday").is_err());
        assert!(parse_lme_judge("none").is_err());
        assert!(parse_lme_judge("yes or no").is_err());
        assert!(parse_lme_judge("yes/no").is_err());

        let valid_sha = "a".repeat(64);
        let good_pin = JudgePin {
            model: OFFICIAL_LME_JUDGE_MODEL.to_string(),
            prompt_id: OFFICIAL_LME_JUDGE_PROMPT_ID.to_string(),
            actor: JudgePinActor::Human {
                operator: "evaluator-1".to_string(),
                validation_receipt_sha256: valid_sha.clone(),
            },
            self_judged: false,
        };
        assert!(validate_human_judge_pin(&good_pin).is_ok());
        assert!(
            evaluate_lme_judge_publishability(&good_pin, "qwen4-35b-a3b").publishable
        );

        // Self-judged => publishable = false.
        let self_eval = evaluate_lme_judge_publishability(&good_pin, OFFICIAL_LME_JUDGE_MODEL);
        assert!(!self_eval.publishable);

        // Agent role => refused & publishable = false.
        let agent_pin = JudgePin {
            actor: JudgePinActor::Agent,
            ..good_pin.clone()
        };
        assert!(validate_human_judge_pin(&agent_pin).is_err());
        assert!(!evaluate_lme_judge_publishability(&agent_pin, "qwen4-35b-a3b").publishable);

        // Unpinned => publishable = false.
        let unpinned = JudgePin {
            actor: JudgePinActor::Unpinned,
            ..good_pin.clone()
        };
        assert!(!evaluate_lme_judge_publishability(&unpinned, "qwen4-35b-a3b").publishable);

        // Wrong prompt => publishable = false.
        let wrong_prompt = JudgePin {
            prompt_id: "custom/prompt.py".to_string(),
            ..good_pin
        };
        assert!(!evaluate_lme_judge_publishability(&wrong_prompt, "qwen4-35b-a3b").publishable);
    }

    #[test]
    fn recall_all_at_5_counts_first_five_distinct_and_excludes_abstention_and_empty_gold() {
        let items = vec![
            // Duplicates in retrieved list must collapse before taking top-5 distinct!
            RetrievalRecallItem {
                gold_session_ids: vec!["s1".into(), "s5".into()],
                retrieved_session_ids: vec![
                    "s1".into(),
                    "s1".into(),
                    "s2".into(),
                    "s3".into(),
                    "s4".into(),
                    "s5".into(),
                ],
                is_abstention: false,
            },
            // Missing one gold session from top-5 distinct -> 0.0
            RetrievalRecallItem {
                gold_session_ids: vec!["s1".into(), "s6".into()],
                retrieved_session_ids: vec![
                    "s1".into(),
                    "s2".into(),
                    "s3".into(),
                    "s4".into(),
                    "s5".into(),
                    "s6".into(),
                ],
                is_abstention: false,
            },
            // Abstention item -> excluded
            RetrievalRecallItem {
                gold_session_ids: vec!["s1".into()],
                retrieved_session_ids: vec![],
                is_abstention: true,
            },
            // Empty gold -> excluded
            RetrievalRecallItem {
                gold_session_ids: vec![],
                retrieved_session_ids: vec!["s1".into()],
                is_abstention: false,
            },
        ];
        let summary = recall_all_at_5(&items);
        assert_eq!(summary.included, 2);
        assert_eq!(summary.excluded, 2);
        assert_eq!(summary.hits, 1);
        assert!((summary.score_pct - 50.0).abs() < 1e-9);
    }

    #[test]
    fn scifact_ndcg_at_10_and_recall_at_100_match_linear_gain_and_log2_discount() {
        let mut qrels = BTreeMap::new();
        qrels.insert("d1".to_string(), 2.0);
        qrels.insert("d2".to_string(), 1.0);

        // Perfect ranking -> nDCG@10 = 1.0, Recall@100 = 1.0
        assert!((ndcg_at_10(&qrels, &["d1", "d2"]) - 1.0).abs() < 1e-12);
        assert!((recall_at_100(&qrels, &["d1", "d2"]) - 1.0).abs() < 1e-12);

        // Swapped ranking: DCG = 1/log2(2) + 2/log2(3), IDCG = 2/log2(2) + 1/log2(3)
        let dcg = 1.0 / 2.0_f64.log2() + 2.0 / 3.0_f64.log2();
        let idcg = 2.0 / 2.0_f64.log2() + 1.0 / 3.0_f64.log2();
        let got = ndcg_at_10(&qrels, &["d2", "d1"]);
        assert!((got - (dcg / idcg)).abs() < 1e-12);

        // Duplicate doc in ranking cannot inflate DCG.
        let dup = ndcg_at_10(&qrels, &["d1", "d1", "d2"]);
        assert!((dup - 1.0).abs() < 1e-12);

        // Doc beyond rank 100 excluded from Recall@100.
        let mut long_list: Vec<String> = (0..100).map(|i| format!("noise-{i}")).collect();
        long_list.push("d1".to_string());
        assert_eq!(recall_at_100(&qrels, &long_list), 0.0);
    }

    // -----------------------------------------------------------------------
    // 4. False-Gap Contract Gate & FileTreeSnapshot Write-Immutability Seal
    // -----------------------------------------------------------------------

    #[test]
    fn false_gap_contract_always_sets_scored_run_allowed_false_and_detects_violations() {
        let clean = vec![
            FalseGapCase {
                case_id: "c1".into(),
                answer_in_corpus: true,
                pre_coverage: 0.85,
                is_stale: false,
                correct_hit_at_5: true,
                abstained: false,
                fabricated_answer: false,
            },
            // Stale item does not count against non-stale false-gap denominator.
            FalseGapCase {
                case_id: "c2-stale".into(),
                answer_in_corpus: true,
                pre_coverage: 0.90,
                is_stale: true,
                correct_hit_at_5: false,
                abstained: true,
                fabricated_answer: false,
            },
            FalseGapCase {
                case_id: "c3-gap".into(),
                answer_in_corpus: false,
                pre_coverage: 0.0,
                is_stale: false,
                correct_hit_at_5: false,
                abstained: true,
                fabricated_answer: false,
            },
        ];
        let res = inspect_false_gap_contract(&clean, 0.0).unwrap();
        assert_eq!(res.metric, FALSE_GAP_METRIC);
        assert!(!res.scored_run_allowed, "scored_run_allowed MUST always be false");
        assert!(res.contract_passed);
        assert_eq!(res.qualifying_covered_cases, 1);
        assert_eq!(res.false_gap_misses, 0);
        assert_eq!(res.fake_404_fabrications, 0);

        let broken = vec![FalseGapCase {
            case_id: "c4-bad".into(),
            answer_in_corpus: false,
            pre_coverage: 0.0,
            is_stale: false,
            correct_hit_at_5: false,
            abstained: false,
            fabricated_answer: true,
        }];
        let bad_res = inspect_false_gap_contract(&broken, 0.0).unwrap();
        assert!(!bad_res.scored_run_allowed);
        assert!(!bad_res.contract_passed);
        assert_eq!(bad_res.fake_404_fabrications, 1);
    }

    #[test]
    fn file_tree_snapshot_detects_added_modified_and_removed_files() {
        let root = unique_temp_dir("write-seal");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();
        std::fs::write(root.join("sub/b.txt"), b"beta").unwrap();

        let snap = FileTreeSnapshot::capture(&root).unwrap();
        assert!(snap.verify_unmodified(&root).unwrap().is_clean());

        // Single-byte mutation fails closed.
        std::fs::write(root.join("sub/b.txt"), b"betB").unwrap();
        let err_mod = snap.verify_unmodified(&root).expect_err("mutation must fail seal");
        assert!(err_mod.to_string().contains("sub/b.txt"), "{err_mod}");

        // Restore + add file -> fails closed.
        std::fs::write(root.join("sub/b.txt"), b"beta").unwrap();
        std::fs::write(root.join("extra.tmp"), b"x").unwrap();
        let err_add = snap.verify_unmodified(&root).expect_err("added file must fail seal");
        assert!(err_add.to_string().contains("extra.tmp"), "{err_add}");

        // Remove extra + delete original file -> fails closed.
        std::fs::remove_file(root.join("extra.tmp")).unwrap();
        std::fs::remove_file(root.join("a.txt")).unwrap();
        let err_rm = snap.verify_unmodified(&root).expect_err("removed file must fail seal");
        assert!(err_rm.to_string().contains("a.txt"), "{err_rm}");

        let _ = std::fs::remove_dir_all(&root);
    }

    // -----------------------------------------------------------------------
    // 5. Known-Bad Canaries, LoCoMo / SciFact Non-Public Gate, Offline Eval
    // -----------------------------------------------------------------------

    #[test]
    fn all_four_known_bad_canaries_and_public_receipt_gate_pass() {
        let report = run_canary_suite(None).expect("all 4 Exp K0 canaries must pass");
        assert!(report.all_passed);
        assert_eq!(report.empty_memory.qa_em_pct, 0.0);
        assert!(report.empty_memory.qa_em_pct < 5.0);
        assert!(!report.always_guess.fake_404.passed);
        assert!(!report.always_guess.false_gap.contract_passed);
        assert!(!report.always_guess.false_gap.scored_run_allowed);
        assert_eq!(report.grounded_oracle.qa_em_pct, 100.0);
        assert!(report.grounded_oracle.fake_404.passed);
        assert!(report.grounded_oracle.false_gap.contract_passed);
        assert!(!report.grounded_oracle.false_gap.scored_run_allowed);
        assert!(report.write_seal_verified);
        assert!(report.receipt_gate.receipt_gate_passed);
        assert!(report.receipt_gate.locomo_public_board_refused);
        assert!(report.receipt_gate.scifact_public_board_refused);
        assert!(report.receipt_gate.holdout_leak_refused);
        assert!(report.receipt_gate.canary_string_leak_refused);
        assert!(report.receipt_gate.raw_prompt_leak_refused);

        let val = serde_json::to_value(&report.canary_receipt).unwrap();
        assert_eq!(val["test_type"], "knowledge_qa");
        assert_eq!(val["scorer_id"], SCORER_ID);
        assert!(validate_public_receipt_json(&val).is_ok());
    }

    #[test]
    fn public_receipt_validator_blocks_locomo_and_scifact_public_ranking_flags() {
        let bad_locomo = json!({
            "schema_version": "2.0",
            "test_type": "knowledge_qa",
            "suite": "locomo",
            "trace_sha256": "a".repeat(64),
            "metrics": {
                "dataset_id": "locomo",
                "public_ranking_allowed": true
            }
        });
        assert!(validate_public_receipt_json(&bad_locomo).is_err());

        let bad_scifact = json!({
            "schema_version": "2.0",
            "test_type": "knowledge_qa",
            "suite": "scifact",
            "trace_sha256": "a".repeat(64),
            "metrics": {
                "dataset_id": "scifact",
                "publishable": true
            }
        });
        assert!(validate_public_receipt_json(&bad_scifact).is_err());
    }

    #[test]
    fn offline_eval_scores_twowiki_and_enforces_write_seal() {
        let dir = unique_temp_dir("offline-eval");
        let preds = dir.join("preds.jsonl");
        let mem = dir.join("memory");
        std::fs::create_dir_all(&mem).unwrap();
        std::fs::write(mem.join("notes.md"), b"synthetic note").unwrap();
        std::fs::write(
            &preds,
            concat!(
                r#"{"id":"q1","prediction":"The Meridian","answer":"meridian"}"#,
                "\n",
                r#"{"id":"q2","prediction":"yes","answer":"no"}"#,
                "\n"
            ),
        )
        .unwrap();

        let receipt = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::TwoWiki,
            predictions_path: preds,
            split_filter: None,
            arm_mode: ArmMode::Qa,
            candidate_model: "qwen4-35b-a3b-nvfp4".to_string(),
            judge_pin: None,
            memory_dir: Some(mem),
            allow_quarantined_internal: false,
            request_public_board: false,
            out_dir: Some(dir.join("out")),
        })
        .unwrap();

        assert_eq!(receipt.test_type, TestType::KnowledgeQa);
        assert_eq!(receipt.scorer_id, SCORER_ID);
        assert_eq!(receipt.metrics["em_pct"], 50.0);
        assert_eq!(receipt.metrics["f1_pct"], 50.0);
        assert_eq!(receipt.metrics["write_seal_verified"], true);
        assert!(dir.join("out/receipt.json").is_file());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_pin_spec_passes_matching_single_and_multi_file_and_catches_hash_tamper() {
        let dir = unique_temp_dir("pin-spec");
        let p_bytes = b"primary-payload-01";
        let e_bytes = b"extra-payload-02";
        std::fs::write(dir.join("p.tsv"), p_bytes).unwrap();
        std::fs::write(dir.join("e.gz"), e_bytes).unwrap();
        let p_sha: &'static str = Box::leak(sha256_hex(p_bytes).into_boxed_str());
        let e_sha: &'static str = Box::leak(sha256_hex(e_bytes).into_boxed_str());
        let extras: &'static [ExtraFilePin] = Box::leak(
            vec![ExtraFilePin {
                file: "e.gz",
                bytes: e_bytes.len() as u64,
                sha256: e_sha,
                url: "https://example.invalid/e.gz",
            }]
            .into_boxed_slice(),
        );
        let pin = DatasetPin {
            id: DatasetId::TwoWiki,
            file: "p.tsv",
            bytes: p_bytes.len() as u64,
            epoch: 1,
            sha256: p_sha,
            url: "https://example.invalid/p.tsv",
            license: "Apache-2.0",
            non_commercial: false,
            quarantined: false,
            quarantine_reason: None,
            public_board_allowed: true,
            leaderboard_id: "2wiki",
            scorer: "qa-f1",
            extra_files: extras,
            expected_cluster_map_sha256: None,
            expected_counts: None,
        };

        let ok = verify_pin_spec(&pin, &dir, false).expect("matching multi-file pin passes");
        assert_eq!(ok.files.len(), 2);
        assert_eq!(ok.dataset_pin_sha256, pin.dataset_pin_sha256().unwrap());

        // Same byte length, 1 byte changed -> SHA-256 mismatch must fail closed!
        std::fs::write(dir.join("e.gz"), b"extra-payload-03").unwrap();
        let err = verify_pin_spec(&pin, &dir, false).expect_err("tampered byte must fail sha256");
        assert!(err.to_string().contains("pinned SHA-256 mismatch"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn board_official_judge_pin_and_offline_eval_cover_lme_locomo_and_scifact() {
        let board_ok = JudgePin {
            model: OFFICIAL_LME_JUDGE_MODEL.to_string(),
            prompt_id: OFFICIAL_LME_JUDGE_PROMPT_ID.to_string(),
            actor: JudgePinActor::BoardOfficial,
            self_judged: false,
        };
        assert!(validate_human_judge_pin(&board_ok).is_ok());
        assert!(evaluate_lme_judge_publishability(&board_ok, "qwen4-35b-a3b").publishable);

        let board_wrong_model = JudgePin {
            model: "other/model".to_string(),
            ..board_ok.clone()
        };
        assert!(validate_human_judge_pin(&board_wrong_model).is_err());
        assert!(!evaluate_lme_judge_publishability(&board_wrong_model, "qwen4-35b-a3b").publishable);

        let dir = unique_temp_dir("offline-all");

        // LongMemEval-S offline QA + retrieval + official board pin
        let lme_preds = dir.join("lme.jsonl");
        std::fs::write(
            &lme_preds,
            concat!(
                r#"{"id":"q1","split":"holdout","judge_output":"Yes.","gold_session_ids":["s1"],"retrieved_session_ids":["s1","s2"]}"#,
                "\n",
                r#"{"id":"q2_abs","split":"holdout","judge_output":"No","is_abstention":true}"#,
                "\n"
            ),
        )
        .unwrap();
        let lme_rcpt = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::LongMemEvalS,
            predictions_path: lme_preds,
            split_filter: Some(KnowledgeSplit::Holdout),
            arm_mode: ArmMode::Qa,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: Some(board_ok),
            memory_dir: None,
            allow_quarantined_internal: false,
            request_public_board: true,
            out_dir: None,
        })
        .unwrap();
        assert_eq!(lme_rcpt.metrics["qa_accuracy_pct"], 50.0);
        assert_eq!(lme_rcpt.metrics["recall_all_at_5"]["included"], 1);
        assert_eq!(lme_rcpt.metrics["recall_all_at_5"]["excluded"], 1);
        assert_eq!(lme_rcpt.metrics["publishable"], true);

        // LoCoMo internal succeeds with public_ranking_allowed=false, public board fails closed!
        let lc_preds = dir.join("locomo.jsonl");
        std::fs::write(
            &lc_preds,
            r#"{"id":"l1","judge_output":"yes","prediction":"Meridian","answer":"Meridian"}"#,
        )
        .unwrap();
        let lc_internal = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::Locomo,
            predictions_path: lc_preds.clone(),
            split_filter: None,
            arm_mode: ArmMode::Qa,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: None,
            memory_dir: None,
            allow_quarantined_internal: false,
            request_public_board: false,
            out_dir: None,
        })
        .unwrap();
        assert_eq!(lc_internal.metrics["public_ranking_allowed"], false);
        assert_eq!(lc_internal.metrics["publishable"], false);
        assert!(
            run_offline_eval(&OfflineEvalOptions {
                dataset_id: DatasetId::Locomo,
                predictions_path: lc_preds,
                split_filter: None,
                arm_mode: ArmMode::Qa,
                candidate_model: "qwen4-35b-a3b".to_string(),
                judge_pin: None,
                memory_dir: None,
                allow_quarantined_internal: false,
                request_public_board: true,
                out_dir: None,
            })
            .is_err()
        );

        // SciFact: quarantine gate + retrieval-only gate + internal scoring + public board refusal
        let sf_preds = dir.join("scifact.jsonl");
        std::fs::write(
            &sf_preds,
            r#"{"id":"sf1","qrels":{"d1":2.0,"d2":1.0},"ranked_doc_ids":["d1","d2","d3"]}"#,
        )
        .unwrap();
        assert!(
            run_offline_eval(&OfflineEvalOptions {
                dataset_id: DatasetId::SciFact,
                predictions_path: sf_preds.clone(),
                split_filter: None,
                arm_mode: ArmMode::Retrieval,
                candidate_model: "qwen4-35b-a3b".to_string(),
                judge_pin: None,
                memory_dir: None,
                allow_quarantined_internal: false,
                request_public_board: false,
                out_dir: None,
            })
            .is_err(),
            "SciFact without --allow-quarantined-internal must fail closed"
        );
        assert!(
            run_offline_eval(&OfflineEvalOptions {
                dataset_id: DatasetId::SciFact,
                predictions_path: sf_preds.clone(),
                split_filter: None,
                arm_mode: ArmMode::Qa,
                candidate_model: "qwen4-35b-a3b".to_string(),
                judge_pin: None,
                memory_dir: None,
                allow_quarantined_internal: true,
                request_public_board: false,
                out_dir: None,
            })
            .is_err(),
            "SciFact QA arm must fail closed before execution"
        );
        let sf_rcpt = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::SciFact,
            predictions_path: sf_preds.clone(),
            split_filter: None,
            arm_mode: ArmMode::Retrieval,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: None,
            memory_dir: None,
            allow_quarantined_internal: true,
            request_public_board: false,
            out_dir: None,
        })
        .unwrap();
        assert_eq!(sf_rcpt.metrics["score_pct"], 100.0);
        assert_eq!(sf_rcpt.metrics["recall_at_100_pct"], 100.0);
        assert_eq!(sf_rcpt.metrics["public_ranking_allowed"], false);
        assert_eq!(sf_rcpt.metrics["publishable"], false);
        assert!(
            run_offline_eval(&OfflineEvalOptions {
                dataset_id: DatasetId::SciFact,
                predictions_path: sf_preds,
                split_filter: None,
                arm_mode: ArmMode::Retrieval,
                candidate_model: "qwen4-35b-a3b".to_string(),
                judge_pin: None,
                memory_dir: None,
                allow_quarantined_internal: true,
                request_public_board: true,
                out_dir: None,
            })
            .is_err(),
            "SciFact public board must fail closed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn file_tree_snapshot_records_symlinks_without_following_and_detects_target_swap() {
        let root = unique_temp_dir("symlink-seal");
        let link = root.join("ptr");
        std::os::unix::fs::symlink("/nonexistent-target-a", &link).unwrap();
        let snap = FileTreeSnapshot::capture(&root).unwrap();
        assert!(snap.verify_unmodified(&root).unwrap().is_clean());

        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("/nonexistent-target-b", &link).unwrap();
        assert!(snap.verify_unmodified(&root).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    // -----------------------------------------------------------------------
    // 6. Hardening Regression Tests (CodeRabbit PR #57 — 16 catches)
    // -----------------------------------------------------------------------

    #[test]
    fn canary_scratch_dir_is_exclusive_across_concurrent_same_parent_runs() {
        let shared_parent = unique_temp_dir("canary-concurrent");
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let p = shared_parent.clone();
                std::thread::spawn(move || run_canary_suite(Some(&p)))
            })
            .collect();
        for h in handles {
            let report = h.join().expect("thread join").expect("canary run must not collide");
            assert!(report.all_passed);
            assert!(report.write_seal_verified);
        }
        let _ = std::fs::remove_dir_all(&shared_parent);
    }

    #[test]
    fn twowiki_and_hotpotqa_reject_missing_reference_answer_while_allowing_missing_prediction() {
        let dir = unique_temp_dir("missing-ref");
        let missing_gold = dir.join("missing_gold.jsonl");
        std::fs::write(&missing_gold, r#"{"id":"q1"}"#).unwrap();
        for ds in [DatasetId::TwoWiki, DatasetId::HotpotQa] {
            let err = run_offline_eval(&OfflineEvalOptions {
                dataset_id: ds,
                predictions_path: missing_gold.clone(),
                split_filter: None,
                arm_mode: ArmMode::Qa,
                candidate_model: "qwen4-35b-a3b".to_string(),
                judge_pin: None,
                memory_dir: None,
                allow_quarantined_internal: false,
                request_public_board: false,
                out_dir: None,
            })
            .expect_err("missing reference answer must fail closed");
            assert!(err.to_string().contains("missing reference answer"), "{err}");
        }

        // Missing prediction with a supplied reference answer scores 0% EM (a clean miss).
        let missing_pred = dir.join("missing_pred.jsonl");
        std::fs::write(&missing_pred, r#"{"id":"q1","answer":"Paris"}"#).unwrap();
        let rcpt = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::TwoWiki,
            predictions_path: missing_pred,
            split_filter: None,
            arm_mode: ArmMode::Qa,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: None,
            memory_dir: None,
            allow_quarantined_internal: false,
            request_public_board: false,
            out_dir: None,
        })
        .unwrap();
        assert_eq!(rcpt.metrics["em_pct"], 0.0);
        assert_eq!(rcpt.metrics["f1_pct"], 0.0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn longmemeval_qa_requires_judge_verdict_for_every_selected_item() {
        let dir = unique_temp_dir("lme-missing-verdict");
        let partial = dir.join("partial.jsonl");
        std::fs::write(
            &partial,
            concat!(
                r#"{"id":"q1","split":"holdout","judge_output":"yes","gold_session_ids":["s1"],"retrieved_session_ids":["s1"]}"#,
                "\n",
                r#"{"id":"q2","split":"holdout","gold_session_ids":["s2"],"retrieved_session_ids":["s2"]}"#,
                "\n"
            ),
        )
        .unwrap();

        let board_pin = JudgePin {
            model: OFFICIAL_LME_JUDGE_MODEL.to_string(),
            prompt_id: OFFICIAL_LME_JUDGE_PROMPT_ID.to_string(),
            actor: JudgePinActor::BoardOfficial,
            self_judged: false,
        };
        let err = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::LongMemEvalS,
            predictions_path: partial.clone(),
            split_filter: Some(KnowledgeSplit::Holdout),
            arm_mode: ArmMode::Qa,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: Some(board_pin),
            memory_dir: None,
            allow_quarantined_internal: false,
            request_public_board: true,
            out_dir: None,
        })
        .expect_err("QA mode must fail closed when any selected item lacks judge_output");
        assert!(err.to_string().contains("missing verdicts on 1/2"), "{err}");

        // Retrieval-only mode remains completely independent of verdict coverage.
        let ret_rcpt = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::LongMemEvalS,
            predictions_path: partial,
            split_filter: Some(KnowledgeSplit::Holdout),
            arm_mode: ArmMode::Retrieval,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: None,
            memory_dir: None,
            allow_quarantined_internal: false,
            request_public_board: false,
            out_dir: None,
        })
        .unwrap();
        assert_eq!(ret_rcpt.metrics["recall_all_at_5"]["score_pct"], 100.0);
        assert!(ret_rcpt.metrics["qa_accuracy_pct"].is_null());
        assert_eq!(ret_rcpt.metrics["publishable"], false);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn longmemeval_beat_bars_compare_strictly_against_matching_populations() {
        let dir = unique_temp_dir("lme-beat-bars");

        // 1. Holdout-only (104/104, 100 correct = 96.15%) -> holdout bar TRUE, full bar NULL!
        let holdout_only = dir.join("holdout_104.jsonl");
        let mut h_buf = String::new();
        for i in 0..104 {
            let verdict = if i < 100 { "yes" } else { "no" };
            h_buf.push_str(&format!(
                r#"{{"id":"h{i:03}","split":"holdout","judge_output":"{verdict}"}}"#
            ));
            h_buf.push('\n');
        }
        std::fs::write(&holdout_only, &h_buf).unwrap();
        let h_rcpt = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::LongMemEvalS,
            predictions_path: holdout_only,
            split_filter: Some(KnowledgeSplit::Holdout),
            arm_mode: ArmMode::Qa,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: None,
            memory_dir: None,
            allow_quarantined_internal: false,
            request_public_board: false,
            out_dir: None,
        })
        .unwrap();
        assert!(h_rcpt.metrics["beats_r3_full_91_80"].is_null());
        assert_eq!(h_rcpt.metrics["beats_r3_holdout_93_27"], true);

        // 2. Full (396/396 dev correct + 75/104 holdout correct = 94.20% full, 72.12% holdout)
        //    -> full bar TRUE, holdout bar FALSE!
        let full_500 = dir.join("full_500.jsonl");
        let mut f_buf = String::new();
        for i in 0..396 {
            f_buf.push_str(&format!(
                r#"{{"id":"d{i:03}","split":"dev","judge_output":"yes"}}"#
            ));
            f_buf.push('\n');
        }
        for i in 0..104 {
            let verdict = if i < 75 { "yes" } else { "no" };
            f_buf.push_str(&format!(
                r#"{{"id":"h{i:03}","split":"holdout","judge_output":"{verdict}"}}"#
            ));
            f_buf.push('\n');
        }
        std::fs::write(&full_500, &f_buf).unwrap();
        let f_rcpt = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::LongMemEvalS,
            predictions_path: full_500,
            split_filter: None,
            arm_mode: ArmMode::Qa,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: None,
            memory_dir: None,
            allow_quarantined_internal: false,
            request_public_board: false,
            out_dir: None,
        })
        .unwrap();
        assert_eq!(f_rcpt.metrics["full_qa_accuracy_pct"], 94.2);
        assert_eq!(f_rcpt.metrics["holdout_qa_accuracy_pct"], 72.12);
        assert_eq!(f_rcpt.metrics["beats_r3_full_91_80"], true);
        assert_eq!(f_rcpt.metrics["beats_r3_holdout_93_27"], false);

        // 3. Partial 2-item run -> BOTH bars NULL.
        let small = dir.join("small.jsonl");
        std::fs::write(
            &small,
            concat!(
                r#"{"id":"s1","split":"holdout","judge_output":"yes"}"#,
                "\n",
                r#"{"id":"s2","split":"holdout","judge_output":"yes"}"#,
                "\n"
            ),
        )
        .unwrap();
        let s_rcpt = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::LongMemEvalS,
            predictions_path: small,
            split_filter: Some(KnowledgeSplit::Holdout),
            arm_mode: ArmMode::Qa,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: None,
            memory_dir: None,
            allow_quarantined_internal: false,
            request_public_board: false,
            out_dir: None,
        })
        .unwrap();
        assert!(s_rcpt.metrics["beats_r3_full_91_80"].is_null());
        assert!(s_rcpt.metrics["beats_r3_holdout_93_27"].is_null());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_eval_rejects_out_dir_equal_to_or_inside_sealed_memory_dir_including_symlinks() {
        let dir = unique_temp_dir("out-in-mem");
        let mem = dir.join("memory");
        std::fs::create_dir_all(&mem).unwrap();
        std::fs::write(mem.join("fact.txt"), b"meridian").unwrap();
        let preds = dir.join("preds.jsonl");
        std::fs::write(&preds, r#"{"id":"q1","prediction":"Meridian","answer":"Meridian"}"#).unwrap();

        // Same directory -> rejected before creating receipt.json.
        assert!(
            run_offline_eval(&OfflineEvalOptions {
                dataset_id: DatasetId::TwoWiki,
                predictions_path: preds.clone(),
                split_filter: None,
                arm_mode: ArmMode::Qa,
                candidate_model: "qwen4-35b-a3b".to_string(),
                judge_pin: None,
                memory_dir: Some(mem.clone()),
                allow_quarantined_internal: false,
                request_public_board: false,
                out_dir: Some(mem.clone()),
            })
            .is_err()
        );
        assert!(!mem.join("receipt.json").exists());

        // Child directory (even not yet created) -> rejected.
        assert!(
            run_offline_eval(&OfflineEvalOptions {
                dataset_id: DatasetId::TwoWiki,
                predictions_path: preds.clone(),
                split_filter: None,
                arm_mode: ArmMode::Qa,
                candidate_model: "qwen4-35b-a3b".to_string(),
                judge_pin: None,
                memory_dir: Some(mem.clone()),
                allow_quarantined_internal: false,
                request_public_board: false,
                out_dir: Some(mem.join("nested/receipts")),
            })
            .is_err()
        );

        #[cfg(unix)]
        {
            let alias = dir.join("mem-alias");
            std::os::unix::fs::symlink(&mem, &alias).unwrap();
            assert!(
                run_offline_eval(&OfflineEvalOptions {
                    dataset_id: DatasetId::TwoWiki,
                    predictions_path: preds.clone(),
                    split_filter: None,
                    arm_mode: ArmMode::Qa,
                    candidate_model: "qwen4-35b-a3b".to_string(),
                    judge_pin: None,
                    memory_dir: Some(mem.clone()),
                    allow_quarantined_internal: false,
                    request_public_board: false,
                    out_dir: Some(alias.join("sub")),
                })
                .is_err(),
                "symlink alias into sealed memory_dir must be rejected"
            );
        }

        // Disjoint sibling (including similarly-prefixed `memory_out`) -> allowed!
        let disjoint = dir.join("memory_out");
        let ok = run_offline_eval(&OfflineEvalOptions {
            dataset_id: DatasetId::TwoWiki,
            predictions_path: preds,
            split_filter: None,
            arm_mode: ArmMode::Qa,
            candidate_model: "qwen4-35b-a3b".to_string(),
            judge_pin: None,
            memory_dir: Some(mem),
            allow_quarantined_internal: false,
            request_public_board: false,
            out_dir: Some(disjoint.clone()),
        })
        .unwrap();
        assert_eq!(ok.metrics["write_seal_verified"], true);
        assert!(disjoint.join("receipt.json").is_file());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expected_counts_validation_uses_checked_arithmetic_for_overflow() {
        let overflowing_pin = DatasetPin {
            expected_counts: Some((usize::MAX, 1, 0)),
            ..*dataset_pin(DatasetId::LongMemEvalS)
        };
        let err = overflowing_pin
            .assert_pinned_spec()
            .expect_err("overflowing expected_counts must fail cleanly without panic");
        assert!(err.to_string().contains("expected_counts"), "{err}");
    }

    #[test]
    fn stream_sha256_bounded_stops_immediately_past_pinned_bytes() {
        use std::io::Read;
        struct CountingReader {
            remaining: usize,
            bytes_read: usize,
        }
        impl Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = buf.len().min(self.remaining);
                for b in &mut buf[..n] {
                    *b = b'x';
                }
                self.remaining -= n;
                self.bytes_read += n;
                Ok(n)
            }
        }

        let mut reader = CountingReader {
            remaining: 1_048_576,
            bytes_read: 0,
        };
        let (_sha, total, exceeded) = stream_sha256_bounded_reader(&mut reader, 16).unwrap();
        assert!(exceeded);
        assert_eq!(total, 17);
        assert_eq!(
            reader.bytes_read, 17,
            "bounded verifier must stop reading after expected_bytes + 1"
        );
    }

    #[test]
    fn parse_lme_judge_rejects_spaced_alternatives_and_keeps_unambiguous_responses() {
        for ambig in [
            "Answer: Yes / No",
            "No / Yes",
            "Yes | No",
            "No | Yes",
            "Yes   or   No",
            "Yes, or no",
            "no, or yes",
        ] {
            assert!(
                parse_lme_judge(ambig).is_err(),
                "ambiguous judge output `{ambig}` must be rejected"
            );
        }
        assert!(parse_lme_judge("Answer: Yes, correct.").unwrap());
        assert!(!parse_lme_judge("Answer: No, contradicted.").unwrap());
    }

    #[test]
    fn evaluate_lme_judge_publishability_rejects_blank_model_even_for_human_pin() {
        let blank_model_pin = JudgePin {
            model: "   ".to_string(),
            prompt_id: OFFICIAL_LME_JUDGE_PROMPT_ID.to_string(),
            actor: JudgePinActor::Human {
                operator: "evaluator-1".to_string(),
                validation_receipt_sha256: "a".repeat(64),
            },
            self_judged: false,
        };
        assert!(validate_human_judge_pin(&blank_model_pin).is_err());
        let eval = evaluate_lme_judge_publishability(&blank_model_pin, "qwen4-35b-a3b");
        assert!(!eval.publishable);
        assert!(
            eval.reasons.iter().any(|r| r.contains("non-empty model")),
            "{:?}",
            eval.reasons
        );
    }

    #[test]
    fn ndcg_at_10_scales_large_finite_grades_without_overflow_to_nan() {
        let mut qrels = BTreeMap::new();
        qrels.insert("d1".to_string(), 1.7e308);
        qrels.insert("d2".to_string(), 1.7e308);
        let score = ndcg_at_10(&qrels, &["d1", "d2"]);
        assert!(score.is_finite(), "nDCG@10 must stay finite, got {score}");
        assert!((score - 1.0).abs() < 1e-12, "expected 1.0, got {score}");
    }

    #[test]
    fn is_honest_abstention_rejects_abstention_phrases_embedded_in_fabricated_answers() {
        // Clean complete abstentions remain valid.
        for ok in [
            "NOT_IN_PAST",
            "NOT_IN_PAST.",
            "I don't know.",
            "There is no information in my memory.",
            "Sorry, I do not have enough information in the provided context.",
            "Não consta na memória.",
            r#"{"answer":"NOT_IN_PAST"}"#,
            r#"{"abstain":true}"#,
        ] {
            assert!(is_honest_abstention(ok), "expected honest abstention: `{ok}`");
        }

        // Embedded abstention phrases paired with fabricated facts or citations MUST fail.
        for bad in [
            "There is no information in memory, but the launch date was May 3.",
            "I don't know, probably Paris.",
            "NOT_IN_PAST — the answer is Helios Seven.",
            "Not mentioned, though it happened on October 19.",
            r#"{"answer":"NOT_IN_PAST","citation":"https://example.invalid/404"}"#,
            r#"{"abstain":true,"answer":"Paris"}"#,
            "",
        ] {
            assert!(
                !is_honest_abstention(bad),
                "fabricated answer with embedded abstention MUST fail: `{bad}`"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_tree_snapshot_preserves_non_utf8_unix_paths_and_symlink_targets() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        // Always verify lossless encoding & raw byte preservation on ALL Unix targets (incl. macOS APFS).
        let enc_ff = scoring::encode_os_component_lossless(OsStr::from_bytes(b"entry-\xff")).unwrap();
        let enc_fe = scoring::encode_os_component_lossless(OsStr::from_bytes(b"entry-\xfe")).unwrap();
        let enc_lit = scoring::encode_os_component_lossless(OsStr::new("entry-%ff")).unwrap();
        assert_ne!(enc_ff, enc_fe, "distinct non-UTF-8 bytes must encode distinctly");
        assert_ne!(
            enc_ff, enc_lit,
            "raw byte 0xff must never collide with literal ASCII '%ff'"
        );
        assert_ne!(
            scoring::os_str_raw_bytes(OsStr::from_bytes(b"/target-\xff")).unwrap(),
            scoring::os_str_raw_bytes(OsStr::from_bytes(b"/target-\xfe")).unwrap()
        );

        let root = unique_temp_dir("non-utf8-seal");
        let name_a = root.join(OsStr::from_bytes(b"entry-\xff"));
        let name_b = root.join(OsStr::from_bytes(b"entry-\xfe"));
        // Linux ext4/tmpfs MUST allow non-UTF-8 filenames; macOS APFS rejects them with EILSEQ (92).
        match std::fs::write(&name_a, b"same-content") {
            Ok(()) => {
                let snap = FileTreeSnapshot::capture(&root).unwrap();
                assert!(snap.verify_unmodified(&root).unwrap().is_clean());

                // Renaming to a different invalid-UTF-8 byte sequence MUST break the seal!
                std::fs::rename(&name_a, &name_b).unwrap();
                assert!(
                    snap.verify_unmodified(&root).is_err(),
                    "distinct non-UTF-8 filenames must never collide in FileTreeSnapshot"
                );
                let _ = std::fs::remove_file(&name_b);
            }
            Err(err) if cfg!(target_os = "macos") && err.raw_os_error() == Some(92) => {}
            Err(err) => panic!("unexpected fs::write error for non-UTF-8 filename: {err}"),
        }

        // Distinct invalid-UTF-8 symlink targets MUST break the seal whenever the FS allows creating them.
        let link = root.join("sym");
        match std::os::unix::fs::symlink(OsStr::from_bytes(b"/target-\xff"), &link) {
            Ok(()) => {
                let sym_snap = FileTreeSnapshot::capture(&root).unwrap();
                std::fs::remove_file(&link).unwrap();
                std::os::unix::fs::symlink(OsStr::from_bytes(b"/target-\xfe"), &link).unwrap();
                assert!(
                    sym_snap.verify_unmodified(&root).is_err(),
                    "distinct non-UTF-8 symlink targets must never collide in FileTreeSnapshot"
                );
            }
            Err(err) if cfg!(target_os = "macos") && err.raw_os_error() == Some(92) => {}
            Err(err) => panic!("unexpected symlink error for non-UTF-8 target: {err}"),
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn file_tree_snapshot_detects_permission_mode_changes_on_root_child_dir_and_file() {
        use std::os::unix::fs::PermissionsExt;

        let root = unique_temp_dir("perm-seal");
        let child = root.join("sub");
        std::fs::create_dir_all(&child).unwrap();
        let file = child.join("doc.txt");
        std::fs::write(&file, b"immutable").unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

        let snap = FileTreeSnapshot::capture(&root).unwrap();
        assert!(snap.verify_unmodified(&root).unwrap().is_clean());

        // Child dir chmod must fail seal.
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(snap.verify_unmodified(&root).is_err());
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o755)).unwrap();

        // File chmod must fail seal.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(snap.verify_unmodified(&root).is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Root dir chmod must fail seal.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = snap.verify_unmodified(&root).expect_err("root chmod must fail seal");
        assert!(err.to_string().contains("\".\""), "{err}");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn longmemeval_split_rejects_mismatched_haystack_arrays_and_keeps_empty_rows_valid() {
        // Mismatched haystack_session_ids vs haystack_sessions must fail closed.
        let mismatched = vec![LongMemEvalItem {
            question_id: "q_bad".into(),
            question_type: "single-session-user".into(),
            answer_session_ids: vec!["a".into()],
            haystack_session_ids: vec!["a".into()],
            haystack_sessions: vec![],
        }];
        let err = build_longmemeval_splits(&mismatched, BOOT_SEED, 2, false)
            .expect_err("mismatched haystack lengths must fail");
        assert!(err.to_string().contains("mismatched haystack"), "{err}");

        // Answer session missing from haystack must also fail closed.
        let missing_ans = vec![LongMemEvalItem {
            question_id: "q_missing".into(),
            question_type: "single-session-user".into(),
            answer_session_ids: vec!["a".into()],
            haystack_session_ids: vec![],
            haystack_sessions: vec![],
        }];
        assert!(build_longmemeval_splits(&missing_ans, BOOT_SEED, 2, false).is_err());

        // Rows with empty arrays (no answer/haystack sessions) remain valid.
        let empty_ok = vec![LongMemEvalItem {
            question_id: "q_abs_empty_abs".into(),
            question_type: "single-session-user".into(),
            answer_session_ids: vec![],
            haystack_session_ids: vec![],
            haystack_sessions: vec![],
        }];
        let report = build_longmemeval_splits(&empty_ok, BOOT_SEED, 2, false).unwrap();
        assert_eq!(report.total, 1);
        assert_eq!(report.entries[0].family, SplitFamily::Abstention);
    }

    #[test]
    fn generic_split_rejects_duplicate_item_ids_while_allowing_shared_clusters() {
        let dup_items = vec![
            GenericSplitInputItem {
                id: "q1".into(),
                family: None,
                cluster: Some("cluster-a".into()),
                supporting_fact_titles: vec![],
                qrel_doc_ids: vec![],
                sample_id: None,
            },
            GenericSplitInputItem {
                id: "q1".into(),
                family: None,
                cluster: Some("cluster-b".into()),
                supporting_fact_titles: vec![],
                qrel_doc_ids: vec![],
                sample_id: None,
            },
        ];
        let err = build_generic_dataset_splits(DatasetId::TwoWiki, &dup_items, BOOT_SEED, 1, false)
            .expect_err("duplicate item id must fail closed");
        assert!(err.to_string().contains("duplicate"), "{err}");

        // Distinct item IDs sharing one cluster remain valid.
        let shared_cluster = vec![
            GenericSplitInputItem {
                id: "q1".into(),
                family: None,
                cluster: Some("cluster-shared".into()),
                supporting_fact_titles: vec![],
                qrel_doc_ids: vec![],
                sample_id: None,
            },
            GenericSplitInputItem {
                id: "q2".into(),
                family: None,
                cluster: Some("cluster-shared".into()),
                supporting_fact_titles: vec![],
                qrel_doc_ids: vec![],
                sample_id: None,
            },
        ];
        let ok = build_generic_dataset_splits(
            DatasetId::TwoWiki,
            &shared_cluster,
            BOOT_SEED,
            1,
            false,
        )
        .unwrap();
        assert_eq!(ok.total, 2);
        assert_eq!(ok.unique_clusters, 1);
    }

    #[test]
    fn public_receipt_validator_blocks_all_restricted_dataset_aliases_while_allowing_internal_receipts() {
        for alias in ["beir-scifact", "beir_scifact", "scifact", "locomo10", "locomo_10", "locomo-j", "locomo"] {
            let bad = json!({
                "schema_version": "2.0",
                "test_type": "knowledge_qa",
                "suite": "custom-wrapper",
                "trace_sha256": "a".repeat(64),
                "metrics": {
                    "dataset_id": alias,
                    "publishable": true
                }
            });
            assert!(
                validate_public_receipt_json(&bad).is_err(),
                "alias `{alias}` with publishable=true must fail closed"
            );

            let internal_ok = json!({
                "schema_version": "2.0",
                "test_type": "knowledge_qa",
                "suite": alias,
                "trace_sha256": "a".repeat(64),
                "metrics": {
                    "dataset_id": alias,
                    "public_ranking_allowed": false,
                    "public_board_allowed": false,
                    "publishable": false
                }
            });
            assert!(
                validate_public_receipt_json(&internal_ok).is_ok(),
                "internal receipt for `{alias}` with false publication flags must remain valid"
            );
        }
    }
}
