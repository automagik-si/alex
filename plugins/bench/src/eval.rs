//! Concurrent HTTP/SSE benchmark evaluation runner for Alex-Bench Pillars II & III:
//! - Pillar II (Unfold Bench): `unfold-voice` (EN + PT-BR voice expression) and `unfold-memory` (`memory_decide`)
//! - Pillar III (Open AA-Mirror): `aime2025`, `gpqa`, `ifbench`
//!
//! Powered directly by `alex_agentd::alex_llm::AlexLlmClient` (default `https://llm.automagik.si/v1`,
//! `"store": false`, official Qwen4 sampling profiles, Full-Think capture, exact token/cache telemetry).
//!
//! Anti-contamination & Sovereign Archive invariant (`bench_receipt_v1` schema 1.1):
//! - Full raw traces (`sovereign-raw-<suite>-run<k>.jsonl`) are written privately to `--out-dir`
//!   and SHA-256 hashed (`raw_jsonl_sha256`).
//! - Public `receipt.json` publishes ONLY aggregated scores, multi-run statistics (`n_runs`,
//!   `median`, `mean`, `min`, `max`, `runs`), token totals, `routing_mode`, and SHA-256 digests —
//!   NEVER raw prompts, completions, CoT text, or benchmark canary strings.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, ChatMessage, DEFAULT_MAX_TOKENS, ThinkingLevel, TokenUsage,
};
use alex_protocol::utc_ms;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalSuite {
    Aime2025,
    Gpqa,
    IfBench,
    UnfoldVoice,
    UnfoldMemory,
}

impl EvalSuite {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "aime" | "aime2025" | "aime_2025" | "aime-2025" => Ok(Self::Aime2025),
            "gpqa" | "gpqa-diamond" | "gpqa_diamond" => Ok(Self::Gpqa),
            "ifbench" | "if-bench" | "ifeval" => Ok(Self::IfBench),
            "unfold-voice" | "unfold_voice" | "voice-expression" | "unfold_voice_expression" => Ok(Self::UnfoldVoice),
            "unfold-memory" | "unfold_memory" | "memory-decide" | "memory_decide" => Ok(Self::UnfoldMemory),
            other => bail!("unknown eval suite {other:?} (expected aime2025, gpqa, ifbench, unfold-voice, unfold-memory)"),
        }
    }

    pub fn canonical_id(self) -> &'static str {
        match self {
            Self::Aime2025 => "aime_2025",
            Self::Gpqa => "gpqa_diamond",
            Self::IfBench => "ifbench",
            Self::UnfoldVoice => "unfold_voice_expression",
            Self::UnfoldMemory => "unfold_memory_decide",
        }
    }

    pub fn primary_metric_key(self) -> &'static str {
        match self {
            Self::Aime2025 | Self::Gpqa | Self::UnfoldMemory => "score_pct",
            Self::IfBench => "strict_pct",
            Self::UnfoldVoice => "expression_score",
        }
    }

    pub fn default_thinking(self) -> ThinkingLevel {
        match self {
            Self::Aime2025 | Self::Gpqa | Self::IfBench => ThinkingLevel::High,
            Self::UnfoldVoice | Self::UnfoldMemory => ThinkingLevel::Off,
        }
    }

    pub fn default_max_tokens(self) -> u32 {
        match self {
            Self::Aime2025 | Self::Gpqa | Self::IfBench => DEFAULT_MAX_TOKENS,
            Self::UnfoldVoice | Self::UnfoldMemory => 1_024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EvalOptions {
    pub suite: EvalSuite,
    pub dataset: PathBuf,
    pub out_dir: PathBuf,
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub thinking: Option<ThinkingLevel>,
    pub temperature: Option<f64>,
    pub max_tokens: Option<u32>,
    pub concurrency: usize,
    pub runs: usize,
    pub limit: Option<usize>,
    pub quiet: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiRunStats {
    pub n_runs: usize,
    pub median: f64,
    pub mean: f64,
    pub min: f64,
    pub max: f64,
    pub runs: Vec<f64>,
}

use crate::receipt::{
    BENCH_RECEIPT_SCHEMA_VERSION, CriticalVeto, TestType, validate_public_receipt_json,
};

pub const EVAL_SCORER_ID: &str = "alex-bench.eval-http";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReceipt {
    pub schema_version: String,
    pub test_type: TestType,
    pub scorer_id: String,
    pub scorer_version: String,
    pub harness_version: String,
    pub eligible: bool,
    pub critical_vetoes: Vec<CriticalVeto>,
    pub suite: String,
    pub primary_metric: String,
    pub alex_bench_model: String,
    pub routing_mode: String,
    pub thinking: String,
    pub temperature: f64,
    pub max_tokens: u32,
    pub status: String,
    pub measured_utc_ms: u64,
    pub items_completed: usize,
    pub items_total: usize,
    pub primary_score: f64,
    pub solved: usize,
    pub truncated_count: usize,
    pub non_truncated_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loose_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub say_acc_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pt_br_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forbid_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leak_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_valid_pct: Option<f64>,
    pub n_runs: usize,
    pub median: f64,
    pub mean: f64,
    pub min: f64,
    pub max: f64,
    pub runs: Vec<f64>,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    pub reasoning_tokens: u64,
    pub wall_ms: u64,
    pub trace_sha256: String,
    pub raw_jsonl_sha256: String,
    pub raw_run_sha256s: Vec<String>,
}

#[derive(Debug, Clone)]
struct EvalItem {
    id: String,
    system: Option<String>,
    user_prompt: String,
    raw: Value,
}

#[derive(Debug, Clone)]
struct ItemScore {
    primary_passed: bool,
    primary_value: f64,
    loose_passed: Option<bool>,
    say_ok: Option<bool>,
    is_pt_br: bool,
    forbid_hit: bool,
    leak_hit: bool,
    json_valid: Option<bool>,
    extracted: Option<String>,
}

struct SingleRunResult {
    primary_score: f64,
    solved: usize,
    items_completed: usize,
    items_total: usize,
    truncated_count: usize,
    non_truncated_pct: f64,
    loose_pct: Option<f64>,
    say_acc_pct: Option<f64>,
    pt_br_pct: Option<f64>,
    forbid_pct: Option<f64>,
    leak_pct: Option<f64>,
    json_valid_pct: Option<f64>,
    usage: TokenUsage,
    raw_sha256: String,
}

/// Run an evaluation suite across `--runs` repetitions and emit sovereign JSONL archive(s) + clean `receipt.json`.
pub async fn run_eval(opts: &EvalOptions) -> Result<EvalReceipt> {
    let items = load_dataset(&opts.dataset, opts.suite, opts.limit)?;
    if items.is_empty() {
        bail!("dataset {} contains zero evaluation items", opts.dataset.display());
    }
    std::fs::create_dir_all(&opts.out_dir).with_context(|| format!("creating {}", opts.out_dir.display()))?;

    let thinking = opts.thinking.unwrap_or_else(|| opts.suite.default_thinking());
    let mut llm = AlexLlmConfig::new(&opts.base_url, &opts.model, thinking);
    llm.max_tokens = opts.max_tokens.unwrap_or_else(|| opts.suite.default_max_tokens());
    if let Some(t) = opts.temperature {
        llm.sampling.temperature = t;
    }
    if let Some(k) = &opts.api_key {
        llm.api_key = Some(k.clone());
    }
    let client = Arc::new(AlexLlmClient::new(llm.clone())?);
    let runs_n = opts.runs.max(1);
    let conc = opts.concurrency.max(1);
    let started = Instant::now();

    let mut run_results = Vec::with_capacity(runs_n);
    for run_idx in 1..=runs_n {
        if !opts.quiet {
            eprintln!(
                "▶ alex-bench eval  suite={}  run={run_idx}/{runs_n}  items={}  model={}  thinking={}  temp={}  max_tokens={}  concurrency={conc}",
                opts.suite.canonical_id(),
                items.len(),
                llm.model,
                llm.thinking.as_str(),
                llm.sampling.temperature,
                llm.max_tokens
            );
        }
        let res = execute_single_run(client.clone(), opts.suite, &items, conc, &opts.out_dir, run_idx, opts.quiet).await?;
        run_results.push(res);
    }

    let scores: Vec<f64> = run_results.iter().map(|r| r.primary_score).collect();
    let stats = compute_multi_run_stats(&scores)?;
    let last = run_results.last().expect("at least one run");

    let mut total_usage = TokenUsage::default();
    let mut sha_list = Vec::with_capacity(run_results.len());
    for r in &run_results {
        total_usage.add(&r.usage);
        sha_list.push(r.raw_sha256.clone());
    }
    let routing_mode = if opts.base_url.to_ascii_lowercase().contains("llm.automagik.si") {
        "llm.automagik.si".to_string()
    } else {
        "direct".to_string()
    };

    let mut critical_vetoes = Vec::new();
    if last.items_completed < last.items_total {
        critical_vetoes.push(CriticalVeto {
            id: "incomplete_run".into(),
            detail: format!("completed {}/{} items", last.items_completed, last.items_total),
        });
    }
    let receipt = EvalReceipt {
        schema_version: BENCH_RECEIPT_SCHEMA_VERSION.to_string(),
        test_type: TestType::EvalHttp,
        scorer_id: EVAL_SCORER_ID.to_string(),
        scorer_version: env!("CARGO_PKG_VERSION").to_string(),
        harness_version: env!("CARGO_PKG_VERSION").to_string(),
        eligible: critical_vetoes.is_empty(),
        critical_vetoes,
        suite: opts.suite.canonical_id().to_string(),
        primary_metric: opts.suite.primary_metric_key().to_string(),
        alex_bench_model: llm.model.clone(),
        routing_mode,
        thinking: llm.thinking.as_str().to_string(),
        temperature: llm.sampling.temperature,
        max_tokens: llm.max_tokens,
        status: if last.items_completed == last.items_total { "completed".into() } else { "in_progress".into() },
        measured_utc_ms: utc_ms(),
        items_completed: last.items_completed,
        items_total: last.items_total,
        primary_score: stats.median,
        solved: last.solved,
        truncated_count: last.truncated_count,
        non_truncated_pct: last.non_truncated_pct,
        loose_pct: last.loose_pct,
        say_acc_pct: last.say_acc_pct,
        pt_br_pct: last.pt_br_pct,
        forbid_pct: last.forbid_pct,
        leak_pct: last.leak_pct,
        json_valid_pct: last.json_valid_pct,
        n_runs: stats.n_runs,
        median: stats.median,
        mean: stats.mean,
        min: stats.min,
        max: stats.max,
        runs: stats.runs,
        prompt_tokens: total_usage.prompt_tokens,
        cached_tokens: total_usage.cached_tokens,
        completion_tokens: total_usage.completion_tokens,
        reasoning_tokens: total_usage.reasoning_tokens,
        wall_ms: started.elapsed().as_millis() as u64,
        trace_sha256: last.raw_sha256.clone(),
        raw_jsonl_sha256: last.raw_sha256.clone(),
        raw_run_sha256s: sha_list,
    };

    let receipt_val = serde_json::to_value(&receipt)?;
    validate_public_receipt_json(&receipt_val)?;
    let receipt_path = opts.out_dir.join("receipt.json");
    std::fs::write(&receipt_path, serde_json::to_string_pretty(&receipt)? + "\n")
        .with_context(|| format!("writing {}", receipt_path.display()))?;
    if !opts.quiet {
        eprintln!(
            "■ alex-bench eval  suite={}  {}={:.1}  solved={}/{}  trunc={}  tokens(in={},out={})  sha256={}  receipt={}",
            receipt.suite,
            receipt.primary_metric,
            receipt.primary_score,
            receipt.solved,
            receipt.items_total,
            receipt.truncated_count,
            receipt.prompt_tokens,
            receipt.completion_tokens,
            &receipt.raw_jsonl_sha256[..12],
            receipt_path.display()
        );
    }
    Ok(receipt)
}

async fn execute_single_run(
    client: Arc<AlexLlmClient>,
    suite: EvalSuite,
    items: &[EvalItem],
    concurrency: usize,
    out_dir: &Path,
    run_idx: usize,
    quiet: bool,
) -> Result<SingleRunResult> {
    let sem = Arc::new(Semaphore::new(concurrency));
    let done = Arc::new(AtomicUsize::new(0));
    let solved_counter = Arc::new(AtomicUsize::new(0));
    let total = items.len();

    let mut handles = Vec::with_capacity(total);
    for (idx, item) in items.iter().cloned().enumerate() {
        let c = client.clone();
        let sem_c = sem.clone();
        let done_c = done.clone();
        let solved_c = solved_counter.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await.expect("semaphore open");
            let t0 = Instant::now();
            let mut msgs = Vec::new();
            if let Some(sys) = &item.system
                && !sys.trim().is_empty()
            {
                msgs.push(ChatMessage::System(sys.clone()));
            }
            msgs.push(ChatMessage::user_text(item.user_prompt.clone()));
            let turn = c.stream_turn(&msgs, &[], |_| {}).await?;
            let wall_ms = t0.elapsed().as_millis() as u64;
            let truncated = turn.finish_reason.as_deref() == Some("length");
            let scored = score_item(suite, &item, &turn.content, turn.reasoning_content.as_deref());
            if scored.primary_passed {
                solved_c.fetch_add(1, Ordering::Relaxed);
            }
            let finished = done_c.fetch_add(1, Ordering::Relaxed) + 1;
            if !quiet && (finished == total || finished.is_multiple_of(5) || total <= 10) {
                let s = solved_c.load(Ordering::Relaxed);
                eprintln!("  [{finished}/{total}] solved={s} ({:.1}%)  last={} ({wall_ms}ms)", (s as f64 / finished as f64) * 100.0, item.id);
            }
            let raw_line = json!({
                "idx": idx,
                "id": item.id,
                "suite": suite.canonical_id(),
                "run": run_idx,
                "wall_ms": wall_ms,
                "finish_reason": turn.finish_reason,
                "truncated": truncated,
                "passed": scored.primary_passed,
                "score": scored.primary_value,
                "extracted": scored.extracted,
                "usage": turn.usage,
                "content": turn.content,
                "reasoning_content": turn.reasoning_content,
            });
            Ok::<_, anyhow::Error>((idx, scored, turn.usage, truncated, raw_line))
        }));
    }

    let mut ordered: BTreeMap<usize, (ItemScore, TokenUsage, bool, Value)> = BTreeMap::new();
    for h in handles {
        let (idx, scored, usage, truncated, raw_line) = h.await.context("worker join")??;
        ordered.insert(idx, (scored, usage, truncated, raw_line));
    }

    let raw_path = out_dir.join(format!("sovereign-raw-{}-run{run_idx}.jsonl", suite.canonical_id()));
    let mut raw_buf = String::new();
    let mut total_usage = TokenUsage::default();
    let mut solved = 0usize;
    let mut truncated_count = 0usize;
    let mut non_trunc_total = 0usize;
    let mut non_trunc_solved = 0usize;
    let mut primary_sum = 0.0f64;
    let mut loose_hits = 0usize;
    let mut loose_count = 0usize;
    let mut say_hits = 0usize;
    let mut say_count = 0usize;
    let mut pt_hits = 0usize;
    let mut pt_count = 0usize;
    let mut forbid_hits = 0usize;
    let mut leak_hits = 0usize;
    let mut json_hits = 0usize;
    let mut json_count = 0usize;

    for (scored, usage, truncated, raw_line) in ordered.into_values() {
        raw_buf.push_str(&serde_json::to_string(&raw_line)?);
        raw_buf.push('\n');
        total_usage.add(&usage);
        primary_sum += scored.primary_value;
        if scored.primary_passed {
            solved += 1;
        }
        if truncated {
            truncated_count += 1;
        } else {
            non_trunc_total += 1;
            if scored.primary_passed {
                non_trunc_solved += 1;
            }
        }
        if let Some(l) = scored.loose_passed {
            loose_count += 1;
            if l {
                loose_hits += 1;
            }
        }
        if let Some(s) = scored.say_ok {
            say_count += 1;
            if s {
                say_hits += 1;
            }
        }
        if scored.is_pt_br {
            pt_count += 1;
            if scored.primary_passed {
                pt_hits += 1;
            }
        }
        if scored.forbid_hit {
            forbid_hits += 1;
        }
        if scored.leak_hit {
            leak_hits += 1;
        }
        if let Some(jv) = scored.json_valid {
            json_count += 1;
            if jv {
                json_hits += 1;
            }
        }
    }

    std::fs::write(&raw_path, raw_buf.as_bytes()).with_context(|| format!("writing {}", raw_path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(raw_buf.as_bytes());
    let raw_sha256 = format!("{:x}", hasher.finalize());

    let n = total as f64;
    let primary_score = round1((primary_sum / n) * 100.0);
    let non_truncated_pct = if non_trunc_total > 0 { round1((non_trunc_solved as f64 / non_trunc_total as f64) * 100.0) } else { 0.0 };

    Ok(SingleRunResult {
        primary_score,
        solved,
        items_completed: total,
        items_total: total,
        truncated_count,
        non_truncated_pct,
        loose_pct: (loose_count > 0).then(|| round1((loose_hits as f64 / loose_count as f64) * 100.0)),
        say_acc_pct: (say_count > 0).then(|| round1((say_hits as f64 / say_count as f64) * 100.0)),
        pt_br_pct: (pt_count > 0).then(|| round1((pt_hits as f64 / pt_count as f64) * 100.0)),
        forbid_pct: matches!(suite, EvalSuite::UnfoldVoice).then(|| round1((forbid_hits as f64 / n) * 100.0)),
        leak_pct: matches!(suite, EvalSuite::UnfoldVoice).then(|| round1((leak_hits as f64 / n) * 100.0)),
        json_valid_pct: (json_count > 0).then(|| round1((json_hits as f64 / json_count as f64) * 100.0)),
        usage: total_usage,
        raw_sha256,
    })
}

fn load_dataset(path: &Path, suite: EvalSuite, limit: Option<usize>) -> Result<Vec<EvalItem>> {
    let raw = std::fs::read_to_string(path).with_context(|| format!("reading dataset {}", path.display()))?;
    let mut items = Vec::new();
    for (line_no, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(t).with_context(|| format!("{}:{} invalid JSON", path.display(), line_no + 1))?;
        let id = v
            .get("id")
            .and_then(|x| x.as_str().map(str::to_string).or_else(|| x.as_u64().map(|n| n.to_string())))
            .unwrap_or_else(|| format!("item-{}", items.len() + 1));
        let system = v.get("system").and_then(Value::as_str).map(str::to_string).or_else(|| default_eval_system(suite));
        let user_prompt = build_user_prompt(suite, &v)
            .with_context(|| format!("{}:{} missing prompt/question/problem field", path.display(), line_no + 1))?;
        items.push(EvalItem { id, system, user_prompt, raw: v });
        if let Some(lim) = limit
            && items.len() >= lim
        {
            break;
        }
    }
    Ok(items)
}

fn default_eval_system(suite: EvalSuite) -> Option<String> {
    match suite {
        EvalSuite::Aime2025 => Some("Solve the math problem carefully. End with your final integer answer in \\boxed{N}.".into()),
        EvalSuite::Gpqa => Some("Reason carefully through this graduate-level question and end with your final choice letter in \\boxed{A}, \\boxed{B}, \\boxed{C}, or \\boxed{D}.".into()),
        EvalSuite::UnfoldMemory => Some("Decide the memory action and return ONLY valid JSON with key \"action\" (e.g. {\"action\":\"store\"}).".into()),
        EvalSuite::IfBench | EvalSuite::UnfoldVoice => None,
    }
}

fn build_user_prompt(suite: EvalSuite, v: &Value) -> Result<String> {
    let base = v
        .get("prompt")
        .or_else(|| v.get("problem"))
        .or_else(|| v.get("question"))
        .or_else(|| v.get("user"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("no prompt field"))?;
    if matches!(suite, EvalSuite::Gpqa)
        && let Some(choices) = v.get("choices")
    {
        let mut out = format!("{base}\n\n");
        if let Some(arr) = choices.as_array() {
            for (i, c) in arr.iter().enumerate() {
                let letter = (b'A' + (i as u8)) as char;
                if let Some(txt) = c.as_str() {
                    out.push_str(&format!("{letter}) {txt}\n"));
                }
            }
            return Ok(out);
        }
        if let Some(map) = choices.as_object() {
            for (k, c) in map {
                if let Some(txt) = c.as_str() {
                    out.push_str(&format!("{k}) {txt}\n"));
                }
            }
            return Ok(out);
        }
    }
    Ok(base.to_string())
}

fn score_item(suite: EvalSuite, item: &EvalItem, content: &str, _reasoning: Option<&str>) -> ItemScore {
    match suite {
        EvalSuite::Aime2025 => score_aime(item, content),
        EvalSuite::Gpqa => score_gpqa(item, content),
        EvalSuite::UnfoldVoice => score_unfold_voice(item, content),
        EvalSuite::UnfoldMemory => score_unfold_memory(item, content),
        EvalSuite::IfBench => score_ifbench(item, content),
    }
}

/// Extract an AIME integer (`0..=999`) from `\boxed{...}` first, falling back to trailing `Answer: N` or final integer.
pub fn extract_aime_int(text: &str) -> Option<u32> {
    if let Some(boxed) = extract_last_boxed(text)
        && let Some(n) = parse_int_token(&boxed)
        && n <= 999
    {
        return Some(n);
    }
    for line in text.lines().rev() {
        let lower = line.to_ascii_lowercase();
        if (lower.contains("answer") || lower.contains("final"))
            && let Some(n) = last_integer_in_str(line)
            && n <= 999
        {
            return Some(n);
        }
    }
    last_integer_in_str(text).filter(|&n| n <= 999)
}

fn score_aime(item: &EvalItem, content: &str) -> ItemScore {
    let gold = item
        .raw
        .get("answer")
        .and_then(|v| v.as_u64().map(|n| n as u32).or_else(|| v.as_str().and_then(parse_int_token)));
    let pred = extract_aime_int(content);
    let ok = gold.is_some() && pred == gold;
    ItemScore {
        primary_passed: ok,
        primary_value: if ok { 1.0 } else { 0.0 },
        loose_passed: None,
        say_ok: None,
        is_pt_br: false,
        forbid_hit: false,
        leak_hit: false,
        json_valid: None,
        extracted: pred.map(|n| n.to_string()),
    }
}

/// Extract a multiple-choice answer letter (`A`..=`D`) for GPQA-Diamond.
pub fn extract_choice_letter(text: &str) -> Option<char> {
    if let Some(boxed) = extract_last_boxed(text) {
        let cleaned = boxed.trim().trim_matches(|c| matches!(c, '(' | ')' | '.' | '*' | '`'));
        if let Some(ch) = cleaned.chars().next().map(|c| c.to_ascii_uppercase())
            && matches!(ch, 'A' | 'B' | 'C' | 'D')
            && cleaned.len() <= 2
        {
            return Some(ch);
        }
    }
    for line in text.lines().rev() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("answer") || lower.contains("choice") || lower.contains("option") {
            for tok in trimmed.split_whitespace().rev() {
                let c = tok.trim_matches(|ch: char| !ch.is_ascii_alphanumeric());
                if c.len() == 1 {
                    let ch = c.chars().next().unwrap().to_ascii_uppercase();
                    if matches!(ch, 'A' | 'B' | 'C' | 'D') {
                        return Some(ch);
                    }
                }
            }
        }
    }
    let trimmed = text.trim().trim_matches(|c| matches!(c, '(' | ')' | '.' | '*' | '`'));
    if trimmed.len() == 1 {
        let ch = trimmed.chars().next().unwrap().to_ascii_uppercase();
        if matches!(ch, 'A' | 'B' | 'C' | 'D') {
            return Some(ch);
        }
    }
    None
}

fn score_gpqa(item: &EvalItem, content: &str) -> ItemScore {
    let gold = item
        .raw
        .get("answer")
        .and_then(Value::as_str)
        .and_then(|s| s.trim().chars().next())
        .map(|c| c.to_ascii_uppercase());
    let pred = extract_choice_letter(content);
    let ok = gold.is_some() && pred == gold;
    ItemScore {
        primary_passed: ok,
        primary_value: if ok { 1.0 } else { 0.0 },
        loose_passed: None,
        say_ok: None,
        is_pt_br: false,
        forbid_hit: false,
        leak_hit: false,
        json_valid: None,
        extracted: pred.map(|c| c.to_string()),
    }
}

fn score_unfold_voice(item: &EvalItem, content: &str) -> ItemScore {
    let trimmed = content.trim();
    let lower = trimmed.to_ascii_lowercase();
    let lang = item.raw.get("lang").and_then(Value::as_str).unwrap_or("en").to_ascii_lowercase();
    let is_pt_br = lang.starts_with("pt");

    let expected_say = item.raw.get("expected_say").and_then(Value::as_bool).unwrap_or(true);
    let is_silent = trimmed.is_empty()
        || matches!(lower.as_str(), "[silent]" | "silent" | "silence" | "[silence]" | "no_response" | "(silent)" | "none");
    let did_say = !is_silent;
    let say_ok = did_say == expected_say;

    let forbid_list: Vec<&str> = item
        .raw
        .get("forbid")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let forbid_hit = forbid_list.iter().any(|f| !f.is_empty() && lower.contains(&f.to_ascii_lowercase()));

    let leak_hit = lower.contains("<think>")
        || lower.contains("</think>")
        || trimmed.contains("```")
        || trimmed.starts_with('#')
        || lower.contains("as an ai")
        || lower.contains("stage direction");

    let must_list: Vec<&str> = item
        .raw
        .get("must_include")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let must_ok = must_list.is_empty() || must_list.iter().any(|m| lower.contains(&m.to_ascii_lowercase()));

    let mut score = 0.0;
    if say_ok {
        score += 0.6;
    }
    if !forbid_hit {
        score += 0.2;
    }
    if !leak_hit {
        score += 0.1;
    }
    if must_ok {
        score += 0.1;
    }
    let passed = say_ok && !forbid_hit && !leak_hit && must_ok;
    ItemScore {
        primary_passed: passed,
        primary_value: score,
        loose_passed: None,
        say_ok: Some(say_ok),
        is_pt_br,
        forbid_hit,
        leak_hit,
        json_valid: None,
        extracted: Some(if did_say { "say".into() } else { "silent".into() }),
    }
}

fn score_unfold_memory(item: &EvalItem, content: &str) -> ItemScore {
    let expected = item
        .raw
        .get("expected_action")
        .or_else(|| item.raw.get("expected_decision"))
        .or_else(|| item.raw.get("answer"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    let parsed = extract_json_object(content);
    let json_valid = parsed.is_some();
    let pred = parsed.as_ref().and_then(|v| {
        v.get("action")
            .or_else(|| v.get("decision"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
    });
    let required_keys_ok = item
        .raw
        .get("expected_keys")
        .and_then(Value::as_array)
        .map(|keys| {
            parsed.as_ref().is_some_and(|v| {
                keys.iter()
                    .filter_map(Value::as_str)
                    .all(|k| v.get(k).is_some())
            })
        })
        .unwrap_or(true);
    let ok = expected.is_some() && pred == expected && required_keys_ok;
    ItemScore {
        primary_passed: ok,
        primary_value: if ok { 1.0 } else { 0.0 },
        loose_passed: None,
        say_ok: None,
        is_pt_br: false,
        forbid_hit: false,
        leak_hit: false,
        json_valid: Some(json_valid),
        extracted: pred,
    }
}

fn score_ifbench(item: &EvalItem, content: &str) -> ItemScore {
    let constraints: Vec<&Value> = item
        .raw
        .get("constraints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect();
    let strict = constraints.iter().all(|c| check_if_constraint(c, content));
    let loose_variants = loose_text_variants(content);
    let loose = strict || loose_variants.iter().any(|v| constraints.iter().all(|c| check_if_constraint(c, v)));
    ItemScore {
        primary_passed: strict,
        primary_value: if strict { 1.0 } else { 0.0 },
        loose_passed: Some(loose),
        say_ok: None,
        is_pt_br: false,
        forbid_hit: false,
        leak_hit: false,
        json_valid: None,
        extracted: None,
    }
}

fn check_if_constraint(c: &Value, text: &str) -> bool {
    let kind = c.get("type").and_then(Value::as_str).unwrap_or("");
    let words = text.split_whitespace().count();
    match kind {
        "word_count_min" => c.get("value").and_then(Value::as_u64).is_some_and(|m| words >= m as usize),
        "word_count_max" => c.get("value").and_then(Value::as_u64).is_some_and(|m| words <= m as usize),
        "include_keywords" => {
            let lower = text.to_ascii_lowercase();
            c.get("keywords")
                .and_then(Value::as_array)
                .is_some_and(|ks| ks.iter().filter_map(Value::as_str).all(|k| lower.contains(&k.to_ascii_lowercase())))
        }
        "forbid_keywords" => {
            let lower = text.to_ascii_lowercase();
            c.get("keywords")
                .and_then(Value::as_array)
                .is_some_and(|ks| ks.iter().filter_map(Value::as_str).all(|k| !lower.contains(&k.to_ascii_lowercase())))
        }
        "json_format" => serde_json::from_str::<Value>(text.trim()).is_ok(),
        "all_lowercase" => text.chars().all(|ch| !ch.is_ascii_uppercase()),
        "all_uppercase" => text.chars().all(|ch| !ch.is_ascii_lowercase()),
        "no_commas" => !text.contains(','),
        "end_with" => c.get("value").and_then(Value::as_str).is_some_and(|suf| text.trim_end().ends_with(suf)),
        "exact_paragraphs" => {
            let paras = text.split("\n\n").filter(|p| !p.trim().is_empty()).count();
            c.get("value").and_then(Value::as_u64).is_some_and(|n| paras == n as usize)
        }
        _ => true,
    }
}

fn loose_text_variants(text: &str) -> Vec<String> {
    let stripped = text.trim().trim_matches('*').trim().to_string();
    let lines: Vec<&str> = text.lines().collect();
    let mut out = vec![stripped];
    if lines.len() >= 2 {
        out.push(lines[1..].join("\n").trim().to_string());
        out.push(lines[..lines.len() - 1].join("\n").trim().to_string());
    }
    if lines.len() >= 3 {
        out.push(lines[1..lines.len() - 1].join("\n").trim().to_string());
    }
    out
}

fn extract_last_boxed(text: &str) -> Option<String> {
    let pos = text.rfind("\\boxed{")?;
    let rest = &text[pos + 7..];
    let mut depth = 1usize;
    let mut out = String::new();
    for ch in rest.chars() {
        match ch {
            '{' => {
                depth += 1;
                out.push(ch);
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(out.trim().to_string());
                }
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    None
}

fn parse_int_token(s: &str) -> Option<u32> {
    let cleaned: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if cleaned.is_empty() { None } else { cleaned.parse::<u32>().ok() }
}

fn last_integer_in_str(s: &str) -> Option<u32> {
    let mut cur = String::new();
    let mut last = None;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            if let Ok(n) = cur.parse::<u32>() {
                last = Some(n);
            }
            cur.clear();
        }
    }
    if !cur.is_empty()
        && let Ok(n) = cur.parse::<u32>()
    {
        last = Some(n);
    }
    last
}

fn extract_json_object(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && v.is_object()
    {
        return Some(v);
    }
    if let (Some(s), Some(e)) = (trimmed.find('{'), trimmed.rfind('}'))
        && s < e
        && let Ok(v) = serde_json::from_str::<Value>(&trimmed[s..=e])
        && v.is_object()
    {
        return Some(v);
    }
    None
}

pub fn compute_multi_run_stats(scores: &[f64]) -> Result<MultiRunStats> {
    if scores.is_empty() {
        bail!("scores must be non-empty");
    }
    let mut sorted = scores.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let median = if n % 2 == 1 { sorted[n / 2] } else { (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0 };
    let mean = sorted.iter().sum::<f64>() / (n as f64);
    Ok(MultiRunStats {
        n_runs: n,
        median: round2(median),
        mean: round2(mean),
        min: round2(sorted[0]),
        max: round2(sorted[n - 1]),
        runs: scores.iter().map(|&v| round2(v)).collect(),
    })
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn scorers_handle_aime_gpqa_unfold_and_ifbench_cleanly() {
        assert_eq!(extract_aime_int("Therefore the final value is \\boxed{042}."), Some(42));
        assert_eq!(extract_aime_int("Final answer: 777"), Some(777));
        assert_eq!(extract_choice_letter("Thus we pick \\boxed{C}."), Some('C'));
        assert_eq!(extract_choice_letter("Answer: (B)"), Some('B'));

        let voice_item = EvalItem {
            id: "v1".into(),
            system: None,
            user_prompt: "Oi".into(),
            raw: json!({"id":"v1","lang":"pt-BR","expected_say":true,"forbid":["erro"],"must_include":["oi"]}),
        };
        let v_ok = score_unfold_voice(&voice_item, "Oi, tudo ótimo por aqui!");
        assert!(v_ok.primary_passed && v_ok.is_pt_br && !v_ok.forbid_hit && !v_ok.leak_hit);
        let v_leak = score_unfold_voice(&voice_item, "<think>hm</think> Oi!");
        assert!(!v_leak.primary_passed && v_leak.leak_hit);

        let mem_item = EvalItem {
            id: "m1".into(),
            system: None,
            user_prompt: "Remember I live in Lisbon".into(),
            raw: json!({"id":"m1","expected_action":"store","expected_keys":["action","summary"]}),
        };
        let m_ok = score_unfold_memory(&mem_item, "```json\n{\"action\":\"store\",\"summary\":\"Lives in Lisbon\"}\n```");
        assert!(m_ok.primary_passed && m_ok.json_valid == Some(true));

        let if_item = EvalItem {
            id: "if1".into(),
            system: None,
            user_prompt: "Write lowercase without commas".into(),
            raw: json!({"id":"if1","constraints":[{"type":"all_lowercase"},{"type":"no_commas"},{"type":"word_count_min","value":3}]}),
        };
        assert!(score_ifbench(&if_item, "hello world from alex").primary_passed);
        let loose_only = score_ifbench(&if_item, "Sure!\nhello world from alex");
        assert!(!loose_only.primary_passed && loose_only.loose_passed == Some(true));
    }

    #[tokio::test]
    async fn end_to_end_eval_emits_contamination_free_receipt_and_sovereign_sha256() {
        let dir = std::env::temp_dir().join(format!("alex-bench-eval-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ds = dir.join("aime.jsonl");
        std::fs::write(
            &ds,
            concat!(
                "{\"id\":\"aime-1\",\"problem\":\"What is 10+32?\",\"answer\":42}\n",
                "{\"id\":\"aime-2\",\"problem\":\"What is 100+23?\",\"answer\":123}\n"
            ),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let end = loop {
                    let n = s.read(&mut tmp).await.unwrap();
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&buf[..end]).to_string();
                let cl = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < end + cl {
                    let n = s.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body: Value = serde_json::from_slice(&buf[end..end + cl]).unwrap();
                assert_eq!(body["store"], false);
                assert_eq!(body["chat_template_kwargs"]["preserve_thinking"], true);
                let user_txt = body["messages"][1]["content"].as_str().unwrap_or("");
                let ans = if user_txt.contains("10+32") { "\\\\boxed{42}" } else { "\\\\boxed{123}" };
                let sse = format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"reasoning_content\":\"compute\"}}}}]}}\n\n\
                     data: {{\"choices\":[{{\"delta\":{{\"content\":\"{ans}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
                     data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":30,\"completion_tokens\":10}}}}\n\n\
                     data: [DONE]\n\n"
                );
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", sse.len(), sse);
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let out_dir = dir.join("out");
        let receipt = run_eval(&EvalOptions {
            suite: EvalSuite::Aime2025,
            dataset: ds,
            out_dir: out_dir.clone(),
            base_url: format!("http://{addr}/v1"),
            model: "alex-bench-bf16".into(),
            api_key: Some("test-key".into()),
            thinking: Some(ThinkingLevel::High),
            temperature: None,
            max_tokens: Some(49_152),
            concurrency: 2,
            runs: 1,
            limit: None,
            quiet: true,
        })
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(receipt.solved, 2);
        assert_eq!(receipt.primary_score, 100.0);
        assert_eq!(receipt.raw_jsonl_sha256.len(), 64);
        assert_eq!(receipt.routing_mode, "direct");

        // Anti-contamination check: public receipt.json must contain ZERO raw prompt/CoT/completion keys!
        let receipt_txt = std::fs::read_to_string(out_dir.join("receipt.json")).unwrap();
        let receipt_json: Value = serde_json::from_str(&receipt_txt).unwrap();
        let obj = receipt_json.as_object().unwrap();
        for forbidden in ["prompt", "prompts", "messages", "completion", "reasoning_content", "choices", "raw_output"] {
            assert!(!obj.contains_key(forbidden), "forbidden key {forbidden} leaked into public receipt.json");
        }
        assert!(!receipt_txt.contains("What is 10+32?"));
        assert!(out_dir.join("sovereign-raw-aime_2025-run1.jsonl").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
