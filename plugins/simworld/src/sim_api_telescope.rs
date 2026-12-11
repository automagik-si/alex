//! Dual Telescope context aligner for SimWorld's opt-in Simulated-API mode:
//! - `d0`: deterministic template control (zero LLM calls)
//! - `t0`: zero-shot schema + truth only (0 examples)
//! - `t1_static`: static per-endpoint fixture window (`N` examples in Radix-cached prefix)
//! - `telescope_sk256deep`: dynamic StemKey-256-Deep latent-key retriever (`K` examples,
//!   canonically key-sorted for partial Radix KV reuse; explicitly labeled separately from
//!   Alex Router v1's `router_spin_sk256` detector)
//!
//! Anti-circularity & holdout invariants:
//! - Every retrieval enforces **leave-scenario-out** (and optional leave-family-out) filtering so
//!   a scored scenario's own fixtures can never leak into the simulator prompt.
//! - Bundle load asserts zero overlap between example `source_scenario_id`s and locked holdout IDs.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const STEMKEY_DIM: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelescopeMode {
    /// Model-free deterministic template (`D0` control).
    D0,
    /// Zero-shot grammar-locked LLM shell (`T0`, 0 examples).
    T0,
    /// Static per-endpoint few-shot window (`T1`, byte-identical prefix per endpoint).
    #[default]
    #[serde(alias = "static_window", alias = "t1")]
    T1Static,
    /// Dynamic StemKey-256-Deep latent-key retriever (`T2`).
    #[serde(
        rename = "telescope_sk256deep",
        alias = "telescope_sk256_deep",
        alias = "stemkey256",
        alias = "t2"
    )]
    TelescopeSk256Deep,
}

impl TelescopeMode {
    pub fn receipt_label(self) -> &'static str {
        match self {
            Self::D0 => "d0",
            Self::T0 => "t0",
            Self::T1Static => "t1_static",
            Self::TelescopeSk256Deep => "telescope_sk256deep",
        }
    }

    pub fn parse_cli(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "d0" | "template" => Ok(Self::D0),
            "t0" | "off" | "zero" => Ok(Self::T0),
            "t1" | "t1_static" | "static" | "static_window" => Ok(Self::T1Static),
            "t2" | "sk256" | "stemkey256" | "telescope_sk256deep" => Ok(Self::TelescopeSk256Deep),
            other => bail!(
                "invalid telescope mode `{other}` (expected d0|t0|t1_static|telescope_sk256deep)"
            ),
        }
    }
}

/// Sanitized synthetic real-format example payload stored in an endpoint bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiExample {
    pub example_id: String,
    /// Optional source scenario ID used strictly for leave-scenario-out filtering and holdout
    /// isolation verification (never exposed to the responder LLM prompt).
    #[serde(default)]
    pub source_scenario_id: Option<String>,
    /// Optional scenario family label for leave-family-out cross-fitting.
    #[serde(default)]
    pub source_family: Option<String>,
    /// Optional precomputed 256-dim StemKey-256-Deep latent key (if exported by a trained encoder).
    #[serde(default)]
    pub latent_key: Option<Vec<f32>>,
    /// Sanitized request payload (synthetic only).
    pub request: Value,
    /// Sanitized response payload (synthetic only).
    pub response: Value,
    /// Optional error class tag (e.g. `"ok"`, `"conflict"`, `"not_found"`).
    #[serde(default)]
    pub error_class: Option<String>,
}

/// Optional learned StemKey-256-Deep token/key projection weights loaded from JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StemKeyWeights {
    #[serde(default = "default_dim")]
    pub dim: usize,
    /// Sparse token -> 256-dim vector table (if exported from a trained StemKey-256-Deep head).
    #[serde(default)]
    pub token_vectors: std::collections::BTreeMap<String, Vec<f32>>,
}

fn default_dim() -> usize {
    STEMKEY_DIM
}

impl StemKeyWeights {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading StemKey weights {}", path.display()))?;
        let weights: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parsing StemKey weights {}", path.display()))?;
        if weights.dim == 0 || weights.dim > 1024 {
            bail!("invalid StemKey weights dim={}", weights.dim);
        }
        Ok(weights)
    }
}

/// Selection outcome returned by the Telescope aligner for a single simulated API call.
#[derive(Debug, Clone)]
pub struct TelescopeSelection<'a> {
    pub examples: Vec<&'a ApiExample>,
    pub example_ids: Vec<String>,
    pub example_scores: Vec<f64>,
    pub top_similarity: Option<f64>,
}

/// Assert zero overlap between an endpoint example bank and cryptographically locked holdout IDs.
pub fn assert_examples_exclude_holdouts(
    endpoint_id: &str,
    examples: &[ApiExample],
    locked_holdout_ids: &BTreeSet<String>,
) -> Result<()> {
    if locked_holdout_ids.is_empty() {
        return Ok(());
    }
    for ex in examples {
        if let Some(src) = &ex.source_scenario_id
            && locked_holdout_ids.contains(src)
        {
            bail!(
                "holdout leak rejected: endpoint `{endpoint_id}` example `{}` references locked holdout scenario `{src}`",
                ex.example_id
            );
        }
    }
    Ok(())
}

/// Select `k` examples for `(endpoint_id, request, state_slice)` enforcing leave-scenario-out
/// and optional leave-family-out cross-fitting.
///
/// Selected examples are returned sorted by canonical `example_id` so RadixAttention prefix
/// reuse is maximized across consecutive turns.
#[allow(clippy::too_many_arguments)]
pub fn select_telescope_examples<'a>(
    mode: TelescopeMode,
    k: usize,
    endpoint_id: &str,
    examples: &'a [ApiExample],
    request: &Value,
    state_slice: &Value,
    error_class: &str,
    exclude_scenario_id: Option<&str>,
    exclude_family: Option<&str>,
    weights: Option<&StemKeyWeights>,
) -> TelescopeSelection<'a> {
    if k == 0 || matches!(mode, TelescopeMode::D0 | TelescopeMode::T0) || examples.is_empty() {
        return TelescopeSelection {
            examples: Vec::new(),
            example_ids: Vec::new(),
            example_scores: Vec::new(),
            top_similarity: None,
        };
    }

    // Leave-scenario-out & leave-family-out filter (anti-circularity guard V1).
    let eligible: Vec<&ApiExample> = examples
        .iter()
        .filter(|ex| {
            if let (Some(excl), Some(src)) = (exclude_scenario_id, ex.source_scenario_id.as_deref())
                && src == excl
            {
                return false;
            }
            if let (Some(excl_f), Some(fam)) = (exclude_family, ex.source_family.as_deref())
                && fam == excl_f
            {
                return false;
            }
            true
        })
        .collect();

    if eligible.is_empty() {
        return TelescopeSelection {
            examples: Vec::new(),
            example_ids: Vec::new(),
            example_scores: Vec::new(),
            top_similarity: None,
        };
    }

    match mode {
        TelescopeMode::T1Static => {
            // Canonical ID order -> byte-identical static prefix per endpoint!
            let mut sorted = eligible;
            sorted.sort_by(|a, b| a.example_id.cmp(&b.example_id));
            sorted.truncate(k);
            let ids = sorted.iter().map(|e| e.example_id.clone()).collect();
            TelescopeSelection {
                examples: sorted,
                example_ids: ids,
                example_scores: Vec::new(),
                top_similarity: None,
            }
        }
        TelescopeMode::TelescopeSk256Deep => {
            let query_vec = embed_query(endpoint_id, request, state_slice, error_class, weights);
            let mut scored: Vec<(f64, &ApiExample)> = eligible
                .into_iter()
                .map(|ex| {
                    let ex_vec = embed_example(endpoint_id, ex, weights);
                    let sim = cosine_similarity(&query_vec, &ex_vec);
                    (sim, ex)
                })
                .collect();
            // Deterministic tie-break by canonical `example_id`.
            scored.sort_by(|a, b| {
                b.0.total_cmp(&a.0)
                    .then_with(|| a.1.example_id.cmp(&b.1.example_id))
            });
            let top_sim = scored.first().map(|(s, _)| *s);
            let mut picked: Vec<(f64, &ApiExample)> = scored.into_iter().take(k).collect();
            // Sort picked examples by canonical `example_id` for partial RadixAttention reuse!
            picked.sort_by(|a, b| a.1.example_id.cmp(&b.1.example_id));
            let scores = picked.iter().map(|(s, _)| *s).collect();
            let examples_out: Vec<&ApiExample> = picked.into_iter().map(|(_, e)| e).collect();
            let ids = examples_out.iter().map(|e| e.example_id.clone()).collect();
            TelescopeSelection {
                examples: examples_out,
                example_ids: ids,
                example_scores: scores,
                top_similarity: top_sim,
            }
        }
        TelescopeMode::D0 | TelescopeMode::T0 => TelescopeSelection {
            examples: Vec::new(),
            example_ids: Vec::new(),
            example_scores: Vec::new(),
            top_similarity: None,
        },
    }
}

fn embed_query(
    endpoint_id: &str,
    request: &Value,
    state_slice: &Value,
    error_class: &str,
    weights: Option<&StemKeyWeights>,
) -> Vec<f32> {
    let mut feats = Vec::new();
    feats.push(format!("ep:{endpoint_id}"));
    feats.push(format!("err:{error_class}"));
    collect_structural_features(request, "req", &mut feats, 0);
    collect_structural_features(state_slice, "st", &mut feats, 0);
    project_features(&feats, weights)
}

fn embed_example(
    endpoint_id: &str,
    ex: &ApiExample,
    weights: Option<&StemKeyWeights>,
) -> Vec<f32> {
    let dim = weights.map(|w| w.dim).unwrap_or(STEMKEY_DIM);
    if let Some(latent) = &ex.latent_key
        && latent.len() == dim
    {
        return l2_normalize(latent.clone());
    }
    let mut feats = Vec::new();
    feats.push(format!("ep:{endpoint_id}"));
    feats.push(format!(
        "err:{}",
        ex.error_class.as_deref().unwrap_or("ok")
    ));
    collect_structural_features(&ex.request, "req", &mut feats, 0);
    project_features(&feats, weights)
}

fn collect_structural_features(val: &Value, prefix: &str, out: &mut Vec<String>, depth: usize) {
    if depth > 6 {
        return;
    }
    match val {
        Value::Null => out.push(format!("{prefix}=null")),
        Value::Bool(b) => out.push(format!("{prefix}={b}")),
        Value::Number(n) => {
            out.push(format!("{prefix}:num"));
            out.push(format!("{prefix}={n}"));
        }
        Value::String(s) => {
            out.push(format!("{prefix}:str"));
            for tok in s
                .split(|c: char| !c.is_alphanumeric())
                .filter(|t| !t.is_empty())
                .take(16)
            {
                let low = tok.to_lowercase();
                out.push(format!("{prefix}:{low}"));
                let chars: Vec<char> = low.chars().collect();
                for tri in chars.windows(3).take(8) {
                    let g: String = tri.iter().collect();
                    out.push(format!("tri:{g}"));
                }
            }
        }
        Value::Array(arr) => {
            out.push(format!("{prefix}:arr_len={}", arr.len().min(8)));
            for item in arr.iter().take(4) {
                collect_structural_features(item, &format!("{prefix}[]"), out, depth + 1);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let child = format!("{prefix}.{k}");
                out.push(child.clone());
                collect_structural_features(v, &child, out, depth + 1);
            }
        }
    }
}

fn project_features(feats: &[String], weights: Option<&StemKeyWeights>) -> Vec<f32> {
    let dim = weights.map(|w| w.dim).unwrap_or(STEMKEY_DIM);
    let mut v = vec![0.0f32; dim];
    for f in feats {
        if let Some(w) = weights
            && let Some(vec_w) = w.token_vectors.get(f)
            && vec_w.len() == dim
        {
            for (dst, src) in v.iter_mut().zip(vec_w.iter()) {
                *dst += *src;
            }
            continue;
        }
        // Signed two-probe FNV-1a sparse random projection into `dim` dimensions.
        let h1 = fnv1a_64(f.as_bytes());
        let h2 = fnv1a_64_salted(f.as_bytes(), 0x9e37_79b9_7f4a_7c15);
        let idx1 = (h1 as usize) % dim;
        let sign1 = if (h1 >> 63) == 0 { 1.0f32 } else { -1.0f32 };
        let idx2 = (h2 as usize) % dim;
        let sign2 = if (h2 >> 63) == 0 { 0.5f32 } else { -0.5f32 };
        v[idx1] += sign1;
        v[idx2] += sign2;
    }
    l2_normalize(v)
}

fn l2_normalize(mut v: Vec<f32>) -> Vec<f32> {
    let norm_sq: f32 = v.iter().map(|x| x * x).sum();
    if norm_sq > 1e-12 {
        let inv = norm_sq.sqrt().recip();
        for x in &mut v {
            *x *= inv;
        }
    }
    v
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f64 = a
        .iter()
        .zip(b.iter())
        .map(|(&x, &y)| (x as f64) * (y as f64))
        .sum();
    dot.clamp(-1.0, 1.0)
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    fnv1a_64_salted(bytes, 0xcbf2_9ce4_8422_2325)
}

fn fnv1a_64_salted(bytes: &[u8], init: u64) -> u64 {
    let mut h = init;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}
