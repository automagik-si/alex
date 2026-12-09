//! Parametric L1 TTFT latency models (1–4) and measured trace CDF loader.
//!
//! Every latency model honestly declares its [`LatencySource`]:
//! - Parametric models (`uniform`, `lognormal`, `decision_token`, `shared_gpu`) -> `assumed`
//! - Empirical trace files (`{"ttft_ms":[...]}`) -> `measured`

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::sim::rng::Xoshiro256StarStar;

const Z_90: f64 = 1.281_551_565_544_600_4;
const Z_95: f64 = 1.644_853_626_951_472_2;

/// Provenance label attached to every sweep row and receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencySource {
    Assumed,
    Measured,
}

impl LatencySource {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Assumed => "assumed",
            Self::Measured => "measured",
        }
    }
}

/// Raw JSON schema for measured TTFT trace files (`{"ttft_ms":[...]}`).
#[derive(Debug, Deserialize)]
struct TraceFile {
    ttft_ms: Vec<f64>,
}

/// Latency distribution models for L1 decision-token TTFT (§3.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LatencyModel {
    /// Model 1: Uniform `[min_ms, max_ms)` (default `50..300 ms`).
    Uniform { min_ms: f64, max_ms: f64 },
    /// Model 2: Lognormal calibrated to `(p50_ms, p90_ms)` (default `120 / 250 ms`).
    Lognormal { p50_ms: f64, p90_ms: f64 },
    /// Model 3: Decision-token lognormal calibrated to `(p50_ms, p95_ms)` (default `35 / 70 ms`).
    DecisionToken { p50_ms: f64, p95_ms: f64 },
    /// Model 4: Shared GPU where an L2 prefill blocks L1 with probability `rho`.
    SharedGpu {
        base_p50_ms: f64,
        base_p95_ms: f64,
        rho: f64,
        prefill_min_ms: f64,
        prefill_max_ms: f64,
    },
    /// Empirical trace CDF loaded from `{"ttft_ms":[...]}`.
    TraceCdf {
        name: String,
        sorted_ttft_ms: Vec<f64>,
    },
}

impl LatencyModel {
    pub const fn uniform_default() -> Self {
        Self::Uniform {
            min_ms: 50.0,
            max_ms: 300.0,
        }
    }

    pub const fn lognormal_default() -> Self {
        Self::Lognormal {
            p50_ms: 120.0,
            p90_ms: 250.0,
        }
    }

    pub const fn decision_token_default() -> Self {
        Self::DecisionToken {
            p50_ms: 35.0,
            p95_ms: 70.0,
        }
    }

    pub const fn shared_gpu_default() -> Self {
        Self::SharedGpu {
            base_p50_ms: 35.0,
            base_p95_ms: 70.0,
            rho: 0.35,
            prefill_min_ms: 80.0,
            prefill_max_ms: 220.0,
        }
    }

    /// Returns all 4 standard parametric models from blueprint §3.4.
    pub fn all_parametric() -> Vec<Self> {
        vec![
            Self::uniform_default(),
            Self::lognormal_default(),
            Self::decision_token_default(),
            Self::shared_gpu_default(),
        ]
    }

    /// Loads an empirical trace CDF from JSON bytes of shape `{"ttft_ms":[...]}`.
    pub fn from_trace_json(name: impl Into<String>, json: &str) -> Result<Self, String> {
        let parsed: TraceFile =
            serde_json::from_str(json).map_err(|e| format!("invalid trace JSON: {e}"))?;
        if parsed.ttft_ms.is_empty() {
            return Err("trace JSON `ttft_ms` array must not be empty".to_string());
        }
        let mut sorted = Vec::with_capacity(parsed.ttft_ms.len());
        for &v in &parsed.ttft_ms {
            if !v.is_finite() || v < 0.0 {
                return Err(format!("invalid trace TTFT sample: {v}"));
            }
            sorted.push(v);
        }
        sorted.sort_by(|a, b| a.total_cmp(b));
        Ok(Self::TraceCdf {
            name: name.into(),
            sorted_ttft_ms: sorted,
        })
    }

    /// Loads an empirical trace CDF from a JSON file on disk.
    pub fn from_trace_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read trace file {}: {e}", path.display()))?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("trace")
            .to_string();
        Self::from_trace_json(name, &text)
    }

    /// Returns whether this latency model is `assumed` (parametric) or `measured` (trace CDF).
    #[inline]
    pub const fn source(&self) -> LatencySource {
        match self {
            Self::TraceCdf { .. } => LatencySource::Measured,
            Self::Uniform { .. }
            | Self::Lognormal { .. }
            | Self::DecisionToken { .. }
            | Self::SharedGpu { .. } => LatencySource::Assumed,
        }
    }

    /// Canonical compact label used in CSV and JSON receipts.
    pub fn label(&self) -> String {
        match self {
            Self::Uniform { min_ms, max_ms } => format!("uniform:{min_ms:.0}:{max_ms:.0}"),
            Self::Lognormal { p50_ms, p90_ms } => format!("lognormal:{p50_ms:.0}:{p90_ms:.0}"),
            Self::DecisionToken { p50_ms, p95_ms } => {
                format!("decision_token:{p50_ms:.0}:{p95_ms:.0}")
            }
            Self::SharedGpu { rho, .. } => format!("shared_gpu:{rho:.2}"),
            Self::TraceCdf { name, .. } => format!("trace:{name}"),
        }
    }

    /// Samples a single TTFT duration in milliseconds (guaranteed finite and `>= 0.0`).
    pub fn sample_ms(&self, rng: &mut Xoshiro256StarStar) -> f64 {
        match self {
            Self::Uniform { min_ms, max_ms } => rng.uniform_f64(*min_ms, *max_ms).max(0.0),
            Self::Lognormal { p50_ms, p90_ms } => {
                sample_lognormal_quantile(rng, *p50_ms, *p90_ms, Z_90)
            }
            Self::DecisionToken { p50_ms, p95_ms } => {
                sample_lognormal_quantile(rng, *p50_ms, *p95_ms, Z_95)
            }
            Self::SharedGpu {
                base_p50_ms,
                base_p95_ms,
                rho,
                prefill_min_ms,
                prefill_max_ms,
            } => {
                let base = sample_lognormal_quantile(rng, *base_p50_ms, *base_p95_ms, Z_95);
                if rng.bernoulli(*rho) {
                    base + rng.uniform_f64(*prefill_min_ms, *prefill_max_ms).max(0.0)
                } else {
                    base
                }
            }
            Self::TraceCdf { sorted_ttft_ms, .. } => {
                if sorted_ttft_ms.is_empty() {
                    return 0.0;
                }
                if sorted_ttft_ms.len() == 1 {
                    return sorted_ttft_ms[0];
                }
                let u = rng.next_f64();
                let pos = u * ((sorted_ttft_ms.len() - 1) as f64);
                let lo = pos.floor() as usize;
                let hi = (lo + 1).min(sorted_ttft_ms.len() - 1);
                let frac = pos - (lo as f64);
                sorted_ttft_ms[lo] + frac * (sorted_ttft_ms[hi] - sorted_ttft_ms[lo])
            }
        }
    }

    /// Samples a single TTFT duration in nanoseconds.
    #[inline]
    pub fn sample_ns(&self, rng: &mut Xoshiro256StarStar) -> u64 {
        (self.sample_ms(rng) * 1_000_000.0).round().max(0.0) as u64
    }

    /// Parses a single CLI latency model specifier:
    /// - `uniform:50:300` (or `uniform`)
    /// - `lognormal:120:250` (or `lognormal`)
    /// - `decision_token:35:70` (or `decision_token`)
    /// - `shared_gpu` or `shared_gpu:<rho>` or `shared_gpu:<rho>:<min>:<max>`
    /// - `trace:<path.json>`
    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if let Some(path_str) = trimmed.strip_prefix("trace:") {
            return Self::from_trace_file(Path::new(path_str));
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        match parts.as_slice() {
            ["uniform"] => Ok(Self::uniform_default()),
            ["uniform", min_s, max_s] => {
                let min_ms = parse_nonneg_f64(min_s, "uniform min_ms")?;
                let max_ms = parse_nonneg_f64(max_s, "uniform max_ms")?;
                if max_ms <= min_ms {
                    return Err(format!("uniform requires max_ms > min_ms, got {trimmed}"));
                }
                Ok(Self::Uniform { min_ms, max_ms })
            }
            ["lognormal"] => Ok(Self::lognormal_default()),
            ["lognormal", p50_s, p90_s] => {
                let p50_ms = parse_pos_f64(p50_s, "lognormal p50_ms")?;
                let p90_ms = parse_pos_f64(p90_s, "lognormal p90_ms")?;
                if p90_ms < p50_ms {
                    return Err(format!("lognormal requires p90 >= p50, got {trimmed}"));
                }
                Ok(Self::Lognormal { p50_ms, p90_ms })
            }
            ["decision_token"] => Ok(Self::decision_token_default()),
            ["decision_token", p50_s, p95_s] => {
                let p50_ms = parse_pos_f64(p50_s, "decision_token p50_ms")?;
                let p95_ms = parse_pos_f64(p95_s, "decision_token p95_ms")?;
                if p95_ms < p50_ms {
                    return Err(format!("decision_token requires p95 >= p50, got {trimmed}"));
                }
                Ok(Self::DecisionToken { p50_ms, p95_ms })
            }
            ["shared_gpu"] => Ok(Self::shared_gpu_default()),
            ["shared_gpu", rho_s] => {
                let rho = parse_prob(rho_s, "shared_gpu rho")?;
                let Self::SharedGpu {
                    base_p50_ms,
                    base_p95_ms,
                    prefill_min_ms,
                    prefill_max_ms,
                    ..
                } = Self::shared_gpu_default()
                else {
                    unreachable!()
                };
                Ok(Self::SharedGpu {
                    base_p50_ms,
                    base_p95_ms,
                    rho,
                    prefill_min_ms,
                    prefill_max_ms,
                })
            }
            ["shared_gpu", rho_s, pmin_s, pmax_s] => {
                let rho = parse_prob(rho_s, "shared_gpu rho")?;
                let prefill_min_ms = parse_nonneg_f64(pmin_s, "shared_gpu prefill_min_ms")?;
                let prefill_max_ms = parse_nonneg_f64(pmax_s, "shared_gpu prefill_max_ms")?;
                if prefill_max_ms < prefill_min_ms {
                    return Err(format!(
                        "shared_gpu requires prefill_max_ms >= prefill_min_ms, got {trimmed}"
                    ));
                }
                Ok(Self::SharedGpu {
                    base_p50_ms: 35.0,
                    base_p95_ms: 70.0,
                    rho,
                    prefill_min_ms,
                    prefill_max_ms,
                })
            }
            _ => Err(format!(
                "unknown latency spec '{trimmed}'; expected uniform:50:300, lognormal:120:250, decision_token:35:70, shared_gpu[:rho], trace:<path>, or all"
            )),
        }
    }

    /// Parses either `"all"` or a comma-separated list of latency specs.
    pub fn parse_spec_list(spec: &str) -> Result<Vec<Self>, String> {
        let trimmed = spec.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return Ok(Self::all_parametric());
        }
        let mut out = Vec::new();
        for part in trimmed.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            out.push(Self::parse_spec(p)?);
        }
        if out.is_empty() {
            return Err("empty latency specification".to_string());
        }
        Ok(out)
    }

    /// Validates all parameters and enforces finite non-negative sorted samples on inline `TraceCdf`
    /// models (identical to `from_trace_file`).
    pub fn validate_and_normalize(&mut self) -> Result<(), String> {
        match self {
            Self::Uniform { min_ms, max_ms } => {
                if !min_ms.is_finite() || !max_ms.is_finite() || *min_ms < 0.0 || *max_ms <= *min_ms
                {
                    return Err(format!(
                        "invalid uniform latency bounds: min_ms={min_ms}, max_ms={max_ms}"
                    ));
                }
            }
            Self::Lognormal { p50_ms, p90_ms } => {
                if !p50_ms.is_finite() || !p90_ms.is_finite() || *p50_ms <= 0.0 || *p90_ms < *p50_ms
                {
                    return Err(format!(
                        "invalid lognormal latency parameters: p50_ms={p50_ms}, p90_ms={p90_ms}"
                    ));
                }
            }
            Self::DecisionToken { p50_ms, p95_ms } => {
                if !p50_ms.is_finite() || !p95_ms.is_finite() || *p50_ms <= 0.0 || *p95_ms < *p50_ms
                {
                    return Err(format!(
                        "invalid decision_token latency parameters: p50_ms={p50_ms}, p95_ms={p95_ms}"
                    ));
                }
            }
            Self::SharedGpu {
                base_p50_ms,
                base_p95_ms,
                rho,
                prefill_min_ms,
                prefill_max_ms,
            } => {
                if !base_p50_ms.is_finite()
                    || !base_p95_ms.is_finite()
                    || *base_p50_ms <= 0.0
                    || *base_p95_ms < *base_p50_ms
                    || !rho.is_finite()
                    || !(0.0..=1.0).contains(rho)
                    || !prefill_min_ms.is_finite()
                    || !prefill_max_ms.is_finite()
                    || *prefill_min_ms < 0.0
                    || *prefill_max_ms < *prefill_min_ms
                {
                    return Err("invalid shared_gpu latency parameters".to_string());
                }
            }
            Self::TraceCdf {
                name,
                sorted_ttft_ms,
            } => {
                if sorted_ttft_ms.is_empty() {
                    return Err(format!(
                        "inline trace '{name}' contains empty sorted_ttft_ms"
                    ));
                }
                for &v in sorted_ttft_ms.iter() {
                    if !v.is_finite() || v < 0.0 {
                        return Err(format!(
                            "inline trace '{name}' contains invalid sample {v} (must be finite and >= 0)"
                        ));
                    }
                }
                sorted_ttft_ms.sort_by(|a, b| a.total_cmp(b));
            }
        }
        Ok(())
    }
}

#[inline]
fn sample_lognormal_quantile(rng: &mut Xoshiro256StarStar, p50: f64, p_hi: f64, z_hi: f64) -> f64 {
    let mu = p50.max(f64::MIN_POSITIVE).ln();
    let sigma = ((p_hi.max(p50).ln() - mu) / z_hi).max(0.0);
    (mu + sigma * rng.standard_normal()).exp()
}

fn parse_nonneg_f64(s: &str, name: &str) -> Result<f64, String> {
    let v: f64 = s
        .parse()
        .map_err(|_| format!("invalid number for {name}: '{s}'"))?;
    if !v.is_finite() || v < 0.0 {
        return Err(format!("{name} must be finite and >= 0, got {v}"));
    }
    Ok(v)
}

fn parse_pos_f64(s: &str, name: &str) -> Result<f64, String> {
    let v = parse_nonneg_f64(s, name)?;
    if v <= 0.0 {
        return Err(format!("{name} must be > 0, got {v}"));
    }
    Ok(v)
}

fn parse_prob(s: &str, name: &str) -> Result<f64, String> {
    let v = parse_nonneg_f64(s, name)?;
    if v > 1.0 {
        return Err(format!("{name} must be in [0.0, 1.0], got {v}"));
    }
    Ok(v)
}
