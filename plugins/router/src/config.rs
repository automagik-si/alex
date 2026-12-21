//! Frozen SHA-256 configuration schema (`alex-router-v1`) and ablation arm presets (`R0`–`R4`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const ROUTER_CONFIG_SCHEMA_V1: &str = "alex-router-v1";
pub const ROUTER_RECEIPT_SCHEMA_V1: &str = "alex-router-receipt-v1";
pub const DEFAULT_TAIL_TEMPLATE: &str = "\n<alex_effort>{effort}</alex_effort>";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffortLevel {
    Off,
    Low,
    High,
    Xhigh,
}

impl EffortLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::High => "high",
            Self::Xhigh => "xhigh",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Ok(Self::Off),
            "low" => Ok(Self::Low),
            "high" => Ok(Self::High),
            "xhigh" | "max" => Ok(Self::Xhigh),
            other => bail!("invalid effort level `{other}` (expected: off | low | high | xhigh)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainClass {
    ToolSchema,
    Easy,
    Coding,
    HardMath,
}

impl DomainClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolSchema => "tool_schema",
            Self::Easy => "easy",
            Self::Coding => "coding",
            Self::HardMath => "hard_math",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tool_schema" | "tool" | "schema" => Ok(Self::ToolSchema),
            "easy" | "simple" => Ok(Self::Easy),
            "coding" | "code" => Ok(Self::Coding),
            "hard_math" | "math" | "reasoning" | "hard" => Ok(Self::HardMath),
            other => {
                bail!("invalid domain class `{other}` (expected: tool_schema | easy | coding | hard_math)")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrimaryEngineConfig {
    pub base_url: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    /// Active experts per token on the single locked SGLang engine (e.g. 16 for R1-R4, 8 for R0).
    #[serde(default = "default_k")]
    pub k: u32,
    #[serde(default = "default_true")]
    pub eq4_token_alpha: bool,
    /// Records whether native MTP / EAGLE-3 speculative decoding is enabled on this serving arm.
    #[serde(default)]
    pub mtp_spec_decode: bool,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeavyEngineConfig {
    pub base_url: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffortTierConfig {
    pub max_tokens: u32,
    pub temperature: f32,
    pub enable_thinking: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffortTiers {
    pub off: EffortTierConfig,
    pub low: EffortTierConfig,
    pub high: EffortTierConfig,
    pub xhigh: EffortTierConfig,
}

impl Default for EffortTiers {
    fn default() -> Self {
        Self {
            off: EffortTierConfig {
                max_tokens: 512,
                temperature: 0.0,
                enable_thinking: false,
            },
            low: EffortTierConfig {
                max_tokens: 1536,
                temperature: 0.0,
                enable_thinking: true,
            },
            high: EffortTierConfig {
                max_tokens: 3072,
                temperature: 0.0,
                enable_thinking: true,
            },
            xhigh: EffortTierConfig {
                max_tokens: 6144,
                temperature: 0.0,
                enable_thinking: true,
            },
        }
    }
}

impl EffortTiers {
    pub fn get(&self, level: EffortLevel) -> &EffortTierConfig {
        match level {
            EffortLevel::Off => &self.off,
            EffortLevel::Low => &self.low,
            EffortLevel::High => &self.high,
            EffortLevel::Xhigh => &self.xhigh,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffortRouterConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Must be `"prompt_tail"` to guarantee byte-identical system/history Radix KV prefix reuse.
    #[serde(default = "default_prompt_tail_mode")]
    pub mode: String,
    #[serde(default = "default_tail_template")]
    pub tail_template: String,
    #[serde(default = "default_true")]
    pub grammar_on_tool_turns: bool,
    /// Optional fixed effort override (used for clean R0/R1 non-routed baseline ablations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_effort: Option<EffortLevel>,
    /// Optional external 4B classifier HTTP endpoint (falls back deterministically to built-in rules).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classifier_url: Option<String>,
    #[serde(default)]
    pub tiers: EffortTiers,
}

impl Default for EffortRouterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: default_prompt_tail_mode(),
            tail_template: default_tail_template(),
            grammar_on_tool_turns: true,
            fixed_effort: None,
            classifier_url: None,
            tiers: EffortTiers::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpinLoopConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Character length per reasoning window hashed into `StemKey-256`.
    #[serde(default = "default_window_chars")]
    pub window_chars: usize,
    /// Minimum accumulated `<think>` characters before spin-loop abort can fire.
    #[serde(default = "default_min_think_chars")]
    pub min_think_chars: usize,
    /// Validated `StemKey-256` cosine similarity threshold (`0.94` -> 100% catch / 0% FP).
    #[serde(default = "default_cosine_threshold")]
    pub cosine_threshold: f64,
    /// Consecutive high-similarity windows required before early-exit (`<= 2` futile loops).
    #[serde(default = "default_consecutive_hits")]
    pub consecutive_hits: usize,
    /// Action on detection: `"cut_and_finalize"` or `"abort_only"`.
    #[serde(default = "default_spin_action")]
    pub action: String,
    /// Max tokens for the concise `effort=off` finalization pass after a spin-loop cut.
    #[serde(default = "default_finalize_max_tokens")]
    pub finalize_max_tokens: u32,
}

impl Default for SpinLoopConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_chars: default_window_chars(),
            min_think_chars: default_min_think_chars(),
            cosine_threshold: default_cosine_threshold(),
            consecutive_hits: default_consecutive_hits(),
            action: default_spin_action(),
            finalize_max_tokens: default_finalize_max_tokens(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CascadeConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Hard cap on local attempts per request (locked contract: `<= 2`).
    #[serde(default = "default_max_local_attempts")]
    pub max_local_attempts: u8,
    /// Hard cap on heavy open-weight escalations per request (locked contract: `<= 1`).
    #[serde(default = "default_max_heavy_attempts")]
    pub max_heavy_attempts: u8,
    /// Shared-Radix majority vote sample count on `DomainClass::HardMath` (`3` -> escalate ONLY on 0/3).
    #[serde(default = "default_math_maj_n")]
    pub math_maj_n: usize,
    /// Optional default deterministic verifier command for coding cascade (`[prog, arg1, ...]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_verifier_cmd: Option<Vec<String>>,
    #[serde(default = "default_verifier_timeout_secs")]
    pub verifier_timeout_secs: u64,
    #[serde(default = "default_escalation_cap_pct")]
    pub hard_tail_escalation_cap_pct: f64,
}

impl Default for CascadeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_local_attempts: default_max_local_attempts(),
            max_heavy_attempts: default_max_heavy_attempts(),
            math_maj_n: default_math_maj_n(),
            code_verifier_cmd: None,
            verifier_timeout_secs: default_verifier_timeout_secs(),
            hard_tail_escalation_cap_pct: default_escalation_cap_pct(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouterConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub arm_id: String,
    pub primary_engine: PrimaryEngineConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heavy_engine: Option<HeavyEngineConfig>,
    #[serde(default)]
    pub effort_router: EffortRouterConfig,
    #[serde(default)]
    pub spin_loop: SpinLoopConfig,
    #[serde(default)]
    pub cascade: CascadeConfig,
}

impl RouterConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading router config {}", path.display()))?;
        let cfg: Self = if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            serde_json::from_str(&raw)
                .with_context(|| format!("parsing JSON router config {}", path.display()))?
        } else {
            toml::from_str(&raw)
                .or_else(|toml_err| {
                    serde_json::from_str(&raw).map_err(|json_err| {
                        anyhow::anyhow!("TOML error: {toml_err}; JSON error: {json_err}")
                    })
                })
                .with_context(|| format!("parsing router config {}", path.display()))?
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != ROUTER_CONFIG_SCHEMA_V1 {
            bail!(
                "unsupported schema_version `{}` (expected `{ROUTER_CONFIG_SCHEMA_V1}`)",
                self.schema_version
            );
        }
        if self.arm_id.trim().is_empty() {
            bail!("arm_id must be non-empty");
        }
        if self.primary_engine.base_url.trim().is_empty()
            || self.primary_engine.model.trim().is_empty()
        {
            bail!("primary_engine.base_url and primary_engine.model must be non-empty");
        }
        if self.primary_engine.k == 0 {
            bail!("primary_engine.k must be >= 1");
        }
        if self.effort_router.mode != "prompt_tail" {
            bail!(
                "effort_router.mode `{}` unsupported (must be `prompt_tail` for Radix KV reuse)",
                self.effort_router.mode
            );
        }
        if !self.effort_router.tail_template.is_empty()
            && !self.effort_router.tail_template.contains("{effort}")
        {
            bail!("non-empty effort_router.tail_template must contain `{{effort}}` placeholder");
        }
        if let Some(url) = &self.effort_router.classifier_url {
            bail!(
                "effort_router.classifier_url `{url}` is not yet implemented; leave unset to use built-in deterministic classification"
            );
        }
        for (tier_name, tier) in [
            ("off", &self.effort_router.tiers.off),
            ("low", &self.effort_router.tiers.low),
            ("high", &self.effort_router.tiers.high),
            ("xhigh", &self.effort_router.tiers.xhigh),
        ] {
            if !tier.temperature.is_finite() || !(0.0..=2.0).contains(&tier.temperature) {
                bail!(
                    "effort_router.tiers.{tier_name}.temperature={} must be finite and within 0.0..=2.0",
                    tier.temperature
                );
            }
            if tier.max_tokens == 0 {
                bail!("effort_router.tiers.{tier_name}.max_tokens must be >= 1");
            }
        }
        if self.spin_loop.window_chars < 32 {
            bail!("spin_loop.window_chars must be >= 32");
        }
        if !(self.spin_loop.cosine_threshold > 0.0 && self.spin_loop.cosine_threshold <= 1.0) {
            bail!("spin_loop.cosine_threshold must be in (0.0, 1.0]");
        }
        if self.spin_loop.consecutive_hits == 0 {
            bail!("spin_loop.consecutive_hits must be >= 1");
        }
        if !matches!(
            self.spin_loop.action.as_str(),
            "cut_and_finalize" | "abort_only"
        ) {
            bail!(
                "invalid spin_loop.action `{}` (expected `cut_and_finalize` or `abort_only`)",
                self.spin_loop.action
            );
        }
        if self.cascade.max_local_attempts == 0 || self.cascade.max_local_attempts > 2 {
            bail!(
                "cascade.max_local_attempts={} violates locked contract (must be 1..=2)",
                self.cascade.max_local_attempts
            );
        }
        if self.cascade.max_heavy_attempts > 1 {
            bail!(
                "cascade.max_heavy_attempts={} violates locked contract (must be 0..=1)",
                self.cascade.max_heavy_attempts
            );
        }
        if self.cascade.math_maj_n == 0 || self.cascade.math_maj_n > 7 {
            bail!("cascade.math_maj_n must be 1..=7");
        }
        let esc_cap = self.cascade.hard_tail_escalation_cap_pct;
        if !esc_cap.is_finite() || !(0.0..=100.0).contains(&esc_cap) {
            bail!(
                "cascade.hard_tail_escalation_cap_pct={esc_cap} must be finite and within 0.0..=100.0"
            );
        }
        if let Some(heavy) = &self.heavy_engine
            && (heavy.base_url.trim().is_empty() || heavy.model.trim().is_empty())
        {
            bail!("heavy_engine.base_url and heavy_engine.model must be non-empty when set");
        }
        Ok(())
    }

    /// Compute the canonical sorted-key SHA-256 digest (`sha256:<64hex>`) of this router config
    /// so weights/thresholds are frozen and verifiable before scoring any holdout battery.
    pub fn canonical_sha256(&self) -> Result<String> {
        let val = serde_json::to_value(self)?;
        let canon = canonicalize_json(&val);
        let bytes = serde_json::to_vec(&canon)?;
        let mut h = Sha256::new();
        h.update(b"alex-router.config.v1\0");
        h.update(&bytes);
        let digest = h.finalize();
        let mut hex = String::with_capacity(7 + 64);
        hex.push_str("sha256:");
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    }

    /// Emit canonical ablation presets (`R0`, `R1`, `R2`, `R3`, `R4`) matching `arms.yaml`.
    pub fn preset(
        arm_id: &str,
        primary_url: String,
        primary_model: String,
        heavy_url: Option<String>,
        heavy_model: Option<String>,
    ) -> Result<Self> {
        let upper = arm_id.trim().to_ascii_uppercase();
        let heavy_engine = match (heavy_url, heavy_model) {
            (Some(base_url), Some(model)) => Some(HeavyEngineConfig {
                base_url,
                model,
                api_key_env: None,
                timeout_secs: default_timeout_secs(),
            }),
            (None, None) => None,
            _ => bail!("both --heavy-url and --heavy-model must be provided together"),
        };
        let cfg = match upper.as_str() {
            "R0" => Self {
                schema_version: default_schema_version(),
                arm_id: "R0".into(),
                primary_engine: PrimaryEngineConfig {
                    base_url: primary_url,
                    model: primary_model,
                    api_key_env: None,
                    k: 8,
                    eq4_token_alpha: false,
                    mtp_spec_decode: false,
                    timeout_secs: default_timeout_secs(),
                },
                heavy_engine: None,
                effort_router: EffortRouterConfig {
                    enabled: false,
                    fixed_effort: Some(EffortLevel::Xhigh),
                    ..EffortRouterConfig::default()
                },
                spin_loop: SpinLoopConfig {
                    enabled: false,
                    ..SpinLoopConfig::default()
                },
                cascade: CascadeConfig {
                    enabled: false,
                    ..CascadeConfig::default()
                },
            },
            "R1" => Self {
                schema_version: default_schema_version(),
                arm_id: "R1".into(),
                primary_engine: PrimaryEngineConfig {
                    base_url: primary_url,
                    model: primary_model,
                    api_key_env: None,
                    k: 16,
                    eq4_token_alpha: true,
                    mtp_spec_decode: false,
                    timeout_secs: default_timeout_secs(),
                },
                heavy_engine: None,
                effort_router: EffortRouterConfig {
                    enabled: false,
                    fixed_effort: Some(EffortLevel::Xhigh),
                    ..EffortRouterConfig::default()
                },
                spin_loop: SpinLoopConfig {
                    enabled: false,
                    ..SpinLoopConfig::default()
                },
                cascade: CascadeConfig {
                    enabled: false,
                    ..CascadeConfig::default()
                },
            },
            "R2" => Self {
                schema_version: default_schema_version(),
                arm_id: "R2".into(),
                primary_engine: PrimaryEngineConfig {
                    base_url: primary_url,
                    model: primary_model,
                    api_key_env: None,
                    k: 16,
                    eq4_token_alpha: true,
                    mtp_spec_decode: false,
                    timeout_secs: default_timeout_secs(),
                },
                heavy_engine: None,
                effort_router: EffortRouterConfig::default(),
                spin_loop: SpinLoopConfig::default(),
                cascade: CascadeConfig {
                    enabled: false,
                    ..CascadeConfig::default()
                },
            },
            "R3" | "R4" => Self {
                schema_version: default_schema_version(),
                arm_id: upper,
                primary_engine: PrimaryEngineConfig {
                    base_url: primary_url,
                    model: primary_model,
                    api_key_env: None,
                    k: 16,
                    eq4_token_alpha: true,
                    mtp_spec_decode: false,
                    timeout_secs: default_timeout_secs(),
                },
                heavy_engine,
                effort_router: EffortRouterConfig::default(),
                spin_loop: SpinLoopConfig::default(),
                cascade: CascadeConfig {
                    enabled: true,
                    max_local_attempts: 2,
                    max_heavy_attempts: 1,
                    math_maj_n: 3,
                    ..CascadeConfig::default()
                },
            },
            other => bail!("unknown ablation preset `{other}` (expected: R0 | R1 | R2 | R3 | R4)"),
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn default_schema_version() -> String {
    ROUTER_CONFIG_SCHEMA_V1.into()
}
fn default_true() -> bool {
    true
}
fn default_k() -> u32 {
    16
}
fn default_timeout_secs() -> u64 {
    300
}
fn default_prompt_tail_mode() -> String {
    "prompt_tail".into()
}
fn default_tail_template() -> String {
    DEFAULT_TAIL_TEMPLATE.into()
}
fn default_window_chars() -> usize {
    320
}
fn default_min_think_chars() -> usize {
    960
}
fn default_cosine_threshold() -> f64 {
    0.94
}
fn default_consecutive_hits() -> usize {
    2
}
fn default_spin_action() -> String {
    "cut_and_finalize".into()
}
fn default_finalize_max_tokens() -> u32 {
    1024
}
fn default_max_local_attempts() -> u8 {
    2
}
fn default_max_heavy_attempts() -> u8 {
    1
}
fn default_math_maj_n() -> usize {
    3
}
fn default_verifier_timeout_secs() -> u64 {
    20
}
fn default_escalation_cap_pct() -> f64 {
    15.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_tier_temperature_max_tokens_and_rejects_unimplemented_classifier_url() {
        let base = RouterConfig::preset(
            "R2",
            "http://127.0.0.1:8000".into(),
            "qwen4-35b-a3b-nvfp4".into(),
            None,
            None,
        )
        .unwrap();

        for bad_temp in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.01, 2.01] {
            let mut cfg = base.clone();
            cfg.effort_router.tiers.high.temperature = bad_temp;
            let err = cfg.validate().unwrap_err();
            assert!(
                format!("{err:#}").contains("temperature"),
                "expected temperature error for {bad_temp}, got: {err:#}"
            );
        }

        let mut zero_max = base.clone();
        zero_max.effort_router.tiers.off.max_tokens = 0;
        assert!(zero_max.validate().is_err());

        let mut with_classifier = base.clone();
        with_classifier.effort_router.classifier_url = Some("http://127.0.0.1:9000/classify".into());
        let err = with_classifier.validate().unwrap_err();
        assert!(
            format!("{err:#}").contains("classifier_url"),
            "expected classifier_url error, got: {err:#}"
        );

        let mut valid_temp = base;
        valid_temp.effort_router.tiers.low.temperature = 0.7;
        valid_temp.effort_router.tiers.xhigh.temperature = 2.0;
        assert!(valid_temp.validate().is_ok());
    }
}
