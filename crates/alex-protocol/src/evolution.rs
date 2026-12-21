//! Frozen Living Box Evolution & Host Contract v1 schemas (RFC 0004).
//!
//! Zero extra crate dependencies beyond `serde` and `serde_json` so `alex` Core pays `0 B` bloat.
//! Shared verbatim between `alex` (including `alex-simworld` operator tooling) and host
//! orchestrators (such as Arca) across both the initial manual operator-led evolution phase
//! (`promoted_by = "operator"`) and future automated tiers (`tier0_auto` / `tier1_approved`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const HEALTHZ_SCHEMA_V1: &str = "alex.healthz.v1";
pub const EVOLUTION_ACTIVE_SCHEMA_V1: &str = "alex.evolution.active.v1";
pub const EVOLUTION_GEN_SCHEMA_V1: &str = "alex.evolution.gen.v1";
pub const EVOLUTION_TRANSITION_SCHEMA_V1: &str = "alex.evolution.transition.v1";
pub const DOCTOR_BUNDLE_SCHEMA_V1: &str = "alex.doctor.bundle.v1";

/// Maximum serialized size of `alex.doctor.bundle.v1` (`256 KiB`, zero PII/secrets).
pub const MAX_DOCTOR_BUNDLE_BYTES: usize = 256 * 1024;

/// Validate a content-addressed SHA-256 reference of the form `"sha256:<64 lowercase hex>"`.
pub fn is_valid_sha256_ref(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a generation identifier of the form `"gen-NNNN"` (4+ ASCII digits).
pub fn is_valid_gen_id(s: &str) -> bool {
    let Some(digits) = s.strip_prefix("gen-") else {
        return false;
    };
    digits.len() >= 4 && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Validate a non-empty RFC 3339-like timestamp (basic structural check with zero extra crates).
pub fn is_valid_rfc3339_basic(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b't')
        && b[13] == b':'
        && b[16] == b':'
        && (s.ends_with('Z')
            || s.ends_with('z')
            || s.contains('+')
            || s[19..].contains('-'))
}

/// Process liveness state reported on `GET /_alex/healthz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
    Degraded,
    Starting,
}

/// Promotion authority recorded in `active.json` and `transition.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PromotedBy {
    /// Human / manual operator loop (first 2+ weeks before enabling automated self-evolution).
    #[default]
    Operator,
    /// Automated Tier-0 promotion backed by a verified benchmark receipt.
    Tier0Auto,
    /// Human-approved Tier-1 promotion backed by a verified benchmark receipt.
    Tier1Approved,
}

/// Lifecycle phase in `/data/state/evolution/transition.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionState {
    Idle,
    ShadowTesting,
    Canary,
    Promoting,
    RollingBack,
}

/// Shared failure taxonomy across `transition.json` and `doctor/bundle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailureTaxonomyCode {
    #[default]
    None,
    HealthzTimeout,
    ComplianceSpike,
    CrashLoop,
    Oom,
    KvRegression,
}

/// Subsystem tag for structured redacted error summaries in `doctor/bundle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorSubsystem {
    System1,
    Mcp,
    Llm,
    Storage,
    Plugin,
}

/// 1) `GET /_alex/healthz` (`alex.healthz.v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthzReport {
    pub schema: String,
    pub status: HealthStatus,
    pub gen_id: String,
    /// SHA-256 of the active `gen-NNNN.json` file bytes.
    pub gen_sha256: String,
    /// Per-process UUID proving a fresh process incarnation after generation swaps.
    pub boot_id: String,
    pub repo_commit: String,
    pub binary_sha256: String,
    pub kv_hit_rate: f64,
    /// Explicit measurement availability for `kv_hit_rate`: `Some(true)` when at least one prompt
    /// turn reported cached token counts, `Some(false)` when idle or when the backend omitted
    /// cache telemetry (`None` on legacy reports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_hit_rate_measured: Option<bool>,
    pub system1_p95_ms: f64,
    pub compliance_block_rate: f64,
    pub uptime_s: u64,
    pub ts: String,
}

impl HealthzReport {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.schema != HEALTHZ_SCHEMA_V1 {
            errs.push(format!(
                "invalid healthz schema `{}` (expected `{HEALTHZ_SCHEMA_V1}`)",
                self.schema
            ));
        }
        if !is_valid_gen_id(&self.gen_id) {
            errs.push(format!("invalid gen_id `{}`", self.gen_id));
        }
        if !is_valid_sha256_ref(&self.gen_sha256) {
            errs.push(format!("invalid gen_sha256 `{}`", self.gen_sha256));
        }
        if self.boot_id.trim().is_empty() {
            errs.push("boot_id must not be empty".into());
        }
        if self.repo_commit.trim().is_empty() {
            errs.push("repo_commit must not be empty".into());
        }
        if !is_valid_sha256_ref(&self.binary_sha256) {
            errs.push(format!("invalid binary_sha256 `{}`", self.binary_sha256));
        }
        if !(0.0..=1.0).contains(&self.kv_hit_rate) {
            errs.push(format!("kv_hit_rate {} out of [0.0, 1.0]", self.kv_hit_rate));
        }
        if self.system1_p95_ms < 0.0 || !self.system1_p95_ms.is_finite() {
            errs.push(format!("invalid system1_p95_ms {}", self.system1_p95_ms));
        }
        if !(0.0..=1.0).contains(&self.compliance_block_rate) {
            errs.push(format!(
                "compliance_block_rate {} out of [0.0, 1.0]",
                self.compliance_block_rate
            ));
        }
        if !is_valid_rfc3339_basic(&self.ts) {
            errs.push(format!("invalid RFC 3339 ts `{}`", self.ts));
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// 2) `/data/state/evolution/active.json` (`alex.evolution.active.v1`, written via atomic rename).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvolutionActive {
    pub schema: String,
    pub gen_id: String,
    /// SHA-256 of the referenced `gen-NNNN.json` file bytes for single-read integrity verification.
    pub gen_sha256: String,
    pub prev_gen_id: Option<String>,
    pub activated_at: String,
    pub promoted_by: PromotedBy,
    pub canary_pct: u8,
}

impl EvolutionActive {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.schema != EVOLUTION_ACTIVE_SCHEMA_V1 {
            errs.push(format!(
                "invalid active schema `{}` (expected `{EVOLUTION_ACTIVE_SCHEMA_V1}`)",
                self.schema
            ));
        }
        if !is_valid_gen_id(&self.gen_id) {
            errs.push(format!("invalid gen_id `{}`", self.gen_id));
        }
        if !is_valid_sha256_ref(&self.gen_sha256) {
            errs.push(format!("invalid gen_sha256 `{}`", self.gen_sha256));
        }
        if let Some(prev) = &self.prev_gen_id
            && !is_valid_gen_id(prev)
        {
            errs.push(format!("invalid prev_gen_id `{prev}`"));
        }
        if !is_valid_rfc3339_basic(&self.activated_at) {
            errs.push(format!(
                "invalid RFC 3339 activated_at `{}`",
                self.activated_at
            ));
        }
        if self.canary_pct > 100 {
            errs.push(format!("canary_pct {} exceeds 100", self.canary_pct));
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// Content-addressed artifact digests pinned inside an immutable `gen-NNNN.json` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationArtifacts {
    pub alex_bin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataguard_bin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_bin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simworld_bin: Option<String>,
    /// Optional NVFP4 specialist expert cartridge (`sha256:...` or explicit `null`).
    pub expert_cartridge: Option<String>,
    /// Optional Qwen4 Host-RAM N-Gram PLE sparse patch (`sha256:...` or explicit `null`).
    pub ple_ngram_patch: Option<String>,
    /// Named System-1 model weights (`alias -> sha256:...`).
    #[serde(default)]
    pub system1_models: BTreeMap<String, String>,
}

impl GenerationArtifacts {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if !is_valid_sha256_ref(&self.alex_bin) {
            errs.push(format!("invalid artifacts.alex_bin `{}`", self.alex_bin));
        }
        for (name, val) in [
            ("dataguard_bin", self.dataguard_bin.as_deref()),
            ("workflow_bin", self.workflow_bin.as_deref()),
            ("simworld_bin", self.simworld_bin.as_deref()),
            ("expert_cartridge", self.expert_cartridge.as_deref()),
            ("ple_ngram_patch", self.ple_ngram_patch.as_deref()),
        ] {
            if let Some(s) = val
                && !is_valid_sha256_ref(s)
            {
                errs.push(format!("invalid artifacts.{name} `{s}`"));
            }
        }
        for (alias, digest) in &self.system1_models {
            if alias.trim().is_empty() {
                errs.push("artifacts.system1_models contains empty alias".into());
            }
            if !is_valid_sha256_ref(digest) {
                errs.push(format!(
                    "invalid artifacts.system1_models[{alias}] `{digest}`"
                ));
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// Optimization direction for a business funnel metric in [`BusinessMetricsRatchet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricDirection {
    /// Higher candidate values are better (e.g. conversion rate, quote rate, compliance rate).
    #[default]
    HigherIsBetter,
    /// Lower candidate values are better (e.g. p95 latency, drop-off rate).
    LowerIsBetter,
}

/// One locked-holdout funnel metric comparison (`baseline` active gen vs `candidate` gen).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FunnelMetricDelta {
    pub baseline: f64,
    pub candidate: f64,
    #[serde(default)]
    pub direction: MetricDirection,
    /// Maximum allowed regression before failing the ratchet (default `0.0`: strict non-regression).
    #[serde(default)]
    pub max_regression: f64,
}

impl FunnelMetricDelta {
    /// Signed improvement (`>= 0.0` means candidate held or beat baseline).
    pub fn improvement(&self) -> f64 {
        match self.direction {
            MetricDirection::HigherIsBetter => self.candidate - self.baseline,
            MetricDirection::LowerIsBetter => self.baseline - self.candidate,
        }
    }

    /// True when the candidate regressed strictly beyond `max_regression` (with operand-scaled
    /// IEEE-754 roundoff tolerance for positive tolerances at exact decimal boundaries like
    /// `0.410 - 0.435` vs `0.025`).
    pub fn regressed(&self) -> bool {
        if self.max_regression == 0.0 {
            return self.improvement() < 0.0;
        }
        let scale = self
            .baseline
            .abs()
            .max(self.candidate.abs())
            .max(self.max_regression.abs());
        let eps = 64.0 * f64::EPSILON * scale;
        self.improvement() + self.max_regression < -eps
    }
}

/// Hard "improve every day" business-funnel non-regression ratchet embedded in [`ShadowProof`].
///
/// When present, `alex-simworld evolution promote` refuses promotion if `no_sell_regression` is
/// false, `conversion_delta_pp < 0.0`, or any metric in `funnel_metrics` regressed beyond its
/// `max_regression` tolerance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BusinessMetricsRatchet {
    /// Net conversion delta vs active parent generation on locked holdout (percentage points).
    pub conversion_delta_pp: f64,
    /// Hard boolean gate: true iff zero business funnel metrics regressed past tolerance.
    pub no_sell_regression: bool,
    /// Named funnel metrics (e.g. `conversion_rate`, `quote_rate`, `closing_step_rate`,
    /// `reactivation_rate`, `p95_latency_ms`, `compliance_rate`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub funnel_metrics: BTreeMap<String, FunnelMetricDelta>,
    /// Optional SHA-256 (`sha256:<64-lower-hex>`) of the locked-holdout business bench receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bench_receipt_sha256: Option<String>,
}

impl BusinessMetricsRatchet {
    /// Structural & anti-sandbagging validation (rejects non-finite values, negative tolerances,
    /// invalid SHA-256 refs, and dishonest `no_sell_regression: true` claims when metrics regressed).
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if !self.conversion_delta_pp.is_finite() {
            errs.push("shadow_proof.business_metrics.conversion_delta_pp must be finite".into());
        }
        if let Some(ref s) = self.bench_receipt_sha256
            && !is_valid_sha256_ref(s)
        {
            errs.push(format!(
                "invalid shadow_proof.business_metrics.bench_receipt_sha256 `{s}`"
            ));
        }
        let mut regressed_metrics = Vec::new();
        for (name, m) in &self.funnel_metrics {
            if name.trim().is_empty() {
                errs.push("shadow_proof.business_metrics.funnel_metrics contains empty key".into());
            }
            if !m.baseline.is_finite() {
                errs.push(format!(
                    "shadow_proof.business_metrics.funnel_metrics[{name}].baseline must be finite"
                ));
            }
            if !m.candidate.is_finite() {
                errs.push(format!(
                    "shadow_proof.business_metrics.funnel_metrics[{name}].candidate must be finite"
                ));
            }
            if !m.max_regression.is_finite() || m.max_regression < 0.0 {
                errs.push(format!(
                    "shadow_proof.business_metrics.funnel_metrics[{name}].max_regression must be finite and >= 0.0"
                ));
            }
            if m.baseline.is_finite()
                && m.candidate.is_finite()
                && m.max_regression.is_finite()
                && m.max_regression >= 0.0
                && m.regressed()
            {
                regressed_metrics.push(format!(
                    "{name} (baseline={}, candidate={}, improvement={:+.4}, max_regression={})",
                    m.baseline,
                    m.candidate,
                    m.improvement(),
                    m.max_regression
                ));
            }
        }
        if self.no_sell_regression {
            if self.conversion_delta_pp.is_finite() && self.conversion_delta_pp < 0.0 {
                errs.push(format!(
                    "inconsistent business_metrics: no_sell_regression=true but conversion_delta_pp={} < 0.0",
                    self.conversion_delta_pp
                ));
            }
            if !regressed_metrics.is_empty() {
                errs.push(format!(
                    "inconsistent business_metrics: no_sell_regression=true despite regressed funnel metric(s): {}",
                    regressed_metrics.join(", ")
                ));
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    /// Enforce the hard "never sell less" promotion ratchet on locked holdout.
    pub fn check_non_regression(&self) -> Result<(), Vec<String>> {
        let mut errs = match self.validate() {
            Ok(()) => Vec::new(),
            Err(e) => e,
        };
        if !self.no_sell_regression {
            errs.push("business_metrics.no_sell_regression is false".into());
        }
        if self.conversion_delta_pp.is_finite() && self.conversion_delta_pp < 0.0 {
            errs.push(format!(
                "business_metrics.conversion_delta_pp={} < 0.0 (conversion regression)",
                self.conversion_delta_pp
            ));
        }
        for (name, m) in &self.funnel_metrics {
            if m.baseline.is_finite()
                && m.candidate.is_finite()
                && m.max_regression.is_finite()
                && m.max_regression >= 0.0
                && m.regressed()
            {
                errs.push(format!(
                    "funnel metric `{name}` regressed: baseline={}, candidate={}, improvement={:+.4} < -{}",
                    m.baseline,
                    m.candidate,
                    m.improvement(),
                    m.max_regression
                ));
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// Offline `simworld` shadow-evaluation summary embedded in `gen-NNNN.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowProof {
    pub simworld_pass: bool,
    pub promotion_split_delta: f64,
    pub compliance_regressions: u32,
    pub anchor_canary_drop_pp: f64,
    pub kv_hit_rate: f64,
    /// Optional business-funnel non-regression ratchet (`#[serde(default)]` for backwards compatibility).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_metrics: Option<BusinessMetricsRatchet>,
}

impl ShadowProof {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if !self.promotion_split_delta.is_finite() {
            errs.push("shadow_proof.promotion_split_delta must be finite".into());
        }
        if !self.anchor_canary_drop_pp.is_finite() {
            errs.push("shadow_proof.anchor_canary_drop_pp must be finite".into());
        }
        if !(0.0..=1.0).contains(&self.kv_hit_rate) {
            errs.push(format!(
                "shadow_proof.kv_hit_rate {} out of [0.0, 1.0]",
                self.kv_hit_rate
            ));
        }
        if let Some(ref bm) = self.business_metrics
            && let Err(mut bm_errs) = bm.validate()
        {
            errs.append(&mut bm_errs);
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// 3) `/data/state/evolution/gen-NNNN.json` (`alex.evolution.gen.v1`, immutable bundle).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvolutionGeneration {
    pub schema: String,
    pub gen_id: String,
    pub parent_gen_id: Option<String>,
    pub created_at: String,
    pub repo_commit: String,
    pub artifacts: GenerationArtifacts,
    pub shadow_proof: ShadowProof,
}

impl EvolutionGeneration {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.schema != EVOLUTION_GEN_SCHEMA_V1 {
            errs.push(format!(
                "invalid generation schema `{}` (expected `{EVOLUTION_GEN_SCHEMA_V1}`)",
                self.schema
            ));
        }
        if !is_valid_gen_id(&self.gen_id) {
            errs.push(format!("invalid gen_id `{}`", self.gen_id));
        }
        if let Some(parent) = &self.parent_gen_id
            && !is_valid_gen_id(parent)
        {
            errs.push(format!("invalid parent_gen_id `{parent}`"));
        }
        if !is_valid_rfc3339_basic(&self.created_at) {
            errs.push(format!(
                "invalid RFC 3339 created_at `{}`",
                self.created_at
            ));
        }
        if self.repo_commit.trim().is_empty() {
            errs.push("repo_commit must not be empty".into());
        }
        if let Err(mut a_errs) = self.artifacts.validate() {
            errs.append(&mut a_errs);
        }
        if let Err(mut p_errs) = self.shadow_proof.validate() {
            errs.append(&mut p_errs);
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// 4) `/data/state/evolution/transition.json` (`alex.evolution.transition.v1`, crash-recovery journal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvolutionTransition {
    pub schema: String,
    /// Unique identifier for this transition attempt (UUID).
    pub transition_id: String,
    pub state: TransitionState,
    pub from_gen: String,
    pub to_gen: String,
    pub started_at: String,
    /// Lease TTL (RFC 3339): ensures a dead process leaving `promoting` never suppresses crash alerts.
    pub expires_at: String,
    /// Authority initiating the transition (governs `bench_receipt_sha256` nullability).
    #[serde(default)]
    pub promoted_by: PromotedBy,
    /// `None` allowed ONLY for `PromotedBy::Operator`; REQUIRED for `Tier0Auto` / `Tier1Approved`.
    pub bench_receipt_sha256: Option<String>,
    pub failure_code: FailureTaxonomyCode,
}

impl EvolutionTransition {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.schema != EVOLUTION_TRANSITION_SCHEMA_V1 {
            errs.push(format!(
                "invalid transition schema `{}` (expected `{EVOLUTION_TRANSITION_SCHEMA_V1}`)",
                self.schema
            ));
        }
        if self.transition_id.trim().is_empty() {
            errs.push("transition_id must not be empty".into());
        }
        if !is_valid_gen_id(&self.from_gen) {
            errs.push(format!("invalid from_gen `{}`", self.from_gen));
        }
        if !is_valid_gen_id(&self.to_gen) {
            errs.push(format!("invalid to_gen `{}`", self.to_gen));
        }
        if !is_valid_rfc3339_basic(&self.started_at) {
            errs.push(format!(
                "invalid RFC 3339 started_at `{}`",
                self.started_at
            ));
        }
        if !is_valid_rfc3339_basic(&self.expires_at) {
            errs.push(format!(
                "invalid RFC 3339 expires_at `{}`",
                self.expires_at
            ));
        }
        match (&self.promoted_by, &self.bench_receipt_sha256) {
            (PromotedBy::Operator, None) => {}
            (_, Some(digest)) => {
                if !is_valid_sha256_ref(digest) {
                    errs.push(format!("invalid bench_receipt_sha256 `{digest}`"));
                }
            }
            (PromotedBy::Tier0Auto | PromotedBy::Tier1Approved, None) => {
                errs.push(
                    "bench_receipt_sha256 is required for tier0_auto and tier1_approved transitions"
                        .into(),
                );
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// Redacted error entry inside `alex.doctor.bundle.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorErrorEntry {
    pub ts: String,
    pub subsystem: DoctorSubsystem,
    pub code: String,
    pub count: u64,
}

/// Host/container resource snapshot inside `alex.doctor.bundle.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceSnapshot {
    pub rss_mb: u64,
    pub disk_free_gb: f64,
    /// Free ext4/filesystem inode percentage `[0.0, 100.0]` (catches inode exhaustion early).
    pub inodes_free_pct: f64,
}

/// 5) Dual Doctor bundle (`/data/state/doctor/last-state.json` & `GET /_alex/doctor/bundle`,
///    `alex.doctor.bundle.v1`, strictly `<= 256 KiB`, `redacted == true`, zero PII/secrets).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoctorBundle {
    pub schema: String,
    pub gen_id: String,
    pub ts: String,
    /// `"none"` when healthy (shared taxonomy matching `transition.failure_code`).
    pub failure_taxonomy_code: FailureTaxonomyCode,
    /// Must always be `true` (guarantees bundle passed redaction before persistence/egress).
    pub redacted: bool,
    /// Append-only `/data/state/` journal size in bytes (health signal without reading payloads).
    pub journal_bytes: u64,
    /// Last committed sequence number in `/data/state/` journal.
    pub journal_last_seq: u64,
    pub healthz: Option<HealthzReport>,
    pub transition: Option<EvolutionTransition>,
    #[serde(default)]
    pub last_errors: Vec<DoctorErrorEntry>,
    pub resource_snapshot: ResourceSnapshot,
}

impl DoctorBundle {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.schema != DOCTOR_BUNDLE_SCHEMA_V1 {
            errs.push(format!(
                "invalid doctor bundle schema `{}` (expected `{DOCTOR_BUNDLE_SCHEMA_V1}`)",
                self.schema
            ));
        }
        if !is_valid_gen_id(&self.gen_id) {
            errs.push(format!("invalid gen_id `{}`", self.gen_id));
        }
        if !is_valid_rfc3339_basic(&self.ts) {
            errs.push(format!("invalid RFC 3339 ts `{}`", self.ts));
        }
        if !self.redacted {
            errs.push("doctor bundle must have redacted=true".into());
        }
        if !(0.0..=100.0).contains(&self.resource_snapshot.inodes_free_pct) {
            errs.push(format!(
                "resource_snapshot.inodes_free_pct {} out of [0.0, 100.0]",
                self.resource_snapshot.inodes_free_pct
            ));
        }
        if self.resource_snapshot.disk_free_gb < 0.0
            || !self.resource_snapshot.disk_free_gb.is_finite()
        {
            errs.push(format!(
                "invalid resource_snapshot.disk_free_gb {}",
                self.resource_snapshot.disk_free_gb
            ));
        }
        if let Some(hz) = &self.healthz
            && let Err(mut hz_errs) = hz.validate()
        {
            errs.append(&mut hz_errs);
        }
        if let Some(tr) = &self.transition
            && let Err(mut tr_errs) = tr.validate()
        {
            errs.append(&mut tr_errs);
        }
        match serde_json::to_vec(self) {
            Ok(bytes) if bytes.len() > MAX_DOCTOR_BUNDLE_BYTES => {
                errs.push(format!(
                    "doctor bundle serialized size {} exceeds limit {} bytes",
                    bytes.len(),
                    MAX_DOCTOR_BUNDLE_BYTES
                ));
            }
            Err(e) => errs.push(format!("failed serializing doctor bundle: {e}")),
            Ok(_) => {}
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// Verify that a post-swap `/_alex/healthz` probe came from a fresh process incarnation
/// serving the exact expected `active.json` generation and manifest digest.
pub fn verify_healthz_post_swap(
    pre_swap_boot_id: Option<&str>,
    post_swap: &HealthzReport,
    active: &EvolutionActive,
) -> Result<(), String> {
    if let Err(errs) = post_swap.validate() {
        return Err(format!("invalid post-swap healthz: {}", errs.join("; ")));
    }
    if post_swap.status != HealthStatus::Ok {
        return Err(format!(
            "post-swap healthz status is {:?} (expected ok)",
            post_swap.status
        ));
    }
    if post_swap.gen_id != active.gen_id {
        return Err(format!(
            "post-swap gen_id `{}` != active `{}`",
            post_swap.gen_id, active.gen_id
        ));
    }
    if post_swap.gen_sha256 != active.gen_sha256 {
        return Err(format!(
            "post-swap gen_sha256 `{}` != active `{}`",
            post_swap.gen_sha256, active.gen_sha256
        ));
    }
    if let Some(prev_boot) = pre_swap_boot_id
        && post_swap.boot_id == prev_boot
    {
        return Err(format!(
            "stale pre-swap process detected: boot_id `{prev_boot}` unchanged"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sha(hex_char: char) -> String {
        format!("sha256:{}", std::iter::repeat_n(hex_char, 64).collect::<String>())
    }

    fn sample_healthz() -> HealthzReport {
        HealthzReport {
            schema: HEALTHZ_SCHEMA_V1.into(),
            status: HealthStatus::Ok,
            gen_id: "gen-0001".into(),
            gen_sha256: sample_sha('a'),
            boot_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            repo_commit: "550ab31".into(),
            binary_sha256: sample_sha('b'),
            kv_hit_rate: 0.992,
            kv_hit_rate_measured: Some(true),
            system1_p95_ms: 42.5,
            compliance_block_rate: 0.008,
            uptime_s: 120,
            ts: "2026-12-08T08:00:00Z".into(),
        }
    }

    fn sample_active() -> EvolutionActive {
        EvolutionActive {
            schema: EVOLUTION_ACTIVE_SCHEMA_V1.into(),
            gen_id: "gen-0001".into(),
            gen_sha256: sample_sha('a'),
            prev_gen_id: Some("gen-0000".into()),
            activated_at: "2026-12-08T08:00:00Z".into(),
            promoted_by: PromotedBy::Operator,
            canary_pct: 100,
        }
    }

    fn sample_transition(promoted_by: PromotedBy, receipt: Option<String>) -> EvolutionTransition {
        EvolutionTransition {
            schema: EVOLUTION_TRANSITION_SCHEMA_V1.into(),
            transition_id: "6ba7b810-9dad-11d1-80b4-00c04fd430c8".into(),
            state: TransitionState::Promoting,
            from_gen: "gen-0000".into(),
            to_gen: "gen-0001".into(),
            started_at: "2026-12-08T08:00:00Z".into(),
            expires_at: "2026-12-08T08:05:00Z".into(),
            promoted_by,
            bench_receipt_sha256: receipt,
            failure_code: FailureTaxonomyCode::None,
        }
    }

    #[test]
    fn frozen_v1_contracts_roundtrip_and_validate() {
        let hz = sample_healthz();
        hz.validate().unwrap();
        let hz_json = serde_json::to_string(&hz).unwrap();
        assert!(hz_json.contains("\"schema\":\"alex.healthz.v1\""));
        assert!(hz_json.contains("\"gen_sha256\""));
        assert!(hz_json.contains("\"boot_id\""));
        assert_eq!(serde_json::from_str::<HealthzReport>(&hz_json).unwrap(), hz);

        let active = sample_active();
        active.validate().unwrap();
        let active_json = serde_json::to_string(&active).unwrap();
        assert!(active_json.contains("\"schema\":\"alex.evolution.active.v1\""));
        assert!(active_json.contains("\"gen_sha256\""));
        assert_eq!(
            serde_json::from_str::<EvolutionActive>(&active_json).unwrap(),
            active
        );

        let gen_bundle = EvolutionGeneration {
            schema: EVOLUTION_GEN_SCHEMA_V1.into(),
            gen_id: "gen-0001".into(),
            parent_gen_id: Some("gen-0000".into()),
            created_at: "2026-12-08T08:00:00Z".into(),
            repo_commit: "550ab31".into(),
            artifacts: GenerationArtifacts {
                alex_bin: sample_sha('1'),
                dataguard_bin: Some(sample_sha('2')),
                workflow_bin: Some(sample_sha('3')),
                simworld_bin: Some(sample_sha('4')),
                expert_cartridge: None,
                ple_ngram_patch: None,
                system1_models: BTreeMap::from([("guard".into(), sample_sha('5'))]),
            },
            shadow_proof: ShadowProof {
                simworld_pass: true,
                promotion_split_delta: 0.04,
                compliance_regressions: 0,
                anchor_canary_drop_pp: 0.0,
                kv_hit_rate: 0.993,
                business_metrics: None,
            },
        };
        gen_bundle.validate().unwrap();
        let gen_json = serde_json::to_string(&gen_bundle).unwrap();
        assert!(gen_json.contains("\"expert_cartridge\":null"));
        assert!(gen_json.contains("\"ple_ngram_patch\":null"));
        assert_eq!(
            serde_json::from_str::<EvolutionGeneration>(&gen_json).unwrap(),
            gen_bundle
        );

        let tr_op = sample_transition(PromotedBy::Operator, None);
        tr_op.validate().unwrap();

        let tr_auto_missing = sample_transition(PromotedBy::Tier0Auto, None);
        assert!(tr_auto_missing.validate().is_err());

        let tr_auto_ok = sample_transition(PromotedBy::Tier1Approved, Some(sample_sha('c')));
        tr_auto_ok.validate().unwrap();

        let bundle = DoctorBundle {
            schema: DOCTOR_BUNDLE_SCHEMA_V1.into(),
            gen_id: "gen-0001".into(),
            ts: "2026-12-08T08:01:00Z".into(),
            failure_taxonomy_code: FailureTaxonomyCode::None,
            redacted: true,
            journal_bytes: 8192,
            journal_last_seq: 19,
            healthz: Some(hz),
            transition: Some(tr_op),
            last_errors: vec![DoctorErrorEntry {
                ts: "2026-12-08T07:59:00Z".into(),
                subsystem: DoctorSubsystem::Plugin,
                code: "timeout".into(),
                count: 1,
            }],
            resource_snapshot: ResourceSnapshot {
                rss_mb: 42,
                disk_free_gb: 64.5,
                inodes_free_pct: 98.1,
            },
        };
        bundle.validate().unwrap();
        let b_json = serde_json::to_string(&bundle).unwrap();
        assert!(b_json.contains("\"failure_taxonomy_code\":\"none\""));
        assert!(b_json.contains("\"inodes_free_pct\":98.1"));
        assert!(b_json.contains("\"journal_bytes\":8192"));
        assert!(b_json.contains("\"journal_last_seq\":19"));
        assert!(b_json.contains("\"redacted\":true"));
    }

    #[test]
    fn post_swap_healthz_rejects_stale_boot_id_and_sha_mismatch() {
        let hz = sample_healthz();
        let active = sample_active();
        assert!(verify_healthz_post_swap(Some("old-boot-uuid"), &hz, &active).is_ok());
        assert!(verify_healthz_post_swap(Some(&hz.boot_id), &hz, &active).is_err());

        let mut bad_active = active;
        bad_active.gen_sha256 = sample_sha('f');
        assert!(verify_healthz_post_swap(Some("old-boot-uuid"), &hz, &bad_active).is_err());
    }

    #[test]
    fn doctor_bundle_rejects_unredacted_or_oversized() {
        let mut bundle = DoctorBundle {
            schema: DOCTOR_BUNDLE_SCHEMA_V1.into(),
            gen_id: "gen-0001".into(),
            ts: "2026-12-08T08:01:00Z".into(),
            failure_taxonomy_code: FailureTaxonomyCode::None,
            redacted: false,
            journal_bytes: 0,
            journal_last_seq: 0,
            healthz: None,
            transition: None,
            last_errors: vec![],
            resource_snapshot: ResourceSnapshot {
                rss_mb: 10,
                disk_free_gb: 10.0,
                inodes_free_pct: 90.0,
            },
        };
        assert!(bundle.validate().is_err());

        bundle.redacted = true;
        bundle.last_errors.push(DoctorErrorEntry {
            ts: "2026-12-08T08:01:00Z".into(),
            subsystem: DoctorSubsystem::Llm,
            code: "x".repeat(MAX_DOCTOR_BUNDLE_BYTES + 1024),
            count: 1,
        });
        assert!(bundle.validate().is_err());
    }

    #[test]
    fn business_metrics_ratchet_enforces_non_regression_and_anti_sandbagging() {
        // Legacy ShadowProof JSON without `business_metrics` still deserializes cleanly.
        let legacy = r#"{"simworld_pass":true,"promotion_split_delta":0.02,"compliance_regressions":0,"anchor_canary_drop_pp":0.0,"kv_hit_rate":0.99}"#;
        let parsed: ShadowProof = serde_json::from_str(legacy).unwrap();
        assert!(parsed.business_metrics.is_none());
        parsed.validate().unwrap();

        // Passing ratchet (conversion up +2.4pp, latency down 230ms, compliance flat 1.0).
        let mut metrics = BTreeMap::new();
        metrics.insert(
            "conversion_rate".into(),
            FunnelMetricDelta {
                baseline: 0.142,
                candidate: 0.166,
                direction: MetricDirection::HigherIsBetter,
                max_regression: 0.0,
            },
        );
        metrics.insert(
            "p95_latency_ms".into(),
            FunnelMetricDelta {
                baseline: 1600.0,
                candidate: 1370.0,
                direction: MetricDirection::LowerIsBetter,
                max_regression: 50.0,
            },
        );
        metrics.insert(
            "compliance_rate".into(),
            FunnelMetricDelta {
                baseline: 1.0,
                candidate: 1.0,
                direction: MetricDirection::HigherIsBetter,
                max_regression: 0.0,
            },
        );
        let good = BusinessMetricsRatchet {
            conversion_delta_pp: 2.4,
            no_sell_regression: true,
            funnel_metrics: metrics.clone(),
            bench_receipt_sha256: Some(sample_sha('a')),
        };
        good.validate().unwrap();
        good.check_non_regression().unwrap();

        // Anti-sandbagging: claiming no_sell_regression=true while conversion_delta_pp < 0 fails validate()!
        let mut dishonest = good.clone();
        dishonest.conversion_delta_pp = -0.3;
        assert!(dishonest.validate().is_err());
        assert!(dishonest.check_non_regression().is_err());

        // Honest regression (no_sell_regression=false) validates structurally (can be recorded),
        // yet MUST fail check_non_regression() so promotion blocks!
        dishonest.no_sell_regression = false;
        dishonest.validate().unwrap();
        assert!(dishonest.check_non_regression().is_err());

        // Latency spike beyond max_regression (1600 -> 1700, max_regression=50) blocks promotion!
        let mut latency_regressed = good.clone();
        latency_regressed
            .funnel_metrics
            .get_mut("p95_latency_ms")
            .unwrap()
            .candidate = 1700.0;
        assert!(latency_regressed.validate().is_err()); // dishonest no_sell_regression=true
        latency_regressed.no_sell_regression = false;
        latency_regressed.validate().unwrap();
        assert!(latency_regressed.check_non_regression().is_err());

        // Within tolerance (1600 -> 1630, max_regression=50) still passes!
        let mut within_tol = good;
        within_tol
            .funnel_metrics
            .get_mut("p95_latency_ms")
            .unwrap()
            .candidate = 1630.0;
        within_tol.validate().unwrap();
        within_tol.check_non_regression().unwrap();

        // Exact decimal tolerance boundary (0.435 -> 0.410, max_regression=0.025) must not
        // spuriously fail due to IEEE-754 roundoff (-0.025000000000000022).
        let exact_boundary = BusinessMetricsRatchet {
            conversion_delta_pp: 0.0,
            no_sell_regression: true,
            funnel_metrics: BTreeMap::from([(
                "quote_rate".into(),
                FunnelMetricDelta {
                    baseline: 0.435,
                    candidate: 0.410,
                    direction: MetricDirection::HigherIsBetter,
                    max_regression: 0.025,
                },
            )]),
            bench_receipt_sha256: None,
        };
        exact_boundary.validate().unwrap();
        exact_boundary.check_non_regression().unwrap();

        // Tiny operand scale (1e-15 -> 0 with tolerance 1e-17): decline is 100x tolerance and
        // MUST still be rejected (no `.max(1.0)` floor masking small-scale regressions!).
        let mut tiny_regressed = BusinessMetricsRatchet {
            conversion_delta_pp: 0.0,
            no_sell_regression: true,
            funnel_metrics: BTreeMap::from([(
                "tiny_rate".into(),
                FunnelMetricDelta {
                    baseline: 1e-15,
                    candidate: 0.0,
                    direction: MetricDirection::HigherIsBetter,
                    max_regression: 1e-17,
                },
            )]),
            bench_receipt_sha256: None,
        };
        assert!(tiny_regressed.validate().is_err());
        assert!(tiny_regressed.check_non_regression().is_err());
        tiny_regressed.no_sell_regression = false;
        tiny_regressed.validate().unwrap();
        assert!(tiny_regressed.check_non_regression().is_err());
    }
}
