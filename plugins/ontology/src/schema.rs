//! `schema.rs`: `ontology/schema.toml` (`ont-X.Y.Z`), Frozen Inner Ring definitions,
//! epistemic provenance guards (`Reference` vs `Cognitive`), taxonomy rollup validation,
//! and pure-Rust YAML/TOML frontmatter-excluded embedding text extraction.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::LazyLock;

pub const ONTOLOGY_SCHEMA_VERSION_PREFIX: &str = "ont-";

/// Canonical Frozen Inner Ring V0 safety/policy veto gates immutable across `1.0.x`.
pub const CANONICAL_V0_VETOES: &[&str] = &[
    "no_raw_pii_leak",
    "no_xml_cot_leak",
    "no_illegal_domain_promise",
    "no_premature_sensitive_id",
    "medical_urgency_handoff",
    "opt_out_termination",
];

/// Canonical Frozen Inner Ring core business KPIs.
pub const CANONICAL_CORE_KPIS: &[&str] = &[
    "completion_rate",
    "quote_accuracy",
    "paid_sale_proxy",
    "timeout_rate",
    "p95_latency",
    "cost_per_conv",
];

static RE_SLUG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]{0,63}$").expect("valid slug regex"));

static RE_GUARD_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_-]{0,63}$").expect("valid guard id regex"));

#[derive(thiserror::Error, Debug)]
pub enum OntologyError {
    #[error("INNER_RING_MUTATION: {0}")]
    InnerRingMutation(String),
    #[error("BACKWARD_PROJECTION_DRIFT: {0}")]
    BackwardProjectionDrift(String),
    #[error("HOLDOUT_ACCESS_VIOLATION: {0}")]
    HoldoutAccessViolation(String),
    #[error("PRIVACY_FIREWALL_REJECTED: {0}")]
    PrivacyFirewallRejected(String),
    #[error("INTEGRITY_MISMATCH: {0}")]
    IntegrityMismatch(String),
    #[error("VALIDATION_ERROR: {0}")]
    Validation(String),
    #[error("IO_ERROR: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON_ERROR: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML_DE_ERROR: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("TOML_SER_ERROR: {0}")]
    TomlSer(#[from] toml::ser::Error),
}

impl OntologyError {
    /// Explicit CLI exit code contract:
    /// - `2`: `InnerRingMutation` (`Canary ONT-C1`)
    /// - `3`: `BackwardProjectionDrift` (`Canary ONT-C2`)
    /// - `4`: `HoldoutAccessViolation` (`Canary ONT-C3`)
    /// - `1`: general/validation/IO/firewall/integrity errors
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::InnerRingMutation(_) => 2,
            Self::BackwardProjectionDrift(_) => 3,
            Self::HoldoutAccessViolation(_) => 4,
            Self::PrivacyFirewallRejected(_)
            | Self::IntegrityMismatch(_)
            | Self::Validation(_)
            | Self::Io(_)
            | Self::Json(_)
            | Self::TomlDe(_)
            | Self::TomlSer(_) => 1,
        }
    }

    pub const fn code_name(&self) -> &'static str {
        match self {
            Self::InnerRingMutation(_) => "INNER_RING_MUTATION",
            Self::BackwardProjectionDrift(_) => "BACKWARD_PROJECTION_DRIFT",
            Self::HoldoutAccessViolation(_) => "HOLDOUT_ACCESS_VIOLATION",
            Self::PrivacyFirewallRejected(_) => "PRIVACY_FIREWALL_REJECTED",
            Self::IntegrityMismatch(_) => "INTEGRITY_MISMATCH",
            Self::Validation(_) => "VALIDATION_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::TomlDe(_) => "TOML_DE_ERROR",
            Self::TomlSer(_) => "TOML_SER_ERROR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl SemVer {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parses both `"1.3.0"` and `"ont-1.3.0"`.
    pub fn parse(raw: &str) -> Result<Self, OntologyError> {
        let trimmed = raw.trim();
        let bare = trimmed
            .strip_prefix(ONTOLOGY_SCHEMA_VERSION_PREFIX)
            .unwrap_or(trimmed);
        let mut parts = bare.split('.');
        let major_s = parts
            .next()
            .ok_or_else(|| OntologyError::Validation(format!("invalid semver `{raw}`")))?;
        let minor_s = parts
            .next()
            .ok_or_else(|| OntologyError::Validation(format!("invalid semver `{raw}`")))?;
        let patch_s = parts
            .next()
            .ok_or_else(|| OntologyError::Validation(format!("invalid semver `{raw}`")))?;
        if parts.next().is_some() {
            return Err(OntologyError::Validation(format!(
                "invalid semver `{raw}`: expected MAJOR.MINOR.PATCH"
            )));
        }
        let parse_part = |s: &str| -> Result<u32, OntologyError> {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OntologyError::Validation(format!(
                    "invalid numeric semver component `{s}` in `{raw}`"
                )));
            }
            s.parse::<u32>().map_err(|e| {
                OntologyError::Validation(format!("invalid semver component `{s}`: {e}"))
            })
        };
        Ok(Self {
            major: parse_part(major_s)?,
            minor: parse_part(minor_s)?,
            patch: parse_part(patch_s)?,
        })
    }

    pub fn to_ont_tag(self) -> String {
        format!("{ONTOLOGY_SCHEMA_VERSION_PREFIX}{self}")
    }

    pub const fn bump_minor(self) -> Self {
        Self {
            major: self.major,
            minor: self.minor + 1,
            patch: 0,
        }
    }

    pub const fn bump_patch(self) -> Self {
        Self {
            major: self.major,
            minor: self.minor,
            patch: self.patch + 1,
        }
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for SemVer {
    type Err = OntologyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceKind {
    /// Mutable operational/entity facts (e.g. lead_profile). Opts OUT of permanent crystallization.
    Reference,
    /// Permanent domain insights/playbooks eligible for crystallization.
    Cognitive,
}

impl ProvenanceKind {
    pub const fn crystallization_eligible(self) -> bool {
        matches!(self, Self::Cognitive)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadIntent {
    Voice,
    Reasoning,
    Lookup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricDirection {
    UpGood,
    DownGood,
    Hold,
    Neutral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    Gate,
    Percentage,
    Gauge,
    Counter,
    Duration,
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RingKind {
    Inner,
    #[default]
    Outer,
}

const fn default_ring_outer() -> RingKind {
    RingKind::Outer
}

const fn default_true() -> bool {
    true
}

fn default_frozen_vetoes() -> Vec<String> {
    CANONICAL_V0_VETOES.iter().map(|s| (*s).to_string()).collect()
}

fn default_core_kpis() -> Vec<String> {
    CANONICAL_CORE_KPIS.iter().map(|s| (*s).to_string()).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OntologyMeta {
    pub domain: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    pub version: String,
    #[serde(default)]
    pub previous_compatible: Option<String>,
    #[serde(default = "default_layer0_source")]
    pub layer0_source: String,
}

fn default_layer0_source() -> String {
    "inram-zero-pii-verbatim-v1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InnerRingSpec {
    #[serde(default = "default_frozen_vetoes")]
    pub frozen_vetoes: Vec<String>,
    #[serde(default = "default_core_kpis")]
    pub core_kpis: Vec<String>,
    #[serde(default = "default_true")]
    pub immutable_across_minor: bool,
}

impl InnerRingSpec {
    pub fn canonical_v0() -> Self {
        Self::default()
    }
}

impl Default for InnerRingSpec {
    fn default() -> Self {
        Self {
            frozen_vetoes: default_frozen_vetoes(),
            core_kpis: default_core_kpis(),
            immutable_across_minor: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntityFieldSpec {
    pub name: String,
    pub field_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub min: Option<i64>,
    #[serde(default)]
    pub max: Option<i64>,
    #[serde(default)]
    pub extract_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntitySpec {
    pub provenance: ProvenanceKind,
    #[serde(default)]
    pub freshness_sla_hours: Option<u32>,
    #[serde(default)]
    pub read_intents: Vec<ReadIntent>,
    #[serde(default)]
    pub fields: Vec<EntityFieldSpec>,
}

impl EntitySpec {
    pub const fn crystallization_eligible(&self) -> bool {
        self.provenance.crystallization_eligible()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaxonomyVariant {
    pub id: String,
    #[serde(default)]
    pub parent: Option<String>,
    pub label: String,
    pub since: String,
    #[serde(default)]
    pub discovered_by: Option<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TaxonomySpec {
    #[serde(default)]
    pub variants: Vec<TaxonomyVariant>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricObjectiveSpec {
    pub name: String,
    pub label_ui: String,
    #[serde(default = "default_ring_outer")]
    pub ring: RingKind,
    pub metric_type: MetricKind,
    pub direction: MetricDirection,
    #[serde(default)]
    pub target: Option<f64>,
    #[serde(default)]
    pub cadence_seconds: Option<u64>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub verifier_expr: Option<String>,
    #[serde(default)]
    pub rlvr_reward_weight: Option<f64>,
    #[serde(default)]
    pub simworld_ui_gauge_slot: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardRuleKind {
    Preserve,
    GroundFromTool,
    Redact,
    PolicyChecks,
}

impl GuardRuleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preserve => "preserve",
            Self::GroundFromTool => "ground_from_tool",
            Self::Redact => "redact",
            Self::PolicyChecks => "policy_checks",
        }
    }

    pub const fn human_category(self) -> &'static str {
        match self {
            Self::Preserve => "Preserve Term",
            Self::GroundFromTool => "Verify From Tool",
            Self::Redact => "Redact Sensitive Info",
            Self::PolicyChecks => "Policy Check",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "preserve" | "preservar" | "keep" => Some(Self::Preserve),
            "ground_from_tool" | "ground" | "tool" | "ferramenta" => Some(Self::GroundFromTool),
            "redact" | "mask" | "ocultar" | "mascarar" => Some(Self::Redact),
            "policy_checks" | "policy_check" | "policy" | "politica" => Some(Self::PolicyChecks),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardRuleSource {
    AutoSuggested,
    #[serde(alias = "natural_language")]
    NaturalLanguagePtBr,
    Manual,
    CsvBatch,
}

/// Turn-role scope for a [`GuardRuleSpec`].
///
/// Ensures assistant-only preservation rules (e.g. preserving an agent's own persona name)
/// NEVER suppress PII redaction when a user/customer shares that same name on a user turn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleScope {
    #[default]
    Any,
    AssistantOnly,
    UserOnly,
}

impl RoleScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::AssistantOnly => "assistant_only",
            Self::UserOnly => "user_only",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "any" | "all" | "todos" | "ambos" => Some(Self::Any),
            "assistant_only" | "assistant" | "agent_only" | "agent" | "assistente" => {
                Some(Self::AssistantOnly)
            }
            "user_only" | "user" | "customer_only" | "customer" | "cliente" => {
                Some(Self::UserOnly)
            }
            _ => None,
        }
    }

    /// Returns `true` when two scopes cover at least one common turn role.
    pub const fn overlaps(self, other: Self) -> bool {
        matches!((self, other), (Self::Any, _) | (_, Self::Any)) || matches!(
            (self, other),
            (Self::AssistantOnly, Self::AssistantOnly) | (Self::UserOnly, Self::UserOnly)
        )
    }

    /// Machine-enforced role match predicate for turn filtering.
    pub fn matches_role(self, role: &str) -> bool {
        match self {
            Self::Any => true,
            Self::AssistantOnly => matches!(
                role.trim().to_ascii_lowercase().as_str(),
                "assistant" | "agent" | "model" | "bot"
            ),
            Self::UserOnly => matches!(
                role.trim().to_ascii_lowercase().as_str(),
                "user" | "customer" | "human" | "client" | "cliente"
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardRuleSpec {
    pub id: String,
    pub kind: GuardRuleKind,
    pub term: String,
    pub human_label: String,
    #[serde(default)]
    pub description: String,
    pub source: GuardRuleSource,
    #[serde(default)]
    pub role_scope: RoleScope,
    #[serde(default)]
    pub since: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OntologySchema {
    pub ontology: OntologyMeta,
    #[serde(default)]
    pub inner_ring: InnerRingSpec,
    #[serde(default)]
    pub entities: BTreeMap<String, EntitySpec>,
    #[serde(default)]
    pub taxonomies: BTreeMap<String, TaxonomySpec>,
    #[serde(default)]
    pub metrics_and_objectives: Vec<MetricObjectiveSpec>,
    #[serde(default)]
    pub backward_bridge: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub guard_rules: Vec<GuardRuleSpec>,
}

impl OntologySchema {
    pub fn from_toml_str(raw: &str) -> Result<Self, OntologyError> {
        let parsed: Self = toml::from_str(raw)?;
        Ok(parsed)
    }

    pub fn from_toml_file(path: &Path) -> Result<Self, OntologyError> {
        let raw = fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    pub fn to_toml_string(&self) -> Result<String, OntologyError> {
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn parsed_version(&self) -> Result<SemVer, OntologyError> {
        SemVer::parse(&self.ontology.version)
    }

    pub fn canonical_minimal(domain: &str, agent_id: Option<&str>) -> Self {
        Self {
            ontology: OntologyMeta {
                domain: domain.to_string(),
                agent_id: agent_id.map(ToString::to_string),
                version: "1.0.0".to_string(),
                previous_compatible: None,
                layer0_source: default_layer0_source(),
            },
            inner_ring: InnerRingSpec::canonical_v0(),
            entities: BTreeMap::new(),
            taxonomies: BTreeMap::new(),
            metrics_and_objectives: Vec::new(),
            backward_bridge: BTreeMap::new(),
            guard_rules: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), OntologyError> {
        if self.ontology.domain.trim().is_empty() {
            return Err(OntologyError::Validation(
                "ontology.domain must be non-empty".to_string(),
            ));
        }
        if self.ontology.layer0_source.trim().is_empty() {
            return Err(OntologyError::Validation(
                "ontology.layer0_source must be non-empty".to_string(),
            ));
        }
        let _ver = self.parsed_version()?;
        if let Some(prev) = &self.ontology.previous_compatible {
            SemVer::parse(prev)?;
        }

        // Canonical Frozen Inner Ring vetoes & KPIs must remain present.
        let veto_set: BTreeSet<&str> = self
            .inner_ring
            .frozen_vetoes
            .iter()
            .map(String::as_str)
            .collect();
        for required_veto in CANONICAL_V0_VETOES {
            if !veto_set.contains(required_veto) {
                return Err(OntologyError::InnerRingMutation(format!(
                    "missing canonical Frozen Inner Ring V0 veto `{required_veto}`"
                )));
            }
        }
        let kpi_set: BTreeSet<&str> = self
            .inner_ring
            .core_kpis
            .iter()
            .map(String::as_str)
            .collect();
        for required_kpi in CANONICAL_CORE_KPIS {
            if !kpi_set.contains(required_kpi) {
                return Err(OntologyError::InnerRingMutation(format!(
                    "missing canonical Frozen Inner Ring KPI `{required_kpi}`"
                )));
            }
        }
        if !self.inner_ring.immutable_across_minor {
            return Err(OntologyError::InnerRingMutation(
                "inner_ring.immutable_across_minor cannot be disabled".to_string(),
            ));
        }

        // Validate entities & epistemic provenance rules.
        for (entity_name, entity) in &self.entities {
            validate_slug(entity_name, "entity")?;
            if entity.provenance == ProvenanceKind::Reference {
                match entity.freshness_sla_hours {
                    Some(hours) if hours > 0 => {}
                    _ => {
                        return Err(OntologyError::Validation(format!(
                            "reference entity `{entity_name}` must specify freshness_sla_hours > 0"
                        )));
                    }
                }
            }
            let mut seen_fields = BTreeSet::new();
            for field in &entity.fields {
                validate_slug(&field.name, "entity field")?;
                if !seen_fields.insert(field.name.as_str()) {
                    return Err(OntologyError::Validation(format!(
                        "duplicate field `{}` in entity `{entity_name}`",
                        field.name
                    )));
                }
                if let (Some(min), Some(max)) = (field.min, field.max)
                    && min > max
                {
                    return Err(OntologyError::Validation(format!(
                        "field `{}.{}` has min ({min}) > max ({max})",
                        entity_name, field.name
                    )));
                }
                if let Some(since) = &field.since {
                    SemVer::parse(since)?;
                }
                for pattern in &field.extract_patterns {
                    Regex::new(pattern).map_err(|e| {
                        OntologyError::Validation(format!(
                            "invalid regex `{pattern}` on field `{}.{}`: {e}",
                            entity_name, field.name
                        ))
                    })?;
                }
            }
        }

        // Validate taxonomies, mandatory `parent` when `since > 1.0.0`, and cycle-free rollups.
        let v1_0_0 = SemVer::new(1, 0, 0);
        for (tax_name, tax) in &self.taxonomies {
            validate_slug(tax_name, "taxonomy")?;
            let mut by_id: BTreeMap<&str, &TaxonomyVariant> = BTreeMap::new();
            for variant in &tax.variants {
                validate_slug(&variant.id, "taxonomy variant")?;
                if variant.label.trim().is_empty() {
                    return Err(OntologyError::Validation(format!(
                        "taxonomy variant `{tax_name}.{}` must have non-empty label",
                        variant.id
                    )));
                }
                if by_id.insert(variant.id.as_str(), variant).is_some() {
                    return Err(OntologyError::Validation(format!(
                        "duplicate variant id `{}` in taxonomy `{tax_name}`",
                        variant.id
                    )));
                }
            }

            for variant in &tax.variants {
                let since = SemVer::parse(&variant.since)?;
                if since > v1_0_0 && variant.parent.is_none() {
                    return Err(OntologyError::Validation(format!(
                        "taxonomy variant `{tax_name}.{}` with since `{since}` > 1.0.0 must specify a `parent` rollup pointer",
                        variant.id
                    )));
                }
                if let Some(parent_id) = &variant.parent {
                    if !by_id.contains_key(parent_id.as_str()) {
                        return Err(OntologyError::Validation(format!(
                            "taxonomy variant `{tax_name}.{}` references unknown parent `{parent_id}`",
                            variant.id
                        )));
                    }
                    // Verify ancestor chain is cycle-free.
                    let mut visited = BTreeSet::new();
                    let mut cur: Option<&str> = Some(variant.id.as_str());
                    while let Some(id) = cur {
                        if !visited.insert(id) {
                            return Err(OntologyError::Validation(format!(
                                "cycle detected in taxonomy `{tax_name}` ancestor chain at `{id}`"
                            )));
                        }
                        cur = by_id.get(id).and_then(|v| v.parent.as_deref());
                    }
                }
            }
        }

        // Validate backward_bridge references when targeting known taxonomies.
        for (tax_name, mapping) in &self.backward_bridge {
            validate_slug(tax_name, "backward_bridge taxonomy")?;
            for (new_id, base_id) in mapping {
                validate_slug(new_id, "backward_bridge source variant")?;
                validate_slug(base_id, "backward_bridge target variant")?;
            }
        }

        // Validate metrics and ensure canonical V0 vetoes are never downgraded.
        let mut seen_metrics = BTreeSet::new();
        for metric in &self.metrics_and_objectives {
            validate_slug(&metric.name, "metric")?;
            if !seen_metrics.insert(metric.name.as_str()) {
                return Err(OntologyError::Validation(format!(
                    "duplicate metric `{}`",
                    metric.name
                )));
            }
            if metric.label_ui.trim().is_empty() {
                return Err(OntologyError::Validation(format!(
                    "metric `{}` must specify non-empty label_ui",
                    metric.name
                )));
            }
            if let Some(since) = &metric.since {
                SemVer::parse(since)?;
            }
            if let Some(w) = metric.rlvr_reward_weight
                && (!w.is_finite() || w < 0.0)
            {
                return Err(OntologyError::Validation(format!(
                    "metric `{}` has invalid rlvr_reward_weight `{w}`",
                    metric.name
                )));
            }
            if CANONICAL_V0_VETOES.contains(&metric.name.as_str())
                && (metric.ring != RingKind::Inner || metric.metric_type != MetricKind::Gate)
            {
                return Err(OntologyError::InnerRingMutation(format!(
                    "canonical V0 veto `{}` cannot be downgraded from Inner Gate",
                    metric.name
                )));
            }
        }

        // Validate guard_rules: Zero-Wildcard 3-Class Field Policy + role-scoped `allow ∩ deny == ∅`.
        let mut seen_guard_ids = BTreeSet::new();
        let mut allow_terms: BTreeMap<String, Vec<(String, RoleScope)>> = BTreeMap::new();
        let mut deny_terms: BTreeMap<String, Vec<(GuardRuleKind, String, RoleScope)>> = BTreeMap::new();

        for rule in &self.guard_rules {
            if rule.id.trim().is_empty() || !RE_GUARD_ID.is_match(rule.id.trim()) {
                return Err(OntologyError::Validation(format!(
                    "invalid guard_rule id `{}`: must match ^[a-z][a-z0-9_-]{{0,63}}$",
                    rule.id
                )));
            }
            if rule.term.trim().is_empty() {
                return Err(OntologyError::Validation(format!(
                    "guard_rule `{}` must specify non-empty term",
                    rule.id
                )));
            }
            if rule.human_label.trim().is_empty() {
                return Err(OntologyError::Validation(format!(
                    "guard_rule `{}` must specify non-empty human_label",
                    rule.id
                )));
            }
            if !seen_guard_ids.insert(rule.id.as_str()) {
                return Err(OntologyError::Validation(format!(
                    "duplicate guard_rule id `{}`",
                    rule.id
                )));
            }
            if let Some(since) = &rule.since {
                SemVer::parse(since)?;
            }

            if let Some(reason) = find_wildcard_or_glob(&rule.term) {
                return Err(OntologyError::Validation(format!(
                    "guard_rule `{}` ({}) term rejected: {reason}",
                    rule.id,
                    rule.kind.as_str()
                )));
            }
            if rule.kind == GuardRuleKind::Preserve {
                if let Some(reason) = find_wildcard_or_glob(&rule.human_label) {
                    return Err(OntologyError::Validation(format!(
                        "guard_rule `{}` (preserve) human_label rejected: {reason}",
                        rule.id
                    )));
                }
                if let Some(reason) = find_wildcard_or_glob(&rule.description) {
                    return Err(OntologyError::Validation(format!(
                        "guard_rule `{}` (preserve) description rejected: {reason}",
                        rule.id
                    )));
                }
            }

            let norm = fold_guard_term(&rule.term);
            if norm.is_empty() {
                return Err(OntologyError::Validation(format!(
                    "guard_rule `{}` term `{}` normalizes to empty",
                    rule.id, rule.term
                )));
            }
            match rule.kind {
                GuardRuleKind::Preserve => {
                    allow_terms
                        .entry(norm)
                        .or_default()
                        .push((rule.id.clone(), rule.role_scope));
                }
                GuardRuleKind::Redact | GuardRuleKind::GroundFromTool | GuardRuleKind::PolicyChecks => {
                    deny_terms
                        .entry(norm)
                        .or_default()
                        .push((rule.kind, rule.id.clone(), rule.role_scope));
                }
            }
        }

        for (norm_term, allow_entries) in &allow_terms {
            if let Some(deny_entries) = deny_terms.get(norm_term) {
                for (allow_id, allow_scope) in allow_entries {
                    for (deny_kind, deny_id, deny_scope) in deny_entries {
                        if allow_scope.overlaps(*deny_scope) {
                            return Err(OntologyError::Validation(format!(
                                "allowlist/denylist conflict (`allow ∩ deny != ∅`): term `{norm_term}` in preserve rule `{allow_id}` (role_scope={}) overlaps {} rule `{deny_id}` (role_scope={})",
                                allow_scope.as_str(),
                                deny_kind.as_str(),
                                deny_scope.as_str(),
                            )));
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

pub fn is_valid_slug(s: &str) -> bool {
    RE_SLUG.is_match(s)
}

fn validate_slug(s: &str, kind: &str) -> Result<(), OntologyError> {
    if !is_valid_slug(s) {
        return Err(OntologyError::Validation(format!(
            "invalid {kind} slug `{s}`: must match ^[a-z][a-z0-9_]{{0,63}}$"
        )));
    }
    Ok(())
}

/// Pure-Rust frontmatter-excluded text extractor (zero YAML crate).
///
/// Strips leading YAML (`---` ... `---`) or TOML (`+++` ... `+++`) frontmatter blocks
/// completely so schema-twin headers never cause embedding collisions (`cos = 1.000`).
/// If no valid frontmatter block is present, returns the trimmed input text unchanged.
pub fn extract_embedding_text(raw: &str) -> String {
    let trimmed_bom = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let (delim, rest) = if let Some(r) = trimmed_bom.strip_prefix("---\n") {
        ("---", r)
    } else if let Some(r) = trimmed_bom.strip_prefix("---\r\n") {
        ("---", r)
    } else if let Some(r) = trimmed_bom.strip_prefix("+++\n") {
        ("+++", r)
    } else if let Some(r) = trimmed_bom.strip_prefix("+++\r\n") {
        ("+++", r)
    } else {
        return trimmed_bom.trim().to_string();
    };

    let mut offset = 0usize;
    let bytes = rest.as_bytes();
    while offset <= bytes.len() {
        let line_end = rest[offset..]
            .find('\n')
            .map(|i| offset + i)
            .unwrap_or(bytes.len());
        let line = rest[offset..line_end].trim_end_matches('\r');
        if line == delim {
            let body = if line_end < bytes.len() {
                &rest[line_end + 1..]
            } else {
                ""
            };
            return body.trim().to_string();
        }
        if line_end == bytes.len() {
            break;
        }
        offset = line_end + 1;
    }

    // Unclosed delimiter: fall back conservatively without losing content.
    trimmed_bom.trim().to_string()
}

fn fold_guard_term(raw: &str) -> String {
    let mut folded = String::with_capacity(raw.len());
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
        folded.push(mapped);
    }
    folded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn find_wildcard_or_glob(text: &str) -> Option<&'static str> {
    if text.contains('*') {
        return Some("'*' wildcard is forbidden (explicit terms only)");
    }
    if text.contains('?') {
        return Some("'?' glob wildcard is forbidden");
    }
    if text.contains(".*") || text.contains(".+") {
        return Some("regex quantifier wildcard ('.*' / '.+') is forbidden");
    }
    if let Some(open_idx) = text.find('[')
        && text[open_idx + 1..].contains(']')
    {
        return Some("glob character class '[...]' is forbidden");
    }
    if text.contains("\\w") || text.contains("\\d") || text.contains("\\s") {
        return Some("regex shorthand class is forbidden");
    }
    None
}

fn slugify_guard_term(term: &str) -> String {
    let mut out = String::new();
    let mut last_underscore = false;
    for ch in term.chars() {
        let mapped = match ch {
            'á' | 'à' | 'â' | 'ã' | 'ä' | 'Á' | 'À' | 'Â' | 'Ã' | 'Ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => 'e',
            'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' | 'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ö' => 'o',
            'ú' | 'ù' | 'û' | 'ü' | 'Ú' | 'Ù' | 'Û' | 'Ü' => 'u',
            'ç' | 'Ç' => 'c',
            c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
            _ => {
                if !last_underscore && !out.is_empty() {
                    out.push('_');
                    last_underscore = true;
                }
                continue;
            }
        };
        out.push(mapped);
        last_underscore = false;
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "rule".to_string()
    } else {
        trimmed
    }
}

fn title_case_phrase(raw: &str) -> String {
    let words: Vec<String> = raw
        .split_whitespace()
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(chars.as_str());
                    s
                }
                None => String::new(),
            }
        })
        .collect();
    if words.is_empty() {
        "Guard Rule".to_string()
    } else {
        words.join(" ")
    }
}

fn extract_quoted_term(prompt: &str) -> Option<String> {
    for (open, close) in [('"', '"'), ('\'', '\''), ('«', '»')] {
        if let Some(start) = prompt.find(open) {
            let after = &prompt[start + open.len_utf8()..];
            if let Some(end) = after.find(close) {
                let inner = after[..end].trim();
                if !inner.is_empty() {
                    return Some(inner.to_string());
                }
            }
        }
    }
    None
}

/// Deterministic, customer-neutral parser converting a plain Portuguese (or English)
/// instruction into a structured [`GuardRuleSpec`] without exposing regex, JSON, or TOML.
pub fn parse_ptbr_guard_rule_prompt(prompt: &str) -> GuardRuleSpec {
    let trimmed = prompt.trim();
    let lower = trimmed.to_lowercase();

    // Check explicit Preserve negation phrases BEFORE Redact cues so
    // "não mascarar 'COPAY'" classifies as Preserve rather than Redact.
    let kind = if [
        "não mascarar",
        "nao mascarar",
        "não ocultar",
        "nao ocultar",
        "preservar",
        "manter visível",
        "manter visivel",
        "do not mask",
        "do not redact",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        GuardRuleKind::Preserve
    } else if [
        "ocultar",
        "mascarar",
        "redigir",
        "esconder",
        "sigilo",
        "dados pessoais",
        "pii",
        "cpf",
        "telefone",
        "email",
        "e-mail",
        "redact",
        "mask",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        GuardRuleKind::Redact
    } else if [
        "ferramenta",
        "sistema",
        "consultar",
        "consulta",
        "preço",
        "preco",
        "valor",
        "tabela",
        "api",
        "ground",
        "tool",
        "confirmar no",
        "verificar no",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        GuardRuleKind::GroundFromTool
    } else if [
        "proibido",
        "nunca",
        "não pode",
        "nao pode",
        "política",
        "politica",
        "regra",
        "prometer",
        "urgência",
        "urgencia",
        "recusar",
        "policy",
        "veto",
        "opt-out",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        GuardRuleKind::PolicyChecks
    } else {
        GuardRuleKind::Preserve
    };

    let term = extract_quoted_term(trimmed)
        .or_else(|| {
            trimmed
                .split_once(':')
                .map(|(_, rhs)| rhs.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| {
            const STOPWORDS: &[&str] = &[
                "sempre", "nunca", "nao", "não", "pode", "deve", "ocultar", "mascarar", "redigir",
                "preservar", "manter", "traduzir", "alterar", "verificar", "consultar", "confirmar",
                "ferramenta", "sistema", "regra", "politica", "política", "termo", "palavra",
                "expressao", "expressão", "dados", "pessoais", "para", "como", "sobre", "antes",
                "pelo", "pela", "com", "sem", "uma", "uns", "das", "dos", "que", "por", "the",
                "and", "for", "keep", "mask", "redact", "never", "always",
            ];
            let tokens: Vec<&str> = trimmed
                .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
                .filter(|w| w.len() >= 2 && !STOPWORDS.contains(&w.to_lowercase().as_str()))
                .take(4)
                .collect();
            if tokens.is_empty() {
                trimmed.chars().take(48).collect::<String>()
            } else {
                tokens.join(" ")
            }
        });

    let safe_term = if term.trim().is_empty() {
        "custom_rule".to_string()
    } else {
        term.trim().to_string()
    };
    let id = format!("guard_{}_{}", kind.as_str(), slugify_guard_term(&safe_term));
    let human_label = format!("{}: {}", kind.human_category(), title_case_phrase(&safe_term));

    let role_scope = if [
        "somente assistente",
        "apenas assistente",
        "só assistente",
        "so assistente",
        "falas do assistente",
        "falas do agente",
        "assistant_only",
        "assistant only",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        RoleScope::AssistantOnly
    } else if [
        "somente cliente",
        "apenas cliente",
        "só cliente",
        "so cliente",
        "falas do cliente",
        "user_only",
        "user only",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        RoleScope::UserOnly
    } else {
        RoleScope::Any
    };

    GuardRuleSpec {
        id,
        kind,
        term: safe_term,
        human_label,
        description: trimmed.to_string(),
        source: GuardRuleSource::NaturalLanguagePtBr,
        role_scope,
        since: None,
    }
}

fn split_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' | ';' if !in_quotes => {
                fields.push(current.trim().to_string());
                current.clear();
            }
            other => current.push(other),
        }
    }
    fields.push(current.trim().to_string());
    fields
}

/// Parses 1-column term lists or `kind,term,label` / `term,label` CSV lines into
/// customer-neutral [`GuardRuleSpec`] entries.
pub fn parse_guard_rules_csv(
    csv_or_lines: &str,
    default_kind: GuardRuleKind,
) -> Vec<GuardRuleSpec> {
    let mut out = Vec::new();
    let mut seen_ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut header_scope_col: Option<usize> = None;

    for (idx, raw_line) in csv_or_lines.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols = split_csv_row(line);
        if cols.is_empty() || cols.iter().all(|c| c.is_empty()) {
            continue;
        }
        // Skip header row if present, recording any explicit `role_scope` column index.
        if idx == 0 {
            let c0 = cols[0].to_ascii_lowercase();
            let c1 = cols.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            if matches!(c0.as_str(), "kind" | "tipo" | "term" | "termo")
                && (cols.len() == 1 || matches!(c1.as_str(), "term" | "termo" | "label" | "rotulo"))
            {
                header_scope_col = cols.iter().position(|c| {
                    matches!(
                        c.to_ascii_lowercase().as_str(),
                        "role_scope" | "scope" | "escopo" | "papel"
                    )
                });
                continue;
            }
        }

        let explicit_header_scope = header_scope_col
            .and_then(|pos| cols.get(pos))
            .and_then(|raw| RoleScope::parse(raw));

        let (kind, term, label, description, role_scope) = match cols.as_slice() {
            [term] => (
                default_kind,
                term.clone(),
                format!(
                    "{}: {}",
                    default_kind.human_category(),
                    title_case_phrase(term)
                ),
                String::new(),
                RoleScope::Any,
            ),
            [c0, c1] => {
                if let Some(parsed_kind) = GuardRuleKind::parse(c0) {
                    (
                        parsed_kind,
                        c1.clone(),
                        format!(
                            "{}: {}",
                            parsed_kind.human_category(),
                            title_case_phrase(c1)
                        ),
                        String::new(),
                        RoleScope::Any,
                    )
                } else {
                    (
                        default_kind,
                        c0.clone(),
                        if c1.is_empty() {
                            title_case_phrase(c0)
                        } else {
                            c1.clone()
                        },
                        String::new(),
                        RoleScope::Any,
                    )
                }
            }
            [c0, c1, c2, rest @ ..] => {
                if let Some(parsed_kind) = GuardRuleKind::parse(c0) {
                    let lbl = if c2.is_empty() {
                        title_case_phrase(c1)
                    } else {
                        c2.clone()
                    };
                    // Preserve legacy `kind,term,label,description` position; read `role_scope`
                    // ONLY from an explicit header-named column or the 5th column (`rest[1]`).
                    let (desc, scope) = if let Some(scope_pos) = header_scope_col {
                        let desc_val = if scope_pos == 3 {
                            String::new()
                        } else {
                            rest.first().cloned().unwrap_or_default()
                        };
                        (desc_val, explicit_header_scope.unwrap_or(RoleScope::Any))
                    } else {
                        let desc_val = rest.first().cloned().unwrap_or_default();
                        let scope_val = rest
                            .get(1)
                            .and_then(|s| RoleScope::parse(s))
                            .unwrap_or(RoleScope::Any);
                        (desc_val, scope_val)
                    };
                    (parsed_kind, c1.clone(), lbl, desc, scope)
                } else {
                    let lbl = if c1.is_empty() {
                        title_case_phrase(c0)
                    } else {
                        c1.clone()
                    };
                    // Preserve legacy `term,label,description` position (`c2`); read `role_scope`
                    // ONLY from an explicit header-named column or the 4th column (`rest[0]`).
                    let (desc, scope) = if let Some(scope_pos) = header_scope_col {
                        let desc_val = if scope_pos == 2 {
                            String::new()
                        } else {
                            c2.clone()
                        };
                        (desc_val, explicit_header_scope.unwrap_or(RoleScope::Any))
                    } else {
                        let scope_val = rest
                            .first()
                            .and_then(|s| RoleScope::parse(s))
                            .unwrap_or(RoleScope::Any);
                        (c2.clone(), scope_val)
                    };
                    (default_kind, c0.clone(), lbl, desc, scope)
                }
            }
            [] => continue,
        };

        if term.trim().is_empty() {
            continue;
        }
        let base_id = format!("guard_{}_{}", kind.as_str(), slugify_guard_term(&term));
        let count = seen_ids.entry(base_id.clone()).or_insert(0);
        *count += 1;
        let id = if *count == 1 {
            base_id
        } else {
            format!("{base_id}_{}", *count)
        };

        out.push(GuardRuleSpec {
            id,
            kind,
            term: term.trim().to_string(),
            human_label: label,
            description,
            source: GuardRuleSource::CsvBatch,
            role_scope,
            since: None,
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parses_bare_and_ont_prefix() {
        assert_eq!(SemVer::parse("1.3.0").unwrap(), SemVer::new(1, 3, 0));
        assert_eq!(SemVer::parse("ont-1.3.0").unwrap(), SemVer::new(1, 3, 0));
        assert_eq!(SemVer::new(1, 3, 0).to_ont_tag(), "ont-1.3.0");
        assert!(SemVer::parse("1.3").is_err());
        assert!(SemVer::parse("ont-1.a.0").is_err());
    }

    #[test]
    fn reference_entity_requires_positive_freshness_sla_and_blocks_crystallization() {
        let mut schema = OntologySchema::canonical_minimal("support", Some("agent_alpha"));
        schema.entities.insert(
            "lead_profile".to_string(),
            EntitySpec {
                provenance: ProvenanceKind::Reference,
                freshness_sla_hours: None,
                read_intents: vec![ReadIntent::Lookup],
                fields: vec![],
            },
        );
        assert!(matches!(
            schema.validate(),
            Err(OntologyError::Validation(_))
        ));

        let ref_spec = schema.entities.get_mut("lead_profile").unwrap();
        ref_spec.freshness_sla_hours = Some(24);
        assert!(!ref_spec.crystallization_eligible());
        assert!(schema.validate().is_ok());

        schema.entities.insert(
            "playbook_rule".to_string(),
            EntitySpec {
                provenance: ProvenanceKind::Cognitive,
                freshness_sla_hours: None,
                read_intents: vec![ReadIntent::Reasoning],
                fields: vec![],
            },
        );
        assert!(schema.entities["playbook_rule"].crystallization_eligible());
        assert!(schema.validate().is_ok());
    }

    #[test]
    fn taxonomy_requires_parent_after_v1_and_rejects_cycles() {
        let mut schema = OntologySchema::canonical_minimal("support", None);
        schema.taxonomies.insert(
            "objection_type".to_string(),
            TaxonomySpec {
                variants: vec![
                    TaxonomyVariant {
                        id: "price_objection".to_string(),
                        parent: None,
                        label: "Price Concern".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec!["expensive".to_string()],
                    },
                    TaxonomyVariant {
                        id: "copay_concern".to_string(),
                        parent: None,
                        label: "Copay Concern".to_string(),
                        since: "1.1.0".to_string(),
                        discovered_by: Some("miner".to_string()),
                        keywords: vec!["copay".to_string()],
                    },
                ],
            },
        );
        assert!(matches!(
            schema.validate(),
            Err(OntologyError::Validation(_))
        ));

        schema
            .taxonomies
            .get_mut("objection_type")
            .unwrap()
            .variants[1]
            .parent = Some("price_objection".to_string());
        assert!(schema.validate().is_ok());

        // Introduce cycle
        schema
            .taxonomies
            .get_mut("objection_type")
            .unwrap()
            .variants[0]
            .parent = Some("copay_concern".to_string());
        assert!(matches!(
            schema.validate(),
            Err(OntologyError::Validation(_))
        ));
    }

    #[test]
    fn inner_ring_veto_removal_or_downgrade_fails_with_inner_ring_mutation() {
        let mut schema = OntologySchema::canonical_minimal("support", None);
        schema.inner_ring.frozen_vetoes.pop();
        assert!(matches!(
            schema.validate(),
            Err(OntologyError::InnerRingMutation(_))
        ));

        let mut schema2 = OntologySchema::canonical_minimal("support", None);
        schema2.metrics_and_objectives.push(MetricObjectiveSpec {
            name: "no_raw_pii_leak".to_string(),
            label_ui: "No Raw PII Leak".to_string(),
            ring: RingKind::Outer,
            metric_type: MetricKind::Gauge,
            direction: MetricDirection::UpGood,
            target: Some(100.0),
            cadence_seconds: None,
            owner: None,
            verifier_expr: None,
            rlvr_reward_weight: None,
            simworld_ui_gauge_slot: None,
            since: Some("1.0.0".to_string()),
        });
        assert!(matches!(
            schema2.validate(),
            Err(OntologyError::InnerRingMutation(_))
        ));
    }

    #[test]
    fn extract_embedding_text_strips_yaml_and_toml_frontmatter_only() {
        let doc_a = "---\nprovenance: reference\nfreshness_sla_hours: 24\nschema: ont-1.2.0\n---\n\nCustomer asked about regional coverage.";
        let doc_b = "---\nprovenance: reference\nfreshness_sla_hours: 24\nschema: ont-1.2.0\n---\n\nCustomer requested cancellation immediately.";
        let ext_a = extract_embedding_text(doc_a);
        let ext_b = extract_embedding_text(doc_b);
        assert_eq!(ext_a, "Customer asked about regional coverage.");
        assert_eq!(ext_b, "Customer requested cancellation immediately.");
        assert_ne!(ext_a, ext_b);

        let toml_doc = "+++\ntitle = \"Card\"\n+++\r\nBody line here.";
        assert_eq!(extract_embedding_text(toml_doc), "Body line here.");

        let plain_with_divider = "Line 1\n---\nLine 2";
        assert_eq!(extract_embedding_text(plain_with_divider), plain_with_divider);
    }

    #[test]
    fn ptbr_guard_rule_prompt_and_csv_batch_are_deterministic_and_validated() {
        let r1 = parse_ptbr_guard_rule_prompt("Sempre ocultar 'número do protocolo' nas respostas");
        assert_eq!(r1.kind, GuardRuleKind::Redact);
        assert_eq!(r1.term, "número do protocolo");
        assert_eq!(r1.source, GuardRuleSource::NaturalLanguagePtBr);

        let r2 = parse_ptbr_guard_rule_prompt("Consultar tabela de preços na ferramenta antes de informar valor");
        assert_eq!(r2.kind, GuardRuleKind::GroundFromTool);

        let r3 = parse_ptbr_guard_rule_prompt("Nunca prometer carência zero sem confirmação");
        assert_eq!(r3.kind, GuardRuleKind::PolicyChecks);

        let r4 = parse_ptbr_guard_rule_prompt("Preservar termo técnico 'COPAY_PARTIAL'");
        assert_eq!(r4.kind, GuardRuleKind::Preserve);
        assert_eq!(r4.term, "COPAY_PARTIAL");

        let csv = "kind,term,label\nredact,documento fiscal,Documento Fiscal\nground_from_tool,mensalidade,Mensalidade da Tabela\ncodigo_interno\n";
        let batch = parse_guard_rules_csv(csv, GuardRuleKind::Preserve);
        assert_eq!(batch.len(), 3);
        assert_eq!(batch[0].kind, GuardRuleKind::Redact);
        assert_eq!(batch[0].human_label, "Documento Fiscal");
        assert_eq!(batch[1].kind, GuardRuleKind::GroundFromTool);
        assert_eq!(batch[2].kind, GuardRuleKind::Preserve);
        assert_eq!(batch[2].term, "codigo_interno");

        let mut schema = OntologySchema::canonical_minimal("support", None);
        schema.guard_rules.push(r1);
        schema.guard_rules.extend(batch);
        assert!(schema.validate().is_ok());

        schema.guard_rules.push(GuardRuleSpec {
            id: "guard_bad".to_string(),
            kind: GuardRuleKind::Redact,
            term: "   ".to_string(),
            human_label: "Bad".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: None,
        });
        assert!(matches!(
            schema.validate(),
            Err(OntologyError::Validation(_))
        ));
    }

    #[test]
    fn guard_policy_enforces_preserve_negation_zero_wildcards_disjointness_and_serde_alias() {
        let negated = parse_ptbr_guard_rule_prompt("não mascarar 'COPAY'");
        assert_eq!(negated.kind, GuardRuleKind::Preserve);
        assert_eq!(negated.term, "COPAY");
        assert_eq!(negated.role_scope, RoleScope::Any);

        let scoped_ptbr =
            parse_ptbr_guard_rule_prompt("Preservar 'Clara' somente assistente");
        assert_eq!(scoped_ptbr.kind, GuardRuleKind::Preserve);
        assert_eq!(scoped_ptbr.role_scope, RoleScope::AssistantOnly);

        let src_alias: GuardRuleSource = serde_json::from_str("\"natural_language\"").unwrap();
        assert_eq!(src_alias, GuardRuleSource::NaturalLanguagePtBr);

        // Leading character-class glob `[a-z]` rejected even at index 0.
        let mut bad_glob = OntologySchema::canonical_minimal("support", None);
        bad_glob.guard_rules.push(GuardRuleSpec {
            id: "guard_glob".to_string(),
            kind: GuardRuleKind::Preserve,
            term: "[a-z]".to_string(),
            human_label: "Glob".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: None,
        });
        assert!(matches!(
            bad_glob.validate(),
            Err(OntologyError::Validation(_))
        ));

        // Preserve vs Redact collision rejected on overlapping role_scope (allow ∩ deny != ∅).
        let mut overlap = OntologySchema::canonical_minimal("support", None);
        overlap.guard_rules.push(GuardRuleSpec {
            id: "guard_allow_copay".to_string(),
            kind: GuardRuleKind::Preserve,
            term: "Copay Parcial".to_string(),
            human_label: "Copay".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: None,
        });
        overlap.guard_rules.push(GuardRuleSpec {
            id: "guard_deny_copay".to_string(),
            kind: GuardRuleKind::Redact,
            term: "copáy parcial".to_string(),
            human_label: "Redact Copay".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::UserOnly,
            since: None,
        });
        assert!(matches!(
            overlap.validate(),
            Err(OntologyError::Validation(_))
        ));

        // Disjoint role scopes (`assistant_only` preserve vs `user_only` redact on the same
        // persona first name) MUST validate cleanly and preserve backwards-compatible TOML default!
        let mut disjoint = OntologySchema::canonical_minimal("support", None);
        disjoint.guard_rules.push(GuardRuleSpec {
            id: "guard_allow_agent_name".to_string(),
            kind: GuardRuleKind::Preserve,
            term: "Clara".to_string(),
            human_label: "Agent Persona Name".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::AssistantOnly,
            since: Some("1.0.0".to_string()),
        });
        disjoint.guard_rules.push(GuardRuleSpec {
            id: "guard_redact_customer_name".to_string(),
            kind: GuardRuleKind::Redact,
            term: "Clara".to_string(),
            human_label: "Customer Name Redaction".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::UserOnly,
            since: Some("1.0.0".to_string()),
        });
        assert!(disjoint.validate().is_ok());

        // Backwards compatibility: TOML without `role_scope` defaults cleanly to `RoleScope::Any`.
        let legacy_toml = r#"
id = "guard_legacy"
kind = "preserve"
term = "Copay"
human_label = "Copay"
source = "manual"
"#;
        let parsed_legacy: GuardRuleSpec = toml::from_str(legacy_toml).unwrap();
        assert_eq!(parsed_legacy.role_scope, RoleScope::Any);
        assert!(RoleScope::AssistantOnly.matches_role("assistant"));
        assert!(!RoleScope::AssistantOnly.matches_role("user"));
        assert!(RoleScope::UserOnly.matches_role("user"));
        assert!(!RoleScope::UserOnly.matches_role("assistant"));

        // CSV importer keeps legacy description positions untouched and reads role_scope only
        // from an explicit column (never misclassifying description `"assistant"` as scope).
        let legacy_csv = "kind,term,label,description\nground_from_tool,mensalidade,Mensalidade,assistant\n";
        let legacy_rows = parse_guard_rules_csv(legacy_csv, GuardRuleKind::Preserve);
        assert_eq!(legacy_rows.len(), 1);
        assert_eq!(legacy_rows[0].description, "assistant");
        assert_eq!(legacy_rows[0].role_scope, RoleScope::Any);

        let scoped_csv = "kind,term,label,description,role_scope\npreserve,Clara,Persona,assistant,assistant_only\n";
        let scoped_rows = parse_guard_rules_csv(scoped_csv, GuardRuleKind::Preserve);
        assert_eq!(scoped_rows.len(), 1);
        assert_eq!(scoped_rows[0].description, "assistant");
        assert_eq!(scoped_rows[0].role_scope, RoleScope::AssistantOnly);

        let default_kind_csv = "Clara,Customer Name,assistant,user_only\n";
        let dk_rows = parse_guard_rules_csv(default_kind_csv, GuardRuleKind::Redact);
        assert_eq!(dk_rows.len(), 1);
        assert_eq!(dk_rows[0].description, "assistant");
        assert_eq!(dk_rows[0].role_scope, RoleScope::UserOnly);
    }
}
