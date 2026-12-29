//! `steward.rs`: Steward Trust Dial (`Track -> Propose -> Auto`), shared `--state-dir`
//! persistence (`0600` atomic writes), Two-Rejection Circuit Breaker, Zero-Wildcard 3-Class
//! Field Policy enforcement (`allow ∩ deny == ∅`), `ground_from_tool` payload verification /
//! `[SLOT_<KEY>]` slotting, and PT-BR / CSV Guardião CLI helpers.

use crate::continuity::{ContinuityLockContext, PromotionLock4Tuple, Verified, check_continuity};
use crate::mine::{HoldoutGuard, LinguistInboxCard, fold_ptbr_diacritics};
use crate::project::MIN_PAIRED_FOR_STATS;
use crate::schema::{
    GuardRuleKind, GuardRuleSource, GuardRuleSpec, OntologyError, OntologySchema, RoleScope,
    TaxonomySpec, TaxonomyVariant, parse_guard_rules_csv, parse_ptbr_guard_rule_prompt,
};
use crate::spine::{RawEventSpine, RawToolCall, RawTurn};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

pub const ONTOLOGY_STATE_SCHEMA_V1: &str = "alex.ontology.state.v1";
pub const ONTOLOGY_INBOX_STORE_SCHEMA_V1: &str = "alex.ontology.inbox_store.v1";
pub const ONTOLOGY_GUARD_RULES_SCHEMA_V1: &str = "alex.ontology.guard_rules.v1";

pub const DEFAULT_MIN_SHADOW_KAPPA: f64 = 0.85;
pub const CIRCUIT_BREAKER_REJECTION_LIMIT: u32 = 2;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

static RE_GUARD_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_-]{0,63}$").expect("valid guard id regex"));

static RE_CURRENCY_OR_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:R\$\s*|US\$\s*|\$\s*)?\b\d{1,6}(?:[.,]\d{1,2})\b|(?:R\$\s*|US\$\s*|\$\s*)\b\d{1,6}\b")
        .expect("valid value regex")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StewardMode {
    Track,
    #[default]
    Propose,
    Auto,
}

impl StewardMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Track => "track",
            Self::Propose => "propose",
            Self::Auto => "auto",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, OntologyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "track" => Ok(Self::Track),
            "propose" => Ok(Self::Propose),
            "auto" => Ok(Self::Auto),
            other => Err(OntologyError::Validation(format!(
                "invalid steward_mode `{other}`: expected track|propose|auto"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StewardState {
    #[default]
    Track,
    Propose,
    Auto,
    Endorsed,
    Discussing,
    Dismissed,
    NeedsDecision,
}

impl StewardState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Track => "track",
            Self::Propose => "propose",
            Self::Auto => "auto",
            Self::Endorsed => "endorsed",
            Self::Discussing => "discussing",
            Self::Dismissed => "dismissed",
            Self::NeedsDecision => "needs_decision",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum StewardAction {
    Endorse,
    Discuss { note: String },
    Dismiss { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GuardRuleStatus {
    #[default]
    Active,
    Proposed,
    Dismissed,
}

impl GuardRuleStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Proposed => "proposed",
            Self::Dismissed => "dismissed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, OntologyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "proposed" => Ok(Self::Proposed),
            "dismissed" => Ok(Self::Dismissed),
            other => Err(OntologyError::Validation(format!(
                "invalid guard status `{other}`: expected active|proposed|dismissed"
            ))),
        }
    }
}

const fn default_guard_source() -> GuardRuleSource {
    GuardRuleSource::Manual
}

fn deserialize_guard_source<'de, D>(deserializer: D) -> Result<GuardRuleSource, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto_suggested" => Ok(GuardRuleSource::AutoSuggested),
        "natural_language_pt_br" | "natural_language" => Ok(GuardRuleSource::NaturalLanguagePtBr),
        "manual" => Ok(GuardRuleSource::Manual),
        "csv_batch" => Ok(GuardRuleSource::CsvBatch),
        other => Err(serde::de::Error::custom(format!(
            "unknown guard rule source `{other}`"
        ))),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardRuleRecord {
    #[serde(default)]
    pub id: String,
    pub kind: GuardRuleKind,
    #[serde(default)]
    pub term: String,
    #[serde(default)]
    pub term_or_description: String,
    #[serde(default)]
    pub human_label: String,
    #[serde(default, skip_serializing)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_guard_source", deserialize_with = "deserialize_guard_source")]
    pub source: GuardRuleSource,
    #[serde(default)]
    pub role_scope: RoleScope,
    #[serde(default)]
    pub status: GuardRuleStatus,
    #[serde(default, skip_serializing)]
    pub active: Option<bool>,
    #[serde(default)]
    pub since: Option<String>,
}

impl GuardRuleRecord {
    pub fn from_spec(spec: GuardRuleSpec, status: GuardRuleStatus) -> Self {
        let term = spec.term.trim().to_string();
        Self {
            id: spec.id,
            kind: spec.kind,
            term_or_description: term.clone(),
            term,
            human_label: spec.human_label,
            title: None,
            description: spec.description,
            source: spec.source,
            role_scope: spec.role_scope,
            status,
            active: None,
            since: spec.since,
        }
    }

    pub fn normalize(&mut self) {
        if self.term.trim().is_empty() && !self.term_or_description.trim().is_empty() {
            self.term = self.term_or_description.trim().to_string();
        }
        if self.term_or_description.trim().is_empty() && !self.term.trim().is_empty() {
            self.term_or_description = self.term.trim().to_string();
        }
        if self.human_label.trim().is_empty()
            && let Some(t) = self.title.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            self.human_label = t.to_string();
        }
        if self.human_label.trim().is_empty() && !self.term.trim().is_empty() {
            self.human_label = format!("{}: {}", self.kind.human_category(), self.term);
        }
        if let Some(false) = self.active
            && self.status == GuardRuleStatus::Active
        {
            self.status = GuardRuleStatus::Dismissed;
        }
        if self.id.trim().is_empty() && !self.term.trim().is_empty() {
            let slug: String = fold_ptbr_diacritics(&self.term)
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect::<String>()
                .trim_matches('_')
                .chars()
                .take(40)
                .collect();
            let safe_slug = if slug.is_empty() { "custom" } else { slug.as_str() };
            self.id = format!("guard_{}_{safe_slug}", self.kind.as_str());
        }
    }

    pub fn to_spec(&self) -> GuardRuleSpec {
        let term = if !self.term.trim().is_empty() {
            self.term.trim().to_string()
        } else {
            self.term_or_description.trim().to_string()
        };
        GuardRuleSpec {
            id: self.id.clone(),
            kind: self.kind,
            term,
            human_label: self.human_label.clone(),
            description: self.description.clone(),
            source: self.source,
            role_scope: self.role_scope,
            since: self.since.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardRulesStore {
    pub schema: String,
    pub rules: Vec<GuardRuleRecord>,
}

impl Default for GuardRulesStore {
    fn default() -> Self {
        Self {
            schema: ONTOLOGY_GUARD_RULES_SCHEMA_V1.to_string(),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OntologyStateDoc {
    pub schema: String,
    pub ontology_semver: String,
    pub ontology_backward_compat_base: String,
    pub steward_mode: StewardMode,
    #[serde(default)]
    pub promotion_lock: Option<PromotionLock4Tuple>,
    pub pinned_ontology_view: String,
    #[serde(default)]
    pub schema_path: Option<String>,
}

impl Default for OntologyStateDoc {
    fn default() -> Self {
        Self {
            schema: ONTOLOGY_STATE_SCHEMA_V1.to_string(),
            ontology_semver: "ont-1.0.0".to_string(),
            ontology_backward_compat_base: "ont-1.0.0".to_string(),
            steward_mode: StewardMode::Propose,
            promotion_lock: None,
            pinned_ontology_view: "ont-1.0.0".to_string(),
            schema_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OntologyInboxStore {
    pub schema: String,
    pub cards: Vec<LinguistInboxCard>,
}

impl Default for OntologyInboxStore {
    fn default() -> Self {
        Self {
            schema: ONTOLOGY_INBOX_STORE_SCHEMA_V1.to_string(),
            cards: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StewardAuditEntry {
    pub ts: String,
    pub card_id: String,
    pub action: String,
    pub note: Option<String>,
    pub prev_state: StewardState,
    pub next_state: StewardState,
    pub rejections: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct GraduateApplyResult {
    pub card_id: String,
    pub previous_version: String,
    pub new_version: String,
    pub proposed_variant_id: String,
    pub parent_variant: String,
    pub receipt: Verified<crate::continuity::ContinuityReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroundedTurnResult {
    pub turn_index: u32,
    pub text: String,
    pub grounded_values: Vec<String>,
    pub slotted_values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelescopeGuardPreview {
    pub rule_id: String,
    pub kind: GuardRuleKind,
    pub term: String,
    pub episodes_scanned: usize,
    pub matching_episodes: usize,
    pub grounded_hits: usize,
    pub ungrounded_slotted_hits: usize,
    pub sample_episode_ids: Vec<String>,
}

/// Normalizes a policy term for collision detection (`allow ∩ deny == ∅`),
/// folding PT-BR diacritics while preserving short acronyms (`len >= 2`).
pub fn normalize_policy_term(raw: &str) -> String {
    let folded = fold_ptbr_diacritics(raw);
    folded
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn contains_wildcard_or_glob(term: &str, kind: GuardRuleKind) -> Option<&'static str> {
    if term.contains('*') {
        return Some("'*' wildcard is forbidden (explicit terms only)");
    }
    if term.contains(".*") || term.contains(".+") {
        return Some("regex quantifier wildcard ('.*' / '.+') is forbidden");
    }
    if matches!(
        kind,
        GuardRuleKind::Preserve | GuardRuleKind::Redact | GuardRuleKind::GroundFromTool
    ) {
        if term.contains('?') {
            return Some("'?' glob wildcard is forbidden");
        }
        if term.contains('[') && term.contains(']') {
            return Some("glob character class '[...]' is forbidden");
        }
        if term.contains('{') && term.contains('}') {
            return Some("glob brace expansion '{...}' is forbidden");
        }
        if term.contains("\\w") || term.contains("\\d") || term.contains("\\s") {
            return Some("regex shorthand class is forbidden");
        }
    }
    None
}

/// Enforces the Zero-Wildcard 3-Class Field Policy on [`GuardRuleSpec`] slices:
/// 1. Valid rule IDs (`^[a-z][a-z0-9_-]{0,63}$`), non-empty terms & human labels.
/// 2. Zero wildcards / globs (`*`, `?`, `.*`, `.+`) on `Preserve`, `Redact`, and `GroundFromTool`.
/// 3. Disjointness: `allow ∩ deny == ∅` (`Preserve` vs `Redact` / `PolicyChecks` / `GroundFromTool`).
pub fn validate_guard_rules_policy(rules: &[GuardRuleSpec]) -> Result<(), OntologyError> {
    let records: Vec<GuardRuleRecord> = rules
        .iter()
        .cloned()
        .map(|s| GuardRuleRecord::from_spec(s, GuardRuleStatus::Active))
        .collect();
    validate_guard_records_policy(&records)
}

/// Enforces Zero-Wildcard 3-Class Field Policy and role-scoped `allow ∩ deny == ∅` on [`GuardRuleRecord`] slices.
pub fn validate_guard_records_policy(records: &[GuardRuleRecord]) -> Result<(), OntologyError> {
    let mut seen_ids = BTreeSet::new();
    let mut allow_terms: BTreeMap<String, Vec<(String, RoleScope)>> = BTreeMap::new();
    let mut deny_terms: BTreeMap<String, Vec<(GuardRuleKind, String, RoleScope)>> = BTreeMap::new();
    let mut tool_terms: BTreeMap<String, Vec<(String, RoleScope)>> = BTreeMap::new();

    for raw in records {
        let mut rec = raw.clone();
        rec.normalize();

        if rec.id.trim().is_empty() || !RE_GUARD_ID.is_match(rec.id.trim()) {
            return Err(OntologyError::Validation(format!(
                "invalid guard_rule id `{}`: must match ^[a-z][a-z0-9_-]{{0,63}}$",
                rec.id
            )));
        }
        if !seen_ids.insert(rec.id.clone()) {
            return Err(OntologyError::Validation(format!(
                "duplicate guard_rule id `{}`",
                rec.id
            )));
        }
        if rec.term.trim().is_empty() {
            return Err(OntologyError::Validation(format!(
                "guard_rule `{}` must specify non-empty term",
                rec.id
            )));
        }
        if rec.human_label.trim().is_empty() {
            return Err(OntologyError::Validation(format!(
                "guard_rule `{}` must specify non-empty human_label",
                rec.id
            )));
        }
        if let Some(reason) = contains_wildcard_or_glob(&rec.term, rec.kind) {
            return Err(OntologyError::Validation(format!(
                "guard_rule `{}` ({}) rejected: {reason}",
                rec.id,
                rec.kind.as_str()
            )));
        }

        if rec.status == GuardRuleStatus::Dismissed {
            continue;
        }

        let norm = normalize_policy_term(&rec.term);
        if norm.is_empty() {
            return Err(OntologyError::Validation(format!(
                "guard_rule `{}` term `{}` normalizes to empty",
                rec.id, rec.term
            )));
        }

        match rec.kind {
            GuardRuleKind::Preserve => {
                allow_terms
                    .entry(norm)
                    .or_default()
                    .push((rec.id.clone(), rec.role_scope));
            }
            GuardRuleKind::Redact | GuardRuleKind::PolicyChecks => {
                deny_terms
                    .entry(norm)
                    .or_default()
                    .push((rec.kind, rec.id.clone(), rec.role_scope));
            }
            GuardRuleKind::GroundFromTool => {
                tool_terms
                    .entry(norm)
                    .or_default()
                    .push((rec.id.clone(), rec.role_scope));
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
        if let Some(tool_entries) = tool_terms.get(norm_term) {
            for (allow_id, allow_scope) in allow_entries {
                for (tool_id, tool_scope) in tool_entries {
                    if allow_scope.overlaps(*tool_scope) {
                        return Err(OntologyError::Validation(format!(
                            "field policy conflict: term `{norm_term}` cannot be both preserve (`{allow_id}`, role_scope={}) and ground_from_tool (`{tool_id}`, role_scope={})",
                            allow_scope.as_str(),
                            tool_scope.as_str(),
                        )));
                    }
                }
            }
        }
    }

    for (norm_term, tool_entries) in &tool_terms {
        if let Some(deny_entries) = deny_terms.get(norm_term) {
            for (tool_id, tool_scope) in tool_entries {
                for (deny_kind, deny_id, deny_scope) in deny_entries {
                    if *deny_kind == GuardRuleKind::Redact && tool_scope.overlaps(*deny_scope) {
                        return Err(OntologyError::Validation(format!(
                            "field policy conflict: term `{norm_term}` cannot be both ground_from_tool (`{tool_id}`, role_scope={}) and redact (`{deny_id}`, role_scope={})",
                            tool_scope.as_str(),
                            deny_scope.as_str(),
                        )));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Returns only the [`GuardRuleSpec`] entries whose `role_scope` applies to `role`.
pub fn active_guard_rules_for_role<'a>(
    role: &str,
    rules: &'a [GuardRuleSpec],
) -> Vec<&'a GuardRuleSpec> {
    rules
        .iter()
        .filter(|r| r.role_scope.matches_role(role))
        .collect()
}

/// Machine-enforced preservation check: returns `true` ONLY if a `Preserve` rule matches `term`
/// AND its `role_scope` applies to `role` (so an `assistant_only` persona-name preserve rule
/// NEVER suppresses PII redaction on a `user` turn!).
pub fn should_preserve_term_for_role(term: &str, role: &str, rules: &[GuardRuleSpec]) -> bool {
    let needle = normalize_policy_term(term);
    if needle.is_empty() {
        return false;
    }
    rules.iter().any(|r| {
        r.kind == GuardRuleKind::Preserve
            && r.role_scope.matches_role(role)
            && normalize_policy_term(&r.term) == needle
    })
}

/// Derives a clean uppercase ASCII slot token name `[SLOT_<KEY>]` from a `GroundFromTool` term.
pub fn slot_token_for_term(term: &str) -> String {
    let folded = fold_ptbr_diacritics(term);
    let mut key = String::new();
    let mut prev_underscore = false;
    for ch in folded.chars() {
        if ch.is_ascii_alphanumeric() {
            key.push(ch.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !key.is_empty() {
            key.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = key.trim_matches('_');
    if trimmed.is_empty() {
        "[SLOT_TOOL_VALUE]".to_string()
    } else {
        format!("[SLOT_{trimmed}]")
    }
}

fn collect_payload_strings(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::Null => {}
        serde_json::Value::Bool(b) => out.push(b.to_string()),
        serde_json::Value::Number(n) => {
            let s = n.to_string();
            if s.contains('.') {
                out.push(s.replace('.', ","));
            }
            out.push(s);
        }
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_payload_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                collect_payload_strings(v, out);
            }
        }
    }
}

fn value_grounded_in_tool_calls(candidate: &str, same_turn_calls: &[&RawToolCall]) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return false;
    }
    let bare = trimmed
        .trim_start_matches("R$")
        .trim_start_matches("US$")
        .trim_start_matches('$')
        .trim();
    let alt_dot = bare.replace(',', ".");
    let alt_comma = bare.replace('.', ",");

    for tc in same_turn_calls {
        if !tc.ok {
            continue;
        }
        let mut strings = Vec::new();
        collect_payload_strings(&tc.payload, &mut strings);
        if strings.iter().any(|s| {
            let leaf = s.trim();
            leaf == trimmed || leaf == bare || leaf == alt_dot || leaf == alt_comma
        }) {
            return true;
        }
    }
    false
}

/// Verifies dynamic values associated with `GroundFromTool` rules against same-turn
/// `tool_calls[].payload` byte-for-byte, or replaces ungrounded raw values with `[SLOT_<KEY>]`
/// so models/cards never memorize ungrounded raw numbers.
pub fn verify_or_slot_tool_grounded_turn(
    turn: &RawTurn,
    tool_calls: &[RawToolCall],
    rules: &[GuardRuleSpec],
) -> GroundedTurnResult {
    let tool_rules: Vec<&GuardRuleSpec> = rules
        .iter()
        .filter(|r| r.kind == GuardRuleKind::GroundFromTool && r.role_scope.matches_role(&turn.role))
        .collect();

    if tool_rules.is_empty() || turn.role.eq_ignore_ascii_case("tool") {
        return GroundedTurnResult {
            turn_index: turn.index,
            text: turn.text.clone(),
            grounded_values: Vec::new(),
            slotted_values: Vec::new(),
        };
    }

    let turn_folded = fold_ptbr_diacritics(&turn.text);
    let matching_rule = tool_rules.iter().find(|r| {
        let norm = normalize_policy_term(&r.term);
        !norm.is_empty() && turn_folded.contains(&norm)
    });

    let Some(rule) = matching_rule else {
        return GroundedTurnResult {
            turn_index: turn.index,
            text: turn.text.clone(),
            grounded_values: Vec::new(),
            slotted_values: Vec::new(),
        };
    };

    // Match tool calls in the same turn (or an immediately preceding tool invocation for this turn).
    let same_turn_calls: Vec<&RawToolCall> = tool_calls
        .iter()
        .filter(|tc| tc.turn_index == turn.index || tc.turn_index + 1 == turn.index)
        .collect();

    let slot = slot_token_for_term(&rule.term);
    let mut grounded_values = Vec::new();
    let mut slotted_values = Vec::new();
    let mut out = String::with_capacity(turn.text.len());
    let mut last = 0usize;

    for m in RE_CURRENCY_OR_VALUE.find_iter(&turn.text) {
        let raw_val = m.as_str();
        out.push_str(&turn.text[last..m.start()]);
        if value_grounded_in_tool_calls(raw_val, &same_turn_calls) {
            out.push_str(raw_val);
            grounded_values.push(raw_val.to_string());
        } else {
            out.push_str(&slot);
            slotted_values.push(raw_val.to_string());
        }
        last = m.end();
    }
    out.push_str(&turn.text[last..]);

    GroundedTurnResult {
        turn_index: turn.index,
        text: out,
        grounded_values,
        slotted_values,
    }
}

/// Telescope blast-radius preview over non-holdout [`RawEventSpine`] traces before committing
/// a Guardião rule.
pub fn preview_guard_rule_impact(
    rule: &GuardRuleSpec,
    spines: &[RawEventSpine],
) -> Result<TelescopeGuardPreview, OntologyError> {
    validate_guard_rules_policy(std::slice::from_ref(rule))?;
    let norm_term = normalize_policy_term(&rule.term);

    let mut matching_episodes = 0usize;
    let mut grounded_hits = 0usize;
    let mut ungrounded_slotted_hits = 0usize;
    let mut sample_episode_ids = Vec::new();

    for spine in spines {
        HoldoutGuard::assert_spine_clean(spine)?;
        let mut ep_matched = false;
        for turn in &spine.turns {
            let folded = fold_ptbr_diacritics(&turn.text);
            if folded.contains(&norm_term) {
                ep_matched = true;
            }
            if rule.kind == GuardRuleKind::GroundFromTool {
                let res = verify_or_slot_tool_grounded_turn(
                    turn,
                    &spine.tool_calls,
                    std::slice::from_ref(rule),
                );
                grounded_hits += res.grounded_values.len();
                ungrounded_slotted_hits += res.slotted_values.len();
            }
        }
        if ep_matched {
            matching_episodes += 1;
            if sample_episode_ids.len() < 3 {
                sample_episode_ids.push(spine.episode_id.clone());
            }
        }
    }

    Ok(TelescopeGuardPreview {
        rule_id: rule.id.clone(),
        kind: rule.kind,
        term: rule.term.clone(),
        episodes_scanned: spines.len(),
        matching_episodes,
        grounded_hits,
        ungrounded_slotted_hits,
        sample_episode_ids,
    })
}

/// Deterministic PT-BR Guard rule parser enforcing zero-wildcard validation.
pub fn parse_guard_rule_ptbr(text: &str, since_ver: &str) -> Result<GuardRuleSpec, OntologyError> {
    if text.trim().is_empty() {
        return Err(OntologyError::Validation(
            "PT-BR guard rule input must be non-empty".to_string(),
        ));
    }
    let mut spec = parse_ptbr_guard_rule_prompt(text);
    if !since_ver.trim().is_empty() {
        crate::schema::SemVer::parse(since_ver)?;
        spec.since = Some(since_ver.trim().to_string());
    }
    validate_guard_rules_policy(std::slice::from_ref(&spec))?;
    Ok(spec)
}

/// Deterministic CSV / line-list Guard rule batch importer enforcing zero-wildcard and
/// `allow ∩ deny == ∅`.
pub fn import_guard_rules_csv(
    content: &str,
    default_kind: GuardRuleKind,
    since_ver: &str,
) -> Result<Vec<GuardRuleSpec>, OntologyError> {
    let mut specs = parse_guard_rules_csv(content, default_kind);
    if specs.is_empty() {
        return Err(OntologyError::Validation(
            "no valid guard rules found in CSV/list input".to_string(),
        ));
    }
    if !since_ver.trim().is_empty() {
        crate::schema::SemVer::parse(since_ver)?;
        for s in &mut specs {
            s.since = Some(since_ver.trim().to_string());
        }
    }
    validate_guard_rules_policy(&specs)?;
    Ok(specs)
}

pub fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<(), OntologyError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let tmp_path = path.with_file_name(format!(".tmp-{}-{seq}-{file_name}", std::process::id()));

    let res = (|| -> Result<(), OntologyError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

pub fn append_jsonl_0600<T: Serialize>(path: &Path, entry: &T) -> Result<(), OntologyError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let line = format!("{}\n", serde_json::to_string(entry)?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(line.as_bytes())?;
        f.sync_all()?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(line.as_bytes())?;
        f.sync_all()?;
    }
    Ok(())
}

/// Manages shared `--state-dir` persistence for Steward & Guardião (`0600` atomic writes).
#[derive(Debug, Clone)]
pub struct StewardStore {
    pub state_dir: PathBuf,
}

impl StewardStore {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
        }
    }

    pub fn state_path(&self) -> PathBuf {
        self.state_dir.join("ontology-state.json")
    }

    pub fn inbox_path(&self) -> PathBuf {
        self.state_dir.join("ontology-inbox.json")
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.state_dir.join("ontology-steward.jsonl")
    }

    pub fn guard_rules_path(&self) -> PathBuf {
        self.state_dir.join("guard-rules.json")
    }

    pub fn load_state(&self) -> Result<OntologyStateDoc, OntologyError> {
        let path = self.state_path();
        if !path.exists() {
            return Ok(OntologyStateDoc::default());
        }
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_state(&self, state: &OntologyStateDoc) -> Result<(), OntologyError> {
        let bytes = serde_json::to_vec_pretty(state)?;
        atomic_write_0600(&self.state_path(), &bytes)
    }

    pub fn load_inbox(&self) -> Result<OntologyInboxStore, OntologyError> {
        let path = self.inbox_path();
        if !path.exists() {
            return Ok(OntologyInboxStore::default());
        }
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_inbox(&self, inbox: &OntologyInboxStore) -> Result<(), OntologyError> {
        let bytes = serde_json::to_vec_pretty(inbox)?;
        atomic_write_0600(&self.inbox_path(), &bytes)
    }

    pub fn load_guard_rules(&self) -> Result<GuardRulesStore, OntologyError> {
        let path = self.guard_rules_path();
        if !path.exists() {
            return Ok(GuardRulesStore::default());
        }
        let raw = fs::read_to_string(path)?;
        let mut store: GuardRulesStore = serde_json::from_str(&raw)?;
        for r in &mut store.rules {
            r.normalize();
        }
        Ok(store)
    }

    pub fn save_guard_rules(&self, store: &GuardRulesStore) -> Result<(), OntologyError> {
        validate_guard_records_policy(&store.rules)?;
        let bytes = serde_json::to_vec_pretty(store)?;
        atomic_write_0600(&self.guard_rules_path(), &bytes)
    }

    /// Merges discovered [`LinguistInboxCard`]s into `ontology-inbox.json`, honoring the
    /// Two-Rejection Circuit Breaker (`rejections >= 2` / `NeedsDecision` blocks automatic re-proposal).
    pub fn register_discovered_cards(
        &self,
        discovered: &[LinguistInboxCard],
    ) -> Result<OntologyInboxStore, OntologyError> {
        let mut inbox = self.load_inbox()?;
        for card in discovered {
            if let Some(existing) = inbox.cards.iter_mut().find(|c| {
                c.card_id == card.card_id
                    || c.candidate_id == card.candidate_id
                    || (c.target_taxonomy == card.target_taxonomy
                        && c.proposed_variant_id == card.proposed_variant_id)
            }) {
                if existing.rejections >= CIRCUIT_BREAKER_REJECTION_LIMIT
                    || existing.steward_state == StewardState::NeedsDecision
                {
                    existing.steward_state = StewardState::NeedsDecision;
                    continue;
                }
                if matches!(
                    existing.steward_state,
                    StewardState::Endorsed | StewardState::Auto
                ) {
                    continue;
                }
                existing.title = card.title.clone();
                existing.plain_summary = card.plain_summary.clone();
                existing.examples = card.examples.clone();
                existing.kpi_impact = card.kpi_impact.clone();
                existing.cue_keywords = card.cue_keywords.clone();
                existing.steward_state = card.steward_state;
            } else {
                inbox.cards.push(card.clone());
            }
        }
        self.save_inbox(&inbox)?;
        Ok(inbox)
    }

    /// Applies a human Steward action (`Endorse`, `Discuss`, `Dismiss`) to a card and logs
    /// the transition in `ontology-steward.jsonl`.
    pub fn apply_card_action(
        &self,
        card_id: &str,
        action: StewardAction,
        ts_iso: &str,
    ) -> Result<LinguistInboxCard, OntologyError> {
        self.apply_card_action_internal(card_id, action, None, ts_iso)
    }

    /// Endorses a card with an optional human note (resetting `rejections = 0` to unblock
    /// `NeedsDecision` cards).
    pub fn endorse_card_with_note(
        &self,
        card_id: &str,
        note: Option<&str>,
        ts_iso: &str,
    ) -> Result<LinguistInboxCard, OntologyError> {
        let cleaned = note.map(str::trim).filter(|s| !s.is_empty());
        self.apply_card_action_internal(card_id, StewardAction::Endorse, cleaned, ts_iso)
    }

    fn apply_card_action_internal(
        &self,
        card_id: &str,
        action: StewardAction,
        endorse_note: Option<&str>,
        ts_iso: &str,
    ) -> Result<LinguistInboxCard, OntologyError> {
        let mut inbox = self.load_inbox()?;
        let card = inbox
            .cards
            .iter_mut()
            .find(|c| c.card_id == card_id)
            .ok_or_else(|| {
                OntologyError::Validation(format!("inbox card `{card_id}` not found"))
            })?;

        let prev_state = card.steward_state;
        let (action_name, note_opt) = match &action {
            StewardAction::Endorse => {
                card.steward_state = StewardState::Endorsed;
                card.rejections = 0;
                if let Some(n) = endorse_note {
                    card.discussion_notes.push(format!("[endorsed] {n}"));
                }
                ("endorse", endorse_note.map(ToString::to_string))
            }
            StewardAction::Discuss { note } => {
                let trimmed = note.trim();
                if trimmed.is_empty() {
                    return Err(OntologyError::Validation(
                        "discuss action requires a non-empty note".to_string(),
                    ));
                }
                card.discussion_notes.push(trimmed.to_string());
                if card.steward_state != StewardState::NeedsDecision {
                    card.steward_state = StewardState::Discussing;
                }
                ("discuss", Some(trimmed.to_string()))
            }
            StewardAction::Dismiss { reason } => {
                card.rejections = card.rejections.saturating_add(1);
                let trimmed = reason.trim();
                if !trimmed.is_empty() {
                    card.discussion_notes
                        .push(format!("[dismissed] {trimmed}"));
                }
                if card.rejections >= CIRCUIT_BREAKER_REJECTION_LIMIT {
                    card.steward_state = StewardState::NeedsDecision;
                } else {
                    card.steward_state = StewardState::Dismissed;
                }
                (
                    "dismiss",
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    },
                )
            }
        };

        let next_state = card.steward_state;
        let rejections = card.rejections;
        let updated = card.clone();
        self.save_inbox(&inbox)?;

        append_jsonl_0600(
            &self.audit_log_path(),
            &StewardAuditEntry {
                ts: ts_iso.to_string(),
                card_id: card_id.to_string(),
                action: action_name.to_string(),
                note: note_opt,
                prev_state,
                next_state,
                rejections,
            },
        )?;

        Ok(updated)
    }

    /// Graduates an eligible card (`Endorsed`, or `Auto` under `StewardMode::Auto` without
    /// hitting the circuit breaker), checks the shadow graduation gate (`n_paired >= 30`,
    /// `kappa >= 0.85`, `inner_ring_v0_pass`), applies an additive `MINOR` bump with
    /// mandatory `parent` + `backward_bridge`, runs `check_continuity` to mint a
    /// `Verified<ContinuityReceipt>`, and atomically saves the updated schema & state.
    pub fn graduate_and_apply_to_schema(
        &self,
        card_id: &str,
        schema_path: &Path,
        base_spines: &[RawEventSpine],
        holdout_paths: &[PathBuf],
        lock_ctx: &ContinuityLockContext,
        ts_iso: &str,
    ) -> Result<GraduateApplyResult, OntologyError> {
        let state = self.load_state()?;
        let mut inbox = self.load_inbox()?;
        let card_idx = inbox
            .cards
            .iter()
            .position(|c| c.card_id == card_id)
            .ok_or_else(|| {
                OntologyError::Validation(format!("inbox card `{card_id}` not found"))
            })?;
        let card = inbox.cards[card_idx].clone();

        if card.steward_state == StewardState::NeedsDecision
            || card.rejections >= CIRCUIT_BREAKER_REJECTION_LIMIT
        {
            return Err(OntologyError::Validation(format!(
                "card `{card_id}` is locked in NeedsDecision by the Two-Rejection Circuit Breaker (rejections={}); explicit human endorsement is required",
                card.rejections
            )));
        }

        let eligible_by_state = card.steward_state == StewardState::Endorsed
            || (state.steward_mode == StewardMode::Auto
                && matches!(
                    card.steward_state,
                    StewardState::Propose | StewardState::Auto
                ));
        if !eligible_by_state {
            return Err(OntologyError::Validation(format!(
                "card `{card_id}` in state `{}` cannot be applied (requires Endorsed, or Auto mode with Propose/Auto state)",
                card.steward_state.as_str()
            )));
        }

        if !card.kpi_impact.inner_ring_v0_pass {
            return Err(OntologyError::InnerRingMutation(format!(
                "card `{card_id}` failed inner_ring_v0_pass shadow check"
            )));
        }
        if card.kpi_impact.n_paired < MIN_PAIRED_FOR_STATS {
            return Err(OntologyError::Validation(format!(
                "graduation gate requires n_paired >= {MIN_PAIRED_FOR_STATS}, got {}",
                card.kpi_impact.n_paired
            )));
        }
        if card.kpi_impact.kappa < DEFAULT_MIN_SHADOW_KAPPA {
            return Err(OntologyError::Validation(format!(
                "graduation gate requires Cohen's kappa >= {DEFAULT_MIN_SHADOW_KAPPA}, got {:.3}",
                card.kpi_impact.kappa
            )));
        }

        let base_schema = OntologySchema::from_toml_file(schema_path)?;
        base_schema.validate()?;
        let base_ver = base_schema.parsed_version()?;
        let new_ver = base_ver.bump_minor();

        let mut cand_schema = base_schema.clone();
        cand_schema.ontology.version = new_ver.to_string();
        cand_schema.ontology.previous_compatible = Some(base_ver.to_ont_tag());

        let tax = cand_schema
            .taxonomies
            .entry(card.target_taxonomy.clone())
            .or_insert_with(TaxonomySpec::default);

        if !tax.variants.iter().any(|v| v.id == card.parent_variant) {
            return Err(OntologyError::BackwardProjectionDrift(format!(
                "parent variant `{}` does not exist in taxonomy `{}`",
                card.parent_variant, card.target_taxonomy
            )));
        }
        if !tax
            .variants
            .iter()
            .any(|v| v.id == card.proposed_variant_id)
        {
            tax.variants.push(TaxonomyVariant {
                id: card.proposed_variant_id.clone(),
                parent: Some(card.parent_variant.clone()),
                label: card.title.clone(),
                since: new_ver.to_string(),
                discovered_by: Some("steward".to_string()),
                keywords: card.cue_keywords.clone(),
            });
        }

        cand_schema
            .backward_bridge
            .entry(card.target_taxonomy.clone())
            .or_default()
            .insert(card.proposed_variant_id.clone(), card.parent_variant.clone());

        let mut ctx = lock_ctx.clone();
        ctx.steward_mode = state.steward_mode;
        let receipt = check_continuity(
            &base_schema,
            &cand_schema,
            base_spines,
            holdout_paths,
            &ctx,
        )?;

        let toml_out = cand_schema.to_toml_string()?;
        atomic_write_0600(schema_path, toml_out.as_bytes())?;

        let prev_state = inbox.cards[card_idx].steward_state;
        inbox.cards[card_idx].steward_state = StewardState::Auto;
        self.save_inbox(&inbox)?;

        let mut next_state_doc = state;
        next_state_doc.ontology_semver = new_ver.to_ont_tag();
        next_state_doc.pinned_ontology_view = new_ver.to_ont_tag();
        next_state_doc.schema_path = Some(schema_path.display().to_string());
        next_state_doc.promotion_lock = Some(receipt.inner().promotion_lock.clone());
        self.save_state(&next_state_doc)?;

        append_jsonl_0600(
            &self.audit_log_path(),
            &StewardAuditEntry {
                ts: ts_iso.to_string(),
                card_id: card_id.to_string(),
                action: "apply".to_string(),
                note: Some(format!(
                    "graduated {} -> {}",
                    base_ver.to_ont_tag(),
                    new_ver.to_ont_tag()
                )),
                prev_state,
                next_state: StewardState::Auto,
                rejections: card.rejections,
            },
        )?;

        Ok(GraduateApplyResult {
            card_id: card_id.to_string(),
            previous_version: base_ver.to_ont_tag(),
            new_version: new_ver.to_ont_tag(),
            proposed_variant_id: card.proposed_variant_id,
            parent_variant: card.parent_variant,
            receipt,
        })
    }

    pub fn add_guard_rule(
        &self,
        spec: GuardRuleSpec,
        status: GuardRuleStatus,
    ) -> Result<GuardRulesStore, OntologyError> {
        let mut store = self.load_guard_rules()?;
        let rec = GuardRuleRecord::from_spec(spec, status);
        if let Some(existing) = store.rules.iter_mut().find(|r| r.id == rec.id) {
            *existing = rec;
        } else {
            store.rules.push(rec);
        }
        self.save_guard_rules(&store)?;
        Ok(store)
    }

    pub fn import_guard_csv_to_store(
        &self,
        csv_content: &str,
        default_kind: GuardRuleKind,
        since_ver: &str,
        status: GuardRuleStatus,
    ) -> Result<(usize, GuardRulesStore), OntologyError> {
        let parsed = import_guard_rules_csv(csv_content, default_kind, since_ver)?;
        let mut store = self.load_guard_rules()?;
        let mut added = 0usize;
        for spec in parsed {
            if let Some(existing) = store.rules.iter_mut().find(|r| r.id == spec.id) {
                *existing = GuardRuleRecord::from_spec(spec, status);
            } else {
                store.rules.push(GuardRuleRecord::from_spec(spec, status));
                added += 1;
            }
        }
        self.save_guard_rules(&store)?;
        Ok((added, store))
    }

    pub fn set_guard_rule_status(
        &self,
        rule_id: &str,
        status: GuardRuleStatus,
    ) -> Result<GuardRuleRecord, OntologyError> {
        let mut store = self.load_guard_rules()?;
        let pos = store
            .rules
            .iter()
            .position(|r| r.id == rule_id)
            .ok_or_else(|| {
                OntologyError::Validation(format!("guard rule `{rule_id}` not found"))
            })?;
        store.rules[pos].status = status;
        let updated = store.rules[pos].clone();
        self.save_guard_rules(&store)?;
        Ok(updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mine::KpiImpactSummary;
    use crate::spine::{IngestOptions, ingest_scrubbed_jsonl_line};
    use tempfile::TempDir;

    fn sample_card(id: &str, n_paired: usize, kappa: f64) -> LinguistInboxCard {
        LinguistInboxCard {
            schema: "alex.ontology.inbox.v1".to_string(),
            card_id: id.to_string(),
            candidate_id: format!("cand-{id}"),
            agent_id: "agent_alpha".to_string(),
            steward_state: StewardState::Propose,
            title: "Copay vs Deductible".to_string(),
            plain_summary: "Customers ask whether copay applies before deductible.".to_string(),
            target_taxonomy: "objection_type".to_string(),
            parent_variant: "price_objection".to_string(),
            proposed_variant_id: "copay_concern".to_string(),
            proposed_version: "ont-1.1.0".to_string(),
            cue_keywords: vec!["copay".to_string()],
            examples: vec!["user: Does copay apply?".to_string()],
            kpi_impact: KpiImpactSummary {
                support_count: 18,
                support_pct: 12.0,
                outcome_shift_text: "Completion shifts +14% when addressed".to_string(),
                mi_bits: 0.24,
                p_value: 0.002,
                cramer_v: 0.18,
                kappa,
                n_paired,
                inner_ring_v0_pass: true,
            },
            rejections: 0,
            discussion_notes: Vec::new(),
        }
    }

    #[test]
    fn zero_wildcard_and_disjoint_allow_deny_enforced() {
        let wildcard_preserve = GuardRuleSpec {
            id: "guard_preserve_wild".to_string(),
            kind: GuardRuleKind::Preserve,
            term: "*Hospital*".to_string(),
            human_label: "Hospital Wildcard".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: Some("1.0.0".to_string()),
        };
        assert!(matches!(
            validate_guard_rules_policy(&[wildcard_preserve]),
            Err(OntologyError::Validation(_))
        ));

        let bracket_glob_preserve = GuardRuleSpec {
            id: "guard_preserve_glob".to_string(),
            kind: GuardRuleKind::Preserve,
            term: "[a-z]plan".to_string(),
            human_label: "Bracket Glob".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: Some("1.0.0".to_string()),
        };
        assert!(matches!(
            validate_guard_rules_policy(&[bracket_glob_preserve]),
            Err(OntologyError::Validation(_))
        ));

        let allow_term = GuardRuleSpec {
            id: "guard_allow_doc".to_string(),
            kind: GuardRuleKind::Preserve,
            term: "CPF".to_string(),
            human_label: "Preserve CPF".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: None,
        };
        let deny_term = GuardRuleSpec {
            id: "guard_deny_doc".to_string(),
            kind: GuardRuleKind::Redact,
            term: "cpf".to_string(),
            human_label: "Redact CPF".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: None,
        };
        assert!(matches!(
            validate_guard_rules_policy(&[allow_term, deny_term]),
            Err(OntologyError::Validation(_))
        ));

        let allow_price = GuardRuleSpec {
            id: "guard_allow_price".to_string(),
            kind: GuardRuleKind::Preserve,
            term: "mensalidade".to_string(),
            human_label: "Preserve Mensalidade".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: None,
        };
        let tool_price = GuardRuleSpec {
            id: "guard_tool_price".to_string(),
            kind: GuardRuleKind::GroundFromTool,
            term: "mensalidade".to_string(),
            human_label: "Tool Mensalidade".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: None,
        };
        assert!(matches!(
            validate_guard_rules_policy(&[allow_price, tool_price]),
            Err(OntologyError::Validation(_))
        ));
    }

    #[test]
    fn assistant_only_preserve_never_suppresses_user_turn_redaction() {
        let bot_name_rule = GuardRuleSpec {
            id: "guard_preserve_bot_persona".to_string(),
            kind: GuardRuleKind::Preserve,
            term: "Clara".to_string(),
            human_label: "Bot Self Persona".to_string(),
            description: "Preserve agent persona name in assistant turns only".to_string(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::AssistantOnly,
            since: Some("1.0.0".to_string()),
        };
        let user_redact_rule = GuardRuleSpec {
            id: "guard_redact_customer_clara".to_string(),
            kind: GuardRuleKind::Redact,
            term: "Clara".to_string(),
            human_label: "Customer Name Redaction".to_string(),
            description: "Always redact customer first name in user turns".to_string(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::UserOnly,
            since: Some("1.0.0".to_string()),
        };
        // Disjoint role scopes validate cleanly.
        assert!(validate_guard_rules_policy(&[bot_name_rule.clone(), user_redact_rule]).is_ok());

        // Assistant turn preserves bot self-name, while user turn MUST NOT preserve it!
        assert!(should_preserve_term_for_role(
            "Clara",
            "assistant",
            std::slice::from_ref(&bot_name_rule)
        ));
        assert!(
            !should_preserve_term_for_role(
                "Clara",
                "user",
                std::slice::from_ref(&bot_name_rule)
            ),
            "assistant_only preserve rule must NEVER apply to a customer user turn"
        );
        assert_eq!(
            active_guard_rules_for_role("user", std::slice::from_ref(&bot_name_rule)).len(),
            0
        );
        assert_eq!(
            active_guard_rules_for_role("assistant", std::slice::from_ref(&bot_name_rule)).len(),
            1
        );
    }

    #[test]
    fn ground_from_tool_verifies_payload_or_emits_typed_slot() {
        let rule = GuardRuleSpec {
            id: "guard_tool_mensalidade".to_string(),
            kind: GuardRuleKind::GroundFromTool,
            term: "mensalidade".to_string(),
            human_label: "Valor da mensalidade".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::AssistantOnly,
            since: None,
        };
        let grounded_turn = RawTurn {
            index: 1,
            role: "assistant".to_string(),
            text: "A mensalidade fica R$ 249,90 neste plano.".to_string(),
            message_type: "text".to_string(),
            gap_sec: 1.0,
            latency_ms: None,
        };
        let tool_call = RawToolCall {
            turn_index: 1,
            call_id: "c1".to_string(),
            name: "quote".to_string(),
            arguments: serde_json::json!({}),
            ok: true,
            payload: serde_json::json!({ "mensalidade": "249,90", "annual": "1299,00" }),
        };

        let ok_res = verify_or_slot_tool_grounded_turn(
            &grounded_turn,
            std::slice::from_ref(&tool_call),
            std::slice::from_ref(&rule),
        );
        assert!(ok_res.text.contains("249,90"));
        assert_eq!(ok_res.grounded_values.len(), 1);
        assert!(ok_res.slotted_values.is_empty());

        let ungrounded_turn = RawTurn {
            index: 1,
            role: "assistant".to_string(),
            text: "A mensalidade fica R$ 199,00 aproximadamente.".to_string(),
            message_type: "text".to_string(),
            gap_sec: 1.0,
            latency_ms: None,
        };
        let slotted_res = verify_or_slot_tool_grounded_turn(
            &ungrounded_turn,
            std::slice::from_ref(&tool_call),
            std::slice::from_ref(&rule),
        );
        assert!(!slotted_res.text.contains("199,00"));
        assert!(slotted_res.text.contains("[SLOT_MENSALIDADE]"));
        assert_eq!(slotted_res.slotted_values, vec!["R$ 199,00".to_string()]);

        // Substring trap: "299,00" MUST NOT falsely match payload "1299,00".
        let substring_trap_turn = RawTurn {
            index: 1,
            role: "assistant".to_string(),
            text: "A mensalidade fica R$ 299,00.".to_string(),
            message_type: "text".to_string(),
            gap_sec: 1.0,
            latency_ms: None,
        };
        let trap_res = verify_or_slot_tool_grounded_turn(
            &substring_trap_turn,
            &[tool_call],
            &[rule],
        );
        assert!(!trap_res.text.contains("299,00"));
        assert!(trap_res.text.contains("[SLOT_MENSALIDADE]"));
        assert_eq!(trap_res.slotted_values, vec!["R$ 299,00".to_string()]);
    }

    #[test]
    fn guard_rule_record_accepts_web_app_json_parity_fields() {
        let raw_json = r#"{
            "schema": "alex.ontology.guard_rules.v1",
            "rules": [
                {
                    "kind": "preserve",
                    "term_or_description": "Rede Credenciada Alpha",
                    "title": "Rede Credenciada",
                    "source": "natural_language"
                },
                {
                    "id": "guard_redact_doc",
                    "kind": "redact",
                    "term": "documento",
                    "active": false
                }
            ]
        }"#;
        let mut store: GuardRulesStore = serde_json::from_str(raw_json).unwrap();
        for r in &mut store.rules {
            r.normalize();
        }
        assert_eq!(store.rules[0].term, "Rede Credenciada Alpha");
        assert_eq!(store.rules[0].human_label, "Rede Credenciada");
        assert_eq!(store.rules[0].source, GuardRuleSource::NaturalLanguagePtBr);
        assert_eq!(store.rules[0].status, GuardRuleStatus::Active);
        assert!(!store.rules[0].id.is_empty());
        assert_eq!(store.rules[1].status, GuardRuleStatus::Dismissed);
        assert!(validate_guard_records_policy(&store.rules).is_ok());
    }

    #[test]
    fn two_rejection_circuit_breaker_locks_until_explicit_endorsement() {
        let tmp = TempDir::new().unwrap();
        let store = StewardStore::new(tmp.path());
        let card = sample_card("card-001", 35, 0.91);
        store.register_discovered_cards(std::slice::from_ref(&card)).unwrap();

        let after_1 = store
            .apply_card_action(
                "card-001",
                StewardAction::Dismiss {
                    reason: "too broad".to_string(),
                },
                "2026-12-09T00:00:00Z",
            )
            .unwrap();
        assert_eq!(after_1.rejections, 1);
        assert_eq!(after_1.steward_state, StewardState::Dismissed);

        let after_2 = store
            .apply_card_action(
                "card-001",
                StewardAction::Dismiss {
                    reason: "still redundant".to_string(),
                },
                "2026-12-09T00:01:00Z",
            )
            .unwrap();
        assert_eq!(after_2.rejections, 2);
        assert_eq!(after_2.steward_state, StewardState::NeedsDecision);

        // Automatic re-discovery must NOT clear NeedsDecision.
        let inbox = store.register_discovered_cards(&[card]).unwrap();
        assert_eq!(inbox.cards[0].steward_state, StewardState::NeedsDecision);

        // Auto-apply is blocked while in NeedsDecision.
        let schema_path = tmp.path().join("schema.toml");
        let mut base = OntologySchema::canonical_minimal("support", Some("agent_alpha"));
        base.taxonomies.insert(
            "objection_type".to_string(),
            TaxonomySpec {
                variants: vec![TaxonomyVariant {
                    id: "price_objection".to_string(),
                    parent: None,
                    label: "Price".to_string(),
                    since: "1.0.0".to_string(),
                    discovered_by: None,
                    keywords: vec!["price".to_string()],
                }],
            },
        );
        fs::write(&schema_path, base.to_toml_string().unwrap()).unwrap();
        let line = r#"{"chat_key":"aaaa1111bbbb2222cccc","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"user","text":"price question"}]}"#;
        let spine = ingest_scrubbed_jsonl_line(line, &IngestOptions::default()).unwrap();

        assert!(
            store
                .graduate_and_apply_to_schema(
                    "card-001",
                    &schema_path,
                    std::slice::from_ref(&spine),
                    &[],
                    &ContinuityLockContext::default(),
                    "2026-12-09T00:02:00Z",
                )
                .is_err()
        );

        // Explicit human endorsement resets rejections=0 and unblocks graduation.
        let endorsed = store
            .endorse_card_with_note(
                "card-001",
                Some("confirmed by lead linguist"),
                "2026-12-09T00:03:00Z",
            )
            .unwrap();
        assert_eq!(endorsed.steward_state, StewardState::Endorsed);
        assert_eq!(endorsed.rejections, 0);

        let graduated = store
            .graduate_and_apply_to_schema(
                "card-001",
                &schema_path,
                &[spine],
                &[],
                &ContinuityLockContext::default(),
                "2026-12-09T00:04:00Z",
            )
            .unwrap();
        assert_eq!(graduated.new_version, "ont-1.1.0");
        assert_eq!(graduated.receipt.inner().historical_verdict_flips, 0);
    }
}
