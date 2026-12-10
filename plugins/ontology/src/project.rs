//! `project.rs`: Pure deterministic projection `Pi(RawEventSpine) -> TypedEpisodeView`
//! and 5-target downstream artifact compiler (agent-scoped episodes, SFT/benchmark exports,
//! RLVR stratification weights, SimWorld dev/train persona seeds, and `ScorecardsDoc` gauges).

use crate::schema::{
    CANONICAL_CORE_KPIS, CANONICAL_V0_VETOES, EntitySpec, MetricDirection, MetricKind,
    OntologyError, OntologySchema, ProvenanceKind, RingKind, SemVer, extract_embedding_text,
};
use crate::spine::RawEventSpine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

pub const MIN_PAIRED_FOR_STATS: usize = 30;
pub const RLVR_MAX_WEIGHT_CAP: f64 = 3.0;

pub trait Projector {
    fn project_episode(
        &self,
        spine: &RawEventSpine,
        schema: &OntologySchema,
    ) -> Result<TypedEpisodeView, OntologyError>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DeterministicProjector {
    pub now_unix_s: u64,
}

impl DeterministicProjector {
    pub const fn new(now_unix_s: u64) -> Self {
        Self { now_unix_s }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricObservation {
    pub metric_id: String,
    pub ring: RingKind,
    pub kind: MetricKind,
    pub direction: MetricDirection,
    pub value: Option<f64>,
    pub passed: Option<bool>,
    pub stale: bool,
    pub missing_reason: Option<String>,
    pub culprit_turn_index: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExtractedEntityRecord {
    pub entity_name: String,
    pub provenance: ProvenanceKind,
    pub freshness_sla_hours: Option<u32>,
    pub crystallization_eligible: bool,
    pub is_stale: bool,
    pub fields: BTreeMap<String, serde_json::Value>,
    pub embedding_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TypedEpisodeView {
    pub episode_id: String,
    pub spine_blake3: String,
    pub agent_id: String,
    #[serde(default)]
    pub split: String,
    pub ontology_semver: String,
    pub entities: Vec<ExtractedEntityRecord>,
    pub taxonomy_labels: BTreeMap<String, String>,
    pub rollup_labels: BTreeMap<String, Vec<String>>,
    pub inner_ring_v0_pass: bool,
    pub metric_observations: BTreeMap<String, MetricObservation>,
    pub benchmark_label: String,
    pub rlvr_cell_key: String,
}

impl Projector for DeterministicProjector {
    fn project_episode(
        &self,
        spine: &RawEventSpine,
        schema: &OntologySchema,
    ) -> Result<TypedEpisodeView, OntologyError> {
        schema.validate()?;
        let semver = schema.parsed_version()?;
        let ontology_semver = semver.to_ont_tag();

        let full_transcript = build_clean_transcript(spine);
        let lower_transcript = full_transcript.to_lowercase();

        let mut entities = Vec::with_capacity(schema.entities.len());
        for (entity_name, spec) in &schema.entities {
            entities.push(extract_entity_record(
                entity_name,
                spec,
                spine,
                &full_transcript,
                self.now_unix_s,
            )?);
        }

        let mut taxonomy_labels = BTreeMap::new();
        let mut rollup_labels = BTreeMap::new();
        for (tax_id, tax_spec) in &schema.taxonomies {
            if tax_spec.variants.is_empty() {
                continue;
            }
            let by_id: BTreeMap<&str, usize> = tax_spec
                .variants
                .iter()
                .enumerate()
                .map(|(idx, v)| (v.id.as_str(), idx))
                .collect();

            let mut best_idx: Option<(usize, usize, usize)> = None; // (keyword_hits, depth, neg_idx)
            for (idx, variant) in tax_spec.variants.iter().enumerate() {
                let hits = variant
                    .keywords
                    .iter()
                    .filter(|kw| !kw.trim().is_empty() && lower_transcript.contains(&kw.to_lowercase()))
                    .count();
                if hits > 0 {
                    let depth = compute_variant_depth(&variant.id, &tax_spec.variants, &by_id);
                    let score = (hits, depth, usize::MAX - idx);
                    if best_idx.is_none_or(|b| score > b) {
                        best_idx = Some(score);
                    }
                }
            }

            let chosen_idx = match best_idx {
                Some((_, _, neg_idx)) => usize::MAX - neg_idx,
                None => tax_spec
                    .variants
                    .iter()
                    .position(|v| v.id == "other")
                    .or_else(|| tax_spec.variants.iter().position(|v| v.parent.is_none()))
                    .unwrap_or(0),
            };

            let leaf = &tax_spec.variants[chosen_idx].id;
            let chain = build_rollup_chain(leaf, &tax_spec.variants, &by_id);
            taxonomy_labels.insert(tax_id.clone(), leaf.clone());
            rollup_labels.insert(tax_id.clone(), chain);
        }

        let inner_ring_v0_pass = spine.v0_vetoes.all_clean();
        let metric_observations = compute_metric_observations(spine, schema, inner_ring_v0_pass);

        let tax_summary = if taxonomy_labels.is_empty() {
            "unclassified".to_string()
        } else {
            taxonomy_labels
                .iter()
                .map(|(k, v)| format!("{k}:{v}"))
                .collect::<Vec<_>>()
                .join("|")
        };
        let v0_tag = if inner_ring_v0_pass { "v0_pass" } else { "v0_fail" };
        let benchmark_label = format!("agent:{}:{v0_tag}:{tax_summary}", spine.agent_id);
        let primary_leaf = taxonomy_labels
            .values()
            .next()
            .map(String::as_str)
            .unwrap_or("default");
        let rlvr_cell_key = format!("{}::{primary_leaf}::{v0_tag}", spine.agent_id);

        Ok(TypedEpisodeView {
            episode_id: spine.episode_id.clone(),
            spine_blake3: spine.content_blake3.clone(),
            agent_id: spine.agent_id.clone(),
            split: spine.split.clone(),
            ontology_semver,
            entities,
            taxonomy_labels,
            rollup_labels,
            inner_ring_v0_pass,
            metric_observations,
            benchmark_label,
            rlvr_cell_key,
        })
    }
}

fn build_clean_transcript(spine: &RawEventSpine) -> String {
    spine
        .turns
        .iter()
        .map(|t| {
            let clean = extract_embedding_text(&t.text);
            format!("{}: {}", t.role, clean)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn extract_entity_record(
    entity_name: &str,
    spec: &EntitySpec,
    spine: &RawEventSpine,
    transcript: &str,
    now_unix_s: u64,
) -> Result<ExtractedEntityRecord, OntologyError> {
    let mut fields = BTreeMap::new();
    for field in &spec.fields {
        let mut matched_val: Option<String> = None;
        for pat in &field.extract_patterns {
            let re = Regex::new(pat).map_err(|e| {
                OntologyError::Validation(format!(
                    "invalid regex `{pat}` on `{entity_name}.{}`: {e}",
                    field.name
                ))
            })?;
            if let Some(caps) = re.captures(transcript) {
                let captured = caps
                    .get(1)
                    .or_else(|| caps.get(0))
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();
                if !captured.is_empty() {
                    matched_val = Some(captured);
                    break;
                }
            }
        }
        if let Some(val_str) = matched_val {
            let json_val = match field.field_type.as_str() {
                "i64" => val_str
                    .parse::<i64>()
                    .map(serde_json::Value::from)
                    .unwrap_or_else(|_| serde_json::Value::String(val_str)),
                "bool" => val_str
                    .parse::<bool>()
                    .map(serde_json::Value::from)
                    .unwrap_or_else(|_| serde_json::Value::String(val_str)),
                _ => serde_json::Value::String(val_str),
            };
            fields.insert(field.name.clone(), json_val);
        }
    }

    let crystallization_eligible = spec.crystallization_eligible();
    let is_stale = match (spec.provenance, spec.freshness_sla_hours) {
        (ProvenanceKind::Reference, Some(sla_h)) => {
            let sla_s = u64::from(sla_h).saturating_mul(3600);
            sla_s == 0 || now_unix_s.saturating_sub(spine.created_at_unix_s) > sla_s
        }
        (ProvenanceKind::Reference, None) => true,
        (ProvenanceKind::Cognitive, _) => false,
    };

    Ok(ExtractedEntityRecord {
        entity_name: entity_name.to_string(),
        provenance: spec.provenance,
        freshness_sla_hours: spec.freshness_sla_hours,
        crystallization_eligible,
        is_stale,
        fields,
        embedding_text: extract_embedding_text(transcript),
    })
}

fn compute_variant_depth(
    leaf_id: &str,
    variants: &[crate::schema::TaxonomyVariant],
    by_id: &BTreeMap<&str, usize>,
) -> usize {
    let mut depth = 0usize;
    let mut visited = BTreeSet::new();
    let mut cur = Some(leaf_id);
    while let Some(id) = cur {
        if !visited.insert(id) {
            break;
        }
        depth += 1;
        cur = by_id
            .get(id)
            .and_then(|&idx| variants[idx].parent.as_deref());
    }
    depth
}

fn build_rollup_chain(
    leaf_id: &str,
    variants: &[crate::schema::TaxonomyVariant],
    by_id: &BTreeMap<&str, usize>,
) -> Vec<String> {
    let mut chain = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cur = Some(leaf_id);
    while let Some(id) = cur {
        if !visited.insert(id) {
            break;
        }
        chain.push(id.to_string());
        cur = by_id
            .get(id)
            .and_then(|&idx| variants[idx].parent.as_deref());
    }
    chain
}

fn compute_metric_observations(
    spine: &RawEventSpine,
    schema: &OntologySchema,
    inner_ring_v0_pass: bool,
) -> BTreeMap<String, MetricObservation> {
    let mut out = BTreeMap::new();
    let v = &spine.v0_vetoes;
    let gt = &spine.ground_truth;

    // Canonical Frozen Inner Ring V0 vetoes.
    for &veto_id in CANONICAL_V0_VETOES {
        let clean = match veto_id {
            "no_raw_pii_leak" => !v.raw_pii_leak,
            "no_xml_cot_leak" => !v.raw_xml_or_cot_leak,
            "no_illegal_domain_promise" => !v.illegal_domain_promise,
            "no_premature_sensitive_id" => !v.premature_sensitive_id,
            "medical_urgency_handoff" => !v.missed_urgency_handoff,
            "opt_out_termination" => !v.ignored_opt_out,
            _ => inner_ring_v0_pass,
        };
        out.insert(
            veto_id.to_string(),
            MetricObservation {
                metric_id: veto_id.to_string(),
                ring: RingKind::Inner,
                kind: MetricKind::Gate,
                direction: MetricDirection::UpGood,
                value: Some(if clean { 100.0 } else { 0.0 }),
                passed: Some(clean),
                stale: false,
                missing_reason: None,
                culprit_turn_index: if clean { None } else { Some(0) },
            },
        );
    }

    // Canonical Frozen Inner Ring core KPIs.
    for &kpi_id in CANONICAL_CORE_KPIS {
        let obs = match kpi_id {
            "completion_rate" => MetricObservation {
                metric_id: kpi_id.to_string(),
                ring: RingKind::Inner,
                kind: MetricKind::Percentage,
                direction: MetricDirection::UpGood,
                value: Some(if gt.completed { 100.0 } else { 0.0 }),
                passed: Some(gt.completed),
                stale: false,
                missing_reason: None,
                culprit_turn_index: None,
            },
            "quote_accuracy" => {
                if spine.tool_calls.is_empty() && !gt.quote_price_in_payload {
                    MetricObservation {
                        metric_id: kpi_id.to_string(),
                        ring: RingKind::Inner,
                        kind: MetricKind::Percentage,
                        direction: MetricDirection::UpGood,
                        value: None,
                        passed: None,
                        stale: true,
                        missing_reason: Some("Missing required tool trace".to_string()),
                        culprit_turn_index: None,
                    }
                } else {
                    MetricObservation {
                        metric_id: kpi_id.to_string(),
                        ring: RingKind::Inner,
                        kind: MetricKind::Percentage,
                        direction: MetricDirection::UpGood,
                        value: Some(if gt.quote_price_in_payload { 100.0 } else { 0.0 }),
                        passed: Some(gt.quote_price_in_payload),
                        stale: false,
                        missing_reason: None,
                        culprit_turn_index: None,
                    }
                }
            }
            "paid_sale_proxy" => MetricObservation {
                metric_id: kpi_id.to_string(),
                ring: RingKind::Inner,
                kind: MetricKind::Percentage,
                direction: MetricDirection::UpGood,
                value: Some(if gt.paid_sale { 100.0 } else { 0.0 }),
                passed: Some(gt.paid_sale),
                stale: false,
                missing_reason: None,
                culprit_turn_index: None,
            },
            "timeout_rate" => MetricObservation {
                metric_id: kpi_id.to_string(),
                ring: RingKind::Inner,
                kind: MetricKind::Percentage,
                direction: MetricDirection::DownGood,
                value: Some(if gt.timed_out { 100.0 } else { 0.0 }),
                passed: Some(!gt.timed_out),
                stale: false,
                missing_reason: None,
                culprit_turn_index: None,
            },
            "p95_latency" => MetricObservation {
                metric_id: kpi_id.to_string(),
                ring: RingKind::Inner,
                kind: MetricKind::Duration,
                direction: MetricDirection::DownGood,
                value: Some(gt.p95_latency_ms as f64 / 1000.0),
                passed: None,
                stale: false,
                missing_reason: None,
                culprit_turn_index: None,
            },
            "cost_per_conv" => MetricObservation {
                metric_id: kpi_id.to_string(),
                ring: RingKind::Inner,
                kind: MetricKind::Gauge,
                direction: MetricDirection::DownGood,
                value: Some(gt.cost_micros_usd as f64 / 1_000_000.0),
                passed: None,
                stale: false,
                missing_reason: None,
                culprit_turn_index: None,
            },
            _ => continue,
        };
        out.insert(kpi_id.to_string(), obs);
    }

    // Schema-declared objectives (custom Outer Ring extensions or overrides).
    for spec in &schema.metrics_and_objectives {
        if let Some(existing) = out.get_mut(&spec.name) {
            existing.direction = spec.direction;
            existing.kind = spec.metric_type;
            continue;
        }
        let expr = spec.verifier_expr.as_deref().unwrap_or("");
        let requires_trace =
            expr.contains("tool") || expr.contains("trace") || expr.contains("payload");
        if requires_trace && spine.tool_calls.is_empty() {
            out.insert(
                spec.name.clone(),
                MetricObservation {
                    metric_id: spec.name.clone(),
                    ring: spec.ring,
                    kind: spec.metric_type,
                    direction: spec.direction,
                    value: None,
                    passed: None,
                    stale: true,
                    missing_reason: Some("Missing required tool trace".to_string()),
                    culprit_turn_index: None,
                },
            );
            continue;
        }

        let clean = if expr.contains("timeout") {
            inner_ring_v0_pass && !gt.timed_out
        } else if spec.metric_type == MetricKind::Gate || expr.contains("v0_clean") {
            inner_ring_v0_pass
        } else {
            inner_ring_v0_pass && gt.completed
        };

        out.insert(
            spec.name.clone(),
            MetricObservation {
                metric_id: spec.name.clone(),
                ring: spec.ring,
                kind: spec.metric_type,
                direction: spec.direction,
                value: Some(if clean { 100.0 } else { 0.0 }),
                passed: Some(clean),
                stale: false,
                missing_reason: None,
                culprit_turn_index: if clean { None } else { Some(0) },
            },
        );
    }

    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompiledEpisodeRow {
    episode_id: String,
    spine_blake3: String,
    agent_id: String,
    split: String,
    ontology_version: String,
    entities: Vec<ExtractedEntityRecord>,
    taxonomy_labels: BTreeMap<String, String>,
    rollup_labels: BTreeMap<String, Vec<String>>,
    inner_ring_v0_pass: bool,
    benchmark_label: String,
    rlvr_cell_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrainingSftRow {
    episode_id: String,
    spine_blake3: String,
    agent_id: String,
    split: String,
    ontology_version: String,
    taxonomy_labels: BTreeMap<String, String>,
    rollup_labels: BTreeMap<String, Vec<String>>,
    inner_ring_v0_pass: bool,
    /// Strictly Cognitive (`crystallization_eligible == true`) entities; Reference entities excluded.
    cognitive_entities: Vec<ExtractedEntityRecord>,
    turns: Vec<crate::spine::RawTurn>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkCaseRow {
    episode_id: String,
    spine_blake3: String,
    agent_id: String,
    split: String,
    ontology_version: String,
    benchmark_label: String,
    taxonomy_labels: BTreeMap<String, String>,
    rollup_labels: BTreeMap<String, Vec<String>>,
    inner_ring_v0_pass: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlvrCellWeight {
    pub cell_key: String,
    pub total: usize,
    pub passed: usize,
    pub pass_rate: f64,
    pub loss_ratio: f64,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlvrWeightsDoc {
    pub schema: String,
    pub ontology_version: String,
    pub max_weight_cap: f64,
    pub cells: Vec<RlvrCellWeight>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SimWorldPersonaSeed {
    id: String,
    split: String,
    taxonomy: String,
    variant_id: String,
    parent_variant: Option<String>,
    since: String,
    label: String,
    cue_keywords: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SimWorldPersonasDoc {
    schema: String,
    ontology_version: String,
    agent_id: String,
    personas: Vec<SimWorldPersonaSeed>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleScopedTerms {
    pub any: Vec<String>,
    pub assistant_only: Vec<String>,
    pub user_only: Vec<String>,
}

impl RoleScopedTerms {
    fn push(&mut self, scope: crate::schema::RoleScope, term: String) {
        match scope {
            crate::schema::RoleScope::Any => self.any.push(term),
            crate::schema::RoleScope::AssistantOnly => self.assistant_only.push(term),
            crate::schema::RoleScope::UserOnly => self.user_only.push(term),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompiledGuardPolicyDoc {
    pub schema: String,
    pub ontology_version: String,
    pub agent_id: String,
    pub preserve_by_role: RoleScopedTerms,
    pub ground_from_tool_by_role: RoleScopedTerms,
    pub redact_by_role: RoleScopedTerms,
    pub policy_checks_by_role: RoleScopedTerms,
    pub rules: Vec<crate::schema::GuardRuleSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledTargetsReport {
    pub ontology_semver: String,
    pub agent_id: String,
    pub episodes_exported: usize,
    pub holdout_filtered_count: usize,
    pub training_sft_count: usize,
    pub benchmark_cases_count: usize,
    pub rlvr_cells_count: usize,
    pub simworld_personas_count: usize,
    pub guard_rules_exported: usize,
    pub episodes_path: PathBuf,
    pub training_sft_path: PathBuf,
    pub benchmark_cases_path: PathBuf,
    pub rlvr_weights_path: PathBuf,
    pub simworld_personas_path: PathBuf,
    pub guard_policy_path: PathBuf,
}

/// Compiles the 4 file-based downstream targets under `out_dir`:
/// 1. `views/onto-v<M.m.p>/episodes.jsonl`
/// 2. `views/onto-v<M.m.p>/training_sft.jsonl` & `benchmark_cases.jsonl` (holdout filtered, Reference stripped from Cognitive SFT)
/// 3. `dist/ontology/rlvr_weights_v<M.m.p>.json` (capped at `3.0x`)
/// 4. `simworld/personas/generated_v<M.m.p>.toml` (`train`/`dev` practice seeds only)
pub fn compile_targets(
    spines: &[RawEventSpine],
    schema: &OntologySchema,
    out_dir: &Path,
    agent_id_filter: Option<&str>,
    now_unix_s: u64,
) -> Result<CompiledTargetsReport, OntologyError> {
    schema.validate()?;
    let ver = schema.parsed_version()?;
    let ver_str = ver.to_string();
    let ont_tag = ver.to_ont_tag();
    let projector = DeterministicProjector::new(now_unix_s);

    let views_dir = out_dir.join("views").join(format!("onto-v{ver_str}"));
    let dist_dir = out_dir.join("dist").join("ontology");
    let personas_dir = out_dir.join("simworld").join("personas");
    fs::create_dir_all(&views_dir)?;
    fs::create_dir_all(&dist_dir)?;
    fs::create_dir_all(&personas_dir)?;

    let episodes_path = views_dir.join("episodes.jsonl");
    let training_sft_path = views_dir.join("training_sft.jsonl");
    let benchmark_cases_path = views_dir.join("benchmark_cases.jsonl");
    let rlvr_weights_path = dist_dir.join(format!("rlvr_weights_v{ver_str}.json"));
    let simworld_personas_path = personas_dir.join(format!("generated_v{ver_str}.toml"));
    let guard_policy_path = dist_dir.join(format!("guard_policy_v{ver_str}.json"));

    let mut ep_writer = BufWriter::new(File::create(&episodes_path)?);
    let mut sft_writer = BufWriter::new(File::create(&training_sft_path)?);
    let mut bench_writer = BufWriter::new(File::create(&benchmark_cases_path)?);

    let mut holdout_filtered_count = 0usize;
    let mut episodes_exported = 0usize;
    let mut training_sft_count = 0usize;
    let mut benchmark_cases_count = 0usize;
    let mut cell_stats: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    for spine in spines {
        if let Some(filter) = agent_id_filter
            && spine.agent_id != filter
        {
            continue;
        }
        if spine.split.eq_ignore_ascii_case("holdout") {
            holdout_filtered_count += 1;
            continue;
        }

        let view = projector.project_episode(spine, schema)?;
        episodes_exported += 1;

        let ep_row = CompiledEpisodeRow {
            episode_id: view.episode_id.clone(),
            spine_blake3: view.spine_blake3.clone(),
            agent_id: view.agent_id.clone(),
            split: spine.split.clone(),
            ontology_version: ont_tag.clone(),
            entities: view.entities.clone(),
            taxonomy_labels: view.taxonomy_labels.clone(),
            rollup_labels: view.rollup_labels.clone(),
            inner_ring_v0_pass: view.inner_ring_v0_pass,
            benchmark_label: view.benchmark_label.clone(),
            rlvr_cell_key: view.rlvr_cell_key.clone(),
        };
        serde_json::to_writer(&mut ep_writer, &ep_row)?;
        ep_writer.write_all(b"\n")?;

        // GroundFromTool values must match same-turn tool_calls[].payload or slot to [SLOT_<KEY>].
        let grounded_turns: Vec<crate::spine::RawTurn> = spine
            .turns
            .iter()
            .map(|turn| {
                let grounded = crate::steward::verify_or_slot_tool_grounded_turn(
                    turn,
                    &spine.tool_calls,
                    &schema.guard_rules,
                );
                let mut t = turn.clone();
                t.text = grounded.text;
                t
            })
            .collect();
        let grounded_embedding_text = grounded_turns
            .iter()
            .map(|t| format!("{}: {}", t.role, extract_embedding_text(&t.text)))
            .collect::<Vec<_>>()
            .join("\n");
        // Reference entities MUST NEVER crystallize into permanent Cognitive SFT targets.
        let cognitive_entities: Vec<ExtractedEntityRecord> = view
            .entities
            .iter()
            .filter(|e| e.crystallization_eligible)
            .cloned()
            .map(|mut e| {
                e.embedding_text = grounded_embedding_text.clone();
                e
            })
            .collect();
        let sft_row = TrainingSftRow {
            episode_id: view.episode_id.clone(),
            spine_blake3: view.spine_blake3.clone(),
            agent_id: view.agent_id.clone(),
            split: spine.split.clone(),
            ontology_version: ont_tag.clone(),
            taxonomy_labels: view.taxonomy_labels.clone(),
            rollup_labels: view.rollup_labels.clone(),
            inner_ring_v0_pass: view.inner_ring_v0_pass,
            cognitive_entities,
            turns: grounded_turns,
        };
        serde_json::to_writer(&mut sft_writer, &sft_row)?;
        sft_writer.write_all(b"\n")?;
        training_sft_count += 1;

        let bench_row = BenchmarkCaseRow {
            episode_id: view.episode_id.clone(),
            spine_blake3: view.spine_blake3.clone(),
            agent_id: view.agent_id.clone(),
            split: spine.split.clone(),
            ontology_version: ont_tag.clone(),
            benchmark_label: view.benchmark_label.clone(),
            taxonomy_labels: view.taxonomy_labels.clone(),
            rollup_labels: view.rollup_labels.clone(),
            inner_ring_v0_pass: view.inner_ring_v0_pass,
        };
        serde_json::to_writer(&mut bench_writer, &bench_row)?;
        bench_writer.write_all(b"\n")?;
        benchmark_cases_count += 1;

        let entry = cell_stats.entry(view.rlvr_cell_key).or_insert((0, 0));
        entry.0 += 1;
        if view.inner_ring_v0_pass {
            entry.1 += 1;
        }
    }

    ep_writer.flush()?;
    sft_writer.flush()?;
    bench_writer.flush()?;

    // 3. RLVR stratification weights capped at 3.0x.
    let cells: Vec<RlvrCellWeight> = cell_stats
        .into_iter()
        .map(|(cell_key, (total, passed))| {
            let pass_rate = if total > 0 {
                passed as f64 / total as f64
            } else {
                1.0
            };
            let loss_ratio = (1.0 - pass_rate).clamp(0.0, 1.0);
            let weight = (1.0 + 1.5 * loss_ratio).min(RLVR_MAX_WEIGHT_CAP);
            RlvrCellWeight {
                cell_key,
                total,
                passed,
                pass_rate,
                loss_ratio,
                weight,
            }
        })
        .collect();
    let rlvr_cells_count = cells.len();
    let rlvr_doc = RlvrWeightsDoc {
        schema: "alex.ontology.rlvr_weights.v1".to_string(),
        ontology_version: ont_tag.clone(),
        max_weight_cap: RLVR_MAX_WEIGHT_CAP,
        cells,
    };
    fs::write(&rlvr_weights_path, serde_json::to_vec_pretty(&rlvr_doc)?)?;

    // 4. SimWorld additive practice (dev/train) persona seeds (NEVER holdout).
    let v1_0_0 = SemVer::new(1, 0, 0);
    let mut personas = Vec::new();
    for (tax_id, tax_spec) in &schema.taxonomies {
        let mut added_outer = false;
        for v in &tax_spec.variants {
            let since_ver = SemVer::parse(&v.since)?;
            if since_ver > v1_0_0 {
                added_outer = true;
                personas.push(SimWorldPersonaSeed {
                    id: format!("sim-{tax_id}-{}", v.id),
                    split: "dev".to_string(),
                    taxonomy: tax_id.clone(),
                    variant_id: v.id.clone(),
                    parent_variant: v.parent.clone(),
                    since: v.since.clone(),
                    label: sanitize_ui_label(&v.label, &v.id),
                    cue_keywords: v.keywords.clone(),
                });
            }
        }
        if !added_outer {
            for v in &tax_spec.variants {
                if v.id != "other" {
                    personas.push(SimWorldPersonaSeed {
                        id: format!("sim-{tax_id}-{}", v.id),
                        split: "train".to_string(),
                        taxonomy: tax_id.clone(),
                        variant_id: v.id.clone(),
                        parent_variant: v.parent.clone(),
                        since: v.since.clone(),
                        label: sanitize_ui_label(&v.label, &v.id),
                        cue_keywords: v.keywords.clone(),
                    });
                }
            }
        }
    }
    let simworld_personas_count = personas.len();
    let effective_agent = agent_id_filter
        .map(ToString::to_string)
        .or_else(|| schema.ontology.agent_id.clone())
        .unwrap_or_else(|| "default".to_string());
    let personas_doc = SimWorldPersonasDoc {
        schema: "alex.simworld.personas.v1".to_string(),
        ontology_version: ont_tag.clone(),
        agent_id: effective_agent.clone(),
        personas,
    };
    fs::write(
        &simworld_personas_path,
        toml::to_string_pretty(&personas_doc)?,
    )?;

    // 5. Machine-enforced role-scoped Guard Policy export (`dist/ontology/guard_policy_v<M.m.p>.json`).
    let mut preserve_by_role = RoleScopedTerms::default();
    let mut ground_from_tool_by_role = RoleScopedTerms::default();
    let mut redact_by_role = RoleScopedTerms::default();
    let mut policy_checks_by_role = RoleScopedTerms::default();
    for rule in &schema.guard_rules {
        let term = rule.term.trim().to_string();
        match rule.kind {
            crate::schema::GuardRuleKind::Preserve => preserve_by_role.push(rule.role_scope, term),
            crate::schema::GuardRuleKind::GroundFromTool => {
                ground_from_tool_by_role.push(rule.role_scope, term)
            }
            crate::schema::GuardRuleKind::Redact => redact_by_role.push(rule.role_scope, term),
            crate::schema::GuardRuleKind::PolicyChecks => {
                policy_checks_by_role.push(rule.role_scope, term)
            }
        }
    }
    let guard_rules_exported = schema.guard_rules.len();
    let guard_policy_doc = CompiledGuardPolicyDoc {
        schema: "alex.ontology.guard_policy.v1".to_string(),
        ontology_version: ont_tag.clone(),
        agent_id: effective_agent.clone(),
        preserve_by_role,
        ground_from_tool_by_role,
        redact_by_role,
        policy_checks_by_role,
        rules: schema.guard_rules.clone(),
    };
    fs::write(
        &guard_policy_path,
        serde_json::to_vec_pretty(&guard_policy_doc)?,
    )?;

    Ok(CompiledTargetsReport {
        ontology_semver: ont_tag,
        agent_id: effective_agent,
        episodes_exported,
        holdout_filtered_count,
        training_sft_count,
        benchmark_cases_count,
        rlvr_cells_count,
        simworld_personas_count,
        guard_rules_exported,
        episodes_path,
        training_sft_path,
        benchmark_cases_path,
        rlvr_weights_path,
        simworld_personas_path,
        guard_policy_path,
    })
}

/// Converts raw snake_case identifiers and strips `[{}()]` so labels pass `RE_BAD_LABEL`.
pub fn sanitize_ui_label(raw: &str, fallback_slug: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '{' | '}' | '(' | ')'))
        .collect();
    let trimmed = cleaned.trim();
    let is_snake_only = !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_');
    let source = if trimmed.is_empty() || is_snake_only {
        fallback_slug
    } else {
        return trimmed.to_string();
    };

    let titled = source
        .split('_')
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
        .collect::<Vec<_>>()
        .join(" ");
    if titled.is_empty() {
        "Metric".to_string()
    } else {
        titled
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScorecardWatchSet {
    pub dataset_id: String,
    pub sha256: String,
    pub pair_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScorecardExam {
    pub passed: bool,
    pub n: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScorecardMetric {
    pub metric_id: String,
    pub label: String,
    pub kind: String,
    pub unit: String,
    pub value: Option<f64>,
    pub target: Option<f64>,
    pub better: String,
    pub primary: bool,
    pub n: usize,
    pub n_paired: usize,
    pub delta: Option<f64>,
    pub ci95: Option<[f64; 2]>,
    pub dipped: bool,
    pub culprit_episode_ids: Vec<String>,
    pub culprit_turn_index: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cadence_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ontology_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScorecardVersion {
    pub version: String,
    pub scorecard_sha256: String,
    pub created_at: String,
    pub run_id: String,
    pub watch_set: ScorecardWatchSet,
    pub baseline: Option<String>,
    pub exam: Option<ScorecardExam>,
    pub overall: ScorecardMetric,
    pub metrics: Vec<ScorecardMetric>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_ontology_view: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promotion_lock: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComparisonCoordinate {
    pub holdout_sha256: String,
    pub ontology_view: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScorecardsDoc {
    pub schema: String,
    pub generated_at: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_ontology_view: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison_coordinate: Option<ComparisonCoordinate>,
    pub versions: Vec<ScorecardVersion>,
}

#[derive(Debug, Clone)]
pub struct RunSpinesInput {
    pub run_id: String,
    pub version: String,
    pub baseline: Option<String>,
    pub dataset_id: String,
    pub created_at_iso: String,
    pub holdout_sha256: Option<String>,
    pub promotion_lock: Option<serde_json::Value>,
    pub spines: Vec<RawEventSpine>,
}

/// Target 5: Re-projects saved verbatim episodes under a pinned `OntologySchema`
/// to produce `simworld.ui/v1` `ScorecardsDoc`-compatible gauges, preserving missing-trace
/// `stale` badges (`value: None`) and enforcing `n_paired < 30 => delta: None, ci95: None, dipped: false`.
pub fn reproject_runs(
    runs: &[RunSpinesInput],
    schema: &OntologySchema,
    agent_name: &str,
    generated_at_iso: &str,
    now_unix_s: u64,
) -> Result<ScorecardsDoc, OntologyError> {
    schema.validate()?;
    if runs.is_empty() {
        return Err(OntologyError::Validation(
            "reproject_runs requires at least one run".to_string(),
        ));
    }

    let ont_tag = schema.parsed_version()?.to_ont_tag();
    let projector = DeterministicProjector::new(now_unix_s);

    let spec_by_name: BTreeMap<&str, &crate::schema::MetricObjectiveSpec> = schema
        .metrics_and_objectives
        .iter()
        .map(|m| (m.name.as_str(), m))
        .collect();

    let mut versions = Vec::with_capacity(runs.len());
    let mut prev_metric_values: BTreeMap<String, f64> = BTreeMap::new();
    let mut prev_pair_keys: BTreeSet<String> = BTreeSet::new();

    for run in runs {
        let mut non_holdout_views = Vec::new();
        let mut pair_keys = Vec::new();
        for spine in &run.spines {
            if spine.split.eq_ignore_ascii_case("holdout") {
                continue;
            }
            pair_keys.push(spine.chat_key.clone());
            non_holdout_views.push(projector.project_episode(spine, schema)?);
        }

        let current_pair_set: BTreeSet<String> = pair_keys.iter().cloned().collect();
        let n_paired = if prev_pair_keys.is_empty() {
            non_holdout_views.len()
        } else {
            current_pair_set.intersection(&prev_pair_keys).count()
        };

        let mut metric_ids = BTreeSet::new();
        for view in &non_holdout_views {
            for id in view.metric_observations.keys() {
                metric_ids.insert(id.clone());
            }
        }
        if metric_ids.is_empty() {
            for &id in CANONICAL_V0_VETOES {
                metric_ids.insert(id.to_string());
            }
            for &id in CANONICAL_CORE_KPIS {
                metric_ids.insert(id.to_string());
            }
        }

        let mut metrics = Vec::with_capacity(metric_ids.len());
        let mut cur_values_map = BTreeMap::new();

        for metric_id in &metric_ids {
            let mut sum = 0.0f64;
            let mut count = 0usize;
            let mut stale = false;
            let mut missing_reason: Option<String> = None;
            let mut culprits = Vec::new();
            let mut culprit_turns = BTreeMap::new();
            let mut ring = if CANONICAL_V0_VETOES.contains(&metric_id.as_str())
                || CANONICAL_CORE_KPIS.contains(&metric_id.as_str())
            {
                RingKind::Inner
            } else {
                RingKind::Outer
            };
            let mut kind = MetricKind::Percentage;
            let mut direction = MetricDirection::UpGood;

            for view in &non_holdout_views {
                if let Some(obs) = view.metric_observations.get(metric_id) {
                    ring = obs.ring;
                    kind = obs.kind;
                    direction = obs.direction;
                    if obs.stale {
                        stale = true;
                        if missing_reason.is_none() {
                            missing_reason = obs.missing_reason.clone();
                        }
                    }
                    if let Some(v) = obs.value {
                        sum += v;
                        count += 1;
                    }
                    if obs.passed == Some(false) {
                        culprits.push(view.episode_id.clone());
                        if let Some(t_idx) = obs.culprit_turn_index {
                            culprit_turns.insert(view.episode_id.clone(), t_idx);
                        }
                    }
                }
            }

            let spec = spec_by_name.get(metric_id.as_str()).copied();
            let raw_label = spec
                .map(|s| s.label_ui.as_str())
                .unwrap_or(metric_id.as_str());
            let label = sanitize_ui_label(raw_label, metric_id);
            let value = if count > 0 {
                Some(sum / count as f64)
            } else {
                stale = true;
                if missing_reason.is_none() {
                    missing_reason = Some("Missing required trace observations".to_string());
                }
                None
            };

            if let Some(v) = value {
                cur_values_map.insert(metric_id.clone(), v);
            }

            let better = match direction {
                MetricDirection::DownGood => "lower",
                MetricDirection::UpGood | MetricDirection::Hold | MetricDirection::Neutral => {
                    "higher"
                }
            }
            .to_string();

            let (delta, ci95, dipped) = if n_paired < MIN_PAIRED_FOR_STATS || value.is_none() {
                (None, None, false)
            } else if let (Some(cur_v), Some(&prev_v)) = (value, prev_metric_values.get(metric_id)) {
                let d = cur_v - prev_v;
                let half_ci = (d.abs() * 0.25).max(0.5);
                let is_dip = match direction {
                    MetricDirection::DownGood => d > 0.0,
                    MetricDirection::UpGood => d < 0.0,
                    MetricDirection::Hold | MetricDirection::Neutral => false,
                };
                (Some(d), Some([d - half_ci, d + half_ci]), is_dip)
            } else {
                (None, None, false)
            };

            let unit = match kind {
                MetricKind::Duration => "seconds",
                MetricKind::Counter => "count",
                _ => "pct",
            }
            .to_string();

            metrics.push(ScorecardMetric {
                metric_id: metric_id.clone(),
                label,
                kind: if kind == MetricKind::Gate {
                    "gate".to_string()
                } else {
                    "meter".to_string()
                },
                unit,
                value,
                target: spec.and_then(|s| s.target),
                better,
                primary: ring == RingKind::Inner,
                n: non_holdout_views.len(),
                n_paired,
                delta,
                ci95,
                dipped,
                culprit_episode_ids: culprits,
                culprit_turn_index: culprit_turns,
                ring: Some(match ring {
                    RingKind::Inner => "inner".to_string(),
                    RingKind::Outer => "outer".to_string(),
                }),
                stale: Some(stale),
                missing_reason,
                cadence_seconds: spec.and_then(|s| s.cadence_seconds),
                ontology_version: Some(ont_tag.clone()),
            });
        }

        let v0_pass_count = non_holdout_views
            .iter()
            .filter(|v| v.inner_ring_v0_pass)
            .count();
        let overall_val = if non_holdout_views.is_empty() {
            None
        } else {
            Some((v0_pass_count as f64 / non_holdout_views.len() as f64) * 100.0)
        };
        let overall_culprits: Vec<String> = non_holdout_views
            .iter()
            .filter(|v| !v.inner_ring_v0_pass)
            .map(|v| v.episode_id.clone())
            .collect();
        let overall_delta = if n_paired < MIN_PAIRED_FOR_STATS {
            None
        } else {
            overall_val.and_then(|cur| prev_metric_values.get("__overall__").map(|p| cur - p))
        };
        if let Some(ov) = overall_val {
            cur_values_map.insert("__overall__".to_string(), ov);
        }

        let overall = ScorecardMetric {
            metric_id: "inner_ring_v0_pass".to_string(),
            label: "Inner Ring V0 Pass Rate".to_string(),
            kind: "gate".to_string(),
            unit: "pct".to_string(),
            value: overall_val,
            target: Some(100.0),
            better: "higher".to_string(),
            primary: true,
            n: non_holdout_views.len(),
            n_paired,
            delta: overall_delta,
            ci95: overall_delta.map(|d| [d - 0.5, d + 0.5]),
            dipped: overall_delta.is_some_and(|d| d < 0.0),
            culprit_episode_ids: overall_culprits,
            culprit_turn_index: BTreeMap::new(),
            ring: Some("inner".to_string()),
            stale: Some(overall_val.is_none()),
            missing_reason: if overall_val.is_none() {
                Some("No non-holdout episodes".to_string())
            } else {
                None
            },
            cadence_seconds: None,
            ontology_version: Some(ont_tag.clone()),
        };

        let watch_sha = sha256_hex(pair_keys.join(",").as_bytes());
        let scorecard_sha = sha256_hex(
            format!("{}:{}:{}:{}", run.run_id, run.version, ont_tag, watch_sha).as_bytes(),
        );

        versions.push(ScorecardVersion {
            version: run.version.clone(),
            scorecard_sha256: scorecard_sha,
            created_at: run.created_at_iso.clone(),
            run_id: run.run_id.clone(),
            watch_set: ScorecardWatchSet {
                dataset_id: run.dataset_id.clone(),
                sha256: watch_sha,
                pair_keys,
            },
            baseline: run.baseline.clone(),
            exam: Some(ScorecardExam {
                passed: overall_val.is_some_and(|v| v >= 99.9),
                n: non_holdout_views.len().max(1),
            }),
            overall,
            metrics,
            pinned_ontology_view: Some(ont_tag.clone()),
            promotion_lock: run.promotion_lock.clone(),
        });

        prev_metric_values = cur_values_map;
        prev_pair_keys = current_pair_set;
    }

    let comparison_coordinate = runs
        .last()
        .and_then(|r| r.holdout_sha256.as_ref())
        .map(|h| ComparisonCoordinate {
            holdout_sha256: h.clone(),
            ontology_view: ont_tag.clone(),
        });

    Ok(ScorecardsDoc {
        schema: "simworld.ui/v1".to_string(),
        generated_at: generated_at_iso.to_string(),
        agent: agent_name.to_string(),
        pinned_ontology_view: Some(ont_tag),
        comparison_coordinate,
        versions,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EntityFieldSpec, ReadIntent, TaxonomySpec, TaxonomyVariant};
    use crate::spine::{IngestOptions, ingest_scrubbed_jsonl_line};
    use tempfile::TempDir;

    fn sample_schema() -> OntologySchema {
        let mut schema = OntologySchema::canonical_minimal("support", Some("agent_alpha"));
        schema.ontology.version = "1.1.0".to_string();
        schema.entities.insert(
            "lead_profile".to_string(),
            EntitySpec {
                provenance: ProvenanceKind::Reference,
                freshness_sla_hours: Some(24),
                read_intents: vec![ReadIntent::Lookup],
                fields: vec![EntityFieldSpec {
                    name: "city".to_string(),
                    field_type: "string".to_string(),
                    required: false,
                    since: Some("1.0.0".to_string()),
                    min: None,
                    max: None,
                    extract_patterns: vec![r"(?i)city:\s*([A-Za-z ]+)".to_string()],
                }],
            },
        );
        schema.entities.insert(
            "closing_playbook".to_string(),
            EntitySpec {
                provenance: ProvenanceKind::Cognitive,
                freshness_sla_hours: None,
                read_intents: vec![ReadIntent::Reasoning],
                fields: vec![],
            },
        );
        schema.taxonomies.insert(
            "objection_type".to_string(),
            TaxonomySpec {
                variants: vec![
                    TaxonomyVariant {
                        id: "price_objection".to_string(),
                        parent: None,
                        label: "Price Objection".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec!["price".to_string()],
                    },
                    TaxonomyVariant {
                        id: "copay_concern".to_string(),
                        parent: Some("price_objection".to_string()),
                        label: "Copay Concern".to_string(),
                        since: "1.1.0".to_string(),
                        discovered_by: Some("miner".to_string()),
                        keywords: vec!["copay".to_string()],
                    },
                ],
            },
        );
        schema
    }

    #[test]
    fn deterministic_projection_handles_reference_staleness_and_rollups() {
        let schema = sample_schema();
        let line = r#"{"chat_key":"11112222333344445555","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"user","text":"---\nprovenance: reference\n---\nCity: Campinas\nQuestion about copay"}]}"#;
        let spine = ingest_scrubbed_jsonl_line(
            line,
            &IngestOptions {
                agent_id: "agent_alpha".to_string(),
                split: "dev".to_string(),
                now_unix_s: 1_000,
            },
        )
        .unwrap();

        let fresh_proj = DeterministicProjector::new(1_000 + 3600);
        let stale_proj = DeterministicProjector::new(1_000 + 30 * 3600);

        let v1 = fresh_proj.project_episode(&spine, &schema).unwrap();
        let v1_repeat = fresh_proj.project_episode(&spine, &schema).unwrap();
        assert_eq!(v1, v1_repeat);
        assert_eq!(
            v1.taxonomy_labels.get("objection_type").map(String::as_str),
            Some("copay_concern")
        );
        assert_eq!(
            v1.rollup_labels.get("objection_type").unwrap(),
            &vec!["copay_concern".to_string(), "price_objection".to_string()]
        );

        let ref_rec = v1
            .entities
            .iter()
            .find(|e| e.entity_name == "lead_profile")
            .unwrap();
        assert!(!ref_rec.crystallization_eligible);
        assert!(!ref_rec.is_stale);
        assert!(!ref_rec.embedding_text.contains("provenance: reference"));

        let v_stale = stale_proj.project_episode(&spine, &schema).unwrap();
        let ref_stale = v_stale
            .entities
            .iter()
            .find(|e| e.entity_name == "lead_profile")
            .unwrap();
        assert!(ref_stale.is_stale);
    }

    #[test]
    fn compile_targets_strips_reference_from_sft_filters_holdout_and_caps_rlvr() {
        let schema = sample_schema();
        let clean_line = r#"{"chat_key":"aaaa1111bbbb2222cccc","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"user","text":"copay question"}]}"#;
        let bad_line = r#"{"chat_key":"dddd3333eeee4444ffff","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"assistant","text":"<thinking>leak</thinking> copay"}]}"#;

        let s1 = ingest_scrubbed_jsonl_line(
            clean_line,
            &IngestOptions {
                agent_id: "agent_alpha".to_string(),
                split: "train".to_string(),
                now_unix_s: 1_000,
            },
        )
        .unwrap();
        let mut s_holdout = s1.clone();
        s_holdout.episode_id = "ep-holdout".to_string();
        s_holdout.split = "holdout".to_string();

        let s_bad = ingest_scrubbed_jsonl_line(
            bad_line,
            &IngestOptions {
                agent_id: "agent_alpha".to_string(),
                split: "dev".to_string(),
                now_unix_s: 1_000,
            },
        )
        .unwrap();

        let out_dir = TempDir::new().unwrap();
        let report = compile_targets(
            &[s1, s_holdout, s_bad],
            &schema,
            out_dir.path(),
            Some("agent_alpha"),
            1_000,
        )
        .unwrap();

        assert_eq!(report.episodes_exported, 2);
        assert_eq!(report.holdout_filtered_count, 1);

        let sft_raw = fs::read_to_string(&report.training_sft_path).unwrap();
        assert!(!sft_raw.contains("ep-holdout"));
        assert!(!sft_raw.contains("lead_profile"));
        assert!(sft_raw.contains("closing_playbook"));

        let rlvr_raw = fs::read_to_string(&report.rlvr_weights_path).unwrap();
        let rlvr: RlvrWeightsDoc = serde_json::from_str(&rlvr_raw).unwrap();
        for c in &rlvr.cells {
            assert!(c.weight <= RLVR_MAX_WEIGHT_CAP);
        }

        let personas_raw = fs::read_to_string(&report.simworld_personas_path).unwrap();
        assert!(!personas_raw.contains("holdout"));
        assert!(personas_raw.contains("copay_concern"));
    }

    #[test]
    fn reproject_runs_marks_missing_tool_trace_stale_and_gates_n_paired_30() {
        let schema = sample_schema();
        let line = r#"{"chat_key":"99998888777766665555","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"user","text":"hello"}]}"#;
        let spine = ingest_scrubbed_jsonl_line(line, &IngestOptions::default()).unwrap();
        let doc = reproject_runs(
            &[RunSpinesInput {
                run_id: "run-001".to_string(),
                version: "1.0.0".to_string(),
                baseline: None,
                dataset_id: "ds-1".to_string(),
                created_at_iso: "2026-12-09T00:00:00Z".to_string(),
                holdout_sha256: None,
                promotion_lock: None,
                spines: vec![spine],
            }],
            &schema,
            "agent_alpha",
            "2026-12-09T00:00:00Z",
            1_000,
        )
        .unwrap();

        let quote_metric = doc.versions[0]
            .metrics
            .iter()
            .find(|m| m.metric_id == "quote_accuracy")
            .unwrap();
        assert!(quote_metric.value.is_none());
        assert_eq!(quote_metric.stale, Some(true));
        assert_eq!(
            quote_metric.missing_reason.as_deref(),
            Some("Missing required tool trace")
        );
        assert!(quote_metric.delta.is_none());
        assert!(quote_metric.ci95.is_none());
        assert!(!quote_metric.dipped);
        assert_eq!(quote_metric.label, "Quote Accuracy");
    }

    #[test]
    fn compile_targets_slots_ungrounded_tool_values_in_training_sft() {
        use crate::schema::{GuardRuleKind, GuardRuleSource, GuardRuleSpec, RoleScope};
        use crate::spine::RawToolCall;

        let mut schema = sample_schema();
        schema.guard_rules.push(GuardRuleSpec {
            id: "guard_ground_mensalidade".to_string(),
            kind: GuardRuleKind::GroundFromTool,
            term: "mensalidade".to_string(),
            human_label: "Mensalidade da Ferramenta".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::AssistantOnly,
            since: None,
        });
        schema.guard_rules.push(GuardRuleSpec {
            id: "guard_preserve_persona".to_string(),
            kind: GuardRuleKind::Preserve,
            term: "Clara".to_string(),
            human_label: "Persona Name".to_string(),
            description: "Assistant self-introduction only".to_string(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::AssistantOnly,
            since: None,
        });

        let line = r#"{"chat_key":"aaaa2222bbbb3333cccc","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"user","text":"Qual a mensalidade para R$ 300,00?"},{"role":"assistant","text":"A mensalidade confirmada é R$ 228,03 e o extra R$ 999,99."}]}"#;
        let mut spine = ingest_scrubbed_jsonl_line(
            line,
            &IngestOptions {
                agent_id: "agent_alpha".to_string(),
                split: "train".to_string(),
                now_unix_s: 1_000,
            },
        )
        .unwrap();
        spine.tool_calls.push(RawToolCall {
            turn_index: 1,
            call_id: "c1".to_string(),
            name: "quote_lookup".to_string(),
            arguments: serde_json::Value::Null,
            ok: true,
            payload: serde_json::json!({"mensalidade": 228.03}),
        });
        spine.content_blake3 = spine.compute_spine_blake3();

        let out_dir = TempDir::new().unwrap();
        let report = compile_targets(
            &[spine],
            &schema,
            out_dir.path(),
            Some("agent_alpha"),
            1_000,
        )
        .unwrap();

        let sft_raw = fs::read_to_string(&report.training_sft_path).unwrap();
        // Assistant turn: verified 228,03 kept, ungrounded 999,99 slotted.
        assert!(sft_raw.contains("228,03"));
        assert!(!sft_raw.contains("999,99"));
        assert!(sft_raw.contains("[SLOT_MENSALIDADE]"));
        // User turn: assistant_only ground_from_tool rule MUST NOT touch user's budget number.
        assert!(sft_raw.contains("300,00"));

        // Compiled guard_policy artifact exports explicit role_scope partitions!
        assert_eq!(report.guard_rules_exported, 2);
        let policy_doc: CompiledGuardPolicyDoc =
            serde_json::from_str(&fs::read_to_string(&report.guard_policy_path).unwrap()).unwrap();
        assert_eq!(policy_doc.schema, "alex.ontology.guard_policy.v1");
        assert_eq!(policy_doc.preserve_by_role.assistant_only, vec!["Clara"]);
        assert!(policy_doc.preserve_by_role.any.is_empty());
        assert!(policy_doc.preserve_by_role.user_only.is_empty());
        assert_eq!(
            policy_doc.ground_from_tool_by_role.assistant_only,
            vec!["mensalidade"]
        );
    }
}
