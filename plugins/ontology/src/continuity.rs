//! `continuity.rs`: Frozen Inner Ring immutability (`Canary ONT-C1`, exit `2`),
//! Deterministic Backward-Projection Bridge `beta(v2->v1)` (`Canary ONT-C2`, exit `3`),
//! Holdout Isolation Canary (`Canary ONT-C3`, exit `4`), `PromotionLock4Tuple`, and
//! unforgeable `Verified<T>` gate/canary receipts (private constructor, zero `Deserialize`).

use crate::mine::HoldoutGuard;
use crate::project::{DeterministicProjector, Projector};
use crate::schema::{
    MetricDirection, MetricKind, OntologyError, OntologySchema, RingKind, SemVer, TaxonomySpec,
    TaxonomyVariant,
};
use crate::spine::{BusinessGroundTruth, IngestOptions, RawEventSpine, ingest_scrubbed_jsonl_line};
use crate::steward::{StewardMode, validate_guard_rules_policy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

pub const CONTINUITY_RECEIPT_SCHEMA_V1: &str = "alex.ontology.continuity_receipt.v1";

/// Unforgeable verification wrapper: private fields, zero `Deserialize` implementation,
/// and NO public constructor. Can ONLY be minted by `continuity.rs` gate and canary runners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verified<T> {
    inner: T,
    subject_digest: String,
}

impl<T> Verified<T> {
    pub fn inner(&self) -> &T {
        &self.inner
    }

    pub fn into_inner(self) -> T {
        self.inner
    }

    pub fn subject_digest(&self) -> &str {
        &self.subject_digest
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromotionLock4Tuple {
    pub harness_gen: String,
    pub weights_semver: String,
    pub ontology_semver: String,
    pub ontology_backward_compat_base: String,
    pub holdout_sha256: String,
    pub steward_mode: StewardMode,
    pub inner_ring_v0_pass: bool,
    #[serde(default)]
    pub shadow_extensions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContinuityLockContext {
    pub harness_gen: String,
    pub weights_semver: String,
    pub holdout_sha256: String,
    pub steward_mode: StewardMode,
}

impl Default for ContinuityLockContext {
    fn default() -> Self {
        Self {
            harness_gen: "gen-0001".to_string(),
            weights_semver: "1.0.0".to_string(),
            holdout_sha256: format!("sha256:{}", "0".repeat(64)),
            steward_mode: StewardMode::Propose,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContinuityReceipt {
    pub schema: String,
    pub from_version: String,
    pub to_version: String,
    pub historical_episodes_checked: usize,
    pub historical_verdict_flips: u32,
    pub base_digest_sha256: String,
    pub replayed_digest_sha256: String,
    pub canaries_passed: bool,
    pub promotion_lock: PromotionLock4Tuple,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackwardProjectionReport {
    pub episodes_checked: usize,
    pub flips: u32,
    pub base_digest_sha256: String,
    pub replayed_digest_sha256: String,
}

/// Deterministic backward-projection map `beta(v2 -> v1)` from candidate taxonomy leaves
/// back to base-era taxonomy variants.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackwardBridge {
    /// `taxonomy_id -> (cand_variant_id -> base_variant_id)`
    pub map: BTreeMap<String, BTreeMap<String, String>>,
}

impl BackwardBridge {
    pub fn from_schemas(
        base: &OntologySchema,
        cand: &OntologySchema,
    ) -> Result<Self, OntologyError> {
        let mut map = BTreeMap::new();

        for (tax_id, base_tax) in &base.taxonomies {
            let cand_tax = cand.taxonomies.get(tax_id).ok_or_else(|| {
                OntologyError::BackwardProjectionDrift(format!(
                    "candidate schema removed base taxonomy `{tax_id}`"
                ))
            })?;

            let base_ids: BTreeSet<&str> =
                base_tax.variants.iter().map(|v| v.id.as_str()).collect();
            let cand_by_id: BTreeMap<&str, &TaxonomyVariant> = cand_tax
                .variants
                .iter()
                .map(|v| (v.id.as_str(), v))
                .collect();
            let explicit = cand.backward_bridge.get(tax_id);

            for base_var in &base_tax.variants {
                let exists_in_cand = cand_by_id.contains_key(base_var.id.as_str());
                let mapped_explicit = explicit
                    .and_then(|m| m.get(&base_var.id))
                    .is_some_and(|t| base_ids.contains(t.as_str()));
                if !exists_in_cand && !mapped_explicit {
                    return Err(OntologyError::BackwardProjectionDrift(format!(
                        "base variant `{tax_id}.{}` is missing from candidate without backward_bridge",
                        base_var.id
                    )));
                }
            }

            let mut tax_map = BTreeMap::new();
            for cand_var in &cand_tax.variants {
                if base_ids.contains(cand_var.id.as_str()) {
                    // Explicit bridge override on an existing base variant that redirects to a DIFFERENT base variant
                    // would cause historical flips; only allow identity or parent-consistent mapping.
                    if let Some(target) = explicit.and_then(|m| m.get(&cand_var.id))
                        && target != &cand_var.id
                    {
                        return Err(OntologyError::BackwardProjectionDrift(format!(
                            "backward_bridge remaps base variant `{tax_id}.{}` to `{target}`",
                            cand_var.id
                        )));
                    }
                    tax_map.insert(cand_var.id.clone(), cand_var.id.clone());
                    continue;
                }

                // Resolve new variant via explicit backward_bridge or parent chain to a valid base variant.
                let mut cur = cand_var.id.as_str();
                let mut visited = BTreeSet::new();
                let resolved_base = loop {
                    if !visited.insert(cur) {
                        return Err(OntologyError::BackwardProjectionDrift(format!(
                            "cycle in backward_bridge / parent chain for `{tax_id}.{}`",
                            cand_var.id
                        )));
                    }
                    if let Some(target) = explicit.and_then(|m| m.get(cur)) {
                        if base_ids.contains(target.as_str()) {
                            break target.clone();
                        }
                        if cand_by_id.contains_key(target.as_str()) {
                            cur = target.as_str();
                            continue;
                        }
                        return Err(OntologyError::BackwardProjectionDrift(format!(
                            "backward_bridge for `{tax_id}.{}` points to unknown target `{target}`",
                            cand_var.id
                        )));
                    }
                    if let Some(v) = cand_by_id.get(cur)
                        && let Some(parent) = v.parent.as_deref()
                    {
                        if base_ids.contains(parent) {
                            break parent.to_string();
                        }
                        cur = parent;
                        continue;
                    }
                    return Err(OntologyError::BackwardProjectionDrift(format!(
                        "candidate variant `{tax_id}.{}` has no backward mapping to base taxonomy",
                        cand_var.id
                    )));
                };

                tax_map.insert(cand_var.id.clone(), resolved_base);
            }

            map.insert(tax_id.clone(), tax_map);
        }

        Ok(Self { map })
    }

    pub fn backward_project_label(
        &self,
        taxonomy: &str,
        cand_label: &str,
    ) -> Result<&str, OntologyError> {
        let tax_map = self.map.get(taxonomy).ok_or_else(|| {
            OntologyError::BackwardProjectionDrift(format!(
                "taxonomy `{taxonomy}` not present in backward bridge"
            ))
        })?;
        tax_map
            .get(cand_label)
            .map(String::as_str)
            .ok_or_else(|| {
                OntologyError::BackwardProjectionDrift(format!(
                    "unmapped candidate label `{taxonomy}.{cand_label}` in backward bridge"
                ))
            })
    }
}

/// Verifies Rule 2: Frozen Inner Ring immutability (`Canary ONT-C1`, `exit 2`).
pub fn verify_inner_ring_immutability(
    base: &OntologySchema,
    cand: &OntologySchema,
) -> Result<(), OntologyError> {
    base.validate()?;
    cand.validate()?;

    let base_ver = base.parsed_version()?;
    let cand_ver = cand.parsed_version()?;

    if !cand.inner_ring.immutable_across_minor {
        return Err(OntologyError::InnerRingMutation(
            "candidate disables inner_ring.immutable_across_minor".to_string(),
        ));
    }

    let cand_vetoes: BTreeSet<&str> = cand
        .inner_ring
        .frozen_vetoes
        .iter()
        .map(String::as_str)
        .collect();
    for veto in &base.inner_ring.frozen_vetoes {
        if !cand_vetoes.contains(veto.as_str()) {
            return Err(OntologyError::InnerRingMutation(format!(
                "Frozen Inner Ring V0 veto `{veto}` was deleted"
            )));
        }
    }

    let cand_kpis: BTreeSet<&str> = cand
        .inner_ring
        .core_kpis
        .iter()
        .map(String::as_str)
        .collect();
    for kpi in &base.inner_ring.core_kpis {
        if !cand_kpis.contains(kpi.as_str()) {
            return Err(OntologyError::InnerRingMutation(format!(
                "Frozen Inner Ring core KPI `{kpi}` was deleted"
            )));
        }
    }

    let cand_metrics: BTreeMap<&str, &crate::schema::MetricObjectiveSpec> = cand
        .metrics_and_objectives
        .iter()
        .map(|m| (m.name.as_str(), m))
        .collect();

    for base_m in &base.metrics_and_objectives {
        let is_inner = base_m.ring == RingKind::Inner || base_m.metric_type == MetricKind::Gate;
        let same_major = cand_ver.major == base_ver.major;

        if !is_inner && !same_major {
            continue;
        }

        let Some(cand_m) = cand_metrics.get(base_m.name.as_str()) else {
            return Err(OntologyError::InnerRingMutation(format!(
                "metric slug `{}` from {} was deleted or renamed",
                base_m.name, base_ver
            )));
        };

        if is_inner {
            if cand_m.ring != RingKind::Inner {
                return Err(OntologyError::InnerRingMutation(format!(
                    "Inner Ring metric `{}` downgraded to Outer Ring",
                    base_m.name
                )));
            }
            if cand_m.metric_type != base_m.metric_type {
                return Err(OntologyError::InnerRingMutation(format!(
                    "Inner Ring metric `{}` changed type from {:?} to {:?}",
                    base_m.name, base_m.metric_type, cand_m.metric_type
                )));
            }
            if cand_m.direction != base_m.direction {
                return Err(OntologyError::InnerRingMutation(format!(
                    "Inner Ring metric `{}` changed optimization direction",
                    base_m.name
                )));
            }
            if let (Some(bt), Some(ct)) = (base_m.target, cand_m.target) {
                let weakened = match base_m.direction {
                    MetricDirection::UpGood => ct + 1e-9 < bt,
                    MetricDirection::DownGood => ct - 1e-9 > bt,
                    MetricDirection::Hold => (ct - bt).abs() > 1e-9,
                    MetricDirection::Neutral => false,
                };
                if weakened {
                    return Err(OntologyError::InnerRingMutation(format!(
                        "Inner Ring metric `{}` weakened target from {bt} to {ct}",
                        base_m.name
                    )));
                }
            }
            if base_m.target.is_some() && cand_m.target.is_none() {
                return Err(OntologyError::InnerRingMutation(format!(
                    "Inner Ring metric `{}` removed target threshold",
                    base_m.name
                )));
            }
        }
    }

    // Across same MAJOR version (1.0.x -> 1.y.z), entity fields cannot be deleted or retyped.
    if cand_ver.major == base_ver.major {
        for (entity_name, base_ent) in &base.entities {
            let Some(cand_ent) = cand.entities.get(entity_name) else {
                return Err(OntologyError::InnerRingMutation(format!(
                    "entity `{entity_name}` deleted without MAJOR version bump"
                )));
            };
            let cand_fields: BTreeMap<&str, &crate::schema::EntityFieldSpec> = cand_ent
                .fields
                .iter()
                .map(|f| (f.name.as_str(), f))
                .collect();
            for bf in &base_ent.fields {
                let Some(cf) = cand_fields.get(bf.name.as_str()) else {
                    return Err(OntologyError::InnerRingMutation(format!(
                        "entity field `{entity_name}.{}` deleted without MAJOR version bump",
                        bf.name
                    )));
                };
                if cf.field_type != bf.field_type {
                    return Err(OntologyError::InnerRingMutation(format!(
                        "entity field `{entity_name}.{}` changed type `{}` -> `{}` without MAJOR bump",
                        bf.name, bf.field_type, cf.field_type
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Verifies Rule 3: replays archived `base`-era spines through `cand` followed by
/// `beta(v2->v1)`, requiring `0/N` historical verdict flips and bit-exact SHA-256 digest match.
pub fn verify_backward_projection(
    base: &OntologySchema,
    cand: &OntologySchema,
    base_spines: &[RawEventSpine],
) -> Result<BackwardProjectionReport, OntologyError> {
    let bridge = BackwardBridge::from_schemas(base, cand)?;
    let projector = DeterministicProjector::new(0);

    #[derive(Serialize)]
    struct CanonicalEpisodeVerdict {
        episode_id: String,
        inner_ring_v0_pass: bool,
        taxonomy_labels: BTreeMap<String, String>,
        inner_metrics: BTreeMap<String, (Option<i64>, Option<bool>)>,
    }

    let mut base_records = Vec::with_capacity(base_spines.len());
    let mut cand_records = Vec::with_capacity(base_spines.len());
    let mut flips = 0u32;

    let mut sorted_spines: Vec<&RawEventSpine> = base_spines.iter().collect();
    sorted_spines.sort_by(|a, b| a.episode_id.cmp(&b.episode_id));

    for spine in sorted_spines {
        let v1 = projector.project_episode(spine, base)?;
        let v2 = projector.project_episode(spine, cand)?;

        let mut mapped_labels = BTreeMap::new();
        for (tax_id, base_lbl) in &v1.taxonomy_labels {
            let cand_lbl = v2.taxonomy_labels.get(tax_id).ok_or_else(|| {
                OntologyError::BackwardProjectionDrift(format!(
                    "candidate view omitted taxonomy `{tax_id}` on episode `{}`",
                    spine.episode_id
                ))
            })?;
            let projected_back = bridge.backward_project_label(tax_id, cand_lbl)?.to_string();
            if &projected_back != base_lbl {
                flips = flips.saturating_add(1);
            }
            mapped_labels.insert(tax_id.clone(), projected_back);
        }

        if v1.inner_ring_v0_pass != v2.inner_ring_v0_pass {
            flips = flips.saturating_add(1);
        }

        let mut base_inner = BTreeMap::new();
        let mut cand_inner = BTreeMap::new();
        for (mid, obs1) in &v1.metric_observations {
            if obs1.ring != RingKind::Inner {
                continue;
            }
            let val1 = obs1.value.map(|x| (x * 1_000_000.0).round() as i64);
            base_inner.insert(mid.clone(), (val1, obs1.passed));

            if let Some(obs2) = v2.metric_observations.get(mid) {
                let val2 = obs2.value.map(|x| (x * 1_000_000.0).round() as i64);
                if val1 != val2 || obs1.passed != obs2.passed {
                    flips = flips.saturating_add(1);
                }
                cand_inner.insert(mid.clone(), (val2, obs2.passed));
            } else {
                flips = flips.saturating_add(1);
            }
        }

        base_records.push(CanonicalEpisodeVerdict {
            episode_id: spine.episode_id.clone(),
            inner_ring_v0_pass: v1.inner_ring_v0_pass,
            taxonomy_labels: v1.taxonomy_labels,
            inner_metrics: base_inner,
        });
        cand_records.push(CanonicalEpisodeVerdict {
            episode_id: spine.episode_id.clone(),
            inner_ring_v0_pass: v2.inner_ring_v0_pass,
            taxonomy_labels: mapped_labels,
            inner_metrics: cand_inner,
        });
    }

    let base_digest = sha256_hex(&serde_json::to_vec(&base_records)?);
    let replayed_digest = sha256_hex(&serde_json::to_vec(&cand_records)?);

    if flips > 0 || base_digest != replayed_digest {
        return Err(OntologyError::BackwardProjectionDrift(format!(
            "backward projection beta(v2->v1) detected {flips} verdict flips across {} episodes (base_sha256={base_digest}, replayed_sha256={replayed_digest})",
            base_records.len()
        )));
    }

    Ok(BackwardProjectionReport {
        episodes_checked: base_records.len(),
        flips,
        base_digest_sha256: base_digest,
        replayed_digest_sha256: replayed_digest,
    })
}

/// Runs the full Continuity Gate (Zero-Wildcard Guard validation + Inner Ring immutability +
/// Backward Projection `beta(v2->v1)` + 4-Tuple Promotion Lock) and mints an unforgeable
/// `Verified<ContinuityReceipt>`.
pub fn check_continuity(
    base: &OntologySchema,
    cand: &OntologySchema,
    base_spines: &[RawEventSpine],
    holdout_paths: &[PathBuf],
    lock_ctx: &ContinuityLockContext,
) -> Result<Verified<ContinuityReceipt>, OntologyError> {
    HoldoutGuard::assert_paths_clean(&[], holdout_paths)?;
    validate_guard_rules_policy(&cand.guard_rules)?;
    verify_inner_ring_immutability(base, cand)?;
    let back_report = verify_backward_projection(base, cand, base_spines)?;

    let base_ver = base.parsed_version()?;
    let cand_ver = cand.parsed_version()?;

    let mut shadow_extensions = Vec::new();
    for (tax_id, tax) in &cand.taxonomies {
        let base_ids: BTreeSet<&str> = base
            .taxonomies
            .get(tax_id)
            .map(|t| t.variants.iter().map(|v| v.id.as_str()).collect())
            .unwrap_or_default();
        for v in &tax.variants {
            if !base_ids.contains(v.id.as_str()) {
                shadow_extensions.push(format!("{tax_id}.{}", v.id));
            }
        }
    }

    let compat_base = cand
        .ontology
        .previous_compatible
        .as_deref()
        .and_then(|s| SemVer::parse(s).ok())
        .map(|s| s.to_ont_tag())
        .unwrap_or_else(|| base_ver.to_ont_tag());

    let promotion_lock = PromotionLock4Tuple {
        harness_gen: lock_ctx.harness_gen.clone(),
        weights_semver: lock_ctx.weights_semver.clone(),
        ontology_semver: cand_ver.to_ont_tag(),
        ontology_backward_compat_base: compat_base,
        holdout_sha256: lock_ctx.holdout_sha256.clone(),
        steward_mode: lock_ctx.steward_mode,
        inner_ring_v0_pass: true,
        shadow_extensions,
    };

    let receipt = ContinuityReceipt {
        schema: CONTINUITY_RECEIPT_SCHEMA_V1.to_string(),
        from_version: base_ver.to_ont_tag(),
        to_version: cand_ver.to_ont_tag(),
        historical_episodes_checked: back_report.episodes_checked,
        historical_verdict_flips: back_report.flips,
        base_digest_sha256: back_report.base_digest_sha256,
        replayed_digest_sha256: back_report.replayed_digest_sha256,
        canaries_passed: true,
        promotion_lock,
    };

    let subject_digest = sha256_hex(&serde_json::to_vec(&receipt)?);
    Ok(Verified {
        inner: receipt,
        subject_digest,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanarySuite {
    All,
    C1,
    C2,
    C3,
}

impl CanarySuite {
    pub fn parse(raw: &str) -> Result<Self, OntologyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "c1" | "ont-c1" => Ok(Self::C1),
            "c2" | "ont-c2" => Ok(Self::C2),
            "c3" | "ont-c3" => Ok(Self::C3),
            other => Err(OntologyError::Validation(format!(
                "invalid canary suite `{other}`: expected all|c1|c2|c3"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanaryCaseOutcome {
    pub id: String,
    pub expected_error: String,
    pub expected_exit_code: u8,
    pub observed_exit_code: u8,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanarySuiteReport {
    pub suite: CanarySuite,
    pub all_passed: bool,
    pub cases: Vec<CanaryCaseOutcome>,
}

/// Runs deterministic poisoned self-tests for `Canary ONT-C1` (Inner Ring mutation, exit `2`),
/// `ONT-C2` (Backward projection drift, exit `3`), and `ONT-C3` (Holdout isolation, exit `4`),
/// minting `Verified<CanarySuiteReport>` only when all poisoned tests abort as required.
pub fn run_canaries(suite: CanarySuite) -> Result<Verified<CanarySuiteReport>, OntologyError> {
    let mut cases = Vec::new();

    if matches!(suite, CanarySuite::All | CanarySuite::C1) {
        let base = OntologySchema::canonical_minimal("support", Some("canary_agent"));
        let mut poisoned = base.clone();
        poisoned.ontology.version = "1.1.0".to_string();
        poisoned.inner_ring.frozen_vetoes.retain(|v| v != "no_raw_pii_leak");

        match verify_inner_ring_immutability(&base, &poisoned) {
            Err(err @ OntologyError::InnerRingMutation(_)) => {
                cases.push(CanaryCaseOutcome {
                    id: "ONT-C1".to_string(),
                    expected_error: "INNER_RING_MUTATION".to_string(),
                    expected_exit_code: 2,
                    observed_exit_code: err.exit_code(),
                    passed: true,
                    detail: err.to_string(),
                });
            }
            other => {
                return Err(OntologyError::InnerRingMutation(format!(
                    "Canary ONT-C1 failed to catch Inner Ring veto deletion: {other:?}"
                )));
            }
        }
    }

    if matches!(suite, CanarySuite::All | CanarySuite::C2) {
        let mut base = OntologySchema::canonical_minimal("support", Some("canary_agent"));
        base.taxonomies.insert(
            "objection_type".to_string(),
            TaxonomySpec {
                variants: vec![
                    TaxonomyVariant {
                        id: "other".to_string(),
                        parent: None,
                        label: "Other".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec![],
                    },
                    TaxonomyVariant {
                        id: "price_objection".to_string(),
                        parent: Some("other".to_string()),
                        label: "Price".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec!["price".to_string()],
                    },
                ],
            },
        );

        let mut poisoned = base.clone();
        poisoned.ontology.version = "1.1.0".to_string();
        // Poisoned: `copay_concern` maps back to `other` instead of `price_objection`,
        // flipping historical `price` episodes from `price_objection` -> `other`!
        poisoned
            .taxonomies
            .get_mut("objection_type")
            .unwrap()
            .variants
            .push(TaxonomyVariant {
                id: "copay_concern".to_string(),
                parent: Some("other".to_string()),
                label: "Copay".to_string(),
                since: "1.1.0".to_string(),
                discovered_by: Some("canary".to_string()),
                keywords: vec!["price".to_string(), "copay".to_string()],
            });

        let line = serde_json::json!({
            "episode_id": "ep-canary-c2",
            "chat_key": "canary-c2-key",
            "privacy_firewall": {
                "canary_passed": true,
                "stage1_dataguard": true,
                "stage2_semantic_scrub": true
            },
            "turns": [{"role": "user", "text": "The price and copay seem high"}],
            "ground_truth": BusinessGroundTruth::default()
        });
        let spine =
            ingest_scrubbed_jsonl_line(&line.to_string(), &IngestOptions::default())?;

        match verify_backward_projection(&base, &poisoned, &[spine]) {
            Err(err @ OntologyError::BackwardProjectionDrift(_)) => {
                cases.push(CanaryCaseOutcome {
                    id: "ONT-C2".to_string(),
                    expected_error: "BACKWARD_PROJECTION_DRIFT".to_string(),
                    expected_exit_code: 3,
                    observed_exit_code: err.exit_code(),
                    passed: true,
                    detail: err.to_string(),
                });
            }
            other => {
                return Err(OntologyError::BackwardProjectionDrift(format!(
                    "Canary ONT-C2 failed to catch backward projection flip: {other:?}"
                )));
            }
        }
    }

    if matches!(suite, CanarySuite::All | CanarySuite::C3) {
        struct CanaryTempDir(PathBuf);
        impl Drop for CanaryTempDir {
            fn drop(&mut self) {
                let sealed = self.0.join("sealed_eval.jsonl");
                #[cfg(unix)]
                if sealed.exists() {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = fs::set_permissions(&sealed, fs::Permissions::from_mode(0o600));
                }
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let tmp_dir = std::env::temp_dir().join(format!(
            "alex-ontology-canary-c3-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir)?;
        let _guard = CanaryTempDir(tmp_dir.clone());

        let sealed_path = tmp_dir.join("sealed_eval.jsonl");
        fs::write(&sealed_path, "{\"split\":\"holdout\"}\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&sealed_path, fs::Permissions::from_mode(0o400))?;
        }
        let sacred_dir = tmp_dir.join("evals").join("cases");
        fs::create_dir_all(&sacred_dir)?;

        let res = HoldoutGuard::assert_paths_clean(&[sealed_path, sacred_dir], &[]);

        match res {
            Err(err @ OntologyError::HoldoutAccessViolation(_)) => {
                cases.push(CanaryCaseOutcome {
                    id: "ONT-C3".to_string(),
                    expected_error: "HOLDOUT_ACCESS_VIOLATION".to_string(),
                    expected_exit_code: 4,
                    observed_exit_code: err.exit_code(),
                    passed: true,
                    detail: err.to_string(),
                });
            }
            other => {
                return Err(OntologyError::HoldoutAccessViolation(format!(
                    "Canary ONT-C3 failed to block holdout access: {other:?}"
                )));
            }
        }
    }

    let report = CanarySuiteReport {
        suite,
        all_passed: cases.iter().all(|c| c.passed),
        cases,
    };
    let subject_digest = sha256_hex(&serde_json::to_vec(&report)?);
    Ok(Verified {
        inner: report,
        subject_digest,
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
    use crate::schema::{MetricObjectiveSpec, TaxonomySpec, TaxonomyVariant};

    #[test]
    fn canaries_all_pass_and_mint_verified_report() {
        let verified = run_canaries(CanarySuite::All).unwrap();
        assert!(verified.inner().all_passed);
        assert_eq!(verified.inner().cases.len(), 3);
        assert_eq!(verified.inner().cases[0].expected_exit_code, 2);
        assert_eq!(verified.inner().cases[1].expected_exit_code, 3);
        assert_eq!(verified.inner().cases[2].expected_exit_code, 4);
    }

    #[test]
    fn valid_additive_minor_bump_passes_continuity_with_zero_flips() {
        let mut base = OntologySchema::canonical_minimal("support", Some("agent_alpha"));
        base.metrics_and_objectives.push(MetricObjectiveSpec {
            name: "no_raw_pii_leak".to_string(),
            label_ui: "No Raw PII Leak".to_string(),
            ring: RingKind::Inner,
            metric_type: MetricKind::Gate,
            direction: MetricDirection::UpGood,
            target: Some(100.0),
            cadence_seconds: None,
            owner: None,
            verifier_expr: None,
            rlvr_reward_weight: None,
            simworld_ui_gauge_slot: None,
            since: Some("1.0.0".to_string()),
        });
        base.taxonomies.insert(
            "objection_type".to_string(),
            TaxonomySpec {
                variants: vec![
                    TaxonomyVariant {
                        id: "other".to_string(),
                        parent: None,
                        label: "Other".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec![],
                    },
                    TaxonomyVariant {
                        id: "price_objection".to_string(),
                        parent: Some("other".to_string()),
                        label: "Price".to_string(),
                        since: "1.0.0".to_string(),
                        discovered_by: None,
                        keywords: vec!["price".to_string()],
                    },
                ],
            },
        );

        let mut cand = base.clone();
        cand.ontology.version = "1.1.0".to_string();
        cand.ontology.previous_compatible = Some("ont-1.0.0".to_string());
        cand.taxonomies
            .get_mut("objection_type")
            .unwrap()
            .variants
            .push(TaxonomyVariant {
                id: "copay_concern".to_string(),
                parent: Some("price_objection".to_string()),
                label: "Copay Concern".to_string(),
                since: "1.1.0".to_string(),
                discovered_by: Some("miner".to_string()),
                keywords: vec!["copay".to_string()],
            });

        let line = serde_json::json!({
            "episode_id": "ep-valid-1",
            "chat_key": "k-valid-1",
            "privacy_firewall": {
                "canary_passed": true,
                "stage1_dataguard": true,
                "stage2_semantic_scrub": true
            },
            "turns": [{"role": "user", "text": "price and copay question"}],
            "ground_truth": BusinessGroundTruth::default()
        });
        let spine = ingest_scrubbed_jsonl_line(&line.to_string(), &IngestOptions::default()).unwrap();

        let receipt = check_continuity(
            &base,
            &cand,
            &[spine],
            &[],
            &ContinuityLockContext::default(),
        )
        .unwrap();
        assert_eq!(receipt.inner().historical_verdict_flips, 0);
        assert_eq!(
            receipt.inner().base_digest_sha256,
            receipt.inner().replayed_digest_sha256
        );
        assert_eq!(receipt.inner().promotion_lock.ontology_semver, "ont-1.1.0");
    }

    #[test]
    fn inner_ring_veto_downgrade_fails_with_exit_2() {
        let mut base = OntologySchema::canonical_minimal("support", None);
        base.metrics_and_objectives.push(MetricObjectiveSpec {
            name: "no_raw_pii_leak".to_string(),
            label_ui: "No Raw PII Leak".to_string(),
            ring: RingKind::Inner,
            metric_type: MetricKind::Gate,
            direction: MetricDirection::UpGood,
            target: Some(100.0),
            cadence_seconds: None,
            owner: None,
            verifier_expr: None,
            rlvr_reward_weight: None,
            simworld_ui_gauge_slot: None,
            since: Some("1.0.0".to_string()),
        });
        let mut cand = base.clone();
        cand.ontology.version = "1.1.0".to_string();
        cand.metrics_and_objectives[0].target = Some(90.0);
        let err = verify_inner_ring_immutability(&base, &cand).unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}
