//! `alex_ontology`: Optional Alex plugin engine (`0 B` Core bloat) providing:
//! - `schema`: `ontology/schema.toml` (`ont-X.Y.Z`), Frozen Inner Ring, epistemic provenance
//!   (`Reference` vs `Cognitive`), and YAML/TOML frontmatter-excluded embedding text extraction.
//! - `spine`: Layer-0 immutable `blake3`-addressed verbatim event spines (`*.verbatim.zst`)
//!   with fail-closed privacy firewall gating and zero fabricated business truth.
//! - `project`: Pure deterministic projection `Pi(RawEventSpine) -> TypedEpisodeView` and
//!   5-target downstream compiler (`episodes`, `training_sft`, `benchmark_cases`, `rlvr_weights`,
//!   `simworld` practice personas, and `ScorecardsDoc` gauges).
//! - `mine`: Hard holdout seal (`HoldoutGuard` / `Canary ONT-C3`), PT-BR diacritic folding
//!   preserving `len >= 2` acronyms, `StemKey-256` clustering, `AntiSprawlFilter`, paired
//!   shadow Cohen's `kappa`, and plain-language `LinguistInboxCard` emission.
//! - `steward`: `StewardMode` / `StewardState`, shared `0600` `--state-dir` persistence,
//!   Two-Rejection Circuit Breaker, Zero-Wildcard 3-Class Field Policy (`allow ∩ deny == ∅`),
//!   `ground_from_tool` verification/`[SLOT_<KEY>]` slotting, and PT-BR/CSV Guardião helpers.
//! - `continuity`: `Verified<T>` unforgeable receipts, Inner Ring immutability (`ONT-C1`),
//!   deterministic backward projection `beta(v2->v1)` (`ONT-C2`), `PromotionLock4Tuple`,
//!   and deterministic canary runner.

pub mod continuity;
pub mod mine;
pub mod project;
pub mod schema;
pub mod spine;
pub mod steward;

pub use continuity::{
    BackwardBridge, BackwardProjectionReport, CanaryCaseOutcome, CanarySuite, CanarySuiteReport,
    ContinuityLockContext, ContinuityReceipt, PromotionLock4Tuple, Verified, check_continuity,
    run_canaries, verify_backward_projection, verify_inner_ring_immutability,
};
pub use mine::{
    CoachActionNote, DiscoveryReport, HoldoutGuard, KpiImpactSummary, LinguistInboxCard,
    MinerConfig, RejectedCandidateNote, ShadowEvaluationReport, StemKey256, compute_cohens_kappa,
    cramers_v_binary, discover_candidates, evaluate_shadow, fold_ptbr_diacritics,
    load_coach_actions_jsonl, load_episodes_guarded, mi_permutation_test, mutual_information_bits,
    tokenize_preserving_acronyms,
};
pub use project::{
    CompiledGuardPolicyDoc, CompiledTargetsReport, DeterministicProjector, ExtractedEntityRecord,
    MetricObservation, Projector, RlvrCellWeight, RlvrWeightsDoc, RoleScopedTerms, RunSpinesInput,
    ScorecardMetric, ScorecardVersion, ScorecardsDoc, TypedEpisodeView, compile_targets,
    reproject_runs, sanitize_ui_label,
};
pub use schema::{
    CANONICAL_CORE_KPIS, CANONICAL_V0_VETOES, EntityFieldSpec, EntitySpec, GuardRuleKind,
    GuardRuleSource, GuardRuleSpec, InnerRingSpec, MetricDirection, MetricKind,
    MetricObjectiveSpec, ONTOLOGY_SCHEMA_VERSION_PREFIX, OntologyError, OntologyMeta,
    OntologySchema, ProvenanceKind, ReadIntent, RingKind, RoleScope, SemVer, TaxonomySpec,
    TaxonomyVariant, extract_embedding_text, is_valid_slug, parse_guard_rules_csv,
    parse_ptbr_guard_rule_prompt,
};
pub use spine::{
    BusinessGroundTruth, IngestOptions, MAX_VERBATIM_DECOMPRESSED_BYTES, PrivacyFirewallMeta,
    RawEventSpine, RawToolCall, RawTurn, SPINE_SCHEMA_V1, V0VetoFlags, compute_spine_blake3,
    ingest_scrubbed_jsonl_line, load_verbatim_dir, read_verbatim_zst, scan_turns_for_v0_vetoes,
    write_verbatim_zst,
};
pub use steward::{
    CIRCUIT_BREAKER_REJECTION_LIMIT, GraduateApplyResult, GroundedTurnResult, GuardRuleRecord,
    GuardRuleStatus, GuardRulesStore, OntologyInboxStore, OntologyStateDoc, StewardAction,
    StewardAuditEntry, StewardMode, StewardState, StewardStore, TelescopeGuardPreview,
    active_guard_rules_for_role, atomic_write_0600, import_guard_rules_csv, normalize_policy_term,
    parse_guard_rule_ptbr, preview_guard_rule_impact, should_preserve_term_for_role,
    slot_token_for_term, validate_guard_records_policy, validate_guard_rules_policy,
    verify_or_slot_tool_grounded_turn,
};
