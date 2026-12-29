//! Black-box acceptance, continuity, and canary E2E tests for `alex-ontology`.
//!
//! Strictly customer-neutral synthetic fixtures only; never edits or mutates Layer-0 spines.

use alex_ontology::{
    BusinessGroundTruth, ContinuityLockContext, DeterministicProjector, EntityFieldSpec,
    EntitySpec, GuardRuleKind, GuardRuleSource, GuardRuleSpec, HoldoutGuard, IngestOptions,
    LinguistInboxCard, MetricDirection, MetricKind, MetricObjectiveSpec, MinerConfig,
    OntologyError, OntologySchema, Projector, ProvenanceKind, RawEventSpine, RawToolCall,
    RawTurn, ReadIntent, RingKind, RlvrWeightsDoc, RoleScope, RunSpinesInput, ScorecardsDoc,
    StewardAction, StewardMode, StewardState, StewardStore, TaxonomySpec, TaxonomyVariant,
    check_continuity, compile_targets, discover_candidates, evaluate_shadow,
    extract_embedding_text, ingest_scrubbed_jsonl_line, parse_ptbr_guard_rule_prompt,
    project::RLVR_MAX_WEIGHT_CAP, read_verbatim_zst, reproject_runs, should_preserve_term_for_role,
    validate_guard_rules_policy, verify_or_slot_tool_grounded_turn, write_verbatim_zst,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

fn ontology_bin() -> &'static str {
    env!("CARGO_BIN_EXE_alex-ontology")
}

fn run_ontology_cli(args: &[&str]) -> Output {
    Command::new(ontology_bin())
        .args(args)
        .output()
        .expect("failed to spawn alex-ontology binary")
}

fn make_synthetic_spine(
    id: &str,
    split: &str,
    agent_id: &str,
    turns: Vec<(&str, &str)>,
    tool_calls: Vec<RawToolCall>,
    ground_truth: BusinessGroundTruth,
) -> RawEventSpine {
    let turn_json: Vec<Value> = turns
        .iter()
        .enumerate()
        .map(|(idx, (role, text))| {
            serde_json::json!({
                "index": idx as u32,
                "role": role,
                "text": text,
                "message_type": "text",
                "gap_sec": if idx == 0 { 0.0 } else { 4.5 }
            })
        })
        .collect();
    let line = serde_json::json!({
        "episode_id": id,
        "chat_key": format!("ck-{id}"),
        "privacy_firewall": {
            "canary_passed": true,
            "stage1_dataguard": true,
            "stage2_semantic_scrub": true
        },
        "turns": turn_json,
        "tool_calls": tool_calls,
        "ground_truth": ground_truth
    });
    ingest_scrubbed_jsonl_line(
        &line.to_string(),
        &IngestOptions {
            agent_id: agent_id.to_string(),
            split: split.to_string(),
            now_unix_s: 1_700_000_000,
        },
    )
    .expect("synthetic spine must ingest cleanly")
}

fn build_base_support_schema(agent_id: Option<&str>) -> OntologySchema {
    let mut schema = OntologySchema::canonical_minimal("support", agent_id);
    schema.metrics_and_objectives.push(MetricObjectiveSpec {
        name: "no_raw_pii_leak".to_string(),
        label_ui: "Zero Vazamento PII".to_string(),
        ring: RingKind::Inner,
        metric_type: MetricKind::Gate,
        direction: MetricDirection::UpGood,
        target: Some(100.0),
        cadence_seconds: None,
        owner: Some("role:safety".to_string()),
        verifier_expr: Some("oracle.v0_clean".to_string()),
        rlvr_reward_weight: None,
        simworld_ui_gauge_slot: Some("v0_pii".to_string()),
        since: Some("1.0.0".to_string()),
    });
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
                extract_patterns: vec![r"(?i)cidade:\s*([A-Za-zÀ-ÿ ]+)".to_string()],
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
                    id: "other".to_string(),
                    parent: None,
                    label: "Outro".to_string(),
                    since: "1.0.0".to_string(),
                    discovered_by: None,
                    keywords: vec![],
                },
                TaxonomyVariant {
                    id: "price_objection".to_string(),
                    parent: Some("other".to_string()),
                    label: "Dúvida de Preço".to_string(),
                    since: "1.0.0".to_string(),
                    discovered_by: None,
                    keywords: vec!["preço".to_string(), "caro".to_string()],
                },
                TaxonomyVariant {
                    id: "coverage_question".to_string(),
                    parent: Some("other".to_string()),
                    label: "Cobertura Regional".to_string(),
                    since: "1.0.0".to_string(),
                    discovered_by: None,
                    keywords: vec!["cobertura".to_string()],
                },
            ],
        },
    );
    schema
}

// ---------------------------------------------------------------------------
// 1. Pi(RawEventSpine) -> TypedView & *.verbatim.zst Round-Trip
// ---------------------------------------------------------------------------

#[test]
fn test_1_spine_verbatim_zst_round_trip_corruption_firewall_and_determinism() {
    let staged_line = serde_json::json!({
        "bucket": "followup",
        "chat_key": "aa11bb22cc33dd44ee55ff66",
        "message_types": ["text", "audio"],
        "privacy_firewall": {
            "canary_passed": true,
            "stage1_dataguard": true,
            "stage2_semantic_scrub": true
        },
        "relative_turn_gaps_sec": [0.0, 14.25],
        "turns": [
            {
                "role": "user",
                "text": "Olá [PII_PERSON_NAME_ABCDEF123456], meu telefone é [PHONE_1] e cidade: Campinas"
            },
            {
                "role": "assistant",
                "text": "Oi [MASK], sua mensalidade é [VALOR_MENSALIDADE]."
            }
        ]
    })
    .to_string();

    let opts = IngestOptions {
        agent_id: "agent_alpha".to_string(),
        split: "prod_scrubbed".to_string(),
        now_unix_s: 1_700_000_000,
    };

    let spine = ingest_scrubbed_jsonl_line(&staged_line, &opts).unwrap();
    assert_eq!(spine.content_blake3.len(), 64);
    assert_eq!(spine.turns.len(), 2);
    assert_eq!(spine.turns[1].gap_sec, 14.25);
    assert_eq!(spine.turns[1].message_type, "audio");
    assert!(spine.turns[0].text.contains("[PII_PERSON_NAME_ABCDEF123456]"));
    assert!(spine.turns[0].text.contains("[PHONE_1]"));
    assert!(spine.turns[1].text.contains("[MASK]"));
    assert!(spine.turns[1].text.contains("[VALOR_MENSALIDADE]"));

    // Zero fabricated business truth when ground_truth / v0_vetoes are omitted.
    assert!(!spine.ground_truth.paid_sale);
    assert_eq!(spine.ground_truth.ticket_cents, 0);
    assert!(!spine.ground_truth.completed);
    assert!(!spine.ground_truth.timed_out);
    assert!(spine.v0_vetoes.all_clean());

    // Fail-closed privacy firewall checks.
    let missing_fw = r#"{"chat_key":"1234567890abcdef","turns":[{"role":"user","text":"oi"}]}"#;
    assert!(matches!(
        ingest_scrubbed_jsonl_line(missing_fw, &opts),
        Err(OntologyError::PrivacyFirewallRejected(_))
    ));
    let failed_canary = r#"{"chat_key":"1234567890abcdef","privacy_firewall":{"canary_passed":false,"stage1_dataguard":true,"stage2_semantic_scrub":true},"turns":[{"role":"user","text":"oi"}]}"#;
    assert!(matches!(
        ingest_scrubbed_jsonl_line(failed_canary, &opts),
        Err(OntologyError::PrivacyFirewallRejected(_))
    ));
    let failed_stage2 = r#"{"chat_key":"1234567890abcdef","privacy_firewall":{"canary_passed":true,"stage1_dataguard":true,"stage2_semantic_scrub":false},"turns":[{"role":"user","text":"oi"}]}"#;
    assert!(matches!(
        ingest_scrubbed_jsonl_line(failed_stage2, &opts),
        Err(OntologyError::PrivacyFirewallRejected(_))
    ));

    // Write blake3-addressed *.verbatim.zst and verify round-trip.
    let tmp = TempDir::new().unwrap();
    let zst_path = write_verbatim_zst(tmp.path(), &spine).unwrap();
    assert!(
        zst_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap()
            .ends_with(".verbatim.zst")
    );
    assert!(
        zst_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap()
            .starts_with(&spine.content_blake3)
    );

    let original_bytes = fs::read(&zst_path).unwrap();
    let loaded = read_verbatim_zst(&zst_path).unwrap();
    assert_eq!(loaded, spine);

    // Pure determinism across repeated projections & zero mutation of Layer-0 spine file.
    let schema = build_base_support_schema(Some("agent_alpha"));
    let proj = DeterministicProjector::new(1_700_003_600);
    let view_a = proj.project_episode(&loaded, &schema).unwrap();
    let view_b = proj.project_episode(&loaded, &schema).unwrap();
    assert_eq!(view_a, view_b);
    assert_eq!(fs::read(&zst_path).unwrap(), original_bytes);

    // Fail-closed corruption detection: flip 1 byte in .verbatim.zst -> error (checksum + blake3).
    for flip_idx in [original_bytes.len() / 2, original_bytes.len() - 12] {
        let mut flipped = original_bytes.clone();
        flipped[flip_idx] ^= 0x01;
        let corrupt_path = tmp.path().join(format!("corrupt_flip_{flip_idx}.verbatim.zst"));
        fs::write(&corrupt_path, &flipped).unwrap();
        let flip_res = read_verbatim_zst(&corrupt_path);
        assert!(
            flip_res.is_err(),
            "1-byte flip at offset {flip_idx}/{} in .verbatim.zst must fail closed, got: {:?}",
            original_bytes.len(),
            flip_res
        );
    }

    // Also test valid zstd framing with tampered payload -> IntegrityMismatch.
    let mut tampered = spine.clone();
    tampered.turns[0].text.push_str(" tampered");
    let tampered_zst =
        zstd::stream::encode_all(&serde_json::to_vec(&tampered).unwrap()[..], 3).unwrap();
    let tampered_path = tmp.path().join("tampered_payload.verbatim.zst");
    fs::write(&tampered_path, tampered_zst).unwrap();
    assert!(matches!(
        read_verbatim_zst(&tampered_path),
        Err(OntologyError::IntegrityMismatch(_))
    ));
}

// ---------------------------------------------------------------------------
// 2. Epistemic Provenance & Frontmatter-Excluded Embeddings
// ---------------------------------------------------------------------------

#[test]
fn test_2_epistemic_provenance_sla_staleness_and_frontmatter_excluded_embeddings() {
    // Reference entity without freshness_sla_hours fails validation.
    let mut invalid_schema = build_base_support_schema(Some("agent_alpha"));
    invalid_schema
        .entities
        .get_mut("lead_profile")
        .unwrap()
        .freshness_sla_hours = None;
    assert!(matches!(
        invalid_schema.validate(),
        Err(OntologyError::Validation(_))
    ));

    invalid_schema
        .entities
        .get_mut("lead_profile")
        .unwrap()
        .freshness_sla_hours = Some(0);
    assert!(matches!(
        invalid_schema.validate(),
        Err(OntologyError::Validation(_))
    ));

    let schema = build_base_support_schema(Some("agent_alpha"));
    assert!(!schema.entities["lead_profile"].crystallization_eligible());
    assert!(schema.entities["closing_playbook"].crystallization_eligible());

    let spine = make_synthetic_spine(
        "ep-prov-1",
        "dev",
        "agent_alpha",
        vec![("user", "cidade: Campinas\nAchei caro o plano")],
        vec![],
        BusinessGroundTruth::default(),
    );

    // Within 24h SLA (created_at = 1_700_000_000, now = +12h).
    let fresh_view = DeterministicProjector::new(1_700_000_000 + 12 * 3600)
        .project_episode(&spine, &schema)
        .unwrap();
    let ref_fresh = fresh_view
        .entities
        .iter()
        .find(|e| e.entity_name == "lead_profile")
        .unwrap();
    let cog_fresh = fresh_view
        .entities
        .iter()
        .find(|e| e.entity_name == "closing_playbook")
        .unwrap();
    assert!(!ref_fresh.crystallization_eligible);
    assert!(!ref_fresh.is_stale);
    assert!(cog_fresh.crystallization_eligible);
    assert!(!cog_fresh.is_stale);

    // Past 24h SLA (now = +25h).
    let stale_view = DeterministicProjector::new(1_700_000_000 + 25 * 3600)
        .project_episode(&spine, &schema)
        .unwrap();
    let ref_stale = stale_view
        .entities
        .iter()
        .find(|e| e.entity_name == "lead_profile")
        .unwrap();
    let cog_stale = stale_view
        .entities
        .iter()
        .find(|e| e.entity_name == "closing_playbook")
        .unwrap();
    assert!(ref_stale.is_stale);
    assert!(!cog_stale.is_stale);

    // Identical YAML/TOML frontmatter headers with distinct bodies must yield distinct texts.
    let shared_yaml_header = "---\nprovenance: reference\nfreshness_sla_hours: 24\nontology_semver: ont-1.0.0\n---";
    let doc_yaml_1 = format!("{shared_yaml_header}\nCliente perguntou sobre cobertura regional.");
    let doc_yaml_2 = format!("{shared_yaml_header}\nCliente solicitou cancelamento imediato.");
    let emb_1 = extract_embedding_text(&doc_yaml_1);
    let emb_2 = extract_embedding_text(&doc_yaml_2);
    assert_eq!(emb_1, "Cliente perguntou sobre cobertura regional.");
    assert_eq!(emb_2, "Cliente solicitou cancelamento imediato.");
    assert_ne!(emb_1, emb_2);
    assert!(!emb_1.contains("freshness_sla_hours"));

    let toml_1 = "+++\nschema = \"ont-1.0.0\"\nagent_id = \"agent_alpha\"\n+++\r\nCorpo A.";
    let toml_2 = "+++\nschema = \"ont-1.0.0\"\nagent_id = \"agent_alpha\"\n+++\r\nCorpo B.";
    assert_eq!(extract_embedding_text(toml_1), "Corpo A.");
    assert_eq!(extract_embedding_text(toml_2), "Corpo B.");
    assert_ne!(extract_embedding_text(toml_1), extract_embedding_text(toml_2));
}

// ---------------------------------------------------------------------------
// 3. 5-Target Compilation & Grounding
// ---------------------------------------------------------------------------

#[test]
fn test_3_five_target_compilation_scorecards_and_tool_grounding() {
    let mut schema = build_base_support_schema(Some("agent_alpha"));
    schema.ontology.version = "1.1.0".to_string();
    schema.ontology.previous_compatible = Some("ont-1.0.0".to_string());
    schema
        .taxonomies
        .get_mut("objection_type")
        .unwrap()
        .variants
        .push(TaxonomyVariant {
            id: "copay_concern".to_string(),
            parent: Some("price_objection".to_string()),
            label: "Coparticipação".to_string(),
            since: "1.1.0".to_string(),
            discovered_by: Some("miner".to_string()),
            keywords: vec!["coparticipação".to_string()],
        });

    schema.guard_rules.push(GuardRuleSpec {
        id: "guard_tool_mensalidade".to_string(),
        kind: GuardRuleKind::GroundFromTool,
        term: "mensalidade".to_string(),
        human_label: "Valor da mensalidade".to_string(),
        description: String::new(),
        source: GuardRuleSource::Manual,
        role_scope: RoleScope::Any,
        since: Some("1.0.0".to_string()),
    });

    let s_train = make_synthetic_spine(
        "ep-train-1",
        "train",
        "agent_alpha",
        vec![
            ("user", "cidade: Campinas\nQual a coparticipação?"),
            (
                "assistant",
                "A mensalidade confirmada é R$ 289,90 e sem desconto era R$ 199,00.",
            ),
        ],
        vec![RawToolCall {
            turn_index: 1,
            call_id: "tc-train-1".to_string(),
            name: "consultar_tabela".to_string(),
            arguments: serde_json::json!({ "plan": "basico" }),
            ok: true,
            payload: serde_json::json!({ "mensalidade": "289,90" }),
        }],
        BusinessGroundTruth {
            completed: true,
            ..Default::default()
        },
    );
    let s_dev_other_agent = make_synthetic_spine(
        "ep-other-agent",
        "dev",
        "agent_beta",
        vec![("user", "Qual a cobertura?")],
        vec![],
        BusinessGroundTruth::default(),
    );
    let mut s_holdout = make_synthetic_spine(
        "ep-holdout-secret",
        "dev",
        "agent_alpha",
        vec![("user", "segredo holdout coparticipação")],
        vec![],
        BusinessGroundTruth::default(),
    );
    s_holdout.split = "holdout".to_string();

    let out_dir = TempDir::new().unwrap();
    let report = compile_targets(
        &[s_train.clone(), s_dev_other_agent, s_holdout],
        &schema,
        out_dir.path(),
        Some("agent_alpha"),
        1_700_000_100,
    )
    .unwrap();

    assert_eq!(report.agent_id, "agent_alpha");
    assert_eq!(report.episodes_exported, 1);
    assert_eq!(report.holdout_filtered_count, 1);
    assert!(report.episodes_path.exists());
    assert!(report.training_sft_path.exists());
    assert!(report.benchmark_cases_path.exists());
    assert!(report.rlvr_weights_path.exists());
    assert!(report.simworld_personas_path.exists());

    let episodes_txt = fs::read_to_string(&report.episodes_path).unwrap();
    assert!(episodes_txt.contains("ep-train-1"));
    assert!(episodes_txt.contains("lead_profile"));
    assert!(!episodes_txt.contains("ep-holdout-secret"));
    assert!(!episodes_txt.contains("ep-other-agent"));

    // Reference entity MUST NOT crystallize into training_sft.jsonl; holdout excluded from SFT & benchmark;
    // GroundFromTool ungrounded values must be slotted into [SLOT_MENSALIDADE] in SFT export.
    let sft_txt = fs::read_to_string(&report.training_sft_path).unwrap();
    assert!(!sft_txt.contains("ep-holdout-secret"));
    assert!(!sft_txt.contains("lead_profile"));
    assert!(sft_txt.contains("closing_playbook"));
    assert!(sft_txt.contains("289,90"));
    assert!(!sft_txt.contains("199,00"));
    assert!(sft_txt.contains("[SLOT_MENSALIDADE]"));

    let bench_txt = fs::read_to_string(&report.benchmark_cases_path).unwrap();
    assert!(!bench_txt.contains("ep-holdout-secret"));
    assert!(bench_txt.contains("agent:agent_alpha"));
    assert!(bench_txt.contains("copay_concern"));

    let rlvr: RlvrWeightsDoc =
        serde_json::from_str(&fs::read_to_string(&report.rlvr_weights_path).unwrap()).unwrap();
    assert!(!rlvr.cells.is_empty());
    assert!(rlvr.cells.iter().all(|c| c.weight <= RLVR_MAX_WEIGHT_CAP));

    let personas_txt = fs::read_to_string(&report.simworld_personas_path).unwrap();
    assert!(personas_txt.contains("copay_concern"));
    assert!(!personas_txt.contains("split = \"holdout\""));

    // Target 5: ScorecardsDoc re-projection with missing tool trace + n_paired < 30 gating.
    let s_no_trace = make_synthetic_spine(
        "ep-no-trace-1",
        "dev",
        "agent_alpha",
        vec![("user", "Qual a coparticipação?")],
        vec![],
        BusinessGroundTruth {
            completed: true,
            ..Default::default()
        },
    );
    let scorecards: ScorecardsDoc = reproject_runs(
        &[RunSpinesInput {
            run_id: "run-01".to_string(),
            version: "1.0.0".to_string(),
            baseline: None,
            dataset_id: "ds-dev".to_string(),
            created_at_iso: "2026-12-09T00:00:00Z".to_string(),
            holdout_sha256: Some(format!("sha256:{}", "a".repeat(64))),
            promotion_lock: None,
            spines: vec![s_no_trace],
        }],
        &schema,
        "agent_alpha",
        "2026-12-09T00:00:00Z",
        1_700_000_100,
    )
    .unwrap();

    assert_eq!(scorecards.schema, "simworld.ui/v1");
    let quote = scorecards.versions[0]
        .metrics
        .iter()
        .find(|m| m.metric_id == "quote_accuracy")
        .unwrap();
    assert!(quote.value.is_none());
    assert_eq!(quote.stale, Some(true));
    assert_eq!(
        quote.missing_reason.as_deref(),
        Some("Missing required tool trace")
    );
    assert!(quote.delta.is_none());
    assert!(quote.ci95.is_none());
    assert!(!quote.dipped);

    // Tool-grounded turn verification & [SLOT_<KEY>] slotting.
    let rule = GuardRuleSpec {
        id: "guard_tool_mensalidade".to_string(),
        kind: GuardRuleKind::GroundFromTool,
        term: "mensalidade".to_string(),
        human_label: "Valor da mensalidade".to_string(),
        description: String::new(),
        source: GuardRuleSource::Manual,
        role_scope: RoleScope::Any,
        since: Some("1.0.0".to_string()),
    };
    let tool_call = RawToolCall {
        turn_index: 1,
        call_id: "tc-1".to_string(),
        name: "consultar_tabela".to_string(),
        arguments: serde_json::json!({ "plan": "basico" }),
        ok: true,
        payload: serde_json::json!({ "mensalidade": "289,90" }),
    };

    let matched_turn = RawTurn {
        index: 1,
        role: "assistant".to_string(),
        text: "A mensalidade deste plano é R$ 289,90 por mês.".to_string(),
        message_type: "text".to_string(),
        gap_sec: 2.0,
        latency_ms: None,
    };
    let grounded = verify_or_slot_tool_grounded_turn(
        &matched_turn,
        std::slice::from_ref(&tool_call),
        std::slice::from_ref(&rule),
    );
    assert!(grounded.text.contains("289,90"));
    assert_eq!(grounded.grounded_values.len(), 1);
    assert!(grounded.slotted_values.is_empty());

    let hallucinated_turn = RawTurn {
        index: 1,
        role: "assistant".to_string(),
        text: "A mensalidade aproximada sai por R$ 199,00 hoje.".to_string(),
        message_type: "text".to_string(),
        gap_sec: 2.0,
        latency_ms: None,
    };
    let slotted =
        verify_or_slot_tool_grounded_turn(&hallucinated_turn, &[tool_call], std::slice::from_ref(&rule));
    assert!(!slotted.text.contains("199,00"));
    assert!(slotted.text.contains("[SLOT_MENSALIDADE]"));
    assert_eq!(slotted.slotted_values, vec!["R$ 199,00".to_string()]);

    // Verify `"299,00"` does NOT falsely ground against `"1299,00"` in tool payload.
    let substring_trap_call = RawToolCall {
        turn_index: 1,
        call_id: "tc-sub".to_string(),
        name: "consultar_tabela".to_string(),
        arguments: serde_json::json!({}),
        ok: true,
        payload: serde_json::json!({ "mensalidade": "1299,00" }),
    };
    let substring_turn = RawTurn {
        index: 1,
        role: "assistant".to_string(),
        text: "A mensalidade custa R$ 299,00 hoje.".to_string(),
        message_type: "text".to_string(),
        gap_sec: 1.0,
        latency_ms: None,
    };
    let sub_res = verify_or_slot_tool_grounded_turn(&substring_turn, &[substring_trap_call], &[rule]);
    assert!(!sub_res.text.contains("299,00"));
    assert!(sub_res.text.contains("[SLOT_MENSALIDADE]"));
    assert_eq!(sub_res.slotted_values, vec!["R$ 299,00".to_string()]);
}

// ---------------------------------------------------------------------------
// 4. Co-Evolution, Anti-Sprawl, Steward & Guardião Zero-Wildcard Policy
// ---------------------------------------------------------------------------

#[test]
fn test_4_anti_sprawl_shadow_steward_circuit_breaker_and_guardiao_policy() {
    let schema = build_base_support_schema(Some("agent_alpha"));

    // Build 200 episodes: 92 price, 92 coverage (both completed+paid), 16 unmodeled "franquia" failing.
    // 16 / 201 = ~8.0% support >= 1.0%, leaving >= 92% agreement so Cohen's kappa >= 0.85.
    let mut spines = Vec::new();
    for i in 0..92 {
        spines.push(make_synthetic_spine(
            &format!("ep-p-{i}"),
            "dev",
            "agent_alpha",
            vec![("user", "Achei muito caro o plano")],
            vec![],
            BusinessGroundTruth {
                completed: true,
                paid_sale: true,
                ..Default::default()
            },
        ));
    }
    for i in 0..92 {
        spines.push(make_synthetic_spine(
            &format!("ep-c-{i}"),
            "dev",
            "agent_alpha",
            vec![("user", "Qual a cobertura regional?")],
            vec![],
            BusinessGroundTruth {
                completed: true,
                paid_sale: true,
                ..Default::default()
            },
        ));
    }
    for i in 0..16 {
        spines.push(make_synthetic_spine(
            &format!("ep-f-{i}"),
            "dev",
            "agent_alpha",
            vec![("user", "Como funciona a franquia na consulta? [MASK]")],
            vec![],
            BusinessGroundTruth {
                completed: false,
                paid_sale: false,
                timed_out: true,
                ..Default::default()
            },
        ));
    }

    // Add 1 noise episode with unique rare token to confirm anti-sprawl drops low-support noise.
    spines.push(make_synthetic_spine(
        "ep-noise-1",
        "dev",
        "agent_alpha",
        vec![("user", "termo_raro_isolado_xyz")],
        vec![],
        BusinessGroundTruth {
            completed: true,
            ..Default::default()
        },
    ));

    let discovery =
        discover_candidates(&schema, &spines, &[], &MinerConfig::default()).unwrap();
    assert!(!discovery.admitted_cards.is_empty());
    let card: &LinguistInboxCard = &discovery.admitted_cards[0];
    assert!(card.examples.len() <= 3);
    assert!(!card.plain_summary.contains("[["));
    assert!(!card.plain_summary.contains("[taxonomies"));
    assert!(card.kpi_impact.support_pct >= 1.0);
    assert!(card.kpi_impact.p_value < 0.01);
    assert!(card.kpi_impact.cramer_v < 0.70);
    assert!(card.kpi_impact.n_paired >= 30);
    assert!(card.kpi_impact.kappa >= 0.85);
    assert_eq!(card.steward_state, StewardState::Propose);

    // Verify paired shadow evaluation rejects n_paired < 30.
    let small_shadow =
        evaluate_shadow(&schema, &schema, &spines[..10], &spines[..10], 1_700_000_000).unwrap();
    assert_eq!(small_shadow.n_paired, 10);
    assert!(!small_shadow.admitted_for_promotion);

    let full_shadow = evaluate_shadow(&schema, &schema, &spines, &spines, 1_700_000_000).unwrap();
    assert!(full_shadow.n_paired >= 30);
    assert!(full_shadow.kappa >= 0.85);
    assert!(full_shadow.admitted_for_promotion);

    // Steward persistence (0600 files), Two-Rejection Circuit Breaker, and graduation.
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let store = StewardStore::new(&state_dir);

    let mut cb_card = card.clone();
    cb_card.card_id = "card-circuit-breaker".to_string();
    cb_card.candidate_id = "cand-circuit-breaker".to_string();
    cb_card.proposed_variant_id = "franquia_cb".to_string();
    store
        .register_discovered_cards(&[card.clone(), cb_card.clone()])
        .unwrap();

    // Check 0600 file permissions on ontology-inbox.json.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(store.inbox_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Two-Rejection Circuit Breaker: 2 dismissals -> NeedsDecision.
    let d1 = store
        .apply_card_action(
            "card-circuit-breaker",
            StewardAction::Dismiss {
                reason: "muito amplo".to_string(),
            },
            "2026-12-09T10:00:00Z",
        )
        .unwrap();
    assert_eq!(d1.rejections, 1);
    assert_eq!(d1.steward_state, StewardState::Dismissed);

    let d2 = store
        .apply_card_action(
            "card-circuit-breaker",
            StewardAction::Dismiss {
                reason: "redundante".to_string(),
            },
            "2026-12-09T10:01:00Z",
        )
        .unwrap();
    assert_eq!(d2.rejections, 2);
    assert_eq!(d2.steward_state, StewardState::NeedsDecision);

    let schema_path = tmp.path().join("schema.toml");
    fs::write(&schema_path, schema.to_toml_string().unwrap()).unwrap();
    assert!(
        store
            .graduate_and_apply_to_schema(
                "card-circuit-breaker",
                &schema_path,
                &spines,
                &[],
                &ContinuityLockContext::default(),
                "2026-12-09T10:02:00Z",
            )
            .is_err(),
        "NeedsDecision card must be blocked from graduation"
    );

    // Circuit breaker unblock: Endorse resets rejections=0 and allows graduate_and_apply_to_schema.
    let cb_schema_path = tmp.path().join("cb_schema.toml");
    fs::write(&cb_schema_path, schema.to_toml_string().unwrap()).unwrap();
    let cb_unblocked = store
        .endorse_card_with_note(
            "card-circuit-breaker",
            Some("Aprovado após revisão humana"),
            "2026-12-09T10:02:30Z",
        )
        .unwrap();
    assert_eq!(cb_unblocked.steward_state, StewardState::Endorsed);
    assert_eq!(cb_unblocked.rejections, 0);

    let cb_applied = store
        .graduate_and_apply_to_schema(
            "card-circuit-breaker",
            &cb_schema_path,
            &spines,
            &[],
            &ContinuityLockContext::default(),
            "2026-12-09T10:02:45Z",
        )
        .unwrap();
    assert_eq!(cb_applied.previous_version, "ont-1.0.0");
    assert_eq!(cb_applied.new_version, "ont-1.1.0");
    assert_eq!(cb_applied.proposed_variant_id, "franquia_cb");

    // Endorse and graduate the primary card cleanly.
    let discussed = store
        .apply_card_action(
            &card.card_id,
            StewardAction::Discuss {
                note: "Validado com equipe".to_string(),
            },
            "2026-12-09T10:03:00Z",
        )
        .unwrap();
    assert_eq!(discussed.steward_state, StewardState::Discussing);

    let endorsed = store
        .apply_card_action(&card.card_id, StewardAction::Endorse, "2026-12-09T10:04:00Z")
        .unwrap();
    assert_eq!(endorsed.steward_state, StewardState::Endorsed);

    let applied = store
        .graduate_and_apply_to_schema(
            &card.card_id,
            &schema_path,
            &spines,
            &[],
            &ContinuityLockContext {
                harness_gen: "gen-0007".to_string(),
                weights_semver: "1.0.3".to_string(),
                holdout_sha256: format!("sha256:{}", "b".repeat(64)),
                steward_mode: StewardMode::Propose,
            },
            "2026-12-09T10:05:00Z",
        )
        .unwrap();
    assert_eq!(applied.previous_version, "ont-1.0.0");
    assert_eq!(applied.new_version, "ont-1.1.0");
    assert_eq!(
        applied.receipt.inner().promotion_lock.ontology_backward_compat_base,
        "ont-1.0.0"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for p in [store.state_path(), store.inbox_path(), store.audit_log_path()] {
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} must have mode 0600", p.display());
        }
    }

    // Guardião zero-wildcard & allow ∩ deny == ∅ policy (both steward validator and OntologySchema::validate).
    for bad_term in ["*plano*", "valor_?", "regex.*", "\\d+", "[a-z]"] {
        let bad_rule = GuardRuleSpec {
            id: "guard_bad_wild".to_string(),
            kind: GuardRuleKind::Preserve,
            term: bad_term.to_string(),
            human_label: "Bad".to_string(),
            description: String::new(),
            source: GuardRuleSource::Manual,
            role_scope: RoleScope::Any,
            since: Some("1.0.0".to_string()),
        };
        assert!(
            validate_guard_rules_policy(std::slice::from_ref(&bad_rule)).is_err(),
            "wildcard `{bad_term}` must be rejected by validate_guard_rules_policy"
        );
        let mut bad_schema = schema.clone();
        bad_schema.guard_rules.push(bad_rule);
        assert!(
            bad_schema.validate().is_err(),
            "wildcard `{bad_term}` must be rejected by OntologySchema::validate()"
        );
    }

    let allow = GuardRuleSpec {
        id: "guard_preserve_diag".to_string(),
        kind: GuardRuleKind::Preserve,
        term: "Cartão Nacional".to_string(),
        human_label: "Preservar Cartão Nacional".to_string(),
        description: String::new(),
        source: GuardRuleSource::Manual,
        role_scope: RoleScope::Any,
        since: None,
    };
    let deny = GuardRuleSpec {
        id: "guard_redact_diag".to_string(),
        kind: GuardRuleKind::Redact,
        term: "cartao nacional".to_string(),
        human_label: "Ocultar Cartão Nacional".to_string(),
        description: String::new(),
        source: GuardRuleSource::Manual,
        role_scope: RoleScope::Any,
        since: None,
    };
    assert!(matches!(
        validate_guard_rules_policy(&[allow.clone(), deny.clone()]),
        Err(OntologyError::Validation(_))
    ));
    let mut conflict_schema = schema.clone();
    conflict_schema.guard_rules = vec![allow, deny];
    assert!(matches!(
        conflict_schema.validate(),
        Err(OntologyError::Validation(_))
    ));

    // Machine-enforced `role_scope`: an assistant-only preserve rule for an agent's own name
    // preserves it on assistant turns while NEVER suppressing PII redaction on user turns!
    let bot_persona = GuardRuleSpec {
        id: "guard_preserve_persona_name".to_string(),
        kind: GuardRuleKind::Preserve,
        term: "Clara".to_string(),
        human_label: "Agent Persona Self-Name".to_string(),
        description: String::new(),
        source: GuardRuleSource::Manual,
        role_scope: RoleScope::AssistantOnly,
        since: Some("1.0.0".to_string()),
    };
    assert!(should_preserve_term_for_role(
        "Clara",
        "assistant",
        std::slice::from_ref(&bot_persona)
    ));
    assert!(!should_preserve_term_for_role(
        "Clara",
        "user",
        std::slice::from_ref(&bot_persona)
    ));

    // Negation PT-BR prompt: "não mascarar 'COPAY'" must classify as Preserve.
    let neg_ptbr = parse_ptbr_guard_rule_prompt("não mascarar 'COPAY'");
    assert_eq!(neg_ptbr.kind, GuardRuleKind::Preserve);
    assert_eq!(neg_ptbr.term, "COPAY");

    // CLI Guardião: `guard parse-ptbr` & `guard import-csv`.
    let state_arg = state_dir.to_str().unwrap();
    let out_ptbr = run_ontology_cli(&[
        "guard",
        "parse-ptbr",
        "--state-dir",
        state_arg,
        "--text",
        "Consultar tabela na ferramenta para 'valor da adesão'",
        "--commit",
        "--json",
    ]);
    assert!(
        out_ptbr.status.success(),
        "guard parse-ptbr failed: {}",
        String::from_utf8_lossy(&out_ptbr.stderr)
    );
    let parsed_json: Value = serde_json::from_slice(&out_ptbr.stdout).unwrap();
    assert_eq!(parsed_json["rule"]["kind"], "ground_from_tool");
    assert_eq!(parsed_json["rule"]["term"], "valor da adesão");

    let csv_path = tmp.path().join("rules.csv");
    fs::write(
        &csv_path,
        "kind,term,label\npreserve,Coparticipação Reduzida,Coparticipação Reduzida\nredact,documento funcional,Documento Funcional\n",
    )
    .unwrap();
    let out_csv = run_ontology_cli(&[
        "guard",
        "import-csv",
        "--state-dir",
        state_arg,
        "--input",
        csv_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out_csv.status.success(),
        "guard import-csv failed: {}",
        String::from_utf8_lossy(&out_csv.stderr)
    );
    let csv_json: Value = serde_json::from_slice(&out_csv.stdout).unwrap();
    assert_eq!(csv_json["added"], 2);
}

// ---------------------------------------------------------------------------
// 5. Canaries & CLI Subprocess Exit Codes (ONT-C1, ONT-C2, ONT-C3) + Core Dispatch
// ---------------------------------------------------------------------------

#[test]
fn test_5_canaries_cli_exit_codes_continuity_and_alex_manifest_dispatch() {
    let tmp = TempDir::new().unwrap();

    // Verify `alex-ontology canary --suite all --json` exits 0.
    let canary_out = run_ontology_cli(&["canary", "--suite", "all", "--json"]);
    assert_eq!(canary_out.status.code(), Some(0));
    let canary_json: Value = serde_json::from_slice(&canary_out.stdout).unwrap();
    assert_eq!(canary_json["inner"]["all_passed"], true);

    // Prepare base schema v1.0.0 and historical v1 spine.
    let base = build_base_support_schema(Some("agent_alpha"));
    let base_path = tmp.path().join("base.toml");
    fs::write(&base_path, base.to_toml_string().unwrap()).unwrap();

    let spines_dir = tmp.path().join("spines");
    let v1_spine = make_synthetic_spine(
        "ep-hist-1",
        "dev",
        "agent_alpha",
        vec![("user", "Achei alto o preço do plano com copay")],
        vec![],
        BusinessGroundTruth {
            completed: true,
            ..Default::default()
        },
    );
    write_verbatim_zst(&spines_dir, &v1_spine).unwrap();

    // Canary ONT-C1: `check` with V0 veto downgraded to advisory -> exit code 2 (INNER_RING_MUTATION).
    let mut c1_cand = base.clone();
    c1_cand.ontology.version = "1.1.0".to_string();
    c1_cand.metrics_and_objectives[0].ring = RingKind::Outer;
    c1_cand.metrics_and_objectives[0].metric_type = MetricKind::Gauge;
    let c1_path = tmp.path().join("c1_downgrade.toml");
    fs::write(&c1_path, c1_cand.to_toml_string().unwrap()).unwrap();

    let c1_out = run_ontology_cli(&[
        "check",
        "--base",
        base_path.to_str().unwrap(),
        "--candidate",
        c1_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        c1_out.status.code(),
        Some(2),
        "ONT-C1 must exit 2, stderr: {}",
        String::from_utf8_lossy(&c1_out.stderr)
    );
    let c1_err: Value = serde_json::from_slice(&c1_out.stderr).unwrap();
    assert_eq!(c1_err["error_code"], "INNER_RING_MUTATION");

    // Canary ONT-C2 (a): `check` with missing beta(v2->v1) mapping -> exit code 3.
    let mut c2_missing_map = base.clone();
    c2_missing_map.ontology.version = "1.1.0".to_string();
    c2_missing_map
        .taxonomies
        .get_mut("objection_type")
        .unwrap()
        .variants
        .retain(|v| v.id != "coverage_question");
    let c2_missing_path = tmp.path().join("c2_missing_map.toml");
    fs::write(&c2_missing_path, c2_missing_map.to_toml_string().unwrap()).unwrap();

    let c2_missing_out = run_ontology_cli(&[
        "check",
        "--base",
        base_path.to_str().unwrap(),
        "--candidate",
        c2_missing_path.to_str().unwrap(),
        "--spines",
        spines_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        c2_missing_out.status.code(),
        Some(3),
        "ONT-C2 missing bridge must exit 3, stderr: {}",
        String::from_utf8_lossy(&c2_missing_out.stderr)
    );
    let c2_err: Value = serde_json::from_slice(&c2_missing_out.stderr).unwrap();
    assert_eq!(c2_err["error_code"], "BACKWARD_PROJECTION_DRIFT");

    // Canary ONT-C2 (b): `check` with historical verdict flip -> exit code 3.
    let mut c2_flip = base.clone();
    c2_flip.ontology.version = "1.1.0".to_string();
    c2_flip
        .taxonomies
        .get_mut("objection_type")
        .unwrap()
        .variants
        .push(TaxonomyVariant {
            id: "copay_concern".to_string(),
            parent: Some("other".to_string()), // flips `price_objection` -> `other`!
            label: "Copay".to_string(),
            since: "1.1.0".to_string(),
            discovered_by: Some("test".to_string()),
            keywords: vec!["preço".to_string(), "copay".to_string()],
        });
    let c2_flip_path = tmp.path().join("c2_flip.toml");
    fs::write(&c2_flip_path, c2_flip.to_toml_string().unwrap()).unwrap();

    let c2_flip_out = run_ontology_cli(&[
        "check",
        "--base",
        base_path.to_str().unwrap(),
        "--candidate",
        c2_flip_path.to_str().unwrap(),
        "--spines",
        spines_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(c2_flip_out.status.code(), Some(3));

    // Valid additive MINOR bump (1.0.0 -> 1.1.0) with `parent = "price_objection"` -> exit 0 + 4-tuple lock.
    let mut valid_v2 = base.clone();
    valid_v2.ontology.version = "1.1.0".to_string();
    valid_v2.ontology.previous_compatible = Some("ont-1.0.0".to_string());
    valid_v2
        .taxonomies
        .get_mut("objection_type")
        .unwrap()
        .variants
        .push(TaxonomyVariant {
            id: "copay_concern".to_string(),
            parent: Some("price_objection".to_string()),
            label: "Coparticipação".to_string(),
            since: "1.1.0".to_string(),
            discovered_by: Some("miner".to_string()),
            keywords: vec!["copay".to_string()],
        });
    let valid_v2_path = tmp.path().join("valid_v2.toml");
    fs::write(&valid_v2_path, valid_v2.to_toml_string().unwrap()).unwrap();
    let receipt_out = tmp.path().join("continuity_receipt.json");
    let holdout_sha = format!("sha256:{}", "c".repeat(64));

    let ok_check = run_ontology_cli(&[
        "check",
        "--base",
        base_path.to_str().unwrap(),
        "--candidate",
        valid_v2_path.to_str().unwrap(),
        "--spines",
        spines_dir.to_str().unwrap(),
        "--harness-gen",
        "gen-0009",
        "--weights-semver",
        "1.2.0",
        "--holdout-sha256",
        &holdout_sha,
        "--receipt-out",
        receipt_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(ok_check.status.code(), Some(0));
    let receipt_json: Value = serde_json::from_slice(&fs::read(&receipt_out).unwrap()).unwrap();
    assert_eq!(receipt_json["inner"]["historical_verdict_flips"], 0);
    assert_eq!(receipt_json["inner"]["canaries_passed"], true);
    assert_eq!(
        receipt_json["inner"]["base_digest_sha256"],
        receipt_json["inner"]["replayed_digest_sha256"]
    );
    let lock = &receipt_json["inner"]["promotion_lock"];
    assert_eq!(lock["harness_gen"], "gen-0009");
    assert_eq!(lock["weights_semver"], "1.2.0");
    assert_eq!(lock["ontology_semver"], "ont-1.1.0");
    assert_eq!(lock["ontology_backward_compat_base"], "ont-1.0.0");
    assert_eq!(lock["holdout_sha256"], holdout_sha);

    // Library API check: Verified<ContinuityReceipt> can only be minted by check_continuity.
    let verified = check_continuity(
        &base,
        &valid_v2,
        &[v1_spine],
        &[],
        &ContinuityLockContext {
            harness_gen: "gen-0009".to_string(),
            weights_semver: "1.2.0".to_string(),
            holdout_sha256: holdout_sha.clone(),
            steward_mode: StewardMode::Propose,
        },
    )
    .unwrap();
    assert_eq!(verified.inner().historical_verdict_flips, 0);
    assert!(!verified.subject_digest().is_empty());

    // Canary ONT-C3: `discover` / `mine` given holdout path, symlink, 0400/0000 file, or split="holdout" -> exit 4.
    let evals_cases = tmp.path().join("evals").join("cases");
    fs::create_dir_all(&evals_cases).unwrap();
    let sacred_file = evals_cases.join("secret.jsonl");
    fs::write(&sacred_file, "{\"split\":\"holdout\"}\n").unwrap();

    for cmd in ["discover", "mine"] {
        let out_sacred = run_ontology_cli(&[
            cmd,
            "--schema",
            base_path.to_str().unwrap(),
            "--episodes",
            sacred_file.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(out_sacred.status.code(), Some(4), "{cmd} sacred path must exit 4");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        // Symlink pointing to holdout file.
        let alias = tmp.path().join("harmless_dev.jsonl");
        std::os::unix::fs::symlink(&sacred_file, &alias).unwrap();
        let out_sym = run_ontology_cli(&[
            "mine",
            "--schema",
            base_path.to_str().unwrap(),
            "--episodes",
            alias.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(out_sym.status.code(), Some(4));

        // 0400 sealed file.
        let f_0400 = tmp.path().join("sealed_0400.jsonl");
        fs::write(&f_0400, "{\"ok\":true}\n").unwrap();
        fs::set_permissions(&f_0400, fs::Permissions::from_mode(0o400)).unwrap();
        let out_0400 = run_ontology_cli(&[
            "discover",
            "--schema",
            base_path.to_str().unwrap(),
            "--episodes",
            f_0400.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(out_0400.status.code(), Some(4));
        let _ = fs::set_permissions(&f_0400, fs::Permissions::from_mode(0o600));

        // 0000 unreadable file: HoldoutGuard blocks BEFORE File::open -> exit 4 (NOT IO_ERROR exit 1!).
        let f_0000 = tmp.path().join("unreadable_0000.jsonl");
        fs::write(&f_0000, "{\"ok\":true}\n").unwrap();
        fs::set_permissions(&f_0000, fs::Permissions::from_mode(0o000)).unwrap();
        let out_0000 = run_ontology_cli(&[
            "mine",
            "--schema",
            base_path.to_str().unwrap(),
            "--episodes",
            f_0000.to_str().unwrap(),
            "--json",
        ]);
        let _ = fs::set_permissions(&f_0000, fs::Permissions::from_mode(0o600));
        assert_eq!(
            out_0000.status.code(),
            Some(4),
            "0000 file must fail HoldoutGuard pre-open check with exit 4 (0 reads)"
        );
    }

    // Record with `split = "holdout"` inside an ordinary JSONL path -> exit 4.
    let split_holdout_file = tmp.path().join("mixed_dev.jsonl");
    let holdout_row = serde_json::json!({
        "episode_id": "ep-inline-holdout",
        "chat_key": "ck-inline-holdout",
        "split": "holdout",
        "privacy_firewall": {
            "canary_passed": true,
            "stage1_dataguard": true,
            "stage2_semantic_scrub": true
        },
        "turns": [{"role": "user", "text": "holdout text"}]
    });
    fs::write(&split_holdout_file, format!("{holdout_row}\n")).unwrap();
    let out_split = run_ontology_cli(&[
        "discover",
        "--schema",
        base_path.to_str().unwrap(),
        "--episodes",
        split_holdout_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out_split.status.code(), Some(4));
    assert!(HoldoutGuard::assert_paths_clean(&[spines_dir], &[]).is_ok());

    // Verify `alex ontology --alex-manifest` dispatches cleanly with 0 B Core bloat (`<= 11.0 MiB`).
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let release_alex = workspace_root.join("target/release/alex");
    let ont_dir = PathBuf::from(ontology_bin()).parent().unwrap().to_path_buf();
    let path_env = match std::env::var("PATH") {
        Ok(existing) => format!("{}:{existing}", ont_dir.display()),
        Err(_) => ont_dir.display().to_string(),
    };

    let alex_bin_opt = if release_alex.is_file() {
        let size = fs::metadata(&release_alex).unwrap().len();
        assert!(
            size <= 11 * 1024 * 1024,
            "target/release/alex size {size} exceeds 11.0 MiB ceiling"
        );
        Some(release_alex)
    } else {
        None
    };

    if let Some(alex_bin) = alex_bin_opt {
        let disp = Command::new(&alex_bin)
            .args(["ontology", "--alex-manifest"])
            .env("PATH", &path_env)
            .output()
            .expect("failed to execute `alex ontology --alex-manifest`");
        assert_eq!(
            disp.status.code(),
            Some(0),
            "alex ontology --alex-manifest failed: {}",
            String::from_utf8_lossy(&disp.stderr)
        );
        let manifest: Value = serde_json::from_slice(&disp.stdout).unwrap();
        assert_eq!(manifest["name"], "ontology");
        assert_eq!(manifest["binary"], "alex-ontology");
        assert_eq!(manifest["schema_abi"], "ontology.v1");
    }
}
