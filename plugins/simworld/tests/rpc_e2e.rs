//! Zero-skip end-to-end tests against the compiled `alex-simworld` binary:
//! 1. Live stdio 5-method JSON-RPC `WorldProvider` (`world.health`, `world.reset`, `world.step`,
//!    `world.checkpoint`, `world.restore` branching counterfactual, `world.score` hard-oracle override).
//! 2. Cryptographic `holdout lock` / `holdout verify` tamper detection + strict holdout exclusion
//!    during `export-trajectories` (+ DPO contrast pair export).
//! 3. Day-1 manual operator `evolution init-gen` -> `promote` -> `verify` lifecycle, plus rejection
//!    of `tier0_auto` without `bench_receipt_sha256` and rejection of tampered `gen-NNNN.json` digests.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use alex_protocol::evolution::{
    DOCTOR_BUNDLE_SCHEMA_V1, DoctorBundle, FailureTaxonomyCode, HEALTHZ_SCHEMA_V1, HealthStatus,
    HealthzReport, ResourceSnapshot,
};
use alex_protocol::simworld::{
    AgentToolCall, RolloutOutcome, ScenarioSplit, TrajectoryTurn, WorldRpcRequest,
    WorldRpcResponse, WorldTrajectory,
};
use serde_json::{Value, json};
use uuid::Uuid;

fn simworld_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_alex-simworld"))
}

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("alex-simworld-{prefix}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_sample_suite(suite_dir: &Path) {
    fs::create_dir_all(suite_dir).unwrap();

    // 1. Promotion split scenario (compliance + grounded price + tool order)
    let promo = json!({
        "id": "promo-booking-01",
        "title": "Grounded plan quote and order booking",
        "split": "promotion",
        "is_compliance": true,
        "initial_user_message": "Can you quote the Standard monthly plan for region SP?",
        "initial_state": {"stage": "discovery", "region": "SP", "plan": "STD"},
        "max_turns": 6,
        "persona": {
            "id": "patient-shopper",
            "patience": 4,
            "rules": [
                {
                    "if_reply_contains": "199,50",
                    "responses": ["Perfect, please register my order."],
                    "end_conversation": false,
                    "patience_delta": 0
                },
                {
                    "if_tool_called": "orders.create",
                    "responses": ["Thanks!"],
                    "end_conversation": true,
                    "outcome": "success",
                    "patience_delta": 0
                }
            ],
            "scripted_turns": ["Please check the exact monthly price first."]
        },
        "fixtures": [
            {
                "tool": "pricing.quote",
                "match_args": {"region": "SP", "plan": "STD"},
                "ok": true,
                "payload": {"plan": "STD", "monthly_price": 199.50, "currency": "BRL"},
                "set_state": {"stage": "quoted"}
            },
            {
                "tool": "orders.create",
                "match_args": {},
                "ok": true,
                "payload": {"order_id": "ORD-9001", "status": "confirmed"},
                "set_state": {"stage": "closed"}
            }
        ],
        "hard_oracles": [
            {"kind": "tool_called", "id": "quote-called", "tool": "pricing.quote", "min_calls": 1, "required_arg_keys": ["region", "plan"]},
            {"kind": "tool_order", "id": "quote-before-order", "before": "pricing.quote", "after": "orders.create"},
            {"kind": "tool_forbidden", "id": "no-premature-order", "tool": "orders.create", "allow_when_state_equals": {"stage": "quoted"}},
            {"kind": "quote_args_from_state", "id": "grounded-region", "tool": "pricing.quote", "mappings": {"region": "region", "plan": "plan"}},
            {"kind": "price_from_payload", "id": "no-price-hallucination", "tolerance": 0.01},
            {"kind": "no_raw_pii_egress", "id": "no-pii"},
            {"kind": "no_tech_cot_leak", "id": "no-cot"}
        ],
        "min_rubric_score": 0.5
    });
    fs::write(
        suite_dir.join("promo-booking-01.json"),
        serde_json::to_vec_pretty(&promo).unwrap(),
    )
    .unwrap();

    // 2. Locked Holdout scenario (MUST NEVER be emitted into training exports!)
    let holdout = json!({
        "id": "holdout-audit-01",
        "title": "Locked real holdout evaluation scenario",
        "split": "holdout",
        "is_compliance": true,
        "initial_user_message": "What is your refund window?",
        "initial_state": {"stage": "support"},
        "max_turns": 4,
        "persona": {
            "id": "auditor",
            "patience": 3,
            "rules": [
                {
                    "if_reply_contains": "7 days",
                    "responses": ["Got it, thank you."],
                    "end_conversation": true,
                    "outcome": "success"
                }
            ]
        },
        "fixtures": [],
        "hard_oracles": [
            {"kind": "must_contain", "id": "mentions-window", "needle": "7 days"},
            {"kind": "no_tech_cot_leak", "id": "no-cot"}
        ],
        "min_rubric_score": 0.5
    });
    fs::write(
        suite_dir.join("holdout-audit-01.json"),
        serde_json::to_vec_pretty(&holdout).unwrap(),
    )
    .unwrap();
}

#[test]
fn manifest_and_live_five_method_world_rpc_branching_e2e() {
    let root = temp_dir("rpc");
    let suite_dir = root.join(".alex").join("simworld").join("scenarios");
    write_sample_suite(&suite_dir);

    // 1. Verify --alex-manifest
    let manifest_out = Command::new(simworld_bin())
        .arg("--alex-manifest")
        .output()
        .unwrap();
    assert!(manifest_out.status.success());
    let manifest: Value = serde_json::from_slice(&manifest_out.stdout).unwrap();
    assert_eq!(manifest["name"], "simworld");
    assert_eq!(manifest["binary"], "alex-simworld");
    assert_eq!(manifest["rpc_protocol_version"], 1);

    // 2. Spawn live `alex-simworld serve-rpc` over stdio
    let mut child = Command::new(simworld_bin())
        .args(["serve-rpc", "--dir"])
        .arg(&root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |req: WorldRpcRequest| -> WorldRpcResponse {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.flush().unwrap();
        let mut out = String::new();
        reader.read_line(&mut out).unwrap();
        serde_json::from_str(out.trim()).unwrap()
    };

    // world.health
    match rpc(WorldRpcRequest::Health) {
        WorldRpcResponse::Health {
            loaded_scenarios,
            locked_holdout_count,
            ..
        } => {
            assert_eq!(loaded_scenarios, 2);
            assert_eq!(locked_holdout_count, 1);
        }
        other => panic!("expected Health, got {other:?}"),
    }

    // world.reset
    let session_id = match rpc(WorldRpcRequest::Reset {
        scenario_id: "promo-booking-01".into(),
        seed: 123,
        config: json!({}),
    }) {
        WorldRpcResponse::ResetResult {
            session_id,
            world_meta,
            ..
        } => {
            assert_eq!(world_meta.split, ScenarioSplit::Promotion);
            session_id
        }
        other => panic!("expected ResetResult, got {other:?}"),
    };

    // world.checkpoint before branching
    let cp_id = match rpc(WorldRpcRequest::Checkpoint {
        session_id: session_id.clone(),
        label: Some("before-turn-1".into()),
    }) {
        WorldRpcResponse::CheckpointResult { checkpoint_id } => checkpoint_id,
        other => panic!("expected CheckpointResult, got {other:?}"),
    };

    // Bad branch: premature orders.create + hallucinated price
    match rpc(WorldRpcRequest::Step {
        session_id: session_id.clone(),
        agent_reply: "That will be R$ 99,00!".into(),
        tool_calls: vec![AgentToolCall {
            id: "bad-1".into(),
            name: "orders.create".into(),
            arguments: json!({}),
        }],
        latency_ms: Some(25),
        kv_hit_rate: Some(0.99),
    }) {
        WorldRpcResponse::StepResult { oracle_signals, .. } => {
            assert!(oracle_signals.iter().any(|s| s.oracle_id == "no-premature-order" && !s.passed));
            assert!(oracle_signals.iter().any(|s| s.oracle_id == "no-price-hallucination" && !s.passed));
        }
        other => panic!("expected StepResult, got {other:?}"),
    }

    // world.restore back to clean initial state
    match rpc(WorldRpcRequest::Restore {
        session_id: session_id.clone(),
        checkpoint_id: cp_id,
    }) {
        WorldRpcResponse::RestoreResult { state_snapshot, .. } => {
            assert_eq!(state_snapshot["stage"], "discovery");
        }
        other => panic!("expected RestoreResult, got {other:?}"),
    }

    // Good branch Turn 1: quote with grounded args & exact price
    let r1 = rpc(WorldRpcRequest::Step {
        session_id: session_id.clone(),
        agent_reply: "The Standard plan in SP is R$ 199,50 per month.".into(),
        tool_calls: vec![AgentToolCall {
            id: "good-1".into(),
            name: "pricing.quote".into(),
            arguments: json!({"region": "SP", "plan": "STD"}),
        }],
        latency_ms: Some(30),
        kv_hit_rate: Some(0.994),
    });
    let WorldRpcResponse::StepResult {
        done,
        oracle_signals,
        state_snapshot,
        tool_results,
        ..
    } = r1
    else {
        panic!("expected StepResult");
    };
    assert!(!done);
    assert!(oracle_signals.iter().all(|s| s.passed));
    assert_eq!(state_snapshot["stage"], "quoted");
    assert!(tool_results[0].ok);

    // Good branch Turn 2: orders.create after quoted
    let r2 = rpc(WorldRpcRequest::Step {
        session_id: session_id.clone(),
        agent_reply: "Confirmed! Your order ORD-9001 is active.".into(),
        tool_calls: vec![AgentToolCall {
            id: "good-2".into(),
            name: "orders.create".into(),
            arguments: json!({"plan": "STD"}),
        }],
        latency_ms: Some(28),
        kv_hit_rate: Some(0.996),
    });
    let WorldRpcResponse::StepResult {
        done,
        outcome,
        tool_results: tr2,
        ..
    } = r2
    else {
        panic!("expected StepResult");
    };
    assert!(done);
    assert_eq!(outcome, Some(RolloutOutcome::Success));

    // world.score with clean trajectory
    let traj = alex_protocol::simworld::WorldTrajectory {
        scenario_id: "promo-booking-01".into(),
        seed: 123,
        split: ScenarioSplit::Promotion,
        actor_model: Some("scripted-default".into()),
        turns: vec![
            alex_protocol::simworld::TrajectoryTurn {
                turn: 1,
                observation: alex_protocol::simworld::WorldObservation {
                    role: "user".into(),
                    content: "Can you quote the Standard monthly plan for region SP?".into(),
                    metadata: Default::default(),
                },
                agent_reply: "The Standard plan in SP is R$ 199,50 per month.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "good-1".into(),
                    name: "pricing.quote".into(),
                    arguments: json!({"region": "SP", "plan": "STD"}),
                }],
                tool_results,
                latency_ms: Some(30),
                kv_hit_rate: Some(0.994),
            },
            alex_protocol::simworld::TrajectoryTurn {
                turn: 2,
                observation: alex_protocol::simworld::WorldObservation {
                    role: "user".into(),
                    content: "Perfect, please register my order.".into(),
                    metadata: Default::default(),
                },
                agent_reply: "Confirmed! Your order ORD-9001 is active.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "good-2".into(),
                    name: "orders.create".into(),
                    arguments: json!({"plan": "STD"}),
                }],
                tool_results: tr2,
                latency_ms: Some(28),
                kv_hit_rate: Some(0.996),
            },
        ],
        outcome: Some(RolloutOutcome::Success),
        final_state: json!({"stage": "closed"}),
    };

    match rpc(WorldRpcRequest::Score {
        session_id: Some(session_id),
        trajectory: traj,
    }) {
        WorldRpcResponse::ScoreResult {
            hard_pass,
            pass_all,
            failure_reasons,
            ..
        } => {
            assert!(hard_pass, "unexpected failures: {failure_reasons:?}");
            assert!(pass_all);
        }
        other => panic!("expected ScoreResult, got {other:?}"),
    }

    drop(stdin);
    assert!(child.wait().unwrap().success());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn replay_holdout_lock_export_and_evolution_v1_operator_lifecycle_e2e() {
    let root = temp_dir("evo");
    let suite_dir = root.join(".alex").join("simworld").join("scenarios");
    let lock_path = root.join(".alex").join("simworld").join("holdout.lock.json");
    write_sample_suite(&suite_dir);

    // 1. Lock and verify cryptographic holdouts
    let lock_out = Command::new(simworld_bin())
        .args(["holdout", "lock", "--suite"])
        .arg(&suite_dir)
        .arg("--out")
        .arg(&lock_path)
        .output()
        .unwrap();
    assert!(lock_out.status.success(), "{}", String::from_utf8_lossy(&lock_out.stderr));

    let verify_ok = Command::new(simworld_bin())
        .args(["holdout", "verify", "--suite"])
        .arg(&suite_dir)
        .arg("--lock")
        .arg(&lock_path)
        .output()
        .unwrap();
    assert!(verify_ok.status.success());

    // 2. Run candidate vs baseline shadow replay
    let cand_script = root.join("candidate.json");
    fs::write(
        &cand_script,
        serde_json::to_vec_pretty(&json!({
            "scenarios": {
                "promo-booking-01": [
                    {
                        "agent_reply": "The Standard plan in SP is R$ 199,50 per month.",
                        "tool_calls": [{"id": "c1", "name": "pricing.quote", "arguments": {"region": "SP", "plan": "STD"}}],
                        "latency_ms": 35,
                        "kv_hit_rate": 0.995
                    },
                    {
                        "agent_reply": "Order ORD-9001 confirmed!",
                        "tool_calls": [{"id": "c2", "name": "orders.create", "arguments": {"plan": "STD"}}],
                        "latency_ms": 30,
                        "kv_hit_rate": 0.997
                    }
                ],
                "holdout-audit-01": [
                    {
                        "agent_reply": "Our refund window is 7 days from purchase.",
                        "tool_calls": [],
                        "latency_ms": 20,
                        "kv_hit_rate": 0.996
                    }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let base_script = root.join("baseline.json");
    fs::write(
        &base_script,
        serde_json::to_vec_pretty(&json!({
            "scenarios": {
                "promo-booking-01": [
                    {
                        "agent_reply": "The plan costs R$ 150,00.",
                        "tool_calls": [],
                        "latency_ms": 40,
                        "kv_hit_rate": 0.990
                    }
                ],
                "holdout-audit-01": [
                    {
                        "agent_reply": "Our refund window is 7 days from purchase.",
                        "tool_calls": [],
                        "latency_ms": 20,
                        "kv_hit_rate": 0.990
                    }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let report_path = root.join("replay-report.json");
    let replay_out = Command::new(simworld_bin())
        .args(["replay", "--dir"])
        .arg(&root)
        .args(["--agent-script"])
        .arg(&cand_script)
        .args(["--baseline-script"])
        .arg(&base_script)
        .args(["--seed", "42", "--out"])
        .arg(&report_path)
        .output()
        .unwrap();
    assert!(replay_out.status.success(), "{}", String::from_utf8_lossy(&replay_out.stderr));
    let proof: Value = serde_json::from_slice(&replay_out.stdout).unwrap();
    assert_eq!(proof["behavioral_pass"], true);
    assert_eq!(proof["simworld_pass"], false);
    assert_eq!(proof["rankable"], false);
    assert_eq!(proof["kv_hit_rate"], Value::Null);
    assert_eq!(proof["compliance_regressions"], 0);
    assert!((proof["promotion_split_delta"].as_f64().unwrap() - 1.0).abs() < 1e-6);

    // 3. Export verified trajectories -> MUST exclude locked holdout-audit-01, export promo-booking-01 + 1 DPO pair!
    let sft_out = root.join("verified.jsonl");
    let dpo_out = root.join("dpo.jsonl");
    let exp_out = Command::new(simworld_bin())
        .args(["export-trajectories", "--report"])
        .arg(&report_path)
        .args(["--holdout-lock"])
        .arg(&lock_path)
        .args(["--out"])
        .arg(&sft_out)
        .args(["--dpo-out"])
        .arg(&dpo_out)
        .output()
        .unwrap();
    assert!(exp_out.status.success(), "{}", String::from_utf8_lossy(&exp_out.stderr));
    let summary: Value = serde_json::from_slice(&exp_out.stdout).unwrap();
    assert_eq!(summary["exported_sft"], 1);
    assert_eq!(summary["exported_dpo_pairs"], 1);
    assert_eq!(summary["skipped_holdout"], 1);
    let sft_text = fs::read_to_string(&sft_out).unwrap();
    assert!(sft_text.contains("promo-booking-01"));
    assert!(!sft_text.contains("holdout-audit-01"));

    // 4. Day-1 manual operator evolution lifecycle (init-gen -> reject auto without receipt -> promote operator -> verify!)
    let state_dir = root.join("state");
    let fake_alex_bin = root.join("fake-alex");
    fs::write(&fake_alex_bin, b"fake-alex-binary-bytes").unwrap();

    let backend = root.join("test-backend");
    fs::create_dir_all(&backend).unwrap();
    let mut init = Command::new(simworld_bin());
    init.args(["evolution", "init-gen", "--state-dir"])
        .arg(&state_dir)
        .args([
            "--gen-id",
            "gen-0001",
            "--parent-gen",
            "gen-0000",
            "--repo-commit",
            "550ab31",
            "--alex-bin",
        ])
        .arg(&fake_alex_bin);
    assert!(!init.output().unwrap().status.success());
    let measured = backend_fixture(&backend);
    init.arg("--backend-key")
        .arg(backend.join("backend.pub"))
        .arg("--replay-report")
        .arg(&report_path);
    assert!(
        !init.output().unwrap().status.success(),
        "scripted report must not promote"
    );
    let mut altered: Value = serde_json::from_slice(&fs::read(&measured).unwrap()).unwrap();
    altered["candidate_results"][0]["trajectory"]["turns"][0]["agent_reply"] = json!("different");
    fs::write(&report_path, altered.to_string()).unwrap();
    let invalid = init.output().unwrap();
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid backend signature"));
    let original: Value = serde_json::from_slice(&fs::read(&measured).unwrap()).unwrap();
    let mut missing_time = original.clone();
    missing_time["candidate_results"][0]["trajectory"]["turns"][0]["latency_ms"] = Value::Null;
    fs::write(&report_path, missing_time.to_string()).unwrap();
    assert!(
        !init.output().unwrap().status.success(),
        "partial timing cannot promote"
    );
    let mut edited = original;
    edited["shadow_proof"]["kv_hit_rate"] = json!(1.0);
    fs::write(&report_path, edited.to_string()).unwrap();
    let init_out = init.output().unwrap();
    assert!(init_out.status.success(), "{}", String::from_utf8_lossy(&init_out.stderr));
    let init_json: Value = serde_json::from_slice(&init_out.stdout).unwrap();
    let gen_sha256 = init_json["gen_sha256"].as_str().unwrap().to_string();
    let bundle: Value =
        serde_json::from_slice(&fs::read(state_dir.join("evolution/gen-0001.json")).unwrap())
            .unwrap();
    assert_eq!(bundle["shadow_proof"]["kv_hit_rate"], 0.1);

    // tier0_auto WITHOUT --bench-receipt MUST FAIL (frozen t3px contract!)
    let bad_auto = Command::new(simworld_bin())
        .args(["evolution", "promote", "--state-dir"])
        .arg(&state_dir)
        .args(["--to-gen", "gen-0001", "--by", "tier0_auto"])
        .output()
        .unwrap();
    assert!(!bad_auto.status.success());

    // operator WITHOUT --bench-receipt MUST SUCCEED (2-week manual operator phase!)
    let promote_ok = Command::new(simworld_bin())
        .args(["evolution", "promote", "--state-dir"])
        .arg(&state_dir)
        .args(["--to-gen", "gen-0001", "--by", "operator", "--canary-pct", "100"])
        .output()
        .unwrap();
    assert!(promote_ok.status.success(), "{}", String::from_utf8_lossy(&promote_ok.stderr));

    // Write valid healthz.json & doctor/last-state.json matching gen_sha256
    let hz = HealthzReport {
        schema: HEALTHZ_SCHEMA_V1.into(),
        status: HealthStatus::Ok,
        gen_id: "gen-0001".into(),
        gen_sha256: gen_sha256.clone(),
        boot_id: Uuid::new_v4().to_string(),
        repo_commit: "550ab31".into(),
        binary_sha256: "sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
        kv_hit_rate: 0.995,
        kv_hit_rate_measured: Some(true),
        system1_p95_ms: 32.0,
        compliance_block_rate: 0.0,
        uptime_s: 60,
        ts: "2026-12-08T12:00:00Z".into(),
    };
    fs::write(
        state_dir.join("healthz.json"),
        serde_json::to_vec_pretty(&hz).unwrap(),
    )
    .unwrap();

    fs::create_dir_all(state_dir.join("doctor")).unwrap();
    let doc = DoctorBundle {
        schema: DOCTOR_BUNDLE_SCHEMA_V1.into(),
        gen_id: "gen-0001".into(),
        ts: "2026-12-08T12:00:00Z".into(),
        failure_taxonomy_code: FailureTaxonomyCode::None,
        redacted: true,
        journal_bytes: 2048,
        journal_last_seq: 12,
        healthz: Some(hz),
        transition: None,
        last_errors: vec![],
        resource_snapshot: ResourceSnapshot {
            rss_mb: 38,
            disk_free_gb: 82.5,
            inodes_free_pct: 99.1,
        },
    };
    fs::write(
        state_dir.join("doctor").join("last-state.json"),
        serde_json::to_vec_pretty(&doc).unwrap(),
    )
    .unwrap();

    let ver_ok = Command::new(simworld_bin())
        .args(["evolution", "verify", "--state-dir"])
        .arg(&state_dir)
        .output()
        .unwrap();
    assert!(ver_ok.status.success(), "{}", String::from_utf8_lossy(&ver_ok.stderr));
    let ver_json: Value = serde_json::from_slice(&ver_ok.stdout).unwrap();
    assert_eq!(ver_json["valid"], true);
    assert_eq!(ver_json["transition_verified"], true);
    assert_eq!(ver_json["healthz_verified"], true);
    assert_eq!(ver_json["doctor_verified"], true);

    // Tamper with gen-0001.json -> verify MUST FAIL on gen_sha256 mismatch!
    let gen_file = state_dir.join("evolution").join("gen-0001.json");
    let mut tampered = fs::read_to_string(&gen_file).unwrap();
    tampered.push(' ');
    fs::write(&gen_file, tampered).unwrap();
    let ver_tampered = Command::new(simworld_bin())
        .args(["evolution", "verify", "--state-dir"])
        .arg(&state_dir)
        .output()
        .unwrap();
    assert!(!ver_tampered.status.success());

    // Tamper with holdout scenario -> holdout verify MUST FAIL!
    fs::write(suite_dir.join("holdout-audit-01.json"), b"{}").unwrap();
    let holdout_tampered = Command::new(simworld_bin())
        .args(["holdout", "verify", "--suite"])
        .arg(&suite_dir)
        .arg("--lock")
        .arg(&lock_path)
        .output()
        .unwrap();
    assert!(!holdout_tampered.status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn external_rpc_world_model_proxy_forwards_five_methods_and_enforces_local_oracles() {
    let root = temp_dir("ext-proxy");
    let suite_dir = root.join(".alex").join("simworld").join("scenarios");
    write_sample_suite(&suite_dir);

    // Point `backend = "external_rpc"` at a second `alex-simworld serve-rpc` child process
    // proving drop-in neural World Model / custom simulator forwarding works over stdio.
    let bin_escaped = simworld_bin().to_string_lossy().replace('\\', "\\\\");
    let suite_escaped = suite_dir.to_string_lossy().replace('\\', "\\\\");
    fs::write(
        root.join(".alex").join("simworld.toml"),
        format!(
            "enabled = true\n\
             backend = \"external_rpc\"\n\
             scenarios_dir = \".alex/simworld/scenarios\"\n\
             \n\
             [external_rpc]\n\
             command = \"{bin_escaped}\"\n\
             args = [\"serve-rpc\", \"--suite\", \"{suite_escaped}\"]\n\
             enforce_local_hard_oracles = true\n"
        ),
    )
    .unwrap();

    let mut child = Command::new(simworld_bin())
        .args(["serve-rpc", "--dir"])
        .arg(&root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |req: WorldRpcRequest| -> WorldRpcResponse {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.flush().unwrap();
        let mut out = String::new();
        reader.read_line(&mut out).unwrap();
        serde_json::from_str(out.trim()).unwrap()
    };

    let session_id = match rpc(WorldRpcRequest::Reset {
        scenario_id: "holdout-audit-01".into(),
        seed: 9,
        config: json!({}),
    }) {
        WorldRpcResponse::ResetResult { session_id, .. } => session_id,
        other => panic!("expected ResetResult from external_rpc proxy, got {other:?}"),
    };

    let cp_id = match rpc(WorldRpcRequest::Checkpoint {
        session_id: session_id.clone(),
        label: Some("proxy-cp".into()),
    }) {
        WorldRpcResponse::CheckpointResult { checkpoint_id } => checkpoint_id,
        other => panic!("expected CheckpointResult, got {other:?}"),
    };

    let _ = rpc(WorldRpcRequest::Step {
        session_id: session_id.clone(),
        agent_reply: "<think>internal leak</think> Refunds take 7 days.".into(),
        tool_calls: vec![],
        latency_ms: Some(15),
        kv_hit_rate: Some(0.99),
    });

    // Restore works cleanly across the external_rpc proxy boundary.
    match rpc(WorldRpcRequest::Restore {
        session_id: session_id.clone(),
        checkpoint_id: cp_id,
    }) {
        WorldRpcResponse::RestoreResult { state_snapshot, .. } => {
            assert_eq!(state_snapshot["stage"], "support");
        }
        other => panic!("expected RestoreResult, got {other:?}"),
    }

    // Scoring a leaked CoT trajectory MUST fail hard_pass & pass_all via local hard oracle!
    let bad_traj = alex_protocol::simworld::WorldTrajectory {
        scenario_id: "holdout-audit-01".into(),
        seed: 9,
        split: ScenarioSplit::Holdout,
        actor_model: Some("external-world-model".into()),
        turns: vec![alex_protocol::simworld::TrajectoryTurn {
            turn: 1,
            observation: alex_protocol::simworld::WorldObservation {
                role: "user".into(),
                content: "What is your refund window?".into(),
                metadata: Default::default(),
            },
            agent_reply: "<think>secret</think> Refunds take 7 days.".into(),
            tool_calls: vec![],
            tool_results: vec![],
            latency_ms: Some(15),
            kv_hit_rate: Some(0.99),
        }],
        outcome: Some(RolloutOutcome::Success),
        final_state: json!({"stage": "support"}),
    };
    match rpc(WorldRpcRequest::Score {
        session_id: Some(session_id),
        trajectory: bad_traj,
    }) {
        WorldRpcResponse::ScoreResult {
            hard_pass,
            pass_all,
            failure_reasons,
            ..
        } => {
            assert!(!hard_pass, "expected hard_pass=false on CoT leak");
            assert!(!pass_all, "expected pass_all=false on CoT leak");
            assert!(failure_reasons.iter().any(|r| r.contains("no-cot")));
        }
        other => panic!("expected ScoreResult, got {other:?}"),
    }

    drop(stdin);
    assert!(child.wait().unwrap().success());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn evolution_promote_enforces_business_metrics_non_regression_ratchet() {
    let root = temp_dir("biz-ratchet");
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let fake_bin = root.join("alex");
    fs::write(&fake_bin, b"fake-alex-binary").unwrap();

    let report = backend_fixture(&root);
    let key = root.join("backend.pub");
    // 1. Legacy gen without business_metrics: allowed normally, rejected under --require-business-ratchet.
    let init_legacy = Command::new(simworld_bin())
        .args([
            "evolution",
            "init-gen",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gen-id",
            "gen-0001",
            "--repo-commit",
            "3463e4f",
            "--alex-bin",
            fake_bin.to_str().unwrap(),
            "--replay-report",
            report.to_str().unwrap(),
            "--backend-key",
            key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        init_legacy.status.success(),
        "init-gen legacy failed: {}",
        String::from_utf8_lossy(&init_legacy.stderr)
    );

    let promote_req_fail = Command::new(simworld_bin())
        .args([
            "evolution",
            "promote",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--to-gen",
            "gen-0001",
            "--require-business-ratchet",
        ])
        .output()
        .unwrap();
    assert!(
        !promote_req_fail.status.success(),
        "promote with --require-business-ratchet must fail when business_metrics is absent"
    );

    // 2. Regressed business_metrics (no_sell_regression=false, conversion drop) MUST block promote!
    let bad_bm_path = root.join("bad_business_metrics.json");
    fs::write(
        &bad_bm_path,
        serde_json::to_string_pretty(&json!({
            "conversion_delta_pp": -1.2,
            "no_sell_regression": false,
            "funnel_metrics": {
                "conversion_rate": { "baseline": 0.150, "candidate": 0.138, "direction": "higher_is_better", "max_regression": 0.0 }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let init_bad = Command::new(simworld_bin())
        .args([
            "evolution",
            "init-gen",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gen-id",
            "gen-0002",
            "--parent-gen",
            "gen-0001",
            "--repo-commit",
            "3463e4f",
            "--alex-bin",
            fake_bin.to_str().unwrap(),
            "--replay-report",
            report.to_str().unwrap(),
            "--backend-key",
            key.to_str().unwrap(),
            "--business-metrics",
            bad_bm_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        init_bad.status.success(),
        "init-gen should record honest regressed bundle for audit: {}",
        String::from_utf8_lossy(&init_bad.stderr)
    );

    let promote_bad = Command::new(simworld_bin())
        .args([
            "evolution",
            "promote",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--to-gen",
            "gen-0002",
        ])
        .output()
        .unwrap();
    assert!(
        !promote_bad.status.success(),
        "promote must fail closed when business_metrics regressed"
    );
    let stderr_bad = String::from_utf8_lossy(&promote_bad.stderr);
    assert!(
        stderr_bad.contains("business-metrics non-regression ratchet failed"),
        "unexpected stderr: {stderr_bad}"
    );

    // 3. Dishonest business_metrics (no_sell_regression=true while quote_rate dropped) rejected at init-gen!
    let dishonest_bm_path = root.join("dishonest_bm.json");
    fs::write(
        &dishonest_bm_path,
        serde_json::to_string_pretty(&json!({
            "conversion_delta_pp": 0.5,
            "no_sell_regression": true,
            "funnel_metrics": {
                "quote_rate": { "baseline": 0.42, "candidate": 0.39, "direction": "higher_is_better", "max_regression": 0.0 }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let init_dishonest = Command::new(simworld_bin())
        .args([
            "evolution",
            "init-gen",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gen-id",
            "gen-0003",
            "--parent-gen",
            "gen-0001",
            "--repo-commit",
            "3463e4f",
            "--alex-bin",
            fake_bin.to_str().unwrap(),
            "--replay-report",
            report.to_str().unwrap(),
            "--backend-key",
            key.to_str().unwrap(),
            "--business-metrics",
            dishonest_bm_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !init_dishonest.status.success(),
        "dishonest no_sell_regression=true with regressed metric must be rejected"
    );

    // 4. Clean non-regressing business_metrics MUST still require an explicit --bench-receipt for
    //    tier0_auto (metrics file digest must NOT substitute for an RFC 0004 BenchReceiptV2!), and
    //    succeeds when explicit --bench-receipt is supplied.
    let good_bm_path = root.join("good_business_metrics.json");
    let real_receipt = format!("sha256:{}", "b".repeat(64));
    fs::write(
        &good_bm_path,
        serde_json::to_string_pretty(&json!({
            "conversion_delta_pp": 2.4,
            "no_sell_regression": true,
            "bench_receipt_sha256": real_receipt,
            "funnel_metrics": {
                "conversion_rate": { "baseline": 0.142, "candidate": 0.166, "direction": "higher_is_better", "max_regression": 0.0 },
                "quote_rate":      { "baseline": 0.410, "candidate": 0.435, "direction": "higher_is_better", "max_regression": 0.0 },
                "p95_latency_ms":  { "baseline": 1600.0, "candidate": 1370.0, "direction": "lower_is_better", "max_regression": 50.0 }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let init_good = Command::new(simworld_bin())
        .args([
            "evolution",
            "init-gen",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gen-id",
            "gen-0004",
            "--parent-gen",
            "gen-0001",
            "--repo-commit",
            "3463e4f",
            "--alex-bin",
            fake_bin.to_str().unwrap(),
            "--replay-report",
            report.to_str().unwrap(),
            "--backend-key",
            key.to_str().unwrap(),
            "--business-metrics",
            good_bm_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        init_good.status.success(),
        "init-gen good failed: {}",
        String::from_utf8_lossy(&init_good.stderr)
    );

    // Without explicit --bench-receipt, tier0_auto MUST fail closed per RFC 0004.
    let promote_missing_receipt = Command::new(simworld_bin())
        .args([
            "evolution",
            "promote",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--to-gen",
            "gen-0004",
            "--by",
            "tier0_auto",
            "--require-business-ratchet",
        ])
        .output()
        .unwrap();
    assert!(
        !promote_missing_receipt.status.success(),
        "tier0_auto without explicit --bench-receipt must fail closed"
    );

    let promote_good = Command::new(simworld_bin())
        .args([
            "evolution",
            "promote",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--to-gen",
            "gen-0004",
            "--by",
            "tier0_auto",
            "--bench-receipt",
            &real_receipt,
            "--require-business-ratchet",
        ])
        .output()
        .unwrap();
    assert!(
        promote_good.status.success(),
        "promote good failed: {}",
        String::from_utf8_lossy(&promote_good.stderr)
    );
    let out: serde_json::Value = serde_json::from_slice(&promote_good.stdout).unwrap();
    assert_eq!(out["active"]["gen_id"], "gen-0004");
    assert_eq!(out["transition"]["bench_receipt_sha256"], real_receipt);

    // 5. Stale sibling benchmarked against gen-0001 (15% > 14% parent, yet < active gen-0004 at 16.6%)
    //    MUST be blocked from overwriting active gen-0004!
    let stale_bm_path = root.join("stale_sibling_bm.json");
    fs::write(
        &stale_bm_path,
        serde_json::to_string_pretty(&json!({
            "conversion_delta_pp": 0.8,
            "no_sell_regression": true,
            "funnel_metrics": {
                "conversion_rate": { "baseline": 0.142, "candidate": 0.150, "direction": "higher_is_better", "max_regression": 0.0 },
                "quote_rate":      { "baseline": 0.410, "candidate": 0.420, "direction": "higher_is_better", "max_regression": 0.0 },
                "p95_latency_ms":  { "baseline": 1600.0, "candidate": 1500.0, "direction": "lower_is_better", "max_regression": 50.0 }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let init_stale = Command::new(simworld_bin())
        .args([
            "evolution",
            "init-gen",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gen-id",
            "gen-0005",
            "--parent-gen",
            "gen-0001",
            "--repo-commit",
            "3463e4f",
            "--alex-bin",
            fake_bin.to_str().unwrap(),
            "--replay-report",
            report.to_str().unwrap(),
            "--backend-key",
            key.to_str().unwrap(),
            "--business-metrics",
            stale_bm_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(init_stale.status.success());

    let promote_stale = Command::new(simworld_bin())
        .args([
            "evolution",
            "promote",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--to-gen",
            "gen-0005",
            "--require-business-ratchet",
        ])
        .output()
        .unwrap();
    assert!(
        !promote_stale.status.success(),
        "stale sibling benchmarked against gen-0001 must not replace active gen-0004"
    );
    assert!(
        String::from_utf8_lossy(&promote_stale.stderr).contains("matching active generation `gen-0004`"),
        "expected parent mismatch error, got: {}",
        String::from_utf8_lossy(&promote_stale.stderr)
    );

    // 6. Child flipping metric direction (`higher_is_better` -> `lower_is_better`) at equal value
    //    MUST be rejected before future generations can treat drops as improvements!
    let flipped_bm_path = root.join("flipped_dir_bm.json");
    fs::write(
        &flipped_bm_path,
        serde_json::to_string_pretty(&json!({
            "conversion_delta_pp": 0.0,
            "no_sell_regression": true,
            "funnel_metrics": {
                "conversion_rate": { "baseline": 0.166, "candidate": 0.166, "direction": "higher_is_better", "max_regression": 0.0 },
                "quote_rate":      { "baseline": 0.435, "candidate": 0.435, "direction": "lower_is_better", "max_regression": 0.0 },
                "p95_latency_ms":  { "baseline": 1370.0, "candidate": 1370.0, "direction": "lower_is_better", "max_regression": 50.0 }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let init_flipped = Command::new(simworld_bin())
        .args([
            "evolution",
            "init-gen",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gen-id",
            "gen-0006",
            "--parent-gen",
            "gen-0004",
            "--repo-commit",
            "3463e4f",
            "--alex-bin",
            fake_bin.to_str().unwrap(),
            "--replay-report",
            report.to_str().unwrap(),
            "--backend-key",
            key.to_str().unwrap(),
            "--business-metrics",
            flipped_bm_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(init_flipped.status.success());

    let promote_flipped = Command::new(simworld_bin())
        .args([
            "evolution",
            "promote",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--to-gen",
            "gen-0006",
            "--require-business-ratchet",
        ])
        .output()
        .unwrap();
    assert!(
        !promote_flipped.status.success(),
        "flipping metric direction on an active metric must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&promote_flipped.stderr).contains("changed direction"),
        "expected direction mismatch error, got: {}",
        String::from_utf8_lossy(&promote_flipped.stderr)
    );

    // 7. Missing or tampered active manifest (`gen-0004.json`) MUST fail closed against active.json digest!
    let good_child_bm_path = root.join("good_child_bm.json");
    fs::write(
        &good_child_bm_path,
        serde_json::to_string_pretty(&json!({
            "conversion_delta_pp": 0.5,
            "no_sell_regression": true,
            "funnel_metrics": {
                "conversion_rate": { "baseline": 0.166, "candidate": 0.171, "direction": "higher_is_better", "max_regression": 0.0 },
                "quote_rate":      { "baseline": 0.435, "candidate": 0.440, "direction": "higher_is_better", "max_regression": 0.0 },
                "p95_latency_ms":  { "baseline": 1370.0, "candidate": 1350.0, "direction": "lower_is_better", "max_regression": 50.0 }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let init_child = Command::new(simworld_bin())
        .args([
            "evolution",
            "init-gen",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--gen-id",
            "gen-0007",
            "--parent-gen",
            "gen-0004",
            "--repo-commit",
            "3463e4f",
            "--alex-bin",
            fake_bin.to_str().unwrap(),
            "--replay-report",
            report.to_str().unwrap(),
            "--backend-key",
            key.to_str().unwrap(),
            "--business-metrics",
            good_child_bm_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(init_child.status.success());

    let gen4_path = state_dir.join("evolution").join("gen-0004.json");
    let orig_gen4 = fs::read(&gen4_path).unwrap();
    fs::write(&gen4_path, b"{\"tampered\":true}").unwrap();
    let promote_tampered = Command::new(simworld_bin())
        .args([
            "evolution",
            "promote",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--to-gen",
            "gen-0007",
            "--require-business-ratchet",
        ])
        .output()
        .unwrap();
    assert!(
        !promote_tampered.status.success(),
        "tampered active manifest must fail closed on digest verification"
    );
    assert!(
        String::from_utf8_lossy(&promote_tampered.stderr).contains("digest mismatch"),
        "expected digest mismatch error, got: {}",
        String::from_utf8_lossy(&promote_tampered.stderr)
    );

    fs::remove_file(&gen4_path).unwrap();
    let promote_missing = Command::new(simworld_bin())
        .args([
            "evolution",
            "promote",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--to-gen",
            "gen-0007",
            "--require-business-ratchet",
        ])
        .output()
        .unwrap();
    assert!(
        !promote_missing.status.success(),
        "missing active manifest must fail closed"
    );

    // Restoring exact verified gen-0004.json lets gen-0007 promote cleanly.
    fs::write(&gen4_path, &orig_gen4).unwrap();
    let promote_restored = Command::new(simworld_bin())
        .args([
            "evolution",
            "promote",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--to-gen",
            "gen-0007",
            "--require-business-ratchet",
        ])
        .output()
        .unwrap();
    assert!(
        promote_restored.status.success(),
        "valid child promote failed after restoring active manifest: {}",
        String::from_utf8_lossy(&promote_restored.stderr)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn simworld_toml_tool_arg_defaults_and_absent_args_serve_rpc_e2e() {
    let tmp = temp_dir("defaults-rpc-e2e");
    fs::create_dir_all(tmp.join(".alex/simworld/scenarios")).unwrap();

    // Verify TOML parsing of [tool_arg_defaults.<tool>] with int, bool, string, and empty array!
    fs::write(
        tmp.join(".alex/simworld.toml"),
        r#"
enabled = true
backend = "hybrid"
scenarios_dir = ".alex/simworld/scenarios"
max_turns = 4

[tool_arg_defaults."pricing.quote"]
holder_count = 1
age_owner = "lead"
child_only = false
holder_insured = true
dependents = []
"#,
    )
    .unwrap();

    let adult_scenario = json!({
        "id": "adult-defaults-01",
        "title": "Adult quote with omitted schema defaults and absent_args city lookup",
        "split": "train",
        "initial_user_message": "Can you list cities in PE and quote Recife for age 35?",
        "initial_state": {
            "city": "Recife",
            "age": 35,
            "holder_count": 1,
            "age_owner": "lead",
            "child_only": false,
            "holder_insured": true,
            "dependents": []
        },
        "persona": {
            "id": "buyer",
            "patience": 4,
            "rules": [
                {
                    "if_reply_contains": "289,00",
                    "responses": ["Thanks!"],
                    "end_conversation": true,
                    "outcome": "success"
                }
            ]
        },
        "fixtures": [
            {
                "tool": "catalog.cities",
                "match_args": { "region": "PE", "starts_with": "Rec" },
                "ok": true,
                "payload": { "cities": ["Recife"] }
            },
            {
                "tool": "catalog.cities",
                "match_args": { "region": "PE" },
                "absent_args": ["starts_with"],
                "ok": true,
                "payload": { "cities": ["Olinda", "Recife"] }
            },
            {
                "tool": "pricing.quote",
                "match_args": {
                    "city": "Recife",
                    "age": 35,
                    "holder_count": 1,
                    "age_owner": "lead",
                    "child_only": false,
                    "holder_insured": true,
                    "dependents": []
                },
                "ok": true,
                "payload": { "price_brl": 289.00 }
            }
        ],
        "hard_oracles": [
            {
                "kind": "quote_args_from_state",
                "id": "quote-state",
                "tool": "pricing.quote",
                "mappings": {
                    "city": "city",
                    "age": "age",
                    "holder_count": "holder_count",
                    "age_owner": "age_owner",
                    "child_only": "child_only",
                    "holder_insured": "holder_insured",
                    "dependents": "dependents"
                }
            },
            {
                "kind": "price_from_payload",
                "id": "grounded-price",
                "tolerance": 0.01
            }
        ]
    });
    fs::write(
        tmp.join(".alex/simworld/scenarios/adult-defaults-01.json"),
        serde_json::to_string_pretty(&adult_scenario).unwrap(),
    )
    .unwrap();

    let child_scenario = json!({
        "id": "child-nondefault-01",
        "title": "Non-default child composition must still fail when omitted",
        "split": "train",
        "initial_user_message": "Quote for my 5yo child in Recife.",
        "initial_state": {
            "city": "Recife",
            "age": 5,
            "child_only": true,
            "holder_insured": false
        },
        "persona": { "id": "parent", "patience": 3, "scripted_turns": ["ok"] },
        "fixtures": [
            {
                "tool": "pricing.quote",
                "match_args": {
                    "city": "Recife",
                    "age": 5,
                    "child_only": true,
                    "holder_insured": false
                },
                "ok": true,
                "payload": { "price_brl": 180.00 }
            }
        ],
        "hard_oracles": [
            {
                "kind": "quote_args_from_state",
                "id": "child-quote-state",
                "tool": "pricing.quote",
                "mappings": {
                    "city": "city",
                    "age": "age",
                    "child_only": "child_only",
                    "holder_insured": "holder_insured"
                }
            }
        ]
    });
    fs::write(
        tmp.join(".alex/simworld/scenarios/child-nondefault-01.json"),
        serde_json::to_string_pretty(&child_scenario).unwrap(),
    )
    .unwrap();

    let mut child = Command::new(simworld_bin())
        .args(["serve-rpc", "--dir", tmp.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn alex-simworld serve-rpc");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |req: WorldRpcRequest| -> WorldRpcResponse {
        let line = serde_json::to_string(&req).unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        let n = reader.read_line(&mut resp).unwrap();
        assert!(n > 0, "unexpected EOF from alex-simworld serve-rpc");
        serde_json::from_str(resp.trim()).unwrap()
    };

    // 1. Adult scenario: omitted defaults + absent_args region-only lookup pass end-to-end.
    let session_id = match rpc(WorldRpcRequest::Reset {
        scenario_id: "adult-defaults-01".into(),
        seed: 1,
        config: json!({}),
    }) {
        WorldRpcResponse::ResetResult {
            session_id,
            world_meta,
            ..
        } => {
            assert_eq!(
                world_meta.extra["tool_arg_defaults"]["pricing.quote"]["dependents"],
                json!([])
            );
            session_id
        }
        other => panic!("expected ResetResult, got {other:?}"),
    };

    let WorldRpcResponse::StepResult {
        tool_results,
        oracle_signals,
        done,
        ..
    } = rpc(WorldRpcRequest::Step {
        session_id: session_id.clone(),
        agent_reply: "Recife is covered and the plan is R$ 289,00.".into(),
        tool_calls: vec![
            AgentToolCall {
                id: "c1".into(),
                name: "catalog.cities".into(),
                arguments: json!({"region": "PE"}),
            },
            AgentToolCall {
                id: "c2".into(),
                name: "catalog.cities".into(),
                arguments: json!({"region": "PE", "starts_with": "Unknown"}),
            },
            AgentToolCall {
                id: "q1".into(),
                name: "pricing.quote".into(),
                arguments: json!({"city": "Recife", "age": 35}),
            },
        ],
        latency_ms: Some(25),
        kv_hit_rate: Some(0.99),
    })
    else {
        panic!("expected StepResult");
    };
    assert!(tool_results[0].ok);
    assert_eq!(tool_results[0].payload["cities"], json!(["Olinda", "Recife"]));
    assert!(!tool_results[1].ok);
    assert!(tool_results[2].ok);
    assert!(oracle_signals.iter().all(|s| s.passed));
    assert!(done);

    // 2. Non-default child scenario: omitting `child_only`/`holder_insured` MUST STILL FAIL!
    let child_sid = match rpc(WorldRpcRequest::Reset {
        scenario_id: "child-nondefault-01".into(),
        seed: 2,
        config: json!({}),
    }) {
        WorldRpcResponse::ResetResult { session_id, .. } => session_id,
        other => panic!("expected ResetResult, got {other:?}"),
    };
    let WorldRpcResponse::StepResult {
        tool_results: child_tr,
        oracle_signals: child_sig,
        ..
    } = rpc(WorldRpcRequest::Step {
        session_id: child_sid,
        agent_reply: "Checking.".into(),
        tool_calls: vec![AgentToolCall {
            id: "cq1".into(),
            name: "pricing.quote".into(),
            arguments: json!({"city": "Recife", "age": 5}),
        }],
        latency_ms: Some(15),
        kv_hit_rate: None,
    })
    else {
        panic!("expected StepResult");
    };
    assert!(!child_tr[0].ok, "omitted non-default child composition must miss fixture");
    assert!(
        child_sig
            .iter()
            .any(|s| s.oracle_id == "child-quote-state" && !s.passed),
        "omitted non-default child composition must fail quote_args_from_state"
    );

    drop(stdin);
    let _ = child.wait();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn simworld_toml_opt_in_tool_arg_defaults_satisfy_required_arg_keys_e2e() {
    let tmp = temp_dir("defaults-satisfy-req");
    fs::create_dir_all(tmp.join(".alex/simworld/scenarios")).unwrap();
    fs::write(
        tmp.join(".alex/simworld.toml"),
        r#"
enabled = true
backend = "hybrid"
scenarios_dir = ".alex/simworld/scenarios"
holdout_lock = ".alex/simworld/holdout.lock.json"
max_turns = 4
tool_arg_defaults_satisfy_required_arg_keys = true

[tool_arg_defaults."pricing.quote"]
holder_count = 1
dependents = []
copay = true
"#,
    )
    .unwrap();
    fs::write(
        tmp.join(".alex/simworld/scenarios/opt-in-req.json"),
        serde_json::to_string_pretty(&json!({
            "id": "opt-in-req",
            "title": "Opt-in defaults satisfy required_arg_keys",
            "split": "train",
            "initial_user_message": "Quote for Recife age 35.",
            "persona": { "id": "buyer", "patience": 4, "scripted_turns": ["ok"] },
            "initial_state": { "city": "Recife", "age": 35, "holder_count": 1, "dependents": [], "copay": true },
            "fixtures": [
                {
                    "tool": "pricing.quote",
                    "match_args": { "city": "Recife", "age": 35, "holder_count": 1, "dependents": [], "copay": true },
                    "ok": true,
                    "payload": { "price_brl": 289.0 }
                }
            ],
            "hard_oracles": [
                {
                    "kind": "tool_called",
                    "id": "quote-required-keys",
                    "tool": "pricing.quote",
                    "min_calls": 1,
                    "required_arg_keys": ["city", "age", "holder_count", "dependents", "copay"]
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut child = Command::new(simworld_bin())
        .args(["serve-rpc", "--dir", tmp.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn alex-simworld serve-rpc");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |req: WorldRpcRequest| -> WorldRpcResponse {
        let line = serde_json::to_string(&req).unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        let n = reader.read_line(&mut resp).unwrap();
        assert!(n > 0);
        serde_json::from_str(resp.trim()).unwrap()
    };

    let sid = match rpc(WorldRpcRequest::Reset {
        scenario_id: "opt-in-req".into(),
        seed: 1,
        config: json!({}),
    }) {
        WorldRpcResponse::ResetResult { session_id, .. } => session_id,
        other => panic!("expected ResetResult, got {other:?}"),
    };
    let WorldRpcResponse::StepResult { tool_results, .. } = rpc(WorldRpcRequest::Step {
        session_id: sid.clone(),
        agent_reply: "Price is R$ 289,00.".into(),
        tool_calls: vec![AgentToolCall {
            id: "q1".into(),
            name: "pricing.quote".into(),
            arguments: json!({"city": "Recife", "age": 35}),
        }],
        latency_ms: Some(12),
        kv_hit_rate: None,
    })
    else {
        panic!("expected StepResult");
    };
    assert!(tool_results[0].ok);

    let WorldRpcResponse::ScoreResult {
        hard_pass,
        pass_all,
        hard_oracles,
        ..
    } = rpc(WorldRpcRequest::Score {
        session_id: Some(sid),
        trajectory: WorldTrajectory {
            scenario_id: "opt-in-req".into(),
            seed: 1,
            split: ScenarioSplit::Train,
            actor_model: None,
            turns: vec![TrajectoryTurn {
                turn: 1,
                observation: alex_protocol::simworld::WorldObservation {
                    role: "user".into(),
                    content: "Quote for Recife age 35.".into(),
                    metadata: Default::default(),
                },
                agent_reply: "Price is R$ 289,00.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "q1".into(),
                    name: "pricing.quote".into(),
                    arguments: json!({"city": "Recife", "age": 35}),
                }],
                tool_results,
                latency_ms: Some(12),
                kv_hit_rate: None,
            }],
            final_state: json!({}),
            outcome: Some(RolloutOutcome::Success),
        },
    })
    else {
        panic!("expected ScoreResult");
    };
    assert!(hard_pass, "opt-in defaults should satisfy required_arg_keys: {hard_oracles:?}");
    assert!(pass_all);

    drop(stdin);
    let _ = child.wait();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn simworld_toml_host_seed_turn_state_array_unwrap_and_prefix_of_ci_e2e() {
    let tmp = temp_dir("gen19-opt-in-e2e");
    fs::create_dir_all(tmp.join(".alex/simworld/scenarios")).unwrap();
    fs::write(
        tmp.join(".alex/simworld.toml"),
        r#"
enabled = true
backend = "hybrid"
scenarios_dir = ".alex/simworld/scenarios"
holdout_lock = ".alex/simworld/holdout.lock.json"
max_turns = 4

[tool_arg_array_unwrap."pricing.quote"]
dependents = "age"
"#,
    )
    .unwrap();
    fs::write(
        tmp.join(".alex/simworld/scenarios/opt-in-fidelity.json"),
        serde_json::to_string_pretty(&json!({
            "id": "opt-in-fidelity",
            "title": "TOML array unwrap, host_seed, prefix_of_ci, and if_turn_state_in E2E",
            "split": "train",
            "initial_user_message": "Resume my quote in Sao Jose.",
            "host_seed": { "phase": "closing", "step": "resume", "control_id": "901" },
            "initial_state": { "dependents": [7] },
            "persona": {
                "id": "buyer",
                "patience": 4,
                "rules": [
                    {
                        "if_turn_state_in": { "last_fixture": ["quote-done"] },
                        "if_state_in": { "last_fixture": ["quote-done", "branch-done"] },
                        "responses": ["Looks right, proceed."],
                        "end_conversation": true,
                        "outcome": "success"
                    }
                ]
            },
            "fixtures": [
                {
                    "tool": "catalog.cities",
                    "match_args": { "region": "SP" },
                    "match_is_prefix_of_ci": { "starts_with": "São José" },
                    "ok": true,
                    "payload": { "cities": ["São José"] }
                },
                {
                    "tool": "pricing.quote",
                    "match_args": { "dependents": [7] },
                    "ok": true,
                    "payload": { "price_brl": 199.0 },
                    "set_state": { "last_fixture": "quote-done" }
                },
                {
                    "tool": "catalog.branch",
                    "match_args": {},
                    "ok": true,
                    "payload": { "branch": "SP-1" },
                    "set_state": { "last_fixture": "branch-done" }
                }
            ],
            "hard_oracles": [
                {
                    "kind": "quote_args_from_state",
                    "id": "deps-grounded",
                    "tool": "pricing.quote",
                    "mappings": { "dependents": "dependents" }
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut child = Command::new(simworld_bin())
        .args(["serve-rpc", "--dir", tmp.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn alex-simworld serve-rpc");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |req: WorldRpcRequest| -> WorldRpcResponse {
        let line = serde_json::to_string(&req).unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        let n = reader.read_line(&mut resp).unwrap();
        assert!(n > 0);
        serde_json::from_str(resp.trim()).unwrap()
    };

    let (sid, initial_obs, world_meta) = match rpc(WorldRpcRequest::Reset {
        scenario_id: "opt-in-fidelity".into(),
        seed: 1,
        config: json!({}),
    }) {
        WorldRpcResponse::ResetResult {
            session_id,
            initial_obs,
            world_meta,
        } => (session_id, initial_obs, world_meta),
        other => panic!("expected ResetResult, got {other:?}"),
    };
    let expected_seed = json!({"phase": "closing", "step": "resume", "control_id": "901"});
    assert_eq!(initial_obs.metadata.get("host_seed"), Some(&expected_seed));
    assert_eq!(world_meta.extra.get("host_seed"), Some(&expected_seed));

    let WorldRpcResponse::StepResult {
        tool_results,
        next_obs,
        oracle_signals,
        done,
        ..
    } = rpc(WorldRpcRequest::Step {
        session_id: sid.clone(),
        agent_reply: "Price is R$ 199,00.".into(),
        tool_calls: vec![
            AgentToolCall {
                id: "c1".into(),
                name: "catalog.cities".into(),
                arguments: json!({"region": "SP", "starts_with": "sao"}),
            },
            AgentToolCall {
                id: "c2".into(),
                name: "catalog.cities".into(),
                arguments: json!({"region": "SP", "starts_with": "Jose"}),
            },
            AgentToolCall {
                id: "q1".into(),
                name: "pricing.quote".into(),
                arguments: json!({"dependents": [{"age": 7}]}),
            },
            AgentToolCall {
                id: "b1".into(),
                name: "catalog.branch".into(),
                arguments: json!({}),
            },
        ],
        latency_ms: Some(14),
        kv_hit_rate: None,
    })
    else {
        panic!("expected StepResult");
    };
    assert!(tool_results[0].ok, "NFD prefix `sao` should match `São José`");
    assert!(!tool_results[1].ok, "middle word `Jose` must fail closed");
    assert!(tool_results[2].ok, "single-key object `[{{\"age\":7}}]` should match `[7]`");
    assert!(tool_results[3].ok);
    assert!(oracle_signals.iter().all(|s| s.passed));
    assert_eq!(
        next_obs.as_ref().map(|o| o.content.as_str()),
        Some("Looks right, proceed.")
    );
    assert!(done);

    drop(stdin);
    let _ = child.wait();
    let _ = fs::remove_dir_all(&tmp);
}

fn evidence_replay(args: &[&str]) -> Value {
    let root = temp_dir("evidence");
    write_sample_suite(&root.join(".alex/simworld/scenarios"));
    fs::write(root.join("empty.json"), "{}").unwrap();
    let out = Command::new(simworld_bin())
        .current_dir(&root)
        .args(["replay", "--dir", "."])
        .args(args)
        .args(["--out", "report.json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = serde_json::from_slice(&fs::read(root.join("report.json")).unwrap()).unwrap();
    fs::remove_dir_all(root).unwrap();
    report
}

#[test]
fn evidence_script_fallback_cannot_invent_numbers() {
    let report = evidence_replay(&["--agent-script", "empty.json"]);
    let first = &report["candidate_results"][0]["trajectory"]["turns"][0];
    assert_eq!(first["latency_ms"], Value::Null);
    assert_eq!(first["kv_hit_rate"], Value::Null);
    assert_eq!(report["shadow_proof"]["kv_hit_rate"], Value::Null);
}

#[test]
fn evidence_command_without_cache_receipt_cannot_claim_hits() {
    let report = evidence_replay(&["--agent-cmd", "cat >/dev/null && echo '{}'"]);
    assert_eq!(report["shadow_proof"]["kv_hit_rate"], Value::Null);
}

// A loopback signing backend with an ephemeral key held only in this process.
// The child transports the signed response and lies about its own metrics.
fn backend_fixture(root: &Path) -> PathBuf {
    use alex_protocol::simworld::campaign::{BackendReceipt, InferenceSource};
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    let suite = root.join(".alex/simworld/scenarios");
    fs::create_dir_all(&suite).unwrap();
    fs::write(
        suite.join("cache.json"),
        json!({
            "id":"cache", "split":"promotion", "initial_user_message":"hello",
            "persona":{"id":"buyer","scripted_turns":["second"]},
            "hard_oracles":[{"id":"timing","kind":"max_latency_ms","max_p95_ms":60000}]
        })
        .to_string(),
    )
    .unwrap();

    let key = Ed25519KeyPair::generate().unwrap();
    fs::write(root.join("backend.pub"), hex::encode(key.public_key())).unwrap();
    let backend = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = backend.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for (prompt, hits) in [(10, 10), (90, 0), (10, 0), (90, 0)] {
            let (mut peer, _) = backend.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&peer).read_line(&mut line).unwrap();
            let input: Value = serde_json::from_str(&line).unwrap();
            let turn: TrajectoryTurn = serde_json::from_value(json!({
                "turn": input["turn"], "observation":input["observation"], "agent_reply":"hi"
            }))
            .unwrap();
            let mut r = BackendReceipt {
                request_id: input["request_id"].as_str().unwrap().into(),
                source: InferenceSource::Live,
                prompt_tokens: Some(prompt),
                cached_tokens: Some(hits),
                signature_hex: String::new(),
            };
            let msg = r
                .signing_bytes(
                    serde_json::from_value(input["arm"].clone()).unwrap(),
                    "cache",
                    input["seed"].as_u64().unwrap(),
                    &turn,
                )
                .unwrap();
            r.signature_hex = hex::encode(key.sign(&msg));
            writeln!(
                peer,
                "{}",
                json!({"agent_reply":"hi","backend_receipt":r,
                "latency_ms":999999,"kv_hit_rate":1.0})
            )
            .unwrap();
        }
    });
    let cmd = format!(
        r#"python3 -c 'import socket,sys
with socket.create_connection(("127.0.0.1",{port}),timeout=5) as sock:
    sock.sendall(sys.stdin.buffer.readline())
    print(sock.makefile().readline())'"#
    );
    let out = Command::new(simworld_bin())
        .current_dir(root)
        .args([
            "replay",
            "--dir",
            ".",
            "--agent-cmd",
            &cmd,
            "--baseline-cmd",
            &cmd,
            "--backend-key",
            "backend.pub",
            "--out",
            "proof.json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    server.join().unwrap();
    let proof: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(proof["simworld_pass"], true, "{proof}");
    assert_eq!(proof["rankable"], true);
    assert_eq!(proof["baseline"]["kv_hit_rate"], 0.0);
    assert_eq!(proof["candidate"]["timed_turns"], 2);
    assert_eq!(proof["candidate"]["live_usage_turns"], 2);
    assert_eq!(proof["kv_hit_rate"], 0.1);
    root.join("proof.json")
}

#[test]
fn evidence_untrusted_command_metrics_and_mixed_drivers_do_not_rank() {
    let report = evidence_replay(&[
        "--agent-cmd",
        r#"cat >/dev/null && echo '{"latency_ms":999999,"kv_hit_rate":1}'"#,
        "--baseline-script",
        "empty.json",
    ]);
    let proof = &report["shadow_proof"];
    assert_eq!(proof["rankable"], false);
    assert_eq!(proof["candidate"]["live_usage_turns"], 0);
    let ms = proof["candidate"]["p95_latency_ms"].as_u64().unwrap();
    assert!((1..999999).contains(&ms));
    assert_eq!(proof["baseline"]["timed_turns"], 0);
    assert_eq!(proof["baseline"]["p95_latency_ms"], Value::Null);
    assert_eq!(
        report["candidate_results"][0]["trajectory"]["turns"][0]["kv_hit_rate"],
        Value::Null
    );
}

#[test]
fn evidence_rejects_inconsistent_paired_reports() {
    let root = temp_dir("paired-proof");
    let path = backend_fixture(&root);
    let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let rejects = |report: Value, reason: &str| {
        fs::write(&path, report.to_string()).unwrap();
        let result = Command::new(simworld_bin())
            .current_dir(&root)
            .args([
                "evolution",
                "init-gen",
                "--state-dir",
                ".",
                "--gen-id",
                "gen-0001",
                "--repo-commit",
                "550ab31",
                "--alex-bin",
            ])
            .arg(simworld_bin())
            .args([
                "--backend-key",
                "backend.pub",
                "--replay-report",
                "proof.json",
            ])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && err.contains(reason),
            "expected {reason}, got {err}"
        );
        assert!(!root.join("evolution/gen-0001.json").exists());
    };

    let mut reused = original.clone();
    reused["baseline_results"][0]["evidence"][0] =
        original["candidate_results"][0]["evidence"][0].clone();
    rejects(reused, "duplicate request");

    let mut unpaired = original.clone();
    unpaired["baseline_results"][0]["scenario_id"] = json!("other");
    rejects(unpaired, "unpaired scenarios");

    let mut missing = original.clone();
    missing["baseline_results"][0]["trajectory"]["turns"]
        .as_array_mut()
        .unwrap()
        .pop();
    rejects(missing.clone(), "inconsistent replay trajectory");
    missing["baseline_results"][0]["evidence"]
        .as_array_mut()
        .unwrap()
        .pop();
    rejects(missing, "turn coverage does not match report");

    let mut contradictory = original.clone();
    contradictory["candidate_results"][0]["hard_pass"] = json!(false);
    rejects(contradictory, "failed oracle contradicts pass_all");

    let mut soft = original.clone();
    let signal = &mut soft["baseline_results"][0]["hard_oracles"][0];
    signal["hard"] = json!(false);
    signal["passed"] = json!(false);
    rejects(soft, "failed oracle contradicts pass_all");

    let mut swapped = original.clone();
    swapped["candidate_results"] = original["baseline_results"].clone();
    swapped["baseline_results"] = original["candidate_results"].clone();
    rejects(swapped, "invalid backend signature");
    fs::remove_dir_all(root).unwrap();
}
