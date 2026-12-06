//! Registry contract verification: sealing, split boundaries, task coverage, and tamper refusal.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use alex_bench::fixture::*;
use alex_bench::registry;
use alex_bench::scorer::{CRITICAL, SCORER_ID, SCORER_VERSION};
use alex_protocol::Role;

fn tmp_bench(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rth-bench-reg-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("suites")).unwrap();
    std::fs::create_dir_all(dir.join("fixtures/dev")).unwrap();
    std::fs::create_dir_all(dir.join("fixtures/probe")).unwrap();
    std::fs::create_dir_all(dir.join("private/promotion")).unwrap();
    dir
}

fn write_json<T: serde::Serialize>(path: &Path, val: &T) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, serde_json::to_string_pretty(val).unwrap() + "\n").unwrap();
}

fn greeting_fixture(scenario_id: &str, group_id: &str, split: Split, text: &str) -> Fixture {
    let mut roles = BTreeMap::new();
    roles.insert("c1".into(), Role::Controller);
    Fixture {
        fixture_format: FIXTURE_FORMAT.into(),
        scenario_id: scenario_id.into(),
        group_id: group_id.into(),
        task: TaskRef { id: "tc.greeting_lifecycle".into(), version: "1".into() },
        split,
        feed_mode: "paced_causal".into(),
        reactive: false,
        description: format!("{scenario_id} fixture"),
        deadline_ms: 5000,
        settle_ms: 200,
        steps: vec![
            Step { at_ms: Some(0), after_ms: None, on: None, delay_ms: 0, conn: "c1".into(), op: Op::Attach { role: Role::Controller } },
            Step {
                at_ms: None,
                after_ms: Some(10),
                on: None,
                delay_ms: 0,
                conn: "c1".into(),
                op: Op::UserText { label: "q1".into(), text: text.into() },
            },
            Step {
                at_ms: None,
                after_ms: None,
                on: None,
                delay_ms: 0,
                conn: "c1".into(),
                op: Op::Wait { until: Until::Terminal { requests: vec!["q1".into()] }, deadline_ms: 4000 },
            },
        ],
        expect: Expect { roles, completed: vec!["q1".into()], ..Default::default() },
    }
}

fn cancel_probe_fixture(scenario_id: &str) -> Fixture {
    let mut roles = BTreeMap::new();
    roles.insert("c1".into(), Role::Controller);
    Fixture {
        fixture_format: FIXTURE_FORMAT.into(),
        scenario_id: scenario_id.into(),
        group_id: "g-probe-cancel".into(),
        task: TaskRef { id: "tc.cancel_probe".into(), version: "1".into() },
        split: Split::Probe,
        feed_mode: "paced_causal".into(),
        reactive: true,
        description: "reactive cancel latency probe".into(),
        deadline_ms: 5000,
        settle_ms: 200,
        steps: vec![
            Step { at_ms: Some(0), after_ms: None, on: None, delay_ms: 0, conn: "c1".into(), op: Op::Attach { role: Role::Controller } },
            Step {
                at_ms: None,
                after_ms: Some(10),
                on: None,
                delay_ms: 0,
                conn: "c1".into(),
                op: Op::UserText { label: "q1".into(), text: "hi slowly".into() },
            },
            Step {
                at_ms: None,
                after_ms: None,
                on: Some(Trigger::Delta { request: "q1".into(), count: 1, conn: None }),
                delay_ms: 0,
                conn: "c1".into(),
                op: Op::Cancel { label: Some("k1".into()), target: Target::Request("q1".into()) },
            },
            Step {
                at_ms: None,
                after_ms: None,
                on: None,
                delay_ms: 0,
                conn: "c1".into(),
                op: Op::Wait { until: Until::Terminal { requests: vec!["q1".into()] }, deadline_ms: 4000 },
            },
        ],
        expect: Expect { roles, cancelled: vec!["q1".into()], ..Default::default() },
    }
}

fn task_def(id: &str, fixtures: Vec<FixtureEntry>, mandatory: Vec<&str>) -> TaskDef {
    TaskDef {
        task_format: TASK_FORMAT.into(),
        task_id: id.into(),
        version: "1".into(),
        purpose: format!("contract check for {id}"),
        family: "text-contract".into(),
        capabilities: vec!["text_in".into(), "text_out".into()],
        input_protocol: InputProtocol { name: "rth-protocol".into(), version: 2, transport: "tcp-jsonl".into(), feed_mode: "paced_causal".into() },
        provenance: "synthetic-unit".into(),
        license: "Apache-2.0".into(),
        fixture_manifest_sha256: String::new(),
        fixtures,
        scorer: ScorerRef { id: SCORER_ID.into(), version: SCORER_VERSION.into() },
        output_schema: "rth-bench.scorecard/v1".into(),
        metrics: vec![MetricDef {
            name: "first_delta_ms".into(),
            direction: Direction::LowerIsBetter,
            unit: "ms".into(),
            description: "request to first delta".into(),
        }],
        normalization: "none".into(),
        missing_timeout_error_policy: "fail".into(),
        critical_checks: CRITICAL.iter().map(|s| s.to_string()).collect(),
        mandatory_checks: mandatory.into_iter().map(str::to_string).collect(),
        variant_labels: vec!["base".into()],
        response_contract: BTreeMap::new(),
    }
}

fn build_and_seal_sample_bench(dir: &Path, promo_group: &str) {
    let dev_fx = greeting_fixture("tc-dev-01-greeting", "g-dev-greet", Split::Dev, "hi");
    let promo_fx = greeting_fixture("tc-promo-01-greeting", promo_group, Split::Promotion, "hi there");
    let probe_fx = cancel_probe_fixture("tc-probe-01-cancel");

    write_json(&registry::fixture_path(dir, Split::Dev, &dev_fx.scenario_id), &dev_fx);
    write_json(&registry::fixture_path(dir, Split::Promotion, &promo_fx.scenario_id), &promo_fx);
    write_json(&registry::fixture_path(dir, Split::Probe, &probe_fx.scenario_id), &probe_fx);

    let greet_ref = TaskRef { id: "tc.greeting_lifecycle".into(), version: "1".into() };
    let greet_task = task_def(
        &greet_ref.id,
        vec![
            FixtureEntry { scenario_id: dev_fx.scenario_id.clone(), split: Split::Dev, sha256: String::new() },
            FixtureEntry { scenario_id: promo_fx.scenario_id.clone(), split: Split::Promotion, sha256: String::new() },
        ],
        vec!["deadlines_met", "request_served", "decision_linked", "role_granted", "completed"],
    );
    write_json(&registry::task_path(dir, &greet_ref), &greet_task);

    let probe_ref = TaskRef { id: "tc.cancel_probe".into(), version: "1".into() };
    let probe_task = task_def(
        &probe_ref.id,
        vec![FixtureEntry { scenario_id: probe_fx.scenario_id.clone(), split: Split::Probe, sha256: String::new() }],
        vec!["deadlines_met", "cancelled"],
    );
    write_json(&registry::task_path(dir, &probe_ref), &probe_task);

    let suite = Suite {
        suite_format: SUITE_FORMAT.into(),
        suite_id: "text-contract-v0".into(),
        epoch: 1,
        description: "self-contained text-contract registry verification suite".into(),
        policy_approval_id: "test-fixture".into(),
        tasks: vec![SuiteTask { task: greet_ref, weight: 1.0, floor: 1.0 }],
        probes: vec![SuiteProbe { task: probe_ref, scenario_id: probe_fx.scenario_id, repeats: 30 }],
        split_manifest: SplitManifest { dev: vec![dev_fx.scenario_id], promotion: vec![promo_fx.scenario_id], sha256: String::new() },
        envelopes: vec![],
        aggregate: Aggregate { method: "weighted_mean".into(), selection_split: Split::Promotion },
        statistics: Statistics { percentile: "nearest_rank".into(), note: "unit test".into() },
        guest: GuestEnvelope { cpus: 2, memory_mib: 1024 },
        max_submissions_per_epoch: 10,
    };
    write_json(&registry::suite_path(dir, "text-contract-v0"), &suite);

    let sealed = registry::seal(dir, "text-contract-v0").expect("seal succeeds");
    assert_eq!(sealed.len(), 3, "seals both tasks and the suite manifest");
}

#[test]
fn sealed_registry_verifies_splits_and_task_coverage() {
    let dir = tmp_bench("verify");
    build_and_seal_sample_bench(&dir, "g-promo-greet");

    let reg = registry::load(&dir, "text-contract-v0").expect("registry verifies");
    assert_eq!(reg.suite.split_manifest.dev.len(), 1);
    assert_eq!(reg.suite.split_manifest.promotion.len(), 1);
    assert_eq!(reg.suite.probes[0].repeats, 30);
    for f in reg.scenarios(Split::Promotion) {
        assert!(f.path.starts_with(reg.root.join("private")), "{} must live under bench/private", f.path.display());
    }
    for f in reg.scenarios(Split::Dev) {
        assert!(!f.path.starts_with(reg.root.join("private")));
    }
    for t in &reg.suite.tasks {
        for split in [Split::Dev, Split::Promotion] {
            assert!(reg.scenarios(split).iter().any(|f| f.fixture.task == t.task), "{} has no {split:?} case", t.task);
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_tampered_fixture_is_refused() {
    let dir = tmp_bench("tamper");
    build_and_seal_sample_bench(&dir, "g-promo-greet");

    let victim = dir.join("fixtures/dev/tc-dev-01-greeting.json");
    let text = std::fs::read_to_string(&victim).unwrap().replace("\"hi\"", "\"hi!\"");
    std::fs::write(&victim, text).unwrap();
    let err = registry::load(&dir, "text-contract-v0").err().expect("tampered fixture must fail").to_string();
    assert!(err.contains("content hash"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_group_straddling_splits_is_refused() {
    let dir = tmp_bench("straddle");
    build_and_seal_sample_bench(&dir, "g-dev-greet");

    let err = registry::load(&dir, "text-contract-v0").err().expect("group straddling splits must fail").to_string();
    assert!(err.contains("straddles"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}
