//! Live-endpoint contract runner & pure timeline rescorer (`alex-bench.voice-realtime`).
//!
//! Decoupled completely from legacy `microsandbox 0.7.8` / `rth-agentd` VMs: targets any live
//! loopback `alex` / Arca protocol endpoint (`--agent 127.0.0.1:PORT`), emits deterministic
//! scorecards + `bench_receipt_v1` v2.0 public receipts, and re-scores saved run directories.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use alex_protocol::{PROTOCOL_VERSION, utc_ms};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use crate::fixture::Split;
use crate::receipt::{
    BENCH_RECEIPT_SCHEMA_VERSION, BenchReceiptV2, CriticalVeto, TestType,
    validate_public_receipt_json,
};
use crate::registry::{self, Registry};
use crate::results::{self, Caps, MANIFEST_FORMAT};
use crate::runner::{self, RunClock};
use crate::scorer::{self, CaseResult, CaseStatus};
use crate::timeline::Rec;
use crate::util::{sha256_file, sha256_hex, utc_compact, write_new};

pub struct ContractRunOptions {
    pub bench_dir: PathBuf,
    pub results_dir: PathBuf,
    pub suite_id: String,
    pub splits: Vec<Split>,
    pub agent: SocketAddr,
    pub state_dir: Option<PathBuf>,
    pub journal: Option<PathBuf>,
    pub model_label: String,
}

pub struct ContractRunOutcome {
    pub run_dir: PathBuf,
    pub scorecard: Value,
    pub receipt: BenchReceiptV2,
}

/// Run a sealed voice/text contract suite against a live loopback `alex`/Arca endpoint,
/// writing immutable timelines, `scorecard.json`, `manifest.json`, and a privacy-validated
/// `bench_receipt_v1` v2.0 `receipt.json`.
pub async fn run_live_contract(opts: &ContractRunOptions) -> Result<ContractRunOutcome> {
    if !opts.agent.ip().is_loopback() {
        bail!("--agent refuses non-loopback address {}", opts.agent);
    }
    let reg = registry::load(&opts.bench_dir, &opts.suite_id)?;
    let exe = std::env::current_exe()?;
    let exe_sha = sha256_file(&exe)?;

    let started_ms = utc_ms();
    let tag = sha256_hex(
        format!("{started_ms}-{}-{:?}", std::process::id(), std::time::Instant::now()).as_bytes(),
    )[..8]
        .to_string();
    let run_id = format!("{}-{tag}", utc_compact(started_ms));
    std::fs::create_dir_all(&opts.results_dir)?;
    let run_dir = opts.results_dir.join(&run_id);
    std::fs::create_dir(&run_dir)
        .with_context(|| format!("{} exists; a run is never overwritten", run_dir.display()))?;

    let clock = RunClock::start();
    let clock_origin_utc_ms = utc_ms();
    let run_tag = format!("b{tag}");
    let mut cases: Vec<CaseResult> = Vec::new();
    let mut harness: Vec<Rec> = Vec::new();
    let mut hello_protocol: Option<u16> = None;
    let mut isolation_failures: Vec<String> = Vec::new();
    let mut trace_hasher_input = Vec::new();

    let plan = planned_fixtures(&reg, &opts.splits);
    let mut case_idx = 0usize;
    for (split, scenario_id, reps) in plan {
        let loaded = reg
            .fixtures
            .get(&scenario_id)
            .with_context(|| format!("fixture `{scenario_id}` missing from registry"))?;
        let task = reg.task(&loaded.fixture.task);
        for rep in 0..reps {
            // Enforce per-case isolation BEFORE running each case so leftover attachments or
            // stale output from an earlier case can never produce an eligible receipt.
            let (iso_recs, hello_info) =
                runner::isolation_check(opts.agent, clock, &run_tag, case_idx).await;
            harness.extend(iso_recs);
            let isolation_err = match hello_info {
                Ok(info) => {
                    if hello_protocol.is_none() {
                        hello_protocol = Some(info.protocol);
                    }
                    None
                }
                Err(why) => {
                    isolation_failures.push(format!("{scenario_id}#{rep}: {why}"));
                    Some(why)
                }
            };
            case_idx += 1;

            let mut recs = runner::run_case(
                opts.agent,
                clock,
                &run_tag,
                &loaded.fixture,
                &loaded.sha256,
                rep,
                opts.state_dir.as_deref(),
            )
            .await;

            if let Some(why) = isolation_err {
                let t_ns = recs.first().map(|r| r.t_ns()).unwrap_or_else(|| clock.now_ns());
                let insert_at = usize::from(!recs.is_empty());
                recs.insert(
                    insert_at,
                    Rec::Note {
                        t_ns,
                        conn: None,
                        code: "isolation_failed".into(),
                        detail: why,
                    },
                );
            }

            if hello_protocol.is_none() {
                for rec in &recs {
                    if let Rec::Recv { env, .. } = rec
                        && let alex_protocol::Event::Hello { protocol, .. } = env.event
                    {
                        hello_protocol = Some(protocol);
                        break;
                    }
                }
            }

            let sub = match split {
                Split::Dev => "cases/dev",
                Split::Probe => "cases/probe",
                Split::Promotion => "private/cases/promotion",
            };
            let case_file = run_dir.join(sub).join(format!("{scenario_id}-r{rep}.jsonl"));
            results::write_jsonl(&case_file, &recs)?;
            if let Ok(bytes) = std::fs::read(&case_file) {
                trace_hasher_input.extend_from_slice(&bytes);
            }

            let res = scorer::score_any(&loaded.fixture, task, &recs);
            cases.push(res);
        }
    }

    let ended_ms = utc_ms();
    let boot_line = opts
        .journal
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.lines().rfind(|l| l.contains("backend ")).map(str::to_string))
        .unwrap_or_default();
    let caps = Caps::parse(&boot_line);

    let integrity = vec![
        ("run_completed".to_string(), true, String::new()),
        (
            "case_isolation_clean".to_string(),
            isolation_failures.is_empty(),
            isolation_failures.join("; "),
        ),
        (
            "agent_protocol_matches".to_string(),
            hello_protocol == Some(PROTOCOL_VERSION),
            format!("hello {hello_protocol:?}"),
        ),
    ];

    let card = results::scorecard(&reg, &cases, &caps, &integrity, &opts.splits);
    results::write_jsonl(&run_dir.join("harness.jsonl"), &harness)?;
    let (private, public): (Vec<&CaseResult>, Vec<&CaseResult>) =
        cases.iter().partition(|c| c.split == Split::Promotion);
    results::write_json(&run_dir.join("case-results.json"), &public)?;
    write_new(
        &run_dir.join("private/EVALUATOR-ONLY.txt"),
        b"Promotion-split timelines and verdicts. Evaluator-only: never expose to a candidate or optimizer.\n",
    )?;
    results::write_json(&run_dir.join("private/promotion-case-results.json"), &private)?;

    let manifest = json!({
        "manifest_format": MANIFEST_FORMAT,
        "run_id": run_id,
        "started_utc_ms": started_ms,
        "ended_utc_ms": ended_ms,
        "clock_origin_utc_ms": clock_origin_utc_ms,
        "harness_sha256": exe_sha,
        "suite": {
            "id": reg.suite.suite_id,
            "epoch": reg.suite.epoch,
            "sha256": reg.suite_sha256,
        },
        "target_mode": "live-loopback-endpoint",
        "splits": opts.splits.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
    });
    results::write_json(&run_dir.join("manifest.json"), &manifest)?;
    results::write_json(&run_dir.join("scorecard.json"), &card)?;

    let vetoes: Vec<CriticalVeto> = cases
        .iter()
        .flat_map(|c| {
            c.vetoes().map(move |k| CriticalVeto {
                id: k.id.clone(),
                detail: format!("{}#{}: {}", c.scenario_id, c.rep, k.detail.join("; ")),
            })
        })
        .collect();
    let (suite_scorer_id, suite_scorer_ver) = reg
        .tasks
        .values()
        .next()
        .map(|t| (t.def.scorer.id.clone(), t.def.scorer.version.clone()))
        .unwrap_or_else(|| (crate::audio::SCORER_ID.into(), crate::audio::SCORER_VERSION.into()));
    let trace_sha256 = sha256_hex(&trace_hasher_input);
    let receipt = BenchReceiptV2 {
        schema_version: BENCH_RECEIPT_SCHEMA_VERSION.into(),
        test_type: TestType::VoiceRealtime,
        scorer_id: suite_scorer_id,
        scorer_version: suite_scorer_ver,
        spec_sha256: Some(reg.suite_sha256.clone()),
        suite: reg.suite.suite_id.clone(),
        routing_mode: "direct".into(),
        alex_bench_model: opts.model_label.clone(),
        harness_version: env!("CARGO_PKG_VERSION").into(),
        eligible: card["eligible"].as_bool().unwrap_or(false) && vetoes.is_empty(),
        critical_vetoes: vetoes,
        trace_sha256,
        measured_utc_ms: ended_ms,
        metrics: json!({
            "aggregate": card["aggregate"],
            "latency": card["latency"],
            "cases_total": cases.len(),
            "cases_passed": cases.iter().filter(|c| c.status == CaseStatus::Pass).count(),
        }),
    };
    let receipt_val = serde_json::to_value(&receipt)?;
    validate_public_receipt_json(&receipt_val)?;
    results::write_json(&run_dir.join("receipt.json"), &receipt_val)?;

    Ok(ContractRunOutcome {
        run_dir,
        scorecard: card,
        receipt,
    })
}

fn planned_fixtures(reg: &Registry, splits: &[Split]) -> Vec<(Split, String, u32)> {
    let mut out = Vec::new();
    for &split in splits {
        match split {
            Split::Dev => {
                for id in &reg.suite.split_manifest.dev {
                    out.push((Split::Dev, id.clone(), 1));
                }
            }
            Split::Promotion => {
                for id in &reg.suite.split_manifest.promotion {
                    out.push((Split::Promotion, id.clone(), 1));
                }
            }
            Split::Probe => {
                for probe in &reg.suite.probes {
                    out.push((Split::Probe, probe.scenario_id.clone(), probe.repeats.max(1)));
                }
            }
        }
    }
    out
}

/// Re-score a saved run from its raw timelines alone and compare with the stored verdicts.
pub fn rescore(run_dir: &Path, bench_dir: &Path) -> Result<Value> {
    let manifest: Value = serde_json::from_slice(&std::fs::read(run_dir.join("manifest.json"))?)?;
    let suite_id = manifest["suite"]["id"].as_str().context("manifest has no suite id")?;
    let reg = registry::load(bench_dir, suite_id)?;
    ensure!(
        manifest["suite"]["sha256"].as_str() == Some(reg.suite_sha256.as_str()),
        "suite changed since this run; scores are not comparable across epochs"
    );
    let mut stored: Vec<CaseResult> =
        serde_json::from_slice(&std::fs::read(run_dir.join("case-results.json"))?)?;
    let private = run_dir.join("private/promotion-case-results.json");
    if private.exists() {
        stored.extend(serde_json::from_slice::<Vec<CaseResult>>(&std::fs::read(&private)?)?);
    }
    let mut files = Vec::new();
    for sub in ["cases/dev", "cases/probe", "private/cases/promotion"] {
        let dir = run_dir.join(sub);
        if dir.exists() {
            for e in std::fs::read_dir(&dir)? {
                files.push(e?.path());
            }
        }
    }
    files.sort();
    let mut fresh = Vec::new();
    let mut mismatches = Vec::new();
    for path in &files {
        let recs = results::read_jsonl(path)?;
        let Some(Rec::Header { scenario_id, fixture_sha256, rep, .. }) = recs.first() else {
            bail!("{}: no header", path.display())
        };
        let f = reg
            .fixtures
            .get(scenario_id)
            .with_context(|| format!("{scenario_id} not in suite"))?;
        ensure!(&f.sha256 == fixture_sha256, "{scenario_id}: fixture changed since the run");
        let r = scorer::score_any(&f.fixture, reg.task(&f.fixture.task), &recs);
        let old = stored.iter().find(|c| &c.scenario_id == scenario_id && c.rep == *rep);
        if old.map(|o| (o.status, o.score)) != Some((r.status, r.score)) {
            mismatches.push(format!(
                "{scenario_id}#{rep}: stored {:?} rescored {:?}",
                old.map(|o| o.status),
                r.status
            ));
        }
        fresh.push(r);
    }
    let count = |s: CaseStatus| fresh.iter().filter(|c| c.status == s).count();
    Ok(json!({
        "run_dir": run_dir.display().to_string(),
        "cases": fresh.len(),
        "pass": count(CaseStatus::Pass),
        "fail": count(CaseStatus::Fail),
        "invalid": count(CaseStatus::Invalid),
        "indeterminate": count(CaseStatus::Indeterminate),
        "vetoes": fresh.iter().flat_map(|c| c.vetoes().map(move |k| format!("{}#{} {}", c.scenario_id, c.rep, k.id))).collect::<Vec<_>>(),
        "matches_stored_verdicts": mismatches.is_empty(),
        "mismatches": mismatches,
    }))
}
