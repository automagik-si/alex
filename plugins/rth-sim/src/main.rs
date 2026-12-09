//! `alex-rth-sim` CLI: virtual-clock RTH simulator, deadline sweep, invariant checker,
//! and real-thread zero-allocation RT smoke harness.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;

use alex_rth_sim::rt::alloc_guard::AllocGuardAllocator;
use alex_rth_sim::rt::threads::{RtSmokeConfig, run_rt_smoke};
use alex_rth_sim::rth_core::ticket::{
    FirstResponseWord, ResponseSource, RthTicket, TicketInput, TransitionEffect, transition,
};
use alex_rth_sim::sim::actors::{EdgeCounters, SimEngine};
use alex_rth_sim::sim::latency::LatencyModel;
use alex_rth_sim::sim::receipt::{InvariantVerdict, Receipt, SweepRow, write_sweep_csv};
use alex_rth_sim::sim::rng::{Xoshiro256StarStar, sha256_hex};
use alex_rth_sim::sim::scenario::{L1WakeMode, Scenario};

#[global_allocator]
static ALLOC: AllocGuardAllocator = AllocGuardAllocator::new();

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let result = match args[0].as_str() {
        "run" => cmd_run(&args[1..]),
        "sweep" => cmd_sweep(&args[1..]),
        "check" => cmd_check(&args[1..]),
        "rt-smoke" => cmd_rt_smoke(&args[1..]),
        other => Err(format!(
            "unknown subcommand '{other}'; expected one of: run, sweep, check, rt-smoke"
        )),
    };

    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "\
alex-rth-sim — Virtual-clock RTH simulator & RT smoke harness

USAGE:
  alex-rth-sim run      --scenario <path|builtin> [--seed <u64>] --out <dir>
  alex-rth-sim sweep    --deadlines <csv_ms> --latency <spec|all> [--l1-wake event|tick|both]
                        [--goals <N>] [--seed <u64>] [--zero-ingress-delay] --out <sweep.csv>
                        [--receipt <receipt.json>]
  alex-rth-sim check    [--seeds <N>] [--out <receipt.json>]
  alex-rth-sim rt-smoke [--secs <N>] [--load] [--max-lateness-ms <f64>]
                        [--watchdog-period-ms <u64>] [--out <receipt.json>]"
    );
}

fn take_val(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn cmd_run(args: &[String]) -> Result<bool, String> {
    let mut scenario_arg: Option<String> = None;
    let mut seed: u64 = 42;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scenario" => scenario_arg = Some(take_val(args, &mut i, "--scenario")?),
            "--seed" => {
                let v = take_val(args, &mut i, "--seed")?;
                seed = v.parse().map_err(|_| format!("invalid --seed '{v}'"))?;
            }
            "--out" => out_dir = Some(PathBuf::from(take_val(args, &mut i, "--out")?)),
            "-h" | "--help" => {
                print_usage();
                return Ok(true);
            }
            other => return Err(format!("unknown flag for `run`: {other}")),
        }
        i += 1;
    }

    let scenario_str =
        scenario_arg.ok_or_else(|| "`run` requires --scenario <path|builtin>".to_string())?;
    let scenario = Scenario::load_or_builtin(&scenario_str)?;
    let outcome = SimEngine::run(&scenario, seed);

    let sweep_rows = vec![outcome.to_sweep_row()];
    let receipt = Receipt::new(
        "run",
        &outcome.scenario_name,
        &outcome.scenario_digest,
        vec![seed],
        outcome.counters,
        outcome.invariants.clone(),
        sweep_rows,
    );

    if let Some(dir) = out_dir {
        let receipt_path = dir.join("receipt.json");
        receipt.write_json(&receipt_path)?;
        println!("wrote receipt: {}", receipt_path.display());
    }

    println!(
        "scenario={} seed={} goals={} reflex_rate={:.4}% p99={:.3}ms corrections={} aborts={} tokens_saved={} source={}",
        outcome.scenario_name,
        outcome.seed,
        outcome.goals_total,
        outcome.reflex_rate * 100.0,
        outcome.first_response_latency.p99_ms,
        outcome.corrections,
        outcome.aborts,
        outcome.tokens_saved,
        outcome.latency_source.as_str()
    );
    for v in &outcome.invariants {
        println!(
            "  [{}] {} ({}): {}",
            if v.passed { "PASS" } else { "FAIL" },
            v.id,
            v.harness,
            v.detail
        );
    }

    Ok(outcome.all_passed())
}

fn cmd_sweep(args: &[String]) -> Result<bool, String> {
    let mut deadlines_arg = "50,75,100,125,150,200,250,300".to_string();
    let mut latency_arg = "uniform:50:300".to_string();
    let mut l1_wake_arg = "both".to_string();
    let mut goals: u64 = 100_000;
    let mut seed: u64 = 42;
    let mut zero_ingress_delay = false;
    let mut out_csv: Option<PathBuf> = None;
    let mut out_receipt: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--deadlines" => deadlines_arg = take_val(args, &mut i, "--deadlines")?,
            "--latency" => latency_arg = take_val(args, &mut i, "--latency")?,
            "--l1-wake" => l1_wake_arg = take_val(args, &mut i, "--l1-wake")?,
            "--goals" => {
                let v = take_val(args, &mut i, "--goals")?;
                goals = v.parse().map_err(|_| format!("invalid --goals '{v}'"))?;
            }
            "--seed" => {
                let v = take_val(args, &mut i, "--seed")?;
                seed = v.parse().map_err(|_| format!("invalid --seed '{v}'"))?;
            }
            "--zero-ingress-delay" => zero_ingress_delay = true,
            "--out" => out_csv = Some(PathBuf::from(take_val(args, &mut i, "--out")?)),
            "--receipt" => out_receipt = Some(PathBuf::from(take_val(args, &mut i, "--receipt")?)),
            "-h" | "--help" => {
                print_usage();
                return Ok(true);
            }
            other => return Err(format!("unknown flag for `sweep`: {other}")),
        }
        i += 1;
    }

    let deadlines = parse_deadlines(&deadlines_arg)?;
    let models = LatencyModel::parse_spec_list(&latency_arg)?;
    let wake_modes = match l1_wake_arg.as_str() {
        "event" => vec![L1WakeMode::Event],
        "tick" => vec![L1WakeMode::Tick],
        "both" => vec![L1WakeMode::Event, L1WakeMode::Tick],
        other => {
            return Err(format!(
                "invalid --l1-wake '{other}'; expected event, tick, or both"
            ));
        }
    };
    if zero_ingress_delay && wake_modes.contains(&L1WakeMode::Tick) {
        return Err(
            "--zero-ingress-delay cannot be combined with --l1-wake tick or --l1-wake both; use --l1-wake event"
                .to_string(),
        );
    }

    let mut rows: Vec<SweepRow> = Vec::new();
    let mut all_ok = true;
    let mut last_counters = EdgeCounters::default();

    for model in &models {
        for &wake in &wake_modes {
            for &d in &deadlines {
                let mut scenario = Scenario::nominal(goals, d, model.clone(), wake);
                scenario.zero_ingress_submit_delay = zero_ingress_delay;
                let outcome = SimEngine::run(&scenario, seed);
                if !outcome.all_passed() {
                    all_ok = false;
                }
                last_counters = outcome.counters;
                rows.push(outcome.to_sweep_row());
            }
        }
    }

    if let Some(ref csv_path) = out_csv {
        write_sweep_csv(csv_path, &rows)?;
        println!(
            "wrote sweep CSV ({} rows): {}",
            rows.len(),
            csv_path.display()
        );
    }

    println!(
        "D,model,l1_wake,reflex_rate,first_response_p99,corrections,aborts,tokens_saved,latency_source"
    );
    for row in &rows {
        println!(
            "{:.0},{},{},{:.6},{:.3},{},{},{},{}",
            row.deadline_ms,
            row.model,
            row.l1_wake,
            row.reflex_rate,
            row.first_response_p99_ms,
            row.corrections,
            row.aborts,
            row.tokens_saved,
            row.latency_source.as_str()
        );
    }

    if let Some(ref receipt_path) = out_receipt {
        let digest = sha256_hex(
            format!("sweep|{deadlines_arg}|{latency_arg}|{l1_wake_arg}|{goals}|{seed}").as_bytes(),
        );
        let verdict = InvariantVerdict {
            id: "SWEEP_INVARIANTS".to_string(),
            passed: all_ok,
            harness: "sim".to_string(),
            detail: format!("rows={}, goals_per_row={goals}", rows.len()),
        };
        let receipt = Receipt::new(
            "sweep",
            "deadline_sweep",
            digest,
            vec![seed],
            last_counters,
            vec![verdict],
            rows,
        );
        receipt.write_json(receipt_path)?;
        println!("wrote receipt: {}", receipt_path.display());
    }

    Ok(all_ok)
}

fn cmd_check(args: &[String]) -> Result<bool, String> {
    let mut seeds_count: u64 = 32;
    let mut out_receipt: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seeds" => {
                let v = take_val(args, &mut i, "--seeds")?;
                seeds_count = v.parse().map_err(|_| format!("invalid --seeds '{v}'"))?;
                if seeds_count == 0 {
                    return Err("--seeds must be >= 1".to_string());
                }
            }
            "--out" => out_receipt = Some(PathBuf::from(take_val(args, &mut i, "--out")?)),
            "-h" | "--help" => {
                print_usage();
                return Ok(true);
            }
            other => return Err(format!("unknown flag for `check`: {other}")),
        }
        i += 1;
    }

    let seeds: Vec<u64> = (1..=seeds_count).collect();
    let mut verdicts: Vec<InvariantVerdict> = Vec::new();
    let models = LatencyModel::all_parametric();

    // 1. Multi-seed I2 / I4 / I6 / L0_CPU_BUDGET across all N seeds.
    let mut i2_ok = true;
    let mut i4_ok = true;
    let mut i6_ok = true;
    let mut l0_budget_ok = true;
    let mut total_goals_checked = 0u64;
    let mut agg_counters = EdgeCounters::default();

    for &seed in &seeds {
        let model = models[(seed as usize) % models.len()].clone();
        let wake = if (seed & 1) == 0 {
            L1WakeMode::Event
        } else {
            L1WakeMode::Tick
        };
        let sc = Scenario::nominal(2_000, 150.0, model, wake);
        let out = SimEngine::run(&sc, seed);
        total_goals_checked += out.goals_total;
        agg_counters.l0_ticks += out.counters.l0_ticks;
        agg_counters.mailbox_published += out.counters.mailbox_published;
        agg_counters.mailbox_coalesced += out.counters.mailbox_coalesced;
        agg_counters.mailbox_consumed += out.counters.mailbox_consumed;
        agg_counters.mailbox_high_water = agg_counters
            .mailbox_high_water
            .max(out.counters.mailbox_high_water);
        agg_counters.mailbox_capacity = out.counters.mailbox_capacity;
        agg_counters.escalations_accepted += out.counters.escalations_accepted;
        agg_counters.escalations_denied += out.counters.escalations_denied;
        agg_counters.escalations_high_water = agg_counters
            .escalations_high_water
            .max(out.counters.escalations_high_water);
        agg_counters.escalation_cap = out.counters.escalation_cap;
        agg_counters.l2_acquired += out.counters.l2_acquired;
        agg_counters.l2_busy += out.counters.l2_busy;
        agg_counters.l2_high_water = agg_counters.l2_high_water.max(out.counters.l2_high_water);
        agg_counters.l2_slots = out.counters.l2_slots;
        agg_counters.l3_allowed += out.counters.l3_allowed;
        agg_counters.l3_throttled += out.counters.l3_throttled;
        agg_counters.cas_first_response_wins += out.counters.cas_first_response_wins;
        agg_counters.cas_duplicate_rejects += out.counters.cas_duplicate_rejects;

        for v in &out.invariants {
            match v.id.as_str() {
                "I2" if !v.passed => i2_ok = false,
                "I4" if !v.passed => i4_ok = false,
                "I6" if !v.passed => i6_ok = false,
                "L0_CPU_BUDGET" if !v.passed => l0_budget_ok = false,
                _ => {}
            }
        }
    }

    verdicts.push(InvariantVerdict {
        id: "I2".to_string(),
        passed: i2_ok,
        harness: format!("sim({seeds_count} seeds)"),
        detail: format!("checked {total_goals_checked} goals across {seeds_count} seeds"),
    });

    // 2. I3 randomized transition() + FirstResponseWord verification across all N seeds.
    let (i3_ok, i3_transitions) = run_i3_seed_check(&seeds);
    verdicts.push(InvariantVerdict {
        id: "I3".to_string(),
        passed: i3_ok,
        harness: format!("transition_check({seeds_count} seeds)"),
        detail: format!(
            "checked {i3_transitions} randomized transitions; zero stale epochs applied"
        ),
    });

    verdicts.push(InvariantVerdict {
        id: "I4".to_string(),
        passed: i4_ok,
        harness: format!("sim({seeds_count} seeds)"),
        detail: format!(
            "mailbox_hw={}/{}, esc_hw={}/{}, l2_hw={}/{}",
            agg_counters.mailbox_high_water,
            agg_counters.mailbox_capacity,
            agg_counters.escalations_high_water,
            agg_counters.escalation_cap,
            agg_counters.l2_high_water,
            agg_counters.l2_slots
        ),
    });

    verdicts.push(InvariantVerdict {
        id: "I6".to_string(),
        passed: i6_ok,
        harness: format!("sim({seeds_count} seeds)"),
        detail: format!(
            "l3_allowed={}, l3_throttled={} within token bucket budget across {seeds_count} seeds",
            agg_counters.l3_allowed, agg_counters.l3_throttled
        ),
    });

    // 3. I7 flapping sensor scenario across all N seeds.
    let mut i7_ok = true;
    let mut worst_flips_per_min = 0usize;
    for &seed in &seeds {
        let out = SimEngine::run(&Scenario::flapping_gate(), seed);
        if out.counters.gate_max_flips_per_min > worst_flips_per_min {
            worst_flips_per_min = out.counters.gate_max_flips_per_min;
        }
        if !out.all_passed() {
            i7_ok = false;
        }
    }
    agg_counters.gate_max_flips_per_min = worst_flips_per_min;
    verdicts.push(InvariantVerdict {
        id: "I7".to_string(),
        passed: i7_ok && worst_flips_per_min <= 6,
        harness: format!("sim_flapping({seeds_count} seeds)"),
        detail: format!("worst_max_flips_per_min={worst_flips_per_min} <= 6"),
    });

    // 4. L0 CPU budget + overrun skip-and-halve.
    let overrun_out = SimEngine::run(&Scenario::l0_overrun(), 42);
    agg_counters.l0_overruns = overrun_out.counters.l0_overruns;
    agg_counters.l0_ticks_skipped = overrun_out.counters.l0_ticks_skipped;
    agg_counters.l0_rate_halvings = overrun_out.counters.l0_rate_halvings;
    verdicts.push(InvariantVerdict {
        id: "L0_BUDGET_AND_OVERRUN".to_string(),
        passed: l0_budget_ok && overrun_out.all_passed(),
        harness: "sim".to_string(),
        detail: format!(
            "budget_ok={l0_budget_ok}, overruns={}, skipped={}, halvings={}",
            overrun_out.counters.l0_overruns,
            overrun_out.counters.l0_ticks_skipped,
            overrun_out.counters.l0_rate_halvings
        ),
    });

    // 5. All 7 backpressure scenarios from §3.5.
    for bp_sc in Scenario::all_backpressure() {
        let out = SimEngine::run(&bp_sc, 42);
        let summary_detail = out
            .invariants
            .last()
            .map(|v| v.detail.clone())
            .unwrap_or_default();
        verdicts.push(InvariantVerdict {
            id: bp_sc.name.to_uppercase(),
            passed: out.all_passed(),
            harness: "sim_backpressure".to_string(),
            detail: summary_detail,
        });
    }

    // 6. Known-answer check (§3.4): uniform:50:300, 100k goals, ingress->submit = 0.
    let ka_150 = SimEngine::run(&Scenario::known_answer(100_000, 150.0), 42);
    let ka_300 = SimEngine::run(&Scenario::known_answer(100_000, 300.0), 42);
    let ka_150_ok = (0.595..=0.605).contains(&ka_150.reflex_rate);
    let ka_300_ok = ka_300.reflex_rate == 0.0;
    verdicts.push(InvariantVerdict {
        id: "KNOWN_ANSWER".to_string(),
        passed: ka_150_ok && ka_300_ok && ka_150.all_passed() && ka_300.all_passed(),
        harness: "sim_known_answer(100k goals)".to_string(),
        detail: format!(
            "D=150 reflex_rate={:.3}% (expect 59.5..=60.5%), D=300 reflex_rate={:.3}% (expect 0.0%)",
            ka_150.reflex_rate * 100.0,
            ka_300.reflex_rate * 100.0
        ),
    });

    let all_passed = verdicts.iter().all(|v| v.passed);
    println!("alex-rth-sim check (seeds={seeds_count}):");
    for v in &verdicts {
        println!(
            "  [{}] {:22} ({}) — {}",
            if v.passed { "PASS" } else { "FAIL" },
            v.id,
            v.harness,
            v.detail
        );
    }
    println!("overall: {}", if all_passed { "PASS" } else { "FAIL" });

    if let Some(ref receipt_path) = out_receipt {
        let digest = sha256_hex(format!("check|seeds={seeds_count}").as_bytes());
        let receipt = Receipt::new(
            "check",
            "full_check_suite",
            digest,
            seeds,
            agg_counters,
            verdicts,
            vec![ka_150.to_sweep_row(), ka_300.to_sweep_row()],
        );
        receipt.write_json(receipt_path)?;
        println!("wrote receipt: {}", receipt_path.display());
    }

    Ok(all_passed)
}

fn cmd_rt_smoke(args: &[String]) -> Result<bool, String> {
    let mut cfg = RtSmokeConfig::default();
    let mut out_receipt: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--secs" => {
                let v = take_val(args, &mut i, "--secs")?;
                cfg.secs = v.parse().map_err(|_| format!("invalid --secs '{v}'"))?;
            }
            "--load" => cfg.load = true,
            "--max-lateness-ms" => {
                let v = take_val(args, &mut i, "--max-lateness-ms")?;
                cfg.max_p999_lateness_ms = v
                    .parse()
                    .map_err(|_| format!("invalid --max-lateness-ms '{v}'"))?;
            }
            "--watchdog-period-ms" => {
                let v = take_val(args, &mut i, "--watchdog-period-ms")?;
                cfg.watchdog_period_ms = v
                    .parse()
                    .map_err(|_| format!("invalid --watchdog-period-ms '{v}'"))?;
            }
            "--out" => out_receipt = Some(PathBuf::from(take_val(args, &mut i, "--out")?)),
            "-h" | "--help" => {
                print_usage();
                return Ok(true);
            }
            other => return Err(format!("unknown flag for `rt-smoke`: {other}")),
        }
        i += 1;
    }

    let report = run_rt_smoke(cfg)?;
    println!(
        "rt-smoke host={}/{} ({} cpus) secs={} load={} (workers={})",
        report.host.os,
        report.host.arch,
        report.host.cpus,
        report.secs,
        report.load_enabled,
        report.load_threads
    );
    println!("  rt_policy[L0]:       {}", report.rt_policy_l0.policy);
    println!("  rt_policy[L1]:       {}", report.rt_policy_l1.policy);
    println!(
        "  rt_policy[Watchdog]: {}",
        report.rt_policy_watchdog.policy
    );
    println!(
        "  I1 zero-alloc:       guard_active={} violations={} -> {}",
        report.guard_active_verified,
        report.alloc_violations,
        if report.i1_passed { "PASS" } else { "FAIL" }
    );
    println!(
        "  CAS race (real OS):  l1_wins={} watchdog_wins={} duplicate_winners={}",
        report.cas_l1_wins, report.cas_watchdog_wins, report.cas_duplicate_winners
    );
    println!(
        "  I8 watchdog latency: samples={} p50={:.3}ms p95={:.3}ms p99={:.3}ms p99.9={:.3}ms max={:.3}ms (limit {:.3}ms) -> {}",
        report.watchdog_samples,
        report.watchdog_lateness.p50_ms,
        report.watchdog_lateness.p95_ms,
        report.watchdog_lateness.p99_ms,
        report.watchdog_lateness.p999_ms,
        report.watchdog_lateness.max_ms,
        report.max_p999_lateness_ms,
        if report.i8_passed { "PASS" } else { "FAIL" }
    );

    if let Some(ref receipt_path) = out_receipt {
        let verdicts = vec![
            InvariantVerdict {
                id: "I1".to_string(),
                passed: report.i1_passed,
                harness: "rt-smoke".to_string(),
                detail: format!(
                    "guard_active={}, alloc_violations={}",
                    report.guard_active_verified, report.alloc_violations
                ),
            },
            InvariantVerdict {
                id: "I8".to_string(),
                passed: report.i8_passed,
                harness: "rt-smoke".to_string(),
                detail: format!(
                    "samples={}, p99.9={:.3}ms <= {:.3}ms, cas_duplicates={}",
                    report.watchdog_samples,
                    report.watchdog_lateness.p999_ms,
                    report.max_p999_lateness_ms,
                    report.cas_duplicate_winners
                ),
            },
        ];
        let digest = sha256_hex(
            format!(
                "rt-smoke|secs={}|load={}|period={}",
                cfg.secs, cfg.load, cfg.watchdog_period_ms
            )
            .as_bytes(),
        );
        let mut receipt = Receipt::new(
            "rt-smoke",
            "rt_smoke",
            digest,
            vec![],
            EdgeCounters {
                l0_ticks: report.l0_ticks,
                cas_first_response_wins: report.cas_l1_wins + report.cas_watchdog_wins,
                goals_duplicate_first_response: report.cas_duplicate_winners,
                ..EdgeCounters::default()
            },
            verdicts,
            vec![],
        );
        receipt.rt_telemetry = serde_json::to_value(&report).ok();
        receipt.write_json(receipt_path)?;
        println!("wrote receipt: {}", receipt_path.display());
    }

    Ok(report.all_passed)
}

fn parse_deadlines(arg: &str) -> Result<Vec<f64>, String> {
    let mut out = Vec::new();
    for part in arg.split(',') {
        let s = part.trim();
        if s.is_empty() {
            continue;
        }
        let v: f64 = s
            .parse()
            .map_err(|_| format!("invalid deadline '{s}' in --deadlines"))?;
        if !v.is_finite() || v <= 0.0 {
            return Err(format!("deadline must be finite and > 0, got {v}"));
        }
        out.push(v);
    }
    if out.is_empty() {
        return Err("--deadlines cannot be empty".to_string());
    }
    Ok(out)
}

fn run_i3_seed_check(seeds: &[u64]) -> (bool, u64) {
    let mut all_ok = true;
    let mut total_steps = 0u64;
    let sources = [
        ResponseSource::L0Reflex,
        ResponseSource::L1Solve,
        ResponseSource::L1Hold,
        ResponseSource::L2Solve,
        ResponseSource::WatchdogReflex,
        ResponseSource::Silenced,
    ];

    for &seed in seeds {
        let mut rng = Xoshiro256StarStar::seed_from_u64(seed ^ 0xA5A5_5A5A_1234_5678);
        let mut ticket = RthTicket::new(seed, 1, 0, 150_000_000);
        let cas = FirstResponseWord::new(1);
        let mut first_count_per_epoch: HashMap<u32, u32> = HashMap::new();

        for step in 0..500u64 {
            total_steps += 1;
            let cur_ep = ticket.epoch;
            let op = rng.usize_range(5);
            let now_ns = (step + 1) * 1_000_000;
            // Pick stale, current, or future epoch.
            let target_ep = match rng.usize_range(4) {
                0 => cur_ep.saturating_sub(1),
                1 => cur_ep,
                2 => cur_ep.saturating_add(1),
                _ => cur_ep.saturating_sub(2),
            };

            let input = match op {
                0 => TicketInput::NewEpoch {
                    epoch: target_ep,
                    t_ingress_ns: now_ns,
                    deadline_ns: now_ns + 150_000_000,
                },
                1 => TicketInput::FirstResponseAttempt {
                    epoch: target_ep,
                    source: sources[rng.usize_range(sources.len())],
                    at_ns: now_ns,
                },
                2 => TicketInput::FollowUpAttempt {
                    epoch: target_ep,
                    source: if rng.bernoulli(0.5) {
                        ResponseSource::L1Solve
                    } else {
                        ResponseSource::L2Solve
                    },
                    at_ns: now_ns,
                },
                3 => TicketInput::SilenceAbort {
                    epoch: target_ep,
                    at_ns: now_ns,
                },
                _ => TicketInput::Steering {
                    epoch: target_ep,
                    issued_ns: now_ns.saturating_sub(rng.next_u64() % 40_000_000),
                    ttl_ns: 20_000_000,
                    now_ns,
                },
            };

            let prev_ticket = ticket;
            let (next_ticket, eff) = transition(&ticket, input);
            ticket = next_ticket;

            // Mirror applicable operations into FirstResponseWord to cross-check parity.
            match input {
                TicketInput::NewEpoch { epoch, .. } => {
                    let cas_res = cas.advance_epoch(epoch);
                    if cas_res.is_ok() != matches!(eff, TransitionEffect::AdvancedEpoch { .. }) {
                        all_ok = false;
                    }
                }
                TicketInput::FirstResponseAttempt { epoch, source, .. } => {
                    let cas_res = cas.try_claim_first_response(epoch, source);
                    if cas_res.is_ok()
                        != matches!(eff, TransitionEffect::AppliedFirstResponse { .. })
                    {
                        all_ok = false;
                    }
                }
                TicketInput::SilenceAbort { epoch, .. } => {
                    let cas_res = cas.try_claim_first_response(epoch, ResponseSource::Silenced);
                    if cas_res.is_ok()
                        != matches!(eff, TransitionEffect::AppliedFirstResponse { .. })
                    {
                        all_ok = false;
                    }
                }
                TicketInput::FollowUpAttempt { epoch, source, .. } => {
                    let cas_res = cas.try_apply_follow_up(epoch, source);
                    let expected_ok = matches!(
                        eff,
                        TransitionEffect::AppliedCorrection { .. }
                            | TransitionEffect::AppliedFollowUp { .. }
                    );
                    if cas_res.is_ok() != expected_ok {
                        all_ok = false;
                    }
                }
                TicketInput::Steering { .. } => {}
            }

            // I3 checks:
            if ticket.epoch < prev_ticket.epoch {
                all_ok = false;
            }
            match eff {
                TransitionEffect::AppliedFirstResponse { epoch, .. } => {
                    if epoch != prev_ticket.epoch {
                        all_ok = false;
                    }
                    let c = first_count_per_epoch.entry(epoch).or_insert(0);
                    *c += 1;
                    if *c > 1 {
                        all_ok = false;
                    }
                }
                TransitionEffect::AppliedCorrection { epoch, .. }
                | TransitionEffect::AppliedFollowUp { epoch, .. }
                | TransitionEffect::AppliedSteering { epoch, .. } => {
                    if epoch != prev_ticket.epoch {
                        all_ok = false;
                    }
                }
                TransitionEffect::RejectedStaleEpoch { .. } => {
                    if ticket != prev_ticket {
                        all_ok = false;
                    }
                }
                _ => {}
            }
        }
    }

    (all_ok, total_steps)
}
