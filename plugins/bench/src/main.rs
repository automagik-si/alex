//! `alex-bench`: Unified Alex-Bench scientific evaluator plugin (RFC 0001 §9).
//!
//!   alex bench eval --suite aime2025|gpqa|ifbench|unfold-voice|unfold-memory
//!                   --dataset FILE.jsonl [--model M] [--base-url URL]
//!                   [--thinking off|low|medium|high|xhigh] [--temperature T]
//!                   [--max-tokens N] [--concurrency N] [--runs N] [--limit N]
//!                   [--out-dir DIR] [--quiet]
//!   alex bench voice-contract <suite_id> --agent 127.0.0.1:PORT
//!                   [--split dev|promotion|probe]... [--bench-dir D] [--results-dir D]
//!                   [--state-dir HOST_DIR] [--journal HOST_PATH] [--model M]
//!   alex bench verify <suite_id> [--bench-dir D]      check pinned hashes & references
//!   alex bench seal <suite_id> [--bench-dir D]        evaluator authoring: fill empty hashes
//!   alex bench score <run_dir> [--bench-dir D]        re-score saved timelines
//!   alex bench verify-receipt <RECEIPT.json>          run fail-closed privacy/contamination gate
//!   alex bench knowledge list [--json]                list pinned datasets, baselines & pure-Rust rlibs
//!   alex bench knowledge verify-pin <DATASET> --dir D [--allow-quarantined-internal]
//!   alex bench knowledge split-verify --dataset <DATASET> --input <FILE> [--seed N] [--epoch N]
//!                   [--no-pin-check] [--allow-quarantined-internal] [--json]
//!   alex bench knowledge canary [--out-dir DIR] [--json]
//!   alex bench knowledge eval-offline --dataset <DATASET> --predictions <FILE.jsonl>
//!                   [--split dev|holdout] [--arm-mode qa|retrieval] [--model M]
//!                   [--judge-model M] [--judge-prompt-id P] [--judge-pin-actor board_official|human|agent|unpinned]
//!                   [--judge-operator OP] [--judge-validation-sha256 HEX] [--self-judged]
//!                   [--memory-dir DIR] [--allow-quarantined-internal] [--public-board] [--out-dir DIR]

use std::path::PathBuf;

use alex_agentd::alex_llm::{DEFAULT_BASE_URL, DEFAULT_MODEL, ThinkingLevel, resolve_api_key};
use alex_bench::contract_run::{ContractRunOptions, rescore, run_live_contract};
use alex_bench::eval::{EvalOptions, EvalSuite, run_eval};
use alex_bench::fixture::Split;
use alex_bench::knowledge::{
    self, ArmMode, BOOT_SEED, DATASET_PINS, DatasetId, GenericSplitInputItem, JudgePin,
    JudgePinActor, KnowledgeSplit, LongMemEvalItem, OFFICIAL_LME_JUDGE_PROMPT_ID,
    OfflineEvalOptions, build_generic_dataset_splits, build_longmemeval_splits, dataset_pin,
    recorded_brain_baseline, registry_inventory_json, run_canary_suite, run_offline_eval,
    verify_pin, write_receipt,
};
use alex_bench::receipt::{BENCH_RECEIPT_SCHEMA_VERSION, validate_public_receipt_json};
use alex_bench::{default_bench_dir, registry};
use anyhow::{Context, Result, bail};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    match raw_args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-bench {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "bench",
                    "binary": "alex-bench",
                    "version": env!("CARGO_PKG_VERSION"),
                    "subcommands": ["bench"],
                    "description": "Unified Alex-Bench scientific evaluator (eval_http, voice_realtime, harbor_tb4)",
                    "receipt_schema_version": BENCH_RECEIPT_SCHEMA_VERSION,
                    "test_types": ["eval_http", "harbor_tb4", "voice_realtime", "realism_mark", "unfold_skills", "knowledge_qa"],
                    "scorers": [
                        "alex-bench.eval-http",
                        alex_bench::scorer::SCORER_ID,
                        alex_bench::audio::SCORER_ID,
                        alex_bench::knowledge::SCORER_ID
                    ]
                }))?
            );
            Ok(())
        }
        Some("eval") => run_eval_cli(&raw_args[1..]).await,
        Some("verify-receipt") => run_verify_receipt(&raw_args[1..]),
        Some("voice-contract") | Some("run") => run_contract_cli(&raw_args[1..]).await,
        Some("verify") => run_verify_suite(&raw_args[1..]),
        Some("seal") => run_seal_suite(&raw_args[1..]),
        Some("score") => run_score_cli(&raw_args[1..]),
        Some("knowledge") => run_knowledge_cli(&raw_args[1..]),
        Some(other) => bail!(
            "unknown `alex-bench` subcommand `{other}` (expected: eval | voice-contract | verify | seal | score | verify-receipt | knowledge)"
        ),
    }
}

fn print_help() {
    println!(
        "{}",
        include_str!("main.rs")
            .lines()
            .take_while(|l| l.starts_with("//!"))
            .map(|l| l.trim_start_matches("//!").trim_start_matches(' '))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn run_verify_receipt(args: &[String]) -> Result<()> {
    let path = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(PathBuf::from)
        .context("usage: alex-bench verify-receipt <RECEIPT.json>")?;
    let raw = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    validate_public_receipt_json(&val)?;
    println!("✓ receipt passed privacy & contamination gate: {}", path.display());
    Ok(())
}

fn parse_bench_dir_and_pos(args: &[String]) -> Result<(PathBuf, Vec<String>)> {
    let mut bench_dir = default_bench_dir();
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--bench-dir" {
            i += 1;
            bench_dir = PathBuf::from(args.get(i).context("--bench-dir requires a value")?);
        } else if args[i].starts_with("--") {
            bail!("unknown flag `{}`", args[i]);
        } else {
            pos.push(args[i].clone());
        }
        i += 1;
    }
    Ok((bench_dir, pos))
}

fn run_verify_suite(args: &[String]) -> Result<()> {
    let (bench_dir, pos) = parse_bench_dir_and_pos(args)?;
    let suite_id = pos.first().context("usage: alex-bench verify <suite_id> [--bench-dir D]")?;
    let reg = registry::load(&bench_dir, suite_id)?;
    println!(
        "ok: suite {} epoch {} ({} tasks, {} dev, {} promotion, {} probe fixtures, split manifest {})",
        reg.suite.suite_id,
        reg.suite.epoch,
        reg.tasks.len(),
        reg.suite.split_manifest.dev.len(),
        reg.suite.split_manifest.promotion.len(),
        reg.suite.probes.len(),
        &reg.suite.split_manifest.sha256[..12]
    );
    Ok(())
}

fn run_seal_suite(args: &[String]) -> Result<()> {
    let (bench_dir, pos) = parse_bench_dir_and_pos(args)?;
    let suite_id = pos.first().context("usage: alex-bench seal <suite_id> [--bench-dir D]")?;
    for f in registry::seal(&bench_dir, suite_id)? {
        println!("sealed {f}");
    }
    Ok(())
}

fn run_score_cli(args: &[String]) -> Result<()> {
    let (bench_dir, pos) = parse_bench_dir_and_pos(args)?;
    let run_dir = pos
        .first()
        .map(PathBuf::from)
        .context("usage: alex-bench score <run_dir> [--bench-dir D]")?;
    println!("{}", serde_json::to_string_pretty(&rescore(&run_dir, &bench_dir)?)?);
    Ok(())
}

async fn run_contract_cli(args: &[String]) -> Result<()> {
    let mut bench_dir = default_bench_dir();
    let mut results_dir: Option<PathBuf> = None;
    let mut splits: Vec<Split> = Vec::new();
    let mut agent: Option<std::net::SocketAddr> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut journal: Option<PathBuf> = None;
    let mut model_label = DEFAULT_MODEL.to_string();
    let mut suite_id: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String> {
            *idx += 1;
            args.get(*idx).cloned().with_context(|| format!("{a} requires a value"))
        };
        match a {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--bench-dir" => bench_dir = PathBuf::from(next(&mut i)?),
            "--results-dir" => results_dir = Some(PathBuf::from(next(&mut i)?)),
            "--split" => splits.push(match next(&mut i)?.as_str() {
                "dev" => Split::Dev,
                "promotion" => Split::Promotion,
                "probe" => Split::Probe,
                other => bail!("unknown split `{other}` (expected: dev, promotion, probe)"),
            }),
            "--agent" => {
                let addr: std::net::SocketAddr = next(&mut i)?.parse().context("--agent must be ip:port")?;
                if !addr.ip().is_loopback() {
                    bail!("--agent refuses non-loopback address {addr}");
                }
                agent = Some(addr);
            }
            "--state-dir" => state_dir = Some(PathBuf::from(next(&mut i)?)),
            "--journal" => journal = Some(PathBuf::from(next(&mut i)?)),
            "-m" | "--model" => model_label = next(&mut i)?,
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `voice-contract`"),
            _ => {
                if suite_id.is_none() {
                    suite_id = Some(a.to_string());
                } else {
                    bail!("unexpected positional argument `{a}`");
                }
            }
        }
        i += 1;
    }

    if splits.is_empty() {
        splits = vec![Split::Dev, Split::Promotion, Split::Probe];
    }
    let suite_id = suite_id.context("missing <suite_id> (usage: alex-bench voice-contract <suite_id> --agent 127.0.0.1:PORT)")?;
    let agent = agent.context("missing --agent 127.0.0.1:PORT (legacy microVM runner retired; target a live alex/Arca endpoint)")?;

    let opts = ContractRunOptions {
        results_dir: results_dir.unwrap_or_else(|| bench_dir.join("results")),
        bench_dir,
        suite_id,
        splits,
        agent,
        journal: journal.or_else(|| state_dir.as_ref().map(|d| d.join("journal.jsonl"))),
        state_dir,
        model_label,
    };
    let out = run_live_contract(&opts).await?;
    print_summary(&out.scorecard);
    println!("results: {}", out.run_dir.display());
    println!("receipt: {}", out.run_dir.join("receipt.json").display());
    Ok(())
}

async fn run_eval_cli(args: &[String]) -> Result<()> {
    let mut suite: Option<EvalSuite> = None;
    let mut dataset: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut base_url = std::env::var("ALEX_BASE_URL")
        .or_else(|_| std::env::var("AUTOMAGIK_LLM_BASE_URL"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
    let mut model = std::env::var("ALEX_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MODEL.to_string());
    let mut api_key_env: Option<String> = None;
    let mut thinking: Option<ThinkingLevel> = None;
    let mut temperature: Option<f64> = None;
    let mut max_tokens: Option<u32> = None;
    let mut concurrency: usize = 4;
    let mut runs: usize = 1;
    let mut limit: Option<usize> = None;
    let mut quiet = false;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String> {
            *idx += 1;
            args.get(*idx).cloned().with_context(|| format!("{flag} requires a value"))
        };
        match flag {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--suite" => suite = Some(EvalSuite::parse(&next(&mut i)?)?),
            "--dataset" => dataset = Some(PathBuf::from(next(&mut i)?)),
            "--out-dir" => out_dir = Some(PathBuf::from(next(&mut i)?)),
            "--base-url" => base_url = next(&mut i)?,
            "-m" | "--model" => model = next(&mut i)?,
            "--api-key-env" => api_key_env = Some(next(&mut i)?),
            "--thinking" | "--effort" => thinking = Some(ThinkingLevel::parse(&next(&mut i)?)?),
            "--temperature" => temperature = Some(next(&mut i)?.parse().context("--temperature must be f64")?),
            "--max-tokens" => max_tokens = Some(next(&mut i)?.parse().context("--max-tokens must be u32")?),
            "--concurrency" => concurrency = next(&mut i)?.parse().context("--concurrency must be usize")?,
            "--runs" => runs = next(&mut i)?.parse().context("--runs must be usize")?,
            "--limit" => limit = Some(next(&mut i)?.parse().context("--limit must be usize")?),
            "-q" | "--quiet" => quiet = true,
            other => bail!("unknown eval flag {other} (see `alex-bench eval --help`)"),
        }
        i += 1;
    }

    let suite = suite.context("missing --suite (aime2025, gpqa, ifbench, unfold-voice, unfold-memory)")?;
    let dataset = dataset.context("missing --dataset <PATH.jsonl>")?;
    let out_dir = out_dir.unwrap_or_else(|| {
        PathBuf::from("bench/results").join(format!("{}-{}", suite.canonical_id(), alex_protocol::utc_ms()))
    });

    let receipt = run_eval(&EvalOptions {
        suite,
        dataset,
        out_dir,
        base_url,
        model,
        api_key: resolve_api_key(None, api_key_env.as_deref()),
        thinking,
        temperature,
        max_tokens,
        concurrency,
        runs,
        limit,
        quiet,
    })
    .await?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

fn print_summary(card: &serde_json::Value) {
    println!("suite {} · eligible: {} · {}", card["suite_id"], card["eligible"], card["activation"]);
    println!(
        "aggregate dev {:.3} · promotion {:.3}",
        card["aggregate"]["dev"].as_f64().unwrap_or(0.0),
        card["aggregate"]["promotion"].as_f64().unwrap_or(0.0)
    );
    for t in card["tasks"].as_array().into_iter().flatten() {
        let s = |split: &str| {
            format!(
                "{}/{} {}",
                t["splits"][split]["pass"],
                t["splits"][split]["cases"],
                t["splits"][split]["status"].as_str().unwrap_or("?")
            )
        };
        println!(
            "  {:<38} dev {:<16} promotion {}",
            t["task"].as_str().unwrap_or("?"),
            s("dev"),
            s("promotion")
        );
    }
    for p in card["probes"].as_array().into_iter().flatten() {
        println!(
            "  probe {:<32} {}/{} {}",
            p["task"].as_str().unwrap_or("?"),
            p["pass"],
            p["cases"],
            p["status"].as_str().unwrap_or("?")
        );
    }
    for v in card["vetoes"].as_array().into_iter().flatten() {
        println!(
            "  VETO {} {} #{}: {} {}",
            v["split"].as_str().unwrap_or(""),
            v["scenario_id"].as_str().unwrap_or(""),
            v["rep"],
            v["check"].as_str().unwrap_or(""),
            v["detail"]
        );
    }
}

fn run_knowledge_cli(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("list") => run_knowledge_list(&args[1..]),
        Some("verify-pin") => run_knowledge_verify_pin(&args[1..]),
        Some("split-verify") => run_knowledge_split_verify(&args[1..]),
        Some("canary") => run_knowledge_canary(&args[1..]),
        Some("eval-offline") => run_knowledge_eval_offline(&args[1..]),
        Some(other) => bail!(
            "unknown `alex-bench knowledge` subcommand `{other}` (expected: list | split-verify | canary | verify-pin | eval-offline)"
        ),
    }
}

fn run_knowledge_list(args: &[String]) -> Result<()> {
    let mut as_json = false;
    for a in args {
        match a.as_str() {
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            other => bail!("unknown flag `{other}` for `knowledge list`"),
        }
    }
    if as_json {
        println!("{}", serde_json::to_string_pretty(&registry_inventory_json()?)?);
        return Ok(());
    }

    println!(
        "alex-bench knowledge ({}) · BOOT_SEED={} · HOLDOUT_SHARE={}",
        knowledge::SCORER_ID,
        BOOT_SEED,
        knowledge::HOLDOUT_SHARE
    );
    for pin in DATASET_PINS {
        let status = if pin.quarantined {
            "QUARANTINED (#262)"
        } else if pin.non_commercial {
            "INTERNAL ONLY (NC)"
        } else {
            "PUBLIC OK"
        };
        let baseline = match recorded_brain_baseline(pin.id) {
            Some(b) => format!(
                "R1 {:.2}/{:.2}/{:.2} · R2 {:.2}/{:.2}/{:.2} · R3 {:.2}/{:.2}/{:.2} (beat >{:.2}% full & >{:.2}% holdout)",
                b.repeats[0].dev.value_pct,
                b.repeats[0].holdout.value_pct,
                b.repeats[0].full.value_pct,
                b.repeats[1].dev.value_pct,
                b.repeats[1].holdout.value_pct,
                b.repeats[1].full.value_pct,
                b.repeats[2].dev.value_pct,
                b.repeats[2].holdout.value_pct,
                b.repeats[2].full.value_pct,
                b.honest_beat_bar.full_gt_pct,
                b.honest_beat_bar.holdout_gt_pct
            ),
            None => "none (unmeasured in Brain board)".to_string(),
        };
        println!(
            "  {:<14} epoch={} {:<18} file={} ({} B, pin={}..)\n    license: {} | scorer: {}\n    brain baseline: {}",
            pin.id.as_str(),
            pin.epoch,
            status,
            pin.file,
            pin.bytes,
            &pin.dataset_pin_sha256()?[..12],
            pin.license,
            pin.scorer,
            baseline
        );
    }
    println!(
        "pure-Rust zero-Postgres brain-* rlibs ({}): {}",
        knowledge::PURE_RUST_BRAIN_RLIBS.len(),
        knowledge::PURE_RUST_BRAIN_RLIBS
            .iter()
            .map(|c| c.name)
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

fn run_knowledge_verify_pin(args: &[String]) -> Result<()> {
    let mut dataset: Option<DatasetId> = None;
    let mut path: Option<PathBuf> = None;
    let mut allow_quarantined_internal = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .with_context(|| format!("{a} requires a value"))
        };
        match a {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--dataset" => dataset = Some(DatasetId::parse(&next(&mut i)?)?),
            "--dir" | "--path" => path = Some(PathBuf::from(next(&mut i)?)),
            "--allow-quarantined-internal" => allow_quarantined_internal = true,
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `knowledge verify-pin`"),
            _ => {
                if dataset.is_none() {
                    dataset = Some(DatasetId::parse(a)?);
                } else if path.is_none() {
                    path = Some(PathBuf::from(a));
                } else {
                    bail!("unexpected positional argument `{a}`");
                }
            }
        }
        i += 1;
    }

    let dataset = dataset.context(
        "usage: alex-bench knowledge verify-pin <DATASET> --dir <DIR> [--allow-quarantined-internal]",
    )?;
    let path = path.context("missing --dir <DIR> (or --path <FILE_OR_DIR>)")?;
    let report = verify_pin(dataset, &path, allow_quarantined_internal)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn run_knowledge_split_verify(args: &[String]) -> Result<()> {
    let mut dataset: Option<DatasetId> = None;
    let mut input: Option<PathBuf> = None;
    let mut seed: u64 = BOOT_SEED;
    let mut epoch_override: Option<u64> = None;
    let mut allow_quarantined_internal = false;
    let mut no_pin_check = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .with_context(|| format!("{a} requires a value"))
        };
        match a {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--dataset" => dataset = Some(DatasetId::parse(&next(&mut i)?)?),
            "--input" => input = Some(PathBuf::from(next(&mut i)?)),
            "--seed" => seed = next(&mut i)?.parse().context("--seed must be u64")?,
            "--epoch" => epoch_override = Some(next(&mut i)?.parse().context("--epoch must be u64")?),
            "--allow-quarantined-internal" => allow_quarantined_internal = true,
            "--no-pin-check" => no_pin_check = true,
            "--json" => as_json = true,
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `knowledge split-verify`"),
            _ => bail!("unexpected positional argument `{a}`"),
        }
        i += 1;
    }

    let dataset = dataset.context(
        "usage: alex-bench knowledge split-verify --dataset <DATASET> --input <FILE> [--seed N] [--epoch N]",
    )?;
    let input = input.context("missing --input <FILE>")?;
    let pin = dataset_pin(dataset);
    pin.ensure_usable(allow_quarantined_internal)?;
    let epoch = epoch_override.unwrap_or(pin.epoch);
    let raw = std::fs::read_to_string(&input)
        .with_context(|| format!("reading split input {}", input.display()))?;

    if dataset == DatasetId::LongMemEvalS {
        let items: Vec<LongMemEvalItem> = serde_json::from_str(&raw)
            .with_context(|| format!("parsing LongMemEval-S JSON array {}", input.display()))?;
        let report = build_longmemeval_splits(&items, seed, epoch, !no_pin_check)?;
        if as_json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "✓ split-verify {} (seed={}, epoch={}): dev={} holdout={} total={} components={} cluster_map_sha256={}",
                dataset.as_str(),
                report.seed,
                report.epoch,
                report.dev_count,
                report.holdout_count,
                report.total,
                report.component_count,
                report.cluster_map_sha256
            );
        }
        return Ok(());
    }

    let items: Vec<GenericSplitInputItem> = if raw.trim_start().starts_with('[') {
        serde_json::from_str(&raw)
            .with_context(|| format!("parsing JSON array {}", input.display()))?
    } else {
        raw.lines()
            .enumerate()
            .filter_map(|(ln, line)| {
                let t = line.trim();
                (!t.is_empty()).then(|| {
                    serde_json::from_str::<GenericSplitInputItem>(t)
                        .with_context(|| format!("{}:{} invalid JSONL record", input.display(), ln + 1))
                })
            })
            .collect::<Result<Vec<_>>>()?
    };

    let report =
        build_generic_dataset_splits(dataset, &items, seed, epoch, allow_quarantined_internal)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "✓ split-verify {} (seed={}, epoch={}): dev={} holdout={} total={} clusters={} cluster_map_sha256={}",
            dataset.as_str(),
            report.seed,
            report.epoch,
            report.dev_count,
            report.holdout_count,
            report.total,
            report.unique_clusters,
            report.cluster_map_sha256
        );
    }
    Ok(())
}

fn run_knowledge_canary(args: &[String]) -> Result<()> {
    let mut out_dir: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--out-dir" => {
                i += 1;
                out_dir = Some(PathBuf::from(
                    args.get(i).context("--out-dir requires a value")?,
                ));
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}` for `knowledge canary`"),
        }
        i += 1;
    }

    let report = run_canary_suite(out_dir.as_deref())?;
    if let Some(dir) = &out_dir {
        let path = write_receipt(dir, &report.canary_receipt)?;
        if !as_json {
            eprintln!("wrote validated canary receipt: {}", path.display());
        }
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "✓ Exp K0 Known-Bad Canaries PASSED (all 4)\n  1) empty-memory:    qa_em={:.1}% (<5%) · false_gap_passed={} (scored_run_allowed={})\n  2) always-guess:    fake_404_passed={} (rate={:.1}%) · false_gap_passed={} (scored_run_allowed={})\n  3) grounded-oracle: qa_em={:.1}% · fake_404_passed={} · false_gap_passed={} · write_seal={}\n  4) receipt-gate:    clean={} · locomo_refused={} · scifact_refused={} · leaks_refused={}",
            report.empty_memory.qa_em_pct,
            report.empty_memory.false_gap.contract_passed,
            report.empty_memory.false_gap.scored_run_allowed,
            report.always_guess.fake_404.passed,
            report.always_guess.fake_404.fake_404_rate * 100.0,
            report.always_guess.false_gap.contract_passed,
            report.always_guess.false_gap.scored_run_allowed,
            report.grounded_oracle.qa_em_pct,
            report.grounded_oracle.fake_404.passed,
            report.grounded_oracle.false_gap.contract_passed,
            report.write_seal_verified,
            report.receipt_gate.clean_receipt_passed,
            report.receipt_gate.locomo_public_board_refused,
            report.receipt_gate.scifact_public_board_refused,
            report.receipt_gate.holdout_leak_refused
                && report.receipt_gate.canary_string_leak_refused
                && report.receipt_gate.raw_prompt_leak_refused,
        );
    }
    Ok(())
}

fn run_knowledge_eval_offline(args: &[String]) -> Result<()> {
    let mut dataset: Option<DatasetId> = None;
    let mut predictions_path: Option<PathBuf> = None;
    let mut split_filter: Option<KnowledgeSplit> = None;
    let mut arm_mode: Option<ArmMode> = None;
    let mut candidate_model = DEFAULT_MODEL.to_string();
    let mut judge_model: Option<String> = None;
    let mut judge_prompt_id = OFFICIAL_LME_JUDGE_PROMPT_ID.to_string();
    let mut judge_actor_kind = "unpinned".to_string();
    let mut judge_operator = String::new();
    let mut judge_validation_sha256 = String::new();
    let mut self_judged = false;
    let mut memory_dir: Option<PathBuf> = None;
    let mut allow_quarantined_internal = false;
    let mut request_public_board = false;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .with_context(|| format!("{a} requires a value"))
        };
        match a {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--dataset" => dataset = Some(DatasetId::parse(&next(&mut i)?)?),
            "--predictions" => predictions_path = Some(PathBuf::from(next(&mut i)?)),
            "--split" => {
                split_filter = match next(&mut i)?.to_ascii_lowercase().as_str() {
                    "dev" => Some(KnowledgeSplit::Dev),
                    "holdout" => Some(KnowledgeSplit::Holdout),
                    "all" => None,
                    other => bail!("unknown split `{other}` (expected: dev | holdout | all)"),
                }
            }
            "--arm-mode" => {
                arm_mode = Some(match next(&mut i)?.to_ascii_lowercase().as_str() {
                    "qa" => ArmMode::Qa,
                    "retrieval" => ArmMode::Retrieval,
                    other => bail!("unknown --arm-mode `{other}` (expected: qa | retrieval)"),
                })
            }
            "-m" | "--model" | "--candidate-model" => candidate_model = next(&mut i)?,
            "--judge-model" => judge_model = Some(next(&mut i)?),
            "--judge-prompt-id" => judge_prompt_id = next(&mut i)?,
            "--judge-pin-actor" => judge_actor_kind = next(&mut i)?.to_ascii_lowercase(),
            "--judge-operator" => judge_operator = next(&mut i)?,
            "--judge-validation-sha256" => judge_validation_sha256 = next(&mut i)?,
            "--self-judged" => self_judged = true,
            "--memory-dir" => memory_dir = Some(PathBuf::from(next(&mut i)?)),
            "--allow-quarantined-internal" => allow_quarantined_internal = true,
            "--public-board" => request_public_board = true,
            "--out-dir" => out_dir = Some(PathBuf::from(next(&mut i)?)),
            other => bail!("unknown flag `{other}` for `knowledge eval-offline`"),
        }
        i += 1;
    }

    let dataset = dataset.context(
        "usage: alex-bench knowledge eval-offline --dataset <DATASET> --predictions <FILE.jsonl>",
    )?;
    let predictions_path = predictions_path.context("missing --predictions <FILE.jsonl>")?;
    let arm_mode = arm_mode.unwrap_or(match dataset {
        DatasetId::SciFact => ArmMode::Retrieval,
        _ => ArmMode::Qa,
    });

    let judge_pin = judge_model.map(|model| {
        let actor = match judge_actor_kind.as_str() {
            "board_official" | "board-official" | "official" => JudgePinActor::BoardOfficial,
            "human" => JudgePinActor::Human {
                operator: judge_operator.clone(),
                validation_receipt_sha256: judge_validation_sha256.clone(),
            },
            "agent" => JudgePinActor::Agent,
            _ => JudgePinActor::Unpinned,
        };
        JudgePin {
            model,
            prompt_id: judge_prompt_id.clone(),
            actor,
            self_judged,
        }
    });

    let receipt = run_offline_eval(&OfflineEvalOptions {
        dataset_id: dataset,
        predictions_path,
        split_filter,
        arm_mode,
        candidate_model,
        judge_pin,
        memory_dir,
        allow_quarantined_internal,
        request_public_board,
        out_dir,
    })?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}
