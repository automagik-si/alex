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

use std::path::PathBuf;

use alex_agentd::alex_llm::{DEFAULT_BASE_URL, DEFAULT_MODEL, ThinkingLevel, resolve_api_key};
use alex_bench::contract_run::{ContractRunOptions, rescore, run_live_contract};
use alex_bench::eval::{EvalOptions, EvalSuite, run_eval};
use alex_bench::fixture::Split;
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
                    "test_types": ["eval_http", "harbor_tb4", "voice_realtime", "realism_mark", "unfold_skills"],
                    "scorers": [
                        "alex-bench.eval-http",
                        alex_bench::scorer::SCORER_ID,
                        alex_bench::audio::SCORER_ID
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
        Some(other) => bail!(
            "unknown `alex-bench` subcommand `{other}` (expected: eval | voice-contract | verify | seal | score | verify-receipt)"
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
