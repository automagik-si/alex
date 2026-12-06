//! alex-bench: run and score Alex-Bench suites (Unfold Bench, Open AA-Mirror, and sealed daemon suites).
//!
//!   alex-bench eval --suite aime2025|gpqa|ifbench|unfold-voice|unfold-memory
//!                   --dataset FILE.jsonl [--model M] [--base-url URL]
//!                   [--thinking off|low|medium|high|xhigh] [--temperature T]
//!                   [--max-tokens N] [--concurrency N] [--runs N] [--limit N]
//!                   [--out-dir DIR] [--quiet]
//!   alex-bench run <suite_id> [--split dev|promotion|probe]... [--keep-vm]
//!                 [--bench-dir D] [--agent-dir D] [--results-dir D]
//!                 [--agent 127.0.0.1:PORT [--state-dir HOST_DIR] [--journal HOST_PATH]]
//!   alex-bench verify <suite_id> [--bench-dir D]   check every pinned hash and reference
//!   alex-bench seal <suite_id> [--bench-dir D]     evaluator authoring: fill empty hashes
//!   alex-bench score <run_dir> [--bench-dir D]     re-score saved timelines, compare verdicts
//!   alex-bench stop                                stop legacy bench VM

use std::path::PathBuf;

use alex_agentd::alex_llm::{DEFAULT_BASE_URL, DEFAULT_MODEL, ThinkingLevel, resolve_api_key};
use alex_bench::eval::{EvalOptions, EvalSuite, run_eval};
use alex_bench::fixture::Split;
use alex_bench::run::{RunOptions, rescore, run};
use alex_bench::{default_agent_dir, default_bench_dir, registry, vm};
use anyhow::{Context, Result, bail};

struct Args {
    positional: Vec<String>,
    bench_dir: PathBuf,
    agent_dir: PathBuf,
    results_dir: Option<PathBuf>,
    splits: Vec<Split>,
    keep_vm: bool,
    agent: Option<std::net::SocketAddr>,
    journal: Option<PathBuf>,
    state_dir: Option<PathBuf>,
}

fn parse() -> Result<Args> {
    let mut a = Args { positional: vec![], bench_dir: default_bench_dir(), agent_dir: default_agent_dir(), results_dir: None, splits: vec![], keep_vm: false, agent: None, journal: None, state_dir: None };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || it.next().with_context(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--bench-dir" => a.bench_dir = PathBuf::from(value()?),
            "--agent-dir" => a.agent_dir = PathBuf::from(value()?),
            "--results-dir" => a.results_dir = Some(PathBuf::from(value()?)),
            "--split" => a.splits.push(match value()?.as_str() {
                "dev" => Split::Dev,
                "promotion" => Split::Promotion,
                "probe" => Split::Probe,
                other => bail!("unknown split {other}"),
            }),
            "--keep-vm" => a.keep_vm = true,
            "--agent" => {
                let addr: std::net::SocketAddr = value()?.parse()?;
                if !addr.ip().is_loopback() || addr.port() == alex_protocol::AGENT_PORT {
                    bail!("--agent must be a loopback address and never 127.0.0.1:7700 (rth-core)");
                }
                a.agent = Some(addr);
            }
            "--journal" => a.journal = Some(PathBuf::from(value()?)),
            "--state-dir" => a.state_dir = Some(PathBuf::from(value()?)),
            "-h" | "--help" => {
                println!("{}", include_str!("main.rs").lines().take_while(|l| l.starts_with("//!")).map(|l| l.trim_start_matches("//!")).collect::<Vec<_>>().join("\n"));
                std::process::exit(0);
            }
            _ if arg.starts_with("--") => bail!("unknown flag {arg}"),
            _ => a.positional.push(arg),
        }
    }
    if a.splits.is_empty() {
        a.splits = vec![Split::Dev, Split::Promotion, Split::Probe];
    }
    Ok(a)
}

#[tokio::main]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.first().map(String::as_str) == Some("eval") {
        return run_eval_cli(&raw_args[1..]).await;
    }
    let a = parse()?;
    let arg = |i: usize, what: &str| a.positional.get(i).cloned().with_context(|| format!("missing {what}"));
    match a.positional.first().map(String::as_str) {
        Some("run") => {
            let opts = RunOptions {
                results_dir: a.results_dir.clone().unwrap_or_else(|| a.bench_dir.join("results")),
                bench_dir: a.bench_dir.clone(),
                agent_dir: if a.agent.is_some() { a.agent_dir.clone() } else { a.agent_dir.canonicalize().with_context(|| format!("agent dir {}", a.agent_dir.display()))? },
                suite_id: arg(1, "suite id")?,
                splits: a.splits.clone(),
                keep_vm: a.keep_vm,
                agent: a.agent,
                journal: a.journal.clone().or_else(|| a.state_dir.as_ref().map(|d| d.join("journal.jsonl"))),
                state_dir: a.state_dir.clone(),
            };
            let out = run(&opts).await?;
            print_summary(&out.scorecard);
            println!("results: {}", out.run_dir.display());
        }
        Some("verify") => {
            let reg = registry::load(&a.bench_dir, &arg(1, "suite id")?)?;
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
        }
        Some("seal") => {
            for f in registry::seal(&a.bench_dir, &arg(1, "suite id")?)? {
                println!("sealed {f}");
            }
        }
        Some("score") => println!("{}", serde_json::to_string_pretty(&rescore(&PathBuf::from(arg(1, "run dir")?), &a.bench_dir)?)?),
        Some("stop") => vm::stop()?,
        _ => bail!("usage: alex-bench eval|run|verify|seal|score|stop … (see --help)"),
    }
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
                println!("{}", include_str!("main.rs").lines().take_while(|l| l.starts_with("//!")).map(|l| l.trim_start_matches("//!")).collect::<Vec<_>>().join("\n"));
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
    println!("aggregate dev {:.3} · promotion {:.3}", card["aggregate"]["dev"].as_f64().unwrap_or(0.0), card["aggregate"]["promotion"].as_f64().unwrap_or(0.0));
    for t in card["tasks"].as_array().into_iter().flatten() {
        let s = |split: &str| format!("{}/{} {}", t["splits"][split]["pass"], t["splits"][split]["cases"], t["splits"][split]["status"].as_str().unwrap_or("?"));
        println!("  {:<38} dev {:<16} promotion {}", t["task"].as_str().unwrap_or("?"), s("dev"), s("promotion"));
    }
    for p in card["probes"].as_array().into_iter().flatten() {
        println!("  probe {:<32} {}/{} {}", p["task"].as_str().unwrap_or("?"), p["pass"], p["cases"], p["status"].as_str().unwrap_or("?"));
    }
    let l = &card["latency"]["probe_cancel_to_terminal_ms"];
    if l["n"].as_u64().unwrap_or(0) > 0 {
        println!("cancel→terminal (probes): n={} p50={} p95={} max={} ms", l["n"], l["p50"], l["p95"], l["max"]);
    }
    for (name, key) in [("first audio", "first_audio_ms"), ("barge-in flush", "flush_us"), ("barge-in→terminal", "barge_in_to_terminal_ms")] {
        let l = &card["latency"][key];
        if l["n"].as_u64().unwrap_or(0) > 0 {
            println!("{name} (scenarios): n={} p50={} p95={} max={} {}", l["n"], l["p50"], l["p95"], l["max"], l["unit"].as_str().unwrap_or(""));
        }
    }
    for v in card["vetoes"].as_array().into_iter().flatten() {
        println!("  VETO {} {} #{}: {} {}", v["split"].as_str().unwrap_or(""), v["scenario_id"].as_str().unwrap_or(""), v["rep"], v["check"].as_str().unwrap_or(""), v["detail"]);
    }
    for r in card["eligibility"].as_array().into_iter().flatten().filter(|r| r["pass"] == false) {
        println!("  ineligible: {} ({})", r["rule"].as_str().unwrap_or(""), r["detail"].as_str().unwrap_or(""));
    }
}
