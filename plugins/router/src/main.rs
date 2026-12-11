//! `alex-router`: Alex Router v1 CLI & OpenAI-compatible serving proxy (`0 B` Core bloat).
//!
//! Commands:
//!   alex-router --alex-manifest
//!   alex-router config-hash --config PATH [--json]
//!   alex-router preset --arm R0|R1|R2|R3|R4 --primary-url URL --primary-model MODEL [--heavy-url URL --heavy-model MODEL] [--format toml|json]
//!   alex-router classify --config PATH --prompt TEXT [--has-tools] [--json]
//!   alex-router spin-check --config PATH --file PATH [--json]
//!   alex-router serve --config PATH [--bind 127.0.0.1:8090] [--expected-config-sha256 sha256:...] [--receipt-log PATH] [--allow-request-verifier-cmd]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use alex_router::cascade::{AlexRouterRuntime, install_pq_provider};
use alex_router::classify::classify_request;
use alex_router::config::RouterConfig;
use alex_router::server::RouterHttpServer;
use alex_router::spin_loop::{SpinLoopDecision, SpinLoopDetector};
use anyhow::{Context, Result, bail};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    install_pq_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-router {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "router",
                    "binary": "alex-router",
                    "version": env!("CARGO_PKG_VERSION"),
                    "subcommands": ["router"],
                    "description": "Alex Router v1: prompt-tail effort routing (98%+ Radix KV), StemKey Spin-Loop early-exit, verifier cascade, and frozen SHA-256 config OpenAI-compat proxy"
                }))?
            );
            Ok(())
        }
        Some("config-hash") => run_config_hash(&args[1..]),
        Some("preset") => run_preset(&args[1..]),
        Some("classify") => run_classify(&args[1..]),
        Some("spin-check") => run_spin_check(&args[1..]),
        Some("serve") => run_serve(&args[1..]).await,
        Some(other) => bail!(
            "unknown `alex-router` subcommand `{other}` (expected: config-hash | preset | classify | spin-check | serve)"
        ),
    }
}

fn print_help() {
    println!(
        "alex-router {} — Alex Router v1 (Prompt-Tail Effort + StemKey Spin-Loop + Verifier Cascade)\n\n\
         USAGE:\n  \
           alex-router config-hash --config PATH [--json]\n  \
           alex-router preset --arm R0|R1|R2|R3|R4 --primary-url URL --primary-model MODEL [--heavy-url URL --heavy-model MODEL] [--format toml|json]\n  \
           alex-router classify --config PATH --prompt TEXT [--has-tools] [--json]\n  \
           alex-router spin-check --config PATH --file PATH [--json]\n  \
           alex-router serve --config PATH [--bind 127.0.0.1:8090] [--expected-config-sha256 sha256:...] [--receipt-log PATH] [--allow-request-verifier-cmd]",
        env!("CARGO_PKG_VERSION")
    );
}

fn run_config_hash(args: &[String]) -> Result<()> {
    let mut config_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                config_path = Some(PathBuf::from(args.get(i).context("--config requires PATH")?));
            }
            "--json" => json_out = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }
    let cfg = RouterConfig::load(&config_path.context("config-hash requires --config PATH")?)?;
    let digest = cfg.canonical_sha256()?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": cfg.schema_version,
                "arm_id": cfg.arm_id,
                "config_sha256": digest,
            }))?
        );
    } else {
        println!("{digest}");
    }
    Ok(())
}

fn run_preset(args: &[String]) -> Result<()> {
    let mut arm: Option<String> = None;
    let mut primary_url: Option<String> = None;
    let mut primary_model: Option<String> = None;
    let mut heavy_url: Option<String> = None;
    let mut heavy_model: Option<String> = None;
    let mut format = "toml".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--arm" => {
                i += 1;
                arm = Some(args.get(i).context("--arm requires R0..R4")?.clone());
            }
            "--primary-url" => {
                i += 1;
                primary_url = Some(args.get(i).context("--primary-url requires URL")?.clone());
            }
            "--primary-model" => {
                i += 1;
                primary_model = Some(args.get(i).context("--primary-model requires MODEL")?.clone());
            }
            "--heavy-url" => {
                i += 1;
                heavy_url = Some(args.get(i).context("--heavy-url requires URL")?.clone());
            }
            "--heavy-model" => {
                i += 1;
                heavy_model = Some(args.get(i).context("--heavy-model requires MODEL")?.clone());
            }
            "--format" => {
                i += 1;
                format = args.get(i).context("--format requires toml|json")?.clone();
            }
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }
    let cfg = RouterConfig::preset(
        &arm.context("preset requires --arm")?,
        primary_url.context("preset requires --primary-url")?,
        primary_model.context("preset requires --primary-model")?,
        heavy_url,
        heavy_model,
    )?;
    match format.as_str() {
        "toml" => println!("{}", toml::to_string_pretty(&cfg)?),
        "json" => println!("{}", serde_json::to_string_pretty(&cfg)?),
        other => bail!("unsupported --format `{other}` (expected toml|json)"),
    }
    Ok(())
}

fn run_classify(args: &[String]) -> Result<()> {
    let mut config_path: Option<PathBuf> = None;
    let mut prompt: Option<String> = None;
    let mut has_tools = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                config_path = Some(PathBuf::from(args.get(i).context("--config requires PATH")?));
            }
            "--prompt" => {
                i += 1;
                prompt = Some(args.get(i).context("--prompt requires TEXT")?.clone());
            }
            "--has-tools" => has_tools = true,
            "--json" => {}
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }
    let cfg = RouterConfig::load(&config_path.context("classify requires --config PATH")?)?;
    let mut req = json!({
        "messages": [{ "role": "user", "content": prompt.context("classify requires --prompt TEXT")? }]
    });
    if has_tools {
        req["tools"] = json!([{ "type": "function", "function": { "name": "example_tool" } }]);
    }
    let decision = classify_request(&req, None, None, None, &cfg.effort_router);
    println!("{}", serde_json::to_string_pretty(&decision)?);
    Ok(())
}

fn run_spin_check(args: &[String]) -> Result<()> {
    let mut config_path: Option<PathBuf> = None;
    let mut file_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                config_path = Some(PathBuf::from(args.get(i).context("--config requires PATH")?));
            }
            "--file" => {
                i += 1;
                file_path = Some(PathBuf::from(args.get(i).context("--file requires PATH")?));
            }
            "--json" => {}
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }
    let cfg = RouterConfig::load(&config_path.context("spin-check requires --config PATH")?)?;
    let text = fs::read_to_string(&file_path.context("spin-check requires --file PATH")?)?;
    let mut det = SpinLoopDetector::new(cfg.spin_loop);
    let decision = if text.contains("<think>") {
        det.push_content_delta(&text)
    } else {
        det.push_reasoning_delta(&text)
    };
    let aborted = matches!(decision, SpinLoopDecision::Abort { .. });
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "aborted": aborted,
            "max_cosine": det.max_cosine_seen(),
            "windows_seen": det.windows_seen(),
            "think_chars": det.total_think_chars(),
        }))?
    );
    Ok(())
}

async fn run_serve(args: &[String]) -> Result<()> {
    let mut config_path: Option<PathBuf> = None;
    let mut bind_addr = "127.0.0.1:8090".to_string();
    let mut expected_sha: Option<String> = None;
    let mut receipt_log: Option<PathBuf> = None;
    let mut allow_request_verifier_cmd = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                config_path = Some(PathBuf::from(args.get(i).context("--config requires PATH")?));
            }
            "--bind" => {
                i += 1;
                bind_addr = args.get(i).context("--bind requires HOST:PORT")?.clone();
            }
            "--expected-config-sha256" => {
                i += 1;
                expected_sha = Some(
                    args.get(i)
                        .context("--expected-config-sha256 requires sha256:<hex>")?
                        .clone(),
                );
            }
            "--receipt-log" => {
                i += 1;
                receipt_log = Some(PathBuf::from(
                    args.get(i).context("--receipt-log requires PATH")?,
                ));
            }
            "--allow-request-verifier-cmd" => allow_request_verifier_cmd = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let cfg = RouterConfig::load(&config_path.context("serve requires --config PATH")?)?;
    let runtime = Arc::new(AlexRouterRuntime::new(
        cfg,
        expected_sha.as_deref(),
        receipt_log,
        allow_request_verifier_cmd,
    )?);
    let server = RouterHttpServer::bind(&bind_addr, Arc::clone(&runtime)).await?;
    eprintln!(
        "alex-router listening on {} (arm={}, config_sha256={}, primary_model={}, k={}, eq4={}, mtp={}, effort_router={}, spin_loop={}, cascade={})",
        server.local_addr(),
        runtime.config.arm_id,
        runtime.config_sha256,
        runtime.config.primary_engine.model,
        runtime.config.primary_engine.k,
        runtime.config.primary_engine.eq4_token_alpha,
        runtime.config.primary_engine.mtp_spec_decode,
        runtime.config.effort_router.enabled,
        runtime.config.spin_loop.enabled,
        runtime.config.cascade.enabled,
    );
    server.serve().await
}
