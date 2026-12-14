//! `alex-simworld`: Optional RFC 0004 Alex plugin — pluggable 5-method JSON-RPC
//! `WorldProvider` Gym, offline shadow-replay harness, and Day-1 manual operator Living Box
//! Evolution v1 CLI (`0 B` Core bloat).

mod actor;
mod city_server;
mod config;
mod engine;
mod oracles;
mod population;
mod replay;
mod sim_api;
mod sim_api_schema;
mod sim_api_server;
mod sim_api_telescope;
mod util;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use alex_protocol::evolution::PromotedBy;
use alex_protocol::simworld::{SIMWORLD_RPC_VERSION, WorldRpcRequest, WorldRpcResponse};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::config::{
    HoldoutLockfile, ResolvedSimWorld, default_global_alex_dir, verify_holdout_lock,
    write_holdout_lock,
};
use crate::engine::SimWorldEngine;
use crate::replay::{
    AgentDriver, AgentScriptFile, InitGenArgs, ShadowReplayReport, evolution_init_gen,
    evolution_promote, evolution_verify_state_dir, export_verified_trajectories, run_shadow_replay,
};
use crate::util::write_file_atomic;

#[tokio::main]
async fn main() -> Result<()> {
    crate::actor::install_pq_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-simworld {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            let manifest = json!({
                "name": "simworld",
                "binary": "alex-simworld",
                "version": env!("CARGO_PKG_VERSION"),
                "description": "Pluggable 5-method JSON-RPC WorldProvider Gym, offline shadow-replay harness & Evolution v1 operator CLI (RFC 0004)",
                "subcommands": ["simworld"],
                "rpc_protocol_version": SIMWORLD_RPC_VERSION,
                "world_methods": [
                    "world.reset",
                    "world.step",
                    "world.checkpoint",
                    "world.restore",
                    "world.score",
                    "world.health"
                ],
                "backends": ["hybrid", "external_rpc"],
                "simulated_apis": true,
                "synthetic_population": true,
                "evolution_schemas": [
                    alex_protocol::evolution::HEALTHZ_SCHEMA_V1,
                    alex_protocol::evolution::EVOLUTION_ACTIVE_SCHEMA_V1,
                    alex_protocol::evolution::EVOLUTION_GEN_SCHEMA_V1,
                    alex_protocol::evolution::EVOLUTION_TRANSITION_SCHEMA_V1,
                    alex_protocol::evolution::DOCTOR_BUNDLE_SCHEMA_V1
                ]
            });
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(())
        }
        Some("validate") => run_validate(&args[1..]),
        Some("serve-rpc") => run_serve_rpc(&args[1..]).await,
        Some("serve-api") => run_serve_api(&args[1..]).await,
        Some("sim-api") => run_sim_api_cmd(&args[1..]),
        Some("population") => run_population_cmd(&args[1..]),
        Some("city-serve") => run_city_serve(&args[1..]).await,
        Some("campaign") => replay::campaign::run(&args[1..]).await,
        Some("replay") => run_replay_cmd(&args[1..]).await,
        Some("export-trajectories") => run_export_cmd(&args[1..]),
        Some("holdout") => run_holdout_cmd(&args[1..]),
        Some("evolution") => run_evolution_cmd(&args[1..]),
        Some(other) => bail!("unknown alex-simworld subcommand `{other}` (run `alex-simworld --help`)"),
    }
}

fn print_help() {
    println!(
        "alex-simworld {} — Pluggable WorldProvider Gym & Living Box Evolution v1 CLI (RFC 0004)\n\n\
         USAGE:\n  \
           alex-simworld validate [--dir PATH] [--json]\n  \
           alex-simworld serve-rpc [--dir PATH]\n  \
           alex-simworld serve-api --bundle FILE [--bind 127.0.0.1:8095] [--allow-non-loopback]\n                          \
                                   [--control-bind 127.0.0.1:PORT] [--operator-token-env VAR | --operator-token-file FILE]\n                          \
                                   [--expected-bundle-sha256 sha256:...] [--holdout-lock FILE]\n                          \
                                   [--router-url URL] [--model MODEL] [--effort off|low|high|xhigh|adaptive]\n                          \
                                   [--temperature 0.0] [--telescope-mode d0|t0|t1_static|telescope_sk256deep]\n                          \
                                   [--telescope-k 3] [--telescope-weights FILE] [--trace-log FILE]\n                          \
                                   [--replay-api-cache FILE] [--no-json-schema-grammar]\n  \
           alex-simworld sim-api hash --bundle FILE [--holdout-lock FILE] [--json]\n  \
           alex-simworld sim-api verify-bundle --bundle FILE [--holdout-lock FILE] [--expected-bundle-sha256 sha256:...] [--json]\n  \
           alex-simworld population generate --dist FILE --out DIR [--size 2000] [--seed 42] [--train-pct 70] [--eval-pct 20] [--deny-hashes FILE] [--json]\n  \
           alex-simworld population verify --dir DIR [--expected-sha256 sha256:...] [--json]\n  \
           alex-simworld city-serve --dir DIR [--history FILE] [--bind 127.0.0.1:8096] [--allow-non-loopback]\n  \
           alex-simworld campaign --dir PATH --plan FILE (--cards-only | --state-dir DIR --alex-serve FILE [--jobs N] [--baseline ID])\n  \
           alex-simworld replay [--dir PATH] [--suite DIR] (--agent-script FILE | --agent-cmd CMD)\n                       \
                                [--baseline-script FILE | --baseline-cmd CMD] [--backend-key FILE] [--seed N] [--out FILE]\n  \
           alex-simworld export-trajectories --report FILE --out FILE [--dpo-out FILE] [--holdout-lock FILE]\n  \
           alex-simworld holdout lock --suite DIR --out FILE\n  \
           alex-simworld holdout verify --suite DIR --lock FILE\n  \
           alex-simworld evolution init-gen --state-dir DIR --gen-id gen-NNNN --repo-commit SHA --alex-bin FILE\n                                   \
                                            [--parent-gen gen-NNNN] [--dataguard-bin FILE] [--workflow-bin FILE]\n                                   \
                                            [--simworld-bin FILE] [--expert-cartridge FILE] [--ple-ngram-patch FILE]\n                                   \
                                            [--system1 ALIAS=PATH_OR_SHA ...] --replay-report FILE --backend-key FILE\n                                   \
                                            [--business-metrics FILE]\n  \
           alex-simworld evolution promote --state-dir DIR --to-gen gen-NNNN [--by operator|tier0_auto|tier1_approved]\n                                  \
                                           [--canary-pct 100] [--lease-ttl-s 300] [--bench-receipt sha256:...]\n                                  \
                                           [--require-business-ratchet]\n  \
           alex-simworld evolution verify --state-dir DIR",
        env!("CARGO_PKG_VERSION")
    );
}

fn load_ws(dir_opt: Option<&Path>) -> Result<ResolvedSimWorld> {
    let root = match dir_opt {
        Some(d) => d.to_path_buf(),
        None => std::env::current_dir().context("failed determining cwd")?,
    };
    ResolvedSimWorld::load(&root, default_global_alex_dir().as_deref())
}

fn run_validate(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?,
                ));
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let ws = load_ws(dir.as_deref())?;
    let lock_path = crate::config::resolve_rel(&ws.project_root, &ws.config.holdout_lock);
    let scenarios_dir = crate::config::resolve_rel(&ws.project_root, &ws.config.scenarios_dir);
    let holdout_verified = if lock_path.is_file() && scenarios_dir.is_dir() {
        verify_holdout_lock(&scenarios_dir, &lock_path)?;
        true
    } else {
        false
    };

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "valid": true,
                "enabled": ws.config.enabled,
                "backend": ws.config.backend,
                "scenarios": ws.scenarios.len(),
                "locked_holdouts": ws.locked_holdout_count(),
                "holdout_lock_verified": holdout_verified,
                "actors": ws.config.actors.iter().map(|a| &a.name).collect::<Vec<_>>(),
            }))?
        );
    } else {
        println!(
            "OK: backend={} scenarios={} locked_holdouts={} holdout_lock_verified={} actors={}",
            ws.config.backend,
            ws.scenarios.len(),
            ws.locked_holdout_count(),
            holdout_verified,
            ws.config.actors.len(),
        );
    }
    Ok(())
}

async fn run_serve_rpc(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut suite: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?,
                ));
            }
            "--suite" => {
                i += 1;
                suite = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--suite needs a path"))?,
                ));
            }
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let mut ws = load_ws(dir.as_deref())?;
    if let Some(sdir) = suite {
        ws.scenarios = crate::config::load_scenarios_from_dir(&sdir)?;
    }
    let mut engine = SimWorldEngine::new(ws)?;

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<WorldRpcRequest>(trimmed) {
            Ok(req) => engine.handle(req).await,
            Err(e) => WorldRpcResponse::Error {
                message: format!("invalid JSON-RPC request: {e}"),
            },
        };
        let mut wire = serde_json::to_string(&resp)?;
        wire.push('\n');
        stdout.write_all(wire.as_bytes()).await?;
        stdout.flush().await?;
    }
    Ok(())
}

fn read_backend_key(path: &str) -> Result<[u8; 32]> {
    let raw = fs::read_to_string(path).context("reading backend public key")?;
    let mut key = [0; 32];
    hex::decode_to_slice(raw.trim(), &mut key)
        .context("expected 32-byte hex Ed25519 public key")?;
    Ok(key)
}

async fn run_replay_cmd(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut suite: Option<PathBuf> = None;
    let mut agent_script: Option<PathBuf> = None;
    let mut agent_cmd: Option<String> = None;
    let mut baseline_script: Option<PathBuf> = None;
    let mut baseline_cmd: Option<String> = None;
    let mut backend_key = None;
    let mut seed: u64 = 1;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?));
            }
            "--suite" => {
                i += 1;
                suite = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--suite needs a path"))?));
            }
            "--backend-key" => {
                i += 1;
                backend_key = Some(read_backend_key(
                    args.get(i).context("--backend-key needs a file")?,
                )?);
            }
            "--agent-script" => {
                i += 1;
                agent_script = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--agent-script needs a path"))?,
                ));
            }
            "--agent-cmd" => {
                i += 1;
                agent_cmd = Some(args.get(i).ok_or_else(|| anyhow!("--agent-cmd needs a command"))?.clone());
            }
            "--baseline-script" => {
                i += 1;
                baseline_script = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--baseline-script needs a path"))?,
                ));
            }
            "--baseline-cmd" => {
                i += 1;
                baseline_cmd = Some(
                    args.get(i).ok_or_else(|| anyhow!("--baseline-cmd needs a command"))?.clone(),
                );
            }
            "--seed" => {
                i += 1;
                seed = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--seed needs a number"))?
                    .parse()
                    .context("invalid --seed u64")?;
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--out needs a path"))?));
            }
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let candidate = match (agent_script, agent_cmd) {
        (Some(p), None) => {
            let raw = fs::read_to_string(&p)
                .with_context(|| format!("failed reading --agent-script `{}`", p.display()))?;
            AgentDriver::Script(serde_json::from_str::<AgentScriptFile>(&raw)?)
        }
        (None, Some(c)) => AgentDriver::Command(c),
        _ => bail!("specify exactly one of --agent-script or --agent-cmd"),
    };

    let baseline = match (baseline_script, baseline_cmd) {
        (Some(p), None) => {
            let raw = fs::read_to_string(&p)
                .with_context(|| format!("failed reading --baseline-script `{}`", p.display()))?;
            Some(AgentDriver::Script(serde_json::from_str::<AgentScriptFile>(&raw)?))
        }
        (None, Some(c)) => Some(AgentDriver::Command(c)),
        (None, None) => None,
        (Some(_), Some(_)) => bail!("specify at most one of --baseline-script or --baseline-cmd"),
    };

    let ws = load_ws(dir.as_deref())?;
    let report = run_shadow_replay(
        ws,
        suite.as_deref(),
        seed,
        &candidate,
        baseline.as_ref(),
        backend_key.as_ref(),
    )
    .await?;

    let mut pretty = serde_json::to_vec_pretty(&report)?;
    pretty.push(b'\n');
    if let Some(p) = out_path {
        write_file_atomic(&p, &pretty)?;
    }
    println!("{}", serde_json::to_string_pretty(&report.shadow_proof)?);
    Ok(())
}

fn run_export_cmd(args: &[String]) -> Result<()> {
    let mut report_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut dpo_out: Option<PathBuf> = None;
    let mut lock_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--report" => {
                i += 1;
                report_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--report needs a path"))?,
                ));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--out needs a path"))?,
                ));
            }
            "--dpo-out" => {
                i += 1;
                dpo_out = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--dpo-out needs a path"))?,
                ));
            }
            "--holdout-lock" => {
                i += 1;
                lock_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--holdout-lock needs a path"))?,
                ));
            }
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let report_path = report_path.ok_or_else(|| anyhow!("--report is required"))?;
    let out_path = out_path.ok_or_else(|| anyhow!("--out is required"))?;
    let report: ShadowReplayReport = serde_json::from_str(&fs::read_to_string(&report_path)?)?;
    let lock = match lock_path {
        Some(p) => Some(serde_json::from_str::<HoldoutLockfile>(&fs::read_to_string(&p)?)?),
        None => None,
    };
    let summary = export_verified_trajectories(&report, lock.as_ref(), &out_path, dpo_out.as_deref())?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn run_holdout_cmd(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("lock") => {
            let mut suite: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--suite" => {
                        i += 1;
                        suite = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--suite needs a path"))?));
                    }
                    "--out" => {
                        i += 1;
                        out = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--out needs a path"))?));
                    }
                    other => bail!("unknown flag `{other}`"),
                }
                i += 1;
            }
            let lock = write_holdout_lock(
                suite.as_deref().ok_or_else(|| anyhow!("--suite is required"))?,
                out.as_deref().ok_or_else(|| anyhow!("--out is required"))?,
            )?;
            println!("{}", serde_json::to_string_pretty(&lock)?);
            Ok(())
        }
        Some("verify") => {
            let mut suite: Option<PathBuf> = None;
            let mut lock: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--suite" => {
                        i += 1;
                        suite = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--suite needs a path"))?));
                    }
                    "--lock" => {
                        i += 1;
                        lock = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--lock needs a path"))?));
                    }
                    other => bail!("unknown flag `{other}`"),
                }
                i += 1;
            }
            let count = verify_holdout_lock(
                suite.as_deref().ok_or_else(|| anyhow!("--suite is required"))?,
                lock.as_deref().ok_or_else(|| anyhow!("--lock is required"))?,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"valid": true, "verified_holdouts": count}))?
            );
            Ok(())
        }
        other => bail!("unknown holdout subcommand `{:?}` (expected `lock` or `verify`)", other),
    }
}

fn run_evolution_cmd(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("init-gen") => {
            let mut state_dir: Option<PathBuf> = None;
            let mut gen_id: Option<String> = None;
            let mut parent_gen: Option<String> = None;
            let mut repo_commit: Option<String> = None;
            let mut alex_bin: Option<PathBuf> = None;
            let mut dataguard_bin: Option<PathBuf> = None;
            let mut workflow_bin: Option<PathBuf> = None;
            let mut simworld_bin: Option<PathBuf> = None;
            let mut expert_cartridge: Option<PathBuf> = None;
            let mut ple_ngram_patch: Option<PathBuf> = None;
            let mut system1_models = BTreeMap::new();
            let mut replay_report: Option<PathBuf> = None;
            let mut backend_key = None;
            let mut business_metrics: Option<PathBuf> = None;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--state-dir" => {
                        i += 1;
                        state_dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--state-dir needs a path"))?));
                    }
                    "--gen-id" => {
                        i += 1;
                        gen_id = Some(args.get(i).ok_or_else(|| anyhow!("--gen-id needs a value"))?.clone());
                    }
                    "--parent-gen" => {
                        i += 1;
                        parent_gen = Some(args.get(i).ok_or_else(|| anyhow!("--parent-gen needs a value"))?.clone());
                    }
                    "--repo-commit" => {
                        i += 1;
                        repo_commit = Some(args.get(i).ok_or_else(|| anyhow!("--repo-commit needs a value"))?.clone());
                    }
                    "--alex-bin" => {
                        i += 1;
                        alex_bin = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--alex-bin needs a path"))?));
                    }
                    "--dataguard-bin" => {
                        i += 1;
                        dataguard_bin = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--dataguard-bin needs a path"))?));
                    }
                    "--workflow-bin" => {
                        i += 1;
                        workflow_bin = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--workflow-bin needs a path"))?));
                    }
                    "--simworld-bin" => {
                        i += 1;
                        simworld_bin = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--simworld-bin needs a path"))?));
                    }
                    "--expert-cartridge" => {
                        i += 1;
                        expert_cartridge = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--expert-cartridge needs a path"))?));
                    }
                    "--ple-ngram-patch" => {
                        i += 1;
                        ple_ngram_patch = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--ple-ngram-patch needs a path"))?));
                    }
                    "--system1" => {
                        i += 1;
                        let kv = args.get(i).ok_or_else(|| anyhow!("--system1 needs ALIAS=PATH_OR_SHA"))?;
                        let (k, v) = kv
                            .split_once('=')
                            .ok_or_else(|| anyhow!("--system1 `{kv}` must be ALIAS=PATH_OR_SHA"))?;
                        system1_models.insert(k.to_string(), v.to_string());
                    }
                    "--backend-key" => {
                        i += 1;
                        backend_key = Some(read_backend_key(
                            args.get(i).context("--backend-key needs a file")?,
                        )?);
                    }
                    "--replay-report" => {
                        i += 1;
                        replay_report = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--replay-report needs a path"))?));
                    }
                    "--business-metrics" => {
                        i += 1;
                        business_metrics = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--business-metrics needs a path"))?));
                    }
                    other => bail!("unknown flag `{other}`"),
                }
                i += 1;
            }

            let (path, gen_sha256) = evolution_init_gen(InitGenArgs {
                state_dir: state_dir.as_deref().ok_or_else(|| anyhow!("--state-dir is required"))?,
                gen_id: gen_id.as_deref().ok_or_else(|| anyhow!("--gen-id is required"))?,
                parent_gen_id: parent_gen.as_deref(),
                repo_commit: repo_commit.as_deref().ok_or_else(|| anyhow!("--repo-commit is required"))?,
                alex_bin: alex_bin.as_deref().ok_or_else(|| anyhow!("--alex-bin is required"))?,
                dataguard_bin: dataguard_bin.as_deref(),
                workflow_bin: workflow_bin.as_deref(),
                simworld_bin: simworld_bin.as_deref(),
                expert_cartridge: expert_cartridge.as_deref(),
                ple_ngram_patch: ple_ngram_patch.as_deref(),
                system1_models: &system1_models,
                replay_report: replay_report
                    .as_deref()
                    .context("--replay-report is required")?,
                backend_key: backend_key.as_ref().context("--backend-key is required")?,
                business_metrics: business_metrics.as_deref(),
            })?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "path": path,
                    "gen_sha256": gen_sha256,
                }))?
            );
            Ok(())
        }
        Some("promote") => {
            let mut state_dir: Option<PathBuf> = None;
            let mut to_gen: Option<String> = None;
            let mut promoted_by = PromotedBy::Operator;
            let mut canary_pct: u8 = 100;
            let mut lease_ttl_s: u64 = 300;
            let mut bench_receipt: Option<String> = None;
            let mut require_business_ratchet = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--state-dir" => {
                        i += 1;
                        state_dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--state-dir needs a path"))?));
                    }
                    "--to-gen" => {
                        i += 1;
                        to_gen = Some(args.get(i).ok_or_else(|| anyhow!("--to-gen needs a value"))?.clone());
                    }
                    "--by" => {
                        i += 1;
                        promoted_by = match args.get(i).map(String::as_str) {
                            Some("operator") => PromotedBy::Operator,
                            Some("tier0_auto") => PromotedBy::Tier0Auto,
                            Some("tier1_approved") => PromotedBy::Tier1Approved,
                            other => bail!("invalid --by `{:?}` (expected operator|tier0_auto|tier1_approved)", other),
                        };
                    }
                    "--canary-pct" => {
                        i += 1;
                        canary_pct = args
                            .get(i)
                            .ok_or_else(|| anyhow!("--canary-pct needs 0..=100"))?
                            .parse()?;
                    }
                    "--lease-ttl-s" => {
                        i += 1;
                        lease_ttl_s = args
                            .get(i)
                            .ok_or_else(|| anyhow!("--lease-ttl-s needs seconds"))?
                            .parse()?;
                    }
                    "--bench-receipt" => {
                        i += 1;
                        bench_receipt = Some(
                            args.get(i).ok_or_else(|| anyhow!("--bench-receipt needs sha256:..."))?.clone(),
                        );
                    }
                    "--require-business-ratchet" => {
                        require_business_ratchet = true;
                    }
                    other => bail!("unknown flag `{other}`"),
                }
                i += 1;
            }

            let (active, transition) = evolution_promote(
                state_dir.as_deref().ok_or_else(|| anyhow!("--state-dir is required"))?,
                to_gen.as_deref().ok_or_else(|| anyhow!("--to-gen is required"))?,
                promoted_by,
                canary_pct,
                lease_ttl_s,
                bench_receipt,
                require_business_ratchet,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "active": active,
                    "transition": transition,
                }))?
            );
            Ok(())
        }
        Some("verify") => {
            let mut state_dir: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--state-dir" => {
                        i += 1;
                        state_dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--state-dir needs a path"))?));
                    }
                    other => bail!("unknown flag `{other}`"),
                }
                i += 1;
            }
            let summary = evolution_verify_state_dir(
                state_dir.as_deref().ok_or_else(|| anyhow!("--state-dir is required"))?,
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        other => bail!("unknown evolution subcommand `{:?}` (expected init-gen|promote|verify)", other),
    }
}

fn load_holdout_ids_from_lock(path: Option<&Path>) -> Result<std::collections::BTreeSet<String>> {
    let Some(p) = path else {
        return Ok(std::collections::BTreeSet::new());
    };
    let raw = fs::read_to_string(p)
        .with_context(|| format!("reading holdout lock {}", p.display()))?;
    let lock: HoldoutLockfile = serde_json::from_str(&raw)
        .with_context(|| format!("parsing holdout lock {}", p.display()))?;
    Ok(lock.locked_scenarios.keys().cloned().collect())
}

async fn run_serve_api(args: &[String]) -> Result<()> {
    let mut cfg = crate::sim_api::SimulatedApiConfig {
        enabled: true,
        mode: crate::sim_api::SimulatedApiMode::ServerOnly,
        ..Default::default()
    };
    let mut bind_addr = "127.0.0.1:8095".to_string();
    let mut allow_non_loopback = false;
    let mut control_bind_addr: Option<String> = None;
    let mut operator_token_env: Option<String> = None;
    let mut operator_token_file: Option<PathBuf> = None;
    let mut holdout_lock: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                i += 1;
                cfg.bundle_path = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--bundle needs a path"))?
                        .clone(),
                );
            }
            "--bind" => {
                i += 1;
                bind_addr = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--bind needs host:port"))?
                    .clone();
            }
            "--allow-non-loopback" => allow_non_loopback = true,
            "--control-bind" => {
                i += 1;
                control_bind_addr = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--control-bind needs 127.0.0.1:port"))?
                        .clone(),
                );
            }
            "--operator-token-env" => {
                i += 1;
                operator_token_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--operator-token-env needs an env var name"))?
                        .clone(),
                );
            }
            "--operator-token-file" => {
                i += 1;
                operator_token_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--operator-token-file needs a path"))?,
                ));
            }
            "--expected-bundle-sha256" => {
                i += 1;
                cfg.expected_bundle_sha256 = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--expected-bundle-sha256 needs sha256:..."))?
                        .clone(),
                );
            }
            "--holdout-lock" => {
                i += 1;
                holdout_lock = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--holdout-lock needs a path"))?,
                ));
            }
            "--router-url" => {
                i += 1;
                cfg.router_base_url = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--router-url needs a URL"))?
                        .clone(),
                );
            }
            "--model" => {
                i += 1;
                cfg.model = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--model needs a model ID"))?
                        .clone(),
                );
            }
            "--api-key-env" => {
                i += 1;
                cfg.api_key_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--api-key-env needs an env var name"))?
                        .clone(),
                );
            }
            "--api-key-file" => {
                i += 1;
                cfg.api_key_file = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--api-key-file needs a path"))?
                        .clone(),
                );
            }
            "--effort" => {
                i += 1;
                cfg.effort = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--effort needs off|low|high|xhigh|adaptive"))?
                    .clone();
            }
            "--temperature" => {
                i += 1;
                cfg.temperature = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--temperature needs a float"))?
                    .parse::<f64>()
                    .context("parsing --temperature")?;
            }
            "--telescope-mode" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--telescope-mode needs a value"))?;
                cfg.telescope_mode = crate::sim_api_telescope::TelescopeMode::parse_cli(s)?;
            }
            "--telescope-k" => {
                i += 1;
                cfg.telescope_k = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--telescope-k needs an integer"))?
                    .parse::<usize>()
                    .context("parsing --telescope-k")?;
            }
            "--telescope-weights" => {
                i += 1;
                cfg.telescope_weights_path = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--telescope-weights needs a path"))?
                        .clone(),
                );
            }
            "--trace-log" => {
                i += 1;
                cfg.trace_log_path = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--trace-log needs a path"))?
                        .clone(),
                );
            }
            "--replay-api-cache" => {
                i += 1;
                cfg.replay_cache_path = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--replay-api-cache needs a path"))?
                        .clone(),
                );
            }
            "--no-json-schema-grammar" => cfg.use_json_schema_grammar = false,
            other => bail!("unknown serve-api flag `{other}`"),
        }
        i += 1;
    }

    if operator_token_env.is_some() && operator_token_file.is_some() {
        bail!("specify at most one of --operator-token-env or --operator-token-file");
    }
    let operator_token = if let Some(path) = operator_token_file {
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("reading --operator-token-file {}", path.display()))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            bail!("--operator-token-file {} is empty", path.display());
        }
        Some(trimmed)
    } else if let Some(var) = operator_token_env {
        let raw = std::env::var(&var)
            .with_context(|| format!("reading --operator-token-env `{var}`"))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            bail!("--operator-token-env `{var}` is empty");
        }
        Some(trimmed)
    } else {
        None
    };

    let cwd = std::env::current_dir().context("failed determining cwd")?;
    let holdout_ids = load_holdout_ids_from_lock(holdout_lock.as_deref())?;
    let runtime = std::sync::Arc::new(crate::sim_api::SimulatedApiRuntime::new(
        cfg,
        &cwd,
        &holdout_ids,
    )?);
    let server = crate::sim_api_server::SimApiHttpServer::bind_with_options(
        &bind_addr,
        crate::sim_api_server::SimApiServerOptions {
            allow_non_loopback,
            operator_token,
            control_bind_addr,
        },
        runtime.clone(),
    )
    .await?;
    if let Some(ctrl_addr) = server.control_local_addr() {
        eprintln!(
            "alex-simworld serve-api listening on http://{} control=http://{} bundle={} telescope={} k={}",
            server.local_addr(),
            ctrl_addr,
            runtime.bundle_sha256,
            runtime.config.telescope_mode.receipt_label(),
            runtime.config.telescope_k
        );
    } else {
        eprintln!(
            "alex-simworld serve-api listening on http://{} bundle={} telescope={} k={}",
            server.local_addr(),
            runtime.bundle_sha256,
            runtime.config.telescope_mode.receipt_label(),
            runtime.config.telescope_k
        );
    }
    server.serve().await
}

fn run_sim_api_cmd(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("hash") | Some("verify-bundle") => {
            let sub = args[0].as_str();
            let mut bundle: Option<PathBuf> = None;
            let mut holdout_lock: Option<PathBuf> = None;
            let mut expected_sha: Option<String> = None;
            let mut as_json = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--bundle" => {
                        i += 1;
                        bundle = Some(PathBuf::from(
                            args.get(i).ok_or_else(|| anyhow!("--bundle needs a path"))?,
                        ));
                    }
                    "--holdout-lock" => {
                        i += 1;
                        holdout_lock = Some(PathBuf::from(
                            args.get(i)
                                .ok_or_else(|| anyhow!("--holdout-lock needs a path"))?,
                        ));
                    }
                    "--expected-bundle-sha256" => {
                        i += 1;
                        expected_sha = Some(
                            args.get(i)
                                .ok_or_else(|| anyhow!("--expected-bundle-sha256 needs sha256:..."))?
                                .clone(),
                        );
                    }
                    "--json" => as_json = true,
                    other => bail!("unknown sim-api {sub} flag `{other}`"),
                }
                i += 1;
            }
            let bpath = bundle.ok_or_else(|| anyhow!("--bundle is required"))?;
            let holdout_ids = load_holdout_ids_from_lock(holdout_lock.as_deref())?;
            let (loaded, sha) = crate::sim_api::SimulatedApiBundle::load_and_verify(
                &bpath,
                expected_sha.as_deref(),
                true,
                &holdout_ids,
            )?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "valid": true,
                        "bundle_id": loaded.bundle_id,
                        "bundle_sha256": sha,
                        "endpoints": loaded.endpoints.len(),
                        "zero_pii_verified": true,
                        "holdouts_read": 0,
                    }))?
                );
            } else {
                println!("{sha}");
            }
            Ok(())
        }
        other => bail!("unknown sim-api subcommand `{:?}` (expected hash|verify-bundle)", other),
    }
}

fn run_population_cmd(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("generate") => {
            let mut dist_path: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;
            let mut size: usize = 2000;
            let mut seed: u64 = 42;
            let mut train_pct: u32 = 70;
            let mut eval_pct: u32 = 20;
            let mut deny_hashes_path: Option<PathBuf> = None;
            let mut as_json = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--dist" => {
                        i += 1;
                        dist_path = Some(PathBuf::from(
                            args.get(i).ok_or_else(|| anyhow!("--dist needs a path"))?,
                        ));
                    }
                    "--out" => {
                        i += 1;
                        out_dir = Some(PathBuf::from(
                            args.get(i).ok_or_else(|| anyhow!("--out needs a dir"))?,
                        ));
                    }
                    "--size" => {
                        i += 1;
                        size = args
                            .get(i)
                            .ok_or_else(|| anyhow!("--size needs an integer"))?
                            .parse()?;
                    }
                    "--seed" => {
                        i += 1;
                        seed = args
                            .get(i)
                            .ok_or_else(|| anyhow!("--seed needs an integer"))?
                            .parse()?;
                    }
                    "--train-pct" => {
                        i += 1;
                        train_pct = args
                            .get(i)
                            .ok_or_else(|| anyhow!("--train-pct needs 0..=100"))?
                            .parse()?;
                    }
                    "--eval-pct" => {
                        i += 1;
                        eval_pct = args
                            .get(i)
                            .ok_or_else(|| anyhow!("--eval-pct needs 0..=100"))?
                            .parse()?;
                    }
                    "--deny-hashes" => {
                        i += 1;
                        deny_hashes_path = Some(PathBuf::from(
                            args.get(i)
                                .ok_or_else(|| anyhow!("--deny-hashes needs a file"))?,
                        ));
                    }
                    "--json" => as_json = true,
                    other => bail!("unknown population generate flag `{other}`"),
                }
                i += 1;
            }
            let dp = dist_path.ok_or_else(|| anyhow!("--dist is required"))?;
            let od = out_dir.ok_or_else(|| anyhow!("--out is required"))?;
            let (dist, dist_sha) = crate::population::DistributionSpec::load(&dp)?;
            let mut deny_set = std::collections::BTreeSet::new();
            if let Some(hp) = deny_hashes_path {
                let raw = fs::read_to_string(&hp)
                    .with_context(|| format!("reading --deny-hashes {}", hp.display()))?;
                for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    deny_set.insert(line.to_string());
                }
            }
            let (lock, _) = crate::population::generate_population_to_dir(
                &dist,
                &dist_sha,
                &od,
                size,
                seed,
                train_pct,
                eval_pct,
                &deny_set,
            )?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&lock)?);
            } else {
                println!(
                    "OK: generated {} synthetic citizens at {} ({})",
                    lock.size,
                    od.display(),
                    lock.population_sha256
                );
            }
            Ok(())
        }
        Some("verify") => {
            let mut dir: Option<PathBuf> = None;
            let mut expected_sha: Option<String> = None;
            let mut as_json = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--dir" => {
                        i += 1;
                        dir = Some(PathBuf::from(
                            args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?,
                        ));
                    }
                    "--expected-sha256" => {
                        i += 1;
                        expected_sha = Some(
                            args.get(i)
                                .ok_or_else(|| anyhow!("--expected-sha256 needs sha256:..."))?
                                .clone(),
                        );
                    }
                    "--json" => as_json = true,
                    other => bail!("unknown population verify flag `{other}`"),
                }
                i += 1;
            }
            let d = dir.ok_or_else(|| anyhow!("--dir is required"))?;
            let store = crate::population::PopulationStore::load_and_verify(
                &d,
                expected_sha.as_deref(),
                true,
                None,
            )?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "valid": true,
                        "size": store.lock.size,
                        "population_sha256": store.lock.population_sha256,
                        "zero_pii_verified": store.lock.zero_pii_verified,
                        "k_anonymity_min": store.lock.k_anonymity_min,
                        "split_counts": store.lock.split_counts,
                        "sealed_holdouts": store.lock.sealed_holdout_ids.len(),
                    }))?
                );
            } else {
                println!(
                    "OK: verified {} citizens ({}) sealed_holdouts={}",
                    store.lock.size,
                    store.lock.population_sha256,
                    store.lock.sealed_holdout_ids.len()
                );
            }
            Ok(())
        }
        other => bail!("unknown population subcommand `{:?}` (expected generate|verify)", other),
    }
}

async fn run_city_serve(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut history: Option<PathBuf> = None;
    let mut bind_addr = "127.0.0.1:8096".to_string();
    let mut allow_non_loopback = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?,
                ));
            }
            "--history" => {
                i += 1;
                history = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--history needs a path"))?,
                ));
            }
            "--bind" => {
                i += 1;
                bind_addr = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--bind needs host:port"))?
                    .clone();
            }
            "--allow-non-loopback" => allow_non_loopback = true,
            other => bail!("unknown city-serve flag `{other}`"),
        }
        i += 1;
    }
    let d = dir.ok_or_else(|| anyhow!("--dir is required"))?;
    let store = std::sync::Arc::new(crate::population::PopulationStore::load_and_verify(
        &d,
        None,
        true,
        history.as_deref(),
    )?);
    let server =
        crate::city_server::CityHttpServer::bind(&bind_addr, allow_non_loopback, store.clone())
            .await?;
    eprintln!(
        "alex-simworld city-serve listening on http://{} citizens={} sha={}",
        server.local_addr(),
        store.lock.size,
        store.lock.population_sha256
    );
    server.serve().await
}
