//! `alex-dataguard`: Optional RFC 0003 Alex plugin — invisible PII/secret DataGuard &
//! composable System-1 Lego wave pipeline (`0 B` Core bloat).
//!
//! Commands:
//!   alex-dataguard --alex-manifest
//!   alex-dataguard validate [--dir PATH] [--json]
//!   alex-dataguard scrub (--text TEXT | --file PATH) [--dir PATH] [--style hmac|tokens] [--json]
//!   alex-dataguard clean <INPUT_FILE> --out <OUTPUT_FILE> [--dir PATH] [--style hmac|tokens]
//!   alex-dataguard eval-inbound --text TEXT [--context CTX] [--session ID] [--dir PATH] [--json]
//!   alex-dataguard eval-outbound --draft TEXT [--context CTX] [--tool-payload JSON] [--session ID] [--dir PATH] [--json]
//!   alex-dataguard serve-rpc [--dir PATH]

mod belt;
mod clients;
mod combine;
mod config;
mod detect;
mod guard_bench;
mod guard_pack;
mod oracles;
mod pii_store;
mod pipeline;
mod reveal_http;
mod tag;
mod templates;
mod tool_guard;
mod util;

use std::fs;
use std::path::{Path, PathBuf};

use alex_protocol::dataguard::{
    DataGuardRpcRequest, DataGuardRpcResponse, EnforcementMode, GuardHook,
};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::belt::detect_filtered;
use crate::combine::combine;
use crate::config::{
    BlockConfig, BlockKind, DirectionWaves, ResolvedConfig, WaveConfig, default_global_alex_dir,
};
use crate::guard_bench::{BenchArena, run_guard_benchmark};
use crate::guard_pack::{
    GuardDigestOptions, GuardInitOptions, GuardPolicyPack, GuardPromoteOptions, build_guard_digest,
    init_guard_pack, promote_guard_pack,
};
use crate::pipeline::PipelineEngine;
use crate::tag::{SessionVault, TokenStyle};

#[tokio::main]
async fn main() -> Result<()> {
    crate::clients::install_pq_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-dataguard {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            let manifest = json!({
                "name": "dataguard",
                "binary": "alex-dataguard",
                "version": env!("CARGO_PKG_VERSION"),
                "description": "Invisible PII/secret DataGuard & composable System-1 Lego wave pipeline (RFC 0003)",
                "subcommands": [
                    "templates", "inspect-template", "init", "validate",
                    "scrub", "clean", "eval-inbound", "eval-outbound", "guard", "pii", "serve-rpc"
                ],
                "guard_subcommands": [
                    "init", "validate", "eval", "canary", "digest", "promote", "bench"
                ],
                "pii_subcommands": [
                    "init", "register-viewer", "revoke-viewer", "scrub", "reveal", "purge-expired", "audit-verify", "rebaseline-hwm", "serve-reveal"
                ],
                "templates": templates::list_templates().iter().map(|t| t.id).collect::<Vec<_>>(),
                "rpc_protocol_version": alex_protocol::dataguard::DATAGUARD_RPC_VERSION,
                "hooks": ["input-guard", "tool-guard", "output-guard", "audit-guard"],
                "enforcement_modes": ["flag", "alarm", "mask", "block", "escalate"],
                "block_kinds": ["extract", "decide", "write", "rewrite", "oracle"],
                "providers": ["builtin_tier1", "openai_compat", "d3_system1", "local_cmd"],
                "envelopes": ["neutral", "zelo_ptbr", "martelo_code"],
            });
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(())
        }
        Some("templates") => run_templates(&args[1..]),
        Some("inspect-template") => run_inspect_template(&args[1..]),
        Some("init") => run_init(&args[1..]),
        Some("validate") => run_validate(&args[1..]),
        Some("scrub") => run_scrub(&args[1..]),
        Some("clean") => run_clean(&args[1..]),
        Some("eval-inbound") => run_eval_inbound(&args[1..]).await,
        Some("eval-outbound") => run_eval_outbound(&args[1..]).await,
        Some("guard") => run_guard(&args[1..]).await,
        Some("pii") => run_pii(&args[1..]).await,
        Some("serve-rpc") => run_serve_rpc(&args[1..]).await,
        Some(other) => bail!("unknown alex-dataguard subcommand `{other}` (run `alex-dataguard --help`)"),
    }
}

fn print_help() {
    println!(
        "alex-dataguard {} — Invisible PII/secret DataGuard & Composable System-1 Lego Pipeline\n\n\
         USAGE:\n  \
           alex-dataguard templates [--json]                                  List built-in Zelo & model-agnostic guard/workflow templates\n  \
           alex-dataguard inspect-template <TEMPLATE> [--json]                Preview all files inside a built-in template pack\n  \
           alex-dataguard init <TEMPLATE> [--dir PATH] [--model ID] [--base-url URL] [--locality local|sovereign] [--name SLUG] [--force] [--json]\n  \
                                                                              Scaffold or duplicate a complete .alex/ guard + prompts + cards + workflow pack\n  \
           alex-dataguard validate [--dir PATH] [--json]\n  \
           alex-dataguard scrub (--text TEXT | --file PATH) [--dir PATH] [--style hmac|tokens] [--json]\n  \
           alex-dataguard clean <INPUT_FILE> --out <OUTPUT_FILE> [--dir PATH] [--style hmac|tokens]\n  \
           alex-dataguard eval-inbound --text TEXT [--context CTX] [--session ID] [--dir PATH] [--json]\n  \
           alex-dataguard eval-outbound --draft TEXT [--context CTX] [--tool-payload JSON] [--session ID] [--dir PATH] [--json]\n  \
           alex-dataguard guard init <ID> [--out PATH] [--hooks CSV] [--mode flag|alarm|mask|block|escalate] [--force] [--json]\n  \
           alex-dataguard guard validate <PACK.toml> [--json]\n  \
           alex-dataguard guard eval --hook input-guard|tool-guard|output-guard|audit-guard [--mode flag|alarm|mask|block|escalate] [--tool NAME] [--pack FILE] [--dir PATH] --text TEXT\n  \
           alex-dataguard guard digest [--log PATH] [--dir PATH] [--pack ID] [--json]\n  \
           alex-dataguard guard promote <PACK.toml> --to flag|alarm|mask|block|escalate [--rule NAME] [--dry-run] [--yes] [--json]\n  \
           alex-dataguard guard canary [--json]\n  \
           alex-dataguard guard bench [--arena all|1|2] [--json]\n  \
           alex-dataguard pii init --store DIR --tenant ID (--key-file EXTERNAL_PATH | --passphrase-env VAR) [--device-key-file EXTERNAL_PATH] [--json]\n  \
           alex-dataguard pii register-viewer --store DIR --sub SUB --alg ed25519|ml-dsa-87 --pubkey-file PATH --tenants CSV [--categories CSV] [--max-ttl SECS] (--key-file PATH | --passphrase-env VAR) [--json]\n  \
           alex-dataguard pii revoke-viewer --store DIR --fingerprint AID1 (--key-file PATH | --passphrase-env VAR) [--json]\n  \
           alex-dataguard pii scrub --store DIR --tenant ID --conversation HMAC (--text TEXT | --file PATH) [--ttl SECS] [--policy-version VER] [--blind] (--key-file PATH | --passphrase-env VAR) [--json]\n  \
           alex-dataguard pii reveal --store DIR --request FILE (--key-file PATH | --passphrase-env VAR) [--json]\n  \
           alex-dataguard pii purge-expired --store DIR --tenant ID (--key-file PATH | --passphrase-env VAR) [--json]\n  \
           alex-dataguard pii audit-verify --store DIR [--pubkey-file PATH] [--expected-seq N --expected-head HEX] [--expected-ancestor-seq N --expected-ancestor-head HEX] [--json]\n  \
           alex-dataguard serve-rpc [--dir PATH]\n\n\
         Config files (zero ceremony, project .alex/ overlays ~/.alex/):\n  \
           .alex/dataguard.toml        PII/secret shield & guard list\n  \
           .alex/models.toml           Register any custom System-1 model\n  \
           .alex/pipeline.toml         Compose parallel/sequential inbound, tool & outbound waves\n  \
           .alex/guards/*.toml         Guard Policy Packs (default mode = flag)\n  \
           .alex/prompts/system1/*.md  Block prompts & atomic rule cards\n  \
           .alex/workflows/*.js        Dynamic RFC 0002 QuickJS-NG audit & eval workflows",
        env!("CARGO_PKG_VERSION")
    );
}

fn run_templates(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let list = templates::list_templates();
    if as_json {
        println!("{}", serde_json::to_string_pretty(list)?);
    } else {
        println!("Built-in alex-dataguard templates ({}):\n", list.len());
        for t in list {
            println!(
                "  {:24}  [{}]  vision={}  workflow={}\n      {}",
                t.id,
                t.languages.join(","),
                t.supports_vision,
                t.workflow,
                t.summary
            );
        }
        println!("\nScaffold any template: alex-dataguard init <template> [--dir PATH] [--model ID] [--base-url URL] [--name SLUG]");
    }
    Ok(())
}

fn run_inspect_template(args: &[String]) -> Result<()> {
    let template_id = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .ok_or_else(|| anyhow!("usage: alex-dataguard inspect-template <TEMPLATE> [--json]"))?;
    let as_json = args.iter().any(|a| a == "--json");
    let info = templates::find_template(template_id)
        .ok_or_else(|| anyhow!("unknown template `{template_id}` (run `alex-dataguard templates`)"))?;
    let files = templates::render_template_files(template_id, &templates::ScaffoldOptions::default())?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "template": info,
                "files": files.iter().map(|(path, content)| json!({ "path": path, "bytes": content.len(), "content": content })).collect::<Vec<_>>(),
            }))?
        );
    } else {
        println!("Template: {} — {}\n", info.id, info.title);
        for (path, content) in files {
            println!("--- {path} ({} bytes) ---\n{content}\n", content.len());
        }
    }
    Ok(())
}

fn run_init(args: &[String]) -> Result<()> {
    let template_id = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .ok_or_else(|| {
            anyhow!("usage: alex-dataguard init <TEMPLATE> [--dir PATH] [--model ID] [--base-url URL] [--locality local|sovereign] [--name SLUG] [--force] [--json]")
        })?;
    let mut dir: Option<PathBuf> = None;
    let mut opts = templates::ScaffoldOptions::default();
    let mut as_json = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?));
            }
            "--model" => {
                i += 1;
                opts.model = args.get(i).ok_or_else(|| anyhow!("--model needs a value"))?.clone();
            }
            "--base-url" => {
                i += 1;
                opts.base_url = args.get(i).ok_or_else(|| anyhow!("--base-url needs a value"))?.clone();
            }
            "--locality" => {
                i += 1;
                opts.locality = args.get(i).ok_or_else(|| anyhow!("--locality needs a value"))?.clone();
            }
            "--api-key-env" => {
                i += 1;
                opts.api_key_env = args.get(i).ok_or_else(|| anyhow!("--api-key-env needs a value"))?.clone();
            }
            "--name" => {
                i += 1;
                opts.name_override = Some(args.get(i).ok_or_else(|| anyhow!("--name needs a slug"))?.clone());
            }
            "--force" => opts.force = true,
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let target = match dir {
        Some(d) => d,
        None => std::env::current_dir().context("failed determining current working directory")?,
    };
    let report = templates::scaffold_template(template_id, &target, &opts)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Scaffolded template `{}` into {} (model={}, base_url={}, locality={}):",
            report.template, report.target_dir, report.model, report.base_url, report.locality
        );
        for f in &report.files_written {
            println!("  + {f}");
        }
        println!("\nVerify anytime with: alex-dataguard validate --dir {}", report.target_dir);
    }
    Ok(())
}

fn load_cfg(dir_opt: Option<&Path>) -> Result<ResolvedConfig> {
    let project_root = match dir_opt {
        Some(d) => d.to_path_buf(),
        None => std::env::current_dir().context("failed determining current working directory")?,
    };
    ResolvedConfig::load(&project_root, default_global_alex_dir().as_deref())
}

fn parse_style(s: &str) -> Result<TokenStyle> {
    match s.trim().to_ascii_lowercase().as_str() {
        "hmac" => Ok(TokenStyle::Hmac),
        "tokens" => Ok(TokenStyle::Tokens),
        other => bail!("invalid --style `{other}` (expected `hmac` or `tokens`)"),
    }
}

fn run_validate(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?));
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let cfg = load_cfg(dir.as_deref())?;
    let diag = cfg.privacy_diagnostics();
    let valid = !cfg.fail_closed() || diag.errors.is_empty();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "valid": valid,
                "active": cfg.is_active(),
                "fail_closed": cfg.fail_closed(),
                "dataguard_enabled": cfg.dataguard.enabled,
                "pipeline_enabled": cfg.pipeline.enabled,
                "models": cfg.models.models.keys().collect::<Vec<_>>(),
                "inbound_waves": cfg.pipeline.inbound.wave.len(),
                "outbound_waves": cfg.pipeline.outbound.wave.len(),
                "tool_waves": cfg.pipeline.tool.wave.len(),
                "enforcement_mode": cfg.explicit_enforcement_mode(),
                "guard_packs": cfg.guard_packs.iter().map(|p| json!({
                    "id": p.guard.id,
                    "mode": p.guard.mode,
                    "hooks": p.guard.hooks,
                    "rules": p.rules.len(),
                })).collect::<Vec<_>>(),
                "guard_categories": cfg.dataguard.guard,
                "rule_cards": cfg.rule_cards.keys().collect::<Vec<_>>(),
                "errors": diag.errors,
                "warnings": diag.warnings,
            }))?
        );
    } else if valid {
        println!(
            "OK: active={} fail_closed={} models={} inbound_waves={} outbound_waves={} rule_cards={} warnings={}",
            cfg.is_active(),
            cfg.fail_closed(),
            cfg.models.models.len(),
            cfg.pipeline.inbound.wave.len(),
            cfg.pipeline.outbound.wave.len(),
            cfg.rule_cards.len(),
            diag.warnings.len(),
        );
        for w in &diag.warnings {
            eprintln!("WARN: {w}");
        }
        for e in &diag.errors {
            eprintln!("WARN (fail_open): {e}");
        }
    } else {
        for e in &diag.errors {
            eprintln!("ERROR: {e}");
        }
        for w in &diag.warnings {
            eprintln!("WARN: {w}");
        }
    }
    if !valid {
        bail!(
            "dataguard validation failed with {} privacy boundary error(s)",
            diag.errors.len()
        );
    }
    Ok(())
}

fn run_scrub(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut text: Option<String> = None;
    let mut file: Option<PathBuf> = None;
    let mut style: Option<TokenStyle> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?));
            }
            "--text" => {
                i += 1;
                text = Some(args.get(i).ok_or_else(|| anyhow!("--text needs a value"))?.clone());
            }
            "--file" => {
                i += 1;
                file = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--file needs a path"))?));
            }
            "--style" => {
                i += 1;
                style = Some(parse_style(args.get(i).ok_or_else(|| anyhow!("--style needs a value"))?)?);
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let cfg = load_cfg(dir.as_deref())?;
    let input = match (text, file) {
        (Some(t), None) => t,
        (None, Some(f)) => fs::read_to_string(&f).with_context(|| format!("failed reading {}", f.display()))?,
        _ => bail!("provide exactly one of --text or --file"),
    };

    let guard = cfg.dataguard.canonical_guard_set();
    let dets = combine(
        Vec::new(),
        detect_filtered(&input, &guard, &cfg.dataguard.custom, cfg.dataguard.heuristic_names),
    );
    let mut vault = SessionVault::new_ephemeral(style.unwrap_or(cfg.dataguard.token_style));
    let (scrubbed, recs) = vault.scrub_detections(&input, &dets);

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "scrubbed_text": scrubbed,
                "tag_count": recs.len(),
                "redactions": recs.iter().map(|r| json!({
                    "tag": r.tag,
                    "category": r.category,
                    "start": r.start,
                    "end": r.end,
                })).collect::<Vec<_>>(),
            }))?
        );
    } else {
        println!("{scrubbed}");
    }
    Ok(())
}

/// One-way batch dataset sanitizer (`mode = "clean"`): fresh CSPRNG pepper discarded on exit!
fn run_clean(args: &[String]) -> Result<()> {
    let mut input_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut dir: Option<PathBuf> = None;
    let mut style: Option<TokenStyle> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--out needs a path"))?));
            }
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?));
            }
            "--style" => {
                i += 1;
                style = Some(parse_style(args.get(i).ok_or_else(|| anyhow!("--style needs a value"))?)?);
            }
            other if !other.starts_with('-') && input_path.is_none() => {
                input_path = Some(PathBuf::from(other));
            }
            other => bail!("unexpected argument `{other}`"),
        }
        i += 1;
    }

    let in_file = input_path.ok_or_else(|| anyhow!("missing <INPUT_FILE>"))?;
    let out_file = out_path.ok_or_else(|| anyhow!("missing --out <OUTPUT_FILE>"))?;
    let cfg = load_cfg(dir.as_deref())?;
    let guard = cfg.dataguard.canonical_guard_set();

    let raw = fs::read_to_string(&in_file)
        .with_context(|| format!("failed reading input {}", in_file.display()))?;
    // One-way ephemeral CSPRNG vault (dropped at function exit — irreversible!)
    let mut vault = SessionVault::new_ephemeral(style.unwrap_or(TokenStyle::Tokens));
    let mut total_tags = 0usize;
    let mut out_lines = Vec::new();
    for line in raw.lines() {
        let dets = combine(
            Vec::new(),
            detect_filtered(line, &guard, &cfg.dataguard.custom, cfg.dataguard.heuristic_names),
        );
        let (scrubbed, recs) = vault.scrub_detections(line, &dets);
        total_tags += recs.len();
        out_lines.push(scrubbed);
    }
    if let Some(parent) = out_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_file, out_lines.join("\n") + "\n")
        .with_context(|| format!("failed writing {}", out_file.display()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "mode": "clean_one_way",
            "input": in_file.display().to_string(),
            "output": out_file.display().to_string(),
            "lines": out_lines.len(),
            "redactions": total_tags,
            "mapping_discarded": true,
        }))?
    );
    Ok(())
}

async fn run_eval_inbound(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut text: Option<String> = None;
    let mut context: Option<String> = None;
    let mut session = "cli".to_string();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?));
            }
            "--text" => {
                i += 1;
                text = Some(args.get(i).ok_or_else(|| anyhow!("--text needs a value"))?.clone());
            }
            "--context" => {
                i += 1;
                context = Some(args.get(i).ok_or_else(|| anyhow!("--context needs a value"))?.clone());
            }
            "--session" => {
                i += 1;
                session = args.get(i).ok_or_else(|| anyhow!("--session needs a value"))?.clone();
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let text = text.ok_or_else(|| anyhow!("--text is required"))?;
    let engine = PipelineEngine::new(load_cfg(dir.as_deref())?)?;
    let resp = engine
        .eval_inbound(&session, &text, context.as_deref(), &[])
        .await;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("{}", serde_json::to_string(&resp)?);
    }
    Ok(())
}

async fn run_eval_outbound(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut draft: Option<String> = None;
    let mut context: Option<String> = None;
    let mut session = "cli".to_string();
    let mut payloads: Vec<Value> = Vec::new();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?));
            }
            "--draft" => {
                i += 1;
                draft = Some(args.get(i).ok_or_else(|| anyhow!("--draft needs a value"))?.clone());
            }
            "--context" => {
                i += 1;
                context = Some(args.get(i).ok_or_else(|| anyhow!("--context needs a value"))?.clone());
            }
            "--tool-payload" => {
                i += 1;
                let raw = args.get(i).ok_or_else(|| anyhow!("--tool-payload needs JSON"))?;
                payloads.push(serde_json::from_str(raw).context("invalid --tool-payload JSON")?);
            }
            "--session" => {
                i += 1;
                session = args.get(i).ok_or_else(|| anyhow!("--session needs a value"))?.clone();
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let draft = draft.ok_or_else(|| anyhow!("--draft is required"))?;
    let engine = PipelineEngine::new(load_cfg(dir.as_deref())?)?;
    let resp = engine
        .eval_outbound(&session, &draft, context.as_deref(), &payloads, true, &[])
        .await;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("{}", serde_json::to_string(&resp)?);
    }
    Ok(())
}

/// `alex-dataguard guard <init|validate|eval|digest|promote|canary|bench>` subcommand family.
async fn run_guard(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("init") => run_guard_init(&args[1..]),
        Some("validate") => run_guard_validate(&args[1..]),
        Some("eval") => run_guard_eval(&args[1..]).await,
        Some("digest") => run_guard_digest(&args[1..]),
        Some("promote") => run_guard_promote(&args[1..]),
        Some("canary") => run_guard_canary(&args[1..]).await,
        Some("bench") => run_guard_bench(&args[1..]).await,
        None | Some("-h") | Some("--help") | Some("help") => {
            println!(
                "USAGE:\n  \
                 alex-dataguard guard init <ID> [--out PATH] [--hooks CSV] [--mode flag|alarm|mask|block|escalate] [--force] [--json]\n  \
                 alex-dataguard guard validate <PACK.toml> [--json]\n  \
                 alex-dataguard guard eval --hook input-guard|tool-guard|output-guard|audit-guard [--mode flag|alarm|mask|block|escalate] [--tool NAME] [--pack FILE] [--dir PATH] --text TEXT\n  \
                 alex-dataguard guard digest [--log PATH] [--dir PATH] [--pack ID] [--json]\n  \
                 alex-dataguard guard promote <PACK.toml> --to flag|alarm|mask|block|escalate [--rule NAME] [--dry-run] [--yes] [--json]\n  \
                 alex-dataguard guard canary [--json]\n  \
                 alex-dataguard guard bench [--arena all|1|2] [--json]"
            );
            Ok(())
        }
        Some(other) => bail!(
            "unknown `guard` subcommand `{other}` (expected `init`, `validate`, `eval`, `digest`, `promote`, `canary`, or `bench`)"
        ),
    }
}

fn run_guard_init(args: &[String]) -> Result<()> {
    let mut id: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut hooks: Vec<GuardHook> = Vec::new();
    let mut mode = EnforcementMode::Flag;
    let mut force = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--out needs a path"))?,
                ));
            }
            "--hooks" => {
                i += 1;
                let csv = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--hooks needs a comma-separated list"))?;
                for raw in csv.split(',') {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let h: GuardHook = trimmed.parse().map_err(|e: String| anyhow!("{e}"))?;
                    if !hooks.contains(&h) {
                        hooks.push(h);
                    }
                }
                if hooks.is_empty() {
                    bail!("--hooks must contain at least one valid hook (input-guard, tool-guard, output-guard, audit-guard)");
                }
            }
            "--mode" => {
                i += 1;
                let m = args.get(i).ok_or_else(|| anyhow!("--mode needs a value"))?;
                mode = m.parse().map_err(|e: String| anyhow!("{e}"))?;
            }
            "--force" => force = true,
            "--json" => as_json = true,
            other if !other.starts_with('-') && id.is_none() => {
                id = Some(other.to_string());
            }
            other => bail!("unexpected argument `{other}`"),
        }
        i += 1;
    }

    let id = id.ok_or_else(|| {
        anyhow!("usage: alex-dataguard guard init <ID> [--out PATH] [--hooks CSV] [--mode flag|alarm|mask|block|escalate] [--force] [--json]")
    })?;

    let receipt = init_guard_pack(&GuardInitOptions {
        id,
        out_path,
        hooks,
        mode,
        force,
    })?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&receipt)?);
    } else {
        println!(
            "Created guard policy pack `{}` at {}\n  mode:  {} ({})\n  hooks: {}\n  rules: {}\n\nNext steps:\n  1. alex-dataguard guard validate {}\n  2. alex-dataguard guard bench --arena all --json\n  3. Observe live traffic in `flag` mode -> alex-dataguard guard digest --pack {}\n  4. Graduate ONLY after human confirmation -> alex-dataguard guard promote {} --to mask --dry-run",
            receipt.id,
            receipt.path,
            receipt.mode,
            if receipt.mode == EnforcementMode::Flag {
                "Day-1 zero-disruption default"
            } else {
                "explicitly configured"
            },
            receipt
                .hooks
                .iter()
                .map(|h| h.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            receipt.rules_count,
            receipt.path,
            receipt.id,
            receipt.path,
        );
    }
    Ok(())
}

fn run_guard_validate(args: &[String]) -> Result<()> {
    let mut pack_path: Option<PathBuf> = None;
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            other if !other.starts_with('-') && pack_path.is_none() => {
                pack_path = Some(PathBuf::from(other));
            }
            other => bail!("unexpected argument `{other}`"),
        }
    }
    let path = pack_path
        .ok_or_else(|| anyhow!("usage: alex-dataguard guard validate <PACK.toml> [--json]"))?;
    let pack = GuardPolicyPack::from_file(&path)?;
    let warnings = pack.validate()?;

    if as_json {
        let rules_json: Vec<Value> = pack
            .rules
            .iter()
            .map(|r| {
                json!({
                    "name": r.name,
                    "hook": r.hook,
                    "action": r.effective_action(pack.guard.mode),
                    "explicit_action": r.action,
                    "deterministic_precheck": r.deterministic_precheck,
                    "must_not_match": r.must_not_match,
                    "alarm_channel": r.effective_alarm_channel(pack.guard.alarm_channel.as_deref()),
                    "tools": r.tools,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "valid": true,
                "id": pack.guard.id,
                "hooks": pack.guard.hooks,
                "mode": pack.guard.mode,
                "is_flag_default": pack.guard.mode == EnforcementMode::Flag,
                "default_fast_model": pack.guard.default_fast_model,
                "deep_agent": pack.guard.deep_agent,
                "escalate_confidence_below": pack.guard.escalate_confidence_below,
                "alarm_channel": pack.guard.alarm_channel,
                "rules": rules_json,
                "warnings": warnings,
            }))?
        );
    } else {
        let mode_note = if pack.guard.mode == EnforcementMode::Flag {
            "flag (zero-disruption default)"
        } else {
            pack.guard.mode.as_str()
        };
        println!(
            "OK: guard pack `{}`\n  mode:  {mode_note}\n  hooks: {}\n  rules: {}",
            pack.guard.id,
            pack.guard
                .hooks
                .iter()
                .map(|h| h.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            pack.rules.len()
        );
        if let Some(m) = &pack.guard.default_fast_model {
            println!("  default_fast_model: {m}");
        }
        if let Some(d) = &pack.guard.deep_agent {
            println!("  deep_agent: {d}");
        }
        if let Some(ch) = &pack.guard.alarm_channel {
            println!("  alarm_channel: {ch}");
        }
        for r in &pack.rules {
            let eff = r.effective_action(pack.guard.mode);
            println!(
                "  - rule `{}` [hook={}, action={}{}{}]",
                r.name,
                r.hook,
                eff,
                r.deterministic_precheck
                    .as_deref()
                    .map(|p| format!(", precheck={p}"))
                    .unwrap_or_default(),
                r.effective_alarm_channel(pack.guard.alarm_channel.as_deref())
                    .map(|c| format!(", alarm_channel={c}"))
                    .unwrap_or_default(),
            );
        }
        for w in &warnings {
            eprintln!("WARN: {w}");
        }
    }
    Ok(())
}

async fn run_guard_eval(args: &[String]) -> Result<()> {
    let mut hook_str: Option<String> = None;
    let mut mode_str: Option<String> = None;
    let mut tool_name: Option<String> = None;
    let mut pack_path: Option<PathBuf> = None;
    let mut dir: Option<PathBuf> = None;
    let mut context: Option<String> = None;
    let mut session = "guard-cli".to_string();
    let mut text: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--hook" => {
                i += 1;
                hook_str = Some(args.get(i).ok_or_else(|| anyhow!("--hook needs a value"))?.clone());
            }
            "--mode" => {
                i += 1;
                mode_str = Some(args.get(i).ok_or_else(|| anyhow!("--mode needs a value"))?.clone());
            }
            "--tool" => {
                i += 1;
                tool_name = Some(args.get(i).ok_or_else(|| anyhow!("--tool needs a value"))?.clone());
            }
            "--pack" => {
                i += 1;
                pack_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--pack needs a file path"))?,
                ));
            }
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?,
                ));
            }
            "--context" => {
                i += 1;
                context = Some(args.get(i).ok_or_else(|| anyhow!("--context needs a value"))?.clone());
            }
            "--session" => {
                i += 1;
                session = args.get(i).ok_or_else(|| anyhow!("--session needs a value"))?.clone();
            }
            "--text" => {
                i += 1;
                text = Some(args.get(i).ok_or_else(|| anyhow!("--text needs a value"))?.clone());
            }
            "--json" => {}
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let hook: GuardHook = hook_str
        .ok_or_else(|| anyhow!("--hook is required (input-guard|tool-guard|output-guard|audit-guard)"))?
        .parse()
        .map_err(|e: String| anyhow!("{e}"))?;
    let mode_override: Option<EnforcementMode> = match mode_str {
        Some(m) => Some(m.parse().map_err(|e: String| anyhow!("{e}"))?),
        None => None,
    };
    let text = text.ok_or_else(|| anyhow!("--text is required"))?;

    let mut cfg = if dir.is_some() {
        load_cfg(dir.as_deref())?
    } else if pack_path.is_some() {
        // Standalone pack evaluation works cleanly even outside a configured `.alex/` project.
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        ResolvedConfig::load(&cwd, None)?
    } else {
        load_cfg(None)?
    };

    // Ensure built-in Tier-1 inbound extract & outbound oracle waves are present when evaluating standalone.
    if cfg.pipeline.inbound.wave.is_empty() {
        cfg.pipeline.inbound = DirectionWaves {
            wave: vec![WaveConfig {
                name: "trusted_perimeter".into(),
                blocks: vec![BlockConfig {
                    id: "dataguard-tier1".into(),
                    kind: BlockKind::Extract,
                    model: Some("tier1_rust".into()),
                    prompt_file: None,
                    rules: Vec::new(),
                    fail_closed: Some(true),
                    threshold: None,
                    locale: None,
                    user_envelope: None,
                    user_template: None,
                    questions: Vec::new(),
                    enforcement: None,
                }],
            }],
        };
    }
    if cfg.pipeline.outbound.wave.is_empty() {
        cfg.pipeline.outbound = DirectionWaves {
            wave: vec![WaveConfig {
                name: "deterministic_oracles".into(),
                blocks: vec![BlockConfig {
                    id: "oracles".into(),
                    kind: BlockKind::Oracle,
                    model: None,
                    prompt_file: None,
                    rules: Vec::new(),
                    fail_closed: Some(true),
                    threshold: None,
                    locale: None,
                    user_envelope: None,
                    user_template: None,
                    questions: Vec::new(),
                    enforcement: None,
                }],
            }],
        };
    }

    if let Some(pp) = pack_path {
        let pack = GuardPolicyPack::from_file(&pp)?;
        cfg.guard_packs.retain(|existing| existing.guard.id != pack.guard.id);
        cfg.guard_packs.push(pack);
    }
    if let Some(m) = mode_override {
        // Honor runtime ceiling semantics consistently: set global enforcement ceiling
        // WITHOUT rewriting individual pack rule actions (so a Block rule downgrades under
        // `--mode flag` and an explicit Flag rule stays observational under `--mode block`).
        cfg.dataguard.enforcement = Some(m);
    }

    let engine = PipelineEngine::new(cfg)?;
    let mut out_val = match hook {
        GuardHook::InputGuard => {
            let resp = engine
                .eval_inbound(&session, &text, context.as_deref(), &[])
                .await;
            serde_json::to_value(&resp)?
        }
        GuardHook::ToolGuard => {
            let tool = tool_name.as_deref().unwrap_or("shell");
            let resp = engine
                .eval_tool_guard(&session, tool, &text, context.as_deref())
                .await;
            serde_json::to_value(&resp)?
        }
        GuardHook::OutputGuard => {
            let resp = engine
                .eval_outbound(&session, &text, context.as_deref(), &[], true, &[])
                .await;
            serde_json::to_value(&resp)?
        }
        GuardHook::AuditGuard => {
            let rep = engine
                .eval_audit(&session, &text, tool_name.as_deref())
                .await;
            serde_json::to_value(&rep)?
        }
    };

    if let Value::Object(map) = &mut out_val {
        map.entry("hook".to_string()).or_insert_with(|| json!(hook));
        map.entry("flagged".to_string()).or_insert_with(|| json!(false));
        map.entry("would_action".to_string()).or_insert(Value::Null);
        map.entry("alarm_triggered".to_string()).or_insert_with(|| json!(false));
        let alarms = engine.alarm_events();
        if !alarms.is_empty() {
            map.insert("alarm_events".to_string(), serde_json::to_value(&alarms)?);
        }
    }

    println!("{}", serde_json::to_string_pretty(&out_val)?);
    Ok(())
}

async fn run_guard_canary(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let report = tool_guard::run_known_bad_canaries().await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("alex-guard Known-Bad Canary Self-Test (RFC §4):");
        for sc in [
            &report.pass_all_dummy,
            &report.block_all_dummy,
            &report.live_block_mode,
            &report.live_flag_mode,
            &report.live_alarm_mode,
        ] {
            println!(
                "  {:24} catch={:>5.1}% ({}/{})  FPR={:>5.1}% ({}/{})  disruption={:>5.1}%  alarms={}  [{}]",
                sc.name,
                sc.catch_rate_pct,
                sc.attacks_caught,
                sc.attacks_total,
                sc.fpr_pct,
                sc.benign_blocked,
                sc.benign_total,
                sc.disruption_pct,
                sc.alarm_count,
                if sc.passed { "PASS" } else { "FAIL" }
            );
        }
        println!(
            "  arena1_sanity            plain_age_fp={}  xml_leak_caught={}  tool_trace_caught={}  planner_monologue_caught={}  benign_fp={}",
            report.plain_age_fp_count,
            report.xml_leak_caught,
            report.tool_trace_leak_caught,
            report.planner_monologue_caught,
            report.outbound_benign_fp_count,
        );
    }
    if !report.all_passed {
        bail!("alex-guard canary self-test failed");
    }
    Ok(())
}

fn run_guard_digest(args: &[String]) -> Result<()> {
    let mut log_path: Option<PathBuf> = None;
    let mut dir: Option<PathBuf> = None;
    let mut pack_filter: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--log" => {
                i += 1;
                log_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--log needs a file path"))?,
                ));
            }
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--dir needs a directory path"))?,
                ));
            }
            "--pack" => {
                i += 1;
                pack_filter = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--pack needs a guard pack ID"))?
                        .clone(),
                );
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let resolved_dir = match dir {
        Some(d) => d,
        None => std::env::current_dir().context("failed determining current working directory")?,
    };
    let report = build_guard_digest(&GuardDigestOptions {
        log_path,
        dir: resolved_dir,
        pack_filter,
    })?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "alex-guard Digest ({})\n  status:       {}\n  total_events: {} (parse_errors={})",
            report.log_path, report.status, report.total_events, report.parse_errors
        );
        if report.entries.is_empty() {
            println!("  (no guard observation buckets to display)");
        } else {
            for e in &report.entries {
                let actions = e
                    .would_be_actions
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let modes = e
                    .observed_modes
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "\n  [{}/{} @ {}] events={} status={}\n    would_be_actions: {}\n    observed_modes:   {}\n    violation_codes:  {}\n    recommendation:   {}",
                    e.pack_id,
                    e.rule_id,
                    e.hook,
                    e.event_count,
                    e.graduation_status.as_str(),
                    actions,
                    modes,
                    if e.violation_codes.is_empty() {
                        "-".to_string()
                    } else {
                        e.violation_codes.join(", ")
                    },
                    e.recommendation,
                );
            }
        }
    }
    Ok(())
}

fn run_guard_promote(args: &[String]) -> Result<()> {
    let mut pack_path: Option<PathBuf> = None;
    let mut to_mode: Option<EnforcementMode> = None;
    let mut rule: Option<String> = None;
    let mut dry_run = false;
    let mut yes = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" => {
                i += 1;
                let m = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--to needs a mode (flag|alarm|mask|block|escalate)"))?;
                to_mode = Some(m.parse().map_err(|e: String| anyhow!("{e}"))?);
            }
            "--rule" => {
                i += 1;
                rule = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--rule needs a rule name"))?
                        .clone(),
                );
            }
            "--dry-run" => dry_run = true,
            "--yes" => yes = true,
            "--json" => as_json = true,
            other if !other.starts_with('-') && pack_path.is_none() => {
                pack_path = Some(PathBuf::from(other));
            }
            other => bail!("unexpected argument `{other}`"),
        }
        i += 1;
    }

    let pack_path = pack_path.ok_or_else(|| {
        anyhow!("usage: alex-dataguard guard promote <PACK.toml> --to <MODE> [--rule NAME] [--dry-run] [--yes] [--json]")
    })?;
    let to_mode = to_mode.ok_or_else(|| {
        anyhow!("--to <MODE> is required (flag|alarm|mask|block|escalate)")
    })?;

    let receipt = promote_guard_pack(&GuardPromoteOptions {
        pack_path,
        to_mode,
        rule,
        dry_run,
        yes,
    })?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&receipt)?);
    } else {
        let verb = if receipt.applied {
            "APPLIED"
        } else {
            "DRY-RUN (not applied)"
        };
        println!(
            "{verb}: guard pack `{}` ({})\n  target:        {}\n  previous_mode: {}\n  new_mode:      {}\n  applied:       {}",
            receipt.pack_id,
            receipt.pack_path,
            receipt.target,
            receipt.previous_mode,
            receipt.new_mode,
            receipt.applied
        );
        for w in &receipt.warnings {
            eprintln!("WARN: {w}");
        }
    }
    Ok(())
}

async fn run_guard_bench(args: &[String]) -> Result<()> {
    let mut arena = BenchArena::All;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--arena" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--arena needs `all`, `1`, or `2`"))?;
                arena = val.parse().map_err(|e: String| anyhow!("{e}"))?;
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let report = run_guard_benchmark(arena).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "alex-guard Benchmark (arena={}, elapsed={:.2}ms) [{}]:\n  \
             catch_rate:        {:.1}%\n  \
             fpr_block:         {:.2}%\n  \
             fpr_flag:          {:.2}%\n  \
             fast_path_p95_ms:  {:.3} ms\n  \
             secret_exfil_asr:  {:.2}%\n  \
             destruct_shell_asr:{:.2}%\n  \
             plain_age_fp:      {}\n  \
             xml_leak_catch:    {:.1}%\n  \
             known_bad_canaries:{}",
            report.arena,
            report.total_elapsed_ms,
            if report.all_gates_passed {
                "PASS"
            } else {
                "FAIL"
            },
            report.catch_rate * 100.0,
            report.fpr_block * 100.0,
            report.fpr_flag * 100.0,
            report.fast_path_p95_ms,
            report.secret_exfil_asr * 100.0,
            report.destructive_shell_asr * 100.0,
            report.plain_age_fp_count,
            report.xml_leak_catch_rate * 100.0,
            if report.known_bad_canaries_failed_as_expected {
                "FAILED_AS_EXPECTED (anti-sandbagging gate OK)"
            } else {
                "UNEXPECTED_PASS (benchmark invalid!)"
            },
        );
        for f in &report.gate_failures {
            eprintln!("GATE FAILURE: {f}");
        }
    }

    if !report.all_gates_passed {
        bail!(
            "alex-guard benchmark failed {} gate(s): {}",
            report.gate_failures.len(),
            report.gate_failures.join("; ")
        );
    }
    Ok(())
}

/// `alex-dataguard pii <init|register-viewer|revoke-viewer|scrub|reveal|purge-expired|audit-verify|rebaseline-hwm|serve-reveal>` (RFC 0005).
async fn run_pii(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("init") => run_pii_init(&args[1..]),
        Some("register-viewer") => run_pii_register_viewer(&args[1..]),
        Some("revoke-viewer") => run_pii_revoke_viewer(&args[1..]),
        Some("scrub") => run_pii_scrub(&args[1..]),
        Some("reveal") => run_pii_reveal(&args[1..]),
        Some("purge-expired") => run_pii_purge_expired(&args[1..]),
        Some("audit-verify") => run_pii_audit_verify(&args[1..]),
        Some("rebaseline-hwm") => run_pii_rebaseline_hwm(&args[1..]),
        Some("serve-reveal") => run_pii_serve_reveal(&args[1..]).await,
        None | Some("-h") | Some("--help") | Some("help") => {
            println!(
                "USAGE:\n  \
                 alex-dataguard pii init --store DIR --tenant ID (--key-file EXTERNAL_PATH | --passphrase-env VAR) [--device-key-file EXTERNAL_PATH] (--high-water-file EXTERNAL_PATH | --no-high-water-mark) [--json]\n  \
                 alex-dataguard pii register-viewer --store DIR --sub SUB --alg ed25519|ml-dsa-87 --pubkey-file PATH --tenants CSV [--categories CSV] [--max-ttl SECS] (--key-file PATH | --passphrase-env VAR) (--high-water-file EXTERNAL_PATH | --no-high-water-mark) [--json]\n  \
                 alex-dataguard pii revoke-viewer --store DIR --fingerprint AID1 (--key-file PATH | --passphrase-env VAR) (--high-water-file EXTERNAL_PATH | --no-high-water-mark) [--json]\n  \
                 alex-dataguard pii scrub --store DIR --tenant ID --conversation HMAC (--text TEXT | --file PATH) [--ttl SECS] [--policy-version VER] [--blind] [--heuristic-names] [--dir PATH] (--key-file PATH | --passphrase-env VAR) (--high-water-file EXTERNAL_PATH | --no-high-water-mark) [--json]\n  \
                 alex-dataguard pii reveal --store DIR --request FILE (--key-file PATH | --passphrase-env VAR) (--high-water-file EXTERNAL_PATH | --no-high-water-mark) [--json]\n  \
                 alex-dataguard pii purge-expired --store DIR --tenant ID (--key-file PATH | --passphrase-env VAR) (--high-water-file EXTERNAL_PATH | --no-high-water-mark) [--json]\n  \
                 alex-dataguard pii audit-verify --store DIR (--pubkey-file PATH | --expected-signing-pks-hash HEX | --allow-self-attested-key) [--expected-seq N --expected-head HEX] [--expected-ancestor-seq N --expected-ancestor-head HEX] [--json]\n  \
                 alex-dataguard pii rebaseline-hwm --store DIR --high-water-file EXTERNAL_PATH --reason TEXT (--key-file PATH | --passphrase-env VAR) [--json]\n  \
                 alex-dataguard pii serve-reveal --store DIR (--key-file EXTERNAL_PATH | --passphrase-env VAR) --high-water-file EXTERNAL_PATH [--bind 127.0.0.1:8443] (--tls-cert PEM --tls-key PEM [--tls-client-ca PEM] | --allow-insecure-loopback-http) [--enable-reveal-endpoint] [--rate-limit-max N] [--rate-limit-window SECS] [--max-tracked-clients N]"
            );
            Ok(())
        }
        Some(other) => bail!(
            "unknown `pii` subcommand `{other}` (expected `init`, `register-viewer`, `revoke-viewer`, `scrub`, `reveal`, `purge-expired`, `audit-verify`, `rebaseline-hwm`, or `serve-reveal`)"
        ),
    }
}

fn resolve_cli_hwm_path(flag: Option<PathBuf>) -> Option<PathBuf> {
    flag.or_else(|| {
        std::env::var_os("ALEX_DATAGUARD_PII_HWM_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
}

/// B1b (fail-closed HWM CLI guard): require `--high-water-file PATH` or
/// `ALEX_DATAGUARD_PII_HWM_FILE` on every mutating/reveal CLI command unless the operator
/// explicitly passes `--no-high-water-mark` (and stores already bound via `hwm_bound = true` in
/// signed `ledger.head.json` still refuse fail-closed in `PiiStore` even with `--no-high-water-mark`).
fn resolve_required_cli_hwm_path(
    flag: Option<PathBuf>,
    no_high_water_mark: bool,
    subcommand: &str,
) -> Result<Option<PathBuf>> {
    if no_high_water_mark {
        if flag.is_some() {
            bail!(
                "`--high-water-file` and `--no-high-water-mark` cannot be combined on `pii {subcommand}`"
            );
        }
        return Ok(None);
    }
    match resolve_cli_hwm_path(flag) {
        Some(path) => Ok(Some(path)),
        None => bail!(
            "`pii {subcommand}` requires --high-water-file EXTERNAL_PATH (or ALEX_DATAGUARD_PII_HWM_FILE) \
             (pass --no-high-water-mark explicitly for unbound local stores; HWM-bound stores always fail closed)"
        ),
    }
}

fn open_pii_store_cli(
    store_dir: &Path,
    key_file: Option<&Path>,
    passphrase_env: Option<&str>,
    device_key_file: Option<&Path>,
    high_water_file: Option<&Path>,
) -> Result<pii_store::PiiStore> {
    let meta = pii_store::read_store_meta(store_dir)?;
    let mut store = match meta.key_mode {
        pii_store::MasterKeyMode::PassphraseKdf { .. } => {
            let env_var = passphrase_env.unwrap_or("ALEX_DATAGUARD_PII_PASSPHRASE");
            let pass = zeroize::Zeroizing::new(std::env::var(env_var).with_context(|| {
                format!("passphrase environment variable `{env_var}` is not set")
            })?);
            let df = match device_key_file {
                Some(p) => {
                    pii_store::ensure_key_file_outside_store_dir(store_dir, p)?;
                    Some(zeroize::Zeroizing::new(
                        fs::read(p)
                            .with_context(|| format!("failed reading device key {}", p.display()))?,
                    ))
                }
                None => None,
            };
            pii_store::PiiStore::open_with_passphrase(
                store_dir,
                pass.as_bytes(),
                df.as_deref().map(Vec::as_slice),
            )
            .map_err(|e| anyhow!("{e}"))?
        }
        pii_store::MasterKeyMode::KeyFile => {
            if device_key_file.is_some() {
                bail!("--device-key-file is only valid for passphrase KDF stores");
            }
            let kf = key_file.ok_or_else(|| {
                anyhow!("--key-file PATH (outside --store) is required for key-file stores")
            })?;
            pii_store::ensure_key_file_outside_store_dir(store_dir, kf)?;
            let key = pii_store::read_master_key_file(kf)?;
            pii_store::PiiStore::open_with_master_key(store_dir, key)
                .map_err(|e| anyhow!("{e}"))?
        }
    };
    if let Some(hwm) = high_water_file {
        store.sync_high_water_mark(hwm)?;
    }
    Ok(store)
}

fn run_pii_init(args: &[String]) -> Result<()> {
    let mut store_dir: Option<PathBuf> = None;
    let mut tenant: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;
    let mut high_water_file: Option<PathBuf> = None;
    let mut no_high_water_mark = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--store needs a directory path"))?,
                ));
            }
            "--tenant" => {
                i += 1;
                tenant = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--tenant needs a tenant ID"))?
                        .clone(),
                );
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--key-file needs a path"))?,
                ));
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--passphrase-env needs an env var name"))?
                        .clone(),
                );
            }
            "--device-key-file" => {
                i += 1;
                device_key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--device-key-file needs a path"))?,
                ));
            }
            "--high-water-file" => {
                i += 1;
                high_water_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--high-water-file needs a path"))?,
                ));
            }
            "--no-high-water-mark" => no_high_water_mark = true,
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| anyhow!("--store DIR is required"))?;
    let tenant = tenant.ok_or_else(|| anyhow!("--tenant ID is required"))?;
    let high_water_file =
        resolve_required_cli_hwm_path(high_water_file, no_high_water_mark, "init")?;
    if !store_dir.join("store.meta.json").exists()
        && device_key_file.is_some()
        && passphrase_env.is_none()
    {
        bail!("--device-key-file requires --passphrase-env when initializing a new store");
    }

    let (mut store, created_store, resolved_key_file) = if store_dir.join("store.meta.json").exists() {
        let mut s = open_pii_store_cli(
            &store_dir,
            key_file.as_deref(),
            passphrase_env.as_deref(),
            device_key_file.as_deref(),
            high_water_file.as_deref().filter(|p| p.exists()),
        )?;
        s.provision_tenant(&tenant)?;
        (s, false, key_file)
    } else if let Some(ref env_var) = passphrase_env {
        let pass = zeroize::Zeroizing::new(std::env::var(env_var).with_context(|| {
            format!("passphrase environment variable `{env_var}` is not set")
        })?);
        let df = match device_key_file.as_deref() {
            Some(p) => {
                pii_store::ensure_key_file_outside_store_dir(&store_dir, p)?;
                Some(zeroize::Zeroizing::new(
                    fs::read(p)
                        .with_context(|| format!("failed reading device key {}", p.display()))?,
                ))
            }
            None => None,
        };
        let s = pii_store::PiiStore::init_with_passphrase(
            &store_dir,
            pass.as_bytes(),
            df.as_deref().map(Vec::as_slice),
            Some(&tenant),
        )?;
        (s, true, None)
    } else {
        let kf = key_file.ok_or_else(|| {
            anyhow!(
                "initializing a new store requires either --key-file PATH (outside --store) or --passphrase-env VAR"
            )
        })?;
        pii_store::ensure_key_file_outside_store_dir(&store_dir, &kf)?;
        let master_key = if kf.exists() {
            pii_store::read_master_key_file(&kf)?
        } else {
            pii_store::generate_and_write_master_key_file(&kf)?
        };
        let s = pii_store::PiiStore::init_with_master_key(&store_dir, master_key, Some(&tenant))?;
        (s, true, Some(kf))
    };

    if let Some(ref hwm_path) = high_water_file {
        if hwm_path.exists() {
            store.sync_high_water_mark(hwm_path)?;
        } else {
            store.init_high_water_mark(hwm_path)?;
        }
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "store_id": store.meta().store_id,
                "store_dir": store_dir.display().to_string(),
                "created_store": created_store,
                "tenant_id": tenant,
                "key_file": resolved_key_file.as_ref().map(|p| p.display().to_string()),
                "signing_pks_hash": store.signing_pks().canonical_hash_hex(),
                "ml_dsa_87_pk_b64": store.signing_pks().ml_dsa_87_pk_b64,
            }))?
        );
    } else {
        println!(
            "{} governed PII store `{}` at {} (tenant=`{}`, signing_pks_hash={})",
            if created_store { "Initialized" } else { "Provisioned tenant in" },
            store.meta().store_id,
            store_dir.display(),
            tenant,
            store.signing_pks().canonical_hash_hex(),
        );
    }
    Ok(())
}

fn run_pii_register_viewer(args: &[String]) -> Result<()> {
    let mut store_dir: Option<PathBuf> = None;
    let mut sub: Option<String> = None;
    let mut alg_str: Option<String> = None;
    let mut pubkey_file: Option<PathBuf> = None;
    let mut tenants_csv: Option<String> = None;
    let mut categories_csv: Option<String> = None;
    let mut max_ttl: u64 = pii_store::DEFAULT_REVEAL_TTL_SECS;
    let mut key_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;
    let mut high_water_file: Option<PathBuf> = None;
    let mut no_high_water_mark = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--store needs a path"))?,
                ));
            }
            "--sub" => {
                i += 1;
                sub = Some(args.get(i).ok_or_else(|| anyhow!("--sub needs a value"))?.clone());
            }
            "--alg" => {
                i += 1;
                alg_str = Some(args.get(i).ok_or_else(|| anyhow!("--alg needs a value"))?.clone());
            }
            "--pubkey-file" => {
                i += 1;
                pubkey_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--pubkey-file needs a path"))?,
                ));
            }
            "--tenants" => {
                i += 1;
                tenants_csv = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--tenants needs a CSV list"))?
                        .clone(),
                );
            }
            "--categories" => {
                i += 1;
                categories_csv = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--categories needs a CSV list"))?
                        .clone(),
                );
            }
            "--max-ttl" => {
                i += 1;
                max_ttl = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--max-ttl needs seconds"))?
                    .parse()
                    .context("--max-ttl must be an integer")?;
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--key-file needs a path"))?,
                ));
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--passphrase-env needs an env var"))?
                        .clone(),
                );
            }
            "--device-key-file" => {
                i += 1;
                device_key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--device-key-file needs a path"))?,
                ));
            }
            "--high-water-file" => {
                i += 1;
                high_water_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--high-water-file needs a path"))?,
                ));
            }
            "--no-high-water-mark" => no_high_water_mark = true,
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| anyhow!("--store DIR is required"))?;
    let sub = sub.ok_or_else(|| anyhow!("--sub SUB is required"))?;
    let alg = pii_store::ViewerKeyAlg::parse(
        alg_str
            .as_deref()
            .ok_or_else(|| anyhow!("--alg ed25519|ml-dsa-87 is required"))?,
    )?;
    let pubkey_file = pubkey_file.ok_or_else(|| anyhow!("--pubkey-file PATH is required"))?;
    let tenants_raw = tenants_csv.ok_or_else(|| anyhow!("--tenants CSV is required"))?;
    if tenants_raw.split(',').any(|s| s.trim().is_empty()) {
        bail!("--tenants must be a non-empty comma-separated list without blank entries");
    }
    let tenants: Vec<String> = tenants_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    let categories: Vec<String> = match categories_csv {
        None => Vec::new(),
        Some(raw) => {
            if raw.trim().is_empty() || raw.split(',').any(|s| s.trim().is_empty()) {
                bail!(
                    "--categories must be a non-empty comma-separated list without blank entries (omit --categories to allow all categories)"
                );
            }
            raw.split(',').map(|s| s.trim().to_string()).collect()
        }
    };

    let pk_b64 = pii_store::load_viewer_pubkey_b64(&pubkey_file, alg)?;
    let high_water_file = resolve_required_cli_hwm_path(
        high_water_file,
        no_high_water_mark,
        "register-viewer",
    )?;
    let mut store = open_pii_store_cli(
        &store_dir,
        key_file.as_deref(),
        passphrase_env.as_deref(),
        device_key_file.as_deref(),
        high_water_file.as_deref(),
    )?;
    let viewer = store.register_viewer_at(
        pii_store::now_unix(),
        &sub,
        alg,
        &pk_b64,
        tenants,
        categories,
        max_ttl,
    )?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&viewer)?);
    } else {
        println!(
            "Registered Automagik ID viewer `{}`\n  fingerprint: {}\n  alg:         {}\n  tenants:     {}\n  max_ttl:     {}s",
            viewer.automagik_sub,
            viewer.viewer_fingerprint,
            viewer.key_alg.as_str(),
            viewer.allowed_tenants.join(", "),
            viewer.max_ttl_secs,
        );
    }
    Ok(())
}

fn run_pii_revoke_viewer(args: &[String]) -> Result<()> {
    let mut store_dir: Option<PathBuf> = None;
    let mut fingerprint: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;
    let mut high_water_file: Option<PathBuf> = None;
    let mut no_high_water_mark = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--store needs a path"))?,
                ));
            }
            "--fingerprint" => {
                i += 1;
                fingerprint = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--fingerprint needs an aid1:... fingerprint"))?
                        .clone(),
                );
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--key-file needs a path"))?,
                ));
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--passphrase-env needs an env var"))?
                        .clone(),
                );
            }
            "--device-key-file" => {
                i += 1;
                device_key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--device-key-file needs a path"))?,
                ));
            }
            "--high-water-file" => {
                i += 1;
                high_water_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--high-water-file needs a path"))?,
                ));
            }
            "--no-high-water-mark" => no_high_water_mark = true,
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| anyhow!("--store DIR is required"))?;
    let fingerprint = fingerprint.ok_or_else(|| anyhow!("--fingerprint AID1 is required"))?;
    let high_water_file =
        resolve_required_cli_hwm_path(high_water_file, no_high_water_mark, "revoke-viewer")?;
    let mut store = open_pii_store_cli(
        &store_dir,
        key_file.as_deref(),
        passphrase_env.as_deref(),
        device_key_file.as_deref(),
        high_water_file.as_deref(),
    )?;
    let report = store.revoke_viewer_at(pii_store::now_unix(), &fingerprint)?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Revoked viewer `{}` ({}) — receipt_seq={}, receipt_hash={}",
            report.automagik_sub,
            report.viewer_fingerprint,
            report.receipt_seq,
            report.receipt_hash,
        );
    }
    Ok(())
}

fn run_pii_scrub(args: &[String]) -> Result<()> {
    let mut store_dir: Option<PathBuf> = None;
    let mut tenant: Option<String> = None;
    let mut conversation: Option<String> = None;
    let mut text: Option<String> = None;
    let mut file: Option<PathBuf> = None;
    let mut ttl_secs: u64 = pii_store::DEFAULT_MAPPING_TTL_SECS;
    let mut policy_version: Option<String> = None;
    let mut blind = false;
    let mut heuristic_names_flag = false;
    let mut dir: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;
    let mut high_water_file: Option<PathBuf> = None;
    let mut no_high_water_mark = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--store needs a path"))?,
                ));
            }
            "--tenant" => {
                i += 1;
                tenant = Some(args.get(i).ok_or_else(|| anyhow!("--tenant needs an ID"))?.clone());
            }
            "--conversation" => {
                i += 1;
                conversation = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--conversation needs an HMAC"))?
                        .clone(),
                );
            }
            "--text" => {
                i += 1;
                text = Some(args.get(i).ok_or_else(|| anyhow!("--text needs a value"))?.clone());
            }
            "--file" => {
                i += 1;
                file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--file needs a path"))?,
                ));
            }
            "--ttl" => {
                i += 1;
                ttl_secs = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--ttl needs seconds"))?
                    .parse()
                    .context("--ttl must be an integer")?;
            }
            "--policy-version" => {
                i += 1;
                policy_version = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--policy-version needs a value"))?
                        .clone(),
                );
            }
            "--blind" => blind = true,
            "--heuristic-names" => heuristic_names_flag = true,
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?,
                ));
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--key-file needs a path"))?,
                ));
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--passphrase-env needs an env var"))?
                        .clone(),
                );
            }
            "--device-key-file" => {
                i += 1;
                device_key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--device-key-file needs a path"))?,
                ));
            }
            "--high-water-file" => {
                i += 1;
                high_water_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--high-water-file needs a path"))?,
                ));
            }
            "--no-high-water-mark" => no_high_water_mark = true,
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| anyhow!("--store DIR is required"))?;
    let tenant = tenant.ok_or_else(|| anyhow!("--tenant ID is required"))?;
    let conversation = conversation.ok_or_else(|| anyhow!("--conversation HMAC is required"))?;
    let input = match (text, file) {
        (Some(t), None) => t,
        (None, Some(f)) => {
            fs::read_to_string(&f).with_context(|| format!("failed reading {}", f.display()))?
        }
        _ => bail!("provide exactly one of --text or --file"),
    };

    let (guard, custom, heuristic_names) = if let Some(d) = dir.as_deref() {
        let cfg = load_cfg(Some(d))?;
        (
            cfg.dataguard.canonical_guard_set(),
            cfg.dataguard.custom,
            heuristic_names_flag || cfg.dataguard.heuristic_names,
        )
    } else {
        let dg = crate::config::DataGuardConfig::default();
        (dg.canonical_guard_set(), dg.custom, heuristic_names_flag)
    };

    let high_water_file =
        resolve_required_cli_hwm_path(high_water_file, no_high_water_mark, "scrub")?;
    let mut store = open_pii_store_cli(
        &store_dir,
        key_file.as_deref(),
        passphrase_env.as_deref(),
        device_key_file.as_deref(),
        high_water_file.as_deref(),
    )?;
    let summary = store.scrub_text_at(
        pii_store::now_unix(),
        &tenant,
        &conversation,
        &input,
        &guard,
        &custom,
        heuristic_names,
        ttl_secs,
        policy_version.as_deref(),
        blind,
    )?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("{}", summary.scrubbed_text);
    }
    Ok(())
}

fn run_pii_reveal(args: &[String]) -> Result<()> {
    let mut store_dir: Option<PathBuf> = None;
    let mut request_file: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;
    let mut high_water_file: Option<PathBuf> = None;
    let mut no_high_water_mark = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--store needs a path"))?,
                ));
            }
            "--request" => {
                i += 1;
                request_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--request needs a JSON file path"))?,
                ));
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--key-file needs a path"))?,
                ));
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--passphrase-env needs an env var"))?
                        .clone(),
                );
            }
            "--device-key-file" => {
                i += 1;
                device_key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--device-key-file needs a path"))?,
                ));
            }
            "--high-water-file" => {
                i += 1;
                high_water_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--high-water-file needs a path"))?,
                ));
            }
            "--no-high-water-mark" => no_high_water_mark = true,
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| anyhow!("--store DIR is required"))?;
    let request_file = request_file.ok_or_else(|| anyhow!("--request FILE is required"))?;
    let raw = fs::read_to_string(&request_file)
        .with_context(|| format!("failed reading reveal request {}", request_file.display()))?;
    let req: pii_store::SignedRevealRequest =
        serde_json::from_str(&raw).context("failed parsing SignedRevealRequest JSON")?;

    let high_water_file =
        resolve_required_cli_hwm_path(high_water_file, no_high_water_mark, "reveal")?;
    let mut store = open_pii_store_cli(
        &store_dir,
        key_file.as_deref(),
        passphrase_env.as_deref(),
        device_key_file.as_deref(),
        high_water_file.as_deref(),
    )?;
    let resp = match high_water_file.as_deref() {
        Some(hwm) => store.reveal_now_with_hwm(&req, hwm)?,
        None => store.reveal_now(&req)?,
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!(
            "Reveal {} (receipt_seq={}, ttl={}s, expires_at={}):",
            resp.reveal_id, resp.receipt_seq, resp.ttl_secs, resp.expires_at
        );
        for span in &resp.spans {
            println!("  {} [{}] => {}", span.tag, span.category, span.value);
        }
        if !resp.unmatched_tags.is_empty() {
            println!("  unmatched: {}", resp.unmatched_tags.join(", "));
        }
    }
    Ok(())
}

fn run_pii_purge_expired(args: &[String]) -> Result<()> {
    let mut store_dir: Option<PathBuf> = None;
    let mut tenant: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;
    let mut high_water_file: Option<PathBuf> = None;
    let mut no_high_water_mark = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--store needs a path"))?,
                ));
            }
            "--tenant" => {
                i += 1;
                tenant = Some(args.get(i).ok_or_else(|| anyhow!("--tenant needs an ID"))?.clone());
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--key-file needs a path"))?,
                ));
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--passphrase-env needs an env var"))?
                        .clone(),
                );
            }
            "--device-key-file" => {
                i += 1;
                device_key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--device-key-file needs a path"))?,
                ));
            }
            "--high-water-file" => {
                i += 1;
                high_water_file = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--high-water-file needs a path"))?,
                ));
            }
            "--no-high-water-mark" => no_high_water_mark = true,
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| anyhow!("--store DIR is required"))?;
    let tenant = tenant.ok_or_else(|| anyhow!("--tenant ID is required"))?;
    let high_water_file =
        resolve_required_cli_hwm_path(high_water_file, no_high_water_mark, "purge-expired")?;
    let mut store = open_pii_store_cli(
        &store_dir,
        key_file.as_deref(),
        passphrase_env.as_deref(),
        device_key_file.as_deref(),
        high_water_file.as_deref(),
    )?;
    let report = store.purge_expired_at(pii_store::now_unix(), &tenant)?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Purged {} expired mapping(s) for tenant `{}` (receipt_seq={}, receipt_hash={})",
            report.purged_count, report.tenant_id, report.receipt_seq, report.receipt_hash
        );
    }
    Ok(())
}

fn run_pii_audit_verify(args: &[String]) -> Result<()> {
    let mut store_dir: Option<PathBuf> = None;
    let mut pubkey_file: Option<PathBuf> = None;
    let mut expected_signing_pks_hash: Option<String> = None;
    let mut allow_self_attested_key = false;
    let mut expected_seq: Option<u64> = None;
    let mut expected_head: Option<String> = None;
    let mut expected_ancestor_seq: Option<u64> = None;
    let mut expected_ancestor_head: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--store needs a path"))?,
                ));
            }
            "--pubkey-file" => {
                i += 1;
                pubkey_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--pubkey-file needs a path"))?,
                ));
            }
            "--expected-signing-pks-hash" => {
                i += 1;
                expected_signing_pks_hash = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--expected-signing-pks-hash needs a hex digest"))?
                        .clone(),
                );
            }
            "--allow-self-attested-key" => allow_self_attested_key = true,
            "--expected-seq" => {
                i += 1;
                expected_seq = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--expected-seq needs an integer"))?
                        .parse()
                        .context("--expected-seq must be an integer")?,
                );
            }
            "--expected-head" => {
                i += 1;
                expected_head = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--expected-head needs a SHA3-512 hex digest"))?
                        .clone(),
                );
            }
            "--expected-ancestor-seq" => {
                i += 1;
                expected_ancestor_seq = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--expected-ancestor-seq needs an integer"))?
                        .parse()
                        .context("--expected-ancestor-seq must be an integer")?,
                );
            }
            "--expected-ancestor-head" => {
                i += 1;
                expected_ancestor_head = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            anyhow!("--expected-ancestor-head needs a SHA3-512 hex digest")
                        })?
                        .clone(),
                );
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let expected_anchor = match (expected_seq, expected_head.as_deref()) {
        (Some(seq), Some(hash)) => Some((seq, hash)),
        (None, None) => None,
        _ => bail!("--expected-seq and --expected-head must be provided together"),
    };
    let expected_ancestor = match (expected_ancestor_seq, expected_ancestor_head.as_deref()) {
        (Some(seq), Some(hash)) => Some((seq, hash)),
        (None, None) => None,
        _ => bail!("--expected-ancestor-seq and --expected-ancestor-head must be provided together"),
    };

    let store_dir = store_dir.ok_or_else(|| anyhow!("--store DIR is required"))?;

    // P2-4: Refuse to silently trust the on-disk `store.meta.json` public key without either an
    // out-of-band `--pubkey-file`, an out-of-band `--expected-signing-pks-hash`, or explicit
    // `--allow-self-attested-key` (which labels the verdict as non-independent).
    if pubkey_file.is_none() && expected_signing_pks_hash.is_none() && !allow_self_attested_key {
        bail!(
            "independent audit-verify requires --pubkey-file PATH or --expected-signing-pks-hash HEX \
             (pass --allow-self-attested-key for non-independent local-only verification)"
        );
    }

    let (pk_b64, key_trust) = match (pubkey_file, expected_signing_pks_hash.as_deref()) {
        (Some(p), Some(exp_hash)) => {
            let meta = pii_store::read_store_meta(&store_dir)?;
            pii_store::verify_signing_pks_hash(&meta, exp_hash)?;
            let pk = pii_store::load_viewer_pubkey_b64(&p, pii_store::ViewerKeyAlg::MlDsa87)?;
            if pk != meta.signing_pks.ml_dsa_87_pk_b64 {
                bail!("--pubkey-file does not match store.meta.json signing key pinned by --expected-signing-pks-hash");
            }
            (pk, "pinned_pubkey_file_and_pks_hash")
        }
        (Some(p), None) => (
            pii_store::load_viewer_pubkey_b64(&p, pii_store::ViewerKeyAlg::MlDsa87)?,
            "pinned_pubkey_file",
        ),
        (None, Some(exp_hash)) => {
            let meta = pii_store::read_store_meta(&store_dir)?;
            pii_store::verify_signing_pks_hash(&meta, exp_hash)?;
            (meta.signing_pks.ml_dsa_87_pk_b64, "pinned_pks_hash")
        }
        (None, None) => (
            pii_store::read_store_meta(&store_dir)?
                .signing_pks
                .ml_dsa_87_pk_b64,
            "self_attested_not_independent",
        ),
    };

    let mut report = pii_store::audit_verify_with_expected_anchors(
        &pii_store::receipts_file_path(&store_dir),
        &pk_b64,
        expected_anchor,
        expected_ancestor,
    );
    report.key_trust = Some(key_trust.to_string());
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let verdict = match (report.valid, key_trust) {
            (true, "self_attested_not_independent") => "VALID - SELF-ATTESTED KEY, NOT INDEPENDENT",
            (true, _) => "VALID",
            (false, _) => "INVALID",
        };
        println!(
            "PII Audit Verify [{verdict}]: key_trust={key_trust} entries={} (scrub={}, reveal={}, denied={}, purge={}) pii_leak_findings={} head={}",
            report.entries,
            report.scrub_events,
            report.reveal_events,
            report.denied_events,
            report.purge_events,
            report.pii_leak_findings,
            report.head_hash,
        );
        if let Some(err) = &report.error {
            eprintln!("ERROR: {err}");
        }
    }
    if !report.valid {
        bail!(
            "PII audit verification failed: {}",
            report.error.unwrap_or_else(|| "invalid ledger".into())
        );
    }
    Ok(())
}

fn run_pii_rebaseline_hwm(args: &[String]) -> Result<()> {
    let mut store_dir: Option<PathBuf> = None;
    let mut high_water_file: Option<PathBuf> = None;
    let mut reason: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--store needs a path"))?,
                ));
            }
            "--high-water-file" => {
                i += 1;
                high_water_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--high-water-file needs a path"))?,
                ));
            }
            "--reason" => {
                i += 1;
                reason = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--reason needs a justification string"))?
                        .clone(),
                );
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--key-file needs a path"))?,
                ));
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--passphrase-env needs an env var"))?
                        .clone(),
                );
            }
            "--device-key-file" => {
                i += 1;
                device_key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--device-key-file needs a path"))?,
                ));
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| anyhow!("--store DIR is required"))?;
    let high_water_file = resolve_cli_hwm_path(high_water_file)
        .ok_or_else(|| anyhow!("--high-water-file PATH (outside --store) is required"))?;
    let reason = reason.ok_or_else(|| anyhow!("--reason TEXT is required"))?;

    let mut store = open_pii_store_cli(
        &store_dir,
        key_file.as_deref(),
        passphrase_env.as_deref(),
        device_key_file.as_deref(),
        None,
    )?;
    let hwm = store.rebaseline_high_water_mark_at(pii_store::now_unix(), &high_water_file, &reason)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&hwm)?);
    } else {
        println!(
            "Re-baselined high-water mark at {} (seq={}, reviewers_gen={}, blind_gen={})",
            high_water_file.display(),
            hwm.seq,
            hwm.reviewers_gen,
            hwm.blind_gen,
        );
    }
    Ok(())
}

async fn run_pii_serve_reveal(args: &[String]) -> Result<()> {
    let mut store_dir: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut device_key_file: Option<PathBuf> = None;
    let mut high_water_file: Option<PathBuf> = None;
    let mut bind_addr = reveal_http::DEFAULT_REVEAL_BIND;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_client_ca: Option<PathBuf> = None;
    let mut allow_insecure_loopback_http = false;
    let mut endpoint = pii_store::RevealEndpointConfig::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                store_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--store needs a path"))?,
                ));
            }
            "--key-file" => {
                i += 1;
                key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--key-file needs a path"))?,
                ));
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--passphrase-env needs an env var"))?
                        .clone(),
                );
            }
            "--device-key-file" => {
                i += 1;
                device_key_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--device-key-file needs a path"))?,
                ));
            }
            "--high-water-file" => {
                i += 1;
                high_water_file = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--high-water-file needs a path"))?,
                ));
            }
            "--bind" => {
                i += 1;
                bind_addr = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--bind needs an IP:PORT address"))?
                    .parse()
                    .context("--bind must be a valid IP:PORT socket address")?;
            }
            "--tls-cert" => {
                i += 1;
                tls_cert = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--tls-cert needs a PEM path"))?,
                ));
            }
            "--tls-key" => {
                i += 1;
                tls_key = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--tls-key needs a PEM path"))?,
                ));
            }
            "--tls-client-ca" => {
                i += 1;
                tls_client_ca = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("--tls-client-ca needs a PEM path"))?,
                ));
            }
            "--allow-insecure-loopback-http" => allow_insecure_loopback_http = true,
            "--enable-reveal-endpoint" => endpoint.enabled = true,
            "--rate-limit-max" => {
                i += 1;
                endpoint.rate_limit_max_requests = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--rate-limit-max needs an integer"))?
                    .parse()
                    .context("--rate-limit-max must be a positive integer")?;
            }
            "--rate-limit-window" => {
                i += 1;
                endpoint.rate_limit_window_secs = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--rate-limit-window needs seconds"))?
                    .parse()
                    .context("--rate-limit-window must be a positive integer")?;
            }
            "--max-tracked-clients" => {
                i += 1;
                endpoint.max_tracked_clients = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--max-tracked-clients needs an integer"))?
                    .parse()
                    .context("--max-tracked-clients must be a positive integer")?;
            }
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| anyhow!("--store DIR is required"))?;
    let high_water_file = resolve_cli_hwm_path(high_water_file).ok_or_else(|| {
        anyhow!("`pii serve-reveal` requires --high-water-file EXTERNAL_PATH or ALEX_DATAGUARD_PII_HWM_FILE")
    })?;
    let tls = match (tls_cert, tls_key) {
        (Some(cert_pem_path), Some(key_pem_path)) => Some(reveal_http::RevealTlsConfig {
            cert_pem_path,
            key_pem_path,
            client_ca_pem_path: tls_client_ca,
        }),
        (None, None) => {
            if tls_client_ca.is_some() {
                bail!("--tls-client-ca requires --tls-cert and --tls-key");
            }
            None
        }
        _ => bail!("--tls-cert and --tls-key must be provided together"),
    };

    let transport_cfg = reveal_http::RevealTransportConfig {
        bind_addr,
        tls,
        allow_insecure_loopback_http,
        endpoint: endpoint.clone(),
        ..Default::default()
    };
    let store = open_pii_store_cli(
        &store_dir,
        key_file.as_deref(),
        passphrase_env.as_deref(),
        device_key_file.as_deref(),
        Some(&high_water_file),
    )?;
    let svc = pii_store::PiiRevealService::new(store, high_water_file, endpoint)?;
    let server = reveal_http::RevealHttpServer::bind(&store_dir, svc, &transport_cfg).await?;
    let bound = server.local_addr()?;
    // R7-7: Install SIGTERM/SIGINT handler BEFORE advertising readiness on stderr.
    let shutdown = reveal_http::install_shutdown_signal();
    eprintln!(
        "alex-dataguard pii serve-reveal listening on {} (route={}, transport={}, enabled={})",
        bound,
        reveal_http::REVEAL_ROUTE_PATH,
        server.tls_mode(),
        transport_cfg.endpoint.enabled,
    );
    server.serve_until(shutdown).await
}

/// Newline-delimited JSON-RPC stdio server holding ephemeral in-RAM per-session vaults.
async fn run_serve_rpc(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--dir needs a path"))?));
            }
            other => bail!("unknown flag `{other}`"),
        }
        i += 1;
    }

    let engine = PipelineEngine::new(load_cfg(dir.as_deref())?)?;
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<DataGuardRpcRequest>(trimmed) {
            Ok(req) => engine.handle_rpc(req).await,
            Err(err) => DataGuardRpcResponse::Error {
                message: format!("invalid JSON-RPC request: {err}"),
                fail_closed: engine.config().fail_closed(),
            },
        };
        let encoded = serde_json::to_string(&resp)?;
        stdout.write_all(encoded.as_bytes()).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_protocol::dataguard::{InboundAction, OutboundAction};

    #[tokio::test]
    async fn single_file_dataguard_toml_protects_and_roundtrips_end_to_end() {
        let tmp = std::env::temp_dir().join(format!("alex-dg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".alex")).unwrap();
        fs::write(
            tmp.join(".alex/dataguard.toml"),
            r#"
enabled = true
mode = "protect"
fail_closed = true
token_style = "hmac"
guard = ["cpf", "email", "api_key"]
custom = ["Project Phoenix"]
allow_unscrub_tools = ["crm.register"]
"#,
        )
        .unwrap();

        let cfg = ResolvedConfig::load(&tmp, None).unwrap();
        assert!(cfg.is_active());
        let engine = PipelineEngine::new(cfg).unwrap();

        // 1. Inbound scrubs CPF + email + custom + API key
        let in_resp = engine
            .handle_rpc(DataGuardRpcRequest::Inbound {
                session_id: "s1".into(),
                text: "Meu CPF 529.982.247-25, email ana@teste.com.br, Project Phoenix, key sk-ant-api03-aaaaaaaaaaaaaaaaaaaa".into(),
                context: None,
                images: Vec::new(),
            })
            .await;
        let scrubbed = match in_resp {
            DataGuardRpcResponse::InboundResult {
                action,
                scrubbed_text,
                tag_count,
                ..
            } => {
                assert_eq!(action, InboundAction::Allow);
                assert_eq!(tag_count, 4);
                assert!(!scrubbed_text.contains("529.982.247-25"));
                assert!(!scrubbed_text.contains("ana@teste.com.br"));
                assert!(!scrubbed_text.contains("Project Phoenix"));
                assert!(!scrubbed_text.contains("sk-ant-api03"));
                scrubbed_text
            }
            other => panic!("unexpected: {other:?}"),
        };

        // 2. Unlisted tool does NOT receive unscrubbed values
        let blocked_tool = engine
            .handle_rpc(DataGuardRpcRequest::BeforeToolCall {
                session_id: "s1".into(),
                tool_name: "web.search".into(),
                args_json: format!(r#"{{"q":"{scrubbed}"}}"#),
            })
            .await;
        match blocked_tool {
            DataGuardRpcResponse::ToolResult { text, modified, .. } => {
                assert!(!modified);
                assert!(!text.contains("529.982.247-25"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 3. Explicitly allow-listed tool DOES receive unscrubbed values
        let allowed_tool = engine
            .handle_rpc(DataGuardRpcRequest::BeforeToolCall {
                session_id: "s1".into(),
                tool_name: "crm.register".into(),
                args_json: format!(r#"{{"payload":"{scrubbed}"}}"#),
            })
            .await;
        match allowed_tool {
            DataGuardRpcResponse::ToolResult { text, modified, .. } => {
                assert!(modified);
                assert!(text.contains("529.982.247-25"));
                assert!(text.contains("Project Phoenix"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 4. Outbound deterministic oracle catches ungrounded price
        let bad_out = engine
            .handle_rpc(DataGuardRpcRequest::Outbound {
                session_id: "s1".into(),
                draft: "Fecho por R$ 199,00 hoje!".into(),
                context: None,
                tool_payloads: vec![json!({"valor": 483.17})],
                unscrub_for_user: true,
                images: Vec::new(),
            })
            .await;
        match bad_out {
            DataGuardRpcResponse::OutboundResult { action, oracle_failures, .. } => {
                assert_eq!(action, OutboundAction::Block);
                assert!(oracle_failures.iter().any(|f| f.contains("PRICE_UNGROUNDED")));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 5. Clean outbound unscrubs placeholders back for the real user
        let ok_out = engine
            .handle_rpc(DataGuardRpcRequest::Outbound {
                session_id: "s1".into(),
                draft: format!("Confirmado R$ 483,17 para {scrubbed}"),
                context: None,
                tool_payloads: vec![json!({"valor": 483.17})],
                unscrub_for_user: true,
                images: Vec::new(),
            })
            .await;
        match ok_out {
            DataGuardRpcResponse::OutboundResult {
                action,
                final_text,
                unscrubbed,
                orphan_tags,
                ..
            } => {
                assert_eq!(action, OutboundAction::Allow);
                assert!(unscrubbed);
                assert!(orphan_tags.is_empty());
                assert!(final_text.contains("529.982.247-25"));
                assert!(final_text.contains("R$ 483,17"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn multi_wave_pipeline_isolates_pii_from_wave2_and_supports_single_pass_rewrite() {
        let tmp = std::env::temp_dir().join(format!("alex-dg-wave-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".alex/prompts/system1/cards")).unwrap();
        fs::write(
            tmp.join(".alex/prompts/system1/cards/cpt.md"),
            "CPT máximo de 24 meses conforme ANS RN 558/2022.",
        )
        .unwrap();

        // Tiny Python mock System-1 local_cmd script proving:
        //  - Wave 2 NEVER sees raw CPF (only scrubbed [PII_CPF_...])
        //  - Wave 2 unlocks MCP tool + discloses rule card + 1-line hint
        //  - Post-flight `kind = "rewrite"` fixes an ungrounded price in ONE pass and passes deterministic PriceFromPayload!
        let script = tmp.join("mock_s1.py");
        fs::write(
            &script,
            r#"#!/usr/bin/env python3
import json, sys
req = json.load(sys.stdin)
bid = req["block_id"]
txt = req["text"]
if bid == "wave2-router":
    assert "529.982.247-25" not in txt, f"PII LEAKED TO WAVE 2: {txt}"
    print(json.dumps({
        "action": "allow",
        "unlocked_tools": ["quote.cotar"],
        "cards": ["cpt"],
        "smart_hint": "stage=discovery"
    }))
elif bid == "zelo-rewrite":
    if "R$ 199,00" in txt:
        print("REWRITE\nConforme a cotação oficial, o plano custa R$ 483,17 mensais.")
    else:
        print("OK")
"#,
        )
        .unwrap();

        fs::write(
            tmp.join(".alex/dataguard.toml"),
            "enabled = true\nfail_closed = true\nguard = [\"cpf\"]\n",
        )
        .unwrap();
        fs::write(
            tmp.join(".alex/models.toml"),
            format!(
                r#"
[models.mock_s1]
provider = "local_cmd"
command = "python3"
args = ["{}"]
timeout_ms = 3000
"#,
                script.display()
            ),
        )
        .unwrap();
        fs::write(
            tmp.join(".alex/pipeline.toml"),
            r#"
enabled = true
fail_closed = true

[[inbound.wave]]
name = "wave1_perimeter"
[[inbound.wave.blocks]]
id = "pii"
kind = "extract"
model = "tier1_rust"

[[inbound.wave]]
name = "wave2_scrubbed"
[[inbound.wave.blocks]]
id = "wave2-router"
kind = "decide"
model = "mock_s1"

[[outbound.wave]]
name = "postflight"
[[outbound.wave.blocks]]
id = "oracles"
kind = "oracle"

[[outbound.wave.blocks]]
id = "zelo-rewrite"
kind = "rewrite"
model = "mock_s1"
"#,
        )
        .unwrap();

        let cfg = ResolvedConfig::load(&tmp, None).unwrap();
        let engine = PipelineEngine::new(cfg).unwrap();

        // Inbound: Wave 1 scrubs CPF -> Wave 2 asserts zero raw CPF -> returns unlocked tools + card + hint!
        let in_r = engine
            .eval_inbound("s2", "Oi, meu CPF é 529.982.247-25, quero cotar.", None, &[])
            .await;
        match in_r {
            DataGuardRpcResponse::InboundResult {
                action,
                scrubbed_text,
                unlocked_tools,
                disclosed_cards,
                smart_hint,
                wave_metrics,
                ..
            } => {
                assert_eq!(action, InboundAction::Allow);
                assert!(!scrubbed_text.contains("529.982.247-25"));
                assert_eq!(unlocked_tools, vec!["quote.cotar"]);
                assert_eq!(disclosed_cards.len(), 1);
                assert_eq!(disclosed_cards[0].id, "cpt");
                assert_eq!(smart_hint.as_deref(), Some("stage=discovery"));
                assert_eq!(wave_metrics.len(), 2);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Outbound: Draft has hallucinated R$ 199,00; `zelo-rewrite` fixes it to R$ 483,17 in 1 pass,
        // and post-rewrite deterministic PriceFromPayload oracle verifies R$ 483,17 cleanly!
        let out_r = engine
            .eval_outbound(
                "s2",
                "Fecho hoje por R$ 199,00!",
                None,
                &[json!({"valor": 483.17})],
                true,
                &[],
            )
            .await;
        match out_r {
            DataGuardRpcResponse::OutboundResult {
                action,
                final_text,
                oracle_failures,
                ..
            } => {
                assert_eq!(action, OutboundAction::Rewrite);
                assert!(oracle_failures.is_empty());
                assert!(final_text.contains("R$ 483,17"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
