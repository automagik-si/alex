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
mod oracles;
mod pipeline;
mod tag;
mod templates;
mod util;

use std::fs;
use std::path::{Path, PathBuf};

use alex_protocol::dataguard::{DataGuardRpcRequest, DataGuardRpcResponse};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::belt::detect_filtered;
use crate::combine::combine;
use crate::config::{ResolvedConfig, default_global_alex_dir};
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
                    "scrub", "clean", "eval-inbound", "eval-outbound", "serve-rpc"
                ],
                "templates": templates::list_templates().iter().map(|t| t.id).collect::<Vec<_>>(),
                "rpc_protocol_version": alex_protocol::dataguard::DATAGUARD_RPC_VERSION,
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
           alex-dataguard serve-rpc [--dir PATH]\n\n\
         Config files (zero ceremony, project .alex/ overlays ~/.alex/):\n  \
           .alex/dataguard.toml        PII/secret shield & guard list\n  \
           .alex/models.toml           Register any custom System-1 model\n  \
           .alex/pipeline.toml         Compose parallel/sequential inbound & outbound waves\n  \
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
