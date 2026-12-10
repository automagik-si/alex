//! `alex-tools-js`: Production QuickJS-NG runtime for single-file `tools/*.js` (0 B Core bloat).
//!
//! Commands:
//!   alex-tools-js --alex-manifest
//!   alex-tools-js list [--dir PATH] [--locked] [--json]
//!   alex-tools-js schema <TOOL> [--dir PATH] [--locked] [--json]
//!   alex-tools-js disclose [--dir PATH] [--locked] [--json]
//!   alex-tools-js call <TOOL> --args JSON [--dir PATH] [--locked] [--fixture-example NAME] [--json]
//!   alex-tools-js serve-mcp [--dir PATH] [--locked]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use alex_tools_js::contract::{
    HostSessionContext, render_tail_tool_disclosure, static_dispatcher_tools,
};
use alex_tools_js::runtime::{
    DEFAULT_TOOL_TIMEOUT_MS, ToolExecutionOutcome, ToolRegistry, execute_tool_js_with_context,
};
use alex_tools_js::transport::{
    FixtureTransport, HttpTransport, LiveHttpTransport, SecretResolver, install_pq_provider,
};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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
            println!("alex-tools-js {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "tools-js",
                    "binary": "alex-tools-js",
                    "version": env!("CARGO_PKG_VERSION"),
                    "subcommands": ["tools-js"],
                    "description": "Production QuickJS-NG runtime for single-file tools/*.js with capability-scoped PQ HTTP egress, blind Arca secret injection, and tail schema disclosure",
                    "dispatcher_tools": ["tools_js_list", "tools_js_schema", "tools_js_call", "tools_js_reload"]
                }))?
            );
            Ok(())
        }
        Some("list") => run_list(&args[1..]),
        Some("schema") => run_schema(&args[1..]),
        Some("disclose") => run_disclose(&args[1..]),
        Some("call") => run_call(&args[1..]).await,
        Some("serve-mcp") => run_serve_mcp(&args[1..]).await,
        Some(other) => bail!(
            "unknown `alex-tools-js` subcommand `{other}` (expected: list | schema | disclose | call | serve-mcp)"
        ),
    }
}

fn print_help() {
    println!(
        "alex-tools-js {} — Production QuickJS-NG runtime for tools/*.js\n\n\
         USAGE:\n  \
           alex-tools-js list [--dir PATH] [--locked] [--json]\n  \
           alex-tools-js schema <TOOL> [--dir PATH] [--locked] [--json]\n  \
           alex-tools-js disclose [--dir PATH] [--locked] [--json]\n  \
           alex-tools-js call <TOOL> --args JSON [--dir PATH] [--locked] [--fixture-example NAME] [--session-phone PHONE] [--session-id ID] [--principal ID] [--channel NAME] [--host-context JSON] [--json]\n  \
           alex-tools-js serve-mcp [--dir PATH] [--locked] [--session-phone PHONE] [--session-id ID] [--principal ID] [--channel NAME] [--host-context JSON]",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_common_flags(args: &[String]) -> Result<(PathBuf, bool, bool, Vec<String>)> {
    let mut dir = std::env::current_dir().context("current dir")?;
    let mut locked = false;
    let mut json_out = false;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = PathBuf::from(args.get(i).context("--dir requires a path")?);
            }
            "--locked" => locked = true,
            "--json" => json_out = true,
            other if other.starts_with('-') => {
                bail!("unknown flag `{other}` (expected: --dir | --locked | --json)")
            }
            other => rest.push(other.to_string()),
        }
        i += 1;
    }
    Ok((dir, locked, json_out, rest))
}

fn run_list(args: &[String]) -> Result<()> {
    let (dir, locked, json_out, rest) = parse_common_flags(args)?;
    if !rest.is_empty() {
        bail!("unexpected positional arguments for `list`: {:?}", rest);
    }
    let reg = ToolRegistry::load(&dir, locked)?;
    let items: Vec<Value> = reg
        .list()
        .into_iter()
        .map(|t| {
            json!({
                "name": t.meta.name,
                "path": t.path,
                "sha256": t.sha256_prefixed,
                "description": t.meta.description,
                "egressHosts": t.meta.egress_hosts,
                "secrets": t.meta.secrets,
                "httpWrite": t.meta.http_write,
                "allowPiiUnscrub": t.meta.allow_pii_unscrub,
                "examplesCount": t.examples.len(),
            })
        })
        .collect();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "generation": reg.generation(),
                "tools": items,
            }))?
        );
    } else if items.is_empty() {
        println!("No tools/*.js found in {}", dir.display());
    } else {
        for t in reg.list() {
            let mode = if t.meta.http_write { "write" } else { "read-only" };
            println!(
                "{} ({mode}) — {} [{}]",
                t.meta.name, t.meta.description, t.sha256_prefixed
            );
        }
    }
    Ok(())
}

fn run_schema(args: &[String]) -> Result<()> {
    let (dir, locked, _, rest) = parse_common_flags(args)?;
    let name = rest.first().context("schema requires <TOOL>")?;
    let reg = ToolRegistry::load(&dir, locked)?;
    let tool = reg
        .get(name)
        .ok_or_else(|| anyhow!("unknown tool `{name}`"))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "name": tool.meta.name,
            "path": tool.path,
            "sha256": tool.sha256_prefixed,
            "description": tool.meta.description,
            "parameters": tool.meta.parameters,
            "egressHosts": tool.meta.egress_hosts,
            "secrets": tool.meta.secrets,
            "httpWrite": tool.meta.http_write,
            "allowPiiUnscrub": tool.meta.allow_pii_unscrub,
        }))?
    );
    Ok(())
}

fn run_disclose(args: &[String]) -> Result<()> {
    let (dir, locked, json_out, rest) = parse_common_flags(args)?;
    if !rest.is_empty() {
        bail!("unexpected positional arguments for `disclose`: {:?}", rest);
    }
    let reg = ToolRegistry::load(&dir, locked)?;
    let metas: Vec<_> = reg.list().into_iter().map(|t| &t.meta).collect();
    let disclosure = render_tail_tool_disclosure(reg.generation(), &metas);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "generation": reg.generation(),
                "dispatcherTools": static_dispatcher_tools(),
                "tailDisclosure": disclosure,
            }))?
        );
    } else {
        println!("{disclosure}");
    }
    Ok(())
}

fn host_session_from_env() -> HostSessionContext {
    HostSessionContext {
        session_id: std::env::var("ALEX_HOST_SESSION_ID").ok(),
        principal: std::env::var("ALEX_HOST_PRINCIPAL").ok(),
        channel: std::env::var("ALEX_HOST_CHANNEL").ok(),
        session_phone: std::env::var("ALEX_HOST_SESSION_PHONE").ok(),
    }
    .normalized()
}

fn parse_host_context_flag(raw: &str) -> Result<HostSessionContext> {
    let parsed: HostSessionContext =
        serde_json::from_str(raw).context("parsing --host-context JSON")?;
    Ok(parsed.normalized())
}

async fn run_call(args: &[String]) -> Result<()> {
    let mut dir = std::env::current_dir().context("current dir")?;
    let mut locked = false;
    let mut args_raw = "{}".to_string();
    let mut fixture_example: Option<String> = None;
    let mut secrets_dir: Option<PathBuf> = None;
    let mut timeout_ms = DEFAULT_TOOL_TIMEOUT_MS;
    let mut tool_name: Option<String> = None;
    let mut cli_host_ctx = HostSessionContext::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = PathBuf::from(args.get(i).context("--dir requires a path")?);
            }
            "--locked" => locked = true,
            "--args" => {
                i += 1;
                args_raw = args.get(i).context("--args requires JSON")?.clone();
            }
            "--fixture-example" => {
                i += 1;
                fixture_example = Some(args.get(i).context("--fixture-example requires a name")?.clone());
            }
            "--secrets-dir" => {
                i += 1;
                secrets_dir = Some(PathBuf::from(
                    args.get(i).context("--secrets-dir requires a path")?,
                ));
            }
            "--timeout-ms" => {
                i += 1;
                timeout_ms = args
                    .get(i)
                    .context("--timeout-ms requires a number")?
                    .parse::<u64>()?;
            }
            "--session-phone" => {
                i += 1;
                cli_host_ctx.session_phone =
                    Some(args.get(i).context("--session-phone requires a value")?.clone());
            }
            "--session-id" => {
                i += 1;
                cli_host_ctx.session_id =
                    Some(args.get(i).context("--session-id requires a value")?.clone());
            }
            "--principal" => {
                i += 1;
                cli_host_ctx.principal =
                    Some(args.get(i).context("--principal requires a value")?.clone());
            }
            "--channel" => {
                i += 1;
                cli_host_ctx.channel =
                    Some(args.get(i).context("--channel requires a value")?.clone());
            }
            "--host-context" => {
                i += 1;
                let parsed = parse_host_context_flag(
                    args.get(i).context("--host-context requires JSON")?,
                )?;
                cli_host_ctx = cli_host_ctx.with_overrides(&parsed);
            }
            "--json" => {}
            other if other.starts_with('-') => bail!("unknown flag `{other}`"),
            other => {
                if tool_name.is_none() {
                    tool_name = Some(other.to_string());
                } else {
                    bail!("unexpected positional arg `{other}`");
                }
            }
        }
        i += 1;
    }

    let name = tool_name.context("call requires <TOOL>")?;
    let reg = ToolRegistry::load(&dir, locked)?;
    let tool = reg
        .get(&name)
        .ok_or_else(|| anyhow!("unknown tool `{name}`"))?;
    let input_args: Value = serde_json::from_str(&args_raw).context("parsing --args JSON")?;
    let resolver = match secrets_dir {
        Some(d) => SecretResolver::with_dir(d),
        None => SecretResolver::default(),
    };

    let (transport, example_host_ctx): (Arc<dyn HttpTransport>, HostSessionContext) =
        if let Some(ex_name) = fixture_example {
            let ex = tool
                .examples
                .iter()
                .find(|e| e.name == ex_name)
                .ok_or_else(|| anyhow!("tool `{name}` has no inline example `{ex_name}`"))?;
            (
                Arc::new(FixtureTransport::new(ex.fixtures.clone(), resolver)),
                ex.host_context.clone().unwrap_or_default(),
            )
        } else {
            (
                Arc::new(LiveHttpTransport::new(resolver)?),
                host_session_from_env(),
            )
        };
    let effective_host_ctx = example_host_ctx.with_overrides(&cli_host_ctx);

    let outcome = execute_tool_js_with_context(
        tool,
        input_args,
        &effective_host_ctx,
        transport,
        Duration::from_millis(timeout_ms),
    )
    .await?;
    println!("{}", serde_json::to_string_pretty(&outcome)?);
    if matches!(outcome, ToolExecutionOutcome::Failed { .. }) {
        std::process::exit(1);
    }
    Ok(())
}

/// Static MCP JSON-RPC 2.0 stdio server (`initialize`, `tools/list`, `tools/call`).
/// Block 0 `tools/list` ALWAYS returns the 4 static dispatcher tools — NEVER mutating on hot-load!
async fn run_serve_mcp(args: &[String]) -> Result<()> {
    let mut dir = std::env::current_dir().context("current dir")?;
    let mut locked = false;
    let mut cli_host_ctx = HostSessionContext::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = PathBuf::from(args.get(i).context("--dir requires a path")?);
            }
            "--locked" => locked = true,
            "--session-phone" => {
                i += 1;
                cli_host_ctx.session_phone =
                    Some(args.get(i).context("--session-phone requires a value")?.clone());
            }
            "--session-id" => {
                i += 1;
                cli_host_ctx.session_id =
                    Some(args.get(i).context("--session-id requires a value")?.clone());
            }
            "--principal" => {
                i += 1;
                cli_host_ctx.principal =
                    Some(args.get(i).context("--principal requires a value")?.clone());
            }
            "--channel" => {
                i += 1;
                cli_host_ctx.channel =
                    Some(args.get(i).context("--channel requires a value")?.clone());
            }
            "--host-context" => {
                i += 1;
                let parsed = parse_host_context_flag(
                    args.get(i).context("--host-context requires JSON")?,
                )?;
                cli_host_ctx = cli_host_ctx.with_overrides(&parsed);
            }
            "--json" => {}
            other if other.starts_with('-') => {
                bail!("unknown flag `{other}` (expected: --dir | --locked | --session-phone | --session-id | --principal | --channel | --host-context)")
            }
            other => bail!("unexpected positional argument for `serve-mcp`: `{other}`"),
        }
        i += 1;
    }
    let pinned_host_ctx = host_session_from_env().with_overrides(&cli_host_ctx);
    let mut reg = ToolRegistry::load(&dir, locked)?;
    let transport: Arc<dyn HttpTransport> = Arc::new(LiveHttpTransport::new(SecretResolver::default())?);

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                write_json_line(&mut stdout, &err_resp).await?;
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications have no `id`; acknowledge silently.
        if req.get("id").is_none() {
            continue;
        }

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "alex-tools-js", "version": env!("CARGO_PKG_VERSION") }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": static_dispatcher_tools() }
            }),
            "tools/call" => {
                let call_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let call_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let effective_host_ctx = HostSessionContext::from_mcp_meta(params.get("_meta"))
                    .and_then(|meta_ctx| {
                        HostSessionContext::merge_with_pinned(&pinned_host_ctx, &meta_ctx)
                    });
                match effective_host_ctx {
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": format!("invalid host session metadata: {e:#}") }
                    }),
                    Ok(host_ctx) => {
                        let call_result = handle_dispatcher_call(
                            &mut reg,
                            Arc::clone(&transport),
                            call_name,
                            call_args,
                            &host_ctx,
                        )
                        .await;
                        match call_result {
                            Ok((payload, is_error)) => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": serde_json::to_string(&payload)? }],
                                    "isError": is_error
                                }
                            }),
                            Err(e) => json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32603, "message": format!("{e:#}") }
                            }),
                        }
                    }
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unknown method `{method}`") }
            }),
        };
        write_json_line(&mut stdout, &resp).await?;
    }
    Ok(())
}

async fn handle_dispatcher_call(
    reg: &mut ToolRegistry,
    transport: Arc<dyn HttpTransport>,
    call_name: &str,
    call_args: Value,
    host_ctx: &HostSessionContext,
) -> Result<(Value, bool)> {
    match call_name {
        "tools_js_list" => {
            let items: Vec<Value> = reg
                .list()
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.meta.name,
                        "description": t.meta.description,
                        "httpWrite": t.meta.http_write,
                        "sha256": t.sha256_prefixed,
                    })
                })
                .collect();
            Ok((json!({ "generation": reg.generation(), "tools": items }), false))
        }
        "tools_js_schema" => {
            let name = call_args
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("tools_js_schema requires `name`"))?;
            let tool = reg
                .get(name)
                .ok_or_else(|| anyhow!("unknown tool `{name}`"))?;
            Ok((
                json!({
                    "name": tool.meta.name,
                    "description": tool.meta.description,
                    "parameters": tool.meta.parameters,
                    "egressHosts": tool.meta.egress_hosts,
                    "httpWrite": tool.meta.http_write,
                    "sha256": tool.sha256_prefixed,
                }),
                false,
            ))
        }
        "tools_js_reload" => {
            let report = reg.reload()?;
            Ok((serde_json::to_value(report)?, false))
        }
        "tools_js_call" => {
            let name = call_args
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("tools_js_call requires `name`"))?;
            let args = call_args.get("args").cloned().unwrap_or_else(|| json!({}));
            let tool = reg
                .get(name)
                .ok_or_else(|| anyhow!("unknown tool `{name}`"))?;
            let outcome = execute_tool_js_with_context(
                tool,
                args,
                host_ctx,
                transport,
                Duration::from_millis(DEFAULT_TOOL_TIMEOUT_MS),
            )
            .await?;
            let is_err = matches!(outcome, ToolExecutionOutcome::Failed { .. });
            Ok((serde_json::to_value(outcome)?, is_err))
        }
        other => bail!("unknown dispatcher tool `{other}`"),
    }
}

async fn write_json_line(stdout: &mut tokio::io::Stdout, v: &Value) -> Result<()> {
    let mut line = serde_json::to_string(v)?;
    line.push('\n');
    stdout.write_all(line.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}
