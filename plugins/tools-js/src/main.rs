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
use alex_tools_js::guard::{
    ToolExecutionGuard, ToolGuardConfig, parse_idempotency_key_from_meta, validate_idempotency_key,
};
use alex_tools_js::runtime::{DEFAULT_TOOL_TIMEOUT_MS, ToolExecutionOutcome, ToolRegistry};
use alex_tools_js::transport::{
    FixtureTransport, HttpTransport, LiveHttpTransport, SecretResolver, ShadowGuardTransport,
    ShadowNetworkPolicy, install_pq_provider,
};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex as AsyncMutex, RwLock, Semaphore};
use tokio::task::JoinSet;

const MAX_CONCURRENT_MCP_CALLS: usize = 64;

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
           alex-tools-js call <TOOL> --args JSON [--dir PATH] [--locked] [--fixture-example NAME] [--session-phone PHONE] [--session-id ID] [--principal ID] [--channel NAME] [--host-context JSON] [--shadow-mode] [--shadow-block-hosts CSV] [--shadow-block-paths CSV] [--idempotency-dir PATH] [--idempotency-ttl-secs N] [--idempotency-key KEY] [--no-idempotency] [--json]\n  \
           alex-tools-js serve-mcp [--dir PATH] [--locked] [--session-phone PHONE] [--session-id ID] [--principal ID] [--channel NAME] [--host-context JSON] [--shadow-mode] [--shadow-block-hosts CSV] [--shadow-block-paths CSV] [--idempotency-dir PATH] [--idempotency-ttl-secs N] [--no-idempotency]",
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

fn outcome_to_payload(outcome: &ToolExecutionOutcome, idempotent_replay: bool) -> Result<Value> {
    let mut val = serde_json::to_value(outcome)?;
    if idempotent_replay
        && let Some(obj) = val.as_object_mut()
    {
        obj.insert("idempotentReplay".to_string(), json!(true));
    }
    Ok(val)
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
    let mut shadow_mode = false;
    let mut shadow_block_hosts: Option<String> = None;
    let mut shadow_block_paths: Option<String> = None;
    let mut idempotency_dir: Option<PathBuf> = None;
    let mut idempotency_ttl_secs: Option<u64> = None;
    let mut idempotency_key: Option<String> = None;
    let mut no_idempotency = false;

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
            "--shadow-mode" => shadow_mode = true,
            "--shadow-block-hosts" => {
                i += 1;
                shadow_block_hosts = Some(
                    args.get(i)
                        .context("--shadow-block-hosts requires a comma-separated host list")?
                        .clone(),
                );
            }
            "--shadow-block-paths" => {
                i += 1;
                shadow_block_paths = Some(
                    args.get(i)
                        .context("--shadow-block-paths requires a comma-separated path prefix list")?
                        .clone(),
                );
            }
            "--idempotency-dir" => {
                i += 1;
                idempotency_dir = Some(PathBuf::from(
                    args.get(i).context("--idempotency-dir requires a path")?,
                ));
            }
            "--idempotency-ttl-secs" => {
                i += 1;
                idempotency_ttl_secs = Some(
                    args.get(i)
                        .context("--idempotency-ttl-secs requires a number")?
                        .parse::<u64>()
                        .context("parsing --idempotency-ttl-secs")?,
                );
            }
            "--idempotency-key" => {
                i += 1;
                idempotency_key = Some(validate_idempotency_key(
                    args.get(i).context("--idempotency-key requires a value")?,
                )?);
            }
            "--no-idempotency" => no_idempotency = true,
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

    let shadow_policy = ShadowNetworkPolicy::from_env_and_flags(
        shadow_mode,
        shadow_block_hosts.as_deref(),
        shadow_block_paths.as_deref(),
    )?;
    let is_fixture_call = fixture_example.is_some();
    let mut guard_cfg = ToolGuardConfig::from_env_and_flags(
        no_idempotency || is_fixture_call,
        if is_fixture_call {
            None
        } else {
            idempotency_dir
        },
        idempotency_ttl_secs,
    )
    .with_shadow_mode(shadow_policy.is_active());
    if is_fixture_call {
        // Offline `--fixture-example` calls must never read or persist live idempotency state.
        guard_cfg.idempotency_enabled = false;
        guard_cfg.store_dir = None;
    }
    let guard = ToolExecutionGuard::new(guard_cfg);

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
                Arc::new(ShadowGuardTransport::new(
                    FixtureTransport::new(ex.fixtures.clone(), resolver),
                    shadow_policy,
                )),
                ex.host_context.clone().unwrap_or_default(),
            )
        } else {
            (
                Arc::new(LiveHttpTransport::new_with_options(
                    resolver,
                    false,
                    shadow_policy,
                )?),
                host_session_from_env(),
            )
        };
    let effective_host_ctx = example_host_ctx.with_overrides(&cli_host_ctx);

    let guarded = guard
        .execute(
            tool,
            input_args,
            &effective_host_ctx,
            idempotency_key.as_deref(),
            transport,
            Duration::from_millis(timeout_ms),
        )
        .await?;
    let payload = outcome_to_payload(&guarded.outcome, guarded.idempotent_replay)?;
    println!("{}", serde_json::to_string_pretty(&payload)?);
    if matches!(guarded.outcome, ToolExecutionOutcome::Failed { .. }) {
        std::process::exit(1);
    }
    Ok(())
}

/// Static MCP JSON-RPC 2.0 stdio server (`initialize`, `tools/list`, `tools/call`).
/// Block 0 `tools/list` ALWAYS returns the 4 static dispatcher tools — NEVER mutating on hot-load!
/// Concurrent `tools_js_call` requests dispatch in parallel across distinct sessions while
/// `ToolExecutionGuard` enforces per-session single-flight locking and write-tool idempotency.
async fn run_serve_mcp(args: &[String]) -> Result<()> {
    let mut dir = std::env::current_dir().context("current dir")?;
    let mut locked = false;
    let mut cli_host_ctx = HostSessionContext::default();
    let mut shadow_mode = false;
    let mut shadow_block_hosts: Option<String> = None;
    let mut shadow_block_paths: Option<String> = None;
    let mut idempotency_dir: Option<PathBuf> = None;
    let mut idempotency_ttl_secs: Option<u64> = None;
    let mut no_idempotency = false;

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
            "--shadow-mode" => shadow_mode = true,
            "--shadow-block-hosts" => {
                i += 1;
                shadow_block_hosts = Some(
                    args.get(i)
                        .context("--shadow-block-hosts requires a comma-separated host list")?
                        .clone(),
                );
            }
            "--shadow-block-paths" => {
                i += 1;
                shadow_block_paths = Some(
                    args.get(i)
                        .context("--shadow-block-paths requires a comma-separated path prefix list")?
                        .clone(),
                );
            }
            "--idempotency-dir" => {
                i += 1;
                idempotency_dir = Some(PathBuf::from(
                    args.get(i).context("--idempotency-dir requires a path")?,
                ));
            }
            "--idempotency-ttl-secs" => {
                i += 1;
                idempotency_ttl_secs = Some(
                    args.get(i)
                        .context("--idempotency-ttl-secs requires a number")?
                        .parse::<u64>()
                        .context("parsing --idempotency-ttl-secs")?,
                );
            }
            "--no-idempotency" => no_idempotency = true,
            "--json" => {}
            other if other.starts_with('-') => {
                bail!(
                    "unknown flag `{other}` (expected: --dir | --locked | --session-phone | --session-id | --principal | --channel | --host-context | --shadow-mode | --shadow-block-hosts | --shadow-block-paths | --idempotency-dir | --idempotency-ttl-secs | --no-idempotency)"
                )
            }
            other => bail!("unexpected positional argument for `serve-mcp`: `{other}`"),
        }
        i += 1;
    }
    let pinned_host_ctx = host_session_from_env().with_overrides(&cli_host_ctx);
    let shadow_policy = ShadowNetworkPolicy::from_env_and_flags(
        shadow_mode,
        shadow_block_hosts.as_deref(),
        shadow_block_paths.as_deref(),
    )?;
    let is_shadow_mode = shadow_policy.is_active();
    let reg = Arc::new(RwLock::new(ToolRegistry::load(&dir, locked)?));
    let transport: Arc<dyn HttpTransport> = Arc::new(LiveHttpTransport::new_with_options(
        SecretResolver::default(),
        false,
        shadow_policy,
    )?);
    let guard = Arc::new(ToolExecutionGuard::new(
        ToolGuardConfig::from_env_and_flags(no_idempotency, idempotency_dir, idempotency_ttl_secs)
            .with_shadow_mode(is_shadow_mode),
    ));

    let stdin = tokio::io::stdin();
    let stdout = Arc::new(AsyncMutex::new(tokio::io::stdout()));
    let call_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_MCP_CALLS));
    let mut lines = BufReader::new(stdin).lines();
    let mut in_flight: JoinSet<()> = JoinSet::new();

    while let Some(line) = lines.next_line().await? {
        while in_flight.try_join_next().is_some() {}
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
                write_json_line(&stdout, &err_resp).await?;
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

        if method == "tools/call" {
            let call_name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let call_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let effective_host_ctx = HostSessionContext::from_mcp_meta(params.get("_meta"))
                .and_then(|meta_ctx| {
                    HostSessionContext::merge_with_pinned(&pinned_host_ctx, &meta_ctx)
                });
            let idempotency_key = parse_idempotency_key_from_meta(params.get("_meta"));
            match (effective_host_ctx, idempotency_key) {
                (Err(e), _) => {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": format!("invalid host session metadata: {e:#}") }
                    });
                    write_json_line(&stdout, &resp).await?;
                    continue;
                }
                (_, Err(e)) => {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": format!("invalid idempotency metadata: {e:#}") }
                    });
                    write_json_line(&stdout, &resp).await?;
                    continue;
                }
                (Ok(host_ctx), Ok(explicit_idem_key)) => {
                    if call_name == "tools_js_call" {
                        let permit = Arc::clone(&call_sem)
                            .acquire_owned()
                            .await
                            .context("acquiring concurrent MCP call permit")?;
                        let reg_task = Arc::clone(&reg);
                        let transport_task = Arc::clone(&transport);
                        let guard_task = Arc::clone(&guard);
                        let stdout_task = Arc::clone(&stdout);
                        in_flight.spawn(async move {
                            let _permit = permit;
                            let call_result = handle_tools_js_call(
                                reg_task,
                                transport_task,
                                guard_task,
                                call_args,
                                &host_ctx,
                                explicit_idem_key.as_deref(),
                            )
                            .await;
                            let resp = dispatcher_result_to_rpc(id, call_result);
                            let _ = write_json_line(&stdout_task, &resp).await;
                        });
                        continue;
                    }
                    let call_result =
                        handle_meta_dispatcher_call(&reg, &call_name, call_args).await;
                    let resp = dispatcher_result_to_rpc(id, call_result);
                    write_json_line(&stdout, &resp).await?;
                    continue;
                }
            }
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
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unknown method `{method}`") }
            }),
        };
        write_json_line(&stdout, &resp).await?;
    }

    // Drain every in-flight `tools_js_call` before shutting down on EOF.
    while in_flight.join_next().await.is_some() {}
    Ok(())
}

fn dispatcher_result_to_rpc(id: Value, call_result: Result<(Value, bool)>) -> Value {
    match call_result {
        Ok((payload, is_error)) => match serde_json::to_string(&payload) {
            Ok(text) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_error
                }
            }),
            Err(e) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32603, "message": format!("serializing tool result: {e:#}") }
            }),
        },
        Err(e) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32603, "message": format!("{e:#}") }
        }),
    }
}

async fn handle_meta_dispatcher_call(
    reg: &RwLock<ToolRegistry>,
    call_name: &str,
    call_args: Value,
) -> Result<(Value, bool)> {
    match call_name {
        "tools_js_list" => {
            let guard = reg.read().await;
            let items: Vec<Value> = guard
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
            Ok((
                json!({ "generation": guard.generation(), "tools": items }),
                false,
            ))
        }
        "tools_js_schema" => {
            let name = call_args
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("tools_js_schema requires `name`"))?;
            let guard = reg.read().await;
            let tool = guard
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
            let mut guard = reg.write().await;
            let report = guard.reload()?;
            Ok((serde_json::to_value(report)?, false))
        }
        other => bail!("unknown dispatcher tool `{other}`"),
    }
}

async fn handle_tools_js_call(
    reg: Arc<RwLock<ToolRegistry>>,
    transport: Arc<dyn HttpTransport>,
    guard: Arc<ToolExecutionGuard>,
    call_args: Value,
    host_ctx: &HostSessionContext,
    explicit_idempotency_key: Option<&str>,
) -> Result<(Value, bool)> {
    let name = call_args
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("tools_js_call requires `name`"))?;
    let args = call_args.get("args").cloned().unwrap_or_else(|| json!({}));
    let tool = {
        let reg_guard = reg.read().await;
        reg_guard
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow!("unknown tool `{name}`"))?
    };
    let guarded = guard
        .execute(
            &tool,
            args,
            host_ctx,
            explicit_idempotency_key,
            transport,
            Duration::from_millis(DEFAULT_TOOL_TIMEOUT_MS),
        )
        .await?;
    let is_err = matches!(guarded.outcome, ToolExecutionOutcome::Failed { .. });
    let payload = outcome_to_payload(&guarded.outcome, guarded.idempotent_replay)?;
    Ok((payload, is_err))
}

async fn write_json_line(stdout: &AsyncMutex<tokio::io::Stdout>, v: &Value) -> Result<()> {
    let mut line = serde_json::to_string(v)?;
    line.push('\n');
    let mut out = stdout.lock().await;
    out.write_all(line.as_bytes()).await?;
    out.flush().await?;
    Ok(())
}
