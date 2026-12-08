use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use alex_workflow::catalog::{WorkflowCatalog, parse_static_meta, strip_export_meta};
use alex_workflow::protocol::{
    AgentCallRequest, CoreToPlugin, MAX_PARENT_PROJECTION_BYTES, PluginToCore,
    parse_agent_json_output, write_journal_and_project,
};
use alex_workflow::runtime::{WorkflowHost, execute_workflow_js};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    match cmd {
        "help" | "-h" | "--help" => {
            print_help();
            Ok(())
        }
        "--version" | "-V" | "version" => {
            println!("alex-workflow {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "--alex-manifest" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "workflow",
                    "binary": "alex-workflow",
                    "version": env!("CARGO_PKG_VERSION"),
                    "subcommands": ["workflow", "workflows"],
                    "description": "Dynamic semi-deterministic 6-primitive JS workflows (embedded QuickJS-NG, zero external runtime)",
                    "runtime": "quickjs-ng",
                    "primitives": ["args", "agent", "parallel", "pipeline", "phase", "log"],
                    "discovery": [".alex/workflows/*.js", "~/.alex/workflows/*.js"],
                }))?
            );
            Ok(())
        }
        "list" => cmd_list(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "validate" => cmd_validate(&args[1..]),
        "serve-rpc" => cmd_serve_rpc().await,
        other => bail!("unknown alex-workflow subcommand `{other}`; run `alex-workflow --help`"),
    }
}

fn print_help() {
    println!(
        "alex-workflow {} — Native Rust dynamic workflow plugin (embedded QuickJS-NG)\n\n\
         Usage:\n\
           alex-workflow list [--cwd <dir>] [--json]\n\
           alex-workflow inspect <name> [--cwd <dir>] [--json]\n\
           alex-workflow validate <path-or-name> [--cwd <dir>]\n\
           alex-workflow serve-rpc              # stdio JSON-RPC bridge invoked by Alex Core\n\n\
         Discovery:\n\
           1. <cwd>/.alex/workflows/<name>.js\n\
           2. ~/.alex/workflows/<name>.js (or $ALEX_WORKFLOWS_DIR)\n\
           Byte-identical duplicates deduplicate; divergent collisions fail closed.",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_cwd_and_json(args: &[String]) -> (PathBuf, bool, Vec<String>) {
    let mut cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut as_json = false;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cwd" if i + 1 < args.len() => {
                cwd = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            other => {
                rest.push(other.to_string());
                i += 1;
            }
        }
    }
    (cwd, as_json, rest)
}

fn cmd_list(args: &[String]) -> Result<()> {
    let (cwd, as_json, _) = parse_cwd_and_json(args);
    let cat = WorkflowCatalog::discover(&cwd);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "workflows": cat.list(),
                "collisions": cat.collisions(),
            }))?
        );
        return Ok(());
    }
    for w in cat.list() {
        println!(
            "{:<24} ({:<7})  {}",
            w.name,
            w.source.label(),
            w.meta.description
        );
    }
    for c in cat.collisions() {
        eprintln!("COLLISION: {c}");
    }
    if cat.list().is_empty() && cat.collisions().is_empty() {
        println!("No workflows found in .alex/workflows/ or ~/.alex/workflows/.");
    }
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<()> {
    let (cwd, as_json, rest) = parse_cwd_and_json(args);
    let Some(name) = rest.first() else {
        bail!("usage: alex-workflow inspect <name> [--cwd <dir>] [--json]");
    };
    let cat = WorkflowCatalog::discover(&cwd);
    let entry = cat.resolve(name)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(entry)?);
    } else {
        println!("name:        {}", entry.name);
        println!("source:      {} ({})", entry.source.label(), entry.source.path().display());
        println!("sha256:      {}", entry.sha256);
        println!("description: {}", entry.meta.description);
        if !entry.meta.when_to_use.is_empty() {
            println!("whenToUse:   {}", entry.meta.when_to_use);
        }
        if !entry.meta.phases.is_empty() {
            println!("phases:");
            for p in &entry.meta.phases {
                println!("  - {}: {}", p.title, p.detail);
            }
        }
    }
    Ok(())
}

fn cmd_validate(args: &[String]) -> Result<()> {
    let (cwd, _, rest) = parse_cwd_and_json(args);
    let Some(target) = rest.first() else {
        bail!("usage: alex-workflow validate <path-or-name> [--cwd <dir>]");
    };
    let path = {
        let p = PathBuf::from(target);
        if p.is_file() {
            p
        } else {
            let cat = WorkflowCatalog::discover(&cwd);
            cat.resolve(target)?.source.path().to_path_buf()
        }
    };
    let src = std::fs::read_to_string(&path)
        .with_context(|| format!("reading workflow {}", path.display()))?;
    let meta = parse_static_meta(&src)
        .with_context(|| format!("missing or invalid static `export const meta = {{ ... }}` in {}", path.display()))?;
    let body = strip_export_meta(&src);
    // Syntax-compile inside QuickJS-NG without executing a single line of user code.
    let rt = rquickjs::Runtime::new()?;
    let ctx = rquickjs::Context::full(&rt)?;
    ctx.with(|ctx| -> Result<()> {
        let wrapper = format!(
            "(async function(args, agent, parallel, pipeline, phase, log) {{\n{body}\n}})"
        );
        let _: rquickjs::Function = ctx
            .eval(wrapper)
            .map_err(|e| anyhow::anyhow!("JS syntax error in {}: {e}", path.display()))?;
        Ok(())
    })?;
    println!(
        "OK: {} (name={}, phases={})",
        path.display(),
        meta.name,
        meta.phases.len()
    );
    Ok(())
}

/// Newline-delimited JSON-RPC stdio server driven by Alex Core's `task` dispatcher.
async fn cmd_serve_rpc() -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<PluginToCore>();

    let writer_task = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(msg) = out_rx.recv().await {
            if let Ok(line) = serde_json::to_string(&msg) {
                let _ = stdout.write_all(line.as_bytes()).await;
                let _ = stdout.write_all(b"\n").await;
                let _ = stdout.flush().await;
            }
        }
    });

    // Wait for initial `Run` frame.
    let first_line = lines
        .next_line()
        .await?
        .context("alex-workflow serve-rpc closed before receiving Run request")?;
    let CoreToPlugin::Run {
        workflow_path,
        args,
        journal_path,
    } = serde_json::from_str::<CoreToPlugin>(&first_line)
        .context("parsing initial Run RPC frame")?
    else {
        bail!("expected initial `run` frame on stdin");
    };

    let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Option<Value>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Background reader dispatching concurrent `AgentResult` frames to awaiting `agent()` promises.
    let pending_reader = pending.clone();
    let reader_task = tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(CoreToPlugin::AgentResult {
                id,
                ok,
                value,
                raw_text,
                ..
            }) = serde_json::from_str::<CoreToPlugin>(trimmed)
                && let Some(tx) = pending_reader.lock().ok().and_then(|mut m| m.remove(&id))
            {
                let resolved = if !ok {
                    None
                } else if let Some(v) = value {
                    Some(v)
                } else if let Some(raw) = raw_text {
                    parse_agent_json_output(&raw).or(Some(Value::String(raw)))
                } else {
                    None
                };
                let _ = tx.send(resolved);
            }
        }
        // Unblock any still-pending waiters cleanly if stdin closes.
        if let Ok(mut map) = pending_reader.lock() {
            for (_, tx) in map.drain() {
                let _ = tx.send(None);
            }
        }
    });

    let src = match std::fs::read_to_string(&workflow_path) {
        Ok(s) => s,
        Err(e) => {
            let _ = out_tx.send(PluginToCore::Done {
                ok: false,
                projection: json!({ "ok": false, "error": format!("reading workflow {workflow_path}: {e}") }),
                journal_path: None,
                truncated: false,
                error: Some(format!("reading workflow {workflow_path}: {e}")),
            });
            drop(out_tx);
            let _ = writer_task.await;
            reader_task.abort();
            return Ok(());
        }
    };

    let tx_phase = out_tx.clone();
    let tx_log = out_tx.clone();
    let tx_agent = out_tx.clone();
    let pending_cb = pending.clone();

    let host = WorkflowHost {
        on_phase: Arc::new(move |title| {
            let _ = tx_phase.send(PluginToCore::Phase { title });
        }),
        on_log: Arc::new(move |message| {
            let _ = tx_log.send(PluginToCore::Log { message });
        }),
        on_agent: Arc::new(move |req: AgentCallRequest| {
            let tx_a = tx_agent.clone();
            let pend = pending_cb.clone();
            Box::pin(async move {
                let id = req.id;
                let (res_tx, res_rx) = oneshot::channel();
                if let Ok(mut map) = pend.lock() {
                    map.insert(id, res_tx);
                }
                tx_a.send(PluginToCore::AgentCall { request: req })
                    .map_err(|e| anyhow::anyhow!("RPC channel closed: {e}"))?;
                Ok(res_rx.await.unwrap_or(None))
            })
        }),
    };

    match execute_workflow_js(&src, args, host).await {
        Ok(full_val) => {
            let jpath = journal_path.as_deref().map(Path::new);
            let (projection, written, truncated) =
                write_journal_and_project(&full_val, jpath, MAX_PARENT_PROJECTION_BYTES)?;
            let ok = full_val.get("ok").and_then(Value::as_bool).unwrap_or(true);
            let _ = out_tx.send(PluginToCore::Done {
                ok,
                projection,
                journal_path: written.map(|p| p.display().to_string()),
                truncated,
                error: None,
            });
        }
        Err(e) => {
            let err_msg = format!("{e:#}");
            let _ = out_tx.send(PluginToCore::Done {
                ok: false,
                projection: json!({ "ok": false, "error": err_msg }),
                journal_path: None,
                truncated: false,
                error: Some(err_msg),
            });
        }
    }

    drop(out_tx);
    reader_task.abort();
    let _ = writer_task.await;
    Ok(())
}
