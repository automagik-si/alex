//! `alex-bridges` — Local compatibility proxies for official external CLIs (`codex`, `claude`) (RFC 0001 §6).

use std::path::PathBuf;

use alex_agentd::alex_llm::{DEFAULT_BASE_URL, DEFAULT_MODEL, ThinkingLevel};
use alex_serve::daemon::{DaemonConfig, ServerMode, start_daemon};
use alex_serve::default_alex_data_dir;
use anyhow::{Context, Result, bail};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    alex_agentd::alex_llm::install_pq_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_root_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-bridges {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "bridges",
                    "binary": "alex-bridges",
                    "version": env!("CARGO_PKG_VERSION"),
                    "subcommands": ["bridges", "codex", "claude"],
                    "description": "Local compatibility proxies for official external CLIs (codex, claude)"
                }))?
            );
            Ok(())
        }
        Some("codex") => run_codex_client(&args[1..]).await,
        Some("claude") => run_claude_client(&args[1..]).await,
        Some(other) => bail!("unknown `alex-bridges` subcommand `{other}` (expected: codex | claude)"),
    }
}

fn print_root_help() {
    println!(
        "alex-bridges {} — Local CLI proxies for Codex & Claude Code\n\n\
         USAGE:\n  \
           alex codex [OPTIONS] [-- CODEX_ARGS...]     launch official `codex` TUI on ephemeral Alex server\n  \
           alex claude [OPTIONS] [-- CLAUDE_ARGS...]   launch official `claude` CLI on ephemeral Anthropic bridge\n\n\
         Run `alex codex --help` or `alex claude --help` for full proxy options.",
        env!("CARGO_PKG_VERSION")
    );
}

/// Launch the official `codex` TUI pointed at an ephemeral in-process `alex-serve` (`ws://127.0.0.1:<port>`).
async fn run_codex_client(raw: &[String]) -> Result<()> {
    let cwd = std::env::current_dir().context("current dir")?;
    let mut work_cwd: Option<PathBuf> = None;
    let mut model: Option<String> = None;
    let mut thinking: Option<ThinkingLevel> = None;
    let mut base_url: Option<String> = None;
    let mut api_key_env: Option<String> = None;
    let mut codex_bin = std::env::var("ALEX_CODEX_BIN").unwrap_or_else(|_| "codex".into());
    let mut extra_codex_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            raw.get(*idx)
                .cloned()
                .with_context(|| format!("{flag} requires a value"))
        };
        match arg {
            "-h" | "--help" => {
                println!(
                    "USAGE:\n  \
                       alex codex [OPTIONS] [-- CODEX_ARGS...]\n\n\
                     Launch the official Codex CLI TUI connected over WebSocket to an ephemeral\n\
                     in-process `alex app-server` (powered by Alex + native multimodal).\n\n\
                     OPTIONS:\n  \
                       -m, --model <ID>         Alex model alias (default: ALEX_MODEL or {DEFAULT_MODEL})\n  \
                       --thinking, --effort <L> off | low | medium | high | xhigh (default: high)\n  \
                       --base-url <URL>         Upstream OpenAI-compatible base URL (default: {DEFAULT_BASE_URL})\n  \
                       --api-key-env <VAR>      Env var holding API key\n  \
                       --cwd <DIR>              Workspace directory (default: current dir)\n  \
                       --codex-bin <PATH>       Override `codex` binary path (default: codex)\n  \
                       -- <ARGS...>             Forward remaining flags directly to `codex`"
                );
                return Ok(());
            }
            "--" => {
                extra_codex_args.extend(raw[i + 1..].iter().cloned());
                break;
            }
            "-m" | "--model" => model = Some(next(&mut i, arg)?),
            "--thinking" | "--effort" => thinking = Some(ThinkingLevel::parse(&next(&mut i, arg)?)?),
            "--base-url" => base_url = Some(next(&mut i, arg)?),
            "--api-key-env" => api_key_env = Some(next(&mut i, arg)?),
            "--cwd" => work_cwd = Some(PathBuf::from(next(&mut i, arg)?)),
            "--codex-bin" => codex_bin = next(&mut i, arg)?,
            other => extra_codex_args.push(other.to_string()),
        }
        i += 1;
    }

    let workspace = work_cwd.unwrap_or(cwd);
    let runtime_dir = default_alex_data_dir()
        .join("runtime")
        .join("codex-bridge")
        .join(format!("p-{}", std::process::id()));
    let mut cfg = DaemonConfig::from_defaults(runtime_dir.clone(), workspace.clone());
    cfg.mode = ServerMode::AppServer;
    cfg.listen_addr = Some("127.0.0.1:0".parse().expect("loopback addr"));
    cfg.lifeline_stdin = false;
    if let Some(m) = model {
        cfg.model = m;
    }
    if let Some(t) = thinking {
        cfg.thinking = t;
    }
    if let Some(u) = base_url {
        cfg.base_url = u;
    }
    cfg.api_key_env = api_key_env;

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = start_daemon(cfg, shutdown_rx).await?;
    let addr = handle
        .listen_addr
        .context("ephemeral alex app-server did not bind TCP port")?;
    let ws_url = format!("ws://{addr}");

    let status = tokio::process::Command::new(&codex_bin)
        .arg("--remote")
        .arg(&ws_url)
        .args(&extra_codex_args)
        .current_dir(&workspace)
        .status()
        .await;

    let _ = shutdown_tx.send(true);
    handle.wait().await;
    let _ = std::fs::remove_dir_all(&runtime_dir);

    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "could not find `{codex_bin}` on PATH. Install the official Codex CLI (`npm i -g @openai/codex` or `brew install codex`), or run `alex app-server --listen ws://127.0.0.1:8787` manually."
            );
        }
        Err(e) => Err(e).with_context(|| format!("launching `{codex_bin} --remote {ws_url}`")),
    }
}

/// Launch the official `claude` (Claude Code) CLI pointed at an ephemeral in-process
/// `alex-serve` Anthropic `/v1/messages` bridge.
async fn run_claude_client(raw: &[String]) -> Result<()> {
    let cwd = std::env::current_dir().context("current dir")?;
    let mut work_cwd: Option<PathBuf> = None;
    let mut model: Option<String> = None;
    let mut thinking: Option<ThinkingLevel> = None;
    let mut base_url: Option<String> = None;
    let mut api_key_env: Option<String> = None;
    let mut claude_bin = std::env::var("ALEX_CLAUDE_BIN").unwrap_or_else(|_| "claude".into());
    let mut extra_claude_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            raw.get(*idx)
                .cloned()
                .with_context(|| format!("{flag} requires a value"))
        };
        match arg {
            "-h" | "--help" => {
                println!(
                    "USAGE:\n  \
                       alex claude [OPTIONS] [-- CLAUDE_ARGS...]\n\n\
                     Launch the official Claude Code CLI routed through an ephemeral in-process\n\
                     `alex app-server` Anthropic `/v1/messages` bridge (with Full-Think replay,\n\
                     dynamic context clamping, and native multimodal).\n\n\
                     OPTIONS:\n  \
                       -m, --model <ID>         Alex model alias (default: ALEX_MODEL or {DEFAULT_MODEL})\n  \
                       --thinking, --effort <L> off | low | medium | high | xhigh (default: high)\n  \
                       --base-url <URL>         Upstream OpenAI-compatible base URL (default: {DEFAULT_BASE_URL})\n  \
                       --api-key-env <VAR>      Env var holding API key\n  \
                       --cwd <DIR>              Workspace directory (default: current dir)\n  \
                       --claude-bin <PATH>      Override `claude` binary path (default: claude)\n  \
                       -- <ARGS...>             Forward remaining flags directly to `claude`"
                );
                return Ok(());
            }
            "--" => {
                extra_claude_args.extend(raw[i + 1..].iter().cloned());
                break;
            }
            "-m" | "--model" => model = Some(next(&mut i, arg)?),
            "--thinking" | "--effort" => thinking = Some(ThinkingLevel::parse(&next(&mut i, arg)?)?),
            "--base-url" => base_url = Some(next(&mut i, arg)?),
            "--api-key-env" => api_key_env = Some(next(&mut i, arg)?),
            "--cwd" => work_cwd = Some(PathBuf::from(next(&mut i, arg)?)),
            "--claude-bin" => claude_bin = next(&mut i, arg)?,
            other => extra_claude_args.push(other.to_string()),
        }
        i += 1;
    }

    let workspace = work_cwd.unwrap_or(cwd);
    let runtime_dir = default_alex_data_dir()
        .join("runtime")
        .join("claude-bridge")
        .join(format!("p-{}", std::process::id()));
    let mut cfg = DaemonConfig::from_defaults(runtime_dir.clone(), workspace.clone());
    cfg.mode = ServerMode::AppServer;
    cfg.listen_addr = Some("127.0.0.1:0".parse().expect("loopback addr"));
    cfg.lifeline_stdin = false;
    if let Some(m) = model {
        cfg.model = m;
    }
    if let Some(t) = thinking {
        cfg.thinking = t;
    }
    if let Some(u) = base_url {
        cfg.base_url = u;
    }
    cfg.api_key_env = api_key_env;
    let chosen_model = cfg.model.clone();

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = start_daemon(cfg, shutdown_rx).await?;
    let addr = handle
        .listen_addr
        .context("ephemeral alex app-server did not bind TCP port")?;
    let http_url = format!("http://{addr}");

    let status = tokio::process::Command::new(&claude_bin)
        .args(&extra_claude_args)
        .current_dir(&workspace)
        .env("ANTHROPIC_BASE_URL", &http_url)
        .env("ANTHROPIC_AUTH_TOKEN", &handle.token)
        .env("ANTHROPIC_API_KEY", &handle.token)
        .env("ANTHROPIC_MODEL", &chosen_model)
        .env("ANTHROPIC_DEFAULT_SONNET_MODEL", &chosen_model)
        .env("ANTHROPIC_DEFAULT_OPUS_MODEL", &chosen_model)
        .env("ANTHROPIC_DEFAULT_HAIKU_MODEL", "alex-eco")
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        .status()
        .await;

    let _ = shutdown_tx.send(true);
    handle.wait().await;
    let _ = std::fs::remove_dir_all(&runtime_dir);

    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "could not find `{claude_bin}` on PATH. Install Claude Code (`npm i -g @anthropic-ai/claude-code`), or point any Anthropic client at `alex app-server --listen 127.0.0.1:8787`."
            );
        }
        Err(e) => Err(e).with_context(|| format!("launching `{claude_bin}` against {http_url}")),
    }
}
