//! `alex`: Automagik-native headless coding & multimodal agent runtime.
//!
//!   alex login [--api-key KEY] [--create] [--no-browser]
//!   alex whoami [--json]
//!   alex logout
//!   alex update [--edge] [--version TAG] [--check] [--force] [--prefix DIR] [--json]
//!   alex models [--base-url URL] [--json]
//!   alex [run] [--model M] [--base-url URL] [--thinking off|low|medium|high|xhigh]
//!              [--effort LEVEL] [--max-tokens N] [--max-turns N] [--max-parallel N]
//!              [--yolo] [--headless] [--visual-qc] [--no-tools] [--no-subagents]
//!              [--system TEXT] [--cwd DIR] [--sessions-dir DIR] [--output-json PATH]
//!              [--quiet] [--prompt-file PATH | -p TEXT | PROMPT]
//!   alex tui [--restart]   legacy microVM TUI attach
//!   alex stop              stop the legacy microVM

use std::io::{IsTerminal, Read};
use std::path::PathBuf;
#[cfg(feature = "legacy-microvm")]
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, DEFAULT_BASE_URL, DEFAULT_MAX_TOKENS, DEFAULT_MODEL, ThinkingLevel,
    default_max_parallel_for_model, resolve_api_key, resolve_api_key_with_source, validate_fast_mode_for_model,
};
use alex_agentd::auth::{
    DEFAULT_PORTAL_URL, DeviceLoginError, DeviceLoginOptions, clear_credentials, credentials_path,
    load_credentials, mask_secret, portal_token_instructions, run_device_login, save_config_api_base,
    save_credentials, save_direct_api_key,
};
use alex_agentd::updater::{UpdateChannel, UpdateOptions, run_update};
use alex_harness::agent_loop::{DEFAULT_MAX_PARALLEL, DEFAULT_MAX_TURNS, RunConfig, run_agent};
use alex_harness::codex_rpc::{CodexRpcConfig, CodexRpcServer, serve_stdio};
use alex_harness::daemon::{DaemonConfig, ServerMode, run_daemon, start_daemon};
#[cfg(feature = "legacy-microvm")]
use alex_harness::audio::{AudioStore, Chunk, Playback, data_dir};
use alex_harness::live_view::ViewMode;
use alex_harness::session_log::default_sessions_root;
use alex_harness::tui_session::{TuiSessionOptions, launch_interactive_tui};
use alex_protocol::utc_ms;
#[cfg(feature = "legacy-microvm")]
use alex_protocol::io::read_frame;
#[cfg(feature = "legacy-microvm")]
use alex_protocol::{AGENT_PORT, Envelope, Event, MonotonicClock, PROTOCOL_VERSION, Role, Source, Stamper, producer_name};
use anyhow::{Context, Result, bail};
#[cfg(feature = "legacy-microvm")]
use ratatui::crossterm::event::{self, Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
#[cfg(feature = "legacy-microvm")]
use tokio::io::{AsyncWriteExt, BufReader};
#[cfg(feature = "legacy-microvm")]
use tokio::net::TcpStream;
#[cfg(feature = "legacy-microvm")]
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
#[cfg(feature = "legacy-microvm")]
use tokio::sync::mpsc;

#[cfg(feature = "legacy-microvm")]
mod ui;
#[cfg(feature = "legacy-microvm")]
mod vm;

#[cfg(feature = "legacy-microvm")]
use ui::App;

#[cfg(feature = "legacy-microvm")]
pub enum Msg {
    Status(String),
    Booted { boot_ms: u128, agent_started: bool },
    Ready { attachment_id: String, role: Role },
    Incoming(Envelope),
    /// One audio chunk was offered to the store; the view counts it instead of printing it.
    Audio { accepted: bool },
    Disconnected(String),
}

fn default_alex_data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("alex");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".local/share/alex")
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("-V") | Some("--version") => {
            println!("alex {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("-h") | Some("--help") | Some("help") => {
            print_help();
            return Ok(());
        }
        None => {
            if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                return run_tui(&[]).await;
            }
            let mut piped = String::new();
            let _ = std::io::stdin().read_to_string(&mut piped);
            if !piped.trim().is_empty() {
                return run_headless(&["-p".to_string(), piped]).await;
            }
            print_help();
            return Ok(());
        }
        Some("login") => return run_login(&args[1..]).await,
        Some("whoami") => return run_whoami(&args[1..]),
        Some("auth") if args.get(1).map(String::as_str) == Some("status") => return run_whoami(&args[2..]),
        Some("logout") => return run_logout(&args[1..]),
        Some("update") | Some("self-update") | Some("upgrade") => {
            return run_self_update(&args[1..]).await;
        }
        Some("app-server") => return run_server_cmd(ServerMode::AppServer, &args[1..]).await,
        Some("daemon") => return run_server_cmd(ServerMode::Daemon, &args[1..]).await,
        Some("codex") => return run_codex_client(&args[1..]).await,
        Some("claude") => return run_claude_client(&args[1..]).await,
        Some("stop") => return run_stop_cmd(),
        Some("tui") => return run_tui(&args[1..]).await,
        Some("models") => return run_models(&args[1..]).await,
        Some("run") => return run_headless(&args[1..]).await,
        // Direct invocation (`alex "prompt"` or `alex --model ... -p "..."`) runs headless.
        _ => return run_headless(&args).await,
    }
}

fn print_help() {
    println!(
        "alex {} — Automagik-native headless coding & multimodal agent (default: {DEFAULT_BASE_URL})\n\n\
         USAGE:\n  \
           alex login [--api-key KEY] [--create] [--no-browser]\n  \
           alex whoami [--json]\n  \
           alex logout\n  \
           alex update [--edge] [--version TAG] [--check] [--force] [--prefix DIR] [--json]\n  \
           alex models [--base-url URL] [--json]\n  \
           alex app-server [--listen ws://127.0.0.1:PORT | unix://PATH | stdio://] [--stdio] [--cwd DIR]\n  \
           alex codex [--model M] [--thinking L] [-- CODEX_ARGS...]  launch official Codex TUI pointed at Alex\n  \
           alex claude [--model M] [--thinking L] [-- CLAUDE_ARGS...] launch official Claude Code pointed at Alex\n  \
           alex daemon [--listen 127.0.0.1:PORT] [--runtime-dir DIR] [--cwd DIR] [--lifeline-stdin]\n  \
           alex [run] [OPTIONS] [PROMPT]\n  \
           alex [tui] [OPTIONS]          interactive inline Ratatui TUI (default on interactive TTY)\n  \
           alex stop\n\n\
         RUN OPTIONS:\n  \
           -m, --model <ID>         Tier or model ID: alex (default), alex-eco, alex-free (or ALEX_MODEL)\n  \
           --fast                   Enable paid fast speed mode (X-Alex-Speed: fast; requires `alex` tier)\n  \
           --base-url <URL>         OpenAI-compatible base URL (default: {DEFAULT_BASE_URL})\n  \
           --api-key-env <VAR>      Env var holding API key (default: AUTOMAGIK_LLM_API_KEY / ~/.config/alex/credentials.json)\n  \
           --thinking, --effort <L> off | low | medium | high | xhigh (default: high)\n  \
           --max-tokens <N>         Max completion tokens per turn (auto-clamped to context window; default: {DEFAULT_MAX_TOKENS})\n  \
           --context-window <N>     Model context window for dynamic clamping & compaction (default: 131072; ALEX_CONTEXT_WINDOW)\n  \
           --max-turns <N>          Max agent turns (default: {DEFAULT_MAX_TURNS}; 0 = flexible up to 1000)\n  \
           --max-parallel <N>       Max concurrent disposable `task` workers (default: tier-tuned, 4 on alex / 6 on --fast / 2 on alex-free)\n  \
           --attempt <N>            Delivery attempt counter for telemetry (default: 1)\n  \
           -p, --prompt <TEXT>      Prompt text (or positional arg; auto-reads REALISM_BENCH_PROMPT_FILE / LMARK_PROMPT_FILE)\n  \
           --prompt-file <PATH>     Read prompt from file\n  \
           --system <TEXT>          Override system prompt\n  \
           --cwd <DIR>              Workspace directory (default: current dir)\n  \
           --sessions-dir <DIR>     Session JSONL output root (default: ~/.alex-harness/sessions)\n  \
           --output-json <PATH>     Write structured RunReport JSON to file\n  \
           --visual-qc              Enforce fresh lossless PNG inspection + completion check + Visual Verifier\n  \
           --no-visual-verifier     Disable the fresh-context Visual Verifier side query even with --visual-qc\n  \
           --check-cmd <CMD>        Explicit completion check command run by the harness before finishing\n  \
           --no-tools               Single-turn completion mode (Unfold Bench / Open AA-Mirror)\n  \
           --no-subagents           Disable parallel `task` delegation tool\n  \
           --yolo, --headless       Headless autonomous flags (accepted for realism-bench parity)\n  \
           --show-thinking          Stream dimmed Qwen4 reasoning_content live to stderr (or ALEX_SHOW_THINKING=1)\n  \
           --events-jsonl           Emit structured live NDJSON events on stdout (for Automagik)\n  \
           -q, --quiet              Suppress live token streaming and progress output",
        env!("CARGO_PKG_VERSION")
    );
}

#[derive(Debug)]
struct HeadlessArgs {
    model: String,
    base_url: String,
    api_key_env: Option<String>,
    thinking: ThinkingLevel,
    max_tokens: Option<u32>,
    context_window: Option<u32>,
    max_turns: u64,
    max_parallel: usize,
    fast: bool,
    delivery_attempt: u32,
    prompt: Option<String>,
    prompt_file: Option<PathBuf>,
    system: Option<String>,
    cwd: Option<PathBuf>,
    sessions_dir: Option<PathBuf>,
    output_json: Option<PathBuf>,
    visual_qc: bool,
    no_visual_verifier: bool,
    no_verify_reminder: bool,
    check_cmd: Option<String>,
    enable_tools: bool,
    enable_subagents: bool,
    show_thinking: bool,
    events_jsonl: bool,
    quiet: bool,
}

fn parse_headless_args(raw: &[String]) -> Result<HeadlessArgs> {
    let env_base = std::env::var("ALEX_BASE_URL")
        .or_else(|_| std::env::var("AUTOMAGIK_LLM_BASE_URL"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
    let env_model = std::env::var("ALEX_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MODEL.to_string());

    let env_thinking = std::env::var("ALEX_THINKING")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| ThinkingLevel::parse(&s))
        .transpose()?
        .unwrap_or(ThinkingLevel::High);
    let env_max_tokens = std::env::var("ALEX_MAX_TOKENS")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let env_context_window = std::env::var("ALEX_CONTEXT_WINDOW")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());

    let env_show_thinking = std::env::var("ALEX_SHOW_THINKING")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let env_fast = std::env::var("ALEX_FAST")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

    let mut explicit_max_parallel: Option<usize> = None;
    let mut out = HeadlessArgs {
        model: env_model,
        base_url: env_base,
        api_key_env: None,
        thinking: env_thinking,
        max_tokens: env_max_tokens,
        context_window: env_context_window,
        max_turns: DEFAULT_MAX_TURNS,
        max_parallel: DEFAULT_MAX_PARALLEL,
        fast: env_fast,
        delivery_attempt: 1,
        prompt: None,
        prompt_file: None,
        system: None,
        cwd: None,
        sessions_dir: None,
        output_json: None,
        visual_qc: false,
        no_visual_verifier: false,
        no_verify_reminder: false,
        check_cmd: None,
        enable_tools: true,
        enable_subagents: true,
        show_thinking: env_show_thinking,
        events_jsonl: false,
        quiet: false,
    };

    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            raw.get(*idx).cloned().with_context(|| format!("{flag} requires a value"))
        };
        match arg {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-m" | "--model" => out.model = next(&mut i, arg)?,
            "--fast" => out.fast = true,
            "--no-fast" => out.fast = false,
            "--base-url" => out.base_url = next(&mut i, arg)?,
            "--api-key-env" => out.api_key_env = Some(next(&mut i, arg)?),
            "--thinking" | "--effort" => out.thinking = ThinkingLevel::parse(&next(&mut i, arg)?)?,
            "--max-tokens" => out.max_tokens = Some(next(&mut i, arg)?.parse().context("--max-tokens must be u32")?),
            "--context-window" => out.context_window = Some(next(&mut i, arg)?.parse().context("--context-window must be u32")?),
            "--max-turns" => out.max_turns = next(&mut i, arg)?.parse().context("--max-turns must be u64")?,
            "--max-parallel" => {
                explicit_max_parallel = Some(next(&mut i, arg)?.parse().context("--max-parallel must be usize")?);
            }
            "--attempt" => {
                out.delivery_attempt = next(&mut i, arg)?.parse::<u32>().context("--attempt must be u32")?.max(1);
            }
            "-p" | "--prompt" => out.prompt = Some(next(&mut i, arg)?),
            "--prompt-file" => out.prompt_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--system" => out.system = Some(next(&mut i, arg)?),
            "--cwd" => out.cwd = Some(PathBuf::from(next(&mut i, arg)?)),
            "--sessions-dir" => out.sessions_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--output-json" => out.output_json = Some(PathBuf::from(next(&mut i, arg)?)),
            "--visual-qc" => out.visual_qc = true,
            "--no-visual-verifier" => out.no_visual_verifier = true,
            "--no-verify-reminder" => out.no_verify_reminder = true,
            "--check-cmd" => out.check_cmd = Some(next(&mut i, arg)?),
            "--no-tools" => {
                out.enable_tools = false;
                out.enable_subagents = false;
            }
            "--no-subagents" => out.enable_subagents = false,
            "--show-thinking" => out.show_thinking = true,
            "--events-jsonl" => out.events_jsonl = true,
            "-q" | "--quiet" => out.quiet = true,
            "--yolo" | "--headless" => {}
            _ if arg.starts_with("--") => bail!("unknown flag {arg} (see `alex --help`)"),
            _ => positional.push(raw[i].clone()),
        }
        i += 1;
    }
    validate_fast_mode_for_model(&out.model, out.fast)?;
    out.max_parallel = explicit_max_parallel.unwrap_or_else(|| default_max_parallel_for_model(&out.model, out.fast));
    if out.prompt.is_none() && !positional.is_empty() {
        out.prompt = Some(positional.join(" "));
    }
    Ok(out)
}

async fn run_login(raw: &[String]) -> Result<()> {
    let mut opts = DeviceLoginOptions::default();
    let mut direct_api_key: Option<String> = None;
    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            raw.get(*idx).cloned().with_context(|| format!("{flag} requires a value"))
        };
        match arg {
            "-h" | "--help" => {
                println!(
                    "USAGE:\n  \
                       alex login [--api-key KEY] [--create] [--no-browser] [--device-url URL] [--poll-url URL]\n\n\
                     Sign in via Automagik ID (OIDC device flow) and store your token in\n\
                     ~/.config/alex/credentials.json (mode 0600)."
                );
                return Ok(());
            }
            "--api-key" => direct_api_key = Some(next(&mut i, arg)?),
            "--create" => opts.create_account = true,
            "--no-browser" => opts.open_browser = false,
            "--device-url" | "--device-start-url" => opts.device_start_url = next(&mut i, arg)?,
            "--poll-url" | "--device-poll-url" => opts.device_poll_url = next(&mut i, arg)?,
            other => bail!("unknown flag for login: {other} (see `alex login --help`)"),
        }
        i += 1;
    }

    if let Some(key) = direct_api_key {
        let (path, creds) = save_direct_api_key(&key, None)?;
        println!(
            "Saved Alex token ({}) to {} (mode 0600).",
            mask_secret(&creds.api_key),
            path.display()
        );
        return Ok(());
    }

    match run_device_login(&opts, |uri, code| {
        println!("\nSign in with Automagik ID to activate your Alex token:");
        println!("  Open: {uri}");
        if !code.is_empty() {
            println!("  Code: {code}");
        }
        println!("\nWaiting for browser approval (works over SSH too)...");
    })
    .await
    {
        Ok(res) => {
            let creds = res.into_credentials();
            let path = save_credentials(&creds, None)?;
            if !res.base_url.is_empty() && res.base_url.trim_end_matches('/') != DEFAULT_BASE_URL {
                let _ = save_config_api_base(&res.base_url, None);
            }
            let who = [&res.name, &res.user_id, &res.subject]
                .into_iter()
                .find(|s| !s.is_empty())
                .map(String::as_str)
                .unwrap_or("Automagik ID user");
            println!(
                "Signed in as {who} via Automagik ID ({}, saved to {} mode 0600).",
                mask_secret(&creds.api_key),
                path.display()
            );
            println!("Try: alex models  or  alex \"hello\"");
            Ok(())
        }
        Err(DeviceLoginError::Unavailable { status, url }) => {
            eprintln!("Device login endpoint unavailable (HTTP {status}) at {url}.");
            eprintln!("\n{}", portal_token_instructions(DEFAULT_PORTAL_URL));
            std::process::exit(1);
        }
        Err(err) => {
            eprintln!("Automagik ID login failed: {err}");
            eprintln!("\n{}", portal_token_instructions(DEFAULT_PORTAL_URL));
            std::process::exit(1);
        }
    }
}

fn run_whoami(raw: &[String]) -> Result<()> {
    let mut base_url = std::env::var("ALEX_BASE_URL")
        .or_else(|_| std::env::var("AUTOMAGIK_LLM_BASE_URL"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
    let mut as_json = false;
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "-h" | "--help" => {
                println!("USAGE:\n  alex whoami [--base-url URL] [--json]");
                return Ok(());
            }
            "--base-url" => {
                i += 1;
                base_url = raw.get(i).cloned().context("--base-url requires a value")?;
            }
            "--json" => as_json = true,
            other => bail!("unknown flag for whoami: {other}"),
        }
        i += 1;
    }

    let resolved = resolve_api_key_with_source(None, None);
    let stored = load_credentials(None);
    let creds_file = credentials_path(None).map(|p| p.display().to_string()).unwrap_or_default();

    let (authenticated, masked_key, source) = match resolved {
        Some((key, src)) => (true, mask_secret(&key), src),
        None => (false, "<unset>".to_string(), "none".to_string()),
    };

    let user_id = stored.as_ref().map(|c| c.user_id.as_str()).unwrap_or("");
    let subject = stored.as_ref().map(|c| c.subject.as_str()).unwrap_or("");
    let role = stored.as_ref().map(|c| c.role.as_str()).unwrap_or("");
    let key_source = stored.as_ref().map(|c| c.key_source.as_str()).unwrap_or("");
    let issued_at = stored.as_ref().map(|c| c.issued_at.as_str()).unwrap_or("");

    if as_json {
        let out = serde_json::json!({
            "authenticated": authenticated,
            "loggedIn": authenticated,
            "source": source,
            "api_key_masked": masked_key,
            "user_id": user_id,
            "subject": subject,
            "role": role,
            "key_source": key_source,
            "issued_at": issued_at,
            "base_url": base_url,
            "credentials_path": creds_file,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if authenticated {
        println!("Authenticated: yes");
        println!("  API key:     {masked_key}");
        println!("  Source:      {source}");
        println!("  Endpoint:    {base_url}");
        if !user_id.is_empty() {
            println!("  User ID:     {user_id}");
        }
        if !subject.is_empty() && subject != user_id {
            println!("  Subject:     {subject}");
        }
        if !role.is_empty() {
            println!("  Role:        {role}");
        }
        if !key_source.is_empty() {
            println!("  Key source:  {key_source}");
        }
        if !issued_at.is_empty() {
            println!("  Issued at:   {issued_at}");
        }
    } else {
        println!("Authenticated: no");
        println!("  Endpoint:    {base_url}");
        println!("  Credentials: {creds_file} (not found)");
        println!("\nRun `alex login` to sign in with Automagik ID.");
    }

    if !authenticated {
        std::process::exit(1);
    }
    Ok(())
}

fn run_logout(raw: &[String]) -> Result<()> {
    for arg in raw {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("USAGE:\n  alex logout\n\nRemove saved credentials from ~/.config/alex/credentials.json.");
                return Ok(());
            }
            other => bail!("unknown flag for logout: {other}"),
        }
    }

    let (path, removed) = clear_credentials(None)?;
    if removed {
        println!("Signed out (removed {}).", path.display());
    } else {
        println!("Already signed out (no credentials file at {}).", path.display());
    }

    let env_vars: Vec<&str> = ["AUTOMAGIK_LLM_API_KEY", "ALEX_API_KEY", "OPENAI_API_KEY"]
        .into_iter()
        .filter(|v| std::env::var(v).ok().is_some_and(|val| !val.trim().is_empty()))
        .collect();
    if !env_vars.is_empty() {
        println!("note: environment variable(s) still set in this shell: {}", env_vars.join(", "));
    }
    Ok(())
}

async fn run_self_update(raw: &[String]) -> Result<()> {
    let mut opts = UpdateOptions::default();
    let mut as_json = false;
    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            raw.get(*idx).cloned().with_context(|| format!("{flag} requires a value"))
        };
        match arg {
            "-h" | "--help" => {
                println!(
                    "USAGE:\n  \
                       alex update [--edge] [--version TAG] [--check] [--force] [--prefix DIR] [--json]\n\n\
                     Self-update alex, alex-bench, and alex-agentd from prebuilt GitHub Releases\n\
                     (SHA-256 verified fail-closed before touching disk; preserves alex-harness -> alex).\n\n\
                     OPTIONS:\n  \
                       (default)          Update to the latest stable release (v*)\n  \
                       --edge, --latest   Update to the latest rolling `edge` commit pre-release\n  \
                       --version <TAG>    Install a specific tagged release (e.g. v0.3.0)\n  \
                       --check            Read-only check; report current vs latest without modifying disk\n  \
                       --force            Reinstall even if already up to date\n  \
                       --prefix <DIR>     Override install directory (default: current binary dir or ~/.local/bin)\n  \
                       --json             Print structured JSON output"
                );
                return Ok(());
            }
            "--edge" | "--latest" => opts.channel = UpdateChannel::Edge,
            "--version" => opts.channel = UpdateChannel::Version(next(&mut i, arg)?),
            "--check" => opts.check_only = true,
            "--force" => opts.force = true,
            "--prefix" => opts.prefix = Some(PathBuf::from(next(&mut i, arg)?)),
            "--json" => as_json = true,
            other => bail!("unknown flag for update: {other} (see `alex update --help`)"),
        }
        i += 1;
    }

    let outcome = run_update(&opts).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        return Ok(());
    }

    let c = &outcome.check;
    let short_cur = &c.current_git_sha[..c.current_git_sha.len().min(7)];
    let short_lat = c
        .latest_commit_sha
        .as_deref()
        .map(|s| &s[..s.len().min(7)])
        .unwrap_or("");

    if opts.check_only {
        println!("Channel:     {}", c.channel);
        println!("Target:      {}", c.target);
        println!("Current:     v{} ({short_cur})", c.current_version);
        if short_lat.is_empty() {
            println!("Latest:      {}", c.latest_tag);
        } else {
            println!("Latest:      {} ({short_lat})", c.latest_tag);
        }
        println!("Install dir: {}", c.install_dir);
        println!("Status:      {}", if c.update_available { "update available" } else { "up to date" });
        return Ok(());
    }

    if !outcome.updated {
        if short_lat.is_empty() {
            println!("alex v{} is already up to date ({}).", c.current_version, c.latest_tag);
        } else {
            println!(
                "alex v{} ({short_cur}) is already up to date ({} {short_lat}).",
                c.current_version, c.latest_tag
            );
        }
        return Ok(());
    }

    let sha_short = outcome
        .sha256
        .as_deref()
        .map(|s| &s[..s.len().min(12)])
        .unwrap_or("");
    println!(
        "Updated alex ({} -> {}, SHA-256 verified {sha_short}…):",
        c.current_version, c.latest_tag
    );
    for bin in &outcome.installed_binaries {
        println!("  Installed {bin}");
    }
    if let Some(link) = &outcome.compat_symlink {
        println!("  Linked    {link} -> alex");
    }
    Ok(())
}

async fn run_models(raw: &[String]) -> Result<()> {
    let mut base_url = std::env::var("ALEX_BASE_URL")
        .or_else(|_| std::env::var("AUTOMAGIK_LLM_BASE_URL"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
    let mut as_json = false;
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "-h" | "--help" => {
                println!("USAGE:\n  alex models [--base-url URL] [--json]");
                return Ok(());
            }
            "--base-url" => {
                i += 1;
                base_url = raw.get(i).cloned().context("--base-url requires a value")?;
            }
            "--json" => as_json = true,
            other => bail!("unknown flag for models: {other}"),
        }
        i += 1;
    }
    let cfg = AlexLlmConfig::new(base_url, DEFAULT_MODEL, ThinkingLevel::High);
    let client = AlexLlmClient::new(cfg)?;
    let models = client.list_models().await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&models)?);
    } else {
        for m in models {
            println!("{m}");
        }
    }
    Ok(())
}

async fn run_server_cmd(mode: ServerMode, raw: &[String]) -> Result<()> {
    let cwd = std::env::current_dir().context("current dir")?;
    let default_runtime = default_alex_data_dir().join(mode.as_str());
    let mut runtime_dir: Option<PathBuf> = None;
    let mut socket_path: Option<PathBuf> = None;
    let mut listen_addr: Option<std::net::SocketAddr> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut observer_file: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut work_cwd: Option<PathBuf> = None;
    let mut base_url: Option<String> = None;
    let mut model: Option<String> = None;
    let mut thinking: Option<ThinkingLevel> = None;
    let mut api_key_env: Option<String> = None;
    let mut max_tokens: Option<u32> = None;
    let mut context_window: Option<u32> = None;
    let mut max_turns: Option<u64> = None;
    let mut enable_tools = true;
    let mut stdio_mode = false;
    let mut ws_token_file: Option<PathBuf> = None;
    // Serverless-first: `app-server` defaults to exiting cleanly when parent stdin closes.
    let mut lifeline_stdin = mode == ServerMode::AppServer;
    let mut allow_unauthenticated = false;
    let cmd_name = mode.as_str();

    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            raw.get(*idx).cloned().with_context(|| format!("{flag} requires a value"))
        };
        match arg {
            "-h" | "--help" => {
                println!(
                    "USAGE:\n  \
                       alex {cmd_name} [OPTIONS]\n\n\
                     Run the Alex Harness server with full Codex app-server JSON-RPC 2.0 parity\n\
                     (ws://, unix://, stdio://) + OpenAI HTTP/SSE (/v1/models, /v1/chat/completions,\n\
                     /v1/responses) + native omnipresent multimodal + Automagik protocol v2.\n\n\
                     OPTIONS:\n  \
                       --listen <URL|ADDR>    Listen endpoint: ws://127.0.0.1:PORT, 127.0.0.1:PORT,\n  \
                                              unix://PATH, or stdio://\n  \
                       --stdio                Run Codex JSON-RPC 2.0 over stdin/stdout (same as --listen stdio://)\n  \
                       --ws-token-file <PATH> Require WebSocket clients to send Bearer token from PATH\n  \
                       --runtime-dir <DIR>    Base 0700 runtime directory\n  \
                       --socket <PATH>        Control Unix socket path (0600; default: <runtime-dir>/control.sock)\n  \
                       --token-file <PATH>    Bearer token file path (0600; default: <runtime-dir>/token)\n  \
                       --observer-file <PATH> Published protocol v2 loopback address file (default: <runtime-dir>/observer.addr)\n  \
                       --data-dir <DIR>       Journal/media state directory (default: <runtime-dir>)\n  \
                       --cwd <DIR>            Workspace directory for coding tools (default: current dir)\n  \
                       -m, --model <ID>       Initial Alex model (default: ALEX_MODEL or {DEFAULT_MODEL})\n  \
                       --thinking <LEVEL>     off | low | high | xhigh (default: high)\n  \
                       --base-url <URL>       Upstream OpenAI-compatible base URL (default: {DEFAULT_BASE_URL})\n  \
                       --api-key-env <VAR>    Env var holding API key\n  \
                       --max-tokens <N>       Override max completion tokens\n  \
                       --context-window <N>   Override model context window\n  \
                       --max-turns <N>        Max agent turns per submitted prompt\n  \
                       --no-tools             Disable workspace coding tools\n  \
                       --lifeline-stdin       Shut down cleanly when stdin hits EOF\n  \
                       --no-lifeline          Keep running even if stdin is closed\n  \
                       --allow-unauthenticated Allow requests without API key (for local testing)"
                );
                return Ok(());
            }
            "--stdio" => {
                stdio_mode = true;
            }
            "--listen" => {
                let raw_addr = next(&mut i, arg)?;
                if raw_addr == "stdio://" {
                    stdio_mode = true;
                } else if let Some(unix_path) = raw_addr.strip_prefix("unix://") {
                    if !unix_path.is_empty() {
                        socket_path = Some(PathBuf::from(unix_path));
                    }
                    lifeline_stdin = false;
                } else {
                    let host_port = raw_addr
                        .strip_prefix("ws://")
                        .or_else(|| raw_addr.strip_prefix("http://"))
                        .unwrap_or(&raw_addr);
                    let parsed: std::net::SocketAddr = host_port.parse().with_context(|| {
                        format!("--listen must be ip:port, ws://ip:port, unix://path, or stdio://, got {raw_addr}")
                    })?;
                    if !parsed.ip().is_loopback() {
                        bail!("--listen refuses non-loopback address {parsed}; bind 127.0.0.1:<port> or [::1]:<port>");
                    }
                    listen_addr = Some(parsed);
                    if raw_addr.starts_with("ws://") {
                        lifeline_stdin = false;
                    }
                }
            }
            "--ws-token-file" => ws_token_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--runtime-dir" => runtime_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--socket" => socket_path = Some(PathBuf::from(next(&mut i, arg)?)),
            "--token-file" => token_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--observer-file" => observer_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--data-dir" => data_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--cwd" => work_cwd = Some(PathBuf::from(next(&mut i, arg)?)),
            "--base-url" => base_url = Some(next(&mut i, arg)?),
            "-m" | "--model" => model = Some(next(&mut i, arg)?),
            "--thinking" | "--effort" => thinking = Some(ThinkingLevel::parse(&next(&mut i, arg)?)?),
            "--api-key-env" => api_key_env = Some(next(&mut i, arg)?),
            "--max-tokens" => max_tokens = Some(next(&mut i, arg)?.parse().context("--max-tokens must be u32")?),
            "--context-window" => context_window = Some(next(&mut i, arg)?.parse().context("--context-window must be u32")?),
            "--max-turns" => max_turns = Some(next(&mut i, arg)?.parse().context("--max-turns must be u64")?),
            "--no-tools" => enable_tools = false,
            "--lifeline-stdin" => lifeline_stdin = true,
            "--no-lifeline" => lifeline_stdin = false,
            "--allow-unauthenticated" => allow_unauthenticated = true,
            other => bail!("unknown flag for {cmd_name}: {other} (see `alex {cmd_name} --help`)"),
        }
        i += 1;
    }

    let rt_dir = runtime_dir.unwrap_or(default_runtime);
    let mut cfg = DaemonConfig::from_defaults(rt_dir, work_cwd.unwrap_or(cwd));
    cfg.mode = mode;
    cfg.listen_addr = listen_addr;
    if let Some(p) = socket_path {
        cfg.socket_path = p;
    }
    if let Some(p) = token_file {
        cfg.token_file = p;
    }
    if let Some(p) = observer_file {
        cfg.observer_file = p;
    }
    if let Some(p) = data_dir {
        cfg.data_dir = p;
    }
    if let Some(u) = base_url {
        cfg.base_url = u;
    }
    if let Some(m) = model {
        cfg.model = m;
    }
    if let Some(t) = thinking {
        cfg.thinking = t;
    }
    cfg.api_key_env = api_key_env;
    if max_tokens.is_some() {
        cfg.max_tokens = max_tokens;
    }
    if context_window.is_some() {
        cfg.context_window = context_window;
    }
    if let Some(mt) = max_turns {
        cfg.max_turns = mt;
    }
    cfg.enable_tools = enable_tools;
    cfg.lifeline_stdin = lifeline_stdin;
    cfg.allow_unauthenticated = allow_unauthenticated;
    if let Some(p) = ws_token_file {
        let tok = std::fs::read_to_string(&p)
            .with_context(|| format!("reading --ws-token-file {}", p.display()))?
            .trim()
            .to_string();
        if tok.is_empty() {
            bail!("--ws-token-file {} is empty", p.display());
        }
        cfg.ws_auth_token = Some(tok);
    }

    if stdio_mode {
        let rpc = CodexRpcServer::new(CodexRpcConfig {
            cwd: cfg.cwd,
            data_dir: cfg.data_dir,
            base_url: cfg.base_url,
            model: cfg.model,
            thinking: cfg.thinking,
            api_key_env: cfg.api_key_env,
            max_tokens: cfg.max_tokens,
            context_window: cfg.context_window,
            max_turns: cfg.max_turns,
            enable_tools: cfg.enable_tools,
            allow_unauthenticated: cfg.allow_unauthenticated,
        });
        return serve_stdio(rpc).await;
    }

    run_daemon(cfg).await
}

/// Launch the official `codex` TUI pointed at an ephemeral in-process `alex app-server` (`ws://127.0.0.1:<port>`).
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
            raw.get(*idx).cloned().with_context(|| format!("{flag} requires a value"))
        };
        match arg {
            "-h" | "--help" => {
                println!(
                    "USAGE:\n  \
                       alex codex [OPTIONS] [-- CODEX_ARGS...]\n\n\
                     Launch the official Codex CLI TUI connected over WebSocket to an ephemeral\n\
                     in-process `alex app-server` (powered by Alex + Qwen4 + native multimodal).\n\n\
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
/// `alex app-server` Anthropic `/v1/messages` ↔ Alex/Qwen4 bridge.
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
            raw.get(*idx).cloned().with_context(|| format!("{flag} requires a value"))
        };
        match arg {
            "-h" | "--help" => {
                println!(
                    "USAGE:\n  \
                       alex claude [OPTIONS] [-- CLAUDE_ARGS...]\n\n\
                     Launch the official Claude Code CLI routed through an ephemeral in-process\n\
                     `alex app-server` Anthropic `/v1/messages` bridge (powered by Alex + Qwen4\n\
                     Full-Think replay + dynamic context clamping + native multimodal).\n\n\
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
        .env("ANTHROPIC_DEFAULT_HAIKU_MODEL", "alex-fast")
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

async fn run_headless(raw: &[String]) -> Result<()> {
    let parsed = parse_headless_args(raw)?;
    let prompt = if let Some(p) = parsed.prompt {
        p
    } else if let Some(path) = parsed.prompt_file {
        std::fs::read_to_string(&path).with_context(|| format!("reading prompt file {}", path.display()))?
    } else if let Some(env_file) = std::env::var_os("REALISM_BENCH_PROMPT_FILE").or_else(|| std::env::var_os("LMARK_PROMPT_FILE")) {
        let path = PathBuf::from(env_file);
        std::fs::read_to_string(&path).with_context(|| format!("reading prompt file {}", path.display()))?
    } else if let Ok(env_prompt) = std::env::var("REALISM_BENCH_PROMPT").or_else(|_| std::env::var("LMARK_PROMPT")) {
        env_prompt
    } else {
        bail!("missing prompt (pass -p TEXT, --prompt-file PATH, positional prompt, or REALISM_BENCH_PROMPT_FILE)");
    };

    let workspace = match parsed.cwd {
        Some(d) => d,
        None => std::env::current_dir().context("current dir")?,
    };
    let sessions_root = parsed.sessions_dir.unwrap_or_else(default_sessions_root);
    let realism_env_run_id = std::env::var("REALISM_BENCH_RUN_ID")
        .or_else(|_| std::env::var("LMARK_RUN_ID"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    let in_realism_bench = realism_env_run_id.is_some();
    let run_id = realism_env_run_id.unwrap_or_else(|| format!("alex-{}-{}", utc_ms(), std::process::id()));

    let mut llm = AlexLlmConfig::new(parsed.base_url, parsed.model, parsed.thinking);
    if let Some(mt) = parsed.max_tokens {
        llm.max_tokens = mt;
    }
    if let Some(cw) = parsed.context_window {
        llm.context_window = cw;
    }
    llm.api_key = resolve_api_key(None, parsed.api_key_env.as_deref());

    let view_mode = if parsed.events_jsonl {
        ViewMode::EventsJsonl
    } else if parsed.quiet {
        ViewMode::Quiet
    } else {
        ViewMode::Terminal { show_thinking: parsed.show_thinking }
    };

    let report = run_agent(RunConfig {
        llm,
        workspace,
        sessions_root,
        run_id,
        prompt,
        system_prompt: parsed.system,
        enable_tools: parsed.enable_tools,
        enable_subagents: parsed.enable_subagents,
        visual_qc: parsed.visual_qc,
        visual_verifier: parsed.visual_qc && !parsed.no_visual_verifier,
        verify_after_edit: !parsed.no_verify_reminder,
        check_cmd: parsed.check_cmd,
        in_realism_bench,
        max_turns: parsed.max_turns,
        max_parallel: parsed.max_parallel,
        fast: parsed.fast,
        delivery_attempt: parsed.delivery_attempt,
        view_mode,
    })
    .await?;

    if let Some(path) = parsed.output_json {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, serde_json::to_string_pretty(&report)? + "\n")?;
    }
    Ok(())
}

#[cfg(feature = "legacy-microvm")]
fn run_stop_cmd() -> Result<()> {
    let status = std::process::Command::new("msb").args(["stop", vm::VM_NAME]).status()?;
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(not(feature = "legacy-microvm"))]
fn run_stop_cmd() -> Result<()> {
    println!("alex runs ephemerally inside its Arca container or host (no local microVM to stop).");
    println!("Use Ctrl+C or POST /v1/cancel to stop an active turn.");
    Ok(())
}

async fn run_tui(args: &[String]) -> Result<()> {
    #[cfg(feature = "legacy-microvm")]
    if args.iter().any(|a| a == "--legacy-vm" || a == "--restart") {
        return run_legacy_vm_tui(args).await;
    }

    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "USAGE:\n  \
               alex [tui] [OPTIONS]\n\n\
             Interactive Codex-grade inline Ratatui terminal shell for the Alex harness.\n\
             Uses native terminal scrollback (no alt-screen), fuzzy @file picker, streaming\n\
             markdown, colored unified diffs, collapsible Qwen4 reasoning drawer (Ctrl+T),\n\
             and live /model & /thinking pickers.\n\n\
             OPTIONS:\n  \
               -m, --model <ID>         Tier or model ID: alex (default), alex-eco, alex-free\n  \
               --fast                   Enable paid fast speed mode (requires `alex` tier)\n  \
               --base-url <URL>         OpenAI-compatible base URL (default: {DEFAULT_BASE_URL})\n  \
               --api-key-env <VAR>      Env var holding API key\n  \
               --thinking, --effort <L> off | low | high | xhigh (default: high)\n  \
               --max-tokens <N>         Max completion tokens per turn\n  \
               --context-window <N>     Model context window\n  \
               --max-turns <N>          Max agent turns per prompt (default: {DEFAULT_MAX_TURNS}; 0 = flexible)\n  \
               --max-parallel <N>       Max concurrent `task` workers (default: tier-tuned)\n  \
               --cwd <DIR>              Workspace directory (default: current dir)\n  \
               --sessions-dir <DIR>     Session JSONL output root\n  \
               --system <TEXT>          Override system prompt\n  \
               --visual-qc              Enable Visual QC gating\n  \
               --no-tools               Disable local workspace coding tools\n  \
               --no-subagents           Disable parallel `task` delegation tool"
        );
        return Ok(());
    }

    let parsed = parse_headless_args(args)?;
    let workspace = match parsed.cwd {
        Some(d) => d,
        None => std::env::current_dir().context("current dir")?,
    };
    let sessions_root = parsed.sessions_dir.unwrap_or_else(default_sessions_root);
    let mut llm = AlexLlmConfig::new(parsed.base_url, parsed.model, parsed.thinking);
    if let Some(mt) = parsed.max_tokens {
        llm.max_tokens = mt;
    }
    if let Some(cw) = parsed.context_window {
        llm.context_window = cw;
    }
    llm.api_key = resolve_api_key(None, parsed.api_key_env.as_deref());

    launch_interactive_tui(TuiSessionOptions {
        llm,
        workspace,
        sessions_root,
        system_prompt: parsed.system,
        enable_tools: parsed.enable_tools,
        enable_subagents: parsed.enable_subagents,
        visual_qc: parsed.visual_qc,
        max_turns: parsed.max_turns,
        max_parallel: parsed.max_parallel,
        fast: parsed.fast,
    })
    .await
}

#[cfg(feature = "legacy-microvm")]
async fn run_legacy_vm_tui(args: &[String]) -> Result<()> {
    let restart = args.iter().any(|a| a == "--restart");
    // A controller-managed rth-core (after the council/27 migration) runs the recorded artifact,
    // so the legacy build-output dir is not required then.
    let agent_dir = if vm::managed() { PathBuf::new() } else { agent_dir()? };

    let producer = producer_name("host");
    // The link never waits on the UI: it try_sends here and counts what didn't fit.
    let (link_tx, mut link_rx) = mpsc::channel::<Msg>(4096);
    let (key_tx, mut key_rx) = mpsc::channel::<KeyEvent>(64);
    let (out_tx, out_rx) = mpsc::channel::<Envelope>(64);

    std::thread::spawn(move || {
        loop {
            if let Ok(TermEvent::Key(k)) = event::read() {
                if k.kind == KeyEventKind::Press && key_tx.blocking_send(k).is_err() {
                    break;
                }
            }
        }
    });

    tokio::spawn(boot_and_link(agent_dir, restart, producer.clone(), link_tx, out_rx));

    let mut terminal = ratatui::init();
    let mut app = App::new();
    let mut stamper = Stamper::new(Source::Host, producer, Box::new(MonotonicClock::start()));
    let mut redraw = tokio::time::interval(Duration::from_millis(33));
    let result: Result<()> = loop {
        tokio::select! {
            Some(k) = key_rx.recv() => {
                let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
                let command = match k.code {
                    KeyCode::Esc => break Ok(()),
                    KeyCode::Char('c') if ctrl => break Ok(()),
                    KeyCode::Char('x') if ctrl => app.active_response().map(|response_id| Event::Cancel { response_id }),
                    KeyCode::Enter => app.take_input().map(|text| Event::UserText { request_id: app.next_request_id(), text }),
                    KeyCode::Backspace => {
                        app.backspace();
                        None
                    }
                    KeyCode::Char(c) => {
                        app.type_char(c);
                        None
                    }
                    _ => None,
                };
                if let Some(event) = command {
                    let env = stamper.stamp(event, None);
                    app.sent(&env, Instant::now());
                    if out_tx.try_send(env).is_err() {
                        app.note_error("link busy; input not sent");
                    }
                }
            }
            Some(msg) = link_rx.recv() => app.apply(msg, Instant::now()),
            _ = redraw.tick() => {
                if let Err(e) = terminal.draw(|f| ui::draw(f, &app)) {
                    break Err(e.into());
                }
            }
        }
    };
    ratatui::restore();
    println!("rth: app closed. The agent keeps living in microVM '{}' (stop it with `rth stop`).", vm::VM_NAME);
    result
}

/// The cross-compiled guest binary lives next to the workspace target dir unless overridden.
#[cfg(feature = "legacy-microvm")]
fn agent_dir() -> Result<PathBuf> {
    let target = alex_protocol::deploy::DEFAULT_GUEST_TARGET;
    let dir = match std::env::var_os("ALEX_AGENTD_DIR").or_else(|| std::env::var_os("RTH_AGENTD_DIR")) {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../target/{target}/release")),
    };
    let dir = dir.canonicalize().with_context(|| format!("agent dir {}", dir.display()))?;
    if !dir.join("alex-agentd").exists() && !dir.join("rth-agentd").exists() {
        bail!(
            "no alex-agentd in {}. Build it: cargo build -p alex-agentd --release --target {target}",
            dir.display()
        );
    }
    Ok(dir)
}

/// Sends to the UI without ever blocking the link; overflow is counted, not queued.
#[cfg(feature = "legacy-microvm")]
struct UiSink {
    tx: mpsc::Sender<Msg>,
    dropped: u64,
}

#[cfg(feature = "legacy-microvm")]
impl UiSink {
    fn send(&mut self, msg: Msg) -> bool {
        match self.tx.try_send(msg) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.dropped += 1;
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
}

#[cfg(feature = "legacy-microvm")]
async fn boot_and_link(
    agent_dir: PathBuf,
    restart: bool,
    producer: String,
    tx: mpsc::Sender<Msg>,
    mut out_rx: mpsc::Receiver<Envelope>,
) {
    let mut ui = UiSink { tx, dropped: 0 };
    let (playback, warning) = Playback::from_env();
    if let Some(w) = warning {
        ui.send(Msg::Status(w));
    }
    // Speech is saved, never played: one WAV per response under the data dir.
    let mut audio = match AudioStore::new(data_dir().join("audio")) {
        Ok(mut store) => {
            store.playback = playback;
            Some(store)
        }
        Err(e) => {
            ui.send(Msg::Status(format!("audio store unavailable ({e}); audio chunks will be counted only")));
            None
        }
    };
    ui.send(Msg::Status(format!("booting microVM {} …", vm::VM_NAME)));
    match vm::ensure(&agent_dir, restart).await {
        Ok(b) => {
            ui.send(Msg::Booted { boot_ms: b.boot_ms, agent_started: b.agent_started });
        }
        Err(e) => {
            ui.send(Msg::Disconnected(format!("VM boot failed: {e:#}")));
            return;
        }
    }

    let mut attempt = 0u64;
    // The agent keeps living when the link drops, so the host just reattaches.
    loop {
        attempt += 1;
        let attachment_id = format!("{producer}-a{attempt}");
        let Some((mut reader, mut write)) = attach(&mut ui, &attachment_id).await else { return };
        let mut buf = Vec::new();
        let why = loop {
            tokio::select! {
                frame = read_frame(&mut reader, &mut buf) => match frame {
                    Ok(line) => match Envelope::parse_known(&line, Source::Guest) {
                        // A newer agent's unknown kind: skipped, the link stays up.
                        Ok(None) => continue,
                        Ok(Some(env)) => {
                            if !store_audio(&mut audio, &mut ui, &env) {
                                continue;
                            }
                            if !ui.send(Msg::Incoming(env)) {
                                return;
                            }
                        }
                        Err(e) => {
                            ui.send(Msg::Status(format!("rejected frame from agent: {e}")));
                        }
                    },
                    Err(e) => break e.to_string(),
                },
                out = out_rx.recv() => match out {
                    Some(env) => {
                        // The host's stop is immediate: once a cancel leaves, no further chunk
                        // of that response is written, whatever is still in flight.
                        if let (Event::Cancel { response_id }, Some(store)) = (&env.event, audio.as_mut()) {
                            let _ = store.end(response_id);
                        }
                        if let Err(e) = write.write_all(env.to_line().as_bytes()).await {
                            break format!("send failed: {e}");
                        }
                    }
                    None => return,
                },
            }
        };
        if ui.dropped > 0 {
            ui.send(Msg::Status(format!("view skipped {} events (the journal has them)", ui.dropped)));
            ui.dropped = 0;
        }
        if !ui.send(Msg::Disconnected(format!("{why} · reattaching"))) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Audio chunks go to the store, not the view. Returns whether `env` should still be shown.
#[cfg(feature = "legacy-microvm")]
fn store_audio(audio: &mut Option<AudioStore>, ui: &mut UiSink, env: &Envelope) -> bool {
    match &env.event {
        Event::AgentAudio { response_id, chunk, sample_offset, sample_rate, format, data } => {
            let accepted = match audio.as_mut() {
                Some(store) => store.chunk(response_id, *chunk, *sample_offset, *sample_rate, format, data) == Chunk::Accepted,
                None => false,
            };
            ui.send(Msg::Audio { accepted });
            false
        }
        Event::AgentDone { response_id, .. } => {
            match audio.as_mut().and_then(|s| s.end(response_id)) {
                Some(Ok(saved)) => {
                    let secs = saved.samples as f64 / f64::from(saved.sample_rate.max(1));
                    ui.send(Msg::Status(format!("saved {} ({secs:.1} s, {} gaps)", saved.path.display(), saved.gaps)));
                }
                Some(Err(e)) => {
                    ui.send(Msg::Status(format!("could not finish the WAV for {response_id}: {e}")));
                }
                None => {}
            }
            true
        }
        _ => true,
    }
}

/// Attached means the agent said Hello with our protocol and answered Attach with Ready.
/// The host-side port proxy accepts TCP before the guest listens, so a connect proves nothing.
#[cfg(feature = "legacy-microvm")]
async fn attach(ui: &mut UiSink, attachment_id: &str) -> Option<(BufReader<OwnedReadHalf>, OwnedWriteHalf)> {
    let mut stamper = Stamper::new(Source::Host, attachment_id, Box::new(MonotonicClock::start()));
    loop {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", AGENT_PORT)).await {
            let _ = stream.set_nodelay(true);
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut buf = Vec::new();
            match handshake(&mut reader, &mut write, &mut buf, &mut stamper, attachment_id, ui).await {
                Ok(true) => return Some((reader, write)),
                Ok(false) => {}
                Err(reason) => {
                    ui.send(Msg::Disconnected(reason));
                    return None;
                }
            }
        }
        if ui.tx.is_closed() {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Ok(true) attached, Ok(false) agent not ready yet (retry), Err incompatible (stop).
#[cfg(feature = "legacy-microvm")]
async fn handshake(
    reader: &mut BufReader<OwnedReadHalf>,
    write: &mut OwnedWriteHalf,
    buf: &mut Vec<u8>,
    stamper: &mut Stamper,
    attachment_id: &str,
    ui: &mut UiSink,
) -> Result<bool, String> {
    let timeout = Duration::from_secs(2);
    let Ok(Ok(line)) = tokio::time::timeout(timeout, read_frame(reader, buf)).await else { return Ok(false) };
    let hello = match Envelope::parse_from(&line, Source::Guest) {
        Ok(env @ Envelope { event: Event::Hello { .. }, .. }) => env,
        Ok(_) => return Ok(false),
        Err(e) => return Err(format!("agent speaks an incompatible protocol: {e}")),
    };
    ui.send(Msg::Incoming(hello));

    let attach = stamper.stamp(
        Event::Attach { protocol: PROTOCOL_VERSION, attachment_id: attachment_id.to_string(), role: Role::Controller },
        None,
    );
    if write.write_all(attach.to_line().as_bytes()).await.is_err() {
        return Ok(false);
    }
    // Other events may arrive before Ready; pass them through.
    loop {
        let Ok(Ok(line)) = tokio::time::timeout(timeout, read_frame(reader, buf)).await else { return Ok(false) };
        let Ok(env) = Envelope::parse_from(&line, Source::Guest) else { continue };
        match &env.event {
            Event::Ready { attachment_id: id, role } if id == attachment_id => {
                ui.send(Msg::Ready { attachment_id: id.clone(), role: *role });
                ui.send(Msg::Incoming(env));
                return Ok(true);
            }
            Event::Rejected { reason } => return Err(format!("agent rejected attach: {reason}")),
            _ => {
                ui.send(Msg::Incoming(env));
            }
        }
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn parses_headless_flags_for_realism_unfold_and_aa() {
        let args: Vec<String> = [
            "--model",
            "alex-swarm",
            "--thinking",
            "high",
            "--visual-qc",
            "--yolo",
            "--headless",
            "--max-parallel",
            "6",
            "--prompt-file",
            "PROMPT.md",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_headless_args(&args).unwrap();
        assert_eq!(parsed.model, "alex-swarm");
        assert_eq!(parsed.thinking, ThinkingLevel::High);
        assert!(parsed.visual_qc);
        assert!(parsed.enable_tools && parsed.enable_subagents);
        assert_eq!(parsed.max_parallel, 6);
        assert_eq!(parsed.prompt_file, Some(PathBuf::from("PROMPT.md")));

        // Non-thinking single-turn eval mode (Unfold Bench) + events-jsonl
        let eval_args: Vec<String> =
            ["--model", "alex-voice", "--thinking", "off", "--no-tools", "--show-thinking", "--events-jsonl", "-p", "Oi!"]
                .into_iter()
                .map(String::from)
                .collect();
        let eval = parse_headless_args(&eval_args).unwrap();
        assert_eq!(eval.thinking, ThinkingLevel::Off);
        assert!(!eval.enable_tools && !eval.enable_subagents);
        assert!(eval.show_thinking && eval.events_jsonl);
        assert_eq!(eval.prompt.as_deref(), Some("Oi!"));

        // 3-tier defaults, --fast scaling, flexible --max-turns 0, and Charter-honest guards
        let def = parse_headless_args(&[]).unwrap();
        assert_eq!(def.model, "alex");
        assert!(!def.fast);
        assert_eq!(def.max_turns, DEFAULT_MAX_TURNS);
        assert_eq!(def.max_parallel, 4);
        assert_eq!(def.delivery_attempt, 1);

        let fast_args: Vec<String> = ["--model", "alex", "--fast", "--max-turns", "0", "--attempt", "2"]
            .into_iter()
            .map(String::from)
            .collect();
        let fast_parsed = parse_headless_args(&fast_args).unwrap();
        assert!(fast_parsed.fast);
        assert_eq!(fast_parsed.max_turns, 0);
        assert_eq!(fast_parsed.max_parallel, 6);
        assert_eq!(fast_parsed.delivery_attempt, 2);

        let free_args: Vec<String> = ["--model", "alex-free"].into_iter().map(String::from).collect();
        assert_eq!(parse_headless_args(&free_args).unwrap().max_parallel, 2);

        let illegal_free: Vec<String> = ["--model", "alex-free", "--fast"].into_iter().map(String::from).collect();
        assert!(parse_headless_args(&illegal_free).is_err());

        let illegal_eco: Vec<String> = ["--model", "alex-eco", "--fast"].into_iter().map(String::from).collect();
        assert!(parse_headless_args(&illegal_eco).is_err());
    }
}
