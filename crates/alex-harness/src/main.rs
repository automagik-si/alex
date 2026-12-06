//! `alex`: Automagik-native headless coding & multimodal agent runtime.
//!
//!   alex login [--api-key KEY] [--create] [--no-browser]
//!   alex whoami [--json]
//!   alex logout
//!   alex models [--base-url URL] [--json]
//!   alex [run] [--model M] [--base-url URL] [--thinking off|low|medium|high|xhigh]
//!              [--effort LEVEL] [--max-tokens N] [--max-turns N] [--max-parallel N]
//!              [--yolo] [--headless] [--visual-qc] [--no-tools] [--no-subagents]
//!              [--system TEXT] [--cwd DIR] [--sessions-dir DIR] [--output-json PATH]
//!              [--quiet] [--prompt-file PATH | -p TEXT | PROMPT]
//!   alex tui [--restart]   legacy microVM TUI attach
//!   alex stop              stop the legacy microVM

use std::path::PathBuf;
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, DEFAULT_BASE_URL, DEFAULT_MAX_TOKENS, DEFAULT_MODEL, ThinkingLevel,
    resolve_api_key, resolve_api_key_with_source,
};
use alex_agentd::auth::{
    DEFAULT_PORTAL_URL, DeviceLoginError, DeviceLoginOptions, clear_credentials, credentials_path,
    load_credentials, mask_secret, portal_token_instructions, run_device_login, save_config_api_base,
    save_credentials, save_direct_api_key,
};
use alex_harness::agent_loop::{DEFAULT_MAX_PARALLEL, DEFAULT_MAX_TURNS, RunConfig, run_agent};
use alex_harness::audio::{AudioStore, Chunk, Playback, data_dir};
use alex_harness::live_view::ViewMode;
use alex_harness::session_log::default_sessions_root;
use alex_protocol::io::read_frame;
use alex_protocol::{AGENT_PORT, Envelope, Event, MonotonicClock, PROTOCOL_VERSION, Role, Source, Stamper, producer_name, utc_ms};
use anyhow::{Context, Result, bail};
use ratatui::crossterm::event::{self, Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;

mod ui;
mod vm;

use ui::App;

pub enum Msg {
    Status(String),
    Booted { boot_ms: u128, agent_started: bool },
    Ready { attachment_id: String, role: Role },
    Incoming(Envelope),
    /// One audio chunk was offered to the store; the view counts it instead of printing it.
    Audio { accepted: bool },
    Disconnected(String),
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("-V") | Some("--version") => {
            println!("alex {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            return Ok(());
        }
        Some("login") => return run_login(&args[1..]).await,
        Some("whoami") => return run_whoami(&args[1..]),
        Some("logout") => return run_logout(&args[1..]),
        Some("stop") => {
            let status = std::process::Command::new("msb").args(["stop", vm::VM_NAME]).status()?;
            std::process::exit(status.code().unwrap_or(1));
        }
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
           alex models [--base-url URL] [--json]\n  \
           alex [run] [OPTIONS] [PROMPT]\n  \
           alex tui [--restart]\n  \
           alex stop\n\n\
         RUN OPTIONS:\n  \
           -m, --model <ID>         Model alias or ID (default: ALEX_MODEL or {DEFAULT_MODEL})\n  \
           --base-url <URL>         OpenAI-compatible base URL (default: {DEFAULT_BASE_URL})\n  \
           --api-key-env <VAR>      Env var holding API key (default: AUTOMAGIK_LLM_API_KEY / ~/.config/alex/credentials.json)\n  \
           --thinking, --effort <L> off | low | medium | high | xhigh (default: high)\n  \
           --max-tokens <N>         Max completion tokens per turn (auto-clamped to context window; default: {DEFAULT_MAX_TOKENS})\n  \
           --context-window <N>     Model context window for dynamic clamping & compaction (default: 131072; ALEX_CONTEXT_WINDOW)\n  \
           --max-turns <N>          Max agent turns (default: {DEFAULT_MAX_TURNS})\n  \
           --max-parallel <N>       Max concurrent subagent workers (default: {DEFAULT_MAX_PARALLEL})\n  \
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
           --no-subagents           Disable parallel spawn_agent tool\n  \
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
    prompt: Option<String>,
    prompt_file: Option<PathBuf>,
    system: Option<String>,
    cwd: Option<PathBuf>,
    sessions_dir: Option<PathBuf>,
    output_json: Option<PathBuf>,
    visual_qc: bool,
    no_visual_verifier: bool,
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

    let mut out = HeadlessArgs {
        model: env_model,
        base_url: env_base,
        api_key_env: None,
        thinking: env_thinking,
        max_tokens: env_max_tokens,
        context_window: env_context_window,
        max_turns: DEFAULT_MAX_TURNS,
        max_parallel: DEFAULT_MAX_PARALLEL,
        prompt: None,
        prompt_file: None,
        system: None,
        cwd: None,
        sessions_dir: None,
        output_json: None,
        visual_qc: false,
        no_visual_verifier: false,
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
            "--base-url" => out.base_url = next(&mut i, arg)?,
            "--api-key-env" => out.api_key_env = Some(next(&mut i, arg)?),
            "--thinking" | "--effort" => out.thinking = ThinkingLevel::parse(&next(&mut i, arg)?)?,
            "--max-tokens" => out.max_tokens = Some(next(&mut i, arg)?.parse().context("--max-tokens must be u32")?),
            "--context-window" => out.context_window = Some(next(&mut i, arg)?.parse().context("--context-window must be u32")?),
            "--max-turns" => out.max_turns = next(&mut i, arg)?.parse().context("--max-turns must be u64")?,
            "--max-parallel" => out.max_parallel = next(&mut i, arg)?.parse().context("--max-parallel must be usize")?,
            "-p" | "--prompt" => out.prompt = Some(next(&mut i, arg)?),
            "--prompt-file" => out.prompt_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--system" => out.system = Some(next(&mut i, arg)?),
            "--cwd" => out.cwd = Some(PathBuf::from(next(&mut i, arg)?)),
            "--sessions-dir" => out.sessions_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--output-json" => out.output_json = Some(PathBuf::from(next(&mut i, arg)?)),
            "--visual-qc" => out.visual_qc = true,
            "--no-visual-verifier" => out.no_visual_verifier = true,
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
        check_cmd: parsed.check_cmd,
        in_realism_bench,
        max_turns: parsed.max_turns,
        max_parallel: parsed.max_parallel,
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

async fn run_tui(args: &[String]) -> Result<()> {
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
struct UiSink {
    tx: mpsc::Sender<Msg>,
    dropped: u64,
}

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
    }
}
