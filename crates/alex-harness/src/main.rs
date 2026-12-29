//! `alex`: Automagik-native engineering agent runtime (Core CLI + Inline TUI).
//!
//! Run `alex --help` or navigate progressively with `alex help <topic> [subtopic...]`.

use std::io::{IsTerminal, Read};
use std::path::PathBuf;

use alex_agentd::alex_llm::{
    AlexLlmConfig, DEFAULT_BASE_URL, DEFAULT_MAX_TOKENS, DEFAULT_MODEL, ThinkingLevel,
    default_max_parallel_for_model, fetch_enriched_model_catalog, resolve_api_key,
    resolve_api_key_with_source, validate_fast_mode_for_model,
};
use alex_agentd::auth::{
    DEFAULT_PORTAL_URL, DEVICE_KEY_SOURCE, DeviceLoginError, DeviceLoginOptions, alex_config_dir, clear_config_api_base, clear_credentials, credentials_path,
    env_base_url, load_config_api_base, load_credentials, load_credentials_with_path, mask_secret, portal_token_instructions, resolve_base_url, run_device_login,
    save_config_api_base,
    save_credentials, save_direct_api_key,
};
use alex_agentd::updater::{UpdateChannel, UpdateOptions, run_update};
use alex_harness::agent_loop::{DEFAULT_MAX_PARALLEL, DEFAULT_MAX_TURNS, RunConfig, report_unstarted_run, run_agent};
use alex_harness::live_view::ViewMode;
use alex_harness::plugins::{
    OFFICIAL_PLUGINS, UnlockOptions, UnlockOutcome, ensure_official_plugin_unlocked, is_safe_plugin_name,
    list_plugins_status, lookup_official_plugin, plugins_dir, remove_plugin_in,
    resolve_plugin_binary, run_plugin_passthrough,
};
use alex_harness::roles::{RoleCliOverrides, RolePolicy, RolesFile, validate_base_url};
use alex_harness::session_log::default_sessions_root;
use alex_harness::sign_in::{
    LOGIN_KEY_SOURCE, is_cleartext, is_hosted_gateway, needs_sign_in, printable_endpoint, run_failure_message, same_endpoint, same_origin,
};
use alex_harness::tui_session::{
    AttachedTuiOptions, TuiSessionOptions, launch_attached_tui, launch_interactive_tui,
};
use alex_protocol::utc_ms;
use anyhow::{Context, Result, bail};

mod personal_tui;
#[tokio::main]
async fn main() -> Result<()> {
    alex_agentd::alex_llm::install_pq_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if std::env::var_os("ALEX_PERSONAL_BRIDGE").is_some()
        && !matches!(args.first().map(String::as_str), None | Some("tui" | "--help" | "-h" | "--version" | "-V" | "help" | "codex"))
    {
        bail!("Personal mode accepts interactive chat only. Run alex without a prompt.");
    }
    match args.first().map(String::as_str) {
        Some("-V") | Some("--version") => {
            println!("alex {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("-h") | Some("--help") => {
            println!("{}", render_help(&[]));
            return Ok(());
        }
        Some("help") => {
            let topics: Vec<&str> = args[1..].iter().map(String::as_str).collect();
            println!("{}", render_help(&topics));
            return Ok(());
        }
        None => {
            if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                return run_tui(&[]).await;
            }
            if std::env::var_os("ALEX_PERSONAL_BRIDGE").is_some() {
                bail!("Personal chat requires an interactive terminal");
            }
            let mut piped = String::new();
            let _ = std::io::stdin().read_to_string(&mut piped);
            if !piped.trim().is_empty() {
                return run_headless(&["-p".to_string(), piped]).await;
            }
            println!("{}", render_help(&[]));
            return Ok(());
        }
        Some("login") => return run_login(&args[1..]).await,
        Some("whoami") => return run_whoami(&args[1..]),
        Some("auth") if args.get(1).map(String::as_str) == Some("status") => return run_whoami(&args[2..]),
        Some("auth") => {
            println!("{}", render_help(&["auth"]));
            return Ok(());
        }
        Some("logout") => return run_logout(&args[1..]),
        Some("update") | Some("self-update") | Some("upgrade") => {
            return run_self_update(&args[1..]).await;
        }
        Some("plugins") => return run_plugins_cmd(&args[1..]).await,
        Some("mcp")
        | Some("sandbox")
        | Some("serve")
        | Some("daemon")
        | Some("app-server")
        | Some("bridges")
        | Some("codex")
        | Some("claude")
        | Some("voice")
        | Some("bench")
        | Some("workflow")
        | Some("workflows") => {
            return run_plugin_subcommand(&args[0], &args[1..]).await;
        }
        Some("stop") => return run_stop_cmd(),
        Some("tui") => return run_tui(&args[1..]).await,
        Some("--attach") => return run_tui(&args).await,
        Some("models") => return run_models(&args[1..]).await,
        Some("run") => return run_headless(&args[1..]).await,
        // Third-party installed plugin passthrough (`~/.alex/plugins/alex-<cmd>`), else headless prompt.
        Some(cmd) if is_safe_plugin_name(cmd) && resolve_plugin_binary(cmd).is_some() => {
            return run_plugin_subcommand(cmd, &args[1..]).await;
        }
        // Advertised by `alex plugins` ("just run `alex <plugin>`"): unlock instead of prompting the model.
        // Only the exact name: aliases such as `guard` are also ordinary words that start a prompt.
        Some(cmd) if OFFICIAL_PLUGINS.iter().any(|p| p.name == cmd) => {
            return run_plugin_subcommand(cmd, &args[1..]).await;
        }
        Some(cmd) if let Some(meant) = mistyped_command(cmd, args.len()) => {
            bail!(
                "unknown command `{cmd}`. Did you mean `alex {meant}`?\n\
                 To send it to Alex as a prompt: alex -p \"{}\"",
                args.join(" ")
            );
        }
        _ => return run_headless(&args).await,
    }
}

/// Command a bare first word was probably meant to be, or `None` when it reads as a prompt.
fn mistyped_command(word: &str, argc: usize) -> Option<&'static str> {
    const COMMANDS: &[&str] = &[
        "login", "whoami", "logout", "models", "update", "plugins", "serve", "daemon", "bridges",
        "claude", "voice", "bench", "workflow", "sandbox",
    ];
    match word {
        "plugin" => return Some("plugins"),
        "model" if argc == 1 => return Some("models"),
        "doctor" | "status" if argc == 1 => return Some("whoami"),
        _ => {}
    }
    // Several words are a prompt, quoted or not; only a lone word can be a typo.
    if argc != 1 || word.contains(char::is_whitespace) {
        return None;
    }
    COMMANDS.iter().copied().find(|c| is_one_typo_away(word, c))
}

/// True when one insertion, deletion, substitution or adjacent swap turns `a` into `b`.
fn is_one_typo_away(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let start = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let (ra, rb) = (&a[start..], &b[start..]);
    match ra.len().cmp(&rb.len()) {
        std::cmp::Ordering::Less => ra == &rb[1..],
        std::cmp::Ordering::Greater => &ra[1..] == rb,
        std::cmp::Ordering::Equal => {
            ra[1..] == rb[1..]
                || (ra.len() >= 2 && ra[0] == rb[1] && ra[1] == rb[0] && ra[2..] == rb[2..])
        }
    }
}

/// Progressive, self-driving help tree (RFC 0001 §4): concatenate words to drill into any topic
/// (`alex help run`, `alex help run limits`, `alex help auth`, `alex help plugins`, ...).
fn render_help(topics: &[&str]) -> String {
    let norm: Vec<String> = topics
        .iter()
        .map(|t| t.trim().trim_start_matches('-').to_ascii_lowercase())
        .filter(|t| !t.is_empty() && t != "help" && t != "h")
        .collect();
    let path: Vec<&str> = norm.iter().map(String::as_str).collect();
    let ver = env!("CARGO_PKG_VERSION");

    match path.as_slice() {
        [] => format!(
            "alex {ver} — Automagik-native engineering agent (default: {DEFAULT_BASE_URL})\n\n\
             USAGE:\n  \
               alex                        interactive inline TUI (default on TTY)\n  \
               alex [run] [OPTS] [PROMPT]  headless agent run (or piped stdin)\n  \
               alex login | whoami | logout\n  \
               alex models [--json]\n  \
               alex update [--check | --edge]\n\n\
             CORE OPTIONS:\n  \
               -m, --model <ID>            alex (default), alex-eco, alex-free, or model ID\n  \
               --fast                      paid fast speed mode (requires `alex` tier)\n  \
               --thinking, --effort <L>    off | low | medium | high (default) | xhigh\n  \
               --cwd <DIR>                 workspace directory (default: current dir)\n  \
               -p, --prompt <TEXT>         prompt text (or --prompt-file PATH)\n  \
               --show-thinking | -q        stream reasoning to stderr | quiet mode\n\n\
             NAVIGATE HELP (partial disclosure — concatenate words to drill in):\n  \
               alex help run [limits | output | visual | prompt | env]\n  \
               alex help tui | auth | models | update | plugins | serve | bridges"
        ),
        ["run"] => format!(
            "alex run — Headless coding & multimodal agent execution\n\n\
             USAGE:\n  \
               alex [run] [OPTIONS] [PROMPT]\n\n\
             EVERYDAY OPTIONS:\n  \
               -m, --model <ID>            alex (default), alex-eco, alex-free (or ALEX_MODEL)\n  \
               --fast / --no-fast          paid fast mode (X-Alex-Speed: fast; requires `alex`)\n  \
               --thinking, --effort <L>    off | low | medium | high (default) | xhigh\n  \
               --cwd <DIR>                 workspace directory (default: current dir)\n  \
               -p, --prompt <TEXT>         prompt text (or positional arg / stdin)\n  \
               --prompt-file <PATH>        read prompt from file\n  \
               --no-tools                  single-turn completion mode (no workspace tools)\n  \
               --no-subagents              disable parallel disposable `task` delegation\n  \
               --base-url <URL>            OpenAI-compatible base URL ({DEFAULT_BASE_URL})\n\n\
             SUBTOPICS:\n  \
               alex help run limits        turns, tokens, context window, parallel workers\n  \
               alex help run roles         multi-role Mixture-of-Models (worker/verifier routes)\n  \
               alex help run output        JSON report, NDJSON events, session logs, quiet\n  \
               alex help run visual        Visual QC, lossless PNG verifier, completion checks\n  \
               alex help run prompt        SYSTEM.md, AGENTS.md, --system/--system-file, tasks\n  \
               alex help run env           environment variables, ~/.alex/, policy/plugin locks"
        ),
        ["run", "roles"] | ["roles"] => "\
            alex run roles — Multi-role Mixture-of-Models (MoM) routing & escalation\n\n\
            OPTIONS:\n  \
              --roles-file <PATH>         JSON policy mapping routes/orchestrator/worker/verifier\n  \
              --worker-model <ID>         explicit disposable `task` worker model\n  \
              --worker-effort <L>         worker reasoning effort (off|low|medium|high|xhigh)\n  \
              --worker-base-url <URL>     dedicated worker OpenAI-compatible base URL\n  \
              --worker-max-tokens <N>     worker max completion tokens per turn (1024..=131072; default 16384)\n  \
              --worker-context-window <N> worker context window override (8192..=262144)\n  \
              --verifier-model <ID>       independent Visual Verifier model\n  \
              --verifier-effort <L>       independent Visual Verifier effort level\n  \
              --verifier-base-url <URL>   dedicated verifier OpenAI-compatible base URL\n\n\
            PRECEDENCE: explicit CLI flags > --roles-file > legacy single-endpoint defaults.\n\
            Explicit worker policies disable silent fallback to the parent orchestrator model.\n\
            On Visual Verifier REJECT, delegation latches OFF for 1 parent repair on retained edits."
            .to_string(),
        ["run", "limits"] | ["limits"] => format!(
            "alex run limits — Context, output, turn & parallelism controls\n\n\
             OPTIONS:\n  \
               --max-tokens <N>            max completion tokens per turn (default: {DEFAULT_MAX_TOKENS})\n  \
               --context-window <N>        context window for dynamic clamping & compaction (default: 131072)\n  \
               --compact-at-tokens <N>     optional proactive compaction ceiling (e.g. 110000 on 262K windows)\n  \
               --max-media-bytes <N>       proactive inline media request-body byte cap (default: 10485760 = 10 MiB)\n  \
               --max-turns <N>             max agent turns (default: {DEFAULT_MAX_TURNS}; 0 = flexible up to 1000)\n  \
               --max-parallel <N>          max concurrent disposable `task` workers (6 on alex/local / 4 on alex-eco / 2 on alex-free)\n  \
               --attempt <N>               delivery attempt counter for telemetry (default: 1)"
        ),
        ["run", "output"] | ["output"] => "\
            alex run output — Telemetry, reports & streaming modes\n\n\
            OPTIONS:\n  \
              --sessions-dir <DIR>        session JSONL output root (default: ~/.alex/sessions)\n  \
              --output-json <PATH>        write structured RunReport JSON (with EconomicsLedger) to file\n  \
              --show-thinking             stream dimmed reasoning_content live to stderr (ALEX_SHOW_THINKING=1)\n  \
              --events-jsonl              emit structured live NDJSON events on stdout (for UIs/CI)\n  \
              -q, --quiet                 suppress live token streaming and progress output"
            .to_string(),
        ["run", "visual"] | ["visual"] => "\
            alex run visual — Visual QC & completion verification gates\n\n\
            OPTIONS:\n  \
              --visual-qc                 enforce fresh lossless PNG inspection + completion check + Visual Verifier\n  \
              --no-visual-verifier, --no-verifier  disable the fresh-context Visual Verifier side query\n  \
              --no-verify-reminder        skip post-edit verification reminder\n  \
              --check-cmd <CMD>           explicit completion check command run before finishing\n  \
              --yolo, --headless          autonomous headless parity aliases (accepted silently)"
            .to_string(),
        ["run", "prompt"] | ["prompt"] => "\
            alex run prompt — SYSTEM.md, AGENTS.md & .alex/tasks/*.md plugins\n\n\
            OPTIONS:\n  \
              -p, --prompt <TEXT>         inline prompt text (or positional arg / piped stdin)\n  \
              --prompt-file <PATH>        read user prompt from file\n  \
              --system <TEXT>             override system prompt inline\n  \
              --system-file <PATH>        override system prompt from file\n\n\
            SYSTEM PROMPT PRECEDENCE (message[0]):\n  \
              1. --system / --system-file\n  \
              2. <cwd>/.alex/SYSTEM.md    (skipped when ALEX_POLICY_LOCKED=1)\n  \
              3. ~/.alex/SYSTEM.md        (user / Living Box global persona)\n  \
              4. Embedded model-agnostic Core default\n\n\
            WORKSPACE CONTEXT & TASK PLUGINS (user-message prefix, KV-cache safe):\n  \
              <cwd>/AGENTS.md             repo instructions (skipped when ALEX_POLICY_LOCKED=1)\n  \
              ~/.alex/skills/<name>/SKILL.md  global Agent Skills ($ALEX_SKILLS_DIR)\n  \
              <cwd>/.alex/skills/<name>/SKILL.md  project Agent Skills (skipped when locked)\n  \
              ~/.alex/tasks/<name>.md     global flat-Markdown disposable `task` plugins\n  \
              <cwd>/.alex/tasks/<name>.md project flat-Markdown `task` plugins (overrides global)"
            .to_string(),
        ["run", "env"] | ["env"] => format!(
            "alex run env — Unified ~/.alex/ home & environment variables\n\n\
             HOME LAYOUT (~/.alex/ or $ALEX_HOME):\n  \
               credentials.json (0600)     silent fallback read of ~/.config/alex/credentials.json\n  \
               config.json                 preferences\n  \
               SYSTEM.md                   global system prompt override\n  \
               skills/<name>/SKILL.md      global Agent Skills ($ALEX_SKILLS_DIR)\n  \
               tasks/<name>.md             global task plugins ($ALEX_TASKS_DIR)\n  \
               sessions/                   session JSONL transcripts ($ALEX_SESSIONS_DIR)\n  \
               runtime/                    local sockets & tokens ($ALEX_DATA_DIR)\n\n\
             KEY ENV VARS:\n  \
               ALEX_MODEL, ALEX_FAST, ALEX_THINKING, ALEX_MAX_TOKENS, ALEX_CONTEXT_WINDOW\n  \
               ALEX_BASE_URL / AUTOMAGIK_LLM_BASE_URL / AUTOMAGIK_LLM_GATEWAY_URL ({DEFAULT_BASE_URL})\n  \
               AUTOMAGIK_LLM_API_KEY / ALEX_API_KEY / OPENAI_API_KEY (or /run/arca-secrets/*)\n  \
               ALEX_SHOW_THINKING=1        stream reasoning live to stderr\n  \
               ALEX_POLICY_LOCKED=1        block untrusted <cwd>/.alex/SYSTEM.md & AGENTS.md\n  \
               ALEX_PLUGINS_LOCKED=1       disable runtime plugin downloads / MCP pairing"
        ),
        ["tui"] => format!(
            "alex tui — Interactive inline Ratatui terminal shell (default on TTY)\n\n\
             USAGE:\n  \
               alex [tui] [OPTIONS]\n\n\
             FEATURES:\n  \
               Native scrollback (no alt-screen), fuzzy @file picker, streaming markdown,\n  \
               colored unified diffs, collapsible reasoning drawer (Ctrl+T), and live\n  \
               /model, /thinking, /fast, and /new slash commands.\n\n\
             OPTIONS:\n  \
               --attach <URL>              attach live to an alex-serve canonical session (ALEX_ATTACH_URL)\n  \
               --attach-token <TOKEN>      Owner bearer token for --attach (ALEX_ATTACH_TOKEN)\n  \
               --attach-token-file <PATH>  read Owner bearer token from file (ALEX_ATTACH_TOKEN_FILE)\n  \
               -m, --model <ID>            alex (default), alex-eco, alex-free\n  \
               --fast                      enable paid fast speed mode (requires `alex` tier)\n  \
               --thinking, --effort <L>    off | low | medium | high (default) | xhigh\n  \
               --cwd <DIR>                 workspace directory\n  \
               --system <TEXT> | --system-file <PATH>\n  \
               See `alex help run limits` for turn/token/worker flags."
        ),
        ["auth"] | ["login"] | ["whoami"] | ["logout"] => "\
            alex auth — Automagik ID authentication & credential storage\n\n\
            COMMANDS:\n  \
              alex login [--create] [--no-browser] [--device-url URL] [--poll-url URL]\n  \
              alex login --api-key KEY [--base-url URL]\n  \
                                          save a key; without --base-url the saved endpoint is kept\n  \
              alex whoami [--json]        show active identity, masked key & auth source\n  \
              alex logout                 remove saved credentials and the saved endpoint\n\n\
            STORAGE:\n  \
              Writes mode-0600 ~/.alex/credentials.json ($ALEX_HOME or $ALEX_CONFIG_DIR).\n  \
              Silently reads legacy ~/.config/alex/credentials.json and read-only Arca\n  \
              tmpfs secrets (/run/arca-secrets/*) without copying secrets onto /data."
            .to_string(),
        ["models"] => format!(
            "alex models — Canonical tiers & live gateway catalog\n\n\
             USAGE:\n  \
               alex models [--base-url URL] [--json]\n\n\
             CANONICAL TIERS (offline baseline, dynamically enriched from GET /v1/models):\n  \
               alex                        default paid tier (add --fast / /fast for speed)\n  \
               alex-eco                    sustainable low-energy / low-cost tier\n  \
               alex-free                   free community spare-capacity tier\n\n\
             Default endpoint: {DEFAULT_BASE_URL}"
        ),
        ["update"] | ["self-update"] | ["upgrade"] => "\
            alex update — Self-update binary from official GitHub Releases\n\n\
            USAGE:\n  \
              alex update [--edge] [--version TAG] [--check] [--force] [--prefix DIR] [--json]"
            .to_string(),
        ["plugins"] => "\
            alex plugins — Monorepo plugin registry & Ask-to-Pair capabilities (RFC 0001)\n\n\
            COMMANDS:\n  \
              alex plugins [list] [--json]   list official & installed plugins (~/.alex/plugins/)\n  \
              alex plugins unlock <NAME>     download & verify an official plugin (Ed25519 + SHA-256)\n  \
              alex plugins remove <NAME>     remove an installed plugin binary\n  \
              alex mcp <pair|search|call|list|unpair>  zero-config Ask-to-Pair MCP v2 plugin\n\n\
            COMMANDS THAT USE A PLUGIN:\n  \
              serve:    alex daemon | alex app-server   (see `alex help serve`)\n  \
              bridges:  alex codex  | alex claude       (see `alex help bridges`)\n\n\
            OFFICIAL MONOREPO PLUGINS (plugins/):\n  \
              mcp       zero-config Ask-to-Pair external tools via rmcp 3.x (partial disclosure)\n  \
              sandbox   0ms OS guardrails + Arca-compatible portable microVM Living Boxes\n  \
              serve     daemon / app-server / Coworker & Fractal CX hosting\n  \
              bridges   Codex & Claude Code proxies\n  \
              voice     live audio and Realtime (Linux microphone: install.sh --with-audio-devices)\n  \
              bench     unified Alex-Bench scientific runner\n  \
              workflow  repeatable multi-step workflows\n  \
              dataguard keeps personal data and secrets out of prompts, once enabled in a project\n  \
              simworld  practice worlds with simulated people"
            .to_string(),
        ["serve"] | ["daemon"] | ["app-server"] => "\
            alex serve — Persistent host / IDE server modes\n\n\
            COMMANDS:\n  \
              alex app-server [--listen ws://127.0.0.1:PORT | unix://PATH | stdio://] [--stdio] [--cwd DIR]\n  \
              alex daemon [--listen 127.0.0.1:PORT] [--runtime-dir DIR] [--cwd DIR] [--lifeline-stdin]\n\n\
            Run `alex daemon --help` or `alex app-server --help` for full listener flags."
            .to_string(),
        ["bridges"] | ["codex"] | ["claude"] => "\
            alex bridges — External CLI compatibility proxies\n\n\
            COMMANDS:\n  \
              alex codex [--model M] [--thinking L] [-- CODEX_ARGS...]\n  \
              alex claude [--model M] [--thinking L] [-- CLAUDE_ARGS...]\n\n\
            Run `alex codex --help` or `alex claude --help` for full proxy flags."
            .to_string(),
        other => format!(
            "No help topic for `{}`.\n\n\
             Available topics:\n  \
               run, run limits, run output, run visual, run prompt, run env,\n  \
               tui, auth, models, update, plugins, serve, bridges\n\n\
             Run `alex --help` for the top-level summary.",
            other.join(" ")
        ),
    }
}

#[derive(Debug)]
struct HeadlessArgs {
    model: String,
    base_url: String,
    /// Original pre-`--roles-file` base URL so `apply_to_orchestrator_config` can detect
    /// cross-origin changes and strip ambient credentials when a roles file targets another host.
    ambient_base_url: String,
    api_key_env: Option<String>,
    thinking: ThinkingLevel,
    max_tokens: Option<u32>,
    max_tokens_explicit: bool,
    context_window: Option<u32>,
    context_window_explicit: bool,
    compact_at_tokens: Option<u64>,
    max_media_request_bytes: Option<usize>,
    max_turns: u64,
    max_parallel: usize,
    fast: bool,
    delivery_attempt: u32,
    prompt: Option<String>,
    prompt_file: Option<PathBuf>,
    system: Option<String>,
    system_file: Option<PathBuf>,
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
    roles_file: Option<PathBuf>,
    role_policy: RolePolicy,
    attach_url: Option<String>,
    attach_token: Option<String>,
    attach_token_file: Option<PathBuf>,
}

fn parse_headless_args(raw: &[String]) -> Result<HeadlessArgs> {
    parse_headless_args_at(raw, resolve_base_url(None))
}

/// Parse with `env_base` as the endpoint used when no flag or orchestrator route names one.
fn parse_headless_args_at(raw: &[String], env_base: String) -> Result<HeadlessArgs> {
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
    let env_compact_at_tokens = std::env::var("ALEX_COMPACT_AT_TOKENS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0);
    let env_max_media_bytes = std::env::var("ALEX_MAX_MEDIA_BYTES")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok());
    let env_worker_max_tokens = std::env::var("ALEX_WORKER_MAX_TOKENS")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let env_worker_context_window = std::env::var("ALEX_WORKER_CONTEXT_WINDOW")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());

    let env_show_thinking = std::env::var("ALEX_SHOW_THINKING")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let env_fast = std::env::var("ALEX_FAST")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let env_attach_url = std::env::var("ALEX_ATTACH_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_attach_token = std::env::var("ALEX_ATTACH_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_attach_token_file = std::env::var_os("ALEX_ATTACH_TOKEN_FILE")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let mut explicit_max_parallel: Option<usize> = None;
    let mut explicit_model = false;
    let mut explicit_base_url = false;
    let mut explicit_thinking = false;
    let mut worker_model: Option<String> = None;
    let mut worker_effort: Option<ThinkingLevel> = None;
    let mut worker_base_url: Option<String> = None;
    let mut worker_max_tokens: Option<u32> = env_worker_max_tokens;
    let mut worker_context_window: Option<u32> = env_worker_context_window;
    let mut verifier_model: Option<String> = None;
    let mut verifier_effort: Option<ThinkingLevel> = None;
    let mut verifier_base_url: Option<String> = None;

    let mut out = HeadlessArgs {
        model: env_model,
        base_url: env_base.clone(),
        ambient_base_url: env_base,
        api_key_env: None,
        thinking: env_thinking,
        max_tokens: env_max_tokens,
        max_tokens_explicit: false,
        context_window: env_context_window,
        context_window_explicit: false,
        compact_at_tokens: env_compact_at_tokens,
        max_media_request_bytes: env_max_media_bytes,
        max_turns: DEFAULT_MAX_TURNS,
        max_parallel: DEFAULT_MAX_PARALLEL,
        fast: env_fast,
        delivery_attempt: 1,
        prompt: None,
        prompt_file: None,
        system: None,
        system_file: None,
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
        roles_file: None,
        role_policy: RolePolicy::default(),
        attach_url: env_attach_url,
        attach_token: env_attach_token,
        attach_token_file: env_attach_token_file,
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
                println!("{}", render_help(&["run"]));
                std::process::exit(0);
            }
            "-m" | "--model" => {
                out.model = next(&mut i, arg)?;
                explicit_model = true;
            }
            "--fast" => out.fast = true,
            "--no-fast" => out.fast = false,
            "--base-url" => {
                let bu = next(&mut i, arg)?.trim().to_string();
                out.base_url = bu.clone();
                out.ambient_base_url = bu;
                explicit_base_url = true;
            }
            "--api-key-env" => out.api_key_env = Some(next(&mut i, arg)?),
            "--thinking" | "--effort" => {
                out.thinking = ThinkingLevel::parse(&next(&mut i, arg)?)?;
                explicit_thinking = true;
            }
            "--roles-file" => out.roles_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--worker-model" => worker_model = Some(next(&mut i, arg)?),
            "--worker-effort" => worker_effort = Some(ThinkingLevel::parse(&next(&mut i, arg)?)?),
            "--worker-base-url" => worker_base_url = Some(next(&mut i, arg)?),
            "--worker-max-tokens" => {
                worker_max_tokens = Some(next(&mut i, arg)?.parse().context("--worker-max-tokens must be u32")?);
            }
            "--worker-context-window" => {
                worker_context_window = Some(next(&mut i, arg)?.parse().context("--worker-context-window must be u32")?);
            }
            "--verifier-model" => verifier_model = Some(next(&mut i, arg)?),
            "--verifier-effort" => verifier_effort = Some(ThinkingLevel::parse(&next(&mut i, arg)?)?),
            "--verifier-base-url" => verifier_base_url = Some(next(&mut i, arg)?),
            "--max-tokens" => {
                out.max_tokens = Some(next(&mut i, arg)?.parse().context("--max-tokens must be u32")?);
                out.max_tokens_explicit = true;
            }
            "--context-window" => {
                out.context_window = Some(next(&mut i, arg)?.parse().context("--context-window must be u32")?);
                out.context_window_explicit = true;
            }
            "--compact-at-tokens" => {
                let n: u64 = next(&mut i, arg)?.parse().context("--compact-at-tokens must be u64")?;
                if n == 0 {
                    out.compact_at_tokens = None;
                } else {
                    out.compact_at_tokens = Some(n);
                }
            }
            "--max-media-bytes" => {
                let n: usize = next(&mut i, arg)?.parse().context("--max-media-bytes must be usize")?;
                out.max_media_request_bytes = Some(n);
            }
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
            "--system-file" => out.system_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--cwd" => out.cwd = Some(PathBuf::from(next(&mut i, arg)?)),
            "--sessions-dir" => out.sessions_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--output-json" => out.output_json = Some(PathBuf::from(next(&mut i, arg)?)),
            "--visual-qc" => out.visual_qc = true,
            "--no-visual-verifier" | "--no-verifier" => out.no_visual_verifier = true,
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
            "--attach" => out.attach_url = Some(next(&mut i, arg)?),
            "--attach-token" => out.attach_token = Some(next(&mut i, arg)?),
            "--attach-token-file" => out.attach_token_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--yolo" | "--headless" => {}
            _ if arg.starts_with("--") => bail!("unknown flag {arg} (see `alex --help`)"),
            _ => positional.push(raw[i].clone()),
        }
        i += 1;
    }
    let has_role_config = out.roles_file.is_some()
        || worker_model.is_some()
        || worker_effort.is_some()
        || worker_base_url.is_some()
        || worker_max_tokens.is_some()
        || worker_context_window.is_some()
        || verifier_model.is_some()
        || verifier_effort.is_some()
        || verifier_base_url.is_some();
    if has_role_config {
        let loaded_file = match out.roles_file.as_deref() {
            Some(p) => Some(RolesFile::load_from_path(p)?),
            None => None,
        };
        let policy = RolePolicy::resolve(
            loaded_file.as_ref(),
            &RoleCliOverrides {
                orchestrator_model_explicit: explicit_model,
                orchestrator_effort_explicit: explicit_thinking,
                orchestrator_base_url_explicit: explicit_base_url,
                orchestrator_model: out.model.clone(),
                orchestrator_effort: out.thinking,
                orchestrator_base_url: out.base_url.clone(),
                orchestrator_api_key_env: out.api_key_env.clone(),
                fast: out.fast,
                worker_model,
                worker_effort,
                worker_base_url,
                worker_max_tokens,
                worker_context_window,
                verifier_model,
                verifier_effort,
                verifier_base_url,
            },
        )?;
        if let Some(orch) = &policy.orchestrator {
            out.model = orch.model.clone();
            out.thinking = orch.effort;
            out.base_url = orch.base_url.clone();
            if out.api_key_env.is_none() {
                out.api_key_env = orch.api_key_env.clone();
            }
        }
        out.role_policy = policy;
    } else {
        validate_fast_mode_for_model(&out.model, out.fast)?;
    }
    out.max_parallel = explicit_max_parallel.unwrap_or_else(|| default_max_parallel_for_model(&out.model, out.fast));
    if out.prompt.is_none() && !positional.is_empty() {
        out.prompt = Some(positional.join(" "));
    }
    Ok(out)
}

/// Orchestrator config plus the label of where the key it sends came from, `None` without a key.
/// Precedence: explicit CLI flags > --roles-file > env vars > built-in defaults.
fn orchestrator_llm(parsed: &HeadlessArgs) -> Result<(AlexLlmConfig, Option<String>)> {
    let mut llm = AlexLlmConfig::new(parsed.ambient_base_url.as_str(), parsed.model.as_str(), parsed.thinking);
    let (key, mut source) = resolve_api_key_with_source(None, parsed.api_key_env.as_deref()).unzip();
    llm.api_key = key;
    if !parsed.max_tokens_explicit && let Some(mt) = parsed.max_tokens {
        llm.max_tokens = mt;
    }
    if !parsed.context_window_explicit && let Some(cw) = parsed.context_window {
        llm.context_window = cw;
    }
    llm = parsed.role_policy.apply_to_orchestrator_config(llm)?;
    if parsed.max_tokens_explicit && let Some(mt) = parsed.max_tokens {
        llm.max_tokens = mt;
    }
    if parsed.context_window_explicit && let Some(cw) = parsed.context_window {
        llm.context_window = cw;
    }
    if llm.api_key.is_none() {
        // The role policy dropped the key, because the endpoint is on another host.
        source = None;
    } else if source.as_deref().is_some_and(|s| came_with_login(s, &llm.base_url)) {
        source = Some(LOGIN_KEY_SOURCE.to_string());
    }
    Ok((llm, source))
}

/// True when device login saved both the key in the file `source` and the endpoint `base_url`.
fn came_with_login(source: &str, base_url: &str) -> bool {
    load_credentials_with_path(None)
        .is_some_and(|(c, path)| path.display().to_string() == source && c.key_source == DEVICE_KEY_SOURCE)
        && load_config_api_base(None).is_some_and(|saved| same_endpoint(&saved, base_url))
}

async fn run_login(raw: &[String]) -> Result<()> {
    let mut opts = DeviceLoginOptions::default();
    let mut direct_api_key: Option<String> = None;
    let mut direct_base_url: Option<String> = None;
    let mut i = 0;
    while i < raw.len() {
        let arg = raw[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            raw.get(*idx).cloned().with_context(|| format!("{flag} requires a value"))
        };
        match arg {
            "-h" | "--help" => {
                println!("{}", render_help(&["auth"]));
                return Ok(());
            }
            "--api-key" => direct_api_key = Some(next(&mut i, arg)?),
            "--base-url" => direct_base_url = Some(next(&mut i, arg)?),
            "--create" => opts.create_account = true,
            "--no-browser" => opts.open_browser = false,
            "--device-url" | "--device-start-url" => opts.device_start_url = next(&mut i, arg)?,
            "--poll-url" | "--device-poll-url" => opts.device_poll_url = next(&mut i, arg)?,
            other => bail!("unknown flag for login: {other} (see `alex login --help`)"),
        }
        i += 1;
    }

    if let Some(key) = direct_api_key {
        if key.trim().is_empty() {
            bail!("--api-key must not be empty");
        }
        let save_key = || save_direct_api_key(&key, None);
        let (path, creds) = match &direct_base_url {
            Some(url) => {
                let url = validate_base_url(url).context("invalid --base-url")?;
                // The check above lets through some hosts that no request can use.
                alex_agentd::reqwest::Url::parse(&url).context("invalid --base-url")?;
                save_with_endpoint(&url, save_key).context("key not saved")?
            }
            None => save_key()?,
        };
        println!(
            "Saved Alex token ({}) to {} (mode 0600).",
            mask_secret(&creds.api_key),
            path.display()
        );
        let endpoint = resolve_base_url(None);
        println!("Endpoint that will receive it: {}", printable_endpoint(&endpoint));
        if is_cleartext(&endpoint) {
            println!("note: that endpoint uses http://, so the key travels unencrypted. Use https:// unless you trust the network.");
        }
        match load_config_api_base(None) {
            Some(saved) => note_env_endpoint(&saved, "the saved endpoint"),
            None => note_env_endpoint(DEFAULT_BASE_URL, "the default endpoint"),
        }
        if direct_base_url.is_none() {
            println!("If the key belongs to another endpoint, add --base-url URL.");
        }
        return Ok(());
    }
    if direct_base_url.is_some() {
        bail!("--base-url needs --api-key: signing in with Automagik ID gets the endpoint from your account");
    }

    device_sign_in(&opts).await?;
    Ok(())
}

/// Save an endpoint and the key that belongs to it, or neither: a key next to the wrong endpoint
/// would be sent to another host. An endpoint already in use, or the hosted default, needs no write.
fn save_with_endpoint<T>(base_url: &str, save_key: impl FnOnce() -> Result<T>) -> Result<T> {
    let must_save = match load_config_api_base(None) {
        Some(saved) => saved != base_url,
        None => !is_hosted_gateway(base_url),
    };
    if !must_save {
        return save_key();
    }
    let failed = || format!("could not save your endpoint {base_url}");
    let config = alex_config_dir().context("could not determine Alex config directory (HOME unset)")?.join("config.json");
    // A copy that is renamed back, so that undoing needs no space on a full disk.
    let backup = config.with_file_name(format!(".config.json.bak.{}", std::process::id()));
    let existed = config.exists();
    let saved = if existed { std::fs::copy(&config, &backup).map(drop) } else { Ok(()) }
        .map_err(anyhow::Error::from)
        .and_then(|()| save_config_api_base(base_url, None));
    if let Err(err) = saved {
        let _ = std::fs::remove_file(&backup);
        return Err(err.context(failed()));
    }
    let result = save_key();
    if result.is_ok() {
        let _ = std::fs::remove_file(&backup);
        return result;
    }
    let undone = if existed { std::fs::rename(&backup, &config) } else { std::fs::remove_file(&config) };
    match undone {
        Ok(()) => result,
        Err(e) => result.with_context(|| {
            format!("your endpoint is now {base_url} and could not be put back ({e}); run `alex logout` before using alex")
        }),
    }
}

/// Say so when an environment variable sends the key to another host than `base_url`.
fn note_env_endpoint(base_url: &str, what: &str) {
    if let Some((var, url)) = env_base_url()
        && !same_origin(&url, base_url)
    {
        println!(
            "note: `{var}` points to another host and wins over {what} {}. Unset it to use that one.",
            printable_endpoint(base_url)
        );
    }
}

/// Sign in with Automagik ID and return the endpoint the new token belongs to.
async fn device_sign_in(opts: &DeviceLoginOptions) -> Result<String> {
    match run_device_login(opts, |uri, code| {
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
            // An endpoint saved by an earlier account is replaced.
            let creds = res.into_credentials();
            let path = save_with_endpoint(&res.base_url, || save_credentials(&creds, None)).context("not signed in")?;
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
            note_env_endpoint(&res.base_url, "your account's endpoint");
            println!("Try: alex models  or  alex \"hello\"");
            Ok(res.base_url)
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
    let mut base_url = resolve_base_url(None);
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

    let base_url = printable_endpoint(&base_url);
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
                println!("{}", render_help(&["auth"]));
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
    // The next key may belong to another account, so it must not inherit this endpoint.
    if let Some(url) = clear_config_api_base(None).context("could not remove the saved endpoint")? {
        println!("Removed the saved endpoint {}.", printable_endpoint(&url));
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

async fn run_plugins_cmd(raw: &[String]) -> Result<()> {
    match raw.first().map(String::as_str) {
        Some("-h") | Some("--help") | Some("help") => {
            println!("{}", render_help(&["plugins"]));
            return Ok(());
        }
        None | Some("list") | Some("--json") => {
            let as_json = raw.iter().any(|a| a == "--json");
            let items = list_plugins_status();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                println!("Alex plugins ({}):\n", plugins_dir().display());
                for p in items {
                    let badge = if p.installed {
                        "★ unlocked"
                    } else if p.builtin_transition {
                        "• built-in"
                    } else if !p.available {
                        "○ not available yet"
                    } else {
                        "○ unlockable"
                    };
                    println!("  {:<10} {:<19} {}", p.name, badge, p.summary);
                }
                println!("\nTip: just run `alex <plugin>` or ask Alex in TUI to unlock & pair tools automatically.");
            }
            return Ok(());
        }
        Some("unlock") | Some("install") | Some("add") => {
            let name = raw
                .get(1)
                .map(String::as_str)
                .ok_or_else(|| anyhow::anyhow!("usage: alex plugins unlock <NAME>"))?;
            let outcome = ensure_official_plugin_unlocked(name, &UnlockOptions::default()).await?;
            match outcome {
                UnlockOutcome::AlreadyInstalled(p) => {
                    println!("★ Ability already unlocked: {name} ({})", p.display());
                }
                UnlockOutcome::Unlocked { path, bytes, .. } => {
                    println!(
                        "★ Ability unlocked: {name} (verified · {:.1} MB → {})",
                        bytes as f64 / (1024.0 * 1024.0),
                        path.display()
                    );
                }
            }
            return Ok(());
        }
        Some("remove") | Some("rm") | Some("uninstall") => {
            let name = raw
                .get(1)
                .map(String::as_str)
                .ok_or_else(|| anyhow::anyhow!("usage: alex plugins remove <NAME>"))?;
            let (path, removed) = remove_plugin_in(&plugins_dir(), name)?;
            if removed {
                println!("Removed plugin `{name}` ({}).", path.display());
            } else {
                println!("Plugin `{name}` is not installed in {}.", path.display());
            }
            return Ok(());
        }
        Some(other) => bail!("unknown `alex plugins` subcommand `{other}` (run `alex help plugins`)"),
    }
}

async fn run_plugin_subcommand(cmd: &str, args: &[String]) -> Result<()> {
    let official = lookup_official_plugin(cmd);
    let plugin_name = official.map(|s| s.name).unwrap_or(cmd);
    let forwarded_args: Vec<String> = if plugin_name != cmd {
        let mut v = Vec::with_capacity(args.len() + 1);
        v.push(cmd.to_string());
        v.extend(args.iter().cloned());
        v
    } else {
        args.to_vec()
    };

    let bin = if let Some(existing) = resolve_plugin_binary(plugin_name) {
        existing
    } else if let Some(spec) = official {
        match ensure_official_plugin_unlocked(spec.name, &UnlockOptions::default()).await? {
            UnlockOutcome::AlreadyInstalled(p) => p,
            UnlockOutcome::Unlocked { path, bytes, .. } => {
                eprintln!(
                    "★ Ability unlocked: {} (verified · {:.1} MB)",
                    spec.name,
                    bytes as f64 / (1024.0 * 1024.0)
                );
                path
            }
        }
    } else {
        bail!("plugin `{cmd}` is not installed (see `alex plugins list`)");
    };
    let code = run_plugin_passthrough(&bin, &forwarded_args).await?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

async fn run_models(raw: &[String]) -> Result<()> {
    let mut base_url = resolve_base_url(None);
    let mut as_json = false;
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "-h" | "--help" => {
                println!("{}", render_help(&["models"]));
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
    let api_key = resolve_api_key(None, None);
    let catalog = fetch_enriched_model_catalog(&base_url, api_key, None, ThinkingLevel::High).await;
    let models: Vec<String> = catalog.into_iter().map(|m| m.id).collect();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&models)?);
    } else {
        for m in models {
            println!("{m}");
        }
    }
    Ok(())
}

const SIGNED_OUT: &str = "you're not signed in. Run `alex login` first, then try again.";

async fn run_headless(raw: &[String]) -> Result<()> {
    let parsed = parse_headless_args(raw)?;
    let resolved_llm = orchestrator_llm(&parsed); // before `parsed` is taken apart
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

    if let Some(attach_url) = parsed.attach_url {
        let token = if let Some(tok) = parsed.attach_token.filter(|t| !t.trim().is_empty()) {
            Some(tok.trim().to_string())
        } else if let Some(path) = parsed.attach_token_file {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading --attach-token-file {}", path.display()))?;
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() { None } else { Some(trimmed) }
        } else {
            None
        };
        return launch_attached_tui(AttachedTuiOptions {
            base_url: attach_url,
            token,
            workspace,
            model: parsed.model,
            thinking: parsed.thinking,
            fast: parsed.fast,
        })
        .await;
    }

    let sessions_root = parsed.sessions_dir.unwrap_or_else(default_sessions_root);
    let realism_env_run_id = std::env::var("REALISM_BENCH_RUN_ID")
        .or_else(|_| std::env::var("LMARK_RUN_ID"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    let in_realism_bench = realism_env_run_id.is_some();
    let run_id = realism_env_run_id.unwrap_or_else(|| format!("alex-{}-{}", utc_ms(), std::process::id()));

    let (llm, key_source) = resolved_llm?;
    let signed_out = needs_sign_in(&llm);
    if signed_out && !parsed.events_jsonl && parsed.output_json.is_none() {
        bail!(SIGNED_OUT);
    }

    let view_mode = if parsed.events_jsonl {
        ViewMode::EventsJsonl
    } else if parsed.quiet {
        ViewMode::Quiet
    } else {
        ViewMode::Terminal { show_thinking: parsed.show_thinking }
    };

    let system_prompt = if let Some(s) = parsed.system {
        Some(s)
    } else if let Some(path) = parsed.system_file {
        Some(std::fs::read_to_string(&path).with_context(|| format!("reading system file {}", path.display()))?)
    } else {
        None
    };

    let cfg = RunConfig {
        llm: llm.clone(),
        workspace,
        sessions_root,
        run_id,
        prompt,
        system_prompt,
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
        role_policy: parsed.role_policy,
        compact_at_tokens: parsed.compact_at_tokens,
        max_media_request_bytes: parsed.max_media_request_bytes,
    };
    let report = if signed_out {
        report_unstarted_run(cfg, SIGNED_OUT)?
    } else {
        run_agent(cfg).await?
    };

    if let Some(path) = parsed.output_json {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, serde_json::to_string_pretty(&report)? + "\n")?;
    }
    if exit_code_for_headless_status(&report.status) != 0 {
        bail!("{}", run_failure_message(&report.status, &report.final_answer, &llm, key_source.as_deref()));
    }
    Ok(())
}

fn exit_code_for_headless_status(status: &str) -> i32 {
    match status {
        "completed" | "ok" => 0,
        _ => 1,
    }
}

fn run_stop_cmd() -> Result<()> {
    println!("alex runs ephemerally inside its Arca container or host (no local microVM to stop).");
    println!("Use Ctrl+C or POST /v1/cancel to stop an active turn.");
    Ok(())
}

async fn run_tui(args: &[String]) -> Result<()> {
    if let Some(bridge) = std::env::var_os("ALEX_PERSONAL_BRIDGE") {
        if !args.is_empty() && !args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
            bail!("Local TUI options are unavailable in personal mode");
        }
        if args.is_empty() {
            return personal_tui::launch(bridge.into()).await;
        }
    }
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{}", render_help(&["tui"]));
        return Ok(());
    }

    let mut parsed = parse_headless_args(args)?;
    let resolved_llm = orchestrator_llm(&parsed); // before `parsed` is taken apart
    let system_prompt = if let Some(s) = parsed.system {
        Some(s)
    } else if let Some(path) = parsed.system_file {
        Some(std::fs::read_to_string(&path).with_context(|| format!("reading system file {}", path.display()))?)
    } else {
        None
    };
    let workspace = match parsed.cwd {
        Some(d) => d,
        None => std::env::current_dir().context("current dir")?,
    };

    if let Some(attach_url) = parsed.attach_url {
        let token = if let Some(tok) = parsed.attach_token.filter(|t| !t.trim().is_empty()) {
            Some(tok.trim().to_string())
        } else if let Some(path) = parsed.attach_token_file {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading --attach-token-file {}", path.display()))?;
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() { None } else { Some(trimmed) }
        } else {
            None
        };
        return launch_attached_tui(AttachedTuiOptions {
            base_url: attach_url,
            token,
            workspace,
            model: parsed.model,
            thinking: parsed.thinking,
            fast: parsed.fast,
        })
        .await;
    }

    let sessions_root = parsed.sessions_dir.unwrap_or_else(default_sessions_root);
    let (mut llm, mut api_key_source) = resolved_llm?;
    if needs_sign_in(&llm) {
        println!("Welcome to Alex. Sign in once to start.");
        let login_base = device_sign_in(&DeviceLoginOptions::default()).await?;
        // Parse again so that the worker and verifier roles follow the endpoint too.
        parsed = parse_headless_args_at(args, login_base.clone())?;
        (llm, api_key_source) = orchestrator_llm(&parsed)?;
        if !same_origin(&llm.base_url, &login_base) {
            bail!(
                "you're signed in, but your account uses {login_base} and this session is set to {}. \
                 Remove `--base-url` or the orchestrator route, then run `alex` again.",
                llm.base_url
            );
        }
    }

    launch_interactive_tui(TuiSessionOptions {
        llm,
        api_key_source,
        workspace,
        sessions_root,
        system_prompt,
        enable_tools: parsed.enable_tools,
        enable_subagents: parsed.enable_subagents,
        visual_qc: parsed.visual_qc,
        no_visual_verifier: parsed.no_visual_verifier,
        max_turns: parsed.max_turns,
        max_parallel: parsed.max_parallel,
        fast: parsed.fast,
        role_policy: parsed.role_policy,
        compact_at_tokens: parsed.compact_at_tokens,
        max_media_request_bytes: parsed.max_media_request_bytes,
    })
    .await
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
        assert_eq!(def.max_parallel, 6);
        assert_eq!(def.delivery_attempt, 1);

        let eco_args: Vec<String> = ["--model", "alex-eco"].into_iter().map(String::from).collect();
        assert_eq!(parse_headless_args(&eco_args).unwrap().max_parallel, 4);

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

        let sys_file_args: Vec<String> = ["--system-file", "SYSTEM.md", "-p", "hi"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(parse_headless_args(&sys_file_args).unwrap().system_file, Some(PathBuf::from("SYSTEM.md")));

        let attach_args: Vec<String> = [
            "--attach",
            "http://127.0.0.1:18088",
            "--attach-token",
            "tok-123",
            "--attach-token-file",
            "/tmp/owner.tok",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let attach_parsed = parse_headless_args(&attach_args).unwrap();
        assert_eq!(attach_parsed.attach_url.as_deref(), Some("http://127.0.0.1:18088"));
        assert_eq!(attach_parsed.attach_token.as_deref(), Some("tok-123"));
        assert_eq!(attach_parsed.attach_token_file, Some(PathBuf::from("/tmp/owner.tok")));
    }

    #[test]
    fn progressive_help_tree_is_concise_and_navigable_by_concatenated_words() {
        let root = render_help(&[]);
        assert!(root.lines().count() <= 22, "root help must stay concise:\n{root}");
        assert!(!root.contains("alex stop"), "dead stop stub must stay out of root help");
        assert!(root.contains("alex help run"));

        let run = render_help(&["run"]);
        assert!(run.contains("alex help run limits"));
        assert!(run.contains("alex help run prompt"));

        let limits = render_help(&["run", "limits"]);
        assert!(limits.contains("--max-turns"));
        assert!(limits.contains("--max-parallel"));

        let prompt = render_help(&["run", "prompt"]);
        assert!(prompt.contains("SYSTEM.md"));
        assert!(prompt.contains("AGENTS.md"));
        assert!(prompt.contains("ALEX_POLICY_LOCKED"));

        let env_help = render_help(&["run", "env"]);
        assert!(env_help.contains("~/.alex/"));

        let unknown = render_help(&["does", "not", "exist"]);
        assert!(unknown.contains("Available topics:"));
    }

    #[test]
    fn mistyped_commands_are_caught_and_prompts_are_not() {
        for (word, argc, meant) in [
            ("lgoin", 1, "login"),
            ("logn", 1, "login"),
            ("update", 1, ""),
            ("plugin", 2, "plugins"),
            ("doctor", 1, "whoami"),
            ("hello", 1, ""),
            ("Fix the failing test", 1, ""),
            ("model", 4, ""),
            ("bencj", 3, ""),
            ("log in", 1, ""),
            ("log out", 1, ""),
        ] {
            assert_eq!(mistyped_command(word, argc).unwrap_or(""), meant, "{word}");
        }
    }

    #[test]
    fn the_login_endpoint_reaches_every_role_unless_one_was_set_explicitly() {
        let bases = |args: &[&str]| {
            let raw: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            let parsed = parse_headless_args_at(&raw, "https://tenant.example/v1".into()).unwrap();
            let worker = parsed.role_policy.worker.as_ref().map(|w| w.base_url.clone());
            (orchestrator_llm(&parsed).unwrap().0.base_url, worker)
        };
        let tenant = "https://tenant.example/v1".to_string();
        assert_eq!(bases(&[]), (tenant.clone(), None));
        // Any role flag builds a policy whose orchestrator route is only inherited.
        assert_eq!(bases(&["--worker-model", "alex-swarm"]), (tenant.clone(), Some(tenant)));
        assert_eq!(bases(&["--base-url", " https://mine.example/v1 "]).0, "https://mine.example/v1");
    }

    #[test]
    fn headless_exit_code_is_nonzero_on_llm_error_and_spiral_exhausted() {
        assert_eq!(exit_code_for_headless_status("completed"), 0);
        assert_eq!(exit_code_for_headless_status("ok"), 0);
        assert_eq!(exit_code_for_headless_status("llm_error"), 1);
        assert_eq!(exit_code_for_headless_status("spiral_exhausted"), 1);
        assert_eq!(exit_code_for_headless_status("gate_failed"), 1);
        assert_eq!(exit_code_for_headless_status("max_turns_reached"), 1);
        assert_eq!(exit_code_for_headless_status("verifier_rejected"), 1);
        assert_eq!(exit_code_for_headless_status("unverified"), 1);
    }

    #[test]
    fn parses_multi_role_cli_flags_and_roles_file_precedence() {
        let dir = std::env::temp_dir().join(format!(
            "alex-cli-roles-test-{}-{}",
            std::process::id(),
            utc_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let roles_path = dir.join("roles.json");
        std::fs::write(
            &roles_path,
            r#"{
              "routes": {
                "orch": { "base_url": "http://127.0.0.1:8001/v1", "context_window": 131072 },
                "worker": { "base_url": "http://127.0.0.1:8002/v1", "max_tokens": 12000 },
                "verifier": { "base_url": "http://127.0.0.1:8003/v1", "supports_vision": true }
              },
              "orchestrator": { "route": "orch", "model": "orch-vanilla", "effort": "high" },
              "worker": { "route": "worker", "model": "worker-swift", "effort": "high" },
              "verifier": { "route": "verifier", "model": "verifier-vlm", "effort": "high" }
            }"#,
        )
        .unwrap();

        let args: Vec<String> = [
            "--roles-file",
            roles_path.to_str().unwrap(),
            "--worker-effort",
            "xhigh",
            "--verifier-base-url",
            "http://127.0.0.1:9003/v1",
            "-p",
            "build",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_headless_args(&args).unwrap();
        assert_eq!(parsed.model, "orch-vanilla");
        assert_eq!(parsed.base_url, "http://127.0.0.1:8001/v1");
        assert_eq!(parsed.thinking, ThinkingLevel::High);
        assert!(parsed.role_policy.worker_explicit);
        assert!(parsed.role_policy.strict_verifier_gate);
        let w = parsed.role_policy.worker.as_ref().unwrap();
        assert_eq!(w.model, "worker-swift");
        assert_eq!(w.effort, ThinkingLevel::XHigh);
        assert_eq!(w.base_url, "http://127.0.0.1:8002/v1");
        let v = parsed.role_policy.verifier.as_ref().unwrap();
        assert_eq!(v.model, "verifier-vlm");
        assert_eq!(v.base_url, "http://127.0.0.1:9003/v1");
        assert_eq!(v.route, None, "explicit --verifier-base-url must clear file route label");

        let help = render_help(&["run", "roles"]);
        assert!(help.contains("--roles-file"));
        assert!(help.contains("--worker-model"));
        assert!(help.contains("--worker-max-tokens"));
        assert!(help.contains("--verifier-effort"));

        let realism_args: Vec<String> = [
            "--model",
            "Qwen/Qwen4-35B-A3B-FP8",
            "--worker-max-tokens",
            "32768",
            "--worker-context-window",
            "131072",
            "--compact-at-tokens",
            "110000",
            "--max-media-bytes",
            "8388608",
            "--no-verifier",
            "-p",
            "render",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let rp = parse_headless_args(&realism_args).unwrap();
        assert_eq!(rp.max_parallel, 6);
        assert_eq!(rp.compact_at_tokens, Some(110_000));
        assert_eq!(rp.max_media_request_bytes, Some(8_388_608));
        assert!(rp.no_visual_verifier);
        let rw = rp.role_policy.worker.as_ref().unwrap();
        assert_eq!(rw.max_tokens, Some(32_768));
        assert_eq!(rw.context_window, Some(131_072));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
