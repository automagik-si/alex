//! `alex-serve` binary — `alex daemon` & `alex app-server` plugin (RFC 0001 §6).

use std::path::PathBuf;

use alex_agentd::alex_llm::{DEFAULT_BASE_URL, DEFAULT_MODEL, ThinkingLevel};
use alex_protocol::fractal_cx::{MicroVmNetworkPolicy, MicroVmResources};
use alex_serve::codex_rpc::{CodexRpcConfig, CodexRpcServer, serve_stdio};
use alex_serve::daemon::{DaemonConfig, ServerMode, run_daemon};
use alex_serve::default_alex_data_dir;
use alex_serve::fractal_cx::FractalCxConfig;
use alex_serve::oidc_auth::{DEFAULT_OIDC_CLIENT_ID, DEFAULT_OIDC_ISSUER, OidcConfig};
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
            println!("alex-serve {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "serve",
                    "binary": "alex-serve",
                    "version": env!("CARGO_PKG_VERSION"),
                    "subcommands": ["serve", "daemon", "app-server", "land"],
                    "description": "Persistent daemon & serverless app-server (HTTP/WS/UDS /v1/*, Codex JSON-RPC 2.0, Anthropic bridge, Coworker & Fractal CX)"
                }))?
            );
            Ok(())
        }
        Some("app-server") => run_server_cmd(ServerMode::AppServer, &args[1..]).await,
        Some("daemon") => run_server_cmd(ServerMode::Daemon, &args[1..]).await,
        Some("doctor") => match args.get(1).map(String::as_str) {
            Some("tls") => alex_serve::tls_doctor::run_doctor_tls_cmd(&args[2..]).await,
            other => bail!(
                "unknown `alex-serve doctor` subcommand `{}` (expected: tls)",
                other.unwrap_or("<missing>")
            ),
        },
        Some("land") => std::process::exit(alex_serve::land_client::run_land_cmd(&args[1..]).await?),
        Some(other) => bail!("unknown `alex-serve` subcommand `{other}` (expected: app-server | daemon | doctor | land)"),
    }
}

fn print_root_help() {
    println!(
        "alex-serve {} — Alex daemon & app-server plugin\n\n\
         USAGE:\n  \
           alex app-server [OPTIONS]          serverless-first JSON-RPC 2.0 / HTTP / UDS server\n  \
           alex daemon [OPTIONS]              persistent background server\n  \
           alex-serve doctor tls [OPTIONS]    verify observed PQ TLS 1.3 key exchange (0x11EC)\n  \
           alex-serve land [OPTIONS] [HEAD]   bundle a change and submit it to a Lander\n\n\
         Run `alex app-server --help`, `alex daemon --help`, `alex-serve doctor tls --help`, or `alex-serve land --help` for flags.",
        env!("CARGO_PKG_VERSION")
    );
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
    let mut alex_dir: Option<PathBuf> = None;
    let mut web_dir: Option<PathBuf> = None;
    let mut evolution_dir: Option<PathBuf> = None;
    let mut work_cwd: Option<PathBuf> = None;
    let mut base_url: Option<String> = None;
    let mut model: Option<String> = None;
    let mut thinking: Option<ThinkingLevel> = None;
    let mut api_key_env: Option<String> = None;
    let mut max_tokens: Option<u32> = None;
    let mut context_window: Option<u32> = None;
    let mut max_turns: Option<u64> = None;
    let mut enable_tools = true;
    let mut enable_journal = true;
    let mut stdio_mode = false;
    let mut ws_token_file: Option<PathBuf> = None;
    // Serverless-first: `app-server` defaults to exiting cleanly when parent stdin closes.
    let mut lifeline_stdin = mode == ServerMode::AppServer;
    let mut allow_unauthenticated = false;
    let mut allow_non_loopback = false;
    let mut oidc_enable = false;
    let mut oidc_issuer: Option<String> = None;
    let mut oidc_client_id: Option<String> = None;
    let mut oidc_allowed_subs: Option<Vec<String>> = None;
    let mut oidc_allowed_emails: Option<Vec<String>> = None;
    let mut oidc_public_origin: Option<String> = None;
    let mut disable_owner_token_login = false;
    let mut fcx_arca: Option<String> = std::env::var("ALEX_FRACTAL_CX_ARCA").ok().filter(|s| !s.trim().is_empty());
    let mut fcx_arca_token_file: Option<PathBuf> = std::env::var_os("ALEX_FRACTAL_CX_ARCA_TOKEN_FILE").filter(|v| !v.is_empty()).map(PathBuf::from);
    let mut fcx_tenant: Option<String> = std::env::var("ALEX_FRACTAL_CX_TENANT").ok().filter(|s| !s.trim().is_empty());
    let mut fcx_pool: Option<String> = std::env::var("ALEX_FRACTAL_CX_POOL").ok().filter(|s| !s.trim().is_empty());
    let mut fcx_rootfs: Option<String> = std::env::var("ALEX_FRACTAL_CX_ROOTFS").ok().filter(|s| !s.trim().is_empty());
    let mut fcx_pepper_file: Option<PathBuf> = std::env::var_os("ALEX_FRACTAL_CX_PEPPER_FILE").filter(|v| !v.is_empty()).map(PathBuf::from);
    let mut fcx_secrets: Vec<String> = Vec::new();
    let mut fcx_resources = MicroVmResources::default();
    let mut fcx_network_policy = MicroVmNetworkPolicy::EgressAllowlist;
    let cmd_name = mode.as_str();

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
                       alex {cmd_name} [OPTIONS]\n\n\
                     Run the Alex Harness server with full Codex app-server JSON-RPC 2.0 parity\n\
                     (ws://, unix://, stdio://) + OpenAI HTTP/SSE (/v1/models, /v1/chat/completions,\n\
                     /v1/responses) + native omnipresent multimodal + Automagik protocol v2.\n\n\
                     OPTIONS:\n  \
                       --listen <URL|ADDR>    Listen endpoint: ws://127.0.0.1:PORT, 127.0.0.1:PORT,\n  \
                                              0.0.0.0:PORT (requires --allow-non-loopback + --token-file),\n  \
                                              unix://PATH, or stdio://\n  \
                       --allow-non-loopback   Allow binding non-loopback TCP (e.g. 0.0.0.0:7700 inside Arca);\n  \
                                              strictly requires --token-file and enforces Bearer auth on HTTP & WS\n  \
                       --stdio                Run Codex JSON-RPC 2.0 over stdin/stdout (same as --listen stdio://)\n  \
                       --ws-token-file <PATH> Require WebSocket clients to send Bearer token from PATH\n  \
                       --runtime-dir <DIR>    Base 0700 runtime directory\n  \
                       --socket <PATH>        Control Unix socket path (0600; default: <runtime-dir>/control.sock)\n  \
                       --token-file <PATH>    Bearer token file path (0600/0400; default: <runtime-dir>/token)\n  \
                       --observer-file <PATH> Published protocol v2 loopback address file (default: <runtime-dir>/observer.addr)\n  \
                       --data-dir <DIR>       Journal/media state directory (default: <runtime-dir>)\n  \
                       --alex-dir <DIR>       Persistent /alex volume root containing repo/ & runtime/ (or ALEX_DIR)\n  \
                       --web-dir <DIR>        Built single-origin SPA directory (apps/web/dist; or ALEX_WEB_DIR)\n  \
                       --oidc-enable          Enable Automagik ID OIDC; when no allowlist is set, the first valid\n  \
                                              sign-in atomically claims ownership (or ALEX_OIDC_ENABLED=1)\n  \
                       --oidc-issuer <URL>    Automagik ID OIDC issuer URL (default: {DEFAULT_OIDC_ISSUER}; or ALEX_OIDC_ISSUER)\n  \
                       --oidc-client-id <ID>  Automagik ID OIDC client ID (default: {DEFAULT_OIDC_CLIENT_ID}; or ALEX_OIDC_CLIENT_ID)\n  \
                       --oidc-allowed-sub <SUB> Repeatable allowed OIDC subject (overrides ALEX_OIDC_ALLOWED_SUBS)\n  \
                       --oidc-allowed-email <EMAIL> Repeatable allowed verified OIDC email (overrides ALEX_OIDC_ALLOWED_EMAILS;\n  \
                                              note: Automagik ID omits email scope by default per RFC 0032; prefer --oidc-allowed-sub)\n  \
                       --oidc-public-origin <ORIGIN> Public origin (scheme://host[:port]) for OIDC callback URLs\n  \
                                              (required on non-loopback listeners or behind TLS proxies; or ALEX_OIDC_PUBLIC_ORIGIN)\n  \
                       --disable-owner-token-login Disable POST /_alex/auth/login browser login (requires OIDC; or ALEX_OIDC_DISABLE_OWNER_TOKEN_LOGIN)\n  \
                       --evolution-dir <DIR>  Living Box evolution state dir containing active.json/transition.json\n  \
                       --fractal-cx-arca <EP> Enable live per-person FractalCx Firecracker dispatcher (unix:///run/arca/services.sock or https://...)\n  \
                       --fractal-cx-arca-token-file <PATH> Arca Bearer token file (0400/0600, e.g. /run/arca-secrets/arca_api_token)\n  \
                       --fractal-cx-tenant <ID> Tenant ID enforced by Arca\n  \
                       --fractal-cx-pool <NAME> Arca PoolAdmission pool class name (Role::Cx)\n  \
                       --fractal-cx-rootfs <REF> Pinned rootfs catalog ref (e.g. ghcr.io/automagik-si/alex@sha256:...)\n  \
                       --fractal-cx-pepper-file <PATH> HMAC pepper file for zero-PII person_key_hmac\n  \
                       --fractal-cx-secret <NAME> Repeatable tenant secret name forwarded to guest tmpfs\n  \
                       --fractal-cx-idle-ttl-s <N> Per-person VM idle TTL in seconds (default: 300)\n  \
                       --fractal-cx-max-ttl-s <N> Per-person VM max TTL in seconds (default: 3600, cap: 86400)\n  \
                       --fractal-cx-airgapped Run per-person VMs with network_policy=airgapped\n  \
                       --cwd <DIR>            Workspace directory for coding tools (default: current dir)\n  \
                       -m, --model <ID>       Initial Alex model (default: ALEX_MODEL or {DEFAULT_MODEL})\n  \
                       --thinking <LEVEL>     off | low | high | xhigh (default: high)\n  \
                       --base-url <URL>       Upstream OpenAI-compatible base URL (default: {DEFAULT_BASE_URL})\n  \
                       --api-key-env <VAR>    Env var holding API key\n  \
                       --max-tokens <N>       Override max completion tokens\n  \
                       --context-window <N>   Override model context window\n  \
                       --max-turns <N>        Max agent turns per submitted prompt\n  \
                       --no-tools             Disable workspace coding tools\n  \
                       --no-journal           Disable on-disk journal.jsonl writes (strict RAM-only ephemeral mode)\n  \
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
                    listen_addr = Some(parsed);
                    if raw_addr.starts_with("ws://") {
                        lifeline_stdin = false;
                    }
                }
            }
            "--allow-non-loopback" => allow_non_loopback = true,
            "--ws-token-file" => ws_token_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--runtime-dir" => runtime_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--socket" => socket_path = Some(PathBuf::from(next(&mut i, arg)?)),
            "--token-file" => token_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--observer-file" => observer_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--data-dir" => data_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--alex-dir" => alex_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--web-dir" => web_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--oidc-enable" => oidc_enable = true,
            "--oidc-issuer" => oidc_issuer = Some(next(&mut i, arg)?),
            "--oidc-client-id" => oidc_client_id = Some(next(&mut i, arg)?),
            "--oidc-allowed-sub" => {
                oidc_allowed_subs
                    .get_or_insert_with(Vec::new)
                    .push(next(&mut i, arg)?);
            }
            "--oidc-allowed-email" => {
                oidc_allowed_emails
                    .get_or_insert_with(Vec::new)
                    .push(next(&mut i, arg)?);
            }
            "--oidc-public-origin" => {
                let val = next(&mut i, arg)?;
                if val.trim().is_empty() {
                    bail!("--oidc-public-origin must not be empty");
                }
                oidc_public_origin = Some(val);
            }
            "--disable-owner-token-login" => disable_owner_token_login = true,
            "--evolution-dir" => evolution_dir = Some(PathBuf::from(next(&mut i, arg)?)),
            "--fractal-cx-arca" => fcx_arca = Some(next(&mut i, arg)?),
            "--fractal-cx-arca-token-file" => fcx_arca_token_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--fractal-cx-tenant" => fcx_tenant = Some(next(&mut i, arg)?),
            "--fractal-cx-pool" => fcx_pool = Some(next(&mut i, arg)?),
            "--fractal-cx-rootfs" => fcx_rootfs = Some(next(&mut i, arg)?),
            "--fractal-cx-pepper-file" => fcx_pepper_file = Some(PathBuf::from(next(&mut i, arg)?)),
            "--fractal-cx-secret" => fcx_secrets.push(next(&mut i, arg)?),
            "--fractal-cx-idle-ttl-s" => {
                fcx_resources.idle_ttl_s = next(&mut i, arg)?.parse().context("--fractal-cx-idle-ttl-s must be u64")?;
            }
            "--fractal-cx-max-ttl-s" => {
                fcx_resources.max_ttl_s = next(&mut i, arg)?.parse().context("--fractal-cx-max-ttl-s must be u64")?;
            }
            "--fractal-cx-airgapped" => fcx_network_policy = MicroVmNetworkPolicy::Airgapped,
            "--cwd" => work_cwd = Some(PathBuf::from(next(&mut i, arg)?)),
            "--base-url" => base_url = Some(next(&mut i, arg)?),
            "-m" | "--model" => model = Some(next(&mut i, arg)?),
            "--thinking" | "--effort" => thinking = Some(ThinkingLevel::parse(&next(&mut i, arg)?)?),
            "--api-key-env" => api_key_env = Some(next(&mut i, arg)?),
            "--max-tokens" => max_tokens = Some(next(&mut i, arg)?.parse().context("--max-tokens must be u32")?),
            "--context-window" => context_window = Some(next(&mut i, arg)?.parse().context("--context-window must be u32")?),
            "--max-turns" => max_turns = Some(next(&mut i, arg)?.parse().context("--max-turns must be u64")?),
            "--no-tools" => enable_tools = false,
            "--no-journal" => enable_journal = false,
            "--lifeline-stdin" => lifeline_stdin = true,
            "--no-lifeline" => lifeline_stdin = false,
            "--allow-unauthenticated" => allow_unauthenticated = true,
            other => bail!("unknown flag for {cmd_name}: {other} (see `alex {cmd_name} --help`)"),
        }
        i += 1;
    }

    if let Some(addr) = listen_addr
        && !addr.ip().is_loopback()
    {
        if !allow_non_loopback {
            bail!(
                "--listen refuses non-loopback address {addr}; pass --allow-non-loopback together with --token-file <PATH> (or bind 127.0.0.1:<port>)"
            );
        }
        if token_file.is_none() {
            bail!(
                "--allow-non-loopback on {addr} strictly requires an explicit --token-file <PATH>"
            );
        }
        if allow_unauthenticated {
            bail!("--allow-non-loopback cannot be combined with --allow-unauthenticated");
        }
    }

    let rt_dir = runtime_dir.unwrap_or(default_runtime);
    let mut cfg = DaemonConfig::from_defaults(rt_dir, work_cwd.unwrap_or(cwd));
    cfg.mode = mode;
    cfg.listen_addr = listen_addr;
    cfg.allow_non_loopback = allow_non_loopback;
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
    if let Some(p) = alex_dir {
        cfg.alex_dir = p;
    }
    if let Some(p) = web_dir {
        cfg.web_dir = Some(p);
    }
    let any_cli_oidc = oidc_enable
        || oidc_issuer.is_some()
        || oidc_client_id.is_some()
        || oidc_allowed_subs.is_some()
        || oidc_allowed_emails.is_some()
        || oidc_public_origin.is_some();
    if any_cli_oidc {
        let oidc_cfg = cfg.oidc.get_or_insert_with(OidcConfig::default);
        if oidc_enable {
            oidc_cfg.owner_claim_enabled = true;
        }
        if let Some(v) = oidc_issuer {
            oidc_cfg.issuer = v;
        }
        if let Some(v) = oidc_client_id {
            oidc_cfg.client_id = v;
        }
        if let Some(v) = oidc_allowed_subs {
            oidc_cfg.allowed_subs = v;
        }
        if let Some(v) = oidc_allowed_emails {
            oidc_cfg.allowed_emails = v;
        }
        if let Some(v) = oidc_public_origin {
            oidc_cfg.public_origin = Some(v);
        }
        oidc_cfg.normalize();
    }
    if disable_owner_token_login {
        cfg.owner_token_login_enabled = false;
    }
    if let Some(ref oidc_cfg) = cfg.oidc {
        oidc_cfg
            .validate()
            .context("invalid Automagik ID OIDC configuration")?;
    }
    if !cfg.owner_token_login_enabled && cfg.oidc.is_none() {
        bail!("--disable-owner-token-login requires Automagik ID OIDC to be configured");
    }
    if listen_addr.is_some_and(|a| !a.ip().is_loopback())
        && cfg.oidc.as_ref().is_some_and(|o| o.public_origin.is_none())
    {
        bail!(
            "--allow-non-loopback with OIDC enabled strictly requires --oidc-public-origin / ALEX_OIDC_PUBLIC_ORIGIN"
        );
    }
    if let Some(p) = evolution_dir {
        cfg.evolution_dir = Some(p);
    }
    if let Some(arca_ep) = fcx_arca {
        let arca_token = if let Some(tok_path) = fcx_arca_token_file {
            std::fs::read_to_string(&tok_path)
                .with_context(|| format!("reading --fractal-cx-arca-token-file {}", tok_path.display()))?
                .trim()
                .to_string()
        } else if let Ok(v) = std::env::var("ALEX_FRACTAL_CX_ARCA_TOKEN") {
            v.trim().to_string()
        } else {
            bail!("--fractal-cx-arca requires --fractal-cx-arca-token-file <PATH> (or ALEX_FRACTAL_CX_ARCA_TOKEN)");
        };
        if arca_token.is_empty() {
            bail!("Arca Bearer token for FractalCx must not be empty");
        }
        let tenant_id = fcx_tenant
            .ok_or_else(|| anyhow::anyhow!("--fractal-cx-arca requires --fractal-cx-tenant <ID>"))?;
        let rootfs_ref = fcx_rootfs
            .ok_or_else(|| anyhow::anyhow!("--fractal-cx-arca requires --fractal-cx-rootfs <REF>"))?;
        let hmac_pepper = if let Some(pf) = fcx_pepper_file {
            std::fs::read(&pf)
                .with_context(|| format!("reading --fractal-cx-pepper-file {}", pf.display()))?
        } else {
            uuid::Uuid::new_v4().as_bytes().to_vec()
        };
        if let Err(errs) = fcx_resources.validate() {
            bail!("invalid FractalCx microVM resources: {}", errs.join("; "));
        }
        cfg.fractal_cx = Some(FractalCxConfig {
            arca_endpoint: arca_ep,
            arca_token,
            tenant_id,
            pool: fcx_pool,
            rootfs_ref,
            evolution_dir: cfg.evolution_dir.clone().unwrap_or_default(),
            fallback_gen_id: "gen-0000".into(),
            fallback_gen_sha256: String::new(),
            hmac_pepper,
            resources: fcx_resources,
            network_policy: fcx_network_policy,
            secret_names: fcx_secrets,
            request_timeout: std::time::Duration::from_secs(30),
        });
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
    cfg.enable_journal = enable_journal;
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
