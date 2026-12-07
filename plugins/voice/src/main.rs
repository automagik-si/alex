//! `alex-voice` — Live audio, AEC/VAD, macOS VPIO, duplex voice host, and async disposable
//! `task` delegation plugin (RFC 0001 §6).

use std::net::SocketAddr;
use std::path::PathBuf;

use alex_voice_plugin::audio::data_dir;
use alex_voice_plugin::devices::{NullCapture, NullPlayout};
use alex_voice_plugin::host::{Outbox, Shared, StatusSource, run_link, serve, token};
use alex_voice_plugin::task_bridge::{
    VoiceTaskRequest, resolve_alex_core_binary, run_disposable_voice_task,
};
use alex_voice_plugin::voice::{Control, VoiceOptions};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_root_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-voice {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "voice",
                    "binary": "alex-voice",
                    "version": env!("CARGO_PKG_VERSION"),
                    "subcommands": ["voice"],
                    "description": "Live mic/speaker audio, AEC, VAD, macOS VPIO, duplex voice host & async disposable task delegation",
                    "audio_devices_enabled": cfg!(feature = "audio-devices"),
                    "macos_vpio_available": cfg!(target_os = "macos")
                }))?
            );
            Ok(())
        }
        Some("devices") => cmd_devices(&args[1..]),
        Some("delegate") => cmd_delegate(&args[1..]).await,
        Some("host") => cmd_host(&args[1..]).await,
        Some(other) => bail!("unknown `alex-voice` subcommand `{other}` (run `alex voice --help`)"),
    }
}

fn print_root_help() {
    println!(
        "alex-voice {} — Live audio, AEC/VAD, VPIO & async task voice plugin\n\n\
         USAGE:\n  \
           alex voice devices [--json]                                 inspect audio devices & VPIO readiness\n  \
           alex voice delegate [-m MODEL] [--cwd DIR] [--json] <TEXT>  run async disposable Core `task` with spoken receipt\n  \
           alex voice host [--agent 127.0.0.1:PORT] [--listen 127.0.0.1:PORT] [--runtime-dir DIR]\n\
                                                                       run duplex voice host against a live alex/Arca endpoint",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_devices(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let alex_core = resolve_alex_core_binary();
    #[cfg(target_os = "macos")]
    let mic_mode = alex_voice_plugin::vpio::mic_mode();
    #[cfg(not(target_os = "macos"))]
    let mic_mode = json!({"active": "n/a", "note": "VPIO requires macOS"});

    let info = json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpal_audio_devices_compiled": cfg!(feature = "audio-devices"),
        "macos_vpio_compiled": cfg!(target_os = "macos"),
        "mic_mode": mic_mode,
        "core_task_binary": alex_core.display().to_string(),
        "data_dir": data_dir().display().to_string(),
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&info)?);
    } else {
        println!("Alex Voice Plugin ({}/{})", std::env::consts::OS, std::env::consts::ARCH);
        println!("  cpal native audio: {}", cfg!(feature = "audio-devices"));
        println!("  macOS VPIO AEC:    {}", cfg!(target_os = "macos"));
        println!("  Core task binary:  {}", alex_core.display());
        println!("  Voice data dir:    {}", data_dir().display());
    }
    Ok(())
}

async fn cmd_delegate(args: &[String]) -> Result<()> {
    let mut model = "alex-eco".to_string();
    let mut cwd = std::env::current_dir()?;
    let mut timeout_secs = 180u64;
    let mut read_only = false;
    let mut as_json = false;
    let mut prompt_parts = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| anyhow!("{flag} requires a value"))
        };
        match a {
            "-m" | "--model" => model = next(&mut i, a)?,
            "--cwd" => cwd = PathBuf::from(next(&mut i, a)?),
            "--timeout" => timeout_secs = next(&mut i, a)?.parse().context("--timeout must be u64")?,
            "--read-only" => read_only = true,
            "--json" => as_json = true,
            "--" => {
                prompt_parts.extend(args[i + 1..].iter().cloned());
                break;
            }
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `alex voice delegate`"),
            _ => prompt_parts.push(a.to_string()),
        }
        i += 1;
    }

    let prompt = prompt_parts.join(" ");
    if prompt.trim().is_empty() {
        bail!("usage: alex voice delegate [-m MODEL] [--cwd DIR] [--json] <PROMPT>");
    }
    let mut req = VoiceTaskRequest::new(prompt, cwd);
    req.model = model;
    req.timeout_secs = timeout_secs;
    req.read_only = read_only;

    let cb = run_disposable_voice_task(&resolve_alex_core_binary(), &req).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&cb)?);
    } else {
        println!("{}", cb.spoken_summary);
    }
    if !cb.ok {
        std::process::exit(1);
    }
    Ok(())
}

async fn cmd_host(args: &[String]) -> Result<()> {
    let mut agent_addr: SocketAddr = "127.0.0.1:7700".parse().expect("loopback addr");
    let mut listen_addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let mut runtime_dir = data_dir().join("runtime");

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize, flag: &str| -> Result<String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| anyhow!("{flag} requires a value"))
        };
        match a {
            "--agent" => {
                let parsed: SocketAddr = next(&mut i, a)?.parse().context("--agent must be ip:port")?;
                if !parsed.ip().is_loopback() {
                    bail!("--agent refuses non-loopback address {parsed}");
                }
                agent_addr = parsed;
            }
            "--listen" => {
                let parsed: SocketAddr = next(&mut i, a)?.parse().context("--listen must be ip:port")?;
                if !parsed.ip().is_loopback() {
                    bail!("--listen refuses non-loopback address {parsed}");
                }
                listen_addr = parsed;
            }
            "--runtime-dir" => runtime_dir = PathBuf::from(next(&mut i, a)?),
            "-h" | "--help" => {
                print_root_help();
                return Ok(());
            }
            other => bail!("unknown flag `{other}` for `alex voice host`"),
        }
        i += 1;
    }

    std::fs::create_dir_all(&runtime_dir)?;
    let tok = token(&runtime_dir.join("token"))?;
    let outbox = Outbox::open(&runtime_dir.join("outbox.jsonl"))?;
    let (ctrl_tx, ctrl_rx) = tokio::sync::mpsc::channel::<Control>(64);
    let shared = Shared::new(
        ctrl_tx,
        outbox,
        agent_addr.to_string(),
        "null (run with audio-devices feature for native mic/speaker)".into(),
        Some(StatusSource {
            data: runtime_dir.clone(),
            vm: "arca-voice".into(),
        }),
        None,
    );

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    let bound = listener.local_addr()?;
    eprintln!("alex-voice host listening on http://{bound} -> agent {agent_addr}");

    let shared_link = std::sync::Arc::clone(&shared);
    tokio::spawn(async move {
        let mut capture = NullCapture;
        let _ = run_link(
            shared_link,
            agent_addr,
            "alex-voice".into(),
            &mut capture,
            |_gen| Box::new(NullPlayout::default()),
            VoiceOptions::default(),
            ctrl_rx,
        )
        .await;
    });
    serve(shared, listener, tok).await;
    Ok(())
}
