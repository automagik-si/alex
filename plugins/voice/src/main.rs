//! `alex-voice` — Live audio, AEC/VAD, macOS VPIO, duplex voice host, and async disposable
//! `task` delegation plugin (RFC 0001 §6).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use alex_voice_plugin::audio::data_dir;
use alex_voice_plugin::audio_gate::{
    ModelLicensePolicy, PERMISSIVE_AUDIO_GATE_MODELS, summarize_blind_ab_log,
};
use alex_voice_plugin::call::{Call, CallCapture, CallDevices, CallPlayout, NoSpeaker};
use alex_voice_plugin::devices::{
    Capture, CpalCapture, CpalPlayout, FeedCapture, NullCapture, NullPlayout, Playout, WavSink,
};
use alex_voice_plugin::host::{Outbox, Shared, StatusSource, run_link, serve, token};
use alex_voice_plugin::task_bridge::{
    VoiceTaskRequest, resolve_alex_core_binary, run_disposable_voice_task,
};
use alex_voice_plugin::voice::{Control, VoiceOptions};
use anyhow::{Context, Result, anyhow, bail};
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
        Some("gate-check") => cmd_gate_check(&args[1..]),
        Some("ab-report") => cmd_ab_report(&args[1..]),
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
           alex voice gate-check [--model ID ...] [--allow-internal-bench-models] [--json]\n  \
                                                                       verify Tier 0-3 audio gate models against permissive license policy\n  \
           alex voice ab-report --log FILE [--json]                    unblind sealed alex.voice.blind_ab.v1 JSONL receipts\n  \
           alex voice host [OPTIONS]                                   run duplex voice host against a live alex/Arca endpoint\n\n\
         HOST OPTIONS:\n  \
           --agent 127.0.0.1:PORT     Target agent protocol endpoint (default: 127.0.0.1:7700)\n  \
           --listen 127.0.0.1:PORT    Loopback HTTP control endpoint (default: 127.0.0.1:0)\n  \
           --runtime-dir DIR          Runtime directory for token & outbox (default: ~/.alex/runtime)\n  \
           --voice                    Open live mic/speaker immediately at launch\n  \
           --call-ready               Configure live mic/speaker on-demand via POST /v1/call\n  \
           --voice-io vpio|raw        macOS VoiceProcessingIO (default on macOS) or raw cpal (default on Linux)\n  \
           --mic-wav PATH[,PATH...]   Scripted WAV microphone input(s)\n  \
           --speaker-wav PATH         Capture speaker output into WAV file(s)",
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

fn cmd_gate_check(args: &[String]) -> Result<()> {
    let mut models = Vec::new();
    let mut allow_internal = false;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--model" => {
                i += 1;
                models.push(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| anyhow!("--model requires a model_id"))?,
                );
            }
            "--allow-internal-bench-models" => allow_internal = true,
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}` for `alex voice gate-check`"),
        }
        i += 1;
    }

    let policy = if allow_internal {
        ModelLicensePolicy::internal_bench_opt_in()
    } else {
        ModelLicensePolicy::default()
    };

    if models.is_empty() {
        let allowed: Vec<_> = PERMISSIVE_AUDIO_GATE_MODELS
            .iter()
            .map(|(id, lic, tier)| json!({"model_id": id, "license": lic, "tier": tier, "license_class": "permissive"}))
            .collect();
        if as_json {
            println!("{}", serde_json::to_string_pretty(&json!({"policy": policy, "permissive_allowlist": allowed}))?);
        } else {
            println!("Verified permissive audio gate allowlist ({} models):", allowed.len());
            for (id, lic, tier) in PERMISSIVE_AUDIO_GATE_MODELS {
                println!("  [Tier {tier}] {id} ({lic})");
            }
        }
        return Ok(());
    }

    let mut checked = Vec::with_capacity(models.len());
    for m in &models {
        let cls = policy.check_model_license(m)?;
        checked.push(json!({"model_id": m, "permitted": true, "license_class": cls.as_str()}));
    }
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "policy": policy, "models": checked}))?);
    } else {
        for item in &checked {
            println!("OK  {} ({})", item["model_id"].as_str().unwrap_or(""), item["license_class"].as_str().unwrap_or(""));
        }
    }
    Ok(())
}

fn cmd_ab_report(args: &[String]) -> Result<()> {
    let mut log_path: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--log" => {
                i += 1;
                log_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--log requires a file path"))?,
                ));
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}` for `alex voice ab-report`"),
        }
        i += 1;
    }
    let path = log_path.ok_or_else(|| anyhow!("usage: alex voice ab-report --log FILE [--json]"))?;
    let report = summarize_blind_ab_log(&path)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Blind A/B Voice Report ({} receipts):", report.total_receipts);
        for p in &report.profiles {
            println!(
                "  {} [{}] — calls={} wins={} ties={} losses={} false_triggers={} mean_ttft_ms={:?} mean_barge_in_ms={:?}",
                p.profile_id,
                p.gate_stack,
                p.calls,
                p.wins,
                p.ties,
                p.losses,
                p.total_false_triggers,
                p.mean_ttft_ms,
                p.mean_barge_in_ms
            );
        }
    }
    Ok(())
}

async fn cmd_host(args: &[String]) -> Result<()> {
    let mut agent_addr: SocketAddr = "127.0.0.1:7700".parse().expect("loopback addr");
    let mut listen_addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let mut runtime_dir = data_dir().join("runtime");
    let mut voice_flag = false;
    let mut call_ready = false;
    let mut voice_io = if cfg!(target_os = "macos") {
        "vpio".to_string()
    } else {
        "raw".to_string()
    };
    let mut mic_wav: Option<String> = None;
    let mut speaker_wav: Option<String> = None;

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
            "--voice" => voice_flag = true,
            "--call-ready" => call_ready = true,
            "--voice-io" => {
                let v = next(&mut i, a)?;
                if !matches!(v.as_str(), "vpio" | "raw") {
                    bail!("--voice-io expects `vpio` or `raw`, got `{v}`");
                }
                voice_io = v;
            }
            "--mic-wav" => mic_wav = Some(next(&mut i, a)?),
            "--speaker-wav" => speaker_wav = Some(next(&mut i, a)?),
            "-h" | "--help" => {
                print_root_help();
                return Ok(());
            }
            other => bail!("unknown flag `{other}` for `alex voice host`"),
        }
        i += 1;
    }

    if voice_flag && call_ready {
        bail!("--voice starts a call at launch while --call-ready waits for POST /v1/call: pick one");
    }
    let real = voice_flag || (call_ready && mic_wav.is_none() && speaker_wav.is_none());

    #[cfg(target_os = "macos")]
    let vpio = (real && voice_io == "vpio").then(|| {
        alex_voice_plugin::vpio::VpioShared::new(alex_voice_plugin::vpio::VpioOptions::default())
    });
    #[cfg(not(target_os = "macos"))]
    if real && voice_io == "vpio" {
        bail!("--voice-io vpio requires macOS Apple VoiceProcessingIO; pass `--voice-io raw` on Linux");
    }
    if real && voice_io == "raw" && !cfg!(feature = "audio-devices") {
        bail!(
            "`--voice-io raw` requires native cpal audio support; rebuild with `cargo build --release -p alex-voice-plugin --features audio-devices --bin alex-voice` (or `--voice-io vpio` on macOS)"
        );
    }

    let mut feed_handle = None;
    let (capture, voice_desc): (Box<dyn Capture>, String) = if real && voice_io == "raw" {
        (
            Box::new(CpalCapture::new()),
            "RAW microphone and speaker (--voice-io raw): NO echo cancellation, headphones only".into(),
        )
    } else if real {
        #[cfg(target_os = "macos")]
        {
            let v = vpio.clone().expect("vpio");
            (
                Box::new(alex_voice_plugin::vpio::VpioCapture(v)),
                "Apple VoiceProcessingIO (echo cancellation + noise suppression) microphone and speaker".into(),
            )
        }
        #[cfg(not(target_os = "macos"))]
        unreachable!()
    } else if let Some(wavs) = &mic_wav {
        let feed = FeedCapture::new();
        for w in wavs.split(',') {
            let samples = alex_voice::wav::read(std::path::Path::new(w))
                .map_err(anyhow::Error::msg)
                .with_context(|| format!("reading mic wav {w}"))?
                .to_i16_at(16_000);
            feed.say(&samples);
            feed.say(&vec![0i16; 16_000 * 2]);
        }
        feed_handle = Some(feed.clone());
        (Box::new(feed), format!("scripted microphone from {wavs}"))
    } else {
        (
            Box::new(NullCapture),
            "off (pass --voice / --call-ready for native audio, or --mic-wav / --speaker-wav)".into(),
        )
    };

    let configured = real || mic_wav.is_some() || speaker_wav.is_some();
    let real_speaker = real && voice_io == "raw";
    #[cfg(target_os = "macos")]
    let vpio_play = vpio.clone();
    let speaker_wav_clone = speaker_wav.clone();
    let make_playout = move |n: u64| -> Box<dyn Playout> {
        #[cfg(target_os = "macos")]
        if let Some(v) = &vpio_play {
            return Box::new(alex_voice_plugin::vpio::VpioPlayout(v.clone()));
        }
        if real_speaker {
            return match CpalPlayout::new() {
                Ok(p) => Box::new(p),
                Err(e) => Box::new(NoSpeaker {
                    rate: 48_000,
                    why: format!("speaker unavailable ({e}); speech is not played"),
                }),
            };
        }
        match &speaker_wav_clone {
            Some(p) => Box::new(WavSink::new(
                if n <= 1 {
                    PathBuf::from(p)
                } else {
                    PathBuf::from(format!("{p}.{n}.wav"))
                },
                48_000,
                10,
            )),
            None => Box::new(NullPlayout::default()),
        }
    };
    let rate = make_playout(0).rate();
    let devices = configured.then(|| CallDevices {
        capture,
        playout: Box::new(make_playout),
        rate,
        describe: voice_desc.clone(),
    });

    std::fs::create_dir_all(&runtime_dir)?;
    let tok = token(&runtime_dir.join("token"))?;
    let outbox = Outbox::open(&runtime_dir.join("outbox.jsonl"))?;
    let (ctrl_tx, ctrl_rx) = tokio::sync::mpsc::channel::<Control>(256);
    let shared = Shared::new(
        ctrl_tx,
        outbox,
        agent_addr.to_string(),
        voice_desc.clone(),
        Some(StatusSource {
            data: runtime_dir.clone(),
            vm: "arca-voice".into(),
        }),
        None,
    );

    let opts = VoiceOptions::default();
    let mut policy = opts.policy_json();
    policy["voice_io"] = json!(if real {
        voice_io.as_str()
    } else if feed_handle.is_some() {
        "scripted"
    } else if configured {
        "wav_speaker"
    } else {
        "off"
    });
    policy["call_at_launch"] = json!(configured && !call_ready);
    *shared.voice_policy.lock().unwrap() = policy;
    *shared.feed.lock().unwrap() = feed_handle;
    #[cfg(target_os = "macos")]
    if let Some(v) = &vpio {
        let v = v.clone();
        *shared.voice_device.lock().unwrap() = Some(Arc::new(move || v.status()));
    }

    let weak = Arc::downgrade(&shared);
    let call = Call::new(
        devices,
        shared.urgent.clone(),
        Box::new(move |kind: &str, v: serde_json::Value| {
            if let Some(s) = weak.upgrade() {
                s.note_later(kind, v);
            }
        }),
    );
    *shared.call.lock().unwrap() = Some(call.clone());
    if configured && !call_ready {
        call.request(true, "launch");
    }

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    let bound = listener.local_addr()?;
    eprintln!(
        "alex-voice host listening on http://{bound} -> agent {agent_addr} · voice: {voice_desc}"
    );

    let shared_link = Arc::clone(&shared);
    let call_link = call.clone();
    tokio::spawn(async move {
        let mut cap = CallCapture(call_link.clone());
        let playout = move |_gen: u64| -> Box<dyn Playout> { Box::new(CallPlayout(call_link.clone())) };
        let _ = run_link(
            shared_link,
            agent_addr,
            "alex-voice".into(),
            &mut cap,
            playout,
            opts,
            ctrl_rx,
        )
        .await;
    });
    serve(shared, listener, tok).await;
    Ok(())
}
