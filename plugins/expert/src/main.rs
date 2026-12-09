//! `alex-expert` CLI — Tier 0 NVFP4 MoE Expert Splice Engine (0 B added to `alex` Core).

use alex_expert::admit::admit_base;
use alex_expert::anchor::{
    ChannelAnchor, load_public_key_file, now_unix_secs, write_keypair_files,
};
use alex_expert::clone::ClonePolicy;
use alex_expert::splice::{
    PackOptions, SpliceOptions, pack_release, rollback_release, splice_release, status,
    verify_release,
};
use alex_expert::statement::decode_hex_32;
use anyhow::{Context, Result, bail};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(ExitCode::SUCCESS)
        }
        Some("-V") | Some("--version") => {
            println!("alex-expert {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "expert",
                    "binary": "alex-expert",
                    "version": env!("CARGO_PKG_VERSION"),
                    "sig_domain": "alex-expert.v1.release",
                    "adapters": ["qwen4_moe.nvfp4.v1", "qwen4_moe.nvfp4.mini.v1"],
                    "subcommands": [
                        "keygen", "admit", "anchor init", "pack", "verify", "splice", "rollback", "status"
                    ]
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Some("keygen") => cmd_keygen(&args[1..]),
        Some("admit") => cmd_admit(&args[1..]),
        Some("anchor") => cmd_anchor(&args[1..]),
        Some("pack") => cmd_pack(&args[1..]),
        Some("verify") => cmd_verify(&args[1..]),
        Some("splice") => cmd_splice(&args[1..]),
        Some("rollback") => cmd_rollback(&args[1..]),
        Some("status") => cmd_status(&args[1..]),
        Some(other) => bail!("unknown subcommand `{other}` (run `alex-expert --help`)"),
    }
}

fn cmd_keygen(args: &[String]) -> Result<ExitCode> {
    let mut out_pub: Option<PathBuf> = None;
    let mut out_sec: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-pub" => out_pub = Some(PathBuf::from(next_val(args, &mut i, "--out-pub")?)),
            "--out-sec" => out_sec = Some(PathBuf::from(next_val(args, &mut i, "--out-sec")?)),
            other => bail!("unknown flag `{other}` for `keygen`"),
        }
        i += 1;
    }
    let out_pub = out_pub.context("missing required `--out-pub <pub.json>`")?;
    let out_sec = out_sec.context("missing required `--out-sec <sec.key>`")?;
    let pub_file = write_keypair_files(&out_pub, &out_sec)?;
    // NEVER print secret key material — only paths and public key hash.
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "out_pub": out_pub.display().to_string(),
            "out_sec": out_sec.display().to_string(),
            "publisher_pks_hash": pub_file.publisher_pks_hash,
        }))?
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_admit(args: &[String]) -> Result<ExitCode> {
    let mut base_dir: Option<PathBuf> = None;
    let mut adapter: Option<String> = None;
    let mut store: Option<PathBuf> = None;
    let mut recheck = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base-dir" => base_dir = Some(PathBuf::from(next_val(args, &mut i, "--base-dir")?)),
            "--adapter" => adapter = Some(next_val(args, &mut i, "--adapter")?.to_string()),
            "--store" => store = Some(PathBuf::from(next_val(args, &mut i, "--store")?)),
            "--recheck" => recheck = true,
            other => bail!("unknown flag `{other}` for `admit`"),
        }
        i += 1;
    }
    let base_dir = base_dir.context("missing required `--base-dir <hf_dir>`")?;
    let adapter = adapter.context("missing required `--adapter <adapter_id>`")?;
    let store = store.context("missing required `--store <store_dir>`")?;

    let report = admit_base(&base_dir, &adapter, &store, recheck)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_anchor(args: &[String]) -> Result<ExitCode> {
    if args.first().map(String::as_str) != Some("init") {
        bail!("expected `alex-expert anchor init --anchor <path> --pub <pub.json> --channel <ch>`");
    }
    let mut anchor_path: Option<PathBuf> = None;
    let mut pub_path: Option<PathBuf> = None;
    let mut channel: Option<String> = None;
    let mut store_dir: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--anchor" => anchor_path = Some(PathBuf::from(next_val(args, &mut i, "--anchor")?)),
            "--pub" => pub_path = Some(PathBuf::from(next_val(args, &mut i, "--pub")?)),
            "--channel" => channel = Some(next_val(args, &mut i, "--channel")?.to_string()),
            "--store" => store_dir = Some(PathBuf::from(next_val(args, &mut i, "--store")?)),
            other => bail!("unknown flag `{other}` for `anchor init`"),
        }
        i += 1;
    }
    let anchor_path = anchor_path.context("missing required `--anchor <anchor.json>`")?;
    let pub_path = pub_path.context("missing required `--pub <pub.json>`")?;
    let channel = channel.context("missing required `--channel <channel>`")?;

    let pub_file = load_public_key_file(&pub_path)?;
    let anchor = ChannelAnchor::init(
        &anchor_path,
        pub_file.publisher_pks,
        &channel,
        store_dir.as_deref(),
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "anchor": anchor_path.display().to_string(),
            "channel": anchor.channel,
            "publisher_pks_hash": anchor.publisher_pks_hash,
            "highest_seq": anchor.highest_seq,
        }))?
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_pack(args: &[String]) -> Result<ExitCode> {
    let mut base_dir: Option<PathBuf> = None;
    let mut store_dir: Option<PathBuf> = None;
    let mut base_root: Option<[u8; 32]> = None;
    let mut adapter: Option<String> = None;
    let mut slots: Vec<(u32, u32, PathBuf)> = Vec::new();
    let mut channel: Option<String> = None;
    let mut seq: Option<u64> = None;
    let mut prev: Option<[u8; 32]> = None;
    let mut expires_days: Option<u64> = None;
    let mut sign_key_file: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base-dir" => base_dir = Some(PathBuf::from(next_val(args, &mut i, "--base-dir")?)),
            "--store" => store_dir = Some(PathBuf::from(next_val(args, &mut i, "--store")?)),
            "--base-root" => {
                let hex = next_val(args, &mut i, "--base-root")?;
                base_root = Some(decode_hex_32(hex)?);
            }
            "--adapter" => adapter = Some(next_val(args, &mut i, "--adapter")?.to_string()),
            "--slot" => {
                let raw = next_val(args, &mut i, "--slot")?;
                slots.push(parse_slot_arg(raw)?);
            }
            "--channel" => channel = Some(next_val(args, &mut i, "--channel")?.to_string()),
            "--seq" => {
                let raw = next_val(args, &mut i, "--seq")?;
                seq = Some(raw.parse::<u64>().context("invalid `--seq` integer")?);
            }
            "--prev" => {
                let hex = next_val(args, &mut i, "--prev")?;
                prev = Some(decode_hex_32(hex)?);
            }
            "--expires-days" => {
                let raw = next_val(args, &mut i, "--expires-days")?;
                expires_days = Some(
                    raw.parse::<u64>()
                        .context("invalid `--expires-days` integer")?,
                );
            }
            "--sign-key-file" => {
                sign_key_file = Some(PathBuf::from(next_val(args, &mut i, "--sign-key-file")?));
            }
            "--out" => out_dir = Some(PathBuf::from(next_val(args, &mut i, "--out")?)),
            other => bail!("unknown flag `{other}` for `pack`"),
        }
        i += 1;
    }

    let base_dir = base_dir.context("missing required `--base-dir <hf_dir>`")?;
    let store_dir = store_dir.context("missing required `--store <store_dir>`")?;
    let adapter_id = adapter.context("missing required `--adapter <adapter_id>`")?;
    let channel = channel.context("missing required `--channel <channel>`")?;
    let seq = seq.context("missing required `--seq <u64>`")?;
    let expires_days = expires_days.context("missing required `--expires-days <days>`")?;
    if expires_days == 0 {
        bail!("`--expires-days` must be >= 1");
    }
    let sign_key_file = sign_key_file.context(
        "missing required `--sign-key-file <sec.key>` (secrets are read ONLY from file)",
    )?;
    let out_dir = out_dir.context("missing required `--out <release_dir>`")?;

    let not_before = now_unix_secs();
    let expires = not_before
        .checked_add(expires_days.saturating_mul(86_400))
        .context("expiry timestamp overflow")?;

    let report = pack_release(&PackOptions {
        base_dir,
        store_dir,
        base_root,
        adapter_id,
        slots,
        channel,
        seq,
        prev_release_digest: prev,
        not_before,
        expires,
        sign_key_file,
        out_dir,
    })?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_verify(args: &[String]) -> Result<ExitCode> {
    let mut release_dir: Option<PathBuf> = None;
    let mut anchor_path: Option<PathBuf> = None;
    let mut store_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--anchor" => anchor_path = Some(PathBuf::from(next_val(args, &mut i, "--anchor")?)),
            "--store" => store_dir = Some(PathBuf::from(next_val(args, &mut i, "--store")?)),
            arg if !arg.starts_with("--") && release_dir.is_none() => {
                release_dir = Some(PathBuf::from(arg));
            }
            other => bail!("unknown argument `{other}` for `verify`"),
        }
        i += 1;
    }
    let release_dir = release_dir.context("missing positional `<release_dir>`")?;
    let anchor_path = anchor_path.context("missing required `--anchor <anchor.json>`")?;

    let report = verify_release(&release_dir, &anchor_path, store_dir.as_deref(), None);
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.ok {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn cmd_splice(args: &[String]) -> Result<ExitCode> {
    let mut release_dir: Option<PathBuf> = None;
    let mut base_dir: Option<PathBuf> = None;
    let mut store_dir: Option<PathBuf> = None;
    let mut anchor_path: Option<PathBuf> = None;
    let mut allow_copy = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base-dir" => base_dir = Some(PathBuf::from(next_val(args, &mut i, "--base-dir")?)),
            "--store" => store_dir = Some(PathBuf::from(next_val(args, &mut i, "--store")?)),
            "--anchor" => anchor_path = Some(PathBuf::from(next_val(args, &mut i, "--anchor")?)),
            "--allow-copy" => allow_copy = true,
            arg if !arg.starts_with("--") && release_dir.is_none() => {
                release_dir = Some(PathBuf::from(arg));
            }
            other => bail!("unknown argument `{other}` for `splice`"),
        }
        i += 1;
    }
    let release_dir = release_dir.context("missing positional `<release_dir>`")?;
    let base_dir = base_dir.context("missing required `--base-dir <hf_dir>`")?;
    let store_dir = store_dir.context("missing required `--store <store_dir>`")?;
    let anchor_path = anchor_path.context("missing required `--anchor <anchor.json>`")?;

    let report = splice_release(&SpliceOptions {
        release_dir,
        base_dir,
        store_dir,
        anchor_path,
        clone_policy: if allow_copy {
            ClonePolicy::AllowCopy
        } else {
            ClonePolicy::ReflinkOnly
        },
        now_secs: None,
        failpoint: None,
    })?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_rollback(args: &[String]) -> Result<ExitCode> {
    let mut store_dir: Option<PathBuf> = None;
    let mut anchor_path: Option<PathBuf> = None;
    let mut to: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => store_dir = Some(PathBuf::from(next_val(args, &mut i, "--store")?)),
            "--anchor" => anchor_path = Some(PathBuf::from(next_val(args, &mut i, "--anchor")?)),
            "--to" => to = Some(next_val(args, &mut i, "--to")?.to_string()),
            other => bail!("unknown flag `{other}` for `rollback`"),
        }
        i += 1;
    }
    let store_dir = store_dir.context("missing required `--store <store_dir>`")?;
    let anchor_path = anchor_path.context("missing required `--anchor <anchor.json>`")?;
    let to = to.context("missing required `--to <release_digest>`")?;

    let report = rollback_release(&store_dir, &anchor_path, &to)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_status(args: &[String]) -> Result<ExitCode> {
    let mut store_dir: Option<PathBuf> = None;
    let mut anchor_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => store_dir = Some(PathBuf::from(next_val(args, &mut i, "--store")?)),
            "--anchor" => anchor_path = Some(PathBuf::from(next_val(args, &mut i, "--anchor")?)),
            other => bail!("unknown flag `{other}` for `status`"),
        }
        i += 1;
    }
    let store_dir = store_dir.context("missing required `--store <store_dir>`")?;
    let anchor_path = anchor_path.context("missing required `--anchor <anchor.json>`")?;

    let report = status(&store_dir, &anchor_path)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(ExitCode::SUCCESS)
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .with_context(|| format!("missing value after `{flag}`"))
}

fn parse_slot_arg(raw: &str) -> Result<(u32, u32, PathBuf)> {
    let (coord, path) = raw
        .split_once('=')
        .with_context(|| format!("invalid `--slot` `{raw}`: expected `L:E=<slot.safetensors>`"))?;
    let (layer_s, expert_s) = coord
        .split_once(':')
        .with_context(|| format!("invalid `--slot` coordinate `{coord}`: expected `L:E`"))?;
    let layer: u32 = layer_s
        .parse()
        .with_context(|| format!("invalid layer integer `{layer_s}`"))?;
    let expert: u32 = expert_s
        .parse()
        .with_context(|| format!("invalid expert integer `{expert_s}`"))?;
    if path.is_empty() {
        bail!("empty slot file path in `--slot {raw}`");
    }
    Ok((layer, expert, PathBuf::from(path)))
}

fn print_help() {
    println!(
        "\
alex-expert — Tier 0 NVFP4 MoE Expert Splice Engine

USAGE:
  alex-expert keygen   --out-pub <pub.json> --out-sec <sec.key>
  alex-expert admit    --base-dir <hf_dir> --adapter <id> --store <store_dir> [--recheck]
  alex-expert anchor init --anchor <anchor.json> --pub <pub.json> --channel <ch> [--store <store_dir>]
  alex-expert pack     --base-dir <hf_dir> --store <store_dir> [--base-root <hex>]
                       --adapter <id> --slot <L:E=slot.safetensors> [--slot ...]
                       --channel <ch> --seq <n> [--prev <hex>] --expires-days <d>
                       --sign-key-file <sec.key> --out <release_dir>
  alex-expert verify   <release_dir> --anchor <anchor.json> [--store <store_dir>]
  alex-expert splice   <release_dir> --base-dir <hf_dir> --store <store_dir>
                       --anchor <anchor.json> [--allow-copy]
  alex-expert rollback --store <store_dir> --anchor <anchor.json> --to <release_digest>
  alex-expert status   --store <store_dir> --anchor <anchor.json>
"
    );
}
