//! `alex-organ` CLI — External Organ Attachment Plugin (`alex.organ.manifest.v1`, 0 B Core bloat).

use std::path::PathBuf;
use std::process::ExitCode;

use alex_organ::lifecycle::{CoeffectSnapshot, OrganLifecycle, OrganManager};
use alex_organ::manifest::{
    ORGAN_MANIFEST_SCHEMA_V1, OrganVerificationPolicy, generate_ed25519_keypair_files,
    load_public_key_file, sign_organ_directory,
};
use alex_organ::registry::OrganRegistry;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;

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
            println!("alex-organ {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "organ",
                    "binary": "alex-organ",
                    "version": env!("CARGO_PKG_VERSION"),
                    "manifest_schema": ORGAN_MANIFEST_SCHEMA_V1,
                    "subcommands": ["keygen", "sign", "verify", "attach", "detach", "list", "status"]
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Some("keygen") => cmd_keygen(&args[1..]),
        Some("sign") => cmd_sign(&args[1..]),
        Some("verify") => cmd_verify(&args[1..]),
        Some("attach") => cmd_attach(&args[1..]),
        Some("detach") => cmd_detach(&args[1..]),
        Some("list") => cmd_list(&args[1..]),
        Some("status") => cmd_status(&args[1..]),
        Some(other) => bail!("unknown subcommand `{other}` (run `alex-organ --help`)"),
    }
}

fn print_help() {
    println!(
        "alex-organ {} — External Organ Attachment (RFC 0006, 0 B Core bloat)\n\n\
         USAGE:\n  \
           alex-organ keygen --out-pub <pub.json> --out-sec <sec.key>\n  \
           alex-organ sign --dir <organ_dir> --sign-key <sec.key>\n  \
           alex-organ verify <path> [--pubkey <pub.json>] [--allow-unsigned-dev] [--capabilities c1,c2] [--json]\n  \
           alex-organ attach <path> [--registry <file>] [--pubkey <pub.json>] [--allow-unsigned-dev] [--replace] [--capabilities c1,c2] [--json]\n  \
           alex-organ detach <organ_id> [--registry <file>] [--json]\n  \
           alex-organ list [--registry <file>] [--json]\n  \
           alex-organ status [<organ_id>] [--registry <file>] [--capabilities c1,c2] [--json]",
        env!("CARGO_PKG_VERSION")
    );
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| anyhow!("{flag} requires a value"))
}

fn build_policy(pubkey_path: Option<&PathBuf>, allow_unsigned_dev: bool) -> Result<OrganVerificationPolicy> {
    let mut pinned = Vec::new();
    if let Some(p) = pubkey_path {
        let pf = load_public_key_file(p)?;
        pinned.push(pf.publisher_pubkey_hex);
    }
    if let Ok(env_keys) = std::env::var("ALEX_ORGAN_PUBKEY_HEX") {
        for k in env_keys.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            pinned.push(k.to_string());
        }
    }
    let public_billing = std::env::var("ALEX_PUBLIC_BILLING_MODE")
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(!allow_unsigned_dev);
    Ok(OrganVerificationPolicy {
        pinned_pubkeys_hex: pinned,
        allow_unsigned_dev,
        public_billing_mode: public_billing,
    })
}

fn parse_capabilities(raw: Option<&str>) -> CoeffectSnapshot {
    let Some(s) = raw else {
        return CoeffectSnapshot::default();
    };
    CoeffectSnapshot::from_iter(
        s.split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(ToString::to_string),
    )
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
    let out_pub = out_pub.context("missing --out-pub")?;
    let out_sec = out_sec.context("missing --out-sec")?;
    let pf = generate_ed25519_keypair_files(&out_pub, &out_sec)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "out_pub": out_pub.display().to_string(),
            "out_sec": out_sec.display().to_string(),
            "publisher_pks_hash": pf.publisher_pks_hash,
        }))?
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_sign(args: &[String]) -> Result<ExitCode> {
    let mut dir: Option<PathBuf> = None;
    let mut sign_key: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => dir = Some(PathBuf::from(next_val(args, &mut i, "--dir")?)),
            "--sign-key" => sign_key = Some(PathBuf::from(next_val(args, &mut i, "--sign-key")?)),
            other => bail!("unknown flag `{other}` for `sign`"),
        }
        i += 1;
    }
    let dir = dir.context("missing --dir")?;
    let sign_key = sign_key.context("missing --sign-key")?;
    let signed = sign_organ_directory(&dir, &sign_key)?;
    let sig = signed.signature.as_ref().expect("signed manifest has signature");
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "organ_id": signed.organ.id,
            "manifest_sha256": sig.manifest_sha256,
            "assets_sha256_digest": signed.provides.assets_sha256_digest,
            "publisher_pks_hash": sig.publisher_pks_hash,
        }))?
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_verify(args: &[String]) -> Result<ExitCode> {
    let mut path: Option<PathBuf> = None;
    let mut pubkey: Option<PathBuf> = None;
    let mut allow_unsigned_dev = false;
    let mut caps_raw: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pubkey" => pubkey = Some(PathBuf::from(next_val(args, &mut i, "--pubkey")?)),
            "--allow-unsigned-dev" => allow_unsigned_dev = true,
            "--capabilities" => caps_raw = Some(next_val(args, &mut i, "--capabilities")?.into()),
            "--json" => as_json = true,
            other if other.starts_with('-') => bail!("unknown flag `{other}` for `verify`"),
            pos => path = Some(PathBuf::from(pos)),
        }
        i += 1;
    }
    let path = path.context("usage: alex-organ verify <path> [OPTIONS]")?;
    let policy = build_policy(pubkey.as_ref(), allow_unsigned_dev)?;
    let coeffects = parse_capabilities(caps_raw.as_deref());
    let verified = OrganManager.verify(&path, &policy, &coeffects)?;
    let m = verified.manifest();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "organ_id": m.organ.id,
                "version": m.organ.version,
                "data_tier": m.organ.data_tier.as_str(),
                "manifest_sha256": verified.manifest_sha256(),
                "verified_asset_count": verified.verified_asset_count(),
                "missing_capabilities": verified.missing_capabilities(),
                "active_optional_capabilities": verified.active_optional_capabilities(),
            }))?
        );
    } else {
        println!(
            "OK  {}@{} ({}, assets={}, missing_coeffects={})",
            m.organ.id,
            m.organ.version,
            verified.manifest_sha256(),
            verified.verified_asset_count(),
            verified.missing_capabilities().len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_attach(args: &[String]) -> Result<ExitCode> {
    let mut path: Option<PathBuf> = None;
    let mut registry_path: Option<PathBuf> = None;
    let mut pubkey: Option<PathBuf> = None;
    let mut allow_unsigned_dev = false;
    let mut replace = false;
    let mut caps_raw: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => registry_path = Some(PathBuf::from(next_val(args, &mut i, "--registry")?)),
            "--pubkey" => pubkey = Some(PathBuf::from(next_val(args, &mut i, "--pubkey")?)),
            "--allow-unsigned-dev" => allow_unsigned_dev = true,
            "--replace" => replace = true,
            "--capabilities" => caps_raw = Some(next_val(args, &mut i, "--capabilities")?.into()),
            "--json" => as_json = true,
            other if other.starts_with('-') => bail!("unknown flag `{other}` for `attach`"),
            pos => path = Some(PathBuf::from(pos)),
        }
        i += 1;
    }
    let path = path.context("usage: alex-organ attach <path> [OPTIONS]")?;
    let reg_path = registry_path.unwrap_or_else(OrganRegistry::default_path);
    let policy = build_policy(pubkey.as_ref(), allow_unsigned_dev)?;
    let coeffects = parse_capabilities(caps_raw.as_deref());

    // Verify 100% upfront BEFORE acquiring lock or touching existing registry entries.
    let verified = OrganManager.verify(&path, &policy, &coeffects)?;

    // Exclusively locked read-modify-write transaction; offline CLI records honest
    // `Registered` / `Dormant` state (never falsely reporting live `Active` without a daemon host).
    let entry = OrganRegistry::with_locked(&reg_path, |reg| {
        Ok(reg.record_verified(&verified, replace)?.clone())
    })?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "organ_id": entry.organ_id,
                "version": entry.version,
                "state": entry.state,
                "manifest_sha256": entry.manifest_sha256,
                "verified_asset_count": verified.verified_asset_count(),
                "registry": reg_path.display().to_string(),
            }))?
        );
    } else {
        println!(
            "Registered {}@{} -> {:?} (registry: {})",
            entry.organ_id,
            entry.version,
            entry.state,
            reg_path.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_detach(args: &[String]) -> Result<ExitCode> {
    let mut organ_id: Option<String> = None;
    let mut registry_path: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => registry_path = Some(PathBuf::from(next_val(args, &mut i, "--registry")?)),
            "--json" => as_json = true,
            other if other.starts_with('-') => bail!("unknown flag `{other}` for `detach`"),
            pos => organ_id = Some(pos.to_string()),
        }
        i += 1;
    }
    let organ_id = organ_id.context("usage: alex-organ detach <organ_id> [OPTIONS]")?;
    let reg_path = registry_path.unwrap_or_else(OrganRegistry::default_path);
    let removed = OrganRegistry::with_locked(&reg_path, |reg| reg.remove(&organ_id))?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "organ_id": removed.organ_id,
                "detached": true,
                "clean": true,
            }))?
        );
    } else {
        println!("Detached {} from offline registry", removed.organ_id);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_list(args: &[String]) -> Result<ExitCode> {
    let mut registry_path: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => registry_path = Some(PathBuf::from(next_val(args, &mut i, "--registry")?)),
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}` for `list`"),
        }
        i += 1;
    }
    let reg_path = registry_path.unwrap_or_else(OrganRegistry::default_path);
    let reg = OrganRegistry::load(&reg_path)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&reg)?);
    } else if reg.organs.is_empty() {
        println!("No external organs registered.");
    } else {
        for e in reg.organs.values() {
            println!("{}@{}  {:?}  {}", e.organ_id, e.version, e.state, e.root_dir.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_status(args: &[String]) -> Result<ExitCode> {
    let mut organ_id: Option<String> = None;
    let mut registry_path: Option<PathBuf> = None;
    let mut caps_raw: Option<String> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" => registry_path = Some(PathBuf::from(next_val(args, &mut i, "--registry")?)),
            "--capabilities" => caps_raw = Some(next_val(args, &mut i, "--capabilities")?.into()),
            "--json" => as_json = true,
            other if other.starts_with('-') => bail!("unknown flag `{other}` for `status`"),
            pos => organ_id = Some(pos.to_string()),
        }
        i += 1;
    }
    let reg_path = registry_path.unwrap_or_else(OrganRegistry::default_path);
    let reg = OrganRegistry::load(&reg_path)?;
    let snapshot = parse_capabilities(caps_raw.as_deref());
    let entries: Vec<_> = match organ_id.as_deref() {
        Some(id) => vec![
            reg.organs
                .get(id)
                .ok_or_else(|| anyhow!("organ `{id}` is not registered"))?,
        ],
        None => reg.organs.values().collect(),
    };

    let rows: Vec<_> = entries
        .into_iter()
        .map(|e| {
            let missing_now: Vec<String> = e
                .required_capabilities
                .iter()
                .filter(|c| !snapshot.capabilities.contains(c.as_str()))
                .cloned()
                .collect();
            json!({
                "organ_id": e.organ_id,
                "version": e.version,
                "registry_state": e.state,
                "coeffects_satisfied": missing_now.is_empty(),
                "missing_capabilities": missing_now,
                "data_tier": e.data_tier.as_str(),
                "manifest_sha256": e.manifest_sha256,
            })
        })
        .collect();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({"organs": rows}))?);
    } else {
        for r in &rows {
            println!(
                "{}@{} registry_state={} coeffects_satisfied={} missing={}",
                r["organ_id"].as_str().unwrap_or(""),
                r["version"].as_str().unwrap_or(""),
                r["registry_state"],
                r["coeffects_satisfied"],
                r["missing_capabilities"]
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
