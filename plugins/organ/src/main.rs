//! `alex-organ` CLI — External Organ Attachment Plugin (`alex.organ.manifest.v1`, 0 B Core bloat).

use std::path::PathBuf;
use std::process::ExitCode;

use alex_organ::lifecycle::{CoeffectSnapshot, NoopOrganHost, OrganLifecycle, OrganManager};
use alex_organ::manifest::{
    ORGAN_MANIFEST_SCHEMA_V1, OrganManifest, OrganVerificationPolicy,
    generate_ed25519_keypair_files, load_public_key_file, read_regular_file_capped,
    sign_organ_manifest, MAX_MANIFEST_BYTES,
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
    let manifest_path = dir.join("alex-organ.toml");
    let raw = read_regular_file_capped(&manifest_path, MAX_MANIFEST_BYTES)?;
    let manifest: OrganManifest = toml::from_str(std::str::from_utf8(&raw)?)?;
    let signed = sign_organ_manifest(&manifest, &sign_key)?;
    let out_toml = toml::to_string_pretty(&signed)?;
    std::fs::write(&manifest_path, out_toml)?;
    let sig = signed.signature.as_ref().expect("signed manifest has signature");
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "organ_id": signed.organ.id,
            "manifest_sha256": sig.manifest_sha256,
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
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "organ_id": verified.manifest.organ.id,
                "version": verified.manifest.organ.version,
                "data_tier": verified.manifest.organ.data_tier.as_str(),
                "manifest_sha256": verified.manifest_sha256,
                "verified_asset_count": verified.verified_asset_count,
                "missing_capabilities": verified.missing_capabilities,
                "active_optional_capabilities": verified.active_optional_capabilities,
            }))?
        );
    } else {
        println!(
            "OK  {}@{} ({}, assets={}, missing_coeffects={})",
            verified.manifest.organ.id,
            verified.manifest.organ.version,
            verified.manifest_sha256,
            verified.verified_asset_count,
            verified.missing_capabilities.len()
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

    let verified = OrganManager.verify(&path, &policy, &coeffects)?;
    let mut reg = OrganRegistry::load(&reg_path)?;
    if reg.organs.contains_key(&verified.manifest.organ.id) && !replace {
        bail!(
            "organ `{}` is already attached (pass --replace to atomically hot-swap)",
            verified.manifest.organ.id
        );
    }
    let host = NoopOrganHost;
    if replace && let Some(prev) = reg.organs.get_mut(&verified.manifest.organ.id) {
        let _ = prev.teardown.unwind(&host);
    }
    let attached = OrganManager.attach(verified, &host)?;
    reg.record_attached(&attached, replace)?;
    reg.save(&reg_path)?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "organ_id": attached.verified.manifest.organ.id,
                "version": attached.verified.manifest.organ.version,
                "state": attached.state,
                "manifest_sha256": attached.verified.manifest_sha256,
                "teardown_steps": attached.teardown.steps.len(),
                "registry": reg_path.display().to_string(),
            }))?
        );
    } else {
        println!(
            "Attached {}@{} -> {:?} (registry: {})",
            attached.verified.manifest.organ.id,
            attached.verified.manifest.organ.version,
            attached.state,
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
    let mut reg = OrganRegistry::load(&reg_path)?;
    let mut entry = reg.remove(&organ_id)?;
    let receipt = entry.teardown.unwind(&NoopOrganHost);
    reg.save(&reg_path)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&receipt)?);
    } else {
        println!(
            "Detached {} (LIFO steps={}, clean={})",
            receipt.organ_id,
            receipt.steps_executed.len(),
            receipt.clean
        );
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
        println!("No external organs attached.");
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
                .ok_or_else(|| anyhow!("organ `{id}` is not attached"))?,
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
                "stored_state": e.state,
                "data_tier": e.data_tier.as_str(),
                "manifest_sha256": e.manifest_sha256,
                "missing_for_snapshot": missing_now,
                "teardown_steps": e.teardown.steps.len(),
            })
        })
        .collect();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({"organs": rows}))?);
    } else {
        for r in &rows {
            println!(
                "{}@{} stored={} missing_now={}",
                r["organ_id"].as_str().unwrap_or(""),
                r["version"].as_str().unwrap_or(""),
                r["stored_state"],
                r["missing_for_snapshot"]
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
