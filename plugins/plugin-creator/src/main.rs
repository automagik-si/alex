//! `alex-plugin-creator`: Operator-only Cordis creator-mode CLI for single-file `tools/*.js`.
//! NEVER loaded on customer turns (customer turns run strictly `alex-tools-js --locked`).
//!
//! Commands:
//!   alex-plugin-creator --alex-manifest
//!   alex-plugin-creator playbook
//!   alex-plugin-creator draft <NAME> [--dir PATH] [--description TEXT] [--host FQDN]... [--secret NAME]... [--http-write] [--allow-pii-unscrub] [--force] [--json]
//!   alex-plugin-creator verify <TOOL_PATH> [--tenant <8-base32>] [--service <slug>] [--dataguard-bin PATH] [--json]
//!   alex-plugin-creator attest <TOOL_PATH> --tenant <8-base32> --service <slug> [--json]
//!   alex-plugin-creator load <TOOL_PATH> [--dir PATH] [--attestation FILE] [--dataguard-bin PATH] [--json]

use std::fs;
use std::path::{Path, PathBuf};

use alex_mount_abi::MOUNT_ABI_VERSION;
use alex_plugin_creator::draft::{CREATOR_PLAYBOOK_MD, draft_tool_source};
use alex_plugin_creator::verify::{
    VerifyOptions, scaffold_native_mount, verify_mount_dir_with_pubkey, verify_tool_path, verify_tool_source,
};
use alex_tools_js::contract::{
    AlexLockfile, LockedToolEntry, ToolAttestPayload, ToolAttestationRecord, parse_tool_source,
    render_tail_tool_disclosure,
};
use alex_tools_js::transport::install_pq_provider;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    install_pq_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-plugin-creator {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "plugin-creator",
                    "binary": "alex-plugin-creator",
                    "version": env!("CARGO_PKG_VERSION"),
                    "operator_only": true,
                    "subcommands": ["plugin-creator"],
                    "description": "Operator-only Cordis creator mode: draft, offline 5-gate shadow-verify, Arca tool_attest v1, lock tools/*.js, and scaffold/verify alex.mount.v1 native Rust plugins (NEVER loaded on customer turns)"
                }))?
            );
            Ok(())
        }
        Some("playbook") => {
            println!("{CREATOR_PLAYBOOK_MD}");
            Ok(())
        }
        Some("draft") => run_draft(&args[1..]),
        Some("verify") => run_verify(&args[1..]).await,
        Some("attest") => run_attest(&args[1..]),
        Some("load") => run_load(&args[1..]).await,
        Some("scaffold-native") => run_scaffold_native(&args[1..]),
        Some("verify-mount") => run_verify_mount(&args[1..]),
        Some(other) => bail!(
            "unknown `alex-plugin-creator` subcommand `{other}` (expected: playbook | draft | verify | attest | load | scaffold-native | verify-mount)"
        ),
    }
}

fn print_help() {
    println!(
        "alex-plugin-creator {} — Operator-only Cordis creator mode for tools/*.js\n\n\
         USAGE:\n  \
           alex-plugin-creator playbook\n  \
           alex-plugin-creator draft <NAME> [--dir PATH] [--host FQDN]... [--secret NAME]... [--http-write] [--allow-pii-unscrub] [--force] [--json]\n  \
           alex-plugin-creator verify <TOOL_PATH> [--tenant <8-base32>] [--service <slug>] [--dataguard-bin PATH] [--json]\n  \
           alex-plugin-creator attest <TOOL_PATH> --tenant <8-base32> --service <slug> [--json]\n  \
           alex-plugin-creator load <TOOL_PATH> [--dir PATH] [--attestation FILE] [--dataguard-bin PATH] [--json]\n  \
           alex-plugin-creator scaffold-native <NAME> [--dir PATH] [--organ-id ID] [--publisher PUB] [--abi-path PATH] [--force] [--json]\n  \
           alex-plugin-creator verify-mount <DIR> [--draft] [--pubkey <HEX>] [--json]",
        env!("CARGO_PKG_VERSION")
    );
}

fn run_draft(args: &[String]) -> Result<()> {
    let mut dir = std::env::current_dir().context("current dir")?;
    let mut name: Option<String> = None;
    let mut description = String::new();
    let mut hosts: Vec<String> = Vec::new();
    let mut secrets: Vec<String> = Vec::new();
    let mut http_write = false;
    let mut allow_pii_unscrub = false;
    let mut force = false;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = PathBuf::from(args.get(i).context("--dir requires a path")?);
            }
            "--description" => {
                i += 1;
                description = args.get(i).context("--description requires text")?.clone();
            }
            "--host" => {
                i += 1;
                hosts.push(args.get(i).context("--host requires an FQDN")?.clone());
            }
            "--secret" => {
                i += 1;
                secrets.push(args.get(i).context("--secret requires a NAME")?.clone());
            }
            "--http-write" => http_write = true,
            "--allow-pii-unscrub" => allow_pii_unscrub = true,
            "--force" => force = true,
            "--json" => json_out = true,
            other if other.starts_with('-') => bail!("unknown flag `{other}`"),
            other => {
                if name.is_none() {
                    name = Some(other.to_string());
                } else {
                    bail!("unexpected positional argument `{other}`");
                }
            }
        }
        i += 1;
    }

    let tool_name = name.context("draft requires <NAME>")?;
    let src = draft_tool_source(
        &tool_name,
        &description,
        &hosts,
        &secrets,
        http_write,
        allow_pii_unscrub,
    )?;
    let tools_dir = dir.join("tools");
    fs::create_dir_all(&tools_dir)?;
    let out_path = tools_dir.join(format!("{tool_name}.js"));
    if out_path.exists() && !force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            out_path.display()
        );
    }
    fs::write(&out_path, &src)?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "created": out_path.display().to_string(),
                "toolPath": format!("tools/{tool_name}.js"),
                "passkeyRequired": http_write || allow_pii_unscrub,
            }))?
        );
    } else {
        println!("Drafted {}", out_path.display());
    }
    Ok(())
}

async fn run_verify(args: &[String]) -> Result<()> {
    let mut tool_path: Option<PathBuf> = None;
    let mut opts = VerifyOptions::default();
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tenant" => {
                i += 1;
                opts.tenant = Some(args.get(i).context("--tenant requires 8-char base32")?.clone());
            }
            "--service" => {
                i += 1;
                opts.service = Some(args.get(i).context("--service requires slug")?.clone());
            }
            "--dataguard-bin" => {
                i += 1;
                opts.dataguard_bin = Some(PathBuf::from(
                    args.get(i).context("--dataguard-bin requires a path")?,
                ));
            }
            "--json" => json_out = true,
            other if other.starts_with('-') => bail!("unknown flag `{other}`"),
            other => {
                if tool_path.is_none() {
                    tool_path = Some(PathBuf::from(other));
                } else {
                    bail!("unexpected positional argument `{other}`");
                }
            }
        }
        i += 1;
    }

    let path = tool_path.context("verify requires <TOOL_PATH>")?;
    let report = verify_tool_path(&path, &opts).await?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "verify {} [{}] -> {}",
            report.tool_path,
            report.lock_digest,
            if report.passed { "PASS" } else { "FAIL" }
        );
        for c in &report.checks {
            println!(
                "  [{}] {}: {}",
                if c.passed { "PASS" } else { "FAIL" },
                c.gate,
                c.detail
            );
        }
    }
    if !report.passed {
        std::process::exit(1);
    }
    Ok(())
}

fn run_attest(args: &[String]) -> Result<()> {
    let mut tool_path: Option<PathBuf> = None;
    let mut tenant: Option<String> = None;
    let mut service: Option<String> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tenant" => {
                i += 1;
                tenant = Some(args.get(i).context("--tenant requires 8-char base32")?.clone());
            }
            "--service" => {
                i += 1;
                service = Some(args.get(i).context("--service requires slug")?.clone());
            }
            "--json" => json_out = true,
            other if other.starts_with('-') => bail!("unknown flag `{other}`"),
            other => {
                if tool_path.is_none() {
                    tool_path = Some(PathBuf::from(other));
                } else {
                    bail!("unexpected positional argument `{other}`");
                }
            }
        }
        i += 1;
    }

    let path = tool_path.context("attest requires <TOOL_PATH>")?;
    let tenant = tenant.context("attest requires --tenant <8-char-base32>")?;
    let service = service.context("attest requires --service <service-slug>")?;
    let source = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("invalid filename"))?;
    let rel = format!("tools/{fname}");
    let parsed = parse_tool_source(&rel, &source)?;
    let payload = ToolAttestPayload::build(
        &tenant,
        &service,
        &format!("tools/{}.js", parsed.meta.name),
        &parsed.sha256_raw,
        &parsed.meta,
    )?;
    let canon = payload.canonical_json();
    let digest = payload.args_digest();

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "payload": payload,
                "canonicalJson": canon,
                "argsDigest": digest,
                "passkeyRequired": parsed.meta.requires_passkey_attestation(),
            }))?
        );
    } else {
        println!("{canon}");
        eprintln!("argsDigest: {digest}");
    }
    Ok(())
}

async fn run_load(args: &[String]) -> Result<()> {
    let mut tool_path: Option<PathBuf> = None;
    let mut dir: Option<PathBuf> = None;
    let mut attestation_file: Option<PathBuf> = None;
    let mut dataguard_bin: Option<PathBuf> = None;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = Some(PathBuf::from(args.get(i).context("--dir requires a path")?));
            }
            "--attestation" => {
                i += 1;
                attestation_file = Some(PathBuf::from(
                    args.get(i).context("--attestation requires a JSON file")?,
                ));
            }
            "--dataguard-bin" => {
                i += 1;
                dataguard_bin = Some(PathBuf::from(
                    args.get(i).context("--dataguard-bin requires a path")?,
                ));
            }
            "--json" => json_out = true,
            other if other.starts_with('-') => bail!("unknown flag `{other}`"),
            other => {
                if tool_path.is_none() {
                    tool_path = Some(PathBuf::from(other));
                } else {
                    bail!("unexpected positional argument `{other}`");
                }
            }
        }
        i += 1;
    }

    let path = tool_path.context("load requires <TOOL_PATH>")?;
    let root_dir = dir.unwrap_or_else(|| {
        path.parent()
            .and_then(|p| if p.file_name().and_then(|s| s.to_str()) == Some("tools") { p.parent() } else { Some(p) })
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    });

    // 1. Snapshot exact source bytes ONCE before verification so TOCTOU edits cannot bypass gates.
    let source = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("invalid tool filename {}", path.display()))?;
    let rel_path = format!("tools/{fname}");
    let report = verify_tool_source(
        &rel_path,
        &source,
        &VerifyOptions {
            tenant: None,
            service: None,
            dataguard_bin,
        },
    )
    .await?;
    if !report.passed {
        bail!(
            "refusing to load `{}`: offline shadow verification failed ({})",
            report.tool_name,
            serde_json::to_string(&report.checks)?
        );
    }

    let parsed = parse_tool_source(&report.tool_path, &source)?;

    // 2. Enforce capability-based Arca Passkey attestation for write or unscrubbed PII tools.
    let mut attestation_digest: Option<String> = None;
    if parsed.meta.requires_passkey_attestation() {
        let att_src = attestation_file.ok_or_else(|| {
            anyhow!(
                "refusing to load `{}`: httpWrite={} allowPiiUnscrub={} requires --attestation <FILE> (Arca Passkey tool_attest v1)",
                parsed.meta.name,
                parsed.meta.http_write,
                parsed.meta.allow_pii_unscrub
            )
        })?;
        let raw_att = fs::read_to_string(&att_src)
            .with_context(|| format!("reading attestation {}", att_src.display()))?;
        let rec: ToolAttestationRecord = serde_json::from_str(&raw_att)
            .with_context(|| format!("parsing attestation {}", att_src.display()))?;
        rec.verify_matches(&parsed.sha256_raw, &parsed.meta)?;
        let att_dest_dir = root_dir.join(".alex").join("attestations");
        fs::create_dir_all(&att_dest_dir)?;
        let att_dest = att_dest_dir.join(format!("{}.tool_attest.json", parsed.meta.name));
        fs::write(&att_dest, serde_json::to_string_pretty(&rec)?)?;
        attestation_digest = Some(rec.args_digest);
    }

    // 3. Ensure tool lives at `<root_dir>/tools/<name>.js` and atomically update `.alex/alex.lock`.
    let dest_tools_dir = root_dir.join("tools");
    fs::create_dir_all(&dest_tools_dir)?;
    let dest_tool_path = dest_tools_dir.join(format!("{}.js", parsed.meta.name));
    if fs::canonicalize(&path).ok() != fs::canonicalize(&dest_tool_path).ok() {
        fs::write(&dest_tool_path, &source)?;
    }

    let lock_path = root_dir.join(".alex").join("alex.lock");
    let mut lock = if lock_path.is_file() {
        AlexLockfile::load(&lock_path)?
    } else {
        AlexLockfile::default()
    };
    lock.generation += 1;
    lock.tools.insert(
        parsed.meta.name.clone(),
        LockedToolEntry {
            path: format!("tools/{}.js", parsed.meta.name),
            sha256: parsed.sha256_prefixed.clone(),
            http_write: parsed.meta.http_write,
            allow_pii_unscrub: parsed.meta.allow_pii_unscrub,
            egress_hosts: parsed.meta.egress_hosts.clone(),
            secrets: parsed.meta.secrets.clone(),
            attestation_digest: attestation_digest.clone(),
        },
    );
    lock.save_atomic(&lock_path)?;

    let disclosure = render_tail_tool_disclosure(lock.generation, &[&parsed.meta]);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "loaded": parsed.meta.name,
                "generation": lock.generation,
                "lockfile": lock_path.display().to_string(),
                "sha256": parsed.sha256_prefixed,
                "attestationDigest": attestation_digest,
                "tailDisclosure": disclosure,
            }))?
        );
    } else {
        println!(
            "Loaded `{}` (gen {}, {}) into {}\n\n{disclosure}",
            parsed.meta.name,
            lock.generation,
            parsed.sha256_prefixed,
            lock_path.display()
        );
    }
    Ok(())
}

fn run_scaffold_native(args: &[String]) -> Result<()> {
    let mut dir = std::env::current_dir().context("current dir")?;
    let mut name: Option<String> = None;
    let mut organ_id: Option<String> = None;
    let mut publisher = "local-dev".to_string();
    let mut abi_path: Option<PathBuf> = None;
    let mut force = false;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                dir = PathBuf::from(args.get(i).context("--dir requires a path")?);
            }
            "--organ-id" => {
                i += 1;
                organ_id = Some(args.get(i).context("--organ-id requires an id")?.clone());
            }
            "--publisher" => {
                i += 1;
                publisher = args.get(i).context("--publisher requires a slug")?.clone();
            }
            "--abi-path" => {
                i += 1;
                abi_path = Some(PathBuf::from(
                    args.get(i).context("--abi-path requires a path")?,
                ));
            }
            "--force" => force = true,
            "--json" => json_out = true,
            other if other.starts_with('-') => bail!("unknown flag `{other}`"),
            other => {
                if name.is_none() {
                    name = Some(other.to_string());
                } else {
                    bail!("unexpected positional argument `{other}`");
                }
            }
        }
        i += 1;
    }

    let plugin_name = name.context("scaffold-native requires <NAME>")?;
    let organ = organ_id.unwrap_or_else(|| plugin_name.clone());
    let created = scaffold_native_mount(
        &dir,
        &plugin_name,
        &organ,
        &publisher,
        abi_path.as_deref(),
        force,
    )?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "scaffolded": plugin_name,
                "abi": MOUNT_ABI_VERSION,
                "files": created.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            }))?
        );
    } else {
        println!(
            "Scaffolded native alex.mount.v1 plugin `{plugin_name}` ({} files)",
            created.len()
        );
    }
    Ok(())
}

fn run_verify_mount(args: &[String]) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut draft_mode = false;
    let mut pubkey_hex: Option<String> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_out = true,
            "--draft" => draft_mode = true,
            "--pubkey" => {
                i += 1;
                pubkey_hex = Some(args.get(i).context("--pubkey requires 64-hex Ed25519 key")?.clone());
            }
            arg if arg.starts_with('-') => bail!("unknown flag `{arg}`"),
            arg => {
                if dir.is_none() {
                    dir = Some(PathBuf::from(arg));
                } else {
                    bail!("unexpected positional argument `{arg}`");
                }
            }
        }
        i += 1;
    }
    let dir = dir.context("verify-mount requires <DIR>")?;
    let report = verify_mount_dir_with_pubkey(&dir, draft_mode, pubkey_hex.as_deref())?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Mount verify `{}` ({} mounts, {} tools): {}",
            report.organ_id,
            report.mount_count,
            report.tool_count,
            if report.passed { "PASS" } else { "FAIL" }
        );
    }
    if !report.passed {
        bail!("mount verification failed for {}", dir.display());
    }
    Ok(())
}
