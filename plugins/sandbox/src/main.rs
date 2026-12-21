//! `alex-sandbox` — Two-tier sandbox & Arca-compatible Living Box plugin (RFC 0001 §8).
//!
//! - Tier 1 (`alex sandbox run`): 0ms local OS guardrails (Linux Bubblewrap/Landlock, macOS Seatbelt).
//! - Tier 2 (`alex sandbox box`): Arca-compatible portable Living Boxes (`init`, `list`, `status`,
//!   `export`, `import`, `verify`, `run`, `rm`) with fail-closed secret-hygiene scanning and
//!   SHA-256 verified `{manifest.json, data.tar.zst, SHA256SUMS.txt}` round-trips.

mod drivers;
mod living_box;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use alex_sandbox::os_guard::{GuardConfig, Tier1Backend, run_tier1};
use anyhow::{Result, anyhow, bail};
use serde_json::json;

use crate::drivers::{BoxDriver, arca_version_line, probe_host_capabilities, run_box};
use crate::living_box::{
    BoxLifecycle, BoxTopology, DEFAULT_OCI_IMAGE_REF, boxes_root_dir, export_box, import_box,
    init_box, list_boxes, load_box_meta, remove_box, verify_bundle,
};

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => ExitCode::from((code.clamp(0, 255)) as u8),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run_cli() -> Result<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_root_help();
        return Ok(0);
    }

    match args[0].as_str() {
        "--version" | "-V" => {
            println!("alex-sandbox {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "--alex-manifest" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": "sandbox",
                    "binary": "alex-sandbox",
                    "version": env!("CARGO_PKG_VERSION"),
                    "subcommands": ["sandbox"],
                    "description": "Two-tier sandbox: 0ms OS guardrails (bwrap/Seatbelt) + Arca-compatible portable Living Boxes",
                    "tiers": ["tier1-os-guard", "tier2-arca-living-box"],
                    "bundle_format": "arca-living-box-v1"
                }))?
            );
            Ok(0)
        }
        "-h" | "--help" => {
            print_root_help();
            Ok(0)
        }
        "help" => {
            match args.get(1).map(String::as_str) {
                Some("run") => print_run_help(),
                Some("box") => print_box_help(),
                Some("doctor") => println!("Usage: alex sandbox doctor [--json]\n\nInspect local Tier 1 (bwrap/Landlock/Seatbelt) and Tier 2 (Arca/KVM/vfkit/zstd) sandbox readiness."),
                _ => print_root_help(),
            }
            Ok(0)
        }
        "run" => cmd_run(&args[1..]),
        "box" => cmd_box(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        other => bail!("unknown `alex-sandbox` subcommand `{other}` (run `alex sandbox --help`)"),
    }
}

fn cmd_run(args: &[String]) -> Result<i32> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_run_help();
        return Ok(0);
    }

    let mut cwd = std::env::current_dir()?;
    let mut no_net = false;
    let mut ro_binds = Vec::new();
    let mut rw_binds = Vec::new();
    let mut env_overrides = Vec::new();
    let mut clean_env = false;
    let mut backend = Tier1Backend::Auto;
    let mut dry_run = false;
    let mut as_json = false;
    let mut command = Vec::new();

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
            "--" => {
                command.extend(args[i + 1..].iter().cloned());
                break;
            }
            "--cwd" => cwd = PathBuf::from(next(&mut i, a)?),
            "--no-net" => no_net = true,
            "--ro" => ro_binds.push(PathBuf::from(next(&mut i, a)?)),
            "--rw" => rw_binds.push(PathBuf::from(next(&mut i, a)?)),
            "--env" => {
                let raw = next(&mut i, a)?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| anyhow!("--env expects KEY=VALUE, got `{raw}`"))?;
                env_overrides.push((k.trim().to_string(), v.to_string()));
            }
            "--clean-env" => clean_env = true,
            "--backend" => backend = Tier1Backend::parse(&next(&mut i, a)?)?,
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            "-h" | "--help" => {
                print_run_help();
                return Ok(0);
            }
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `alex sandbox run`"),
            _ => {
                command.extend(args[i..].iter().cloned());
                break;
            }
        }
        i += 1;
    }

    let base_dir = std::env::current_dir()?;
    let resolve_abs = |p: PathBuf| -> PathBuf {
        if p.is_absolute() { p } else { base_dir.join(p) }
    };
    let abs_cwd = resolve_abs(cwd);
    let ro_binds = ro_binds.into_iter().map(&resolve_abs).collect();
    let rw_binds = rw_binds.into_iter().map(&resolve_abs).collect();
    let cfg = GuardConfig {
        cwd: abs_cwd,
        no_net,
        ro_binds,
        rw_binds,
        env_overrides,
        clean_env,
        home_dir: std::env::var_os("HOME").map(PathBuf::from),
        alex_runtime_isolation: None,
        command,
    };
    run_tier1(&cfg, backend, dry_run, as_json)
}

fn cmd_box(args: &[String]) -> Result<i32> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_box_help();
        return Ok(0);
    }
    let root = boxes_root_dir()?;
    match args[0].as_str() {
        "init" => cmd_box_init(&root, &args[1..]),
        "list" | "ls" => cmd_box_list(&root, &args[1..]),
        "status" => cmd_box_status(&root, &args[1..]),
        "export" => cmd_box_export(&root, &args[1..]),
        "import" => cmd_box_import(&root, &args[1..]),
        "verify" => cmd_box_verify(&args[1..]),
        "run" => cmd_box_run(&root, &args[1..]),
        "rm" | "remove" => cmd_box_rm(&root, &args[1..]),
        other => bail!("unknown `alex sandbox box` subcommand `{other}` (run `alex sandbox help box`)"),
    }
}

fn cmd_box_init(root: &Path, args: &[String]) -> Result<i32> {
    let mut name: Option<String> = None;
    let mut image = DEFAULT_OCI_IMAGE_REF.to_string();
    let mut topology = BoxTopology::Solo;
    let mut lifecycle = BoxLifecycle::LivingBox;
    let mut plugins_locked: Option<bool> = None;
    let mut policy_locked: Option<bool> = None;
    let mut as_json = false;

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
            "--image" => image = next(&mut i, a)?,
            "--topology" => topology = BoxTopology::parse(&next(&mut i, a)?)?,
            "--lifecycle" => lifecycle = BoxLifecycle::parse(&next(&mut i, a)?)?,
            "--plugins-locked" => plugins_locked = Some(true),
            "--policy-locked" => policy_locked = Some(true),
            "--json" => as_json = true,
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `box init`"),
            _ => {
                if name.is_none() {
                    name = Some(a.to_string());
                } else {
                    bail!("unexpected argument `{a}`");
                }
            }
        }
        i += 1;
    }
    let name = name.ok_or_else(|| anyhow!("usage: alex sandbox box init <NAME> [--image <ref@sha256:...>] [--topology solo|coworker|fractal-cx]"))?;
    let meta = init_box(
        root,
        &name,
        &image,
        topology,
        lifecycle,
        plugins_locked,
        policy_locked,
    )?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&meta)?);
    } else {
        println!("★ Living Box created: {} ({})", meta.name, root.join(&meta.name).display());
        println!("  image:    {}", meta.oci_image_ref);
        println!(
            "  policy:   plugins_locked={} policy_locked={}",
            meta.plugins_locked, meta.policy_locked
        );
    }
    Ok(0)
}

fn cmd_box_list(root: &Path, args: &[String]) -> Result<i32> {
    let as_json = args.iter().any(|a| a == "--json");
    let boxes = list_boxes(root)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&boxes)?);
        return Ok(0);
    }
    if boxes.is_empty() {
        println!("No Living Boxes in {}. Create one with `alex sandbox box init <name>`.", root.display());
        return Ok(0);
    }
    println!("Alex Living Boxes ({}):\n", root.display());
    for b in boxes {
        println!(
            "  {:<22} {:?}/{:?}  locked(plugins={},policy={})",
            b.name, b.topology, b.lifecycle, b.plugins_locked, b.policy_locked
        );
    }
    Ok(0)
}

fn cmd_box_status(root: &Path, args: &[String]) -> Result<i32> {
    let as_json = args.iter().any(|a| a == "--json");
    let name = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or_else(|| anyhow!("usage: alex sandbox box status <NAME> [--json]"))?;
    let meta = load_box_meta(root, name)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&meta)?);
    } else {
        println!("Living Box: {}", meta.name);
        println!("  path:           {}", root.join(&meta.name).display());
        println!("  oci_image_ref:  {}", meta.oci_image_ref);
        println!("  topology:       {:?}", meta.topology);
        println!("  lifecycle:      {:?}", meta.lifecycle);
        println!("  plugins_locked: {}", meta.plugins_locked);
        println!("  policy_locked:  {}", meta.policy_locked);
        println!("  created_at:     {}", meta.created_at);
    }
    Ok(0)
}

fn cmd_box_export(root: &Path, args: &[String]) -> Result<i32> {
    let mut name: Option<String> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut force_gzip = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--out" | "-o" => {
                i += 1;
                out_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| anyhow!("{a} requires a path"))?,
                ));
            }
            "--gzip" => force_gzip = true,
            "--json" => as_json = true,
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `box export`"),
            _ => {
                if name.is_none() {
                    name = Some(a.to_string());
                } else {
                    bail!("unexpected argument `{a}`");
                }
            }
        }
        i += 1;
    }
    let name = name.ok_or_else(|| anyhow!("usage: alex sandbox box export <NAME> --out <BUNDLE_DIR>"))?;
    let out_dir = out_dir.unwrap_or_else(|| PathBuf::from(format!("{name}.box-bundle")));
    let manifest = export_box(root, &name, &out_dir, force_gzip)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
    } else {
        println!("★ Exported Living Box `{name}` -> {}", out_dir.display());
        println!(
            "  archive: {} ({} bytes, sha256={})",
            manifest.data_archive, manifest.data_bytes, manifest.data_sha256
        );
        println!("  secret-hygiene: clean (zero prohibited credentials in /data)");
    }
    Ok(0)
}

fn cmd_box_import(root: &Path, args: &[String]) -> Result<i32> {
    let mut bundle_dir: Option<PathBuf> = None;
    let mut rename_to: Option<String> = None;
    let mut force = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--name" => {
                i += 1;
                rename_to = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| anyhow!("--name requires a value"))?,
                );
            }
            "--force" => force = true,
            "--json" => as_json = true,
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `box import`"),
            _ => {
                if bundle_dir.is_none() {
                    bundle_dir = Some(PathBuf::from(a));
                } else {
                    bail!("unexpected argument `{a}`");
                }
            }
        }
        i += 1;
    }
    let bundle_dir =
        bundle_dir.ok_or_else(|| anyhow!("usage: alex sandbox box import <BUNDLE_DIR> [--name <NAME>] [--force]"))?;
    let meta = import_box(root, &bundle_dir, rename_to.as_deref(), force)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&meta)?);
    } else {
        println!(
            "★ Imported Living Box `{}` into {} (SHA-256 + secret-hygiene verified)",
            meta.name,
            root.join(&meta.name).display()
        );
    }
    Ok(0)
}

fn cmd_box_verify(args: &[String]) -> Result<i32> {
    let as_json = args.iter().any(|a| a == "--json");
    let bundle_dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("usage: alex sandbox box verify <BUNDLE_DIR> [--json]"))?;
    let manifest = verify_bundle(&bundle_dir)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
    } else {
        println!(
            "✓ Bundle verified: {} ({}, {} bytes, sha256={})",
            manifest.box_name, manifest.data_archive, manifest.data_bytes, manifest.data_sha256
        );
    }
    Ok(0)
}

fn cmd_box_run(root: &Path, args: &[String]) -> Result<i32> {
    let mut name: Option<String> = None;
    let mut driver = BoxDriver::Auto;
    let mut no_net = false;
    let mut peer: Option<String> = None;
    let mut dry_run = false;
    let mut as_json = false;
    let mut command = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--" => {
                command.extend(args[i + 1..].iter().cloned());
                break;
            }
            "--driver" => {
                i += 1;
                driver = BoxDriver::parse(
                    args.get(i)
                        .ok_or_else(|| anyhow!("--driver requires a value"))?,
                )?;
            }
            "--peer" => {
                i += 1;
                peer = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| anyhow!("--peer requires a value"))?,
                );
            }
            "--no-net" => no_net = true,
            "--dry-run" => dry_run = true,
            "--json" => as_json = true,
            _ if a.starts_with("--") => bail!("unknown flag `{a}` for `box run`"),
            _ => {
                if name.is_none() {
                    name = Some(a.to_string());
                } else {
                    command.extend(args[i..].iter().cloned());
                    break;
                }
            }
        }
        i += 1;
    }

    let name = name.ok_or_else(|| {
        anyhow!("usage: alex sandbox box run <NAME> [--driver auto|tier1|arca|vfkit|krunkit] [--no-net] [--dry-run] [-- <CMD...>]")
    })?;
    run_box(root, &name, driver, no_net, peer.as_deref(), dry_run, as_json, command)
}

fn cmd_box_rm(root: &Path, args: &[String]) -> Result<i32> {
    let as_json = args.iter().any(|a| a == "--json");
    let name = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or_else(|| anyhow!("usage: alex sandbox box rm <NAME>"))?;
    let removed = remove_box(root, name)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({"removed": name, "path": removed.display().to_string()}))?);
    } else {
        println!("Removed Living Box `{name}` ({}).", removed.display());
    }
    Ok(0)
}

fn cmd_doctor(args: &[String]) -> Result<i32> {
    let as_json = args.iter().any(|a| a == "--json");
    let caps = probe_host_capabilities();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&caps)?);
        return Ok(0);
    }
    println!("Alex Sandbox Doctor ({}/{})\n", caps.os, caps.arch);
    println!("Tier 1 (0ms OS guardrails):");
    println!(
        "  bwrap:           {}",
        caps.tier1_bwrap.as_deref().unwrap_or("not found")
    );
    println!("  linux landlock:  {}", caps.tier1_linux_landlock_lsm);
    println!("  macos seatbelt:  {}", caps.tier1_macos_seatbelt);
    println!("  recommended:     {}\n", caps.recommended_tier1);
    println!("Tier 2 (Arca-compatible Living Box microVM):");
    println!(
        "  arca CLI:        {}{}",
        caps.tier2_arca_cli.as_deref().unwrap_or("not found"),
        arca_version_line()
            .map(|v| format!(" ({v})"))
            .unwrap_or_default()
    );
    println!("  /dev/kvm:        {}", caps.tier2_linux_kvm);
    println!(
        "  firecracker:     {}",
        caps.tier2_firecracker.as_deref().unwrap_or("not found")
    );
    println!(
        "  vfkit (macOS):   {}",
        caps.tier2_macos_vfkit.as_deref().unwrap_or("not found")
    );
    println!(
        "  krunkit (macOS): {}",
        caps.tier2_macos_krunkit.as_deref().unwrap_or("not found")
    );
    println!(
        "  zstd CLI:        {}",
        caps.zstd_cli.as_deref().unwrap_or("not found (will use built-in gzip fallback)")
    );
    println!("  recommended:     {}", caps.recommended_tier2);
    Ok(0)
}

fn print_root_help() {
    println!(
        "alex-sandbox {} — Two-tier sandbox & Arca-compatible Living Boxes\n\n\
         Usage:\n  \
         alex sandbox run [FLAGS] -- <CMD...>     Tier 1: 0ms OS guardrails (bwrap / Seatbelt)\n  \
         alex sandbox box <SUBCMD> ...            Tier 2: Portable Living Box (init/export/import/verify/run/rm)\n  \
         alex sandbox doctor [--json]             Check host Tier 1 & Tier 2 sandbox capabilities\n\n\
         Topics: `alex sandbox help run` | `alex sandbox help box`",
        env!("CARGO_PKG_VERSION")
    );
}

fn print_run_help() {
    println!(
        "Usage: alex sandbox run [FLAGS] -- <CMD...>\n\n\
         Tier 1 — 0ms OS guardrails (writes strictly in <cwd> + /tmp; masks ~/.ssh, ~/.aws, ~/.alex/credentials.json)\n\n\
         Flags:\n  \
         --cwd <DIR>             Writable workspace directory (default: current dir)\n  \
         --no-net                Disable network access fail-closed\n  \
         --ro <PATH>             Extra read-only bind (repeatable)\n  \
         --rw <PATH>             Extra read-write bind (repeatable)\n  \
         --env KEY=VAL           Inject environment variable (repeatable)\n  \
         --clean-env             Strip inherited env vars except PATH/TERM/LANG/HOME/USER\n  \
         --backend <NAME>        auto | bwrap | seatbelt\n  \
         --dry-run [--json]      Print generated sandbox command/profile without executing"
    );
}

fn print_box_help() {
    println!(
        "Usage: alex sandbox box <SUBCOMMAND>\n\n\
         Tier 2 — Portable Living Box (`~/.alex/boxes/<name>/`) aligned 1:1 with Arca\n\n\
         Subcommands:\n  \
         init <NAME> [--image <ref@sha256:...>] [--topology solo|coworker|fractal-cx] [--lifecycle living-box|meeseeks]\n  \
         list [--json]\n  \
         status <NAME> [--json]\n  \
         export <NAME> --out <BUNDLE_DIR> [--gzip] [--json]\n  \
         import <BUNDLE_DIR> [--name <NAME>] [--force] [--json]\n  \
         verify <BUNDLE_DIR> [--json]\n  \
         run <NAME> [--driver auto|tier1|arca|vfkit|krunkit] [--peer <PEER>] [--no-net] [--dry-run] [-- <CMD...>]\n  \
         rm <NAME>"
    );
}
