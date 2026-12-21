use std::sync::Arc;

use alex_hands::{DEFAULT_POLICY_JSON, HandsPlugin, build_mounts_file};
use alex_mount_abi::{
    MOUNT_ABI_VERSION, MOUNT_TRANSPORT_STDIO_NDJSON, MountManifestExtension, MountPluginHandler,
    compute_catalog_sha256, serve_rpc_stdio,
};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;

fn print_help() {
    println!(
        "\
alex-hands {}
Native hot-mountable plugin for Alex Hands (alex.mount.v1 / stdio.ndjson).

USAGE:
    alex-hands --alex-manifest
    alex-hands --print-policy
    alex-hands --emit-mounts-json --organ-id <id> --publisher <pub> --release-sequence <n> \\
        --binary-path <rel> --artifact-sha256 <sha256:...> --manifest-sha256 <sha256:...> \\
        [--policy-path <rel>]
    alex-hands serve-rpc
    alex-hands -h | --help
    alex-hands -V | --version",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_emit_mounts_args(args: &[String]) -> Result<String> {
    let mut organ_id: Option<&str> = None;
    let mut publisher: Option<&str> = None;
    let mut release_sequence: Option<u64> = None;
    let mut binary_path: Option<&str> = None;
    let mut artifact_sha256: Option<&str> = None;
    let mut manifest_sha256: Option<&str> = None;
    let mut policy_path: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: usize| -> Result<&str> {
            args.get(idx + 1)
                .map(String::as_str)
                .ok_or_else(|| anyhow!("missing value for `{flag}`"))
        };
        match flag {
            "--organ-id" => {
                organ_id = Some(next_val(i)?);
                i += 2;
            }
            "--publisher" => {
                publisher = Some(next_val(i)?);
                i += 2;
            }
            "--release-sequence" => {
                let raw = next_val(i)?;
                release_sequence = Some(
                    raw.parse::<u64>()
                        .with_context(|| format!("invalid --release-sequence `{raw}`"))?,
                );
                i += 2;
            }
            "--binary-path" => {
                binary_path = Some(next_val(i)?);
                i += 2;
            }
            "--artifact-sha256" => {
                artifact_sha256 = Some(next_val(i)?);
                i += 2;
            }
            "--manifest-sha256" => {
                manifest_sha256 = Some(next_val(i)?);
                i += 2;
            }
            "--policy-path" => {
                policy_path = Some(next_val(i)?);
                i += 2;
            }
            other => bail!("unknown flag `{other}` for --emit-mounts-json"),
        }
    }

    let mf = build_mounts_file(
        organ_id.ok_or_else(|| anyhow!("missing required --organ-id"))?,
        publisher.ok_or_else(|| anyhow!("missing required --publisher"))?,
        release_sequence.ok_or_else(|| anyhow!("missing required --release-sequence"))?,
        binary_path.ok_or_else(|| anyhow!("missing required --binary-path"))?,
        artifact_sha256.ok_or_else(|| anyhow!("missing required --artifact-sha256"))?,
        manifest_sha256.ok_or_else(|| anyhow!("missing required --manifest-sha256"))?,
        policy_path,
    )?;
    Ok(serde_json::to_string_pretty(&mf)?)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let plugin = Arc::new(HandsPlugin::new());
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--alex-manifest") => {
            let catalog_sha256 = compute_catalog_sha256(&plugin.tools());
            let ext = MountManifestExtension {
                abi: MOUNT_ABI_VERSION.into(),
                transport: MOUNT_TRANSPORT_STDIO_NDJSON.into(),
                caps: plugin.capabilities(),
                catalog_sha256,
            };
            ext.validate()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "name": plugin.mount_id(),
                    "binary": plugin.mount_id(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "mount": ext,
                }))?
            );
            Ok(())
        }
        Some("--print-policy") => {
            use std::io::Write as _;
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(DEFAULT_POLICY_JSON.as_bytes())?;
            stdout.flush()?;
            Ok(())
        }
        Some("--emit-mounts-json") => {
            let rendered = parse_emit_mounts_args(&args[1..])?;
            println!("{rendered}");
            Ok(())
        }
        Some("serve-rpc") => serve_rpc_stdio(plugin).await,
        Some("-h" | "--help") => {
            print_help();
            Ok(())
        }
        Some("-V" | "--version") => {
            println!("alex-hands {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        other => bail!(
            "unsupported subcommand {other:?} (expected --alex-manifest | --print-policy | --emit-mounts-json | serve-rpc | --help | --version)"
        ),
    }
}
