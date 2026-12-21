//! Tier 2 MicroVM Runtime Drivers (Arca Firecracker / Remote MCP, macOS `vfkit`/`krunkit`)
//! and host capability `doctor` (RFC 0001 §8).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Result, anyhow, bail};
use serde::Serialize;
use serde_json::json;

use alex_sandbox::os_guard::{GuardConfig, Tier1Backend, probe_linux_landlock_lsm, run_tier1};
use crate::living_box::{BoxMeta, arca_env_for_meta, export_box, load_box_meta};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BoxDriver {
    Auto,
    Tier1,
    Arca,
    Vfkit,
    Krunkit,
}

impl BoxDriver {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(Self::Auto),
            "tier1" | "os" | "local" => Ok(Self::Tier1),
            "arca" | "firecracker" => Ok(Self::Arca),
            "vfkit" => Ok(Self::Vfkit),
            "krunkit" | "libkrun" => Ok(Self::Krunkit),
            other => bail!(
                "unknown box driver `{other}` (expected: auto, tier1, arca, vfkit, krunkit)"
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HostCapabilities {
    pub os: String,
    pub arch: String,
    pub tier1_bwrap: Option<String>,
    pub tier1_linux_landlock_lsm: bool,
    pub tier1_macos_seatbelt: bool,
    pub tier2_arca_cli: Option<String>,
    pub tier2_linux_kvm: bool,
    pub tier2_firecracker: Option<String>,
    pub tier2_macos_vfkit: Option<String>,
    pub tier2_macos_krunkit: Option<String>,
    pub zstd_cli: Option<String>,
    pub recommended_tier1: String,
    pub recommended_tier2: String,
}

pub fn probe_host_capabilities() -> HostCapabilities {
    let bwrap = find_on_path("bwrap");
    let landlock = cfg!(target_os = "linux") && probe_linux_landlock_lsm();
    let seatbelt = cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").is_file();
    let arca = find_on_path("arca");
    let kvm = cfg!(target_os = "linux") && Path::new("/dev/kvm").exists();
    let firecracker = find_on_path("firecracker");
    let vfkit = find_on_path("vfkit");
    let krunkit = find_on_path("krunkit");
    let zstd = find_on_path("zstd");

    let recommended_tier1 = if seatbelt {
        "seatbelt (/usr/bin/sandbox-exec)".into()
    } else if bwrap.is_some() {
        "bwrap (Bubblewrap)".into()
    } else if cfg!(target_os = "linux") {
        "missing (install `bubblewrap`)".into()
    } else {
        "unavailable".into()
    };

    let recommended_tier2 = if arca.is_some() {
        if cfg!(target_os = "linux") && kvm {
            "arca (local Firecracker v1.18.0 microVM + remote Arca MCP)".into()
        } else {
            "arca (remote Arca Cloud / self-hosted node via `arca call` / `arca link`)".into()
        }
    } else if vfkit.is_some() {
        "vfkit (Apple Virtualization.framework mounting /data)".into()
    } else if krunkit.is_some() {
        "krunkit (Apple Virtualization.framework / libkrun mounting /data)".into()
    } else {
        "tier1-preview (install `arca` CLI for Firecracker / Cloud or `vfkit` on macOS)".into()
    };

    HostCapabilities {
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        tier1_bwrap: bwrap,
        tier1_linux_landlock_lsm: landlock,
        tier1_macos_seatbelt: seatbelt,
        tier2_arca_cli: arca,
        tier2_linux_kvm: kvm,
        tier2_firecracker: firecracker,
        tier2_macos_vfkit: vfkit,
        tier2_macos_krunkit: krunkit,
        zstd_cli: zstd,
        recommended_tier1,
        recommended_tier2,
    }
}

/// Build the exact `arca call workspace_import` plan mapping a Living Box bundle onto Arca.
#[derive(Debug, Clone, Serialize)]
pub struct ArcaImportPlan {
    pub executable: String,
    pub args: Vec<String>,
    pub arca_verb: String,
    pub peer: Option<String>,
    pub bundle_dir: String,
    pub box_name: String,
    pub no_net: bool,
}

pub fn build_arca_import_plan(
    box_name: &str,
    bundle_dir: &Path,
    peer: Option<&str>,
    meta: &BoxMeta,
    no_net: bool,
) -> ArcaImportPlan {
    let payload = json!({
        "name": box_name,
        "bundle_path": bundle_dir.display().to_string(),
        "oci_image_ref": meta.oci_image_ref,
        "topology": meta.topology,
        "lifecycle": meta.lifecycle,
        "network_isolated": no_net,
        "env": arca_env_for_meta(meta),
    });
    let mut args = vec!["call".to_string()];
    if let Some(p) = peer.filter(|s| !s.trim().is_empty()) {
        args.push("--peer".into());
        args.push(p.trim().to_string());
    }
    args.push("workspace_import".into());
    args.push("--args".into());
    args.push(payload.to_string());

    ArcaImportPlan {
        executable: "arca".into(),
        args,
        arca_verb: "workspace_import".into(),
        peer: peer.map(str::to_string),
        bundle_dir: bundle_dir.display().to_string(),
        box_name: box_name.to_string(),
        no_net,
    }
}

/// Build a macOS `vfkit`/`krunkit` command plan mounting the Living Box `/data` directory over virtio-fs.
/// Fails closed if `--no-net` is requested on a driver that cannot enforce network isolation.
#[derive(Debug, Clone, Serialize)]
pub struct MacosVmPlan {
    pub driver: String,
    pub executable: String,
    pub args: Vec<String>,
    pub data_mount: String,
    pub oci_image_ref: String,
    pub no_net: bool,
}

pub fn build_macos_vm_plan(
    driver: BoxDriver,
    box_dir: &Path,
    meta: &BoxMeta,
    no_net: bool,
) -> Result<MacosVmPlan> {
    let data_dir = box_dir.join("data");
    let data_str = data_dir.display().to_string();
    match driver {
        BoxDriver::Krunkit => {
            if no_net {
                bail!(
                    "`krunkit` driver cannot enforce `--no-net` air-gapping (fail-closed refusal); use `--driver vfkit --no-net`, `--driver arca --no-net`, or `--driver tier1 --no-net`"
                );
            }
            Ok(MacosVmPlan {
                driver: "krunkit".into(),
                executable: "krunkit".into(),
                args: vec![
                    "--cpus".into(),
                    "2".into(),
                    "--memory".into(),
                    "2048".into(),
                    "--device".into(),
                    format!("virtio-fs,sharedDir={data_str},mountTag=arca-data"),
                ],
                data_mount: "/data".into(),
                oci_image_ref: meta.oci_image_ref.clone(),
                no_net: false,
            })
        }
        _ => {
            let mut args = vec![
                "--cpus".into(),
                "2".into(),
                "--memory".into(),
                "2048".into(),
                "--device".into(),
                format!("virtio-fs,sharedDir={data_str},mountTag=arca-data"),
            ];
            if !no_net {
                args.extend(["--device".into(), "virtio-net,nat".into()]);
            }
            Ok(MacosVmPlan {
                driver: "vfkit".into(),
                executable: "vfkit".into(),
                args,
                data_mount: "/data".into(),
                oci_image_ref: meta.oci_image_ref.clone(),
                no_net,
            })
        }
    }
}

/// Execute a command inside a local Living Box (`tier1` local OS isolation rooted at `/data`,
/// or emit/dispatch `arca` / `vfkit` / `krunkit` Tier 2 runtime plans).
#[allow(clippy::too_many_arguments)]
pub fn run_box(
    boxes_root: &Path,
    name: &str,
    driver: BoxDriver,
    no_net: bool,
    peer: Option<&str>,
    dry_run: bool,
    as_json: bool,
    command: Vec<String>,
) -> Result<i32> {
    let meta = load_box_meta(boxes_root, name)?;
    let box_dir = boxes_root.join(name);
    let data_dir = box_dir.join("data");
    let workspace_dir = data_dir.join("workspace");

    let resolved_driver = match driver {
        BoxDriver::Auto => BoxDriver::Tier1,
        other => other,
    };

    match resolved_driver {
        BoxDriver::Tier1 => {
            let cmd = if command.is_empty() {
                vec!["alex".to_string(), "--help".to_string()]
            } else {
                command
            };
            let mut env_overrides = vec![
                ("ALEX_HOME".into(), data_dir.display().to_string()),
                ("AUTOMAGIK_HOME".into(), data_dir.display().to_string()),
                (
                    "AUTOMAGIK_WORKSPACE".into(),
                    workspace_dir.display().to_string(),
                ),
                (
                    "ALEX_PLUGINS_LOCKED".into(),
                    if meta.plugins_locked { "1" } else { "0" }.into(),
                ),
                (
                    "ALEX_POLICY_LOCKED".into(),
                    if meta.policy_locked { "1" } else { "0" }.into(),
                ),
            ];
            // Keep existing ALEX_API_KEY / ALEX_BASE_URL if present when clean_env is used.
            for pass in ["ALEX_API_KEY", "ALEX_BASE_URL", "AUTOMAGIK_LLM_GATEWAY_URL"] {
                if let Ok(val) = std::env::var(pass) {
                    env_overrides.push((pass.into(), val));
                }
            }

            let cfg = GuardConfig {
                cwd: workspace_dir,
                no_net,
                ro_binds: vec![],
                rw_binds: vec![data_dir],
                env_overrides,
                clean_env: false,
                home_dir: std::env::var_os("HOME").map(PathBuf::from),
                alex_runtime_isolation: None,
                command: cmd,
            };
            run_tier1(&cfg, Tier1Backend::Auto, dry_run, as_json)
        }
        BoxDriver::Arca => {
            let bundle_dir = box_dir.join("bundle");
            if !dry_run {
                // Always export a fresh secret-hygiene-verified bundle before handing to Arca.
                export_box(boxes_root, name, &bundle_dir, false)?;
            }
            let plan = build_arca_import_plan(name, &bundle_dir, peer, &meta, no_net);
            if dry_run {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&plan)?);
                } else {
                    println!("driver: arca");
                    println!("command: {} {}", plan.executable, plan.args.join(" "));
                }
                return Ok(0);
            }
            if find_on_path("arca").is_none() {
                bail!(
                    "`arca` CLI not found on PATH. Export this Living Box with `alex sandbox box export {name} --out ./bundle` and import it on an Arca node, or install the `arca` CLI."
                );
            }
            let status = Command::new(&plan.executable)
                .args(&plan.args)
                .status()
                .map_err(|e| anyhow!("launching `arca`: {e}"))?;
            Ok(status.code().unwrap_or(1))
        }
        BoxDriver::Vfkit | BoxDriver::Krunkit => {
            let plan = build_macos_vm_plan(resolved_driver, &box_dir, &meta, no_net)?;
            if dry_run || find_on_path(&plan.executable).is_none() {
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&plan)?);
                } else {
                    println!("driver: {}", plan.driver);
                    println!("command: {} {}", plan.executable, plan.args.join(" "));
                    if !dry_run {
                        println!(
                            "note: `{}` is not installed on PATH; install it on macOS Apple Silicon or use `--driver arca` / `--driver tier1`.",
                            plan.executable
                        );
                    }
                }
                return Ok(if dry_run { 0 } else { 1 });
            }
            let status = Command::new(&plan.executable)
                .args(&plan.args)
                .status()
                .map_err(|e| anyhow!("launching `{}`: {e}", plan.executable))?;
            Ok(status.code().unwrap_or(1))
        }
        BoxDriver::Auto => unreachable!(),
    }
}

pub fn find_on_path(bin: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate.display().to_string());
        }
    }
    None
}

/// Check `arca --version` non-destructively (used only for doctor diagnostics).
pub fn arca_version_line() -> Option<String> {
    let out = Command::new("arca")
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::living_box::{BoxLifecycle, BoxTopology, DEFAULT_OCI_IMAGE_REF};

    #[test]
    fn arca_and_macos_plans_encode_pinned_image_and_data_mount() {
        let meta = BoxMeta {
            schema_version: "1.0".into(),
            format: "arca-living-box-v1".into(),
            name: "dev-box".into(),
            created_at: "2026-12-07T00:00:00Z".into(),
            oci_image_ref: DEFAULT_OCI_IMAGE_REF.into(),
            topology: BoxTopology::FractalCx,
            lifecycle: BoxLifecycle::LivingBox,
            plugins_locked: true,
            policy_locked: true,
        };
        let arca = build_arca_import_plan(
            "dev-box",
            Path::new("/tmp/bundle"),
            Some("ryzen"),
            &meta,
            true,
        );
        assert_eq!(arca.executable, "arca");
        assert!(arca.no_net);
        assert!(arca.args.contains(&"workspace_import".to_string()));
        assert!(arca.args.contains(&"ryzen".to_string()));
        assert!(arca.args.iter().any(|a| a.contains("ALEX_PLUGINS_LOCKED")));
        assert!(arca.args.iter().any(|a| a.contains(r#""network_isolated":true"#)));

        let vm_net = build_macos_vm_plan(BoxDriver::Vfkit, Path::new("/tmp/boxes/dev-box"), &meta, false).unwrap();
        assert_eq!(vm_net.executable, "vfkit");
        assert!(vm_net.args.iter().any(|a| a.contains("virtio-fs,sharedDir=/tmp/boxes/dev-box/data")));
        assert!(vm_net.args.contains(&"virtio-net,nat".to_string()));

        let vm_airgap = build_macos_vm_plan(BoxDriver::Vfkit, Path::new("/tmp/boxes/dev-box"), &meta, true).unwrap();
        assert!(vm_airgap.no_net);
        assert!(!vm_airgap.args.contains(&"virtio-net,nat".to_string()));

        assert!(build_macos_vm_plan(BoxDriver::Krunkit, Path::new("/tmp/boxes/dev-box"), &meta, true).is_err());
    }
}
