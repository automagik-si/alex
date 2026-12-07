//! Tier 1 — 0ms Local OS Guardrails (RFC 0001 §8).
//!
//! - Linux: Bubblewrap (`bwrap`) with PID/mount isolation, read-only rootfs, writable `<cwd>` +
//!   ephemeral `/tmp`, optional `--no-net` (`--unshare-net`), and fail-closed masking of host
//!   credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.alex/credentials.json`,
//!   `/run/arca-secrets`, etc.). Also probes Linux Landlock LSM presence for `doctor`.
//! - macOS: Seatbelt (`sandbox-exec`) SBPL profile restricting writes strictly to `<cwd>` + `/tmp`,
//!   denying reads to sensitive host credential directories/files, and optional `--no-net`.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

/// Supported Tier 1 OS guardrail backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier1Backend {
    Auto,
    Bwrap,
    Seatbelt,
}

impl Tier1Backend {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(Self::Auto),
            "bwrap" | "bubblewrap" | "linux" => Ok(Self::Bwrap),
            "seatbelt" | "sandbox-exec" | "macos" => Ok(Self::Seatbelt),
            other => bail!("unknown Tier 1 backend `{other}` (expected: auto, bwrap, seatbelt)"),
        }
    }

    pub fn resolve_for_host(self) -> Self {
        match self {
            Self::Auto => {
                if cfg!(target_os = "macos") {
                    Self::Seatbelt
                } else {
                    Self::Bwrap
                }
            }
            other => other,
        }
    }
}

/// Configuration for executing a command inside Tier 1 OS guardrails.
#[derive(Debug, Clone)]
pub struct GuardConfig {
    pub cwd: PathBuf,
    pub no_net: bool,
    pub ro_binds: Vec<PathBuf>,
    pub rw_binds: Vec<PathBuf>,
    pub env_overrides: Vec<(String, String)>,
    pub clean_env: bool,
    pub home_dir: Option<PathBuf>,
    pub command: Vec<String>,
}

/// Sensitive host paths masked fail-closed inside Tier 1 sandboxes so sandboxed processes
/// cannot read SSH keys, cloud credentials, Alex tokens, or Arca tmpfs secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveMasks {
    pub dirs: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
}

pub fn sensitive_host_masks(home: Option<&Path>) -> SensitiveMasks {
    let mut dirs = vec![PathBuf::from("/run/arca-secrets")];
    let mut files = Vec::new();
    if let Some(h) = home {
        for rel in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".docker",
            ".config/gh",
            ".config/alex",
            ".config/gcloud",
        ] {
            dirs.push(h.join(rel));
        }
        for rel in [
            ".alex/credentials.json",
            ".netrc",
            ".git-credentials",
            ".npmrc",
            ".pypirc",
        ] {
            files.push(h.join(rel));
        }
    }
    SensitiveMasks { dirs, files }
}

/// Reject fail-closed if `cwd` or any explicit bind targets or descends into a protected
/// credential directory/file (prevents silently disabling credential masking).
pub fn validate_guard_paths(cfg: &GuardConfig) -> Result<()> {
    let masks = sensitive_host_masks(cfg.home_dir.as_deref());
    let normalize = |p: &Path| -> PathBuf {
        std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
    };
    let mask_dirs: Vec<PathBuf> = masks.dirs.iter().map(|d| normalize(d)).collect();
    let mask_files: Vec<PathBuf> = masks.files.iter().map(|f| normalize(f)).collect();

    let check_path = |label: &str, p: &Path| -> Result<()> {
        let norm = normalize(p);
        for d in &mask_dirs {
            if norm == *d || norm.starts_with(d) {
                bail!(
                    "{label} `{}` is inside protected credential directory `{}` (fail-closed refusal)",
                    p.display(),
                    d.display()
                );
            }
        }
        for f in &mask_files {
            if norm == *f || norm.starts_with(f) {
                bail!(
                    "{label} `{}` targets protected credential file `{}` (fail-closed refusal)",
                    p.display(),
                    f.display()
                );
            }
        }
        Ok(())
    };

    check_path("workspace (--cwd)", &cfg.cwd)?;
    for ro in &cfg.ro_binds {
        check_path("--ro bind", ro)?;
    }
    for rw in &cfg.rw_binds {
        check_path("--rw bind", rw)?;
    }
    Ok(())
}

/// Build the exact `bwrap` argument list for Linux Tier 1 OS guardrails.
///
/// Order matters:
/// 1. Validate that `cwd` and explicit binds do not target protected credential paths.
/// 2. Read-only rootfs (`--ro-bind / /`) + fresh `--dev /dev`, `--proc /proc`, `--tmpfs /tmp`.
/// 3. Writable `<cwd>` (`--bind <cwd> <cwd>`) and any explicit `--ro` / `--rw` paths.
/// 4. Sensitive credential masks applied LAST so even if `<cwd>` is `$HOME`, `~/.ssh`, `~/.aws`,
///    and `~/.alex/credentials.json` remain hermetically masked!
pub fn build_bwrap_args(cfg: &GuardConfig) -> Result<Vec<String>> {
    if cfg.command.is_empty() {
        bail!("missing command to run inside sandbox (use `-- <CMD...>`)");
    }
    validate_guard_paths(cfg)?;
    let cwd_str = path_to_utf8(&cfg.cwd, "cwd")?;
    let mut args: Vec<String> = vec![
        "--unshare-pid".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
    ];
    if cfg.no_net {
        args.push("--unshare-net".into());
    }

    // Read-only base OS + isolated virtual filesystems.
    args.extend([
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ]);

    // Explicit read-only and read-write binds before masking secrets.
    for ro in &cfg.ro_binds {
        let s = path_to_utf8(ro, "ro_bind")?;
        args.extend(["--ro-bind".into(), s.clone(), s]);
    }
    args.extend(["--bind".into(), cwd_str.clone(), cwd_str.clone()]);
    for rw in &cfg.rw_binds {
        let s = path_to_utf8(rw, "rw_bind")?;
        args.extend(["--bind".into(), s.clone(), s]);
    }

    // Mask sensitive directories & files LAST so credentials never leak even if cwd == $HOME.
    let masks = sensitive_host_masks(cfg.home_dir.as_deref());
    for dir in &masks.dirs {
        if dir.is_dir() {
            let s = path_to_utf8(dir, "masked_dir")?;
            args.extend(["--tmpfs".into(), s]);
        }
    }
    for file in &masks.files {
        if file.is_file() {
            let s = path_to_utf8(file, "masked_file")?;
            args.extend(["--ro-bind".into(), "/dev/null".into(), s]);
        }
    }

    if cfg.clean_env {
        args.push("--clearenv".into());
        for keep in ["PATH", "TERM", "LANG", "LC_ALL", "HOME", "USER"] {
            if let Ok(val) = std::env::var(keep) {
                args.extend(["--setenv".into(), keep.into(), val]);
            }
        }
    }
    for (k, v) in &cfg.env_overrides {
        args.extend(["--setenv".into(), k.clone(), v.clone()]);
    }

    args.extend(["--chdir".into(), cwd_str, "--".into()]);
    args.extend(cfg.command.iter().cloned());
    Ok(args)
}

/// Escape a filesystem path safely for a macOS Seatbelt SBPL double-quoted string literal.
pub fn escape_sbpl_string(raw: &str) -> Result<String> {
    if raw.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        bail!("path contains prohibited control character for Seatbelt profile: {raw:?}");
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Build a macOS Seatbelt (`sandbox-exec`) SBPL profile enforcing Tier 1 OS guardrails.
pub fn build_seatbelt_profile(cfg: &GuardConfig) -> Result<String> {
    if cfg.command.is_empty() {
        bail!("missing command to run inside sandbox (use `-- <CMD...>`)");
    }
    validate_guard_paths(cfg)?;
    let cwd_esc = escape_sbpl_string(&path_to_utf8(&cfg.cwd, "cwd")?)?;
    let masks = sensitive_host_masks(cfg.home_dir.as_deref());

    let mut lines = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process* sysctl-read mach-lookup signal ipc-posix-shm*)".to_string(),
        "(allow file-read*)".to_string(),
    ];

    // Deny reading host credentials & secrets.
    let mut deny_clauses = Vec::new();
    for dir in &masks.dirs {
        let esc = escape_sbpl_string(&path_to_utf8(dir, "masked_dir")?)?;
        deny_clauses.push(format!("(subpath \"{esc}\")"));
    }
    for file in &masks.files {
        let esc = escape_sbpl_string(&path_to_utf8(file, "masked_file")?)?;
        deny_clauses.push(format!("(literal \"{esc}\")"));
    }
    if !deny_clauses.is_empty() {
        lines.push(format!("(deny file-read* {})", deny_clauses.join(" ")));
    }

    // Allow writes strictly inside `<cwd>`, temp dirs, standard device sinks, and explicit `--rw`.
    let mut write_clauses = vec![
        format!("(subpath \"{cwd_esc}\")"),
        "(subpath \"/tmp\")".to_string(),
        "(subpath \"/private/tmp\")".to_string(),
        "(subpath \"/var/folders\")".to_string(),
        "(subpath \"/private/var/folders\")".to_string(),
        "(literal \"/dev/null\")".to_string(),
        "(literal \"/dev/tty\")".to_string(),
        "(literal \"/dev/stdout\")".to_string(),
        "(literal \"/dev/stderr\")".to_string(),
    ];
    for rw in &cfg.rw_binds {
        let esc = escape_sbpl_string(&path_to_utf8(rw, "rw_bind")?)?;
        write_clauses.push(format!("(subpath \"{esc}\")"));
    }
    lines.push(format!("(allow file-write* {})", write_clauses.join(" ")));
    if !deny_clauses.is_empty() {
        // Re-deny writes to sensitive paths AFTER `(allow file-write* ...)` so even when
        // `cwd == $HOME`, sandboxed processes cannot overwrite `~/.ssh` or `~/.alex/credentials.json`.
        lines.push(format!("(deny file-write* {})", deny_clauses.join(" ")));
    }

    // Network access is denied fail-closed when `--no-net` is requested.
    if !cfg.no_net {
        lines.push("(allow network*)".to_string());
    }

    Ok(lines.join("\n"))
}

/// Preview/plan structure emitted by `--dry-run [--json]`.
#[derive(Debug, Clone, Serialize)]
pub struct Tier1Plan {
    pub backend: Tier1Backend,
    pub executable: String,
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seatbelt_profile: Option<String>,
    pub cwd: String,
    pub no_net: bool,
}

pub fn build_tier1_plan(cfg: &GuardConfig, backend: Tier1Backend) -> Result<Tier1Plan> {
    let resolved = backend.resolve_for_host();
    match resolved {
        Tier1Backend::Bwrap => {
            let args = build_bwrap_args(cfg)?;
            Ok(Tier1Plan {
                backend: Tier1Backend::Bwrap,
                executable: "bwrap".into(),
                args,
                seatbelt_profile: None,
                cwd: cfg.cwd.display().to_string(),
                no_net: cfg.no_net,
            })
        }
        Tier1Backend::Seatbelt => {
            let profile = build_seatbelt_profile(cfg)?;
            let mut args = vec!["-p".to_string(), profile.clone()];
            args.extend(cfg.command.iter().cloned());
            Ok(Tier1Plan {
                backend: Tier1Backend::Seatbelt,
                executable: "/usr/bin/sandbox-exec".into(),
                args,
                seatbelt_profile: Some(profile),
                cwd: cfg.cwd.display().to_string(),
                no_net: cfg.no_net,
            })
        }
        Tier1Backend::Auto => unreachable!("resolve_for_host never returns Auto"),
    }
}

/// Execute Tier 1 OS guardrails (or emit the plan on `--dry-run`) and return the child exit code.
pub fn run_tier1(cfg: &GuardConfig, backend: Tier1Backend, dry_run: bool, as_json: bool) -> Result<i32> {
    let plan = build_tier1_plan(cfg, backend)?;
    if dry_run {
        if as_json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            println!("backend: {:?}", plan.backend);
            println!("executable: {}", plan.executable);
            if let Some(p) = &plan.seatbelt_profile {
                println!("--- seatbelt profile ---\n{p}\n---");
            }
            println!("args: {:?}", plan.args);
        }
        return Ok(0);
    }

    let mut cmd = Command::new(&plan.executable);
    cmd.args(&plan.args);
    if plan.backend == Tier1Backend::Seatbelt {
        cmd.current_dir(&cfg.cwd);
        if cfg.clean_env {
            cmd.env_clear();
            for keep in ["PATH", "TERM", "LANG", "LC_ALL", "HOME", "USER"] {
                if let Ok(val) = std::env::var(keep) {
                    cmd.env(keep, val);
                }
            }
        }
        for (k, v) in &cfg.env_overrides {
            cmd.env(k, v);
        }
    }

    let status = cmd.status().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            match plan.backend {
                Tier1Backend::Bwrap => anyhow!(
                    "Bubblewrap (`bwrap`) not found on PATH. Install it (e.g. `sudo apt install bubblewrap` or `pacman -S bubblewrap`), or inspect capabilities via `alex sandbox doctor`."
                ),
                Tier1Backend::Seatbelt => anyhow!(
                    "`/usr/bin/sandbox-exec` not found (Seatbelt requires macOS)."
                ),
                Tier1Backend::Auto => unreachable!(),
            }
        } else {
            anyhow!("failed to launch `{}`: {err}", plan.executable)
        }
    })?;
    Ok(status.code().unwrap_or(1))
}

/// Check if Linux Landlock LSM is enabled in the running kernel (`/sys/kernel/security/lsm`).
pub fn probe_linux_landlock_lsm() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .map(|s| s.split(',').any(|m| m.trim() == "landlock"))
        .unwrap_or(false)
}

fn path_to_utf8(p: &Path, label: &str) -> Result<String> {
    p.to_str()
        .map(str::to_string)
        .with_context(|| format!("{label} path is not valid UTF-8: {}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn seatbelt_profile_restricts_writes_masks_secrets_and_honors_no_net() {
        let cfg = GuardConfig {
            cwd: PathBuf::from("/Users/dev/project\"quote"),
            no_net: true,
            ro_binds: vec![],
            rw_binds: vec![PathBuf::from("/Users/dev/extra")],
            env_overrides: vec![],
            clean_env: false,
            home_dir: Some(PathBuf::from("/Users/dev")),
            command: vec!["echo".into(), "hi".into()],
        };
        let profile = build_seatbelt_profile(&cfg).unwrap();
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains(r#"(subpath "/Users/dev/project\"quote")"#));
        assert!(profile.contains(r#"(subpath "/Users/dev/.ssh")"#));
        assert!(profile.contains(r#"(literal "/Users/dev/.alex/credentials.json")"#));
        assert!(profile.contains("(deny file-write*"));
        assert!(profile.contains(r#"(subpath "/Users/dev/extra")"#));
        assert!(!profile.contains("(allow network*)"), "no_net must omit allow network*");

        let mut net_cfg = cfg.clone();
        net_cfg.no_net = false;
        let net_profile = build_seatbelt_profile(&net_cfg).unwrap();
        assert!(net_profile.contains("(allow network*)"));
    }

    #[test]
    fn both_tier1_backends_reject_workspace_inside_protected_credential_dir() {
        let bad_ssh = GuardConfig {
            cwd: PathBuf::from("/Users/dev/.ssh"),
            no_net: false,
            ro_binds: vec![],
            rw_binds: vec![],
            env_overrides: vec![],
            clean_env: false,
            home_dir: Some(PathBuf::from("/Users/dev")),
            command: vec!["ls".into()],
        };
        assert!(build_bwrap_args(&bad_ssh).is_err());
        assert!(build_seatbelt_profile(&bad_ssh).is_err());

        let bad_rw = GuardConfig {
            cwd: PathBuf::from("/Users/dev/project"),
            no_net: false,
            ro_binds: vec![],
            rw_binds: vec![PathBuf::from("/Users/dev/.aws/profiles")],
            env_overrides: vec![],
            clean_env: false,
            home_dir: Some(PathBuf::from("/Users/dev")),
            command: vec!["ls".into()],
        };
        assert!(build_bwrap_args(&bad_rw).is_err());
        assert!(build_seatbelt_profile(&bad_rw).is_err());
    }

    #[test]
    fn bwrap_args_bind_cwd_and_mask_existing_credentials_last() {
        let dir = std::env::temp_dir().join(format!("alex-sb-bwrap-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home = dir.join("home");
        let cwd = home.join("work");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join(".alex")).unwrap();
        fs::create_dir_all(&cwd).unwrap();
        fs::write(home.join(".alex/credentials.json"), r#"{"api_key":"secret"}"#).unwrap();

        let cfg = GuardConfig {
            cwd: cwd.clone(),
            no_net: true,
            ro_binds: vec![],
            rw_binds: vec![],
            env_overrides: vec![("FOO".into(), "BAR".into())],
            clean_env: false,
            home_dir: Some(home.clone()),
            command: vec!["true".into()],
        };
        let args = build_bwrap_args(&cfg).unwrap();
        assert!(args.contains(&"--unshare-net".to_string()));
        let cwd_pos = args.iter().position(|a| a == cwd.to_str().unwrap()).unwrap();
        let ssh_pos = args
            .iter()
            .position(|a| a == home.join(".ssh").to_str().unwrap())
            .unwrap();
        let cred_pos = args
            .iter()
            .position(|a| a == home.join(".alex/credentials.json").to_str().unwrap())
            .unwrap();
        assert!(ssh_pos > cwd_pos, "secret dir mask must apply after cwd bind");
        assert!(cred_pos > cwd_pos, "secret file mask must apply after cwd bind");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_bwrap_blocks_writes_outside_cwd_and_masks_credentials_when_available() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let has_bwrap = Command::new("bwrap")
            .args(["--ro-bind", "/", "/", "--", "true"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !has_bwrap {
            // Skip cleanly inside unprivileged containers where user namespaces are disabled.
            return;
        }

        let dir = std::env::temp_dir().join(format!("alex-sb-bwrap-live-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home = dir.join("home");
        let cwd = dir.join("cwd");
        let outside = dir.join("outside");
        fs::create_dir_all(home.join(".alex")).unwrap();
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let cred_path = home.join(".alex/credentials.json");
        fs::write(&cred_path, r#"{"api_key":"top-secret-token"}"#).unwrap();

        let script = format!(
            "echo ok > inside.txt && ! touch '{}/nope' 2>/dev/null && test ! -s '{}'",
            outside.display(),
            cred_path.display()
        );
        let cfg = GuardConfig {
            cwd: cwd.clone(),
            no_net: true,
            ro_binds: vec![],
            rw_binds: vec![],
            env_overrides: vec![],
            clean_env: false,
            home_dir: Some(home),
            command: vec!["sh".into(), "-c".into(), script],
        };
        let code = run_tier1(&cfg, Tier1Backend::Bwrap, false, false).unwrap();
        assert_eq!(code, 0, "live bwrap must allow cwd write, block outside write, and mask credentials.json");
        assert_eq!(fs::read_to_string(cwd.join("inside.txt")).unwrap().trim(), "ok");
        assert!(!outside.join("nope").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
