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

/// Escape Velocity `$ALEX_DIR/runtime` isolation overlay:
/// mounts a fresh `tmpfs` over `alex_runtime_dir` so `state.db`, `daemon/hc.sock`, `cycles/`,
/// `retained/`, and sibling `auth/` homes are completely hidden, then binds back ONLY this
/// task's `sandboxes/<short_id>` directory and (optionally) one authorized executor auth dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlexRuntimeIsolation {
    pub alex_runtime_dir: PathBuf,
    pub task_sandbox_dir: PathBuf,
    pub authorized_auth_dir: Option<PathBuf>,
    /// Directories hidden wholesale (the real home, `$ALEX_DIR`), so that credentials nobody
    /// listed are unreadable too. `/` and OS directories are never blanked; only their
    /// credential masks apply.
    pub hidden_homes: Vec<PathBuf>,
    /// Existing paths re-exposed read-only on top of `hidden_homes` (toolchains, git objects).
    pub home_ro_allow: Vec<PathBuf>,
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
    pub alex_runtime_isolation: Option<AlexRuntimeIsolation>,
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
            ".config/op",
            ".azure",
        ] {
            dirs.push(h.join(rel));
        }
        for rel in [
            ".alex/credentials.json",
            ".netrc",
            ".git-credentials",
            ".npmrc",
            ".pypirc",
            ".cargo/credentials",
            ".cargo/credentials.toml",
            ".config/git/credentials",
            ".pgpass",
            ".vault-token",
        ] {
            files.push(h.join(rel));
        }
    }
    SensitiveMasks { dirs, files }
}

/// Sockets of host daemons that run commands as root (or on the user's behalf) for whoever may
/// connect. A read-only bind does not stop `connect`, so task sandboxes must not see them.
const HOST_CONTROL_SOCKETS: [&str; 10] = [
    "/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/run/libvirt/libvirt-sock",
    "/run/arca/services.sock",
    "/var/lib/incus/unix.socket",
    "/var/lib/incus/unix.socket.user",
    "/var/lib/lxd/unix.socket",
    "/var/lib/lxd/unix.socket.user",
    "/var/snap/lxd/common/lxd/unix.socket",
];

fn hidden_homes(cfg: &GuardConfig) -> &[PathBuf] {
    cfg.alex_runtime_isolation
        .as_ref()
        .map_or(&[], |iso| iso.hidden_homes.as_slice())
}

/// Credential masks for `home_dir` plus every hidden home. With hidden homes, a symlinked
/// credential is masked at its target too, since the target can live outside the hidden tree.
fn guard_masks(cfg: &GuardConfig) -> SensitiveMasks {
    let mut masks = sensitive_host_masks(cfg.home_dir.as_deref());
    for home in hidden_homes(cfg) {
        let extra = sensitive_host_masks(Some(home));
        masks.dirs.extend(extra.dirs);
        masks.files.extend(extra.files);
    }
    for list in [&mut masks.dirs, &mut masks.files] {
        if !hidden_homes(cfg).is_empty() {
            let targets: Vec<PathBuf> = list
                .iter()
                .filter_map(|p| std::fs::canonicalize(p).ok())
                .filter(|p| p.parent().is_some() && !p.starts_with("/dev"))
                .collect();
            list.extend(targets);
        }
        let mut seen = std::collections::HashSet::new();
        list.retain(|p| seen.insert(p.clone()));
    }
    masks
}

/// Hidden homes that can safely be blanked, outermost first so none shadows another.
fn hideable_homes(cfg: &GuardConfig) -> Vec<&PathBuf> {
    let can_hide = |dir: &Path| {
        dir.is_dir()
            && !["/usr", "/bin", "/sbin", "/lib", "/etc", "/dev", "/proc", "/sys"]
                .iter()
                .any(|os| Path::new(os).starts_with(dir) || dir.starts_with(os))
    };
    let mut homes: Vec<&PathBuf> = hidden_homes(cfg).iter().filter(|h| can_hide(h)).collect();
    homes.sort_by_key(|h| (h.components().count(), h.as_path()));
    homes.dedup();
    homes
}

/// Reject fail-closed if `cwd` or any explicit bind targets or descends into a protected
/// credential directory/file (prevents silently disabling credential masking).
pub fn validate_guard_paths(cfg: &GuardConfig) -> Result<()> {
    let masks = guard_masks(cfg);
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

    if let Some(iso) = &cfg.alex_runtime_isolation {
        validate_alex_runtime_isolation(cfg, iso)?;
    }
    Ok(())
}

fn has_parent_traversal(p: &Path) -> bool {
    p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

/// Fail-closed validation of `$ALEX_DIR/runtime` isolation boundaries so a task can never
/// re-expose `state.db`, `daemon/hc.sock`, sibling sandboxes, or sibling OAuth homes.
pub fn validate_alex_runtime_isolation(
    cfg: &GuardConfig,
    iso: &AlexRuntimeIsolation,
) -> Result<()> {
    for (label, p) in [
        ("alex_runtime_dir", &iso.alex_runtime_dir),
        ("task_sandbox_dir", &iso.task_sandbox_dir),
    ] {
        if has_parent_traversal(p) {
            bail!("{label} must not contain `..` components: {}", p.display());
        }
    }
    let normalize = |p: &Path| -> PathBuf {
        std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
    };
    let norm_runtime = normalize(&iso.alex_runtime_dir);
    let norm_sandboxes = norm_runtime.join("sandboxes");
    let norm_task = normalize(&iso.task_sandbox_dir);

    if norm_task == norm_sandboxes || !norm_task.starts_with(&norm_sandboxes) {
        bail!(
            "task_sandbox_dir `{}` must be strictly inside `{}`",
            iso.task_sandbox_dir.display(),
            norm_sandboxes.display()
        );
    }

    let norm_auth_root = norm_runtime.join("auth");
    let norm_auth_dir = if let Some(auth_dir) = &iso.authorized_auth_dir {
        if has_parent_traversal(auth_dir) {
            bail!(
                "authorized_auth_dir must not contain `..` components: {}",
                auth_dir.display()
            );
        }
        let norm_auth = normalize(auth_dir);
        if norm_auth == norm_auth_root || norm_auth.parent() != Some(norm_auth_root.as_path()) {
            bail!(
                "authorized_auth_dir `{}` must be a direct child of `{}` (never exposing sibling OAuth homes)",
                auth_dir.display(),
                norm_auth_root.display()
            );
        }
        Some(norm_auth)
    } else {
        None
    };

    let check_not_leaking_runtime = |label: &str, p: &Path| -> Result<()> {
        let norm = normalize(p);
        if norm == norm_runtime || norm.starts_with(&norm_runtime) {
            let allowed_in_task = norm == norm_task || norm.starts_with(&norm_task);
            let allowed_in_auth = norm_auth_dir
                .as_ref()
                .is_some_and(|a| norm == *a || norm.starts_with(a));
            if !allowed_in_task && !allowed_in_auth {
                bail!(
                    "{label} `{}` targets protected Alex runtime path outside task sandbox `{}` (fail-closed refusal)",
                    p.display(),
                    iso.task_sandbox_dir.display()
                );
            }
        }
        Ok(())
    };

    check_not_leaking_runtime("workspace (--cwd)", &cfg.cwd)?;
    for ro in &cfg.ro_binds {
        check_not_leaking_runtime("--ro bind", ro)?;
    }
    for rw in &cfg.rw_binds {
        check_not_leaking_runtime("--rw bind", rw)?;
    }
    Ok(())
}

/// Build the exact `bwrap` argument list for Linux Tier 1 OS guardrails.
///
/// Order matters:
/// 1. Validate that `cwd` and explicit binds do not target protected credential or runtime paths.
/// 2. Read-only rootfs (`--ro-bind / /`) + fresh `--dev /dev`, `--proc /proc`, `--tmpfs /tmp`.
/// 3. If `alex_runtime_isolation` is configured: `--tmpfs` over each hidden home, re-bind its
///    read-only allowlist, then mount `--tmpfs <alex_runtime_dir>` to hide
///    `state.db`, `hc.sock`, `cycles/`, and all unrelated `auth/` homes, then bind back ONLY
///    `task_sandbox_dir` and (optionally) `authorized_auth_dir`.
/// 4. Writable `<cwd>` (`--bind <cwd> <cwd>`) and any explicit `--ro` / `--rw` paths.
/// 5. Sensitive credential masks applied LAST so even if `<cwd>` is `$HOME`, `~/.ssh`, `~/.aws`,
///    and `~/.alex/credentials.json` remain hermetically masked!
pub fn build_bwrap_args(cfg: &GuardConfig) -> Result<Vec<String>> {
    build_bwrap_args_inner(cfg, false)
}

fn build_bwrap_args_inner(cfg: &GuardConfig, allow_empty_command: bool) -> Result<Vec<String>> {
    if !allow_empty_command && cfg.command.is_empty() {
        bail!("missing command to run inside sandbox (use `-- <CMD...>`)");
    }
    validate_guard_paths(cfg)?;
    let cwd_str = path_to_utf8(&cfg.cwd, "cwd")?;
    let mut args: Vec<String> = vec![
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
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

    // Overlay `$ALEX_DIR/runtime` with a fresh tmpfs and selectively bind back ONLY the
    // task's private sandbox directory and optional single authorized executor auth directory.
    if let Some(iso) = &cfg.alex_runtime_isolation {
        for home in hideable_homes(cfg) {
            args.extend(["--tmpfs".into(), path_to_utf8(home, "hidden_home")?]);
        }
        for path in &iso.home_ro_allow {
            // Bind the resolved source: the symlink itself vanished with the hidden home.
            let Ok(source) = std::fs::canonicalize(path) else {
                continue;
            };
            args.extend([
                "--ro-bind".into(),
                path_to_utf8(&source, "home_ro_allow")?,
                path_to_utf8(path, "home_ro_allow")?,
            ]);
        }
        let rt_str = path_to_utf8(&iso.alex_runtime_dir, "alex_runtime_dir")?;
        let sb_str = path_to_utf8(&iso.task_sandbox_dir, "task_sandbox_dir")?;
        args.extend(["--tmpfs".into(), rt_str]);
        args.extend(["--bind".into(), sb_str.clone(), sb_str]);
        if let Some(auth_dir) = &iso.authorized_auth_dir {
            let auth_str = path_to_utf8(auth_dir, "authorized_auth_dir")?;
            args.extend(["--bind".into(), auth_str.clone(), auth_str]);
        }
    }

    // Explicit read-only and read-write binds before masking secrets.
    for ro in &cfg.ro_binds {
        let s = path_to_utf8(ro, "ro_bind")?;
        args.extend(["--ro-bind".into(), s.clone(), s]);
    }
    let cwd_covered_by_sandbox = cfg
        .alex_runtime_isolation
        .as_ref()
        .is_some_and(|iso| cfg.cwd.starts_with(&iso.task_sandbox_dir));
    if !cwd_covered_by_sandbox {
        args.extend(["--bind".into(), cwd_str.clone(), cwd_str.clone()]);
    }
    for rw in &cfg.rw_binds {
        let s = path_to_utf8(rw, "rw_bind")?;
        args.extend(["--bind".into(), s.clone(), s]);
    }

    // Mask sensitive directories & files LAST so credentials never leak even if cwd == $HOME.
    let masks = guard_masks(cfg);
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
    if cfg.alex_runtime_isolation.is_some() {
        for socket in HOST_CONTROL_SOCKETS.iter().filter(|s| Path::new(s).exists()) {
            args.extend(["--ro-bind".into(), "/dev/null".into(), socket.to_string()]);
        }
    }

    if cfg.clean_env {
        args.push("--clearenv".into());
        for (keep, val) in kept_env() {
            args.extend(["--setenv".into(), keep.into(), val]);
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
    build_seatbelt_profile_inner(cfg, false)
}

fn build_seatbelt_profile_inner(cfg: &GuardConfig, allow_empty_command: bool) -> Result<String> {
    if !allow_empty_command && cfg.command.is_empty() {
        bail!("missing command to run inside sandbox (use `-- <CMD...>`)");
    }
    validate_guard_paths(cfg)?;
    let cwd_esc = escape_sbpl_string(&path_to_utf8(&cfg.cwd, "cwd")?)?;
    let masks = guard_masks(cfg);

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
    // Hide whole homes, then re-allow only the read-only allowlist and explicit binds.
    let homes = hideable_homes(cfg);
    let mut exposed: Vec<PathBuf> = Vec::new();
    if let (false, Some(iso)) = (homes.is_empty(), &cfg.alex_runtime_isolation) {
        let mut deny_home = Vec::new();
        for home in &homes {
            let esc = escape_sbpl_string(&path_to_utf8(home, "hidden_home")?)?;
            deny_home.push(format!("(subpath \"{esc}\")"));
        }
        lines.push(format!("(deny file-read* {})", deny_home.join(" ")));
        for path in &iso.home_ro_allow {
            exposed.push(path.clone());
            exposed.extend(std::fs::canonicalize(path).ok().filter(|real| real != path));
        }
        // Never resolved: a sandbox can turn its own `cwd` into a symlink.
        exposed.extend(
            std::iter::once(&cfg.cwd)
                .chain(&cfg.ro_binds)
                .chain(&cfg.rw_binds)
                .filter(|p| !p.starts_with(&iso.alex_runtime_dir))
                .cloned(),
        );
        let mut allow_home = Vec::new();
        for path in &exposed {
            let esc = escape_sbpl_string(&path_to_utf8(path, "home_ro_allow")?)?;
            allow_home.push(format!("(subpath \"{esc}\")"));
        }
        if !allow_home.is_empty() {
            lines.push(format!("(allow file-read* {})", allow_home.join(" ")));
        }
        exposed.push(iso.task_sandbox_dir.clone());
        exposed.extend(iso.authorized_auth_dir.clone());
    }

    // Isolate `$ALEX_DIR/runtime` (deny all reads inside runtime, then re-allow ONLY this task's
    // sandbox dir and optional authorized executor auth dir — in SBPL last matching rule wins).
    if let Some(iso) = &cfg.alex_runtime_isolation {
        let rt_esc = escape_sbpl_string(&path_to_utf8(&iso.alex_runtime_dir, "alex_runtime_dir")?)?;
        let sb_esc = escape_sbpl_string(&path_to_utf8(&iso.task_sandbox_dir, "task_sandbox_dir")?)?;
        lines.push(format!("(deny file-read* (subpath \"{rt_esc}\"))"));
        let mut allow_rt = vec![format!("(subpath \"{sb_esc}\")")];
        if let Some(auth_dir) = &iso.authorized_auth_dir {
            let auth_esc = escape_sbpl_string(&path_to_utf8(auth_dir, "authorized_auth_dir")?)?;
            allow_rt.push(format!("(subpath \"{auth_esc}\")"));
        }
        lines.push(format!("(allow file-read* {})", allow_rt.join(" ")));
    }

    // Path resolution needs to stat the hidden directories leading to what is exposed.
    let mut parents: Vec<&Path> = exposed
        .iter()
        .flat_map(|p| p.ancestors().skip(1))
        .filter(|a| homes.iter().any(|h| a.starts_with(h)))
        .collect();
    parents.sort();
    parents.dedup();
    if !parents.is_empty() {
        let mut literals = Vec::new();
        for parent in parents {
            let esc = escape_sbpl_string(&path_to_utf8(parent, "parent")?)?;
            literals.push(format!("(literal \"{esc}\")"));
        }
        lines.push(format!("(allow file-read-metadata {})", literals.join(" ")));
    }

    // Credential denies come after every allow (last matching rule wins).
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
    if let Some(iso) = &cfg.alex_runtime_isolation {
        let sb_esc = escape_sbpl_string(&path_to_utf8(&iso.task_sandbox_dir, "task_sandbox_dir")?)?;
        write_clauses.push(format!("(subpath \"{sb_esc}\")"));
        if let Some(auth_dir) = &iso.authorized_auth_dir {
            let auth_esc = escape_sbpl_string(&path_to_utf8(auth_dir, "authorized_auth_dir")?)?;
            write_clauses.push(format!("(subpath \"{auth_esc}\")"));
        }
    }
    for rw in &cfg.rw_binds {
        let esc = escape_sbpl_string(&path_to_utf8(rw, "rw_bind")?)?;
        write_clauses.push(format!("(subpath \"{esc}\")"));
    }
    lines.push(format!("(allow file-write* {})", write_clauses.join(" ")));
    if let Some(iso) = &cfg.alex_runtime_isolation {
        // Deny writes to `$ALEX_DIR/runtime` outside the task sandbox + authorized auth dir.
        let rt_esc = escape_sbpl_string(&path_to_utf8(&iso.alex_runtime_dir, "alex_runtime_dir")?)?;
        let sb_esc = escape_sbpl_string(&path_to_utf8(&iso.task_sandbox_dir, "task_sandbox_dir")?)?;
        lines.push(format!("(deny file-write* (subpath \"{rt_esc}\"))"));
        let mut allow_rt_w = vec![format!("(subpath \"{sb_esc}\")")];
        if let Some(auth_dir) = &iso.authorized_auth_dir {
            let auth_esc = escape_sbpl_string(&path_to_utf8(auth_dir, "authorized_auth_dir")?)?;
            allow_rt_w.push(format!("(subpath \"{auth_esc}\")"));
        }
        lines.push(format!("(allow file-write* {})", allow_rt_w.join(" ")));
    }
    if !deny_clauses.is_empty() {
        // Re-deny writes to sensitive paths AFTER `(allow file-write* ...)` so even when
        // `cwd == $HOME`, sandboxed processes cannot overwrite `~/.ssh` or `~/.alex/credentials.json`.
        lines.push(format!("(deny file-write* {})", deny_clauses.join(" ")));
    }

    // Network access is denied fail-closed when `--no-net` is requested.
    match (&cfg.alex_runtime_isolation, cfg.no_net) {
        (_, true) => {}
        (None, false) => lines.push("(allow network*)".to_string()),
        // `network*` also covers Unix sockets, including those of agents and daemons whose files
        // are unreadable. Allow IP, name resolution and the task's own sockets only.
        (Some(iso), false) => {
            let sb_esc = escape_sbpl_string(&path_to_utf8(&iso.task_sandbox_dir, "task_sandbox_dir")?)?;
            lines.extend([
                "(allow network* (local ip) (remote ip))".to_string(),
                r#"(allow network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))"#.to_string(),
                format!("(allow network-bind (local unix-socket (subpath \"{sb_esc}\")))"),
                format!("(allow network-outbound (remote unix-socket (subpath \"{sb_esc}\")))"),
            ]);
        }
    }

    Ok(lines.join("\n"))
}

/// Host variables that survive `clean_env`.
fn kept_env() -> impl Iterator<Item = (&'static str, String)> {
    ["PATH", "TERM", "LANG", "LC_ALL", "HOME", "USER"]
        .into_iter()
        .filter_map(|key| Some((key, std::env::var(key).ok()?)))
}

/// Build the full OS guardrail argv prefix (`[executable, arg1, ...]`) suitable for wrapping
/// any child process or PTY executor inside Tier 1 isolation (`bwrap` on Linux, `sandbox-exec`
/// on macOS).
///
/// If `cfg.command` is empty, returns the prefix ending cleanly (`--` for `bwrap`, profile for
/// `sandbox-exec`) so the caller can append its command argv; if non-empty, appends `cfg.command`.
pub fn build_sandbox_argv_prefix(
    cfg: &GuardConfig,
    backend: Tier1Backend,
) -> Result<Vec<String>> {
    let resolved = backend.resolve_for_host();
    match resolved {
        Tier1Backend::Bwrap => {
            let mut argv = vec!["bwrap".to_string()];
            argv.extend(build_bwrap_args_inner(cfg, true)?);
            Ok(argv)
        }
        Tier1Backend::Seatbelt => {
            let profile = build_seatbelt_profile_inner(cfg, true)?;
            let mut argv = vec!["/usr/bin/sandbox-exec".to_string(), "-p".to_string(), profile];
            // `sandbox-exec` cannot change the environment itself.
            if cfg.clean_env || !cfg.env_overrides.is_empty() {
                argv.push("/usr/bin/env".to_string());
                if cfg.clean_env {
                    argv.push("-i".to_string());
                }
                // Before the assignments: after them, `env` would run `--` as the command.
                argv.push("--".to_string());
                if cfg.clean_env {
                    argv.extend(kept_env().map(|(k, v)| format!("{k}={v}")));
                }
                argv.extend(cfg.env_overrides.iter().map(|(k, v)| format!("{k}={v}")));
            }
            argv.extend(cfg.command.iter().cloned());
            Ok(argv)
        }
        Tier1Backend::Auto => unreachable!("resolve_for_host never returns Auto"),
    }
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
            cmd.envs(kept_env());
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
    use std::io::Write as _;

    /// A visible skip where user namespaces are unavailable; with `ALEX_REQUIRE_BWRAP=1`, a failure.
    fn bwrap_available(test: &str) -> bool {
        let works = cfg!(target_os = "linux")
            && Command::new("bwrap")
                .args(["--ro-bind", "/", "/", "--", "true"])
                .output()
                .is_ok_and(|o| o.status.success());
        if !works {
            assert!(
                !std::env::var("ALEX_REQUIRE_BWRAP").is_ok_and(|v| v == "1"),
                "{test}: ALEX_REQUIRE_BWRAP=1 but bwrap is unavailable"
            );
            // Written to the handle directly so the harness does not capture it.
            let _ = writeln!(std::io::stderr(), "SKIP {test}: bwrap is unavailable");
        }
        works
    }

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
            alex_runtime_isolation: None,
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
            alex_runtime_isolation: None,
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
            alex_runtime_isolation: None,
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
            alex_runtime_isolation: None,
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
        if !bwrap_available("live_bwrap_blocks_writes_outside_cwd_and_masks_credentials_when_available") {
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
            alex_runtime_isolation: None,
            command: vec!["sh".into(), "-c".into(), script],
        };
        let code = run_tier1(&cfg, Tier1Backend::Bwrap, false, false).unwrap();
        assert_eq!(code, 0, "live bwrap must allow cwd write, block outside write, and mask credentials.json");
        assert_eq!(fs::read_to_string(cwd.join("inside.txt")).unwrap().trim(), "ok");
        assert!(!outside.join("nope").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_isolation_prefix_mounts_tmpfs_over_runtime_and_binds_only_task_sandbox_and_auth() {
        let rt = PathBuf::from("/alex/runtime");
        let task_sb = rt.join("sandboxes/a1b2c3d4");
        let cwd = task_sb.join("work");
        let auth_dir = rt.join("auth/claude");

        let cfg = GuardConfig {
            cwd: cwd.clone(),
            no_net: false,
            ro_binds: vec![],
            rw_binds: vec![],
            env_overrides: vec![("TMPDIR".into(), task_sb.join("tmp").display().to_string())],
            clean_env: false,
            home_dir: Some(PathBuf::from("/alex")),
            alex_runtime_isolation: Some(AlexRuntimeIsolation {
                alex_runtime_dir: rt.clone(),
                task_sandbox_dir: task_sb.clone(),
                authorized_auth_dir: Some(auth_dir.clone()),
                hidden_homes: vec![],
                home_ro_allow: vec![],
            }),
            command: vec![],
        };

        // Works with empty command to produce reusable argv prefix.
        let prefix = build_sandbox_argv_prefix(&cfg, Tier1Backend::Bwrap).unwrap();
        assert_eq!(prefix[0], "bwrap");
        assert_eq!(prefix.last().map(String::as_str), Some("--"));
        let tmpfs_pos = prefix
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == "/alex/runtime")
            .expect("must overlay /alex/runtime with tmpfs");
        let sb_pos = prefix
            .windows(3)
            .position(|w| {
                w[0] == "--bind"
                    && w[1] == "/alex/runtime/sandboxes/a1b2c3d4"
                    && w[2] == "/alex/runtime/sandboxes/a1b2c3d4"
            })
            .expect("must bind back task sandbox dir");
        let auth_pos = prefix
            .windows(3)
            .position(|w| {
                w[0] == "--bind"
                    && w[1] == "/alex/runtime/auth/claude"
                    && w[2] == "/alex/runtime/auth/claude"
            })
            .expect("must bind back authorized auth dir");
        assert!(sb_pos > tmpfs_pos);
        assert!(auth_pos > tmpfs_pos);

        // Seatbelt prefix also denies runtime/ and re-allows only task sandbox + auth dir.
        let sb_prefix = build_sandbox_argv_prefix(&cfg, Tier1Backend::Seatbelt).unwrap();
        assert_eq!(sb_prefix[0], "/usr/bin/sandbox-exec");
        assert_eq!(sb_prefix[1], "-p");
        let profile = &sb_prefix[2];
        assert!(profile.contains(r#"(deny file-read* (subpath "/alex/runtime"))"#));
        assert!(profile.contains(r#"(subpath "/alex/runtime/sandboxes/a1b2c3d4")"#));
        assert!(profile.contains(r#"(subpath "/alex/runtime/auth/claude")"#));

        // Fail-closed: cannot expose all of runtime/auth or bind state.db / hc.sock.
        let mut bad_auth = cfg.clone();
        bad_auth.alex_runtime_isolation.as_mut().unwrap().authorized_auth_dir =
            Some(rt.join("auth"));
        assert!(build_sandbox_argv_prefix(&bad_auth, Tier1Backend::Bwrap).is_err());

        let mut bad_bind = cfg.clone();
        bad_bind.ro_binds.push(rt.join("state.db"));
        assert!(build_sandbox_argv_prefix(&bad_bind, Tier1Backend::Bwrap).is_err());

        let mut bad_sock = cfg.clone();
        bad_sock.rw_binds.push(rt.join("daemon/hc.sock"));
        assert!(build_sandbox_argv_prefix(&bad_sock, Tier1Backend::Bwrap).is_err());
    }

    #[test]
    fn live_bwrap_hides_state_db_hc_sock_and_unrelated_auth_homes() {
        if !bwrap_available("live_bwrap_hides_state_db_hc_sock_and_unrelated_auth_homes") {
            return;
        }

        let dir = std::env::temp_dir().join(format!("alex-sb-rt-iso-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rt = dir.join("runtime");
        let task_sb = rt.join("sandboxes/deadbeef");
        let work = task_sb.join("work");
        let tmp = task_sb.join("tmp");
        let other_sb = rt.join("sandboxes/11223344");
        let auth_ok = rt.join("auth/claude");
        let auth_other = rt.join("auth/codex");
        let daemon_dir = rt.join("daemon");
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&tmp).unwrap();
        fs::create_dir_all(&other_sb).unwrap();
        fs::create_dir_all(&auth_ok).unwrap();
        fs::create_dir_all(&auth_other).unwrap();
        fs::create_dir_all(&daemon_dir).unwrap();

        let state_db = rt.join("state.db");
        let hc_sock = daemon_dir.join("hc.sock");
        let other_sb_file = other_sb.join("secret.txt");
        let auth_ok_file = auth_ok.join("session.json");
        let auth_other_file = auth_other.join("oauth.json");
        fs::write(&state_db, "SQLITE_SECRET").unwrap();
        fs::write(&hc_sock, "HC_SOCKET_PLACEHOLDER").unwrap();
        fs::write(&other_sb_file, "OTHER_TASK_DATA").unwrap();
        fs::write(&auth_ok_file, r#"{"ok":true}"#).unwrap();
        fs::write(&auth_other_file, r#"{"codex_secret":"nope"}"#).unwrap();

        let script = format!(
            concat!(
                "test ! -e '{state_db}' && ",
                "test ! -e '{hc_sock}' && ",
                "test ! -e '{other_sb}' && ",
                "test ! -e '{auth_other}' && ",
                "test -f '{auth_ok}' && ",
                "echo isolated > '{work}/out.txt' && ",
                "echo tmpok > \"$TMPDIR/t.txt\""
            ),
            state_db = state_db.display(),
            hc_sock = hc_sock.display(),
            other_sb = other_sb_file.display(),
            auth_other = auth_other_file.display(),
            auth_ok = auth_ok_file.display(),
            work = work.display(),
        );

        let cfg = GuardConfig {
            cwd: work.clone(),
            no_net: true,
            ro_binds: vec![],
            rw_binds: vec![],
            env_overrides: vec![("TMPDIR".into(), tmp.display().to_string())],
            clean_env: false,
            home_dir: Some(dir.clone()),
            alex_runtime_isolation: Some(AlexRuntimeIsolation {
                alex_runtime_dir: rt.clone(),
                task_sandbox_dir: task_sb.clone(),
                authorized_auth_dir: Some(auth_ok.clone()),
                hidden_homes: vec![],
                home_ro_allow: vec![],
            }),
            command: vec!["sh".into(), "-c".into(), script],
        };
        let argv = build_sandbox_argv_prefix(&cfg, Tier1Backend::Bwrap).unwrap();
        let status = Command::new(&argv[0]).args(&argv[1..]).status().unwrap();
        assert!(
            status.success(),
            "bwrap must hide state.db, hc.sock, sibling sandbox, and unrelated OAuth home while allowing task sandbox + authorized auth"
        );
        assert_eq!(fs::read_to_string(work.join("out.txt")).unwrap().trim(), "isolated");
        assert_eq!(fs::read_to_string(tmp.join("t.txt")).unwrap().trim(), "tmpok");

        let _ = fs::remove_dir_all(&dir);
    }
}
