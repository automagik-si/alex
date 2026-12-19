//! Escape Velocity Track 2 — Unified Isolation (`shared | sandbox | arca`),
//! Orthogonal Workspace Targets (`identity | project | scratch`), Monotonic Isolation,
//! and Hardened `SandboxManager`.
//!
//! Security & lifecycle invariants:
//! - Isolation is **monotonic**: a child task can never weaken its parent's isolation floor
//!   (`Shared < Sandbox < Arca`).
//! - `SandboxManager` allocates short 8-hex sandbox directories under
//!   `$ALEX_DIR/runtime/sandboxes/<short_8hex>/` with an internal `tmp/` (`TMPDIR`) so Unix
//!   domain sockets stay under Linux's 108-byte `sun_path` limit.
//! - Git workspaces are provisioned with **`git clone --shared`** (NEVER `git worktree`), so
//!   compromised sandboxes cannot tamper with the host repo's `.git/hooks`, `refs/alex/good`,
//!   or working tree.
//! - Results are fetched back into `refs/alex/tasks/<sanitized_task_id>` with
//!   `-c core.hooksPath=/dev/null` so host or sandbox hooks never execute.
//! - Sandboxes are purged ONLY when the child process is dead AND zero active observer,
//!   inspector, or human-takeover leases remain in `state.db`, with a boot orphan sweep.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use alex_protocol::utc_ms;
use alex_sandbox::os_guard::{
    AlexRuntimeIsolation, GuardConfig, Tier1Backend, build_sandbox_argv_prefix,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::state_db::StateDb;

/// Maximum Linux `sockaddr_un.sun_path` length (108 bytes including NUL terminator).
pub const UNIX_SOCK_PATH_LIMIT: usize = 108;

/// Orthogonal isolation tier (`Shared < Sandbox < Arca`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationMode {
    Shared = 0,
    Sandbox = 1,
    Arca = 2,
}

impl IsolationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Sandbox => "sandbox",
            Self::Arca => "arca",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "shared" => Ok(Self::Shared),
            "sandbox" => Ok(Self::Sandbox),
            "arca" => Ok(Self::Arca),
            other => bail!("unknown isolation mode `{other}` (expected: shared, sandbox, arca)"),
        }
    }

    /// Returns `true` if a task at isolation `self` is permitted to spawn a child at `child`.
    pub const fn can_spawn_child(self, child: Self) -> bool {
        (child as u8) >= (self as u8)
    }
}

impl fmt::Display for IsolationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fail-closed monotonic isolation check: a child task can never weaken its parent's floor.
pub fn enforce_monotonic_isolation(
    parent: IsolationMode,
    requested: IsolationMode,
) -> Result<IsolationMode> {
    if !parent.can_spawn_child(requested) {
        bail!(
            "monotonic isolation violation: parent at `{parent}` cannot spawn weaker child at `{requested}`"
        );
    }
    Ok(requested)
}

/// Orthogonal workspace target describing *what* filesystem tree a task operates on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceTarget {
    /// `$ALEX_DIR/repo` (Alex's evolving self).
    Identity,
    /// An external project repository pinned optionally to `base_rev`.
    Project {
        path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_rev: Option<String>,
    },
    /// Ephemeral empty workspace.
    Scratch,
}

/// On-disk metadata persisted at `$ALEX_DIR/runtime/sandboxes/<short_8hex>/.sandbox-meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxMeta {
    pub task_id: String,
    pub short_id: String,
    pub workspace: WorkspaceTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_repo: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_rev: Option<String>,
    pub created_at_ms: i64,
}

/// Handle to a provisioned sandbox directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxHandle {
    pub task_id: String,
    pub short_id: String,
    pub sandbox_dir: PathBuf,
    pub work_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub source_repo: Option<PathBuf>,
    pub base_rev: Option<String>,
}

/// Result of fetching a sandbox's commits back to the host repo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxFetchResult {
    pub ref_name: String,
    pub head_rev: String,
}

/// Outcome of a lease-gated sandbox purge attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PurgeOutcome {
    Purged { short_id: String },
    Deferred { short_id: String, reason: String },
    AlreadyGone { short_id: String },
}

/// Report from `sweep_orphan_sandboxes_on_boot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanSweepReport {
    pub purged: Vec<String>,
    pub preserved: Vec<String>,
}

/// Options for wrapping a command inside Tier 1 OS guardrails for a provisioned sandbox.
#[derive(Debug, Clone)]
pub struct GuardedCommandOpts {
    pub authorized_executor_auth: Option<String>,
    pub no_net: bool,
    pub clean_env: bool,
    pub extra_env: Vec<(String, String)>,
    pub command: Vec<String>,
    pub backend: Tier1Backend,
}

impl Default for GuardedCommandOpts {
    fn default() -> Self {
        Self {
            authorized_executor_auth: None,
            no_net: false,
            clean_env: false,
            extra_env: Vec::new(),
            command: Vec::new(),
            backend: Tier1Backend::Auto,
        }
    }
}

/// Manages `$ALEX_DIR/runtime/sandboxes/<short_8hex>/` lifecycles, `git clone --shared`
/// provisioning, hook-disabled host fetch, OS guardrail command wrapping, and lease-safe purge.
#[derive(Clone, Debug)]
pub struct SandboxManager {
    alex_dir: PathBuf,
}

impl SandboxManager {
    pub fn new(alex_dir: &Path) -> Result<Self> {
        fs::create_dir_all(alex_dir.join("runtime/sandboxes"))?;
        fs::create_dir_all(alex_dir.join("runtime/trash"))?;
        Ok(Self {
            alex_dir: alex_dir.to_path_buf(),
        })
    }

    pub fn alex_dir(&self) -> &Path {
        &self.alex_dir
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.alex_dir.join("runtime")
    }

    pub fn sandboxes_dir(&self) -> PathBuf {
        self.runtime_dir().join("sandboxes")
    }

    pub fn trash_dir(&self) -> PathBuf {
        self.runtime_dir().join("trash")
    }

    /// Allocate a short 8-hex sandbox under `$ALEX_DIR/runtime/sandboxes/<short_8hex>/` and
    /// populate `work/` according to `workspace` (`git clone --shared` for git repos, empty dir
    /// for `Scratch`).
    pub fn provision(
        &self,
        task_id: &str,
        workspace: &WorkspaceTarget,
    ) -> Result<SandboxHandle> {
        let short_id = self.allocate_short_id(task_id)?;
        let sandbox_dir = self.sandboxes_dir().join(&short_id);
        let work_dir = sandbox_dir.join("work");
        let tmp_dir = sandbox_dir.join("tmp");

        fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("failed to create sandbox tmp dir {}", tmp_dir.display()))?;

        let (source_repo, base_rev) = match workspace {
            WorkspaceTarget::Identity => {
                let src = self.alex_dir.join("repo");
                let rev = clone_shared_repo(&src, &work_dir, None)?;
                (Some(src), Some(rev))
            }
            WorkspaceTarget::Project { path, base_rev } => {
                let rev = clone_shared_repo(path, &work_dir, base_rev.as_deref())?;
                (Some(path.clone()), Some(rev))
            }
            WorkspaceTarget::Scratch => {
                fs::create_dir_all(&work_dir)?;
                (None, None)
            }
        };

        let meta = SandboxMeta {
            task_id: task_id.to_string(),
            short_id: short_id.clone(),
            workspace: workspace.clone(),
            source_repo: source_repo.clone(),
            base_rev: base_rev.clone(),
            created_at_ms: utc_ms() as i64,
        };
        let meta_path = sandbox_dir.join(".sandbox-meta.json");
        fs::write(&meta_path, serde_json::to_vec_pretty(&meta)?)
            .with_context(|| format!("failed to write {}", meta_path.display()))?;

        Ok(SandboxHandle {
            task_id: task_id.to_string(),
            short_id,
            sandbox_dir,
            work_dir,
            tmp_dir,
            source_repo,
            base_rev,
        })
    }

    /// Fetch the sandbox's `HEAD` commit back into the host repo at
    /// `refs/alex/tasks/<sanitized_task_id>` with `-c core.hooksPath=/dev/null` so no hooks ever run.
    pub fn fetch_result_to_host(
        &self,
        sandbox: &SandboxHandle,
        source_repo: &Path,
    ) -> Result<SandboxFetchResult> {
        let safe_ref_component = sanitize_git_ref_component(&sandbox.task_id)?;
        let ref_name = format!("refs/alex/tasks/{safe_ref_component}");
        let refspec = format!("HEAD:{ref_name}");

        let output = Command::new("git")
            .arg("-C")
            .arg(source_repo)
            .args(["-c", "core.hooksPath=/dev/null", "fetch", "--no-tags", "--force"])
            .arg(&sandbox.work_dir)
            .arg(&refspec)
            .output()
            .with_context(|| {
                format!(
                    "failed to invoke git fetch from {} into {}",
                    sandbox.work_dir.display(),
                    source_repo.display()
                )
            })?;
        if !output.status.success() {
            bail!(
                "git fetch into `{ref_name}` failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }

        let rev_out = Command::new("git")
            .arg("-C")
            .arg(source_repo)
            .args(["-c", "core.hooksPath=/dev/null", "rev-parse", &ref_name])
            .output()
            .context("failed to rev-parse fetched task ref")?;
        if !rev_out.status.success() {
            bail!(
                "git rev-parse `{ref_name}` failed: {}",
                String::from_utf8_lossy(&rev_out.stderr).trim()
            );
        }
        let head_rev = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();
        Ok(SandboxFetchResult { ref_name, head_rev })
    }

    /// Build the Tier 1 OS guardrail argv prefix (`bwrap` on Linux, `sandbox-exec` on macOS)
    /// isolating `$ALEX_DIR/runtime` behind a fresh `tmpfs`, binding back ONLY this task's
    /// `sandboxes/<short_8hex>` directory and (optionally) one single authorized executor auth dir,
    /// and pointing `TMPDIR` inside `sandboxes/<short_8hex>/tmp`.
    pub fn build_guarded_command(
        &self,
        sandbox: &SandboxHandle,
        opts: GuardedCommandOpts,
    ) -> Result<Vec<String>> {
        let authorized_auth_dir = match opts.authorized_executor_auth.as_deref() {
            Some(name) => {
                validate_auth_dir_name(name)?;
                let dir = self.runtime_dir().join("auth").join(name);
                fs::create_dir_all(&dir)?;
                Some(dir)
            }
            None => None,
        };

        let mut env_overrides = vec![("TMPDIR".to_string(), sandbox.tmp_dir.display().to_string())];
        env_overrides.extend(opts.extra_env);

        let cfg = GuardConfig {
            cwd: sandbox.work_dir.clone(),
            no_net: opts.no_net,
            ro_binds: vec![],
            rw_binds: vec![],
            env_overrides,
            clean_env: opts.clean_env,
            home_dir: Some(self.alex_dir.clone()),
            alex_runtime_isolation: Some(AlexRuntimeIsolation {
                alex_runtime_dir: self.runtime_dir(),
                task_sandbox_dir: sandbox.sandbox_dir.clone(),
                authorized_auth_dir,
            }),
            command: opts.command,
        };
        build_sandbox_argv_prefix(&cfg, opts.backend)
    }

    /// Lease-gated purge: deletes `$ALEX_DIR/runtime/sandboxes/<short_id>` ONLY when the child
    /// process is dead (`!process_alive`) AND zero active leases remain in `state.db` for `task_id`.
    pub fn try_purge_sandbox(
        &self,
        db: &StateDb,
        task_id: &str,
        short_id: &str,
        process_alive: bool,
    ) -> Result<PurgeOutcome> {
        validate_short_id(short_id)?;
        let sb_dir = self.sandboxes_dir().join(short_id);
        if !sb_dir.exists() {
            return Ok(PurgeOutcome::AlreadyGone {
                short_id: short_id.to_string(),
            });
        }
        if process_alive {
            return Ok(PurgeOutcome::Deferred {
                short_id: short_id.to_string(),
                reason: "process is still alive".to_string(),
            });
        }

        let active_leases = db.list_task_leases(task_id)?;
        if !active_leases.is_empty() {
            let kinds: Vec<String> = active_leases
                .iter()
                .map(|l| format!("{}:{}", l.lease_kind, l.holder))
                .collect();
            return Ok(PurgeOutcome::Deferred {
                short_id: short_id.to_string(),
                reason: format!("active task leases remain ({})", kinds.join(", ")),
            });
        }

        self.atomic_delete_sandbox_dir(short_id)?;
        Ok(PurgeOutcome::Purged {
            short_id: short_id.to_string(),
        })
    }

    /// Boot orphan sweep: removes sandboxes whose task is missing or already `terminal` with
    /// zero active leases, while preserving sandboxes belonging to live or leased tasks.
    pub fn sweep_orphan_sandboxes_on_boot(&self, db: &StateDb) -> Result<OrphanSweepReport> {
        let root = self.sandboxes_dir();
        fs::create_dir_all(&root)?;
        let mut purged = Vec::new();
        let mut preserved = Vec::new();

        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let short_id = entry.file_name().to_string_lossy().to_string();
            let meta_path = path.join(".sandbox-meta.json");
            let meta: Option<SandboxMeta> = fs::read(&meta_path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok());

            let should_preserve = match meta {
                None => false,
                Some(m) => {
                    let task = db.get_task(&m.task_id)?;
                    let leases = db.count_task_leases(&m.task_id)?;
                    let non_terminal = task.as_ref().is_some_and(|t| t.state != "terminal");
                    non_terminal || leases > 0
                }
            };

            if should_preserve {
                preserved.push(short_id);
            } else {
                self.atomic_delete_sandbox_dir(&short_id)?;
                purged.push(short_id);
            }
        }

        Ok(OrphanSweepReport { purged, preserved })
    }

    fn allocate_short_id(&self, task_id: &str) -> Result<String> {
        let base_dir = self.sandboxes_dir();
        for attempt in 0u32..16 {
            let mut hasher = Sha256::new();
            hasher.update(task_id.as_bytes());
            hasher.update(b":");
            hasher.update(attempt.to_le_bytes());
            if attempt > 0 {
                hasher.update(Uuid::new_v4().as_bytes());
            }
            let digest = hasher.finalize();
            let candidate = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                digest[0], digest[1], digest[2], digest[3]
            );
            if !base_dir.join(&candidate).exists() {
                return Ok(candidate);
            }
        }
        bail!("failed to allocate unique 8-hex sandbox short_id for task `{task_id}`");
    }

    fn atomic_delete_sandbox_dir(&self, short_id: &str) -> Result<()> {
        let sb_dir = self.sandboxes_dir().join(short_id);
        if !sb_dir.exists() {
            return Ok(());
        }
        let trash_target = self
            .trash_dir()
            .join(format!(".sandbox-{short_id}-{}", &Uuid::new_v4().simple().to_string()[..6]));
        fs::rename(&sb_dir, &trash_target).with_context(|| {
            format!(
                "failed to stage sandbox {} into trash {}",
                sb_dir.display(),
                trash_target.display()
            )
        })?;
        fs::remove_dir_all(&trash_target).with_context(|| {
            format!("failed to remove sandbox trash dir {}", trash_target.display())
        })?;
        Ok(())
    }
}

fn clone_shared_repo(
    source_repo: &Path,
    dest_work_dir: &Path,
    base_rev: Option<&str>,
) -> Result<String> {
    if !source_repo.exists() {
        bail!("source repository does not exist: {}", source_repo.display());
    }
    let clone_out = Command::new("git")
        .args(["-c", "core.hooksPath=/dev/null", "clone", "--shared", "--no-checkout"])
        .arg(source_repo)
        .arg(dest_work_dir)
        .output()
        .with_context(|| {
            format!(
                "failed to run `git clone --shared` from {} to {}",
                source_repo.display(),
                dest_work_dir.display()
            )
        })?;
    if !clone_out.status.success() {
        bail!(
            "git clone --shared failed: {}",
            String::from_utf8_lossy(&clone_out.stderr).trim()
        );
    }

    // Lock core.hooksPath=/dev/null inside the cloned sandbox repo as defense in depth.
    let _ = Command::new("git")
        .arg("-C")
        .arg(dest_work_dir)
        .args(["config", "core.hooksPath", "/dev/null"])
        .status();

    let target_rev = base_rev.unwrap_or("HEAD");
    let checkout_out = Command::new("git")
        .arg("-C")
        .arg(dest_work_dir)
        .args(["-c", "core.hooksPath=/dev/null", "checkout", "--detach", target_rev])
        .output()
        .with_context(|| format!("failed to checkout `{target_rev}` in sandbox clone"))?;
    if !checkout_out.status.success() {
        bail!(
            "git checkout --detach `{target_rev}` failed: {}",
            String::from_utf8_lossy(&checkout_out.stderr).trim()
        );
    }

    let rev_out = Command::new("git")
        .arg("-C")
        .arg(dest_work_dir)
        .args(["-c", "core.hooksPath=/dev/null", "rev-parse", "HEAD"])
        .output()
        .context("failed to resolve sandbox HEAD rev")?;
    if !rev_out.status.success() {
        bail!(
            "git rev-parse HEAD failed in sandbox: {}",
            String::from_utf8_lossy(&rev_out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&rev_out.stdout).trim().to_string())
}

fn sanitize_git_ref_component(task_id: &str) -> Result<String> {
    let cleaned: String = task_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        bail!("task_id `{task_id}` produced empty git ref component");
    }
    Ok(cleaned)
}

fn validate_short_id(short_id: &str) -> Result<()> {
    if short_id.len() != 8 || !short_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        bail!("invalid sandbox short_id `{short_id}` (expected 8 lowercase hex chars)");
    }
    Ok(())
}

fn validate_auth_dir_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        bail!("invalid executor auth directory name `{name}`");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_db::TaskRow;

    fn temp_alex_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "alex-sb-{label}-{}",
            &Uuid::new_v4().simple().to_string()[..6]
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn init_fixture_git_repo(repo_dir: &Path) -> String {
        fs::create_dir_all(repo_dir).unwrap();
        let run = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(repo_dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run(&["init", "-q"]);
        run(&["config", "user.email", "test@alex.local"]);
        run(&["config", "user.name", "Alex Test"]);
        fs::write(repo_dir.join("hello.txt"), "v1\n").unwrap();
        run(&["add", "hello.txt"]);
        run(&["commit", "-q", "-m", "initial commit"]);
        run(&["rev-parse", "HEAD"])
    }

    #[test]
    fn monotonic_isolation_forbids_child_weakening_parent_floor() {
        assert_eq!(
            enforce_monotonic_isolation(IsolationMode::Shared, IsolationMode::Shared).unwrap(),
            IsolationMode::Shared
        );
        assert_eq!(
            enforce_monotonic_isolation(IsolationMode::Shared, IsolationMode::Sandbox).unwrap(),
            IsolationMode::Sandbox
        );
        assert_eq!(
            enforce_monotonic_isolation(IsolationMode::Sandbox, IsolationMode::Arca).unwrap(),
            IsolationMode::Arca
        );
        assert!(enforce_monotonic_isolation(IsolationMode::Sandbox, IsolationMode::Shared).is_err());
        assert!(enforce_monotonic_isolation(IsolationMode::Arca, IsolationMode::Sandbox).is_err());
        assert!(enforce_monotonic_isolation(IsolationMode::Arca, IsolationMode::Shared).is_err());
    }

    #[test]
    fn git_clone_shared_isolation_hook_disabled_fetch_and_short_tmpdir() {
        let dir = temp_alex_dir("git");
        let source_repo = dir.join("repo");
        let base_rev = init_fixture_git_repo(&source_repo);

        // Plant an executable hook in host repo `.git/hooks/reference-transaction` that creates
        // a marker file if executed — proves `-c core.hooksPath=/dev/null` blocks it!
        let hook_marker = dir.join("HOOK_RAN");
        let hook_path = source_repo.join(".git/hooks/reference-transaction");
        fs::write(
            &hook_path,
            format!("#!/bin/sh\necho PWNED > '{}'\n", hook_marker.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mgr = SandboxManager::new(&dir).unwrap();
        let sb = mgr
            .provision("task-bakeoff-1", &WorkspaceTarget::Identity)
            .unwrap();

        assert_eq!(sb.short_id.len(), 8);
        assert_eq!(sb.base_rev.as_deref(), Some(base_rev.as_str()));
        // Verify TMPDIR socket path stays under 108 bytes.
        assert!(
            sb.tmp_dir.join("hc.sock").as_os_str().len() < UNIX_SOCK_PATH_LIMIT,
            "sandbox TMPDIR socket path must stay under {UNIX_SOCK_PATH_LIMIT} bytes: {}",
            sb.tmp_dir.join("hc.sock").display()
        );
        // Verify this is an independent `git clone --shared` (directory `.git`, NOT `.git` worktree file!).
        assert!(
            sb.work_dir.join(".git").is_dir(),
            "must use `git clone --shared` (independent .git dir), NOT `git worktree`"
        );
        assert!(
            sb.work_dir.join(".git/objects/info/alternates").is_file(),
            "git clone --shared must link immutable object store via alternates"
        );

        // Make a commit inside the sandbox work_dir.
        fs::write(sb.work_dir.join("hello.txt"), "v2 from sandbox\n").unwrap();
        let git_sb = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&sb.work_dir)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        };
        git_sb(&["config", "user.email", "sb@alex.local"]);
        git_sb(&["config", "user.name", "Sandbox"]);
        git_sb(&["add", "hello.txt"]);
        git_sb(&["commit", "-q", "-m", "sandbox edit"]);

        // Host working tree is untouched.
        assert_eq!(fs::read_to_string(source_repo.join("hello.txt")).unwrap(), "v1\n");

        // Fetch result back into refs/alex/tasks/task-bakeoff-1 with hooks disabled.
        let fetched = mgr.fetch_result_to_host(&sb, &source_repo).unwrap();
        assert_eq!(fetched.ref_name, "refs/alex/tasks/task-bakeoff-1");
        assert_ne!(fetched.head_rev, base_rev);
        assert!(
            !hook_marker.exists(),
            "host git hooks MUST NOT execute during fetch (-c core.hooksPath=/dev/null)"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lease_gated_purge_and_boot_orphan_sweep() {
        let dir = temp_alex_dir("purge");
        let (db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let mgr = SandboxManager::new(&dir).unwrap();

        let make_task = |id: &str, state: &str| TaskRow {
            id: id.into(),
            parent_task_id: None,
            root_task_id: Some(id.into()),
            idempotency_key: None,
            executor: "claude".into(),
            executor_kind: "pty".into(),
            isolation: "sandbox".into(),
            workspace_json: r#"{"kind":"scratch"}"#.into(),
            state: state.into(),
            exit_reason: None,
            stage: None,
            meta_json: "{}".into(),
            ttl_ms: None,
            deadline_ms: None,
            terminal_id: None,
            base_rev: None,
            head_rev: None,
            human_intervened: false,
            receipt_json: None,
            created_at_ms: utc_ms() as i64,
            updated_at_ms: utc_ms() as i64,
        };

        db.insert_task(&make_task("task-live", "terminal")).unwrap();
        let sb = mgr
            .provision("task-live", &WorkspaceTarget::Scratch)
            .unwrap();

        // 1. Defers while process is still alive.
        let res = mgr
            .try_purge_sandbox(&db, "task-live", &sb.short_id, true)
            .unwrap();
        assert!(matches!(res, PurgeOutcome::Deferred { .. }));
        assert!(sb.sandbox_dir.exists());

        // 2. Defers while an observer/takeover lease is held even after process dies.
        db.acquire_task_lease("task-live", "human_takeover", "operator-1")
            .unwrap();
        let res = mgr
            .try_purge_sandbox(&db, "task-live", &sb.short_id, false)
            .unwrap();
        assert!(matches!(res, PurgeOutcome::Deferred { .. }));
        assert!(sb.sandbox_dir.exists());

        // 3. Purges cleanly once process is dead AND lease is released!
        db.release_task_lease("task-live", "human_takeover", "operator-1")
            .unwrap();
        let res = mgr
            .try_purge_sandbox(&db, "task-live", &sb.short_id, false)
            .unwrap();
        assert!(matches!(res, PurgeOutcome::Purged { .. }));
        assert!(!sb.sandbox_dir.exists());

        // 4. Boot orphan sweep purges dead/missing tasks while preserving live/leased tasks.
        db.insert_task(&make_task("task-running", "running")).unwrap();
        db.insert_task(&make_task("task-done", "terminal")).unwrap();
        let sb_running = mgr
            .provision("task-running", &WorkspaceTarget::Scratch)
            .unwrap();
        let sb_done = mgr
            .provision("task-done", &WorkspaceTarget::Scratch)
            .unwrap();
        let sb_orphan = mgr
            .provision("task-missing-from-db", &WorkspaceTarget::Scratch)
            .unwrap();

        let sweep = mgr.sweep_orphan_sandboxes_on_boot(&db).unwrap();
        assert!(sweep.preserved.contains(&sb_running.short_id));
        assert!(sweep.purged.contains(&sb_done.short_id));
        assert!(sweep.purged.contains(&sb_orphan.short_id));
        assert!(sb_running.sandbox_dir.exists());
        assert!(!sb_done.sandbox_dir.exists());
        assert!(!sb_orphan.sandbox_dir.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guarded_command_wraps_sandbox_with_runtime_tmpfs_and_hides_state_db_and_hc_sock() {
        let dir = temp_alex_dir("guard");
        let (_db, _auth) = StateDb::open_at_alex_dir(&dir).unwrap();
        let mgr = SandboxManager::new(&dir).unwrap();
        let sb = mgr
            .provision("task-guarded", &WorkspaceTarget::Scratch)
            .unwrap();

        // Create daemon/hc.sock & sibling auth/codex to prove isolation.
        let daemon_dir = dir.join("runtime/daemon");
        fs::create_dir_all(&daemon_dir).unwrap();
        let hc_sock = daemon_dir.join("hc.sock");
        fs::write(&hc_sock, "HC_SOCK").unwrap();
        let other_auth = dir.join("runtime/auth/codex");
        fs::create_dir_all(&other_auth).unwrap();
        fs::write(other_auth.join("token.json"), "CODEX_SECRET").unwrap();

        let argv = mgr
            .build_guarded_command(
                &sb,
                GuardedCommandOpts {
                    authorized_executor_auth: Some("claude".into()),
                    no_net: true,
                    clean_env: false,
                    extra_env: vec![],
                    command: vec![
                        "sh".into(),
                        "-c".into(),
                        format!(
                            "test ! -e '{}' && test ! -e '{}' && test ! -e '{}' && test -d '{}' && echo ok > ok.txt",
                            dir.join("runtime/state.db").display(),
                            hc_sock.display(),
                            other_auth.join("token.json").display(),
                            dir.join("runtime/auth/claude").display(),
                        ),
                    ],
                    backend: Tier1Backend::Bwrap,
                },
            )
            .unwrap();

        assert_eq!(argv[0], "bwrap");
        assert!(argv.windows(2).any(|w| {
            w[0] == "--tmpfs" && w[1] == dir.join("runtime").display().to_string()
        }));

        // Run live when Linux bwrap user namespaces are available.
        if cfg!(target_os = "linux")
            && Command::new("bwrap")
                .args(["--ro-bind", "/", "/", "--", "true"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        {
            let status = Command::new(&argv[0]).args(&argv[1..]).status().unwrap();
            assert!(status.success(), "sandboxed process must not see state.db, hc.sock, or sibling auth");
            assert_eq!(fs::read_to_string(sb.work_dir.join("ok.txt")).unwrap().trim(), "ok");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
