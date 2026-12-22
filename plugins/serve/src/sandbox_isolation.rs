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
//!   or working tree. `refs/alex/keep/<short_8hex>-<uuid>` protects the borrowed objects from GC.
//! - Everything a sandbox can write is hostile. The host NEVER runs git with a sandbox gitdir:
//!   results are imported by copying raw objects into a host-owned staging repository, checking
//!   them there, and fetching a bundle into `refs/alex/tasks/<encoded_task_id>`.
//! - Lifecycle metadata lives in `$ALEX_DIR/runtime/sandbox-meta/`, outside sandbox reach.
//! - The real home and `$ALEX_DIR` are hidden inside guarded commands, apart from toolchains
//!   and the borrowed git objects.
//! - Sandboxes are purged ONLY when the child process is dead AND zero active observer,
//!   inspector, or human-takeover leases remain in `state.db`, with a boot orphan sweep.

use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use alex_protocol::utc_ms;
use alex_sandbox::os_guard::{
    AlexRuntimeIsolation, GuardConfig, Tier1Backend, build_sandbox_argv_prefix,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::identity_repo::ensure_dir_nofollow;
use crate::state_db::StateDb;
use crate::supervision::read_confined_regular_file;

/// Maximum Linux `sockaddr_un.sun_path` length (108 bytes including NUL terminator).
pub const UNIX_SOCK_PATH_LIMIT: usize = 108;

/// Each pack costs one `index-pack` process; git's own auto-gc keeps far fewer.
const MAX_SANDBOX_PACKS: usize = 1024;

const KEEP_REF_PREFIX: &str = "refs/alex/keep/";

/// Longest encoded task id used verbatim in a ref; longer ids are hashed.
const MAX_REF_COMPONENT: usize = 128;

/// Toolchain directories under the home re-exposed read-only. None is a credential store.
const HOME_TOOLCHAIN_DIRS: [&str; 6] = [
    ".cargo/bin",
    ".cargo/registry",
    ".rustup",
    ".bun/bin",
    ".nvm",
    ".local/share/claude/versions",
];

/// Variables that lead to the user's desktop session or key agents. Emptied, which their clients
/// read as "not set".
const SESSION_IPC_VARS: [&str; 6] = [
    "SSH_AUTH_SOCK",
    "GPG_AGENT_INFO",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
];

/// Ceilings on what one result import may copy out of a sandbox and spend checking it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLimits {
    pub max_bytes: u64,
    pub max_objects: u64,
    /// Memory of each git process that reads sandbox objects (enforced on Linux only).
    pub max_memory: u64,
    /// CPU seconds of each such process, and the deadline for starting the last one.
    pub max_seconds: u64,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            // `git repack -a` inside a sandbox rewrites borrowed history, so allow a large repo.
            max_bytes: 4 << 30,
            max_objects: 2_000_000,
            max_memory: 4 << 30,
            max_seconds: 900,
        }
    }
}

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

/// Host-only metadata persisted at `$ALEX_DIR/runtime/sandbox-meta/<short_8hex>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxMeta {
    pub task_id: String,
    pub short_id: String,
    pub workspace: WorkspaceTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_repo: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_rev: Option<String>,
    /// Ref in `source_repo` that protects the borrowed objects from GC. Its name is unique, since
    /// other `$ALEX_DIR`s may pick the same `short_id` for the same source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_ref: Option<String>,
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
    /// Required on Linux to cut off abstract Unix sockets (X11's `@/tmp/.X11-unix/X0`, for one):
    /// they belong to the network namespace, so no mount can hide them.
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
    home_dirs: Vec<PathBuf>,
    import_limits: ImportLimits,
}

impl SandboxManager {
    pub fn new(alex_dir: &Path) -> Result<Self> {
        fs::create_dir_all(alex_dir.join("runtime/sandboxes"))?;
        fs::create_dir_all(alex_dir.join("runtime/trash"))?;
        Ok(Self {
            alex_dir: alex_dir.to_path_buf(),
            home_dirs: default_home_dirs(),
            import_limits: ImportLimits::default(),
        })
    }

    /// Replace the real home hidden from guarded commands (default: `$HOME` and the account's
    /// home directory).
    pub fn with_home_dir(mut self, home: Option<PathBuf>) -> Self {
        self.home_dirs = home.into_iter().collect();
        self
    }

    pub fn with_import_limits(mut self, limits: ImportLimits) -> Self {
        self.import_limits = limits;
        self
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
        let (source_repo, requested_rev) = match workspace {
            WorkspaceTarget::Identity => (Some(self.alex_dir.join("repo")), None),
            WorkspaceTarget::Project { path, base_rev } => (Some(path.clone()), base_rev.as_deref()),
            WorkspaceTarget::Scratch => (None, None),
        };
        // Resolve before creating anything, so a bad request leaves nothing behind.
        let pinned = source_repo
            .as_deref()
            .map(|src| resolve_base(src, requested_rev))
            .transpose()?;

        let short_id = self.allocate_sandbox(task_id)?;
        let keep_ref = format!("{KEEP_REF_PREFIX}{short_id}-{}", Uuid::new_v4().simple());
        let sandbox_dir = self.sandboxes_dir().join(&short_id);
        let work_dir = sandbox_dir.join("work");
        let tmp_dir = sandbox_dir.join("tmp");
        let base_rev = pinned.as_ref().map(|(_, base)| base.clone());

        let meta = SandboxMeta {
            task_id: task_id.to_string(),
            short_id: short_id.clone(),
            workspace: workspace.clone(),
            source_repo: pinned.as_ref().map(|(src, _)| src.clone()),
            base_rev: base_rev.clone(),
            keep_ref: pinned.is_some().then(|| keep_ref.clone()),
            created_at_ms: utc_ms() as i64,
        };
        let populate = || -> Result<()> {
            fs::create_dir_all(&tmp_dir).with_context(|| {
                format!("failed to create sandbox tmp dir {}", tmp_dir.display())
            })?;
            // Recorded before the keep ref exists, so the boot sweep can clean up after a crash.
            self.write_meta(&meta)?;
            match &pinned {
                Some((src, base)) => {
                    let zero = "0".repeat(base.len());
                    run_git(host_git(Some(src)).args([
                        "update-ref",
                        "--no-deref",
                        &keep_ref,
                        base,
                        &zero,
                    ]))?;
                    clone_shared_repo(src, &work_dir, base)
                }
                None => Ok(fs::create_dir_all(&work_dir)?),
            }
        };
        if let Err(err) = populate() {
            let _ = self.atomic_delete_sandbox_dir(&short_id);
            let _ = self.release_record(&short_id);
            return Err(err);
        }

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

    /// Import the sandbox's `HEAD` commit into the host repo at
    /// `refs/alex/tasks/<encoded_task_id>` without ever running git against the sandbox gitdir.
    /// The head must descend from the provisioned base, and an existing task ref only ever
    /// fast-forwards.
    pub fn fetch_result_to_host(
        &self,
        sandbox: &SandboxHandle,
        source_repo: &Path,
    ) -> Result<SandboxFetchResult> {
        validate_short_id(&sandbox.short_id)?;
        let meta = self.read_meta(&sandbox.short_id)?.with_context(|| {
            format!("no host metadata for sandbox `{}`", sandbox.short_id)
        })?;
        if meta.task_id != sandbox.task_id {
            bail!("sandbox `{}` does not belong to task `{}`", sandbox.short_id, sandbox.task_id);
        }
        let (Some(origin), Some(base)) = (meta.source_repo, meta.base_rev) else {
            bail!("sandbox `{}` has no source repository to import into", sandbox.short_id);
        };
        if fs::canonicalize(source_repo).ok().as_ref() != Some(&origin) {
            bail!(
                "sandbox `{}` was provisioned from {}, not {}",
                sandbox.short_id,
                origin.display(),
                source_repo.display()
            );
        }
        let ref_name = format!("refs/alex/tasks/{}", encode_task_ref_component(&meta.task_id)?);
        let source_objects = object_dirs(source_repo)?.swap_remove(0);
        let bounded = BoundedGit::new(self.import_limits);

        let staging = Staging::create(&self.runtime_dir().join("imports"))?;
        let repo = staging.0.join("repo.git");
        let format = if base.len() == 64 { "sha256" } else { "sha1" };
        run_git(
            host_git(None)
                .args(["init", "--quiet", "--bare", "--template="])
                .arg(format!("--object-format={format}"))
                .arg("--")
                .arg(&repo),
        )?;
        write_alternates(&repo.join("objects"), &source_objects)?;
        if let Some(common) = source_objects.parent() {
            let shallow = common.join("shallow");
            if shallow.is_file() {
                fs::copy(shallow, repo.join("shallow"))?;
            }
        }

        let sandbox_dir = self.sandboxes_dir().join(&sandbox.short_id);
        let packs = copy_sandbox_objects(
            &sandbox_dir,
            &repo.join("objects"),
            &source_objects,
            self.import_limits,
            base.len(),
        )?;
        // Not `--strict` here: packs may reference each other, and history repacked from the
        // source may predate today's fsck rules. The imported set is checked strictly below.
        for pack in &packs {
            run_git(bounded.git(&repo)?.arg("index-pack").arg(pack))
                .context("sandbox packfile is invalid")?;
        }

        let head = read_sandbox_head(&sandbox_dir, base.len())?;
        require_descendant(&bounded, &repo, &base, &head)?;

        // Keeps the imported objects reachable until the task ref holds them.
        let mut imported: Option<TempRef> = None;
        if head != base {
            run_git(host_git(Some(&repo)).args(["update-ref", "refs/alex/head", &head]))?;
            fsck_range(&bounded, &staging.0, &repo, &base, &head)?;
            let bundle = staging.0.join("result.bundle");
            run_git(
                bounded
                    .git(&repo)?
                    .args(["bundle", "create", "--quiet"])
                    .arg(&bundle)
                    .arg("refs/alex/head")
                    .arg(format!("^{base}")),
            )?;
            let temp = imported.insert(TempRef {
                repo: source_repo,
                name: format!("refs/alex/imports/{}", Uuid::new_v4().simple()),
            });
            run_git(
                bounded
                    .git(source_repo)?
                    .args(["-c", "fetch.fsckObjects=true", "-c", "transfer.fsckObjects=true"])
                    .args(["fetch", "--quiet", "--no-tags", "--no-write-fetch-head"])
                    .args(["--no-recurse-submodules", "--"])
                    .arg(&bundle)
                    .arg(format!("refs/alex/head:{}", temp.name)),
            )
            .with_context(|| format!("git fetch for `{ref_name}` failed"))?;
            if resolve_ref(source_repo, &temp.name)?.as_deref() != Some(head.as_str()) {
                bail!("imported ref does not match sandbox HEAD {head}");
            }
            // Again against trusted objects only: staging also held sandbox-supplied ones.
            require_descendant(&bounded, source_repo, &base, &head)?;
        }

        advance_task_ref(source_repo, &ref_name, &head)?;
        drop(imported);
        Ok(SandboxFetchResult { ref_name, head_rev: head })
    }

    /// Build the Tier 1 OS guardrail argv prefix (`bwrap` on Linux, `sandbox-exec` on macOS)
    /// hiding the real home and `$ALEX_DIR` behind fresh `tmpfs` mounts, binding back ONLY
    /// toolchains, borrowed git objects, this task's `sandboxes/<short_8hex>` directory and
    /// (optionally) one single authorized executor auth dir, and pointing `TMPDIR` inside
    /// `sandboxes/<short_8hex>/tmp`.
    pub fn build_guarded_command(
        &self,
        sandbox: &SandboxHandle,
        opts: GuardedCommandOpts,
    ) -> Result<Vec<String>> {
        validate_short_id(&sandbox.short_id)?;
        // Resolved paths: a symlink living inside a hidden home would vanish with it.
        let alex_dir = fs::canonicalize(&self.alex_dir)?;
        let runtime = alex_dir.join("runtime");
        let sandbox_dir = runtime.join("sandboxes").join(&sandbox.short_id);
        let work_dir = sandbox_dir.join("work");
        let tmp_dir = sandbox_dir.join("tmp");
        for dir in [&sandbox_dir, &work_dir, &tmp_dir] {
            if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
                bail!("sandbox path {} is not a real directory", dir.display());
            }
        }

        let authorized_auth_dir = match opts.authorized_executor_auth.as_deref() {
            Some(name) => {
                validate_auth_dir_name(name)?;
                let dir = runtime.join("auth").join(name);
                fs::create_dir_all(&dir)?;
                Some(dir)
            }
            None => None,
        };

        let homes: Vec<PathBuf> = self
            .home_dirs
            .iter()
            .filter(|h| h.is_absolute())
            .filter_map(|h| fs::canonicalize(h).ok())
            .collect();
        let mut hidden_homes = homes.clone();
        hidden_homes.push(alex_dir.clone());
        // The session bus runs commands outside the sandbox on request (`systemd-run --user`),
        // and the ssh and gpg agents use keys that are hidden here.
        hidden_homes.push(PathBuf::from("/run/user"));
        let mut home_ro_allow: Vec<PathBuf> = homes
            .iter()
            .flat_map(|home| home_toolchain_paths(home, &hidden_homes))
            .collect();
        if let Some(source) = &sandbox.source_repo {
            home_ro_allow.extend(object_dirs(source)?);
        }

        let mut env_overrides = vec![("TMPDIR".to_string(), tmp_dir.display().to_string())];
        env_overrides.extend(SESSION_IPC_VARS.map(|key| (key.to_string(), String::new())));
        if opts.backend.resolve_for_host() == Tier1Backend::Seatbelt {
            // A denied `~/.gitconfig` fails with EPERM, which git treats as fatal.
            env_overrides.push(("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string()));
        }
        env_overrides.extend(opts.extra_env);

        let cfg = GuardConfig {
            cwd: work_dir,
            no_net: opts.no_net,
            ro_binds: vec![],
            rw_binds: vec![],
            env_overrides,
            clean_env: opts.clean_env,
            home_dir: Some(alex_dir),
            alex_runtime_isolation: Some(AlexRuntimeIsolation {
                alex_runtime_dir: runtime,
                task_sandbox_dir: sandbox_dir,
                authorized_auth_dir,
                hidden_homes,
                home_ro_allow,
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
        let meta = self.read_meta(short_id)?;
        if meta.is_some_and(|m| m.task_id != task_id) {
            bail!("sandbox `{short_id}` does not belong to task `{task_id}`");
        }
        if fs::symlink_metadata(&sb_dir).is_err() {
            if !process_alive {
                let _ = self.release_record(short_id);
            }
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
        // Best effort: on failure the record stays and the boot sweep retries.
        let _ = self.release_record(short_id);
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
        let _ = fs::remove_dir_all(self.runtime_dir().join("imports"));

        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if !kind.is_dir() && !kind.is_symlink() {
                continue;
            }
            let short_id = entry.file_name().to_string_lossy().to_string();
            let should_preserve = match self.read_meta(&short_id).ok().flatten() {
                Some(m) => task_is_active(db, &m.task_id)?,
                None => unrecorded_sandbox_may_be_active(db, &short_id)?,
            };

            if should_preserve {
                preserved.push(short_id);
            } else {
                self.atomic_delete_sandbox_dir(&short_id)?;
                purged.push(short_id);
            }
        }

        // Records (and their keep refs) whose sandbox is gone.
        for entry in fs::read_dir(self.meta_dir()).into_iter().flatten() {
            let name = entry?.file_name().to_string_lossy().to_string();
            if let Some(short_id) = name.strip_suffix(".json")
                && validate_short_id(short_id).is_ok()
                && fs::symlink_metadata(root.join(short_id)).is_err()
            {
                let _ = self.release_record(short_id);
            }
        }

        Ok(OrphanSweepReport { purged, preserved })
    }

    /// Claim an unused short id by creating its directory.
    fn allocate_sandbox(&self, task_id: &str) -> Result<String> {
        let base_dir = self.sandboxes_dir();
        for attempt in 0u32..16 {
            let candidate = short_id_candidate(task_id, attempt);
            if fs::symlink_metadata(self.meta_path(&candidate)).is_ok() {
                continue;
            }
            match fs::create_dir(base_dir.join(&candidate)) {
                Ok(()) => return Ok(candidate),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err).context("failed to create sandbox dir"),
            }
        }
        bail!("failed to allocate unique 8-hex sandbox short_id for task `{task_id}`");
    }

    fn meta_dir(&self) -> PathBuf {
        self.runtime_dir().join("sandbox-meta")
    }

    fn meta_path(&self, short_id: &str) -> PathBuf {
        self.meta_dir().join(format!("{short_id}.json"))
    }

    fn write_meta(&self, meta: &SandboxMeta) -> Result<()> {
        ensure_dir_nofollow(&self.meta_dir(), Some(0o700))?;
        let path = self.meta_path(&meta.short_id);
        let staged = path.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&staged)?;
        file.write_all(&serde_json::to_vec_pretty(meta)?)?;
        file.sync_all()?;
        fs::rename(&staged, &path)
            .with_context(|| format!("failed to write {}", path.display()))
    }

    fn read_meta(&self, short_id: &str) -> Result<Option<SandboxMeta>> {
        validate_short_id(short_id)?;
        if fs::symlink_metadata(self.meta_path(short_id)).is_err() {
            return Ok(None);
        }
        let name = format!("{short_id}.json");
        let raw = read_confined_regular_file(&self.meta_dir(), Path::new(&name), 64 * 1024)?;
        let meta: SandboxMeta = serde_json::from_slice(&raw)
            .with_context(|| format!("invalid sandbox metadata for `{short_id}`"))?;
        let base_ok = match (&meta.source_repo, &meta.base_rev) {
            (Some(source), Some(base)) => {
                source.is_absolute() && (is_hex(base, 40) || is_hex(base, 64))
            }
            (None, None) => true,
            _ => false,
        };
        let own_keep_prefix = format!("{KEEP_REF_PREFIX}{short_id}-");
        let keep_ok = meta.keep_ref.as_ref().is_none_or(|k| {
            k.strip_prefix(&own_keep_prefix).is_some_and(|uuid| is_hex(uuid, 32))
        });
        if meta.short_id != short_id || !base_ok || !keep_ok {
            bail!("inconsistent sandbox metadata for `{short_id}`");
        }
        Ok(Some(meta))
    }

    /// Delete a sandbox's keep ref and then its metadata record.
    fn release_record(&self, short_id: &str) -> Result<()> {
        let Some(meta) = self.read_meta(short_id)? else {
            return Ok(());
        };
        if let (Some(source), Some(base), Some(keep)) =
            (&meta.source_repo, &meta.base_rev, &meta.keep_ref)
            && source.exists()
            && resolve_ref(source, keep)?.as_deref() == Some(base.as_str())
        {
            run_git(host_git(Some(source)).args(["update-ref", "--no-deref", "-d", keep, base]))?;
        }
        fs::remove_file(self.meta_path(short_id))?;
        Ok(())
    }

    fn atomic_delete_sandbox_dir(&self, short_id: &str) -> Result<()> {
        let sb_dir = self.sandboxes_dir().join(short_id);
        if fs::symlink_metadata(&sb_dir).is_err() {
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

/// Every host-side git invocation: no inherited `GIT_*`, no system or global configuration, and
/// no hooks, fsmonitor, external transports or background maintenance. Without configuration no
/// filter or merge driver exists for attributes to name, and nothing here merges.
fn host_git(repo: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(key);
        }
    }
    cmd.envs([
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_SYSTEM", "/dev/null"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_ATTR_NOSYSTEM", "1"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_NO_REPLACE_OBJECTS", "1"),
        ("GIT_DEFAULT_REF_FORMAT", "files"),
        ("LC_ALL", "C"),
    ]);
    cmd.stdin(Stdio::null());
    for setting in [
        "core.hooksPath=/dev/null",
        "core.fsmonitor=false",
        "core.attributesFile=/dev/null",
        "protocol.ext.allow=never",
        "gc.auto=0",
        "maintenance.auto=false",
        "submodule.recurse=false",
    ] {
        cmd.args(["-c", setting]);
    }
    if let Some(repo) = repo {
        cmd.arg("-C").arg(repo);
    }
    cmd
}

/// Run a hardened git command, returning its trimmed stdout.
fn run_git(cmd: &mut Command) -> Result<String> {
    let out = cmd.output().context("failed to invoke git")?;
    if !out.status.success() {
        let args: Vec<_> = cmd.get_args().map(|a| a.to_string_lossy()).collect();
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Exit status of a git predicate: 0 is true, 1 is false, anything else is an error.
fn git_test(cmd: &mut Command) -> Result<bool> {
    let out = cmd.output().context("failed to invoke git")?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => bail!("git failed: {}", String::from_utf8_lossy(&out.stderr).trim()),
    }
}

fn resolve_ref(repo: &Path, name: &str) -> Result<Option<String>> {
    let mut cmd = host_git(Some(repo));
    cmd.args(["rev-parse", "--verify", "--quiet", "--end-of-options", name]);
    let out = cmd.output().context("failed to invoke git")?;
    match out.status.code() {
        Some(0) => Ok(Some(String::from_utf8_lossy(&out.stdout).trim().to_string())),
        Some(1) => Ok(None),
        _ => bail!(
            "git rev-parse `{name}` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

/// Git processes that read objects a sandbox supplied, which may inflate to far more than the
/// bytes that were copied.
struct BoundedGit {
    limits: ImportLimits,
    started: Instant,
}

impl BoundedGit {
    fn new(limits: ImportLimits) -> Self {
        Self { limits, started: Instant::now() }
    }

    fn git(&self, repo: &Path) -> Result<Command> {
        let left = self
            .limits
            .max_seconds
            .checked_sub(self.started.elapsed().as_secs())
            .filter(|left| *left > 0)
            .context("sandbox import exceeded its time limit")?;
        let mut cmd = host_git(Some(repo));
        // Large blobs are streamed rather than held in memory.
        for setting in ["core.bigFileThreshold=64m", "pack.windowMemory=256m", "pack.threads=4"] {
            cmd.args(["-c", setting]);
        }
        #[cfg(unix)]
        limit_resources(&mut cmd, self.limits, left);
        #[cfg(not(unix))]
        let _ = left;
        Ok(cmd)
    }
}

/// Inherited by the helpers git starts, each of which gets its own allowance.
#[cfg(unix)]
fn limit_resources(cmd: &mut Command, limits: ImportLimits, seconds: u64) {
    use std::os::unix::process::CommandExt;
    let caps = [
        (libc::RLIMIT_CPU, seconds),
        (libc::RLIMIT_FSIZE, limits.max_bytes),
        #[cfg(target_os = "linux")]
        (libc::RLIMIT_DATA, limits.max_memory),
    ];
    // SAFETY: only async-signal-safe calls run between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            for (resource, cap) in caps {
                let mut limit: libc::rlimit = std::mem::zeroed();
                if libc::getrlimit(resource, &mut limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                limit.rlim_max = limit.rlim_max.min(cap);
                limit.rlim_cur = limit.rlim_max;
                if libc::setrlimit(resource, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

fn is_ancestor(mut git: Command, ancestor: &str, descendant: &str) -> Result<bool> {
    git_test(git.args(["merge-base", "--is-ancestor", ancestor, descendant]))
}

fn require_descendant(bounded: &BoundedGit, repo: &Path, base: &str, head: &str) -> Result<()> {
    let kind = run_git(bounded.git(repo)?.args(["cat-file", "-t", head]))
        .with_context(|| format!("sandbox HEAD {head} is missing"))?;
    if kind != "commit" {
        bail!("sandbox HEAD {head} is a {kind}, not a commit");
    }
    if !is_ancestor(bounded.git(repo)?, base, head)? {
        bail!("sandbox HEAD {head} does not descend from the provisioned base {base}; refusing");
    }
    Ok(())
}

/// Compare-and-swap `ref_name` to `head`, allowing only creation or a fast-forward.
fn advance_task_ref(repo: &Path, ref_name: &str, head: &str) -> Result<()> {
    let old = resolve_ref(repo, ref_name)?;
    if let Some(old) = &old {
        if old == head {
            return Ok(());
        }
        if !is_ancestor(host_git(Some(repo)), old, head)? {
            bail!("`{ref_name}` holds {old} and {head} is not a fast-forward of it; refusing");
        }
    }
    let expected = old.unwrap_or_else(|| "0".repeat(head.len()));
    run_git(host_git(Some(repo)).args(["update-ref", "--no-deref", ref_name, head, &expected]))?;
    Ok(())
}

/// `fsck --strict` semantics for exactly the objects about to be imported, independent of
/// whether the installed git applies `fetch.fsckObjects` to bundles.
fn fsck_range(bounded: &BoundedGit, staging: &Path, repo: &Path, base: &str, head: &str) -> Result<()> {
    let revs = staging.join("revs");
    let pack = staging.join("check.pack");
    fs::write(&revs, format!("{head}\n^{base}\n"))?;
    run_git(
        bounded
            .git(repo)?
            .args(["pack-objects", "--quiet", "--revs", "--stdout"])
            .stdin(fs::File::open(&revs)?)
            .stdout(fs::File::create(&pack)?),
    )?;
    run_git(
        bounded
            .git(repo)?
            .args(["index-pack", "--strict", "-o"])
            .arg(staging.join("check.idx"))
            .arg(&pack),
    )
    .context("sandbox commits failed strict object checks")?;
    Ok(())
}

/// The source repo's object directory followed by any alternates it borrows from.
fn object_dirs(repo: &Path) -> Result<Vec<PathBuf>> {
    let common = run_git(host_git(Some(repo)).args(["rev-parse", "--git-common-dir"]))?;
    let first = fs::canonicalize(repo.join(common).join("objects"))
        .with_context(|| format!("no object directory for {}", repo.display()))?;
    let mut dirs = vec![first];
    let mut next = 0;
    while next < dirs.len() && dirs.len() < 16 {
        let dir = dirs[next].clone();
        let listed = fs::read_to_string(dir.join("info/alternates")).unwrap_or_default();
        for line in listed.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            if let Ok(found) = fs::canonicalize(dir.join(line))
                && !dirs.contains(&found)
            {
                dirs.push(found);
            }
        }
        next += 1;
    }
    Ok(dirs)
}

fn write_alternates(objects: &Path, borrowed: &Path) -> Result<()> {
    fs::create_dir_all(objects.join("info"))?;
    let mut line = borrowed
        .to_str()
        .filter(|p| !p.contains('\n'))
        .with_context(|| format!("unsupported object path {}", borrowed.display()))?
        .to_string();
    line.push('\n');
    fs::write(objects.join("info/alternates"), line)?;
    Ok(())
}

/// Canonical source path and the commit OID a new sandbox is pinned to.
fn resolve_base(source_repo: &Path, base_rev: Option<&str>) -> Result<(PathBuf, String)> {
    if !source_repo.exists() {
        bail!("source repository does not exist: {}", source_repo.display());
    }
    let source = fs::canonicalize(source_repo)?;
    let rev = base_rev.unwrap_or("HEAD");
    if rev.starts_with('-') {
        bail!("invalid base_rev `{rev}`");
    }
    let oid = resolve_ref(&source, &format!("{rev}^{{commit}}"))?
        .with_context(|| format!("base_rev `{rev}` is not a commit in {}", source.display()))?;
    Ok((source, oid))
}

fn clone_shared_repo(source_repo: &Path, dest_work_dir: &Path, base: &str) -> Result<()> {
    run_git(
        host_git(None)
            .args(["clone", "--quiet", "--shared", "--no-checkout", "--template=", "--"])
            .arg(source_repo)
            .arg(dest_work_dir),
    )?;
    let git_dir = dest_work_dir.join(".git");
    // Absent when git copied instead (shallow sources).
    if git_dir.join("objects/info/alternates").is_file() {
        write_alternates(&git_dir.join("objects"), &object_dirs(source_repo)?[0])?;
    }
    // Defense in depth for git run inside the sandbox, plus an identity since the user's
    // global config is hidden there.
    for (key, value) in [
        ("core.hooksPath", "/dev/null"),
        ("user.name", "Alex"),
        ("user.email", "alex@local"),
    ] {
        run_git(host_git(Some(dest_work_dir)).args(["config", key, value]))?;
    }
    run_git(host_git(Some(dest_work_dir)).args(["checkout", "--quiet", "--detach", base]))?;

    // Only `base` is protected by a keep ref. Drop every other ref the clone copied so a later
    // prune in the source cannot leave them dangling.
    let _ = fs::remove_file(git_dir.join("packed-refs"));
    let _ = fs::remove_dir_all(git_dir.join("logs"));
    fs::remove_dir_all(git_dir.join("refs"))?;
    fs::create_dir_all(git_dir.join("refs/heads"))?;
    fs::create_dir_all(git_dir.join("refs/tags"))?;
    Ok(())
}

/// Injective ref encoding: `[a-z0-9-]` stay, every other byte becomes `_xx` (uppercase too,
/// because loose refs collide on case-insensitive filesystems). Long ids are hashed.
fn encode_task_ref_component(task_id: &str) -> Result<String> {
    if task_id.is_empty() {
        bail!("task_id produced empty git ref component");
    }
    let mut encoded = String::new();
    for byte in task_id.bytes() {
        if byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("_{byte:02x}"));
        }
    }
    if encoded.len() > MAX_REF_COMPONENT {
        // `h` is not a hex digit, so this cannot collide with the encoding above.
        encoded = format!("_h{:x}", Sha256::digest(task_id.as_bytes()));
    }
    Ok(encoded)
}

fn short_id_candidate(task_id: &str, attempt: u32) -> String {
    let mut hasher = Sha256::new();
    hasher.update(task_id.as_bytes());
    hasher.update(b":");
    hasher.update(attempt.to_le_bytes());
    if attempt > 0 {
        hasher.update(Uuid::new_v4().as_bytes());
    }
    let digest = hasher.finalize();
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

fn task_is_active(db: &StateDb, task_id: &str) -> Result<bool> {
    let non_terminal = db.get_task(task_id)?.is_some_and(|t| t.state != "terminal");
    Ok(non_terminal || db.count_task_leases(task_id)? > 0)
}

/// Older layouts kept metadata where the sandbox could forge it, so only the directory name counts.
/// A task's first sandbox is named after a hash of its id. Later ones got a random name, which any
/// active task might own.
fn unrecorded_sandbox_may_be_active(db: &StateDb, short_id: &str) -> Result<bool> {
    if validate_short_id(short_id).is_err() {
        return Ok(false);
    }
    let mut any_active = false;
    for task in db.list_tasks(None)? {
        let active = task_is_active(db, &task.id)?;
        if short_id_candidate(&task.id, 0) == short_id {
            return Ok(active);
        }
        any_active |= active;
    }
    Ok(any_active)
}

fn default_home_dirs() -> Vec<PathBuf> {
    let mut homes: Vec<PathBuf> = std::env::var_os("HOME").map(PathBuf::from).into_iter().collect();
    // Still hide the account's home when `$HOME` is unset or points elsewhere.
    #[cfg(unix)]
    homes.extend(account_home());
    homes
}

#[cfg(unix)]
fn account_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(libc::getuid(), &mut entry, buf.as_mut_ptr(), buf.len(), &mut found)
    };
    if rc != 0 || found.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    let dir = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes())))
}

/// Existing toolchain paths under `home` to re-expose. `.local/bin` often holds hand-written
/// wrapper scripts with embedded tokens, so only native executables are taken from it.
fn home_toolchain_paths(home: &Path, hidden: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = HOME_TOOLCHAIN_DIRS.iter().map(|d| home.join(d)).collect();
    let mut bins: Vec<PathBuf> = fs::read_dir(home.join(".local/bin"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_native_executable(p))
        .collect();
    bins.sort();
    paths.extend(bins);
    // A symlink pointing back at a hidden directory would re-expose all of it.
    paths.retain(|p| {
        fs::canonicalize(p).is_ok_and(|real| !hidden.iter().any(|h| h.starts_with(&real)))
    });
    paths
}

fn is_native_executable(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    fs::metadata(path).is_ok_and(|m| m.is_file())
        && fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic)).is_ok()
        && matches!(
            magic,
            [0x7f, b'E', b'L', b'F']
                | [0xcf | 0xce, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        )
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Resolve the sandbox `HEAD` textually: no sandbox configuration is ever read.
fn read_sandbox_head(sandbox_dir: &Path, oid_len: usize) -> Result<String> {
    let read = |rel: &str, cap: usize| -> Result<Option<String>> {
        match read_confined_regular_file(sandbox_dir, Path::new(rel), cap) {
            Ok(bytes) => Ok(Some(
                String::from_utf8(bytes).with_context(|| format!("sandbox {rel} is not UTF-8"))?,
            )),
            Err(err)
                if err.chain().any(|e| {
                    e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                }) =>
            {
                Ok(None)
            }
            Err(err) => Err(err.context(format!("refusing sandbox {rel}"))),
        }
    };
    let oid = |text: &str| -> Result<String> {
        let text = text.trim_end();
        if !is_hex(text, oid_len) {
            bail!("sandbox HEAD does not resolve to a commit id");
        }
        Ok(text.to_string())
    };

    let head = read("work/.git/HEAD", 4096)?.context("sandbox has no HEAD")?;
    let Some(name) = head.trim_end().strip_prefix("ref: ") else {
        return oid(&head);
    };
    validate_branch_ref(name)?;
    if let Some(loose) = read(&format!("work/.git/{name}"), 4096)? {
        return oid(&loose);
    }
    let packed = read("work/.git/packed-refs", 8 << 20)?.unwrap_or_default();
    let found = packed
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find(|(_, packed_name)| *packed_name == name);
    match found {
        Some((value, _)) => oid(value),
        None => bail!("sandbox HEAD names a missing ref `{name}`"),
    }
}

fn validate_branch_ref(name: &str) -> Result<()> {
    let bad_component = |c: &str| c.is_empty() || c.starts_with('.') || c.ends_with(".lock");
    if !name.starts_with("refs/heads/")
        || name.len() > 1024
        || name.contains("..")
        || name.chars().any(|c| c.is_control() || c == ' ' || c == '\\')
        || name.split('/').any(bad_component)
    {
        bail!("sandbox HEAD names an invalid ref `{}`", name.escape_default());
    }
    Ok(())
}

/// Host-owned scratch directory for one import, removed on drop.
struct Staging(PathBuf);

impl Staging {
    fn create(root: &Path) -> Result<Self> {
        ensure_dir_nofollow(root, Some(0o700))?;
        let staging = Self(root.join(Uuid::new_v4().simple().to_string()));
        ensure_dir_nofollow(&staging.0, Some(0o700))?;
        Ok(staging)
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Temporary ref in the source repo, deleted on drop.
struct TempRef<'a> {
    repo: &'a Path,
    name: String,
}

impl Drop for TempRef<'_> {
    fn drop(&mut self) {
        let _ = host_git(Some(self.repo))
            .args(["update-ref", "--no-deref", "-d", &self.name])
            .output();
    }
}

/// Copy loose objects and packfiles (never indexes, `info/`, config or hooks) out of the sandbox
/// gitdir, refusing symlinks, hardlinks and special files. Returns the copied packs.
#[cfg(unix)]
fn copy_sandbox_objects(
    sandbox_dir: &Path,
    dest: &Path,
    borrowed: &Path,
    limits: ImportLimits,
    oid_len: usize,
) -> Result<Vec<PathBuf>> {
    use std::os::unix::ffi::OsStrExt;

    let mut budget = ImportBudget {
        bytes: limits.max_bytes,
        objects: limits.max_objects,
    };
    let max_entries = limits.max_objects.saturating_add(4096);
    let sandbox = confined::dir(None, sandbox_dir.as_os_str())
        .context("sandbox dir is not a real directory")?;
    let work = confined::dir(Some(&sandbox), "work".as_ref())
        .context("sandbox `work` is not a real directory")?;
    let git = confined::dir(Some(&work), ".git".as_ref())
        .context("sandbox `work/.git` is not a real directory (gitdir pointers are refused)")?;
    let objects = confined::dir(Some(&git), "objects".as_ref())
        .context("sandbox `.git/objects` is not a real directory")?;

    if confined::exists(&objects, "info".as_ref())? {
        let info = confined::dir(Some(&objects), "info".as_ref())
            .context("sandbox `objects/info` is not a real directory")?;
        if confined::exists(&info, "http-alternates".as_ref())? {
            bail!("sandbox added `objects/info/http-alternates`; refusing tampered repository");
        }
        if confined::exists(&info, "alternates".as_ref())? {
            let mut listed = Vec::new();
            confined::file(&info, "alternates".as_ref())
                .context("refusing sandbox `objects/info/alternates`")?
                .take(64 * 1024)
                .read_to_end(&mut listed)?;
            if listed.strip_suffix(b"\n").unwrap_or(&listed) != borrowed.as_os_str().as_bytes() {
                bail!("sandbox `objects/info/alternates` was changed; refusing tampered repository");
            }
        }
    }

    let mut packs = Vec::new();
    for name in confined::entries(&objects, max_entries)? {
        let text = name.to_str().unwrap_or_default();
        let is_pack_dir = text == "pack";
        if !is_pack_dir && !is_hex(text, 2) {
            continue;
        }
        let dir = confined::dir(Some(&objects), &name)
            .with_context(|| format!("sandbox `objects/{text}` is not a real directory"))?;
        let out_dir = dest.join(text);
        fs::create_dir_all(&out_dir)?;
        for leaf in confined::entries(&dir, max_entries)? {
            let file = leaf.to_str().unwrap_or_default();
            let wanted = if is_pack_dir {
                file.strip_prefix("pack-")
                    .and_then(|f| f.strip_suffix(".pack"))
                    .is_some_and(|hex| is_hex(hex, oid_len))
            } else {
                is_hex(file, oid_len - 2)
            };
            if !wanted {
                continue;
            }
            let out = out_dir.join(file);
            budget.copy(&dir, &leaf, &out)?;
            if is_pack_dir {
                if packs.len() >= MAX_SANDBOX_PACKS {
                    bail!("sandbox has more than {MAX_SANDBOX_PACKS} packfiles");
                }
                budget.take_objects(pack_object_count(&out)?)?;
                packs.push(out);
            } else {
                budget.take_objects(1)?;
            }
        }
    }
    Ok(packs)
}

#[cfg(not(unix))]
fn copy_sandbox_objects(
    _sandbox_dir: &Path,
    _dest: &Path,
    _borrowed: &Path,
    _limits: ImportLimits,
    _oid_len: usize,
) -> Result<Vec<PathBuf>> {
    bail!("importing sandbox results requires a Unix host")
}

#[cfg(unix)]
struct ImportBudget {
    bytes: u64,
    objects: u64,
}

#[cfg(unix)]
impl ImportBudget {
    fn take_objects(&mut self, count: u64) -> Result<()> {
        self.objects = self
            .objects
            .checked_sub(count)
            .context("sandbox objects exceed the import object limit")?;
        Ok(())
    }

    fn copy(&mut self, dir: &std::os::fd::OwnedFd, name: &std::ffi::OsStr, out: &Path) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let source = confined::file(dir, name)
            .with_context(|| format!("refusing sandbox object {name:?} (symlink or unreadable)"))?;
        let meta = source.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            bail!("refusing sandbox object {name:?}: not a singly linked regular file");
        }
        let mut dest = fs::OpenOptions::new().write(true).create_new(true).open(out)?;
        // Bounded while streaming: the sandbox may still be growing the file.
        let copied = std::io::copy(&mut source.take(self.bytes.saturating_add(1)), &mut dest)?;
        self.bytes = self
            .bytes
            .checked_sub(copied)
            .context("sandbox objects exceed the import byte limit")?;
        Ok(())
    }
}

#[cfg(unix)]
fn pack_object_count(pack: &Path) -> Result<u64> {
    let mut header = [0u8; 12];
    fs::File::open(pack)?
        .read_exact(&mut header)
        .context("truncated sandbox packfile")?;
    if &header[..4] != b"PACK" {
        bail!("sandbox packfile has a bad header");
    }
    Ok(u64::from(u32::from_be_bytes([header[8], header[9], header[10], header[11]])))
}

/// `openat`-relative, never-follow access to a tree the sandbox may be rewriting.
#[cfg(unix)]
mod confined {
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    fn openat(parent: Option<&OwnedFd>, name: &OsStr, flags: libc::c_int) -> io::Result<OwnedFd> {
        let name = CString::new(name.as_bytes())?;
        let at = parent.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
        let flags = flags | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(at, name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub fn dir(parent: Option<&OwnedFd>, name: &OsStr) -> io::Result<OwnedFd> {
        openat(parent, name, libc::O_DIRECTORY)
    }

    pub fn file(parent: &OwnedFd, name: &OsStr) -> io::Result<File> {
        openat(Some(parent), name, libc::O_NONBLOCK).map(File::from)
    }

    pub fn exists(parent: &OwnedFd, name: &OsStr) -> io::Result<bool> {
        let name = CString::new(name.as_bytes())?;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let flags = libc::AT_SYMLINK_NOFOLLOW;
        if unsafe { libc::fstatat(parent.as_raw_fd(), name.as_ptr(), &mut stat, flags) } == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(err)
        }
    }

    pub fn entries(parent: &OwnedFd, max: u64) -> io::Result<Vec<OsString>> {
        let fd = dir(Some(parent), OsStr::new("."))?.into_raw_fd();
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        let mut names = Vec::new();
        let result = loop {
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                break Ok(());
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            if names.len() as u64 >= max {
                break Err(io::Error::other("too many entries in sandbox object directory"));
            }
            names.push(OsString::from_vec(name.to_vec()));
        };
        unsafe { libc::closedir(stream) };
        result.map(|()| names)
    }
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
            let out = host_git(Some(repo_dir))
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
    fn recorded_keep_refs_must_be_the_sandboxs_own() {
        let root = std::env::temp_dir().join(format!("alex-keep-{}", Uuid::new_v4().simple()));
        let mgr = SandboxManager::new(&root).unwrap();
        let uuid = "0123456789abcdef0123456789abcdef";
        let read = |keep: String| {
            let meta = SandboxMeta {
                task_id: "t".into(),
                short_id: "0a1b2c3d".into(),
                workspace: WorkspaceTarget::Scratch,
                source_repo: None,
                base_rev: None,
                keep_ref: Some(keep),
                created_at_ms: 1,
            };
            mgr.write_meta(&meta).unwrap();
            mgr.read_meta("0a1b2c3d")
        };
        assert!(read(format!("refs/alex/keep/0a1b2c3d-{uuid}")).unwrap().is_some());
        for bad in [
            "refs/alex/keep/".to_string(),
            "refs/alex/keep/../heads/dev".into(),
            "refs/alex/keep/0a1b2c3d".into(),
            "refs/alex/keep/0a1b2c3d-".into(),
            format!("refs/alex/keep/0a1b2c3e-{uuid}"),
            format!("refs/alex/keep/0a1b2c3d-{}", uuid.to_uppercase()),
            format!("refs/heads/0a1b2c3d-{uuid}"),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn task_ref_encoding_is_injective_and_bounded() {
        let encode = |id: &str| encode_task_ref_component(id).unwrap();
        assert_eq!(encode("task-bakeoff-1"), "task-bakeoff-1");
        assert_eq!(
            ["a/b", "a.b", "a_b", "A", "a", ".lock"].map(encode),
            ["a_2fb", "a_2eb", "a_5fb", "_41", "a", "_2elock"]
        );
        let long = encode(&"x".repeat(MAX_REF_COMPONENT + 1));
        assert!(long.starts_with("_h") && long.len() == 66, "{long}");
        assert_ne!(long, encode(&"x".repeat(MAX_REF_COMPONENT + 2)));
        assert!(encode_task_ref_component("").is_err());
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
            let out = host_git(Some(&sb.work_dir))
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
        let dir = fs::canonicalize(temp_alex_dir("guard")).unwrap();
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
