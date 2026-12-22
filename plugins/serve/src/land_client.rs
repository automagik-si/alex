//! Client for the Lander (`alex-serve land`): bundle a change and ask the server to merge, gate
//! and advance the target branch.
//!
//! # Wire contract `alex.land.v1`
//!
//! `POST <endpoint>/v1/land`, `Authorization: Bearer <token>`, `Idempotency-Key: <change_id>`,
//! `multipart/form-data` with two parts in order: `metadata` ([`LandMetadata`], JSON) and `bundle`
//! (`application/x-git-bundle`, one ref `refs/alex/land/<change_id>` at `head_commit`, whose
//! prerequisites are all reachable from `base_commit`). The answer is a [`LandOutcome`] with the
//! matching HTTP code: 200 `landed`, 202 `pending_approval`, 409 `conflict`, 422 `gate_failed`.
//!
//! `change_id` is the idempotency key: retrying with the same id must be safe. The server matches a
//! retry on `repo`, `target_branch`, `change_id` and `head_commit` and answers with the recorded or
//! in-flight result; a different head under a used id is refused (412). `bundle_sha256` is not part
//! of that identity because a rebuilt pack may differ byte for byte. A new attempt after a final
//! `conflict` or `gate_failed` takes a new id.
//!
//! `patch_sha256` is a claim the server must recompute, in a **bare** repository with no configuration and
//! no attributes (a work tree's `.gitattributes` would change the result), as the SHA-256 of `git diff-tree -r -p --full-index --no-ext-diff
//! --no-textconv --no-renames --no-color --unified=3 --diff-algorithm=myers --src-prefix=a/
//! --dst-prefix=b/ <base_commit> <head_commit>`. `--binary` is left out on purpose: its hunks are
//! zlib output, which differs between builds, and `--full-index` already names both blobs.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const LAND_SCHEMA: &str = "alex.land.v1";
pub const MAX_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30 * 60);
pub const DEFAULT_TOKEN_FILE: &str = "/run/arca-secrets/arca_land_token";
const MAX_TOKEN_BYTES: u64 = 16 * 1024;
/// Anything shorter could not be redacted without mangling ordinary text.
const MIN_TOKEN_BYTES: usize = 8;
const MAX_ESCAPE_LAYERS: usize = 8;
const CLI_SCHEMA: &str = "alex.land.cli.v1";

// ---------------------------------------------------------------------------------------------
// Git
// ---------------------------------------------------------------------------------------------

/// Every git invocation goes through here: no inherited `GIT_*`, no system/global configuration,
/// no hooks, no fsmonitor, no replace refs or grafts, no lazy fetch.
fn git_command(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(key);
        }
    }
    for (key, value) in [
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_SYSTEM", "/dev/null"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_ATTR_NOSYSTEM", "1"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_OPTIONAL_LOCKS", "0"),
        ("GIT_NO_REPLACE_OBJECTS", "1"),
        ("GIT_NO_LAZY_FETCH", "1"),
        ("GIT_GRAFT_FILE", "/dev/null"),
        ("LC_ALL", "C"),
    ] {
        cmd.env(key, value);
    }
    cmd.arg("-C").arg(dir);
    for setting in [
        "core.hooksPath=/dev/null",
        "core.fsmonitor=false",
        // `~/.config/git/attributes` is read even without a global config file.
        "core.attributesFile=/dev/null",
        "protocol.ext.allow=never",
        "gc.auto=0",
        "maintenance.auto=false",
    ] {
        cmd.args(["-c", setting]);
    }
    cmd.stdin(Stdio::null());
    cmd
}

fn git<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Result<Output> {
    git_command(dir).args(args).output().context("running git")
}

fn git_ok<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Result<Vec<u8>> {
    let out = git(dir, args)?;
    if !out.status.success() {
        let shown: Vec<_> = args.iter().map(|a| a.as_ref().to_string_lossy()).collect();
        bail!(
            "git {} failed: {}",
            clean(&shown.join(" ")),
            clean(String::from_utf8_lossy(&out.stderr).trim())
        );
    }
    Ok(out.stdout)
}

fn git_line<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Result<String> {
    Ok(String::from_utf8_lossy(&git_ok(dir, args)?).trim().to_string())
}

fn git_path<S: AsRef<OsStr>>(dir: &Path, args: &[S]) -> Result<PathBuf> {
    let mut out = git_ok(dir, args)?;
    if out.last() == Some(&b'\n') {
        out.pop();
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(std::ffi::OsString::from_vec(out)))
    }
    #[cfg(not(unix))]
    {
        Ok(PathBuf::from(String::from_utf8(out).context("git returned a non-UTF-8 path")?))
    }
}

fn resolve_commit(dir: &Path, rev: &str) -> Result<String> {
    if rev.is_empty() || rev.starts_with('-') || rev.chars().any(char::is_control) {
        bail!("refusing revision `{}`: it is empty, looks like an option or has control characters", clean(rev));
    }
    let spec = format!("{rev}^{{commit}}");
    let out = git(dir, &["rev-parse", "--verify", "--quiet", "--end-of-options", &spec])?;
    if !out.status.success() {
        bail!("`{}` does not name a commit in this repository (fetch it first?)", clean(rev));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Refuses to continue over uncommitted work, which a bundle of commits silently leaves behind.
fn dirty_paths(dir: &Path, allow_dirty: bool) -> Result<Vec<String>> {
    let out = git_ok(
        dir,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none", "--no-renames"],
    )?;
    let entries: Vec<&[u8]> = out.split(|b| *b == 0).filter(|e| e.len() > 3).collect();
    let shown: Vec<String> = entries.iter().map(|e| clean(&String::from_utf8_lossy(e))).collect();
    if shown.is_empty() || allow_dirty {
        return Ok(shown);
    }
    let mut msg = format!(
        "working tree is not clean ({} path(s); only committed content is bundled). Commit or stash, or pass --allow-dirty:",
        shown.len()
    );
    for line in shown.iter().take(20) {
        msg.push_str("\n  ");
        msg.push_str(line);
    }
    if shown.len() > 20 {
        msg.push_str(&format!("\n  ... and {} more", shown.len() - 20));
    }
    msg.push_str(
        "\nnote: system and global git config is ignored here, so a global core.excludesFile, core.autocrlf \
         or filter does not apply; that is why this can differ from your own `git status`.",
    );
    for filter in undefined_filters(dir, &entries)? {
        msg.push_str(&format!(
            "\nnote: some of these paths use the git filter `{filter}`, which this repository's own config does \
             not define, so they may only look modified (for Git LFS: `git lfs install --local`)."
        ));
    }
    bail!(msg)
}

fn undefined_filters(dir: &Path, status_entries: &[&[u8]]) -> Result<Vec<String>> {
    let top = git_path(dir, &["rev-parse", "--show-toplevel"])?;
    let mut cmd = git_command(&top);
    cmd.args(["check-attr", "-z", "filter", "--"]);
    for entry in status_entries.iter().take(200) {
        cmd.arg(&*String::from_utf8_lossy(&entry[3..]));
    }
    let out = cmd.output().context("running git check-attr")?;
    // Records are `path NUL attribute NUL value NUL`.
    let mut names: Vec<String> = out
        .stdout
        .split(|b| *b == 0)
        .skip(2)
        .step_by(3)
        .map(|value| String::from_utf8_lossy(value).into_owned())
        .filter(|v| !matches!(v.as_str(), "unspecified" | "unset" | "set"))
        .collect();
    names.sort();
    names.dedup();
    names.retain(|name| {
        ["clean", "process"].iter().all(|kind| {
            !git(dir, &["config", "--get", &format!("filter.{name}.{kind}")]).is_ok_and(|o| o.status.success())
        })
    });
    Ok(names.iter().map(|n| clean(n)).collect())
}

// ---------------------------------------------------------------------------------------------
// Bundle preparation
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct PrepareOptions {
    /// Idempotency key; reuse it to retry the same change safely. Generated when absent.
    pub change_id: Option<String>,
    pub allow_dirty: bool,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangedFile {
    pub status: char,
    pub old_mode: String,
    pub mode: String,
    /// Lossy when the path is not UTF-8; `path_hex` then holds the exact bytes.
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreparedLand {
    pub change_id: String,
    pub base_commit: String,
    pub head_commit: String,
    pub head_tree: String,
    pub commit_count: u64,
    pub changed_files: Vec<ChangedFile>,
    pub patch_sha256: String,
    pub bundle_sha256: String,
    pub bundle_bytes: u64,
    pub bundle_path: PathBuf,
    /// Uncommitted entries that are NOT in the bundle (only with `allow_dirty`).
    pub dirty_paths: Vec<String>,
}

impl PreparedLand {
    pub fn metadata(&self, repo: &str, target_branch: &str) -> LandMetadata {
        LandMetadata {
            schema: LAND_SCHEMA.into(),
            repo: repo.into(),
            target_branch: target_branch.into(),
            change_id: self.change_id.clone(),
            base_commit: self.base_commit.clone(),
            head_commit: self.head_commit.clone(),
            head_tree: self.head_tree.clone(),
            patch_sha256: self.patch_sha256.clone(),
            bundle_sha256: self.bundle_sha256.clone(),
            bundle_bytes: self.bundle_bytes,
        }
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn dir() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("alex-land-{}", uuid::Uuid::new_v4().simple()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&path).context("creating temporary directory")?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

fn check_change_id(id: &str) -> Result<()> {
    let ok = id.len() <= 128
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !id.contains("..")
        && !id.ends_with('.')
        && !id.ends_with(".lock");
    if !ok {
        bail!("invalid change id: use [A-Za-z0-9][A-Za-z0-9._-]{{0,127}} without `..`, a trailing `.` or `.lock`");
    }
    Ok(())
}

/// Bundle `merge-base(base_ref, head_ref)..head_ref` into `out_bundle` without writing anything to
/// the source repository: the ref lives in a throwaway bare repository that borrows its objects.
pub fn prepare_land_bundle(
    repo_dir: &Path,
    base_ref: &str,
    head_ref: &str,
    out_bundle: &Path,
    opts: &PrepareOptions,
) -> Result<PreparedLand> {
    let change_id = opts.change_id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    check_change_id(&change_id)?;
    let out_bundle = std::path::absolute(out_bundle).context("resolving the output path")?;
    if !opts.force && out_bundle.symlink_metadata().is_ok() {
        bail!("{} already exists (pass --force to replace it)", out_bundle.display());
    }
    let out_dir = out_bundle.parent().context("output path has no parent directory")?;

    if git_line(repo_dir, &["rev-parse", "--is-shallow-repository"])? == "true" {
        bail!("shallow repository: the merge base cannot be trusted (run `git fetch --unshallow`)");
    }
    let head = resolve_commit(repo_dir, head_ref)?;
    let base_tip = resolve_commit(repo_dir, base_ref)?;
    let merge = git(repo_dir, &["merge-base", "--all", &base_tip, &head])?;
    let bases = String::from_utf8_lossy(&merge.stdout);
    let bases: Vec<&str> = bases.split_whitespace().collect();
    let base = match (merge.status.code(), bases.as_slice()) {
        (Some(0), [one]) => (*one).to_string(),
        (Some(1), []) => bail!("base and head have unrelated histories"),
        (Some(0), _) => bail!("base and head have {} merge bases; merge or rebase onto the base first", bases.len()),
        _ => bail!("git merge-base failed: {}", clean(String::from_utf8_lossy(&merge.stderr).trim())),
    };
    let range = format!("{base}..{head}");
    let commit_count: u64 = git_line(repo_dir, &["rev-list", "--count", &range])?
        .parse()
        .context("parsing commit count")?;
    if commit_count == 0 {
        bail!("empty range: head has no commits beyond the base (already merged into the base?)");
    }
    let dirty = if git_line(repo_dir, &["rev-parse", "--is-bare-repository"])? == "true" {
        Vec::new()
    } else {
        dirty_paths(repo_dir, opts.allow_dirty)?
    };

    let objects = git_path(repo_dir, &["rev-parse", "--path-format=absolute", "--git-path", "objects"])?;
    let objects = fs::canonicalize(&objects).context("resolving the object directory")?;
    let format = git_line(repo_dir, &["rev-parse", "--show-object-format"])?;
    let scratch = Scratch::dir()?;
    git_ok(
        &scratch.0,
        &["init", "--quiet", "--bare", "--template=", &format!("--object-format={format}"), "repo.git"],
    )?;
    let bare = scratch.0.join("repo.git");
    write_alternates(&bare, &objects)?;
    let land_ref = format!("refs/alex/land/{change_id}");
    git_ok(&bare, &["update-ref", &land_ref, &head])?;

    let head_tree = git_line(&bare, &["rev-parse", "--verify", &format!("{head}^{{tree}}")])?;
    let changed_files = changed_files(&bare, &base, &head)?;
    let patch_sha256 = patch_sha256(&bare, &base, &head)?;

    let tmp = Scratch(out_dir.join(format!(".alex-land-{}.tmp", uuid::Uuid::new_v4().simple())));
    let negated = format!("^{base}");
    git_ok(
        &bare,
        &[OsStr::new("bundle"), "create".as_ref(), "--quiet".as_ref(), tmp.0.as_os_str(), land_ref.as_ref(), negated.as_ref()],
    )?;
    let bundle_bytes = fs::metadata(&tmp.0).context("reading the new bundle")?.len();
    if bundle_bytes > MAX_BUNDLE_BYTES {
        bail!("bundle is {bundle_bytes} bytes, over the {MAX_BUNDLE_BYTES} byte limit");
    }
    git_ok(&bare, &[OsStr::new("bundle"), "verify".as_ref(), "--quiet".as_ref(), tmp.0.as_os_str()])?;
    let heads = git_line(&bare, &[OsStr::new("bundle"), "list-heads".as_ref(), tmp.0.as_os_str()])?;
    if heads != format!("{head} {land_ref}") {
        bail!("bundle does not hold exactly {land_ref} at {head}");
    }
    let file = File::open(&tmp.0)?;
    let bundle_sha256 = sha256_reader(&file)?;
    file.sync_all().context("syncing the bundle")?;
    publish(&tmp.0, &out_bundle, opts.force)?;

    Ok(PreparedLand {
        change_id,
        base_commit: base,
        head_commit: head,
        head_tree,
        commit_count,
        changed_files,
        patch_sha256,
        bundle_sha256,
        bundle_bytes,
        bundle_path: out_bundle,
        dirty_paths: dirty,
    })
}

/// The source repository's own alternates are followed by git from the borrowed directory.
fn write_alternates(bare: &Path, objects: &Path) -> Result<()> {
    #[cfg(unix)]
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(objects.as_os_str());
    #[cfg(not(unix))]
    let bytes = objects.to_str().context("non-UTF-8 object directory")?.as_bytes();
    if bytes.contains(&b'\n') {
        bail!("object directory path contains a newline");
    }
    fs::create_dir_all(bare.join("objects/info"))?;
    fs::write(bare.join("objects/info/alternates"), [bytes, b"\n"].concat()).context("writing alternates")
}

fn publish(tmp: &Path, out: &Path, force: bool) -> Result<()> {
    let exists = || anyhow!("{} already exists (pass --force to replace it)", out.display());
    if force {
        fs::rename(tmp, out).context("moving the bundle into place")?;
    } else {
        // `rename` overwrites, `hard_link` does not. Without hard links, reserve the name first.
        match fs::hard_link(tmp, out) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(exists()),
            Err(_) => {
                OpenOptions::new().write(true).create_new(true).open(out).map_err(|_| exists())?;
                fs::rename(tmp, out).context("moving the bundle into place")?;
            }
        }
    }
    #[cfg(unix)]
    if let Some(Ok(dir)) = out.parent().map(File::open) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn changed_files(bare: &Path, base: &str, head: &str) -> Result<Vec<ChangedFile>> {
    let raw = git_ok(bare, &["diff-tree", "-r", "-z", "--no-renames", "--raw", "--no-abbrev", base, head])?;
    let mut fields = raw.split(|b| *b == 0).filter(|f| !f.is_empty());
    let mut files = Vec::new();
    while let Some(header) = fields.next() {
        let header = std::str::from_utf8(header).context("unexpected diff-tree output")?;
        let parts: Vec<&str> = header.trim_start_matches(':').split(' ').collect();
        let (Some(path), [old_mode, new_mode, _, _, status]) = (fields.next(), parts.as_slice()) else {
            bail!("unexpected diff-tree output");
        };
        files.push(ChangedFile {
            status: status.chars().next().context("unexpected diff-tree status")?,
            old_mode: (*old_mode).into(),
            mode: (*new_mode).into(),
            path: String::from_utf8_lossy(path).into_owned(),
            path_hex: std::str::from_utf8(path).is_err().then(|| hex(path)),
        });
    }
    Ok(files)
}

fn patch_sha256(bare: &Path, base: &str, head: &str) -> Result<String> {
    let mut child = git_command(bare)
        .args([
            "diff-tree", "-r", "-p", "--full-index", "--no-ext-diff", "--no-textconv",
            "--no-renames", "--no-color", "--unified=3", "--diff-algorithm=myers", "--src-prefix=a/",
            "--dst-prefix=b/", base, head,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running git diff-tree")?;
    let digest = sha256_reader(child.stdout.take().context("git diff-tree has no stdout")?);
    let status = child.wait().context("waiting for git diff-tree")?;
    if !status.success() {
        bail!("git diff-tree failed ({status})");
    }
    digest
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_reader(mut reader: impl Read) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(hex(&hasher.finalize())),
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("hashing"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Token
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
pub struct LandToken(String);

impl std::fmt::Debug for LandToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LandToken([redacted])")
    }
}

impl LandToken {
    /// One trailing newline is dropped; anything else that is not visible ASCII is refused.
    pub fn parse(raw: &str) -> Result<Self> {
        let token = raw.strip_suffix('\n').map(|t| t.strip_suffix('\r').unwrap_or(t)).unwrap_or(raw);
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("token is empty or has whitespace, control or non-ASCII characters");
        }
        if token.len() < MIN_TOKEN_BYTES {
            bail!("token is shorter than {MIN_TOKEN_BYTES} characters");
        }
        Ok(Self(token.into()))
    }

    /// Read `path`, or [`DEFAULT_TOKEN_FILE`]. A caller-chosen file must be private to its owner;
    /// the default mount's mode is set by the platform, which the user cannot change.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let user_supplied = path.is_some();
        let path = path.unwrap_or(Path::new(DEFAULT_TOKEN_FILE));
        let shown = path.display();
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = options.open(path).with_context(|| format!("opening token file {shown} (symlinks are refused)"))?;
        let meta = file.metadata().with_context(|| format!("reading token file {shown}"))?;
        if !meta.is_file() {
            bail!("token file {shown} is not a regular file");
        }
        #[cfg(unix)]
        if user_supplied && std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
            bail!("token file {shown} is accessible to group or others (chmod 600 it)");
        }
        #[cfg(not(unix))]
        let _ = user_supplied;
        let mut raw = String::new();
        file.take(MAX_TOKEN_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|_| anyhow!("token file {shown} could not be read as text"))?;
        if raw.len() as u64 > MAX_TOKEN_BYTES {
            bail!("token file {shown} is over {MAX_TOKEN_BYTES} bytes");
        }
        Self::parse(&raw).with_context(|| format!("token file {shown}"))
    }
}

// ---------------------------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct LandMetadata {
    pub schema: String,
    pub repo: String,
    pub target_branch: String,
    pub change_id: String,
    pub base_commit: String,
    pub head_commit: String,
    pub head_tree: String,
    pub patch_sha256: String,
    pub bundle_sha256: String,
    pub bundle_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LandOutcome {
    Landed {
        commit_sha: String,
        receipt_sha256: String,
        ledger_ref: String,
    },
    Conflict {
        conflicts: Vec<ConflictEntry>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next: Option<String>,
    },
    GateFailed {
        checks: Vec<GateCheck>,
        summary: String,
    },
    PendingApproval {
        approval_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_url: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictEntry {
    pub path: String,
    pub kind: ConflictKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<ConflictSide>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ours: Option<ConflictSide>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theirs: Option<ConflictSide>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hunks: Option<Vec<ConflictHunk>>,
}

/// A kind this client does not know reads as `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    Content,
    ModifyDelete,
    AddAdd,
    Mode,
    DirectoryFile,
    Rename,
    Binary,
    Submodule,
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictSide {
    pub oid: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictHunk {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    pub ours: String,
    pub theirs: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateCheck {
    pub name: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

impl LandOutcome {
    fn http_code(&self) -> u16 {
        match self {
            Self::Landed { .. } => 200,
            Self::PendingApproval { .. } => 202,
            Self::Conflict { .. } => 409,
            Self::GateFailed { .. } => 422,
        }
    }

    fn well_formed(&self) -> bool {
        let oid = |s: &str| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
        let sha = |s: &str| s.len() == 64 && oid(s);
        match self {
            Self::Landed { commit_sha, receipt_sha256, ledger_ref } => {
                oid(commit_sha) && sha(receipt_sha256) && !ledger_ref.is_empty()
            }
            Self::Conflict { conflicts, .. } => conflicts
                .iter()
                .all(|c| [&c.base, &c.ours, &c.theirs].into_iter().flatten().all(|s| oid(&s.oid))),
            Self::GateFailed { checks, .. } => checks.iter().all(|c| c.log_sha256.as_deref().is_none_or(sha)),
            Self::PendingApproval { approval_id, .. } => !approval_id.is_empty(),
        }
    }
}

/// The request may have reached the Lander and no trustworthy answer came back.
#[derive(Debug, Clone)]
pub struct OutcomeUnknown {
    pub change_id: String,
    pub head_commit: String,
    pub base_commit: String,
    pub reason: String,
}

impl std::fmt::Display for OutcomeUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Naming the commits keeps a retry possible after a fetch shows the change in the base.
        write!(
            f,
            "outcome UNKNOWN: {}. The Lander may or may not have applied change {id}; retry with the same \
             change id (--change-id {id} --head {} --base {}).",
            self.reason,
            self.head_commit,
            self.base_commit,
            id = self.change_id
        )
    }
}

impl std::error::Error for OutcomeUnknown {}

// ---------------------------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------------------------

/// Make text from a server, repository or git safe for one terminal line.
fn clean(text: &str) -> String {
    text.chars()
        .filter_map(|c| match c {
            '\n' | '\t' => Some(' '),
            c if is_terminal_control(c) => None,
            c => Some(c),
        })
        .collect()
}

fn is_terminal_control(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Returns the URL to POST to and whether it is plain HTTP on loopback. Errors never echo the input,
/// which may carry a credential.
fn land_url(endpoint: &str) -> Result<(String, bool)> {
    let url = reqwest::Url::parse(endpoint).map_err(|_| anyhow!("invalid endpoint URL"))?;
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        bail!("endpoint URL must not carry userinfo, a query or a fragment");
    }
    let host = url.host_str().context("endpoint URL has no host")?;
    let loopback = host == "localhost"
        || host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    let plain = match url.scheme() {
        "https" => false,
        "http" if loopback => true,
        _ => bail!("endpoint must use https (http is allowed only for loopback hosts)"),
    };
    Ok((format!("{}/v1/land", url.as_str().trim_end_matches('/')), plain))
}

fn multipart(metadata: &LandMetadata, bundle: File) -> Result<(String, Vec<u8>)> {
    let json = serde_json::to_vec(metadata)?;
    let mut payload = Vec::new();
    bundle.take(MAX_BUNDLE_BYTES + 1).read_to_end(&mut payload).context("reading the bundle")?;
    if payload.len() as u64 > MAX_BUNDLE_BYTES {
        bail!("bundle is over the {MAX_BUNDLE_BYTES} byte limit");
    }
    if payload.len() as u64 != metadata.bundle_bytes || hex(&Sha256::digest(&payload)) != metadata.bundle_sha256 {
        bail!("bundle file does not match its metadata (size or SHA-256); nothing was sent");
    }
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    let boundary = loop {
        let candidate = format!("----AlexLand{}", uuid::Uuid::new_v4().simple());
        if !contains(&json, candidate.as_bytes()) && !contains(&payload, candidate.as_bytes()) {
            break candidate;
        }
    };
    let mut body = Vec::with_capacity(payload.len() + json.len() + 512);
    write!(
        body,
        "--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n"
    )?;
    body.extend_from_slice(&json);
    write!(
        body,
        "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"bundle\"; filename=\"{}.bundle\"\r\n\
         Content-Type: application/x-git-bundle\r\n\r\n",
        metadata.change_id
    )?;
    body.append(&mut payload);
    write!(body, "\r\n--{boundary}--\r\n")?;
    Ok((format!("multipart/form-data; boundary={boundary}"), body))
}

/// Submit with [`DEFAULT_TIMEOUT`]. No automatic retries: see [`OutcomeUnknown`].
pub async fn submit_land_bundle(
    endpoint_url: &str,
    token: &LandToken,
    bundle_path: &Path,
    metadata: &LandMetadata,
) -> Result<LandOutcome> {
    submit_land_bundle_with_timeout(endpoint_url, token, bundle_path, metadata, DEFAULT_TIMEOUT).await
}

pub async fn submit_land_bundle_with_timeout(
    endpoint_url: &str,
    token: &LandToken,
    bundle_path: &Path,
    metadata: &LandMetadata,
    timeout: Duration,
) -> Result<LandOutcome> {
    check_change_id(&metadata.change_id)?;
    if metadata.schema != LAND_SCHEMA {
        bail!("unsupported metadata schema");
    }
    let (url, plain) = land_url(endpoint_url)?;
    let bundle = File::open(bundle_path).context("opening the bundle")?;
    let (content_type, body) = multipart(metadata, bundle)?;

    alex_agentd::alex_llm::install_pq_provider();
    // Bundled WebPKI roots plus the system's, so an image without `ca-certificates` works too.
    let provider = rustls::crypto::CryptoProvider::get_default().context("no TLS provider is installed")?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("configuring TLS")?
        .with_root_certificates(alex_agentd::alex_llm::build_root_cert_store())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut builder = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .user_agent(concat!("alex-land/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(30))
        .tcp_keepalive(Duration::from_secs(60))
        .timeout(timeout);
    if plain {
        // A proxy would see the bearer token in clear text.
        builder = builder.no_proxy();
    }
    let client = builder.build().context("building the HTTP client")?;
    let unknown = |reason: String| OutcomeUnknown {
        change_id: metadata.change_id.clone(),
        head_commit: metadata.head_commit.clone(),
        base_commit: metadata.base_commit.clone(),
        reason,
    };

    let sent = client
        .post(url)
        .bearer_auth(&token.0)
        .header("Idempotency-Key", &metadata.change_id)
        .header("Accept", "application/json")
        .header("Content-Type", content_type)
        .body(body)
        .send()
        .await;
    let mut response = match sent {
        Ok(response) => response,
        Err(e) if e.is_connect() => {
            return Err(anyhow::Error::new(e.without_url()).context("could not connect to the Lander; nothing was sent"));
        }
        Err(e) if e.is_timeout() => return Err(unknown("timed out waiting for the Lander".into()).into()),
        Err(_) => return Err(unknown("the connection failed after sending began".into()).into()),
    };
    let code = response.status().as_u16();
    // These codes do not say whether the change was applied.
    let ambiguous = (200..300).contains(&code) || code == 408 || code >= 500;
    let fail = |reason: String, ambiguous: bool| -> anyhow::Error {
        if ambiguous { unknown(reason).into() } else { anyhow!(reason) }
    };

    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if bytes.len() + chunk.len() <= MAX_RESPONSE_BYTES => bytes.extend_from_slice(&chunk),
            Ok(Some(_)) => {
                return Err(fail(format!("HTTP {code} response is over {MAX_RESPONSE_BYTES} bytes"), ambiguous));
            }
            Ok(None) => break,
            Err(_) => return Err(fail(format!("connection lost while reading the HTTP {code} response"), ambiguous)),
        }
    }
    let text = String::from_utf8_lossy(&bytes);
    interpret(code, &text, token).map_err(|(reason, claims_success)| fail(reason, ambiguous || claims_success))
}

/// `text` without the token, which a server or proxy may echo back from the request headers. Text
/// that holds it in an escaped form is withheld whole.
fn hide_token(text: &str, token: &LandToken) -> String {
    let shown = text.replace(&*token.0, "[redacted]");
    // As `--json` prints it, since escaping a newline can spell a token that holds `\\n`.
    if holds_escaped(&Value::from(&*shown).to_string(), &token.0) {
        return "[withheld: it may contain the token]".into();
    }
    shown
}

/// Whether `token` shows up in `text` once JSON, C, HTML and URL escapes are undone, layer by layer.
/// Text still escaped after `MAX_ESCAPE_LAYERS` counts as holding it. Characters that `clean` drops
/// are ignored, as dropping them would join the token's parts.
fn holds_escaped(text: &str, token: &str) -> bool {
    let (mut text, mut plain_token) = (text.to_string(), token.to_string());
    for _ in 0..MAX_ESCAPE_LAYERS {
        text.retain(|c| !is_terminal_control(c));
        plain_token.retain(|c| !is_terminal_control(c));
        if text.contains(token) {
            return true;
        }
        let (next, next_token) = (unescape(&text), unescape(&plain_token));
        if next == text && next_token == plain_token {
            // Any backslash left escapes a character that needed none.
            return text.replace('\\', "").contains(&plain_token.replace('\\', ""));
        }
        (text, plain_token) = (next, next_token);
    }
    true
}

/// Undo one layer of escapes. What is not an escape stays as it is.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(['\\', '&', '%']) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let (c, len) = leading_escape(rest).unwrap_or((char::from(rest.as_bytes()[0]), 1));
        out.push(c);
        rest = &rest[len..];
    }
    out + rest
}

/// The character that the escape at the start of `text` stands for, and the escape's length.
fn leading_escape(text: &str) -> Option<(char, usize)> {
    let hex = |from: usize, to: usize| {
        let digits = text.get(from..to).filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))?;
        Some((code_point(u32::from_str_radix(digits, 16).ok()?), to))
    };
    match text.as_bytes() {
        [b'%', ..] => hex(1, 3),
        [b'\\', b'x', ..] => hex(2, 4),
        [b'\\', b'u', ..] => hex(2, 6),
        [b'\\', c @ (b'"' | b'\'' | b'/' | b'\\'), ..] => Some((char::from(*c), 2)),
        [b'\\', b'b', ..] => Some(('\u{8}', 2)),
        [b'\\', b'f', ..] => Some(('\u{c}', 2)),
        [b'\\', b'r', ..] => Some(('\r', 2)),
        [b'&', ..] => {
            let end = text.bytes().take(12).position(|b| b == b';')?;
            let c = match &text[1..end] {
                "quot" => '"',
                "apos" => '\'',
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                name => {
                    let number = name.strip_prefix('#')?;
                    code_point(match number.strip_prefix(['x', 'X']) {
                        Some(digits) => u32::from_str_radix(digits, 16).ok()?,
                        None => number.parse().ok()?,
                    })
                }
            };
            Some((c, end + 1))
        }
        _ => None,
    }
}

fn code_point(number: u32) -> char {
    char::from_u32(number).unwrap_or(char::REPLACEMENT_CHARACTER)
}

fn redact(value: &mut Value, token: &LandToken) {
    let hide = |s: &str| hide_token(s, token);
    match value {
        Value::String(s) => *s = hide(s),
        Value::Number(n) if n.to_string().contains(&*token.0) => *value = hide(&n.to_string()).into(),
        Value::Array(items) => items.iter_mut().for_each(|item| redact(item, token)),
        Value::Object(fields) => {
            *fields = std::mem::take(fields)
                .into_iter()
                .map(|(key, mut value)| {
                    redact(&mut value, token);
                    (hide(&key), value)
                })
                .collect();
        }
        _ => {}
    }
}

/// The start of a rejected body, without the token. JSON is decoded first, as escapes hide it.
fn redacted_excerpt(text: &str, token: &LandToken) -> String {
    let shown = match serde_json::from_str::<Value>(text) {
        Ok(mut value) => {
            redact(&mut value, token);
            value.to_string()
        }
        Err(_) => text.to_string(),
    };
    clean(&hide_token(&shown, token).chars().take(300).collect::<String>())
}

/// `Err` carries the message and whether the body claimed success despite being unacceptable.
fn interpret(code: u16, text: &str, token: &LandToken) -> Result<LandOutcome, (String, bool)> {
    let excerpt = || redacted_excerpt(text, token);
    if (300..400).contains(&code) {
        return Err((format!("HTTP {code}: redirects are refused; point --endpoint at the Lander itself"), false));
    }
    if ![200, 202, 409, 422].contains(&code) {
        return Err((format!("the Lander answered HTTP {code}: {}", excerpt()), false));
    }
    let claims_success = serde_json::from_str::<Value>(text).is_ok_and(|v| v["status"] == "landed");
    match serde_json::from_str::<LandOutcome>(text) {
        Ok(outcome) if outcome.http_code() != code => Err((
            format!("HTTP {code} contradicts the response status (expected {}): {}", outcome.http_code(), excerpt()),
            claims_success,
        )),
        Ok(outcome) if !outcome.well_formed() => {
            Err((format!("HTTP {code} response has a malformed hash or id: {}", excerpt()), claims_success))
        }
        Ok(outcome) => serde_json::to_value(outcome)
            .and_then(|mut value| {
                redact(&mut value, token);
                serde_json::from_value::<LandOutcome>(value)
            })
            .ok()
            .filter(LandOutcome::well_formed)
            .ok_or_else(|| (format!("HTTP {code} response could not be redacted"), claims_success)),
        Err(_) => Err((format!("HTTP {code} response is not a valid outcome: {}", excerpt()), claims_success)),
    }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

const HELP: &str = "USAGE:
  alex-serve land [OPTIONS] [HEAD]

Bundle the commits of HEAD that are not in the base and ask the Lander to merge, gate and advance
the target branch.

OPTIONS:
  --head <REV>            Revision to land (same as positional HEAD; default: HEAD)
  --base <REF>            Base ref for the merge base (default: origin/dev)
  --target-branch <NAME>  Branch to advance (default: dev)
  --repo-dir <DIR>        Repository (default: current directory)
  --repo <NAME>           Repository name sent to the Lander (default: from origin URL, else directory)
  --endpoint <URL>        Lander URL, https or loopback http (or ALEX_LAND_ENDPOINT)
  --token-file <PATH>     Bearer token file, mode 0600/0400 (default: /run/arca-secrets/arca_land_token)
  --change-id <ID>        Idempotency key; reuse it to retry safely (default: random UUID)
  --bundle-only <PATH>    Write the bundle and print metadata; no network, no token
  --dry-run               Build and verify a bundle in a temporary directory, print metadata; no network
  --allow-dirty           Proceed with uncommitted changes (they are not included)
  --force                 Let --bundle-only replace an existing file
  --timeout-secs <N>      Overall request timeout (default: 1800)
  --json                  Print exactly one JSON object on stdout
  -h, --help              Show this help

EXIT CODES:
  0  landed, bundle written or dry run ok
  1  any other failure, including an unknown outcome
  2  usage error
  3  merge conflict
  4  gate failed
  5  pending approval";

struct Args {
    head: Option<String>,
    base: String,
    target_branch: String,
    repo_dir: PathBuf,
    repo: Option<String>,
    endpoint: Option<String>,
    token_file: Option<PathBuf>,
    change_id: Option<String>,
    bundle_only: Option<PathBuf>,
    dry_run: bool,
    allow_dirty: bool,
    force: bool,
    timeout: Duration,
    help: bool,
}

/// Messages name flags only, never values: a mistyped argument may hold a secret.
fn parse_args(raw: &[String]) -> Result<Args> {
    let mut args = Args {
        head: None,
        base: "origin/dev".into(),
        target_branch: "dev".into(),
        repo_dir: ".".into(),
        repo: None,
        endpoint: None,
        token_file: None,
        change_id: None,
        bundle_only: None,
        dry_run: false,
        allow_dirty: false,
        force: false,
        timeout: DEFAULT_TIMEOUT,
        help: false,
    };
    let mut iter = raw.iter();
    while let Some(arg) = iter.next() {
        let mut value = || iter.next().cloned().with_context(|| format!("{arg} requires a value"));
        match arg.as_str() {
            "-h" | "--help" => args.help = true,
            "--json" => {}
            "--dry-run" => args.dry_run = true,
            "--allow-dirty" => args.allow_dirty = true,
            "--force" => args.force = true,
            "--head" if args.head.is_none() => args.head = Some(value()?),
            "--base" => args.base = value()?,
            "--target-branch" => args.target_branch = value()?,
            "--repo-dir" => args.repo_dir = value()?.into(),
            "--repo" => args.repo = Some(value()?),
            "--endpoint" => args.endpoint = Some(value()?),
            "--token-file" => args.token_file = Some(value()?.into()),
            "--change-id" => args.change_id = Some(value()?),
            "--bundle-only" => args.bundle_only = Some(value()?.into()),
            "--timeout-secs" => {
                let secs = value()?.parse::<u64>().ok().filter(|s| (1..=86_400).contains(s));
                args.timeout = Duration::from_secs(secs.context("--timeout-secs must be 1..=86400")?);
            }
            other if other == "--token" || other.starts_with("--token=") => {
                bail!("there is no --token flag: a token on the command line is visible to other processes; use --token-file <PATH>")
            }
            other if other.starts_with('-') && other != "--head" => {
                bail!("unknown flag `{}`", clean(other.split('=').next().unwrap_or(other)))
            }
            other if other != "--head" && args.head.is_none() => args.head = Some(other.into()),
            _ => bail!("more than one head revision given"),
        }
    }
    if args.dry_run && args.bundle_only.is_some() {
        bail!("--dry-run and --bundle-only are exclusive");
    }
    if let Some(id) = &args.change_id {
        check_change_id(id)?;
    }
    Ok(args)
}

/// Host-relative path of a remote URL (`owner/name`), or the last segment of a local one. Userinfo,
/// query and fragment are never part of the result.
fn repo_name_from_url(url: &str) -> Option<String> {
    let url = url.trim();
    let tidy = |path: &str| {
        let path = path.trim_matches('/');
        path.strip_suffix("/.git").unwrap_or(path).to_string()
    };
    // Local paths reveal the host's layout, so only their last segment is used.
    let last = |path: &str| tidy(path).rsplit(['/', '\\']).next().map(str::to_string);
    let path = if url.contains("://") {
        let parsed = reqwest::Url::parse(url).ok()?;
        if parsed.scheme() == "file" { last(parsed.path())? } else { tidy(parsed.path()) }
    } else {
        match url.split_once(':') {
            Some((host, path)) if host.len() > 1 && !host.contains('/') => tidy(path.split(['?', '#']).next()?),
            _ => last(url)?,
        }
    };
    let name = path.strip_suffix(".git").unwrap_or(&path);
    (!name.is_empty() && !name.contains('@') && name != "." && name != "..").then(|| name.to_string())
}

fn default_repo_name(repo_dir: &Path) -> Result<String> {
    let origin = git(repo_dir, &["config", "--get", "remote.origin.url"])?;
    if let Some(name) = repo_name_from_url(&String::from_utf8_lossy(&origin.stdout)) {
        return Ok(name);
    }
    let dir = git_path(repo_dir, &["rev-parse", "--show-toplevel"])
        .or_else(|_| fs::canonicalize(repo_dir).context("resolving --repo-dir"))?;
    Ok(dir.file_name().context("cannot name the repository; pass --repo")?.to_string_lossy().into_owned())
}

enum Failure {
    Usage(anyhow::Error),
    Other(anyhow::Error),
}

impl From<anyhow::Error> for Failure {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

struct Report {
    code: i32,
    human: String,
    json: Value,
}

/// `alex-serve land ...`; returns the process exit code.
pub async fn run_land_cmd(args: &[String]) -> Result<i32> {
    run_land_cmd_to(args, &mut std::io::stdout(), &mut std::io::stderr()).await
}

/// [`run_land_cmd`] with explicit output streams.
pub async fn run_land_cmd_to(
    raw: &[String],
    stdout: &mut (dyn Write + Send),
    stderr: &mut (dyn Write + Send),
) -> Result<i32> {
    let as_json = raw.iter().any(|a| a == "--json");
    let mut change_id = None;
    let report = match land(raw, &mut change_id, stderr).await {
        Ok(report) => report,
        Err(failure) => {
            let (code, error) = match failure {
                Failure::Usage(e) => (2, e),
                Failure::Other(e) => (1, e),
            };
            let message = format!("{error:#}");
            writeln!(stderr, "error: {message}")?;
            if code == 2 {
                writeln!(stderr, "Run `alex-serve land --help` for usage.")?;
            }
            Report {
                code,
                human: String::new(),
                json: json!({
                    "result": "error",
                    "error": message,
                    "outcome_unknown": error.downcast_ref::<OutcomeUnknown>().is_some(),
                    "change_id": change_id,
                }),
            }
        }
    };
    if as_json {
        let mut object = report.json;
        object["schema"] = CLI_SCHEMA.into();
        object["ok"] = (report.code == 0).into();
        object["exit_code"] = report.code.into();
        // serde_json escapes C0 only; escape DEL, C1 and bidi controls too, losslessly.
        let text: String = serde_json::to_string(&object)?
            .chars()
            .map(|c| if is_terminal_control(c) { format!("\\u{:04x}", c as u32) } else { c.to_string() })
            .collect();
        writeln!(stdout, "{text}")?;
    } else if !report.human.is_empty() {
        writeln!(stdout, "{}", report.human)?;
    }
    Ok(report.code)
}

async fn land(
    raw: &[String],
    change_id: &mut Option<String>,
    stderr: &mut (dyn Write + Send),
) -> Result<Report, Failure> {
    let args = parse_args(raw).map_err(Failure::Usage)?;
    if args.help {
        return Ok(Report { code: 0, human: HELP.into(), json: json!({"result": "help", "help": HELP}) });
    }
    if !args.repo_dir.is_dir() {
        let shown = clean(&args.repo_dir.display().to_string());
        return Err(Failure::Usage(anyhow!("--repo-dir `{shown}` is not a directory")));
    }
    let id = args.change_id.clone().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    *change_id = Some(id.clone());

    // Fail on the endpoint and token before spending time on a bundle.
    let remote = if args.dry_run || args.bundle_only.is_some() {
        None
    } else {
        let endpoint = args
            .endpoint
            .clone()
            .or_else(|| std::env::var("ALEX_LAND_ENDPOINT").ok().filter(|s| !s.is_empty()))
            .context("no endpoint: pass --endpoint <URL> or set ALEX_LAND_ENDPOINT")
            .map_err(Failure::Usage)?;
        land_url(&endpoint).map_err(Failure::Usage)?;
        Some((endpoint, LandToken::load(args.token_file.as_deref())?))
    };

    let branch = &args.target_branch;
    if branch.starts_with('-')
        || !git(&args.repo_dir, &["check-ref-format", &format!("refs/heads/{branch}")])?.status.success()
    {
        return Err(Failure::Usage(anyhow!("--target-branch is not a valid branch name")));
    }
    let repo = match &args.repo {
        Some(repo) => repo.clone(),
        None => default_repo_name(&args.repo_dir)?,
    };
    if repo.is_empty() || repo.len() > 255 || repo.chars().any(is_terminal_control) {
        return Err(Failure::Usage(anyhow!("repository name is empty, too long or has control characters")));
    }

    let scratch = Scratch::dir()?;
    let out = args.bundle_only.clone().unwrap_or_else(|| scratch.0.join("land.bundle"));
    let prepared = prepare_land_bundle(
        &args.repo_dir,
        &args.base,
        args.head.as_deref().unwrap_or("HEAD"),
        &out,
        &PrepareOptions { change_id: Some(id.clone()), allow_dirty: args.allow_dirty, force: args.force },
    )?;
    if !prepared.dirty_paths.is_empty() {
        writeln!(stderr, "warning: {} uncommitted path(s) are NOT included", prepared.dirty_paths.len())
            .map_err(anyhow::Error::from)?;
    }
    let metadata = prepared.metadata(&repo, branch);
    let counts = format!(
        "{} commit(s), {} file(s), {} byte bundle",
        prepared.commit_count,
        prepared.changed_files.len(),
        prepared.bundle_bytes
    );

    let Some((endpoint, token)) = remote else {
        let pretty = serde_json::to_string_pretty(&metadata).map_err(anyhow::Error::from)?;
        let (result, headline) = if args.dry_run {
            ("dry_run", "Dry run OK; nothing was sent.".to_string())
        } else {
            ("bundle_written", format!("Bundle written to {}; nothing was sent.", out.display()))
        };
        return Ok(Report {
            code: 0,
            human: format!("{headline}\n{counts}\n{pretty}"),
            json: json!({
                "result": result,
                "change_id": id,
                "metadata": metadata,
                "commit_count": prepared.commit_count,
                "changed_files": prepared.changed_files,
                "dirty_paths": prepared.dirty_paths,
                "bundle_path": args.bundle_only.map(|_| prepared.bundle_path),
            }),
        });
    };

    writeln!(stderr, "submitting change {id}: {counts}; waiting for the gate").map_err(anyhow::Error::from)?;
    let outcome =
        submit_land_bundle_with_timeout(&endpoint, &token, &prepared.bundle_path, &metadata, args.timeout).await?;
    let (code, human) = render(&outcome, &id, branch);
    let result = serde_json::to_value(&outcome).map_err(anyhow::Error::from)?;
    Ok(Report {
        code,
        human,
        json: json!({"result": result["status"], "change_id": id, "metadata": metadata, "outcome": result}),
    })
}

fn render(outcome: &LandOutcome, change_id: &str, branch: &str) -> (i32, String) {
    match outcome {
        LandOutcome::Landed { commit_sha, receipt_sha256, ledger_ref } => (
            0,
            format!(
                "Landed on {branch}: {commit_sha}\nchange id: {change_id}\nreceipt sha256: {receipt_sha256}\nledger: {}",
                clean(ledger_ref)
            ),
        ),
        LandOutcome::Conflict { conflicts, next } => {
            let mut text = format!("NOT merged: {} conflict(s) with {branch} (change {change_id})", conflicts.len());
            for c in conflicts {
                let kind = serde_json::to_value(c.kind).ok();
                let kind = kind.as_ref().and_then(Value::as_str).unwrap_or("other");
                text.push_str(&format!("\n  {kind}: {}", clean(&c.path)));
            }
            if let Some(next) = next {
                text.push_str(&format!("\nnext: {}", clean(next)));
            }
            (3, text)
        }
        LandOutcome::GateFailed { checks, summary } => {
            let mut text = format!("NOT merged: gate failed (change {change_id}): {}", clean(summary));
            for c in checks {
                text.push_str(&format!("\n  {} {}", if c.passed { "pass" } else { "FAIL" }, clean(&c.name)));
                if let Some(exit) = c.exit_code {
                    text.push_str(&format!(" (exit {exit})"));
                }
                if let Some(s) = &c.summary {
                    text.push_str(&format!(": {}", clean(s)));
                }
            }
            (4, text)
        }
        LandOutcome::PendingApproval { approval_id, approval_url } => {
            let mut text = format!(
                "Pending approval {} (change {change_id}); {branch} has not changed.",
                clean(approval_id)
            );
            if let Some(url) = approval_url {
                text.push_str(&format!("\napprove at: {}", clean(url)));
            }
            (5, text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA1: &str = "0123456789012345678901234567890123456789";
    const SHA256: &str = "0123456789012345678901234567890123456789012345678901234567890123";

    #[test]
    fn change_ids() {
        for good in ["a", "A1._-x", &"a".repeat(128)] {
            assert!(check_change_id(good).is_ok(), "{good}");
        }
        for bad in ["", "-a", ".a", "a..b", "a.", "a.lock", "a/b", "a b", "á", &"a".repeat(129)] {
            assert!(check_change_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn endpoints() {
        for ok in ["https://lander.example", "http://127.0.0.1:9", "http://127.8.8.8", "http://[::1]:9/x/", "http://LocalHost"] {
            assert!(land_url(ok).is_ok(), "{ok}");
        }
        assert_eq!(land_url("https://h.example/p/").unwrap().0, "https://h.example/p/v1/land");
        for bad in [
            "http://lander.example",
            "http://0.0.0.0:9",
            "http://127.0.0.1.example",
            "http://localhost.example",
            "http://[::ffff:127.0.0.1]",
            "ftp://127.0.0.1",
            "https://user:s3cret@h.example",
            "https://s3cret@h.example",
            "https://h.example/?t=s3cret",
            "https://h.example/#s3cret",
            "s3cret",
        ] {
            let err = format!("{:#}", land_url(bad).unwrap_err());
            assert!(!err.contains("s3cret"), "{err}");
        }
    }

    #[test]
    fn only_a_consistent_landed_response_is_success() {
        let token = LandToken::parse("tok-secret-value").unwrap();
        let landed = format!(r#"{{"status":"landed","commit_sha":"{SHA1}","receipt_sha256":"{SHA256}","ledger_ref":"l","x":1}}"#);
        assert!(matches!(interpret(200, &landed, &token), Ok(LandOutcome::Landed { .. })));
        for code in [201, 202, 204, 301, 400, 409, 422, 500] {
            assert!(interpret(code, &landed, &token).is_err(), "{code}");
        }
        for body in [
            String::new(),
            "{}".into(),
            "[]".into(),
            landed.replace("landed", "merged"),
            landed.replace("landed", "Landed"),
            landed.replace(SHA1, "abc"),
            landed.replace(SHA1, &"g".repeat(40)),
            landed.replace(SHA256, SHA1),
            landed.replace(r#""l""#, r#""""#),
            landed.replace(r#""x":1"#, r#""status":"conflict""#),
            format!("{landed}{landed}"),
        ] {
            assert!(interpret(200, &body, &token).is_err(), "{body}");
        }
        let kinds = r#"{"status":"conflict","conflicts":[{"path":"a","kind":"from_the_future"}]}"#;
        let Ok(LandOutcome::Conflict { conflicts, next: None }) = interpret(409, kinds, &token) else {
            panic!("conflict expected");
        };
        assert_eq!(conflicts[0].kind, ConflictKind::Other);
        let bad_oid = r#"{"status":"conflict","conflicts":[{"path":"a","kind":"content","ours":{"oid":"x","mode":"100644"}}]}"#;
        assert!(interpret(409, bad_oid, &token).is_err());
    }

    #[test]
    fn tokens_are_redacted_and_validated() {
        let token = LandToken::parse("tok-secret-value\n").unwrap();
        assert_eq!(token.0, "tok-secret-value");
        assert_eq!(format!("{token:?}"), "LandToken([redacted])");
        for bad in ["", "\n", "short-1", "a b", "a\n\n", "a\tb", " a", "a\u{7f}", "é"] {
            assert!(LandToken::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn no_character_that_clean_drops_can_hide_the_token() {
        let token = LandToken::parse("abcd-0123").unwrap();
        let dropped: Vec<char> = ('\0'..='\u{ffff}').filter(|c| clean(&c.to_string()).is_empty()).collect();
        assert!(dropped.len() > 60);
        for c in dropped {
            let text = format!("ab{c}cd-0123");
            for body in [text.clone(), json!({ "error": text }).to_string()] {
                let shown = redacted_excerpt(&body, &token);
                assert!(shown.contains("withheld"), "{c:?}: {shown}");
            }
        }
    }

    #[test]
    fn a_hash_damaged_by_redaction_is_not_success() {
        let landed = format!(r#"{{"status":"landed","commit_sha":"{SHA1}","receipt_sha256":"{SHA256}","ledger_ref":"l"}}"#);
        let token = LandToken::parse(&SHA1[..8]).unwrap();
        let (reason, claims_success) = interpret(200, &landed, &token).unwrap_err();
        assert!(claims_success && !reason.contains(&*token.0), "{reason}");
    }

    #[test]
    fn a_numeric_token_is_redacted_from_json_numbers() {
        let token = LandToken::parse("1234567890").unwrap();
        for body in [r#"{"token":1234567890}"#, r#"[[-1234567890]]"#, "1234567890", "bad 1234567890"] {
            let shown = redacted_excerpt(body, &token);
            assert!(shown.contains("[redacted]") && !shown.contains(&*token.0), "{shown}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn token_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::dir().unwrap();
        let path = dir.0.join("t");
        fs::write(&path, "tok-secret-value\r\n").unwrap();
        let set = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        for mode in [0o644, 0o640, 0o604, 0o660] {
            set(mode);
            assert!(LandToken::load(Some(&path)).is_err(), "{mode:o}");
        }
        for mode in [0o600, 0o400] {
            set(mode);
            assert_eq!(LandToken::load(Some(&path)).unwrap().0, "tok-secret-value");
        }
        std::os::unix::fs::symlink(&path, dir.0.join("link")).unwrap();
        assert!(LandToken::load(Some(&dir.0.join("link"))).is_err());
        assert!(LandToken::load(Some(&dir.0)).is_err());
        assert!(LandToken::load(Some(&dir.0.join("absent"))).is_err());
        let big = dir.0.join("big");
        fs::write(&big, "a".repeat(MAX_TOKEN_BYTES as usize + 1)).unwrap();
        fs::set_permissions(&big, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(LandToken::load(Some(&big)).is_err());
    }

    #[test]
    fn repo_names_never_carry_credentials() {
        for (url, name) in [
            ("https://user:s3cret@host.example/org/repo.git", "org/repo"),
            ("https://host.example/org/sub/repo/?access_token=s3cret", "org/sub/repo"),
            ("ssh://git@host.example:22/org/repo", "org/repo"),
            ("git@host.example:org/repo.git", "org/repo"),
            ("/srv/mirrors/repo.git", "repo"),
            ("/srv/mirrors/repo/.git/", "repo"),
            ("file:///srv/mirrors/repo/.git", "repo"),
        ] {
            assert_eq!(repo_name_from_url(url).as_deref(), Some(name), "{url}");
        }
        for url in ["", "https://host.example", "https://u:12/34@host.example/o/r", "https://u:pa/ss@host.example/o/r"] {
            assert_eq!(repo_name_from_url(url), None, "{url}");
        }
    }

    #[test]
    fn terminal_controls_are_stripped() {
        assert_eq!(clean("a\x1b[31mb\r\nc\u{9b}d\u{202e}e\x07"), "a[31mb cde");
    }

    #[test]
    fn usage_errors_do_not_echo_values() {
        for args in [vec!["--token", "s3cret"], vec!["--token=s3cret"], vec!["--tokn=s3cret"], vec!["a", "s3cret"]] {
            let args: Vec<String> = args.into_iter().map(String::from).collect();
            let err = format!("{:#}", parse_args(&args).err().expect("usage error"));
            assert!(!err.contains("s3cret"), "{err}");
        }
    }
}
