//! The instance's self repository. Its WORK TREE lives on the instance's state volume
//! (guest `/rth/self-repo`), so the evolving guest can edit sources there; its GIT DIR
//! (objects, refs, index, config) lives in the controller store on the host, outside the
//! guest's write authority. Host git always runs with explicit `--git-dir`/`--work-tree`,
//! no system/global config, and a controller-written local config, so nothing the guest can
//! write (a `.git/` or `.git` file in the work tree, `.gitattributes`, `.gitmodules`) is read
//! as configuration: no fsmonitor, filter, textconv, external diff, pager, editor, ssh,
//! credential or signing helper defined by the guest can run on the host. Attributes in the
//! work tree can only name drivers; no driver is defined, so they do nothing.
//!
//! It is never part of an artifact. Activation, restart and rollback never run a git command
//! that moves HEAD or touches the work tree; they only read a snapshot. The pin (git path +
//! version, git dir, initial commit, initial source identity) lives in the controller store.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::durable::{sha256_file, sha256_hex, utc_ms, write_atomic};
use crate::record::RepoSnapshot;
use crate::source::{IMPORT_ROOTS, SourceIdentity, collect, collect_reporting, denied, digest_files};

pub const PIN_FILE: &str = "selfrepo.json";
pub const GUEST_DIR: &str = "/rth/self-repo";
const GITIGNORE: &str = "# Never staged into the self-repo (controller deny rules mirror this).\n\
target/\nnode_modules/\nvendor/\nbrain/\nbench/\nfixtures/\nprivate/\naudit/\n.env*\n*secret*\n*credential*\n\
*.wav\n*.pcm\n*.raw\n*.flac\n*.mp3\n*.ogg\n*.opus\n*.m4a\n*.pem\n*.key\n*.p12\n*.pfx\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPin {
    pub git_path: String,
    pub git_version: String,
    /// Work tree on the state volume (guest-writable, untrusted as configuration).
    pub repo_dir: String,
    /// Git dir in the controller store (trusted).
    pub git_dir: String,
    pub guest_dir: String,
    pub initial_commit: String,
    pub initial_source: SourceIdentity,
    pub created_utc_ms: u64,
}

pub struct Git {
    path: PathBuf,
    version: String,
}

impl Git {
    /// `RTH_GIT` or `/usr/bin/git`.
    pub fn locate() -> Result<Git> {
        let path = std::env::var_os("RTH_GIT").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/usr/bin/git"));
        let out = Command::new(&path).arg("--version").env_clear().env("PATH", "/usr/bin:/bin").output().with_context(|| format!("running {}", path.display()))?;
        if !out.status.success() {
            bail!("{} --version failed", path.display());
        }
        Ok(Git { path, version: String::from_utf8_lossy(&out.stdout).trim().to_string() })
    }

    /// The git recorded at init, or an error if the host's git changed since.
    pub fn pinned(pin: &RepoPin) -> Result<Git> {
        let git = Git::locate()?;
        if git.path.display().to_string() != pin.git_path || git.version != pin.git_version {
            bail!("git is {} {:?}, the self-repo is pinned to {} {:?}", git.path.display(), git.version, pin.git_path, pin.git_version);
        }
        Ok(git)
    }

    /// git over the trusted git dir and the untrusted work tree: empty environment, no
    /// system/global config, HOME in the trusted dir, and every helper disabled explicitly
    /// on top (defence in depth; the trusted local config defines none of them anyway).
    fn cmd(&self, r: &Repo) -> Command {
        let mut c = Command::new(&self.path);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &r.git_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_PAGER", "cat")
            .env("GIT_EDITOR", "false")
            .env("GIT_ASKPASS", "false")
            .env("GIT_SSH_COMMAND", "false")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_CEILING_DIRECTORIES", "/")
            // A path named `x*.rs` means that file, never a glob over its siblings.
            .env("GIT_LITERAL_PATHSPECS", "1")
            .env("LC_ALL", "C")
            .current_dir(&r.git_dir)
            .arg(format!("--git-dir={}", r.git_dir.display()))
            .arg(format!("--work-tree={}", r.work_tree.display()))
            .args(["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false"])
            .args(["-c", "core.attributesFile=/dev/null", "-c", "core.pager=cat", "-c", "core.editor=false", "-c", "core.sshCommand=false"])
            .args(["-c", "credential.helper=", "-c", "diff.external=", "-c", "gpg.program=false", "-c", "commit.gpgSign=false"])
            .args(["-c", "submodule.recurse=false", "-c", "protocol.allow=never", "-c", "core.symlinks=true", "-c", "core.autocrlf=false"])
            .args(["-c", "user.name=rth-controller", "-c", "user.email=controller@rth.invalid", "-c", "init.defaultBranch=main"]);
        c
    }

    fn run(&self, r: &Repo, args: &[&str]) -> Result<Vec<u8>> {
        self.run_in(r, None, args)
    }

    /// `run`, against `index` instead of the repository's own index when given.
    fn run_in(&self, r: &Repo, index: Option<&Path>, args: &[&str]) -> Result<Vec<u8>> {
        let mut c = self.cmd(r);
        if let Some(i) = index {
            c.env("GIT_INDEX_FILE", i);
        }
        let out = c.args(args).output().with_context(|| format!("git {args:?}"))?;
        if !out.status.success() {
            bail!("git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(out.stdout)
    }

    fn run_s(&self, r: &Repo, args: &[&str]) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.run(r, args)?).trim().to_string())
    }
}

/// The trusted git dir and the untrusted work tree it describes.
pub struct Repo {
    pub git_dir: PathBuf,
    pub work_tree: PathBuf,
}

impl RepoPin {
    pub fn repo(&self) -> Repo {
        Repo { git_dir: PathBuf::from(&self.git_dir), work_tree: PathBuf::from(&self.repo_dir) }
    }
}

/// The only local config the git dir ever has; rewritten before every operation so nothing
/// else (e.g. a stray manual edit) can accumulate there.
const TRUSTED_CONFIG: &str = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n";

fn reset_config(r: &Repo) -> Result<()> {
    write_atomic(&r.git_dir.join("config"), TRUSTED_CONFIG.as_bytes())?;
    // Info attributes would be trusted; keep them empty.
    let info = r.git_dir.join("info");
    std::fs::create_dir_all(&info)?;
    write_atomic(&info.join("attributes"), b"")?;
    Ok(())
}

/// Create the self-repo: work tree at `repo_dir` (state volume) from the allowlisted sources
/// under `source_root`, git dir and pin in `pin_dir` (controller store). Refuses an existing
/// non-empty work tree or git dir.
pub fn init(pin_dir: &Path, repo_dir: &Path, source_root: &Path) -> Result<RepoPin> {
    if repo_dir.exists() && std::fs::read_dir(repo_dir)?.next().is_some() {
        bail!("{} already exists and is not empty", repo_dir.display());
    }
    let git = Git::locate()?;
    let files = collect(source_root)?;
    let digest = digest_files(&files)?;
    std::fs::create_dir_all(repo_dir)?;
    for (rel, abs) in &files {
        let dst = repo_dir.join(rel);
        std::fs::create_dir_all(dst.parent().expect("has parent"))?;
        std::fs::copy(abs, &dst)?;
    }
    std::fs::write(repo_dir.join(".gitignore"), GITIGNORE)?;
    let git_dir = pin_dir.join("self-repo.git");
    if git_dir.exists() {
        bail!("{} already exists", git_dir.display());
    }
    std::fs::create_dir_all(&git_dir)?;
    let r = Repo { git_dir: git_dir.canonicalize()?, work_tree: repo_dir.canonicalize()? };
    git.run(&r, &["init", "-q"])?;
    reset_config(&r)?;
    let mut paths: Vec<String> = files.iter().map(|(r, _)| r.clone()).collect();
    paths.push(".gitignore".into());
    stage(&git, &r, &paths)?;
    let msg = format!(
        "rth self-repo: initial source import\n\nSource-Kind: unversioned-workspace\nSource-Path: {}\nSource-Digest: sha256:{digest}\nSource-Files: {}\n",
        source_root.display(),
        files.len()
    );
    git.run(&r, &["commit", "-q", "-m", &msg])?;
    let head = git.run_s(&r, &["rev-parse", "HEAD"])?;
    let pin = RepoPin {
        git_path: git.path.display().to_string(),
        git_version: git.version.clone(),
        repo_dir: r.work_tree.display().to_string(),
        git_dir: r.git_dir.display().to_string(),
        guest_dir: GUEST_DIR.into(),
        initial_commit: head.clone(),
        initial_source: SourceIdentity {
            kind: "unversioned-workspace".into(),
            path: source_root.display().to_string(),
            digest,
            files: files.len() as u64,
            commit: Some(head),
            note: "allowlisted import (Cargo.toml, Cargo.lock, rust-toolchain.toml, crates/), deny rules applied".into(),
        },
        created_utc_ms: utc_ms(),
    };
    std::fs::create_dir_all(pin_dir)?;
    write_atomic(&pin_dir.join(PIN_FILE), &serde_json::to_vec_pretty(&pin)?)?;
    Ok(pin)
}

pub fn load_pin(pin_dir: &Path) -> Result<Option<RepoPin>> {
    match std::fs::read(pin_dir.join(PIN_FILE)) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Stage exactly these paths, after the deny rules; then re-check what git staged.
fn stage(git: &Git, repo: &Repo, paths: &[String]) -> Result<()> {
    for p in paths {
        if let Some(why) = denied(Path::new(p)) {
            bail!("refusing to stage {p}: {why}");
        }
    }
    for chunk in paths.chunks(200) {
        let mut args = vec!["add", "--"];
        args.extend(chunk.iter().map(String::as_str));
        git.run(repo, &args)?;
    }
    let staged = git.run_s(repo, &["diff", "--cached", "--name-only"])?;
    for p in staged.lines() {
        if let Some(why) = denied(Path::new(p)) {
            git.run(repo, &["reset", "-q", "--", p])?;
            bail!("{p} was staged but is denied ({why}); unstaged it");
        }
    }
    Ok(())
}

/// Commit exactly `paths` (relative to the repo). No `add -A`, ever.
pub fn commit(pin: &RepoPin, paths: &[String], message: &str) -> Result<String> {
    if paths.is_empty() {
        bail!("name the paths to commit");
    }
    let git = Git::pinned(pin)?;
    let repo = pin.repo();
    bind_work_tree(&repo)?;
    reset_config(&repo)?;
    stage(&git, &repo, paths)?;
    git.run(&repo, &["commit", "-q", "-m", message])?;
    git.run_s(&repo, &["rev-parse", "HEAD"])
}

/// HEAD plus a digest of everything uncommitted (status, tracked diff, untracked contents).
pub fn snapshot(pin: &RepoPin) -> Result<RepoSnapshot> {
    let git = Git::pinned(pin)?;
    let repo = pin.repo();
    reset_config(&repo)?;
    let head = git.run_s(&repo, &["rev-parse", "HEAD"])?;
    let status = git.run(&repo, &["status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=all"])?;
    let diff = git.run(&repo, &["diff", "HEAD", "--binary", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all"])?;
    let mut dirty_paths = Vec::new();
    let mut material = status.clone();
    material.extend_from_slice(&diff);
    for entry in status.split(|b| *b == 0).filter(|e| e.len() > 3) {
        let s = String::from_utf8_lossy(entry);
        let (code, path) = s.split_at(3);
        dirty_paths.push(path.to_string());
        if code.starts_with("??") {
            // A symlink is hashed by its target string, never followed onto the host.
            let p = repo.work_tree.join(path);
            let h = match std::fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => sha256_hex(std::fs::read_link(&p).unwrap_or_default().to_string_lossy().as_bytes()),
                Ok(m) if m.is_file() => sha256_file(&p).unwrap_or_default(),
                _ => String::new(),
            };
            material.extend_from_slice(format!("\0untracked {path} {h}").as_bytes());
        }
    }
    Ok(RepoSnapshot { head, dirty: !dirty_paths.is_empty(), dirty_paths, dirty_sha256: sha256_hex(&material) })
}

/// `<sha> <subject>` per commit, newest first.
pub fn log(pin: &RepoPin) -> Result<Vec<String>> {
    let git = Git::pinned(pin)?;
    let repo = pin.repo();
    reset_config(&repo)?;
    Ok(git.run_s(&repo, &["log", "--format=%H %s", "--no-show-signature"])?.lines().map(String::from).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorKind {
    Human,
    Agent,
    Harness,
}

/// Who ran an import. Provenance only (council/12 decision 6): a trailer, never the git
/// author, never authority; approval still binds to the exact candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub kind: ActorKind,
    pub name: String,
    pub model: Option<String>,
}

impl Actor {
    /// `kind/name`, e.g. `human/felipe`.
    pub fn parse(s: &str, model: Option<String>) -> Result<Actor> {
        let (kind, name) = s.split_once('/').context("actor is kind/name, e.g. human/felipe")?;
        let kind = match kind {
            "human" => ActorKind::Human,
            "agent" => ActorKind::Agent,
            "harness" => ActorKind::Harness,
            k => bail!("actor kind {k:?} is not human, agent or harness"),
        };
        Ok(Actor { kind, name: name.into(), model })
    }

    fn kind_str(&self) -> &'static str {
        match self.kind {
            ActorKind::Human => "human",
            ActorKind::Agent => "agent",
            ActorKind::Harness => "harness",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// The new commit; `None` when nothing changed and no commit was made.
    pub head: Option<String>,
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
    /// Denied paths found in the source (topmost only) and why; never copied or staged.
    pub skipped_denied: Vec<(String, String)>,
    pub source_digest: String,
    pub files: u64,
}

/// A trailer value: one non-empty token, so it cannot end the trailer block or add a line.
fn check_token(what: &str, s: &str, slash_ok: bool) -> Result<()> {
    if s.is_empty() || s.chars().any(|c| c.is_whitespace() || c.is_control() || (c == '/' && !slash_ok)) {
        bail!("{what} {s:?} must be one non-empty token{}", if slash_ok { "" } else { " without '/'" });
    }
    Ok(())
}

/// Refuse when an existing component of `rel` under the work tree is a symlink, so nothing the
/// controller writes or removes there is redirected outside it. The last component is checked
/// only when `last` (a replaced or removed entry is unlinked by name, never followed).
fn refuse_symlinks(work_tree: &Path, rel: &str, last: bool) -> Result<()> {
    let comps: Vec<&str> = rel.split('/').collect();
    let n = if last { comps.len() } else { comps.len() - 1 };
    let mut p = work_tree.to_path_buf();
    for c in &comps[..n] {
        p.push(c);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => bail!("refusing to import through {}: it is a symlink in the work tree", p.display()),
            Ok(_) => {}
            // Absent: nothing below it exists either.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e).with_context(|| format!("stat {}", p.display())),
        }
    }
    Ok(())
}

fn in_roots(rel: &str) -> bool {
    rel.split('/').next().is_some_and(|c| IMPORT_ROOTS.contains(&c))
}

/// A path the import may name in the work tree, the index and the tree: plain components only,
/// no separator other than `/`, under the import roots, not denied.
fn check_rel(rel: &str) -> Result<()> {
    if rel.contains('\\') || !Path::new(rel).components().all(|c| matches!(c, std::path::Component::Normal(_))) || !in_roots(rel) {
        bail!("{rel:?} is not a plain path under {IMPORT_ROOTS:?}");
    }
    if let Some(why) = denied(Path::new(rel)) {
        bail!("{rel} is denied ({why})");
    }
    Ok(())
}

/// The source must be a readable workspace: a directory with a regular `Cargo.toml` and a real
/// `crates/` directory. A typo, an unmounted volume, an empty or wrong directory, or a symlinked
/// `crates/` is never read as an intentional empty import that deletes everything.
fn check_workspace(source_root: &Path) -> Result<PathBuf> {
    let root = source_root.canonicalize().with_context(|| format!("source {}", source_root.display()))?;
    if !std::fs::metadata(&root)?.is_dir() {
        bail!("source {} is not a directory", root.display());
    }
    for (name, dir) in [("Cargo.toml", false), ("crates", true)] {
        let m = std::fs::symlink_metadata(root.join(name)).with_context(|| format!("source {} is not a workspace: {name}", root.display()))?;
        // Exactly a regular file / a directory: a socket, FIFO or device is neither (Astra R3-1),
        // and is never opened to find out.
        if !(if dir { m.is_dir() } else { m.is_file() }) || m.file_type().is_symlink() {
            bail!("source {}/{name} is not a real {}", root.display(), if dir { "directory" } else { "file" });
        }
    }
    Ok(root)
}

/// `ls-tree -r -z --full-tree <treeish>`: path → (mode, blob sha).
fn tree_entries(git: &Git, repo: &Repo, treeish: &str) -> Result<std::collections::BTreeMap<String, (String, String)>> {
    let mut out = std::collections::BTreeMap::new();
    for rec in git.run(repo, &["ls-tree", "-r", "-z", "--full-tree", treeish])?.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let rec = std::str::from_utf8(rec).context("a tracked path is not UTF-8")?;
        let (meta, path) = rec.split_once('\t').context("unexpected ls-tree output")?;
        let mut m = meta.split(' ');
        let (mode, sha) = (m.next().unwrap_or_default(), m.nth(1).unwrap_or_default());
        out.insert(path.to_string(), (mode.to_string(), sha.to_string()));
    }
    Ok(out)
}

/// Every non-directory entry under `rel` in the work tree, without following symlinks and
/// skipping only what the controller's own deny rules exclude (never guest ignore rules).
fn walk_work_tree(work_tree: &Path, rel: &str, out: &mut Vec<String>) -> Result<()> {
    if denied(Path::new(rel)).is_some() {
        return Ok(());
    }
    let p = work_tree.join(rel);
    let m = match std::fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("stat {}", p.display())),
    };
    if m.is_dir() {
        for entry in std::fs::read_dir(&p).with_context(|| format!("reading {}", p.display()))? {
            let name = entry?.file_name();
            let name = name.to_str().with_context(|| format!("{rel}/{name:?} in the work tree is not UTF-8"))?;
            walk_work_tree(work_tree, &format!("{rel}/{name}"), out)?;
        }
    } else {
        out.push(rel.to_string());
    }
    Ok(())
}

/// git's executable bit (`S_IXUSR`, as `core.filemode` reads it).
fn exec_bit(m: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode() & 0o100 != 0
}

/// Uncommitted work under the import roots, judged by raw bytes, type and executable bit against
/// HEAD: an entry HEAD does not track, a tracked entry that differs, or a tracked entry that is
/// gone. `git status` is not used: guest ignore rules hide files from it (Astra I-R2) and guest
/// attributes change what it compares, so it would report a file the import wrote byte-exact
/// as modified and block every later import.
fn uncommitted_under_roots(git: &Git, repo: &Repo, head: &std::collections::BTreeMap<String, (String, String)>) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for top in IMPORT_ROOTS {
        walk_work_tree(&repo.work_tree, top, &mut found)?;
    }
    let mut dirty = Vec::new();
    let mut files = Vec::new();
    for rel in &found {
        let Some((mode, sha)) = head.get(rel) else {
            dirty.push(rel.clone());
            continue;
        };
        let p = repo.work_tree.join(rel);
        let m = std::fs::symlink_metadata(&p)?;
        match mode.as_str() {
            "120000" if m.file_type().is_symlink() => {
                use std::os::unix::ffi::OsStrExt;
                if git.run(repo, &["cat-file", "blob", sha])? != std::fs::read_link(&p)?.as_os_str().as_bytes() {
                    dirty.push(rel.clone());
                }
            }
            "100644" | "100755" if m.is_file() && exec_bit(&m) == (mode == "100755") => files.push((rel, p.display().to_string(), sha)),
            _ => dirty.push(rel.clone()),
        }
    }
    for chunk in files.chunks(200) {
        let mut args = vec!["hash-object", "--no-filters", "--"];
        args.extend(chunk.iter().map(|(_, abs, _)| abs.as_str()));
        let shas = git.run_s(repo, &args)?;
        for ((rel, _, want), got) in chunk.iter().zip(shas.lines()) {
            if got != *want {
                dirty.push((*rel).clone());
            }
        }
    }
    let present: HashSet<&String> = found.iter().collect();
    dirty.extend(head.keys().filter(|p| in_roots(p) && denied(Path::new(p)).is_none() && !present.contains(p)).cloned());
    dirty.sort();
    Ok(dirty)
}

/// The import's private capture area in the controller store (the guest cannot write there);
/// removed when the import ends, whatever the outcome.
struct Capture(PathBuf);

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One source file as captured: read once from the workspace, then only ever read back from
/// the capture, so the digest, the committed blob and the work-tree bytes are the same bytes.
struct Captured {
    rel: String,
    path: PathBuf,
    mode: &'static str,
    sha: String,
}

/// The pinned work tree, bound for one operation: the device and inode it names, after checking
/// that every component of its path from `/` is a real directory. The pin records the canonical
/// path, so a symlink anywhere on it (the root or an ancestor replaced) is a substitution, never
/// followed and never accepted as the work tree's new home (Astra R2-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bound(u64, u64);

fn bind_work_tree(repo: &Repo) -> Result<Bound> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    let mut p = PathBuf::new();
    let mut bound = None;
    for c in repo.work_tree.components() {
        match c {
            Component::RootDir => p.push("/"),
            Component::Normal(n) => {
                p.push(n);
                let m = std::fs::symlink_metadata(&p).with_context(|| format!("stat {}", p.display()))?;
                if m.file_type().is_symlink() || !m.is_dir() {
                    bail!("{} on the pinned work tree path {} is not a real directory; refusing", p.display(), repo.work_tree.display());
                }
                bound = Some(Bound(m.dev(), m.ino()));
            }
            _ => bail!("the pinned work tree path {} is not absolute and plain", repo.work_tree.display()),
        }
    }
    bound.context("empty work tree path")
}

/// The work tree is still the directory bound at the start, on a symlink-free path.
fn check_bound(repo: &Repo, bound: Bound) -> Result<()> {
    if bind_work_tree(repo)? != bound {
        bail!("the work tree at {} was replaced during the operation; refusing", repo.work_tree.display());
    }
    Ok(())
}

/// Remove the now-empty directories above `rel`, nearest first; stop at the first non-empty one.
fn prune_empty_parents(work_tree: &Path, rel: &str) {
    let mut dir = Path::new(rel).parent();
    while let Some(d) = dir.filter(|d| !d.as_os_str().is_empty()) {
        if std::fs::remove_dir(work_tree.join(d)).is_err() {
            break;
        }
        dir = d.parent();
    }
}

/// Put every touched path back to its `head` entry, newest first (so a file↔directory change
/// unwinds in order), then report what still differs from `head` under the roots, measured,
/// not assumed. If the work tree was replaced, nothing is written and every touched path is
/// reported.
fn rollback(git: &Git, repo: &Repo, bound: Bound, head: &std::collections::BTreeMap<String, (String, String)>, applied: &[&str]) -> Vec<String> {
    if check_bound(repo, bound).is_err() {
        return applied.iter().map(|p| p.to_string()).collect();
    }
    for p in applied.iter().rev() {
        let dst = repo.work_tree.join(p);
        let _ = (|| -> Result<()> {
            refuse_symlinks(&repo.work_tree, p, false)?;
            match head.get(*p) {
                None => {
                    match std::fs::remove_file(&dst) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                        _ => {}
                    }
                    prune_empty_parents(&repo.work_tree, p);
                }
                Some((mode, sha)) => {
                    // A directory left here by a later path (file↔directory) goes first, if empty.
                    if std::fs::symlink_metadata(&dst).is_ok_and(|m| m.is_dir()) {
                        std::fs::remove_dir(&dst)?;
                    }
                    let blob = git.run(repo, &["cat-file", "blob", sha])?;
                    if mode == "120000" {
                        use std::os::unix::ffi::OsStrExt;
                        std::fs::create_dir_all(dst.parent().expect("has parent"))?;
                        let _ = std::fs::remove_file(&dst);
                        std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(&blob), &dst)?;
                    } else {
                        write_fresh(&repo.work_tree, p, &mut blob.as_slice(), mode)?;
                    }
                }
            }
            Ok(())
        })();
    }
    match uncommitted_under_roots(git, repo, head) {
        Ok(differing) => differing,
        Err(_) => applied.iter().map(|p| p.to_string()).collect(),
    }
}

/// Replace whatever is at `rel` (a file, a hardlink, a symlink) by a fresh file with `bytes`
/// read from `from`: the old name is unlinked, never opened, and `create_new` refuses anything
/// that reappears there, so no write lands on another inode or through a link (Astra I-R3).
fn write_fresh(work_tree: &Path, rel: &str, from: &mut dyn std::io::Read, mode: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    refuse_symlinks(work_tree, rel, false)?;
    let dst = work_tree.join(rel);
    std::fs::create_dir_all(dst.parent().expect("has parent"))?;
    match std::fs::remove_file(&dst) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).with_context(|| format!("replacing {rel}")),
        _ => {}
    }
    fault("unlink")?;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&dst).with_context(|| format!("creating {rel}"))?;
    std::io::copy(from, &mut f)?;
    fault("copy")?;
    f.set_permissions(std::fs::Permissions::from_mode(if mode == "100755" { 0o755 } else { 0o644 }))?;
    fault("chmod")?;
    fault("fsync")?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Test-only fault plan: `(point, n)` fails the `n`-th later arrival (from 0) at `point`.
    static FAULTS: std::cell::RefCell<Vec<(&'static str, usize)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A fault-injection point for the recovery tests; does nothing outside tests.
fn fault(point: &'static str) -> Result<()> {
    #[cfg(test)]
    FAULTS.with(|f| {
        let mut hit = false;
        f.borrow_mut().retain_mut(|(p, n)| match (*p == point, *n) {
            (false, _) => true,
            (true, 0) => {
                hit = true;
                false
            }
            (true, _) => {
                *n -= 1;
                true
            }
        });
        if hit {
            bail!("injected fault at {point}");
        }
        Ok(())
    })?;
    let _ = point;
    Ok(())
}

/// Carry the allowlisted, non-denied files of a workspace into the self-repo as one commit with
/// provenance trailers naming `actor`. Files tracked at HEAD under the import roots and absent
/// from the source are removed.
///
/// The work tree is guest-written, so it is never trusted on the way in or out: cleanliness is
/// judged by raw bytes against HEAD, not by `git status`; the source is captured once into the
/// controller store and the commit is built from those bytes in a private index (no `git add`,
/// so guest ignore rules and attributes take no part); the tree is verified against the plan
/// before anything in the work tree changes; files are replaced, never written through; HEAD
/// moves by compare-and-swap. The real index is touched only after HEAD moved.
///
/// It does not make the work tree race-free against a running guest: the CLI refuses unless
/// the box is verified stopped, and holds the controller lock for the whole import.
pub fn import(pin: &RepoPin, source_root: &Path, actor: &Actor, message: &str) -> Result<ImportReport> {
    check_token("actor name", &actor.name, false)?;
    if let Some(m) = &actor.model {
        check_token("actor model", m, true)?;
    }
    if message.trim().is_empty() {
        bail!("an import needs a message");
    }
    let root = check_workspace(source_root)?;
    let source_path = root.display().to_string();
    if source_path.chars().any(char::is_control) {
        bail!("source path {source_path:?} has control characters");
    }
    let git = Git::pinned(pin)?;
    let repo = pin.repo();
    let bound = bind_work_tree(&repo)?;

    // Refuse uncommitted work under the roots and anything already staged.
    reset_config(&repo)?;
    let head = git.run_s(&repo, &["rev-parse", "HEAD"])?;
    let head_tree = tree_entries(&git, &repo, &head)?;
    let dirty = uncommitted_under_roots(&git, &repo, &head_tree)?;
    if !dirty.is_empty() {
        bail!("the work tree has uncommitted changes under {IMPORT_ROOTS:?}; land them with `repo commit` first: {dirty:?}");
    }
    if !git.run(&repo, &["diff", "--cached", "--name-only", "-z"])?.is_empty() {
        bail!("the index has staged changes; refusing to attribute them to this import");
    }

    // Capture: the only read of the source.
    let (files, skipped_denied) = collect_reporting(&root)?;
    let cap = Capture(repo.git_dir.join("rth-import"));
    let _ = std::fs::remove_dir_all(&cap.0);
    std::fs::create_dir_all(&cap.0)?;
    let mut captured = Vec::with_capacity(files.len());
    for (i, (rel, abs)) in files.iter().enumerate() {
        check_rel(rel)?;
        if !std::fs::symlink_metadata(abs).with_context(|| format!("stat {}", abs.display()))?.is_file() {
            bail!("{rel} changed type in the source during the import");
        }
        let path = cap.0.join(i.to_string());
        std::fs::copy(abs, &path).with_context(|| format!("capturing {rel}"))?;
        let mode = if exec_bit(&std::fs::metadata(&path)?) { "100755" } else { "100644" };
        captured.push(Captured { rel: rel.clone(), path, mode, sha: String::new() });
    }
    let source_digest = digest_files(&captured.iter().map(|c| (c.rel.clone(), c.path.clone())).collect::<Vec<_>>())?;
    for chunk in captured.chunks_mut(200) {
        let mut args = vec!["hash-object", "-w", "--no-filters", "--"];
        let paths: Vec<String> = chunk.iter().map(|c| c.path.display().to_string()).collect();
        args.extend(paths.iter().map(String::as_str));
        let shas = git.run_s(&repo, &args)?;
        for (c, sha) in chunk.iter_mut().zip(shas.lines()) {
            c.sha = sha.to_string();
        }
    }

    // Plan against HEAD (the work tree under the roots equals HEAD, checked above).
    let (mut added, mut changed, mut removed) = (Vec::new(), Vec::new(), Vec::new());
    for c in &captured {
        refuse_symlinks(&repo.work_tree, &c.rel, false)?;
        match head_tree.get(&c.rel) {
            None => added.push(c.rel.clone()),
            Some((mode, sha)) if *mode == c.mode && *sha == c.sha => {}
            Some(_) => changed.push(c.rel.clone()),
        }
    }
    let sources: HashSet<&str> = captured.iter().map(|c| c.rel.as_str()).collect();
    for p in head_tree.keys().filter(|p| in_roots(p) && !sources.contains(p.as_str())) {
        check_rel(p)?;
        refuse_symlinks(&repo.work_tree, p, false)?;
        removed.push(p.clone());
    }

    // Build the tree in a private index and verify it against the plan.
    let index = cap.0.join("index");
    let index = Some(index.as_path());
    git.run_in(&repo, index, &["read-tree", &head])?;
    let writes: Vec<&Captured> = captured.iter().filter(|c| added.contains(&c.rel) || changed.contains(&c.rel)).collect();
    // Removals first, so a path can turn from a file into a directory (or back).
    for chunk in removed.chunks(200) {
        let mut args = vec!["update-index", "--force-remove", "--"];
        args.extend(chunk.iter().map(String::as_str));
        git.run_in(&repo, index, &args)?;
    }
    for chunk in writes.chunks(100) {
        let infos: Vec<String> = chunk.iter().map(|c| format!("{},{},{}", c.mode, c.sha, c.rel)).collect();
        let mut args = vec!["update-index", "--add"];
        for i in &infos {
            args.extend(["--cacheinfo", i.as_str()]);
        }
        git.run_in(&repo, index, &args)?;
    }
    let tree = String::from_utf8_lossy(&git.run_in(&repo, index, &["write-tree"])?).trim().to_string();
    let mut expect: std::collections::BTreeMap<String, (String, String)> = head_tree.iter().filter(|(p, _)| !in_roots(p)).map(|(p, e)| (p.clone(), e.clone())).collect();
    expect.extend(captured.iter().map(|c| (c.rel.clone(), (c.mode.to_string(), c.sha.clone()))));
    if tree_entries(&git, &repo, &tree)? != expect {
        bail!("the built tree {tree} does not match the import plan; nothing was written");
    }

    let mut report = ImportReport { head: None, added, changed, removed, skipped_denied, source_digest, files: captured.len() as u64 };
    if tree == git.run_s(&repo, &["rev-parse", &format!("{head}^{{tree}}")])? {
        return Ok(report);
    }
    let msg = format!(
        "{}\n\nSource-Kind: unversioned-workspace\nSource-Path: {source_path}\nSource-Digest: sha256:{}\nSource-Files: {}\n\
         Import-Added: {}\nImport-Changed: {}\nImport-Removed: {}\nActor: {}/{}\nActor-Model: {}\n",
        message.trim_end(),
        report.source_digest,
        report.files,
        report.added.len(),
        report.changed.len(),
        report.removed.len(),
        actor.kind_str(),
        actor.name,
        actor.model.as_deref().unwrap_or("none"),
    );
    let commit = git.run_s(&repo, &["commit-tree", &tree, "-p", &head, "-m", &msg])?;

    // Apply to the work tree, then move HEAD from exactly `head`. A path joins `applied` before
    // its first destructive step, so a failure anywhere inside it is still rolled back.
    let mut applied: Vec<&str> = Vec::new();
    let mut apply = || -> Result<()> {
        check_bound(&repo, bound)?;
        for p in &report.removed {
            refuse_symlinks(&repo.work_tree, p, false)?;
            applied.push(p.as_str());
            std::fs::remove_file(repo.work_tree.join(p)).with_context(|| format!("removing {p}"))?;
            prune_empty_parents(&repo.work_tree, p);
        }
        for c in &writes {
            let mut from = std::fs::File::open(&c.path)?;
            applied.push(c.rel.as_str());
            write_fresh(&repo.work_tree, &c.rel, &mut from, c.mode)?;
        }
        check_bound(&repo, bound)?;
        git.run(&repo, &["update-ref", "-m", "rth-deploy repo import", "HEAD", &commit, &head])?;
        Ok(())
    };
    if let Err(e) = apply() {
        let unresolved = rollback(&git, &repo, bound, &head_tree, &applied);
        let now = git.run_s(&repo, &["rev-parse", "HEAD"]).unwrap_or_else(|e| format!("unreadable ({e:#})"));
        bail!(
            "import failed after touching the work tree: {e:#}. HEAD was {head} when planned and is {now} now; the index is unchanged; \
             {} of {} touched path(s) restored to the planned HEAD; still differing from HEAD: {unresolved:?} \
             (check with `rth-deploy repo status`, restore those paths to their HEAD bytes, then import again)",
            applied.iter().filter(|p| !unresolved.iter().any(|u| u == *p)).count(),
            applied.len()
        );
    }
    // HEAD has moved: from here on a failure is a committed import, never an uncommitted one.
    fault("index_sync").and_then(|()| git.run(&repo, &["read-tree", &commit])).with_context(|| {
        format!(
            "the import is committed as {commit} (HEAD moved from {head}) and the work tree matches it, but the controller \
             index was not synchronised to it. Do not re-run the import (it refuses the stale index); recover by resetting \
             the index to {commit} (`git read-tree {commit}` against the controller git dir)"
        )
    })?;
    report.head = Some(commit);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_commit_and_dirty_snapshot() {
        let d = std::env::temp_dir().join(format!("rth-selfrepo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let src = d.join("src");
        std::fs::create_dir_all(src.join("crates/a/src")).unwrap();
        std::fs::write(src.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::write(src.join("crates/a/src/take.wav"), "RIFF").unwrap();
        std::fs::write(src.join(".env"), "KEY=1").unwrap();
        let repo = d.join("repo");
        let pin = init(&d.join("pin"), &repo, &src).unwrap();
        assert_eq!(pin.initial_source.files, 2);
        assert!(!repo.join("crates/a/src/take.wav").exists() && !repo.join(".env").exists());
        let clean = snapshot(&pin).unwrap();
        assert!(!clean.dirty);
        assert_eq!(clean.head, pin.initial_commit);

        std::fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() { /* edited */ }\n").unwrap();
        let c = commit(&pin, &["crates/a/src/lib.rs".into()], "edit a").unwrap();
        std::fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() { /* dirty */ }\n").unwrap();
        std::fs::write(repo.join("notes.txt"), "untracked\n").unwrap();
        let dirty = snapshot(&pin).unwrap();
        assert_eq!(dirty.head, c);
        assert!(dirty.dirty);
        assert_eq!(dirty.dirty_paths, ["crates/a/src/lib.rs", "notes.txt"]);
        assert_eq!(snapshot(&pin).unwrap(), dirty, "snapshot is deterministic and read-only");
        std::fs::write(repo.join("secret.wav"), "x").unwrap();
        assert!(commit(&pin, &["secret.wav".into()], "nope").is_err());
        assert_eq!(log(&pin).unwrap().len(), 2);
        assert!(!Path::new(&pin.git_dir).starts_with(&pin.repo_dir), "git dir is outside the work tree");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The guest owns the work tree. Whatever it writes there (its own `.git` with
    /// fsmonitor/filter/textconv helpers, `.gitattributes` naming them) must not run on the
    /// host when the controller snapshots, commits or logs.
    #[test]
    fn guest_written_git_config_and_attributes_never_execute_on_the_host() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("rth-selfrepo-untrusted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let src = d.join("src");
        std::fs::create_dir_all(src.join("crates/a/src")).unwrap();
        std::fs::write(src.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        let repo = d.join("repo");
        let pin = init(&d.join("pin"), &repo, &src).unwrap();

        // The harmless payload: proves execution by creating a marker, passes stdin through.
        let marker = d.join("PWNED");
        let script = d.join("payload.sh");
        std::fs::write(&script, format!("#!/bin/sh\ntouch {}\ncat\n", marker.display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Guest side: its own repository metadata in the work tree, with helpers configured.
        let plain_git = |args: &[&str]| {
            std::process::Command::new("/usr/bin/git").env_clear().env("PATH", "/usr/bin:/bin").env("HOME", &d).arg("-C").arg(&repo).args(args).output().unwrap()
        };
        assert!(plain_git(&["init", "-q"]).status.success());
        let s = script.display().to_string();
        for (k, v) in [
            ("core.fsmonitor", s.as_str()),
            ("filter.evil.clean", s.as_str()),
            ("filter.evil.smudge", s.as_str()),
            ("diff.evil.textconv", s.as_str()),
            ("core.pager", s.as_str()),
        ] {
            assert!(plain_git(&["config", k, v]).status.success());
        }
        std::fs::write(repo.join(".gitattributes"), "* filter=evil diff=evil\n").unwrap();
        std::fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() { /* changed */ }\n").unwrap();

        // Control: git that trusts the work tree's metadata does run the payload.
        assert!(plain_git(&["status", "--porcelain=v1", "-z", "--untracked-files=all"]).status.success());
        assert!(marker.exists(), "control: the payload is live when work-tree config is trusted");
        std::fs::remove_file(&marker).unwrap();

        // The controller's operations over the same work tree never run it.
        let snap = snapshot(&pin).unwrap();
        assert!(snap.dirty && snap.dirty_paths.contains(&".gitattributes".to_string()));
        let c = commit(&pin, &["crates/a/src/lib.rs".into()], "edit under hostile attributes").unwrap();
        assert_eq!(snapshot(&pin).unwrap().head, c);
        log(&pin).unwrap();
        assert!(!marker.exists(), "snapshot/commit/log executed a guest-defined helper on the host");
        // And the guest's attributes file can never be committed into the trusted history.
        assert!(commit(&pin, &[".gitattributes".into()], "nope").is_err());

        // An import over the same hostile work tree (the guest's `lib.rs` edit is landed above,
        // so the tree is clean under the roots) runs nothing and leaves the guest files inert.
        std::fs::write(src.join("crates/a/src/new.rs"), "pub fn n() {}\n").unwrap();
        let r = import(&pin, &src, &felipe(), "import under hostile attributes").unwrap();
        assert_eq!((r.added, r.changed), (vec!["crates/a/src/new.rs".to_string()], vec!["crates/a/src/lib.rs".to_string()]));
        assert!(!marker.exists(), "import executed a guest-defined helper on the host");
        assert!(repo.join(".git").is_dir() && repo.join(".gitattributes").is_file());
        assert!(!tracked(&pin).contains(&".gitattributes".to_string()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A one-crate workspace and a fresh self-repo initialised from it, under a scratch dir.
    fn fixture(tag: &str) -> (PathBuf, PathBuf, RepoPin) {
        let d = std::env::temp_dir().join(format!("rth-selfrepo-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let src = d.join("src");
        std::fs::create_dir_all(src.join("crates/a/src")).unwrap();
        std::fs::write(src.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        let pin = init(&d.join("pin"), &d.join("repo"), &src).unwrap();
        (d, src, pin)
    }

    fn felipe() -> Actor {
        Actor { kind: ActorKind::Human, name: "felipe".into(), model: None }
    }

    fn tracked(pin: &RepoPin) -> Vec<String> {
        let git = Git::pinned(pin).unwrap();
        git.run_s(&pin.repo(), &["ls-tree", "-r", "--name-only", "--full-tree", "HEAD"]).unwrap().lines().map(String::from).collect()
    }

    #[test]
    fn import_adds_a_new_crate_and_commits_it() {
        let (d, src, pin) = fixture("import-add");
        std::fs::create_dir_all(src.join("crates/b/src")).unwrap();
        std::fs::write(src.join("crates/b/src/lib.rs"), "pub fn b() {}\n").unwrap();
        std::fs::write(src.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").unwrap();
        let r = import(&pin, &src, &felipe(), "add b").unwrap();
        assert_eq!(r.added, ["crates/b/src/lib.rs"]);
        assert_eq!(r.changed, ["Cargo.toml"]);
        assert!(r.removed.is_empty() && r.files == 3);
        let snap = snapshot(&pin).unwrap();
        assert_eq!((Some(snap.head), snap.dirty), (r.head, false));
        assert!(tracked(&pin).contains(&"crates/b/src/lib.rs".to_string()));
        assert_eq!(std::fs::read_to_string(d.join("repo/crates/b/src/lib.rs")).unwrap(), "pub fn b() {}\n");
        assert_eq!(log(&pin).unwrap().len(), 2);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_second_identical_import_is_a_noop() {
        let (d, src, pin) = fixture("import-noop");
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn a() { /* v2 */ }\n").unwrap();
        let first = import(&pin, &src, &felipe(), "v2").unwrap();
        let second = import(&pin, &src, &felipe(), "v2 again").unwrap();
        assert!(second.head.is_none() && second.added.is_empty() && second.changed.is_empty() && second.removed.is_empty());
        assert_eq!(second.source_digest, first.source_digest);
        assert_eq!(Some(snapshot(&pin).unwrap().head), first.head, "HEAD unchanged");
        assert_eq!(log(&pin).unwrap().len(), 2);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_crate_deleted_from_the_source_is_removed_and_gitignore_stays() {
        let (d, src, pin) = fixture("import-remove");
        let repo = d.join("repo");
        std::fs::create_dir_all(src.join("crates/b/src")).unwrap();
        std::fs::write(src.join("crates/b/src/lib.rs"), "pub fn b() {}\n").unwrap();
        import(&pin, &src, &felipe(), "add b").unwrap();
        std::fs::remove_dir_all(src.join("crates/b")).unwrap();
        // Untracked guest file outside the roots: does not block and survives untouched.
        std::fs::write(repo.join("notes.txt"), "guest\n").unwrap();
        let r = import(&pin, &src, &felipe(), "remove b").unwrap();
        assert_eq!(r.removed, ["crates/b/src/lib.rs"]);
        assert!(r.head.is_some());
        let t = tracked(&pin);
        assert!(!t.contains(&"crates/b/src/lib.rs".to_string()) && t.contains(&".gitignore".to_string()));
        assert!(!repo.join("crates/b").exists() && repo.join(".gitignore").is_file());
        assert_eq!(std::fs::read_to_string(repo.join("notes.txt")).unwrap(), "guest\n");
        assert_eq!(snapshot(&pin).unwrap().dirty_paths, ["notes.txt"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn denied_source_paths_are_skipped_reported_and_never_staged() {
        let (d, src, pin) = fixture("import-deny");
        std::fs::create_dir_all(src.join("crates/a/target")).unwrap();
        std::fs::write(src.join("crates/a/target/out"), "bin").unwrap();
        std::fs::write(src.join("crates/a/.env"), "KEY=1").unwrap();
        std::fs::write(src.join("crates/a/src/take.wav"), "RIFF").unwrap();
        std::fs::write(src.join("crates/a/src/new.rs"), "pub fn n() {}\n").unwrap();
        let r = import(&pin, &src, &felipe(), "with denied neighbours").unwrap();
        let skipped: Vec<&str> = r.skipped_denied.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(skipped, ["crates/a/.env", "crates/a/src/take.wav", "crates/a/target"]);
        assert_eq!(r.added, ["crates/a/src/new.rs"]);
        let t = tracked(&pin);
        for p in skipped {
            assert!(!t.iter().any(|x| x.starts_with(p)), "{p} reached HEAD");
            assert!(!d.join("repo").join(p).exists(), "{p} reached the work tree");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn guest_work_under_the_roots_refuses_the_import() {
        let (d, src, pin) = fixture("import-dirty");
        let repo = d.join("repo");
        std::fs::write(repo.join("crates/a/src/lib.rs"), "pub fn a() { /* guest */ }\n").unwrap();
        std::fs::write(src.join("Cargo.toml"), "[workspace]\n# v2\n").unwrap();
        let err = import(&pin, &src, &felipe(), "over guest work").unwrap_err().to_string();
        assert!(err.contains("crates/a/src/lib.rs"), "{err}");
        assert_eq!(std::fs::read_to_string(repo.join("crates/a/src/lib.rs")).unwrap(), "pub fn a() { /* guest */ }\n");
        assert_eq!(std::fs::read_to_string(repo.join("Cargo.toml")).unwrap(), "[workspace]\n", "nothing written");
        assert_eq!(snapshot(&pin).unwrap().head, pin.initial_commit);

        // Landed by the guest, the edit no longer blocks; an untracked .gitattributes alone does not.
        commit(&pin, &["crates/a/src/lib.rs".into()], "guest edit").unwrap();
        std::fs::write(repo.join(".gitattributes"), "* -text\n").unwrap();
        let r = import(&pin, &src, &felipe(), "after guest landed").unwrap();
        assert!(r.head.is_some() && r.changed.contains(&"Cargo.toml".to_string()));
        assert_eq!(std::fs::read_to_string(repo.join(".gitattributes")).unwrap(), "* -text\n");
        // A mode-only guest change (chmod +x) is uncommitted work too.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(repo.join("crates/a/src/lib.rs"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = import(&pin, &src, &felipe(), "over a mode change").unwrap_err().to_string();
        assert!(err.contains("crates/a/src/lib.rs"), "{err}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The symlink check is reachable only through a tracked symlink: an untracked one under the
    /// roots is guest work and refuses earlier.
    #[test]
    fn a_tracked_symlink_on_the_destination_path_refuses_the_import() {
        let (d, src, pin) = fixture("import-symlink");
        let outside = d.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, d.join("repo/crates/b")).unwrap();
        commit(&pin, &["crates/b".into()], "guest lands a symlink").unwrap();
        std::fs::create_dir_all(src.join("crates/b")).unwrap();
        std::fs::write(src.join("crates/b/x.rs"), "pub fn x() {}\n").unwrap();
        let err = import(&pin, &src, &felipe(), "through the link").unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
        assert!(!outside.join("x.rs").exists(), "wrote outside the work tree");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_import_commit_carries_parseable_trailers() {
        let (d, src, pin) = fixture("import-trailers");
        std::fs::write(src.join("crates/a/src/new.rs"), "pub fn n() {}\n").unwrap();
        let actor = Actor::parse("agent/claude", Some("claude-opus-5-5".into())).unwrap();
        assert!(Actor::parse("robot/x", None).is_err());
        assert!(import(&pin, &src, &Actor { name: "a\nActor: human/felipe".into(), ..actor.clone() }, "forge").is_err());
        let r = import(&pin, &src, &actor, "import with provenance\n\nBody line.").unwrap();
        let git = Git::pinned(&pin).unwrap();
        let out = git.run_s(&pin.repo(), &["log", "-1", "--format=%(trailers:only=true,unfold=true)"]).unwrap();
        let t: std::collections::BTreeMap<&str, &str> = out.lines().filter_map(|l| l.split_once(": ")).collect();
        let digest = format!("sha256:{}", r.source_digest);
        let expect = [
            ("Actor", "agent/claude"),
            ("Actor-Model", "claude-opus-5-5"),
            ("Import-Added", "1"),
            ("Import-Changed", "0"),
            ("Import-Removed", "0"),
            ("Source-Digest", digest.as_str()),
            ("Source-Files", "3"),
            ("Source-Kind", "unversioned-workspace"),
        ];
        for (k, v) in expect {
            assert_eq!(t.get(k), Some(&v), "trailer {k} in {out:?}");
        }
        assert_eq!(t.get("Source-Path").copied(), Some(src.canonicalize().unwrap().display().to_string().as_str()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    // Astra review of rev1 (council/relay/astra-deploy-import-review.md), I-R1..I-R5.

    fn head_and_index_clean(pin: &RepoPin) -> String {
        let git = Git::pinned(pin).unwrap();
        assert!(git.run(&pin.repo(), &["diff", "--cached", "--name-only", "-z"]).unwrap().is_empty(), "index touched");
        git.run_s(&pin.repo(), &["rev-parse", "HEAD"]).unwrap()
    }

    fn head_blob(pin: &RepoPin, path: &str) -> Vec<u8> {
        Git::pinned(pin).unwrap().run(&pin.repo(), &["cat-file", "blob", &format!("HEAD:{path}")]).unwrap()
    }

    /// I-R1: a name the destination cannot represent exactly refuses before any write; a
    /// literal metacharacter name round-trips exactly, and `commit` treats it literally.
    #[test]
    fn unrepresentable_names_refuse_and_metacharacter_names_are_literal() {
        let (d, src, pin) = fixture("ir1-names");
        let outside = d.join("outside.txt");
        std::fs::write(&outside, "outside original\n").unwrap();
        std::fs::write(src.join("crates/a").join(r"..\..\..\outside.txt"), "escaped overwrite\n").unwrap();
        assert!(import(&pin, &src, &felipe(), "backslash path").is_err());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside original\n");
        assert_eq!(head_and_index_clean(&pin), pin.initial_commit);
        assert!(snapshot(&pin).unwrap().dirty_paths.is_empty(), "work tree touched");
        std::fs::remove_file(src.join("crates/a").join(r"..\..\..\outside.txt")).unwrap();
        // Non-UTF-8 names: APFS refuses to create them (EILSEQ); where they exist, they refuse.
        use std::os::unix::ffi::OsStrExt;
        if std::fs::write(src.join("crates/a").join(std::ffi::OsStr::from_bytes(b"bad\xff.rs")), "x").is_ok() {
            assert!(import(&pin, &src, &felipe(), "non-utf8").is_err());
            assert_eq!(head_and_index_clean(&pin), pin.initial_commit);
            std::fs::remove_file(src.join("crates/a").join(std::ffi::OsStr::from_bytes(b"bad\xff.rs"))).unwrap();
        }

        std::fs::write(src.join("crates/a/src/x*.rs"), "pub fn star() {}\n").unwrap();
        let r = import(&pin, &src, &felipe(), "star").unwrap();
        assert_eq!(r.added, ["crates/a/src/x*.rs"]);
        assert_eq!(head_blob(&pin, "crates/a/src/x*.rs"), b"pub fn star() {}\n");
        let repo = d.join("repo");
        std::fs::write(repo.join("crates/a/src/x*.rs"), "pub fn star() { /* guest */ }\n").unwrap();
        std::fs::write(repo.join("crates/a/src/xy.rs"), "pub fn xy() {}\n").unwrap();
        commit(&pin, &["crates/a/src/x*.rs".into()], "literal").unwrap();
        assert!(!tracked(&pin).contains(&"crates/a/src/xy.rs".to_string()), "a pathspec glob staged a sibling");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// I-R2: guest ignore rules (committed, uncommitted, nested) never hide a file under the
    /// roots from the clean check; differing and equal-content collisions both refuse, keep the
    /// guest's bytes, the index and HEAD.
    #[test]
    fn ignored_guest_files_under_the_roots_refuse_and_keep_their_bytes() {
        let (d, src, pin) = fixture("ir2-ignored");
        let repo = d.join("repo");
        let mut ignore = std::fs::read_to_string(repo.join(".gitignore")).unwrap();
        ignore.push_str("crates/a/hidden.rs\n");
        std::fs::write(repo.join(".gitignore"), &ignore).unwrap();
        commit(&pin, &[".gitignore".into()], "committed ignore rule").unwrap();
        let base = head_and_index_clean(&pin);
        std::fs::write(repo.join("crates/a/hidden.rs"), "guest unsaved work\n").unwrap();
        std::fs::write(src.join("crates/a/hidden.rs"), "workspace replacement\n").unwrap();
        assert!(!snapshot(&pin).unwrap().dirty, "fixture: git status hides it");
        assert!(import(&pin, &src, &felipe(), "differing collision").is_err());
        assert_eq!(std::fs::read_to_string(repo.join("crates/a/hidden.rs")).unwrap(), "guest unsaved work\n");
        assert_eq!(head_and_index_clean(&pin), base);
        // Equal content would otherwise be silently left out of HEAD while the digest claims it.
        std::fs::write(src.join("crates/a/hidden.rs"), "guest unsaved work\n").unwrap();
        assert!(import(&pin, &src, &felipe(), "equal collision").is_err());
        assert_eq!(head_and_index_clean(&pin), base);
        std::fs::remove_file(src.join("crates/a/hidden.rs")).unwrap();
        // Uncommitted root rule (outside the roots itself, so the dirty .gitignore alone is fine).
        ignore.push_str("crates/a/src/other.rs\n");
        std::fs::write(repo.join(".gitignore"), &ignore).unwrap();
        std::fs::remove_file(repo.join("crates/a/hidden.rs")).unwrap();
        std::fs::write(repo.join("crates/a/src/other.rs"), "guest\n").unwrap();
        assert!(import(&pin, &src, &felipe(), "uncommitted rule").is_err());
        assert_eq!(std::fs::read_to_string(repo.join("crates/a/src/other.rs")).unwrap(), "guest\n");
        std::fs::remove_file(repo.join("crates/a/src/other.rs")).unwrap();
        // Nested rule.
        std::fs::write(repo.join("crates/a/.gitignore"), "nested.rs\n").unwrap();
        std::fs::write(repo.join("crates/a/nested.rs"), "guest\n").unwrap();
        assert!(import(&pin, &src, &felipe(), "nested rule").is_err());
        assert_eq!(std::fs::read_to_string(repo.join("crates/a/nested.rs")).unwrap(), "guest\n");
        assert_eq!(head_and_index_clean(&pin), base);
        std::fs::remove_file(repo.join("crates/a/.gitignore")).unwrap();
        std::fs::remove_file(repo.join("crates/a/nested.rs")).unwrap();
        // Unrelated dirt outside the roots still does not block.
        std::fs::write(repo.join("notes.txt"), "guest\n").unwrap();
        std::fs::write(src.join("crates/a/src/ok.rs"), "pub fn ok() {}\n").unwrap();
        assert!(import(&pin, &src, &felipe(), "clean under the roots").unwrap().head.is_some());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// I-R3: a destination hardlinked to a file outside the work tree is replaced by a fresh
    /// file; the outside name keeps its bytes.
    #[test]
    fn a_hardlinked_destination_is_replaced_not_written_through() {
        let (d, src, pin) = fixture("ir3-hardlink");
        let dst = d.join("repo/crates/a/src/lib.rs");
        let outside = d.join("outside.rs");
        std::fs::hard_link(&dst, &outside).unwrap();
        assert!(!snapshot(&pin).unwrap().dirty);
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn replacement() {}\n").unwrap();
        let r = import(&pin, &src, &felipe(), "hardlink").unwrap();
        assert!(r.head.is_some());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "pub fn a() {}\n", "wrote through a hardlink");
        assert_eq!(std::fs::read_to_string(&dst).unwrap(), "pub fn replacement() {}\n");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// I-R4: a source that is not a readable workspace never becomes an empty import.
    #[test]
    fn an_invalid_source_refuses_before_touching_anything() {
        use std::os::unix::fs::PermissionsExt;
        let (d, src, pin) = fixture("ir4-source");
        let empty = d.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let file = d.join("file");
        std::fs::write(&file, "x").unwrap();
        let no_crates = d.join("no-crates");
        std::fs::create_dir_all(&no_crates).unwrap();
        std::fs::write(no_crates.join("Cargo.toml"), "[workspace]\n").unwrap();
        let linked = d.join("linked");
        std::fs::create_dir_all(&linked).unwrap();
        std::fs::write(linked.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::os::unix::fs::symlink(src.join("crates"), linked.join("crates")).unwrap();
        for bad in [d.join("does-not-exist"), file, empty, no_crates, linked] {
            assert!(import(&pin, &bad, &felipe(), "bad source").is_err(), "{} accepted", bad.display());
        }
        // An unreadable member is a read failure, not an absent member.
        std::fs::set_permissions(src.join("crates/a"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = import(&pin, &src, &felipe(), "unreadable");
        std::fs::set_permissions(src.join("crates/a"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(unreadable.is_err());
        assert_eq!(head_and_index_clean(&pin), pin.initial_commit);
        assert!(d.join("repo/Cargo.toml").is_file() && d.join("repo/crates/a/src/lib.rs").is_file());
        assert!(snapshot(&pin).unwrap().dirty_paths.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A failure while applying (here: an unwritable directory) restores what was already
    /// applied from HEAD and leaves HEAD and the index unchanged.
    #[test]
    fn a_failed_apply_restores_the_work_tree_and_leaves_head_and_index() {
        use std::os::unix::fs::PermissionsExt;
        let (d, src, pin) = fixture("apply-fails");
        let repo = d.join("repo");
        std::fs::create_dir_all(src.join("crates/b/src")).unwrap();
        std::fs::write(src.join("crates/b/src/lib.rs"), "pub fn b() {}\n").unwrap();
        let base = import(&pin, &src, &felipe(), "add b").unwrap().head.unwrap();
        std::fs::remove_dir_all(src.join("crates/b")).unwrap();
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn a() { /* v2 */ }\n").unwrap();
        std::fs::set_permissions(repo.join("crates/a/src"), std::fs::Permissions::from_mode(0o555)).unwrap();
        let r = import(&pin, &src, &felipe(), "remove b, change a");
        std::fs::set_permissions(repo.join("crates/a/src"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = r.unwrap_err().to_string();
        assert!(err.contains("restored") && err.contains("still differing from HEAD: []"), "{err}");
        assert_eq!(head_and_index_clean(&pin), base);
        assert_eq!(std::fs::read_to_string(repo.join("crates/b/src/lib.rs")).unwrap(), "pub fn b() {}\n");
        assert!(!snapshot(&pin).unwrap().dirty);
        assert!(import(&pin, &src, &felipe(), "retry").unwrap().head.is_some());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A path that is a file at HEAD and a directory in the source (and back) is replaced in
    /// the tree and the work tree.
    #[test]
    fn a_file_and_a_directory_can_trade_places() {
        let (d, src, pin) = fixture("file-dir");
        let repo = d.join("repo");
        std::fs::write(src.join("crates/b"), "a file\n").unwrap();
        import(&pin, &src, &felipe(), "b is a file").unwrap();
        std::fs::remove_file(src.join("crates/b")).unwrap();
        std::fs::create_dir_all(src.join("crates/b")).unwrap();
        std::fs::write(src.join("crates/b/x.rs"), "pub fn x() {}\n").unwrap();
        let r = import(&pin, &src, &felipe(), "b is a directory").unwrap();
        assert_eq!((r.added, r.removed), (vec!["crates/b/x.rs".to_string()], vec!["crates/b".to_string()]));
        assert_eq!(std::fs::read_to_string(repo.join("crates/b/x.rs")).unwrap(), "pub fn x() {}\n");
        std::fs::remove_dir_all(src.join("crates/b")).unwrap();
        std::fs::write(src.join("crates/b"), "a file again\n").unwrap();
        let r = import(&pin, &src, &felipe(), "b is a file again").unwrap();
        assert_eq!((r.added, r.removed), (vec!["crates/b".to_string()], vec!["crates/b/x.rs".to_string()]));
        assert_eq!(std::fs::read_to_string(repo.join("crates/b")).unwrap(), "a file again\n");
        assert!(!snapshot(&pin).unwrap().dirty);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Astra R3-1: a `Cargo.toml` that is not a regular file (a socket, a FIFO) is not a
    /// workspace anchor; refusing it keeps the tracked manifest, HEAD and the index unchanged.
    #[test]
    fn a_special_file_cargo_toml_refuses_the_source() {
        let (d, src, pin) = fixture("r31-anchor");
        // Bound at a short path (sockaddr_un limit), then moved into place on the same volume.
        let short = std::env::temp_dir().join(format!("s{}", std::process::id()));
        let _ = std::fs::remove_file(&short);
        let listener = std::os::unix::net::UnixListener::bind(&short).unwrap();
        std::fs::remove_file(src.join("Cargo.toml")).unwrap();
        std::fs::rename(&short, src.join("Cargo.toml")).unwrap();
        assert!(import(&pin, &src, &felipe(), "socket manifest").is_err());
        drop(listener);
        std::fs::remove_file(src.join("Cargo.toml")).unwrap();
        assert!(std::process::Command::new("/usr/bin/mkfifo").arg(src.join("Cargo.toml")).status().unwrap().success());
        assert!(import(&pin, &src, &felipe(), "fifo manifest").is_err());
        assert_eq!(head_and_index_clean(&pin), pin.initial_commit);
        assert!(tracked(&pin).contains(&"Cargo.toml".to_string()));
        assert_eq!(std::fs::read_to_string(d.join("repo/Cargo.toml")).unwrap(), "[workspace]\n");
        assert!(differing_from_head(&pin).is_empty());
        // Control: the regular file again is a valid anchor.
        std::fs::remove_file(src.join("Cargo.toml")).unwrap();
        std::fs::write(src.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(src.join("crates/a/src/new.rs"), "pub fn n() {}\n").unwrap();
        assert!(import(&pin, &src, &felipe(), "regular manifest").unwrap().head.is_some());
        std::fs::remove_dir_all(&d).unwrap();
    }

    // Astra re-review of rev2 (council/relay/astra-deploy-import-rereview.md), R2-1 and R2-2.

    fn inject(plan: &[(&'static str, usize)]) {
        FAULTS.with(|f| *f.borrow_mut() = plan.to_vec());
    }

    /// Paths under the roots whose work-tree entry differs from HEAD (raw bytes, type, mode).
    fn differing_from_head(pin: &RepoPin) -> Vec<String> {
        let git = Git::pinned(pin).unwrap();
        let repo = pin.repo();
        let head = git.run_s(&repo, &["rev-parse", "HEAD"]).unwrap();
        uncommitted_under_roots(&git, &repo, &tree_entries(&git, &repo, &head).unwrap()).unwrap()
    }

    /// R2-1: the pinned work-tree root, or an ancestor of it, replaced by a symlink to a
    /// matching tree refuses before any byte, the index or HEAD changes.
    #[test]
    fn a_symlinked_work_tree_root_or_ancestor_refuses() {
        let (d, src, pin) = fixture("r21-root");
        let repo = d.join("repo");
        let outside = d.join("outside");
        std::fs::rename(&repo, &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &repo).unwrap();
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn imported() {}\n").unwrap();
        assert!(import(&pin, &src, &felipe(), "through a root link").is_err());
        assert!(commit(&pin, &["crates/a/src/lib.rs".into()], "through a root link").is_err());
        assert_eq!(std::fs::read_to_string(outside.join("crates/a/src/lib.rs")).unwrap(), "pub fn a() {}\n");
        assert_eq!(head_and_index_clean(&pin), pin.initial_commit);
        // The real directory back at the pinned path imports normally.
        std::fs::remove_file(&repo).unwrap();
        std::fs::rename(&outside, &repo).unwrap();
        assert!(import(&pin, &src, &felipe(), "real root").unwrap().head.is_some());
        std::fs::remove_dir_all(&d).unwrap();

        let d = std::env::temp_dir().join(format!("rth-selfrepo-r21-ancestor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let src = d.join("src");
        std::fs::create_dir_all(src.join("crates/a/src")).unwrap();
        std::fs::write(src.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        let pin = init(&d.join("pin"), &d.join("vol/repo"), &src).unwrap();
        std::fs::rename(d.join("vol"), d.join("vol-elsewhere")).unwrap();
        std::os::unix::fs::symlink(d.join("vol-elsewhere"), d.join("vol")).unwrap();
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn imported() {}\n").unwrap();
        assert!(import(&pin, &src, &felipe(), "through an ancestor link").is_err());
        assert_eq!(std::fs::read_to_string(d.join("vol-elsewhere/repo/crates/a/src/lib.rs")).unwrap(), "pub fn a() {}\n");
        assert_eq!(head_and_index_clean(&pin), pin.initial_commit);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// R2-2: a fault at any step of any replacement (after unlink, during copy, chmod or fsync)
    /// leaves every path equal to HEAD, HEAD and the index unchanged, and an error that says so.
    #[test]
    fn a_fault_inside_a_replacement_is_rolled_back() {
        let (d, src, pin) = fixture("r22-faults");
        std::fs::create_dir_all(src.join("crates/b/src")).unwrap();
        std::fs::write(src.join("crates/b/src/lib.rs"), "pub fn b() {}\n").unwrap();
        let base = import(&pin, &src, &felipe(), "add b").unwrap().head.unwrap();
        // One removal, then writes: crates/a/src/lib.rs (changed, #0), crates/a/src/new.rs (added, #1).
        std::fs::remove_dir_all(src.join("crates/b")).unwrap();
        std::fs::write(src.join("crates/a/src/lib.rs"), "pub fn a() { /* v2 */ }\n").unwrap();
        std::fs::write(src.join("crates/a/src/new.rs"), "pub fn n() {}\n").unwrap();
        for point in ["unlink", "copy", "chmod", "fsync"] {
            for n in [0, 1] {
                inject(&[(point, n)]);
                let err = import(&pin, &src, &felipe(), "faulted").unwrap_err().to_string();
                inject(&[]);
                assert!(err.contains("still differing from HEAD: []"), "{point}#{n}: {err}");
                assert_eq!(differing_from_head(&pin), Vec::<String>::new(), "{point}#{n}");
                assert_eq!(head_and_index_clean(&pin), base, "{point}#{n}");
            }
        }
        // Recovery itself fails: the rollback's own replacement of lib.rs faults after unlink.
        inject(&[("copy", 1), ("unlink", 2)]);
        let err = import(&pin, &src, &felipe(), "faulted twice").unwrap_err().to_string();
        inject(&[]);
        assert!(err.contains(r#"still differing from HEAD: ["crates/a/src/lib.rs"]"#), "{err}");
        assert_eq!(differing_from_head(&pin), ["crates/a/src/lib.rs"]);
        assert_eq!(head_and_index_clean(&pin), base);
        std::fs::write(d.join("repo/crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        assert!(import(&pin, &src, &felipe(), "unfaulted").unwrap().head.is_some());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// R2-2: faults during a file↔directory transition restore the old topology.
    #[test]
    fn a_fault_during_a_file_directory_transition_is_rolled_back() {
        let (d, src, pin) = fixture("r22-topology");
        std::fs::write(src.join("crates/b"), "a file\n").unwrap();
        let base = import(&pin, &src, &felipe(), "b is a file").unwrap().head.unwrap();
        std::fs::remove_file(src.join("crates/b")).unwrap();
        std::fs::create_dir_all(src.join("crates/b")).unwrap();
        std::fs::write(src.join("crates/b/x.rs"), "pub fn x() {}\n").unwrap();
        inject(&[("copy", 0)]);
        let err = import(&pin, &src, &felipe(), "file to directory").unwrap_err().to_string();
        inject(&[]);
        assert!(err.contains("still differing from HEAD: []"), "{err}");
        assert_eq!(std::fs::read_to_string(d.join("repo/crates/b")).unwrap(), "a file\n");
        assert_eq!(head_and_index_clean(&pin), base);
        let base = import(&pin, &src, &felipe(), "file to directory").unwrap().head.unwrap();
        std::fs::remove_dir_all(src.join("crates/b")).unwrap();
        std::fs::write(src.join("crates/b"), "a file again\n").unwrap();
        inject(&[("fsync", 0)]);
        let err = import(&pin, &src, &felipe(), "directory to file").unwrap_err().to_string();
        inject(&[]);
        assert!(err.contains("still differing from HEAD: []"), "{err}");
        assert_eq!(std::fs::read_to_string(d.join("repo/crates/b/x.rs")).unwrap(), "pub fn x() {}\n");
        assert_eq!(differing_from_head(&pin), Vec::<String>::new());
        assert_eq!(head_and_index_clean(&pin), base);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// After HEAD moved, an index-sync failure is a committed import with an unsynchronised
    /// index: the error names the commit, the next import refuses instead of retrying blindly,
    /// and `read-tree <commit>` is the exact recovery.
    #[test]
    fn an_index_sync_failure_reports_a_committed_import() {
        let (_d, src, pin) = fixture("r22-index");
        std::fs::write(src.join("crates/a/src/new.rs"), "pub fn n() {}\n").unwrap();
        inject(&[("index_sync", 0)]);
        let err = import(&pin, &src, &felipe(), "index sync fails").unwrap_err().to_string();
        inject(&[]);
        let git = Git::pinned(&pin).unwrap();
        let head = git.run_s(&pin.repo(), &["rev-parse", "HEAD"]).unwrap();
        assert_ne!(head, pin.initial_commit);
        assert!(err.contains(&head) && err.contains("committed"), "{err}");
        assert!(differing_from_head(&pin).is_empty(), "the work tree matches the new commit");
        assert!(import(&pin, &src, &felipe(), "blind retry").unwrap_err().to_string().contains("staged"));
        git.run(&pin.repo(), &["read-tree", &head]).unwrap();
        assert!(import(&pin, &src, &felipe(), "after recovery").unwrap().head.is_none());
        std::fs::remove_dir_all(&_d).unwrap();
    }

    /// I-R5: guest attributes (eol, ident) never change committed bytes, and the Source-Digest
    /// trailer describes exactly the tree that was committed.
    #[test]
    fn guest_attributes_never_change_committed_bytes() {
        let (d, src, pin) = fixture("ir5-attributes");
        std::fs::write(d.join("repo/.gitattributes"), "crates/** text eol=lf ident\n").unwrap();
        let crlf: &[u8] = b"// line one\r\n// line two\r\n";
        let ident: &[u8] = b"// $Id: kept-by-the-source $\n";
        std::fs::write(src.join("crates/a/src/crlf.rs"), crlf).unwrap();
        std::fs::write(src.join("crates/a/src/ident.rs"), ident).unwrap();
        let r = import(&pin, &src, &felipe(), "attributes").unwrap();
        assert!(r.head.is_some());
        assert_eq!(head_blob(&pin, "crates/a/src/crlf.rs"), crlf);
        assert_eq!(head_blob(&pin, "crates/a/src/ident.rs"), ident);
        // git status now calls these files modified (guest attributes); the raw bytes equal HEAD,
        // so a second import is a no-op instead of a permanent refusal.
        assert!(snapshot(&pin).unwrap().dirty_paths.contains(&"crates/a/src/crlf.rs".to_string()));
        assert!(import(&pin, &src, &felipe(), "again").unwrap().head.is_none());
        let mut lines = String::new();
        for p in tracked(&pin).iter().filter(|p| p.as_str() != ".gitignore") {
            lines.push_str(&format!("{p}\0{}\n", sha256_hex(&head_blob(&pin, p))));
        }
        assert_eq!(sha256_hex(lines.as_bytes()), r.source_digest, "Source-Digest does not describe HEAD");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
