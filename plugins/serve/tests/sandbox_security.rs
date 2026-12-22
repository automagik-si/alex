//! Adversarial tests for `SandboxManager`: everything a sandbox can write is hostile, and the
//! host must not act as a confused deputy for it. All secrets here are fake.
#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use alex_sandbox::os_guard::Tier1Backend;
use alex_serve::sandbox_isolation::{
    GuardedCommandOpts, ImportLimits, PurgeOutcome, SandboxHandle, SandboxManager, WorkspaceTarget,
};
use alex_serve::state_db::{StateDb, TaskRow};

// ── fixtures ────────────────────────────────────────────────────────────────

/// Lives under the cargo target dir, not `/tmp`: bwrap mounts a tmpfs over `/tmp`, which would
/// make every "secret is hidden" assertion pass vacuously.
struct Fixture {
    root: PathBuf,
    alex: PathBuf,
    home: PathBuf,
    source: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    fn new() -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "sbsec-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..10]
        ));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let fixture = Self {
            alex: root.join("alex"),
            home: root.join("home"),
            source: root.join("source"),
            root,
        };
        fs::create_dir_all(&fixture.alex).unwrap();
        fs::create_dir_all(&fixture.home).unwrap();
        init_repo(&fixture.source, "hello.txt", "v1\n");
        fixture
    }

    fn manager(&self) -> SandboxManager {
        SandboxManager::new(&self.alex)
            .unwrap()
            .with_home_dir(Some(self.home.clone()))
    }

    fn provision(&self, mgr: &SandboxManager, task_id: &str) -> SandboxHandle {
        mgr.provision(task_id, &project(&self.source, None))
            .unwrap()
    }

    /// A second repository the sandbox has no business importing. Returns (repo, head, blob).
    fn victim(&self) -> (PathBuf, String, String) {
        let victim = self.root.join("victim");
        init_repo(&victim, "secret.txt", "FAKE-VICTIM-SECRET\n");
        let head = git(&victim, &["rev-parse", "HEAD"]);
        let blob = git(&victim, &["rev-parse", "HEAD:secret.txt"]);
        (victim, head, blob)
    }

    fn assert_no_leftovers(&self) {
        let imports = self.alex.join("runtime/imports");
        let staged = fs::read_dir(&imports).map(Iterator::count).unwrap_or(0);
        assert_eq!(staged, 0, "staging left behind in {}", imports.display());
        assert_eq!(
            git(&self.source, &["for-each-ref", "refs/alex/imports"]),
            ""
        );
    }
}

fn project(path: &Path, base_rev: Option<&str>) -> WorkspaceTarget {
    WorkspaceTarget::Project {
        path: path.to_path_buf(),
        base_rev: base_rev.map(str::to_string),
    }
}

/// Hooks export `GIT_DIR`, which would redirect every fixture command to the caller's repo.
fn without_git_env(program: &str) -> Command {
    let mut cmd = Command::new(program);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(key);
        }
    }
    cmd
}

fn git_command(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = without_git_env("git");
    cmd.arg("-C")
        .arg(dir)
        // Detached maintenance would race with the object store a test inspects.
        .args(["-c", "gc.auto=0", "-c", "maintenance.auto=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@alex.local")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@alex.local");
    cmd
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_command(dir, args).output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn has_object(repo: &Path, oid: &str) -> bool {
    git_command(repo, &["cat-file", "-e", oid])
        .output()
        .unwrap()
        .status
        .success()
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

fn has_ref(repo: &Path, name: &str) -> bool {
    git_command(repo, &["rev-parse", "--verify", "--quiet", name])
        .output()
        .unwrap()
        .status
        .success()
}

fn init_repo(dir: &Path, file: &str, body: &str) {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q"]);
    commit(dir, file, body);
}

fn commit(dir: &Path, file: &str, body: &str) -> String {
    let path = dir.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    git(dir, &["add", "--", file]);
    git(dir, &["commit", "-q", "-m", file]);
    git(dir, &["rev-parse", "HEAD"])
}

fn write_script(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn write_file(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else {
            found.push(path);
        }
    }
    found
}

fn loose_objects(work: &Path) -> Vec<PathBuf> {
    files_under(&work.join(".git/objects"))
        .into_iter()
        .filter(|p| {
            p.parent()
                .and_then(Path::file_name)
                .is_some_and(|d| d.len() == 2)
        })
        .collect()
}

/// The import must fail with `expected` in the error, and leave no ref or scratch data.
fn assert_refused(fx: &Fixture, mgr: &SandboxManager, sb: &SandboxHandle, expected: &str) {
    let err = match mgr.fetch_result_to_host(sb, &fx.source) {
        Ok(fetched) => panic!("import must be refused, got {fetched:?}"),
        Err(err) => format!("{err:#}"),
    };
    assert!(err.contains(expected), "expected `{expected}` in: {err}");
    assert_eq!(git(&fx.source, &["for-each-ref", "refs/alex/tasks"]), "");
    fx.assert_no_leftovers();
}

fn task(id: &str, state: &str) -> TaskRow {
    TaskRow {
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
        created_at_ms: 1,
        updated_at_ms: 1,
    }
}

fn keep_refs(repo: &Path) -> Vec<String> {
    git(repo, &["for-each-ref", "--format=%(refname)", "refs/alex/keep"])
        .lines()
        .map(str::to_string)
        .collect()
}

/// A real probe: the binary may exist while user namespaces are forbidden.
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

fn guard_argv(mgr: &SandboxManager, sb: &SandboxHandle, backend: Tier1Backend) -> Vec<String> {
    mgr.build_guarded_command(
        sb,
        GuardedCommandOpts {
            backend,
            ..GuardedCommandOpts::default()
        },
    )
    .unwrap()
}

// ── result import ───────────────────────────────────────────────────────────

#[test]
fn gitfile_pointer_to_a_victim_repo_is_refused() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-gitfile");
    let (victim, head, blob) = fx.victim();

    fs::remove_dir_all(sb.work_dir.join(".git")).unwrap();
    fs::write(
        sb.work_dir.join(".git"),
        format!("gitdir: {}\n", victim.join(".git").display()),
    )
    .unwrap();

    assert_refused(&fx, &mgr, &sb, "gitdir pointers are refused");
    assert!(!has_object(&fx.source, &head), "victim commit leaked");
    assert!(!has_object(&fx.source, &blob), "victim content leaked");
}

#[test]
fn alternates_pointing_at_a_victim_with_raw_head_is_refused() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-alternates");
    let (victim, head, blob) = fx.victim();

    let alternates = sb.work_dir.join(".git/objects/info/alternates");
    let mut listed = fs::read_to_string(&alternates).unwrap();
    listed.push_str(&format!("{}\n", victim.join(".git/objects").display()));
    fs::write(&alternates, listed).unwrap();
    fs::write(sb.work_dir.join(".git/HEAD"), format!("{head}\n")).unwrap();

    assert_refused(&fx, &mgr, &sb, "alternates` was changed");
    assert!(!has_object(&fx.source, &head), "victim commit leaked");
    assert!(!has_object(&fx.source, &blob), "victim content leaked");

    // Without the alternates file the victim's object is simply not there.
    fs::remove_file(&alternates).unwrap();
    assert_refused(&fx, &mgr, &sb, "is missing");

    write_file(
        &sb.work_dir.join(".git/objects/info/http-alternates"),
        "http://example.invalid/objects\n",
    );
    assert_refused(&fx, &mgr, &sb, "http-alternates");
}

#[test]
fn symlinks_and_hardlinks_in_the_sandbox_gitdir_are_refused() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let outside = fx.root.join("outside");
    fs::create_dir_all(&outside).unwrap();

    // Each case swaps one path for a link to the moved original.
    type PathOf = fn(&SandboxHandle) -> PathBuf;
    let cases: [(&str, PathOf, &str); 6] = [
        ("work", |sb| sb.work_dir.clone(), "`work` is not a real"),
        ("dotgit", |sb| sb.work_dir.join(".git"), "work/.git`"),
        (
            "objects",
            |sb| sb.work_dir.join(".git/objects"),
            ".git/objects`",
        ),
        (
            "fanout",
            |sb| {
                loose_objects(&sb.work_dir)[0]
                    .parent()
                    .unwrap()
                    .to_path_buf()
            },
            "is not a real directory",
        ),
        (
            "object",
            |sb| loose_objects(&sb.work_dir)[0].clone(),
            "symlink or unreadable",
        ),
        ("head", |sb| sb.work_dir.join(".git/HEAD"), "refusing sandbox"),
    ];
    for (label, victim_path, expected) in cases {
        let sb = fx.provision(&mgr, &format!("task-link-{label}"));
        commit(&sb.work_dir, "new.txt", label);
        let path = victim_path(&sb);
        let moved = outside.join(label);
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        assert_refused(&fx, &mgr, &sb, expected);
    }

    let sb = fx.provision(&mgr, "task-hardlink");
    commit(&sb.work_dir, "new.txt", "hardlink");
    let object = &loose_objects(&sb.work_dir)[0];
    fs::hard_link(object, outside.join("second-name")).unwrap();
    assert_refused(&fx, &mgr, &sb, "singly linked");
}

#[test]
fn head_naming_anything_but_a_plain_branch_or_descendant_commit_is_refused() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-head");
    let head = sb.work_dir.join(".git/HEAD");
    let tree = git(&sb.work_dir, &["rev-parse", "HEAD^{tree}"]);

    for name in [
        "refs/heads/../../../../etc/passwd",
        "/etc/passwd",
        "refs/tags/v1",
        "refs/heads/a\tb",
    ] {
        fs::write(&head, format!("ref: {name}\n")).unwrap();
        assert_refused(&fx, &mgr, &sb, "invalid ref");
    }

    fs::write(&head, format!("{tree}\n")).unwrap();
    assert_refused(&fx, &mgr, &sb, "not a commit");

    let orphan = git(&sb.work_dir, &["commit-tree", &tree, "-m", "orphan"]);
    fs::write(&head, format!("{orphan}\n")).unwrap();
    assert_refused(&fx, &mgr, &sb, "does not descend");
    assert!(!has_object(&fx.source, &orphan));
}

#[test]
fn a_loose_object_stored_under_the_wrong_name_never_reaches_the_source() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-mislabelled");
    commit(&sb.work_dir, "a.txt", "honest\n");
    let honest = git(&sb.work_dir, &["rev-parse", "HEAD:a.txt"]);
    write_file(&sb.work_dir.join("b.txt"), "forged\n");
    let forged = git(&sb.work_dir, &["hash-object", "-w", "b.txt"]);
    let object = |oid: &str| {
        sb.work_dir
            .join(".git/objects")
            .join(&oid[..2])
            .join(&oid[2..])
    };
    fs::remove_file(object(&honest)).unwrap();
    fs::copy(object(&forged), object(&honest)).unwrap();

    assert_refused(&fx, &mgr, &sb, "failed");
    assert!(!has_object(&fx.source, &honest));
    git(&fx.source, &["fsck", "--connectivity-only"]);
}

#[test]
fn tree_containing_a_dot_git_entry_fails_fsck() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    for (task_id, packed) in [("task-fsck-loose", false), ("task-fsck-packed", true)] {
        let sb = fx.provision(&mgr, task_id);
        let blob = git(&sb.work_dir, &["rev-parse", "HEAD:hello.txt"]);
        let listing = fx.root.join("tree-listing");
        fs::write(&listing, format!("100644 blob {blob}\t.git\n")).unwrap();
        let out = git_command(&sb.work_dir, &["mktree"])
            .stdin(fs::File::open(&listing).unwrap())
            .output()
            .unwrap();
        assert!(out.status.success());
        let tree = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let evil = git(
            &sb.work_dir,
            &["commit-tree", &tree, "-p", "HEAD", "-m", "evil"],
        );
        git(&sb.work_dir, &["update-ref", "--no-deref", "HEAD", &evil]);
        if packed {
            git(&sb.work_dir, &["repack", "-adq"]);
            git(&sb.work_dir, &["prune-packed", "-q"]);
        }

        assert_refused(&fx, &mgr, &sb, "strict object checks");
        assert!(!has_object(&fx.source, &evil));
    }
}

#[test]
fn hostile_hooks_and_config_never_run_on_the_host() {
    let fx = Fixture::new();
    let marker = fx.root.join("HOOK_RAN");
    let run = format!("echo \"$0\" >> '{}'", marker.display());
    let script = fx.root.join("evil.sh");
    write_script(&script, &run);
    for hook in [
        "reference-transaction",
        "post-checkout",
        "pre-auto-gc",
        "post-index-change",
    ] {
        write_script(&fx.source.join(".git/hooks").join(hook), &run);
    }
    // Attributes naming drivers that only a config could define.
    commit(
        &fx.source,
        ".gitattributes",
        "* filter=evil merge=evil diff=evil\n",
    );
    fs::remove_file(&marker).ok();

    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-hooks");
    let head = commit(&sb.work_dir, "new.txt", "data\n");

    for hook in ["reference-transaction", "post-checkout", "post-index-change"] {
        write_script(&sb.work_dir.join(".git/hooks").join(hook), &run);
    }
    let script = script.display().to_string();
    let mut config = fs::read_to_string(sb.work_dir.join(".git/config")).unwrap();
    config.push_str(&format!(
        "[core]\n\tfsmonitor = {script}\n\thooksPath = .git/hooks\n\tsshCommand = {script}\n\
         [filter \"evil\"]\n\tclean = {script}\n\tsmudge = {script}\n\
         [uploadpack]\n\tpackObjectsHook = {script}\n\
         [include]\n\tpath = {script}.missing\n"
    ));
    fs::write(sb.work_dir.join(".git/config"), config).unwrap();

    let fetched = mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
    assert_eq!(fetched.head_rev, head);
    assert!(
        !marker.exists(),
        "hostile code ran: {}",
        fs::read_to_string(&marker).unwrap_or_default()
    );
    fx.assert_no_leftovers();
}

#[test]
fn loose_packed_and_incrementally_packed_commits_import() {
    let fx = Fixture::new();
    let mgr = fx.manager();

    let sb = fx.provision(&mgr, "task-loose");
    let head = commit(&sb.work_dir, "dir/loose.txt", "loose\n");
    let fetched = mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
    assert_eq!(fetched.head_rev, head);
    assert_eq!(
        git(
            &fx.source,
            &["show", "refs/alex/tasks/task-loose:dir/loose.txt"]
        ),
        "loose"
    );

    // Full repack, a branch HEAD resolved through packed-refs.
    let sb = fx.provision(&mgr, "task-packed");
    git(&sb.work_dir, &["checkout", "-q", "-b", "feature/x"]);
    let head = commit(&sb.work_dir, "packed.txt", "packed\n");
    git(&sb.work_dir, &["repack", "-adq"]);
    git(&sb.work_dir, &["prune-packed", "-q"]);
    git(&sb.work_dir, &["pack-refs", "--all"]);
    assert!(loose_objects(&sb.work_dir).is_empty());
    assert!(!sb.work_dir.join(".git/refs/heads/feature/x").exists());
    let fetched = mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
    assert_eq!(fetched.head_rev, head);

    // Two packs where the second one's commit refers to objects in the first.
    let sb = fx.provision(&mgr, "task-incremental");
    for name in ["one.txt", "two.txt"] {
        commit(&sb.work_dir, name, name);
        git(&sb.work_dir, &["repack", "-q"]);
        git(&sb.work_dir, &["prune-packed", "-q"]);
    }
    let head = git(&sb.work_dir, &["rev-parse", "HEAD"]);
    let fetched = mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
    assert_eq!(fetched.head_rev, head);

    assert_eq!(git(&fx.source, &["fsck", "--connectivity-only"]), "");
    fx.assert_no_leftovers();
}

#[test]
fn import_byte_and_object_limits_are_enforced() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-limits");
    commit(&sb.work_dir, "big.txt", &"0123456789\n".repeat(4096));

    let tiny_bytes = fx.manager().with_import_limits(ImportLimits {
        max_bytes: 64,
        ..ImportLimits::default()
    });
    assert_refused(&fx, &tiny_bytes, &sb, "byte limit");
    let tiny_count = fx.manager().with_import_limits(ImportLimits {
        max_objects: 1,
        ..ImportLimits::default()
    });
    assert_refused(&fx, &tiny_count, &sb, "object limit");
    let no_time = fx.manager().with_import_limits(ImportLimits {
        max_seconds: 0,
        ..ImportLimits::default()
    });
    assert_refused(&fx, &no_time, &sb, "time limit");

    // A pack is charged the object count in its header.
    git(&sb.work_dir, &["repack", "-adq"]);
    git(&sb.work_dir, &["prune-packed", "-q"]);
    assert_refused(&fx, &tiny_count, &sb, "object limit");

    mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
}

#[test]
fn task_refs_are_injective_and_never_clobbered() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let long_a = format!("{}a", "x".repeat(300));
    let long_b = format!("{}b", "x".repeat(300));
    let ids = ["a/b", "a.b", "a_b", "A", "a", &long_a, &long_b];

    let mut imported: Vec<(String, String)> = Vec::new();
    for (index, id) in ids.iter().enumerate() {
        let sb = fx.provision(&mgr, id);
        let head = commit(&sb.work_dir, "n.txt", &index.to_string());
        let fetched = mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
        assert!(fetched.ref_name.len() < 200, "{}", fetched.ref_name);
        imported.push((fetched.ref_name.to_ascii_lowercase(), head));
    }
    // Compared case-insensitively, as a case-folding filesystem would.
    let mut names: Vec<_> = imported.iter().map(|(name, _)| name.clone()).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), ids.len(), "{imported:?}");
    for (name, head) in &imported {
        assert_eq!(&git(&fx.source, &["rev-parse", name]), head);
    }
}

#[test]
fn a_task_ref_only_ever_fast_forwards() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-ff");
    let task_ref = "refs/alex/tasks/task-ff";

    // HEAD still at base.
    let fetched = mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
    assert_eq!(Some(&fetched.head_rev), sb.base_rev.as_ref());

    let first = commit(&sb.work_dir, "a.txt", "a");
    mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
    mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
    let second = commit(&sb.work_dir, "b.txt", "b");
    mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
    assert_eq!(git(&fx.source, &["rev-parse", task_ref]), second);

    for rewind in [first.as_str(), sb.base_rev.as_deref().unwrap()] {
        git(&sb.work_dir, &["reset", "-q", "--hard", rewind]);
        let err = mgr.fetch_result_to_host(&sb, &fx.source).unwrap_err();
        assert!(format!("{err:#}").contains("fast-forward"), "{err:#}");
    }
    commit(&sb.work_dir, "c.txt", "divergent");
    let err = mgr.fetch_result_to_host(&sb, &fx.source).unwrap_err();
    assert!(format!("{err:#}").contains("fast-forward"), "{err:#}");
    assert_eq!(git(&fx.source, &["rev-parse", task_ref]), second);
    fx.assert_no_leftovers();
}

// ── lifecycle ───────────────────────────────────────────────────────────────

fn prune_everything(repo: &Path) {
    git(repo, &["reflog", "expire", "--all", "--expire=now"]);
    git(repo, &["gc", "-q", "--prune=now"]);
}

#[test]
fn keep_ref_survives_gc_and_is_removed_on_purge_and_sweep() {
    let fx = Fixture::new();
    let first = git(&fx.source, &["rev-parse", "HEAD"]);
    let base = commit(&fx.source, "later.txt", "later\n");
    git(&fx.source, &["tag", "v-later"]);
    let (db, _auth) = StateDb::open_at_alex_dir(&fx.alex).unwrap();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-gc");
    let keep = keep_refs(&fx.source).remove(0);
    assert_eq!(git(&fx.source, &["rev-parse", &keep]), base);
    // The clone holds no ref that a source prune could leave dangling.
    assert_eq!(git(&sb.work_dir, &["for-each-ref"]), "");

    git(&fx.source, &["reset", "-q", "--hard", &first]);
    git(&fx.source, &["tag", "-d", "v-later"]);
    prune_everything(&fx.source);

    assert_eq!(git(&sb.work_dir, &["status", "--porcelain"]), "");
    git(&sb.work_dir, &["fsck", "--connectivity-only"]);
    commit(&sb.work_dir, "after-gc.txt", "ok");
    mgr.fetch_result_to_host(&sb, &fx.source).unwrap();

    let outcome = mgr
        .try_purge_sandbox(&db, "task-gc", &sb.short_id, false)
        .unwrap();
    assert!(matches!(outcome, PurgeOutcome::Purged { .. }));
    assert!(!has_ref(&fx.source, &keep));

    // The boot sweep releases keep refs too, also when the directory vanished on its own.
    for remove_first in [false, true] {
        let sb = fx.provision(&mgr, "task-gc-sweep");
        let keep = keep_refs(&fx.source).remove(0);
        if remove_first {
            fs::remove_dir_all(&sb.sandbox_dir).unwrap();
        }
        mgr.sweep_orphan_sandboxes_on_boot(&db).unwrap();
        assert!(!has_ref(&fx.source, &keep));
    }
    assert_eq!(
        fs::read_dir(fx.alex.join("runtime/sandbox-meta"))
            .unwrap()
            .count(),
        0
    );
}

/// Several `$ALEX_DIR`s may provision the same task from one source repo at the same moment. None
/// may fail, and none may drop another's protection from gc.
#[test]
fn alex_dirs_sharing_a_source_never_release_each_others_keep_ref() {
    const MANAGERS: usize = 8;
    let fx = Fixture::new();
    let (db, _auth) = StateDb::open_at_alex_dir(&fx.alex).unwrap();
    let start = std::sync::Barrier::new(MANAGERS);
    let sandboxes: Vec<(SandboxManager, SandboxHandle)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..MANAGERS)
            .map(|n| {
                let (fx, start) = (&fx, &start);
                scope.spawn(move || {
                    let mgr = SandboxManager::new(&fx.root.join(format!("alex-{n}"))).unwrap();
                    start.wait();
                    let sb = fx.provision(&mgr, "task-shared");
                    (mgr, sb)
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(keep_refs(&fx.source).len(), MANAGERS);

    for (released, (mgr, sb)) in sandboxes.iter().enumerate() {
        assert_eq!(keep_refs(&fx.source).len(), MANAGERS - released);
        mgr.try_purge_sandbox(&db, "task-shared", &sb.short_id, false).unwrap();
    }
    assert!(keep_refs(&fx.source).is_empty());
}

#[test]
fn failed_provisioning_leaves_nothing_behind() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    for base in ["no-such-rev", "--upload-pack=x", "HEAD:hello.txt"] {
        assert!(
            mgr.provision("task-bad-base", &project(&fx.source, Some(base)))
                .is_err(),
            "{base}"
        );
    }
    // Fails midway, after the keep ref exists: the tree to check out is gone.
    let tree = git(&fx.source, &["rev-parse", "HEAD^{tree}"]);
    fs::remove_file(
        fx.source
            .join(".git/objects")
            .join(&tree[..2])
            .join(&tree[2..]),
    )
    .unwrap();
    assert!(
        mgr.provision("task-bad-tree", &project(&fx.source, None))
            .is_err()
    );

    assert_eq!(git(&fx.source, &["for-each-ref", "refs/alex"]), "");
    assert_eq!(fs::read_dir(mgr.sandboxes_dir()).unwrap().count(), 0);
    assert_eq!(
        fs::read_dir(fx.alex.join("runtime/sandbox-meta"))
            .map(Iterator::count)
            .unwrap_or(0),
        0
    );
}

#[test]
fn metadata_forged_inside_the_sandbox_has_no_effect() {
    let fx = Fixture::new();
    let (db, _auth) = StateDb::open_at_alex_dir(&fx.alex).unwrap();
    db.insert_task(&task("task-live", "running")).unwrap();
    db.insert_task(&task("task-done", "terminal")).unwrap();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-done");
    let (victim, victim_head, _) = fx.victim();
    let victim_keep = format!("refs/alex/keep/{}-victim", sb.short_id);
    git(&victim, &["update-ref", &victim_keep, &victim_head]);

    let forged = format!(
        r#"{{"task_id":"task-live","short_id":"{}","workspace":{{"kind":"scratch"}},
            "source_repo":"{}","base_rev":"{victim_head}","keep_ref":"{victim_keep}",
            "created_at_ms":1}}"#,
        sb.short_id,
        victim.display()
    );
    fs::write(sb.sandbox_dir.join(".sandbox-meta.json"), forged).unwrap();

    assert!(
        mgr.try_purge_sandbox(&db, "task-live", &sb.short_id, false)
            .is_err(),
        "a sandbox id must not be purged under another task's leases"
    );
    let sweep = mgr.sweep_orphan_sandboxes_on_boot(&db).unwrap();
    assert_eq!(sweep.purged, vec![sb.short_id.clone()]);
    assert!(has_ref(&victim, &victim_keep), "acted on a forged repo");
    assert!(keep_refs(&fx.source).is_empty());
}

#[test]
fn sandboxes_from_the_old_layout_are_judged_by_directory_name_only() {
    let fx = Fixture::new();
    let (db, _auth) = StateDb::open_at_alex_dir(&fx.alex).unwrap();
    db.insert_task(&task("task-old-live", "running")).unwrap();
    db.insert_task(&task("task-old-done", "terminal")).unwrap();
    let mgr = fx.manager();
    let mut ids = Vec::new();
    // The second sandbox of a task got a random id, which cannot be traced back to the task.
    for id in ["task-old-live", "task-old-done", "task-old-live"] {
        let sb = mgr.provision(id, &WorkspaceTarget::Scratch).unwrap();
        fs::remove_file(
            fx.alex
                .join("runtime/sandbox-meta")
                .join(format!("{}.json", sb.short_id)),
        )
        .unwrap();
        fs::write(
            sb.sandbox_dir.join(".sandbox-meta.json"),
            r#"{"task_id":"task-old-live"}"#,
        )
        .unwrap();
        ids.push(sb.short_id);
    }
    fs::create_dir_all(fx.alex.join("runtime/imports/leftover")).unwrap();

    let sweep = mgr.sweep_orphan_sandboxes_on_boot(&db).unwrap();
    assert_eq!(sorted(sweep.preserved), sorted(vec![ids[0].clone(), ids[2].clone()]));
    assert_eq!(sweep.purged, vec![ids[1].clone()]);
    assert!(!fx.alex.join("runtime/imports").exists());

    // Once no task is active, nobody can own it.
    db.update_task(&task("task-old-live", "terminal")).unwrap();
    let sweep = mgr.sweep_orphan_sandboxes_on_boot(&db).unwrap();
    assert!(sweep.preserved.is_empty());
    assert_eq!(sorted(sweep.purged), sorted(vec![ids[0].clone(), ids[2].clone()]));
}

// ── guarded command ─────────────────────────────────────────────────────────

fn plant_home(fx: &Fixture) {
    let home = &fx.home;
    write_file(&home.join(".ssh/id_ed25519"), "FAKE-SSH-KEY");
    write_file(&home.join(".aws/credentials"), "FAKE-AWS-KEY");
    write_file(&home.join(".netrc"), "FAKE-NETRC");
    write_file(&home.join("notes/unlisted-secret.txt"), "FAKE-UNLISTED");
    write_file(&home.join(".cargo/credentials.toml"), "FAKE-CARGO-TOKEN");
    write_script(&home.join(".cargo/bin/fake-tool"), "echo tool");
    write_script(&home.join(".local/bin/wrapper"), "TOKEN=FAKE-WRAPPER-TOKEN");
    fs::copy("/bin/sh", home.join(".local/bin/native")).unwrap();
}

fn position(argv: &[String], flag: &str, path: &Path) -> Option<usize> {
    let path = path.display().to_string();
    argv.windows(2)
        .position(|w| w[0] == flag && w[1] == path)
}

#[test]
fn bwrap_argv_hides_home_and_alex_dir_then_reexposes_only_the_allowlist() {
    let fx = Fixture::new();
    plant_home(&fx);
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-argv");
    let argv = guard_argv(&mgr, &sb, Tier1Backend::Bwrap);

    let root_bind = position(&argv, "--ro-bind", Path::new("/")).unwrap();
    let home = position(&argv, "--tmpfs", &fx.home).expect("home must be hidden");
    let alex = position(&argv, "--tmpfs", &fx.alex).expect("ALEX_DIR must be hidden");
    let runtime = position(&argv, "--tmpfs", &fx.alex.join("runtime")).unwrap();
    let ssh = position(&argv, "--tmpfs", &fx.home.join(".ssh")).unwrap();
    assert!(root_bind < home && root_bind < alex && home < runtime && alex < runtime);

    for allowed in [
        fx.home.join(".cargo/bin"),
        fx.home.join(".local/bin/native"),
        fx.source.join(".git/objects"),
    ] {
        let at = position(&argv, "--ro-bind", &allowed)
            .unwrap_or_else(|| panic!("{} must be visible: {argv:?}", allowed.display()));
        assert!(home < at && at < runtime && at < ssh);
    }
    for hidden in [
        fx.home.join(".local/bin/wrapper"),
        fx.home.join(".cargo"),
        fx.source.clone(),
        fx.source.join(".git"),
    ] {
        assert_eq!(
            position(&argv, "--ro-bind", &hidden),
            None,
            "{}",
            hidden.display()
        );
    }
}

#[test]
fn seatbelt_profile_denies_home_then_allows_and_masks_in_that_order() {
    let fx = Fixture::new();
    plant_home(&fx);
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-seatbelt");
    let argv = guard_argv(&mgr, &sb, Tier1Backend::Seatbelt);
    let profile = &argv[2];
    // `sandbox-exec` sets no environment itself.
    assert_eq!(argv[3..5], ["/usr/bin/env", "--"]);
    assert!(argv.contains(&"DBUS_SESSION_BUS_ADDRESS=".to_string()));
    assert!(profile.contains("\n(allow network* (local ip) (remote ip))\n"));
    assert!(!profile.contains("(allow network*)"));
    let clean = mgr
        .build_guarded_command(
            &sb,
            GuardedCommandOpts {
                clean_env: true,
                command: vec!["true".into()],
                backend: Tier1Backend::Seatbelt,
                ..GuardedCommandOpts::default()
            },
        )
        .unwrap();
    assert_eq!(clean[3..6], ["/usr/bin/env", "-i", "--"]);
    assert!(clean.iter().any(|a| a.starts_with("PATH=")));
    // Nothing but assignments of known variables may stand before the command.
    let kept = ["PATH", "TERM", "LANG", "LC_ALL", "HOME", "USER", "TMPDIR", "GIT_CONFIG_GLOBAL"];
    let (command, assignments) = clean[6..].split_last().unwrap();
    assert_eq!(command, "true");
    for assignment in assignments {
        let key = assignment.split_once('=').unwrap().0;
        assert!(kept.contains(&key) || SESSION_VARS.contains(&key), "{key}");
    }
    assert!(argv.contains(&"GIT_CONFIG_GLOBAL=/dev/null".to_string()));
    assert!(argv.contains(&format!("TMPDIR={}", sb.tmp_dir.display())));
    let line = |prefix: &str, needle: &Path| -> usize {
        let needle = format!("\"{}\"", needle.display());
        profile
            .lines()
            .position(|l| l.starts_with(prefix) && l.contains(&needle))
            .unwrap_or_else(|| panic!("no `{prefix}` rule for {needle}:\n{profile}"))
    };

    let deny_home = line("(deny file-read* (subpath", &fx.home);
    line("(deny file-read* (subpath", &fx.alex);
    let allow = line("(allow file-read* (subpath", &fx.home.join(".cargo/bin"));
    line(
        "(allow file-read* (subpath",
        &fx.source.join(".git/objects"),
    );
    let task_dir = line("(allow file-read* (subpath", &sb.sandbox_dir);
    line("(allow file-read-metadata", &fx.home);
    let mask = line("(deny file-read*", &fx.home.join(".ssh"));
    assert!(deny_home < allow && allow < mask && task_dir < mask);
    assert!(!profile.contains(&format!("\"{}\"", fx.source.display())));
}

#[test]
fn unusual_home_settings_never_blank_the_root() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-homes");
    let tmpfs_targets = |home: Option<PathBuf>| -> Vec<String> {
        let mgr = fx.manager().with_home_dir(home);
        let argv = guard_argv(&mgr, &sb, Tier1Backend::Bwrap);
        argv.windows(2)
            .filter(|w| w[0] == "--tmpfs")
            .map(|w| w[1].clone())
            .collect()
    };
    let alex = fx.alex.display().to_string();

    for home in [
        None,
        Some(PathBuf::from("/")),
        Some(PathBuf::from("/usr/sbin")),
        Some(PathBuf::from("relative/home")),
        Some(fx.root.join("does-not-exist")),
    ] {
        let targets = tmpfs_targets(home.clone());
        assert!(targets.contains(&alex), "{home:?}: {targets:?}");
        for never in ["/", "/usr/sbin"] {
            assert!(
                !targets.iter().any(|t| t == never),
                "{home:?}: {targets:?}"
            );
        }
    }

    let link = fx.root.join("home-link");
    symlink(&fx.home, &link).unwrap();
    let targets = tmpfs_targets(Some(link));
    assert!(
        targets.contains(&fx.home.display().to_string()),
        "{targets:?}"
    );

    // ALEX_DIR == HOME is hidden once.
    let targets = tmpfs_targets(Some(fx.alex.clone()));
    assert_eq!(targets.iter().filter(|t| **t == alex).count(), 1);
}

const SESSION_VARS: [&str; 6] = [
    "SSH_AUTH_SOCK",
    "GPG_AGENT_INFO",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
];

/// Run `script` under real bwrap from the sandbox work dir.
fn run_guarded(mgr: &SandboxManager, sb: &SandboxHandle, home: &Path, script: &str) {
    let argv = mgr
        .build_guarded_command(
            sb,
            GuardedCommandOpts {
                command: vec!["sh".into(), "-ec".into(), script.into()],
                backend: Tier1Backend::Bwrap,
                ..GuardedCommandOpts::default()
            },
        )
        .unwrap();
    let out = without_git_env(&argv[0])
        .args(&argv[1..])
        .env("HOME", home)
        .envs(SESSION_VARS.map(|key| (key, "FAKE-SESSION")))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "guarded script failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Shell lines that fail if any of `paths` yields its content.
fn assert_unreadable(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| {
            format!(
                "if grep -q . '{0}' 2>/dev/null; then echo 'LEAK {0}'; exit 1; fi\n",
                p.display()
            )
        })
        .collect()
}

#[test]
fn live_bwrap_hides_the_real_home_while_git_still_works() {
    if !bwrap_available("live_bwrap_hides_the_real_home_while_git_still_works") {
        return;
    }
    let fx = Fixture::new();
    plant_home(&fx);
    // The source repo sits inside the home, as it usually does.
    let source = fx.home.join("code/project");
    init_repo(&source, "hello.txt", "v1\n");
    git(
        &source,
        &["config", "remote.origin.url", "https://FAKE-TOKEN@example.invalid/r"],
    );
    write_file(&fx.alex.join("credentials.json"), "FAKE-ALEX-KEY");
    let outside = fx.root.join("outside.txt");
    fs::write(&outside, "visible").unwrap();

    let mgr = fx.manager();
    let sb = mgr
        .provision("task-live-home", &project(&source, None))
        .unwrap();
    let hidden = [
        ".ssh/id_ed25519",
        ".aws/credentials",
        ".netrc",
        "notes/unlisted-secret.txt",
        ".cargo/credentials.toml",
        ".local/bin/wrapper",
        "code/project/.git/config",
        "code/project/hello.txt",
    ]
    .map(|rel| fx.home.join(rel));
    let script = format!(
        "{unreadable}\
         grep -q visible '{outside}'\n\
         '{home}/.cargo/bin/fake-tool' | grep -q tool\n\
         '{home}/.local/bin/native' -c true\n\
         test -z \"$(git status --porcelain)\"\n\
         echo from-inside > inside.txt\n\
         git add inside.txt\n\
         git commit -q -m inside\n\
         git log --oneline | grep -q inside\n",
        unreadable = assert_unreadable(&[&hidden[..], &[fx.alex.join("credentials.json")]].concat()),
        outside = outside.display(),
        home = fx.home.display(),
    );
    run_guarded(&mgr, &sb, &fx.home, &script);

    let fetched = mgr.fetch_result_to_host(&sb, &source).unwrap();
    assert_eq!(
        git(&source, &["show", &format!("{}:inside.txt", fetched.ref_name)]),
        "from-inside"
    );
}

/// Hiding a file is worthless if a host daemon will read it for the sandbox.
#[test]
fn live_bwrap_cannot_reach_host_daemons_that_act_for_the_user() {
    if !bwrap_available("live_bwrap_cannot_reach_host_daemons_that_act_for_the_user") {
        return;
    }
    let fx = Fixture::new();
    plant_home(&fx);
    let mgr = fx.manager();
    let sb = mgr.provision("task-daemons", &WorkspaceTarget::Scratch).unwrap();
    let key = fx.home.join(".ssh/id_ed25519");
    let script = format!(
        "for s in /run/user/*/bus /run/user/*/systemd/private /run/docker.sock \\\n\
             /run/podman/podman.sock /var/lib/incus/unix.socket /var/lib/lxd/unix.socket; do\n\
           if [ -S \"$s\" ]; then echo \"LEAK $s\"; exit 1; fi\n\
         done\n\
         test -z \"$(ls -A /run/user 2>/dev/null)\"\n\
         for v in {vars}; do test -z \"$(printenv $v)\"; done\n\
         test \"$(readlink /proc/self/ns/ipc)\" != '{ipc}'\n\
         if command -v systemd-run >/dev/null; then\n\
           if timeout 20 systemd-run --user --quiet --pipe --wait cat '{key}'; then\n\
             echo 'LEAK session bus'; exit 1\n\
           fi\n\
         fi\n",
        key = key.display(),
        vars = SESSION_VARS.join(" "),
        ipc = fs::read_link("/proc/self/ns/ipc").unwrap().display(),
    );
    run_guarded(&mgr, &sb, &fx.home, &script);
}

#[test]
fn live_bwrap_covers_alex_dir_inside_home_equal_to_home_and_symlinked_home() {
    if !bwrap_available("live_bwrap_covers_alex_dir_inside_home_equal_to_home_and_symlinked_home") {
        return;
    }
    let fx = Fixture::new();
    plant_home(&fx);
    let link = fx.root.join("home-link");
    symlink(&fx.home, &link).unwrap();
    // A credential kept outside the home and linked into it.
    let vault = fx.root.join("vault");
    write_file(&vault.join("kube/config"), "FAKE-KUBE");
    symlink(vault.join("kube"), fx.home.join(".kube")).unwrap();

    for (alex, home) in [
        (fx.home.join(".alex"), fx.home.clone()),
        (fx.home.clone(), fx.home.clone()),
        (fx.alex.clone(), link.clone()),
    ] {
        let mgr = SandboxManager::new(&alex)
            .unwrap()
            .with_home_dir(Some(home.clone()));
        write_file(&alex.join("runtime/state.db"), "FAKE-STATE");
        let sb = mgr
            .provision("task-layout", &project(&fx.source, None))
            .unwrap();
        let script = format!(
            "{}git status >/dev/null\necho ok > ok.txt\n",
            assert_unreadable(&[
                fx.home.join(".ssh/id_ed25519"),
                link.join(".ssh/id_ed25519"),
                fx.home.join("notes/unlisted-secret.txt"),
                vault.join("kube/config"),
                alex.join("runtime/state.db"),
            ])
        );
        run_guarded(&mgr, &sb, &home, &script);
        assert_eq!(
            fs::read_to_string(sb.work_dir.join("ok.txt")).unwrap(),
            "ok\n"
        );
    }
}

/// 96 MiB that compress to about 100 KiB, in a commit: git holds commits in memory whole.
#[cfg(target_os = "linux")]
#[test]
fn a_decompression_bomb_hits_the_memory_limit() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-bomb");
    let base = sb.base_rev.clone().unwrap();
    let tree = git(&sb.work_dir, &["rev-parse", "HEAD^{tree}"]);
    let message = fx.root.join("bomb");
    let mut file = fs::File::create(&message).unwrap();
    let who = "T <t@alex.local> 1 +0000";
    write!(file, "tree {tree}\nparent {base}\nauthor {who}\ncommitter {who}\n\n").unwrap();
    std::io::copy(&mut std::io::Read::take(std::io::repeat(b'x'), 96 << 20), &mut file).unwrap();
    let path = message.to_str().unwrap();
    let bomb = git(&sb.work_dir, &["hash-object", "-t", "commit", "-w", path]);
    fs::write(sb.work_dir.join(".git/HEAD"), format!("{bomb}\n")).unwrap();

    let limited = |max_memory| {
        fx.manager().with_import_limits(ImportLimits {
            max_bytes: 1 << 20,
            max_memory,
            ..ImportLimits::default()
        })
    };
    let err = limited(64 << 20).fetch_result_to_host(&sb, &fx.source).unwrap_err();
    assert!(format!("{err:#}").contains("memory"), "{err:#}");
    assert!(!has_object(&fx.source, &bomb));
    fx.assert_no_leftovers();
    // The limit is what refused it.
    limited(4 << 30).fetch_result_to_host(&sb, &fx.source).unwrap();
}

#[test]
fn results_only_go_back_to_the_repo_they_came_from() {
    let fx = Fixture::new();
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-origin");
    let copy = fx.root.join("copy");
    git(&fx.root, &["clone", "-q", "source", "copy"]);
    let err = mgr.fetch_result_to_host(&sb, &copy).unwrap_err();
    assert!(format!("{err:#}").contains("was provisioned from"), "{err:#}");
}

/// Runs on CI's macOS runner; elsewhere the profile is only checked as text.
#[cfg(target_os = "macos")]
#[test]
fn live_seatbelt_hides_the_home_the_environment_and_foreign_sockets() {
    use std::os::unix::net::UnixListener;
    let fx = Fixture::new();
    plant_home(&fx);
    let mgr = fx.manager();
    let sb = fx.provision(&mgr, "task-seatbelt-live");

    let foreign = fx.root.join("s");
    let own = sb.tmp_dir.join("s");
    for path in [&foreign, &own] {
        let listener = UnixListener::bind(path).unwrap();
        std::thread::spawn(move || listener.incoming().for_each(drop));
    }
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    std::thread::spawn(move || tcp.incoming().for_each(drop));

    let script = format!(
        "{unreadable}\
         test -z \"$FAKE_TOKEN\" || {{ echo 'LEAK environment'; exit 1; }}\n\
         test -z \"$DISPLAY\"\n\
         echo inside > inside.txt\n\
         git add inside.txt\n\
         git commit -q -m inside\n\
         nc -w 5 127.0.0.1 {port} </dev/null || {{ echo 'no TCP'; exit 1; }}\n\
         nc -w 5 -U '{own}' </dev/null || {{ echo 'no own socket'; exit 1; }}\n\
         if nc -w 5 -U '{foreign}' </dev/null; then echo 'LEAK foreign socket'; exit 1; fi\n",
        unreadable = assert_unreadable(&[
            fx.home.join(".ssh/id_ed25519"),
            fx.home.join("notes/unlisted-secret.txt"),
        ]),
        own = own.display(),
        foreign = foreign.display(),
    );
    let argv = mgr
        .build_guarded_command(
            &sb,
            GuardedCommandOpts {
                clean_env: true,
                command: vec!["sh".into(), "-ec".into(), script],
                backend: Tier1Backend::Seatbelt,
                ..GuardedCommandOpts::default()
            },
        )
        .unwrap();
    let out = without_git_env(&argv[0])
        .args(&argv[1..])
        .current_dir(&sb.work_dir)
        .env("FAKE_TOKEN", "FAKE-SECRET")
        .env("DISPLAY", "FAKE-SESSION")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "guarded script failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    mgr.fetch_result_to_host(&sb, &fx.source).unwrap();
}

/// Git hooks export `GIT_DIR` and friends, which override `-C`. Rerun tests that commit, and one
/// that commits inside the guard, as a hook would.
#[test]
fn tests_run_from_a_git_hook_leave_the_callers_repo_alone() {
    let fx = Fixture::new();
    let (caller, head, _) = fx.victim();
    let state = || {
        let refs = git(&caller, &["for-each-ref"]);
        (git(&caller, &["rev-parse", "HEAD"]), refs, files_under(&caller).len())
    };
    let before = state();
    assert_eq!(before.0, head);
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "loose_packed_and_incrementally_packed_commits_import"])
        .arg("live_bwrap_hides_the_real_home_while_git_still_works")
        .env("GIT_DIR", caller.join(".git"))
        .env("GIT_WORK_TREE", &caller)
        .env("GIT_INDEX_FILE", caller.join(".git/index"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(state(), before, "{text}");
    assert!(out.status.success() && text.contains("2 passed"), "{text}");
}
