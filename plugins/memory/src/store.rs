//! Crash-safe file-backed [`MemoryStore`] with type-level read-only seal (`ReadOnly` vs `ReadWrite`),
//! atomic temp+fsync+rename writes, 2-step crash-safe supersession, and `fsck [--repair]`.

use crate::card::{Card, CardId, CardStatus};
use crate::dag::{DagIndex, DagIssue, build_and_audit};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// Marker type for a strictly read-only [`MemoryStore`].
///
/// No mutating or disk-writing methods exist on `MemoryStore<ReadOnly>`, guaranteeing
/// at compile time that query/eval mode cannot violate `FileTreeSnapshot` write seals.
#[derive(Debug)]
pub struct ReadOnly;

/// Marker type for a read-write [`MemoryStore`] used during ingest and `fsck --repair`.
#[derive(Debug)]
pub struct ReadWrite;

/// Fault-injection hook for testing crash recovery between the two supersession steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupersedeFault {
    None,
    /// Simulate a crash immediately after Step 1 (new card written with `supersedes: [old]`)
    /// and before Step 2 (old card's `status` updated to `superseded_by:<new>`).
    AfterStep1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileParseError {
    pub path: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsckReport {
    pub cards_scanned: usize,
    pub parse_errors: Vec<FileParseError>,
    pub dag_issues: Vec<DagIssue>,
    pub repaired_cards: Vec<CardId>,
}

impl FsckReport {
    pub fn is_clean(&self) -> bool {
        self.parse_errors.is_empty() && self.dag_issues.is_empty()
    }

    pub fn has_unrepairable(&self) -> bool {
        !self.parse_errors.is_empty() || self.dag_issues.iter().any(|i| !i.is_repairable())
    }
}

/// Zero-Postgres local Markdown card store with typed DAG and crash-safe supersession.
#[derive(Debug)]
pub struct MemoryStore<Mode = ReadOnly> {
    root: PathBuf,
    cards_dir: PathBuf,
    cards: BTreeMap<CardId, Card>,
    effective_status: BTreeMap<CardId, CardStatus>,
    dag: DagIndex,
    _mode: PhantomData<Mode>,
}

impl<Mode> MemoryStore<Mode> {
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn cards_dir(&self) -> &Path {
        &self.cards_dir
    }

    pub fn get(&self, id: &str) -> Option<&Card> {
        self.cards.get(id)
    }

    pub fn card_count(&self) -> usize {
        self.cards.len()
    }

    pub fn cards(&self) -> impl Iterator<Item = &Card> {
        self.cards.values()
    }

    /// Authoritative status derived from `supersedes` (source of truth), even if a crash
    /// left an old card's materialized `status` field stale on disk.
    pub fn effective_status(&self, id: &str) -> Option<&CardStatus> {
        self.effective_status.get(id)
    }

    pub fn is_active(&self, id: &str) -> bool {
        self.effective_status.get(id) == Some(&CardStatus::Active)
    }

    pub fn active_cards(&self) -> impl Iterator<Item = &Card> {
        self.cards
            .iter()
            .filter(|(id, _)| self.effective_status.get(*id) == Some(&CardStatus::Active))
            .map(|(_, card)| card)
    }

    pub fn dag(&self) -> &DagIndex {
        &self.dag
    }

    /// Pure read-only consistency check over the loaded store (zero disk writes).
    pub fn fsck(&self) -> FsckReport {
        let (_, _, dag_issues) = build_and_audit(&self.cards);
        FsckReport {
            cards_scanned: self.cards.len(),
            parse_errors: Vec::new(),
            dag_issues,
            repaired_cards: Vec::new(),
        }
    }
}

impl MemoryStore<ReadOnly> {
    /// Open an existing memory directory strictly read-only.
    ///
    /// Never creates directories, never touches or writes any file, and exposes NO write
    /// methods at the type level. Trusts `supersedes` as the source of truth if a crash
    /// left materialized `status` stale, while rejecting fatal structural errors (cycles,
    /// forks, dangling `supersedes`, invalid front-matter).
    pub fn open_read_only(dir: impl AsRef<Path>) -> Result<Self> {
        let root = dir.as_ref().to_path_buf();
        if !root.exists() {
            bail!("memory directory does not exist: {}", root.display());
        }
        if !root.is_dir() {
            bail!("memory path is not a directory: {}", root.display());
        }
        let cards_dir = resolve_cards_dir_readonly(&root);
        let (cards, parse_errors) = load_cards_from_dir(&cards_dir)?;
        if !parse_errors.is_empty() {
            let first = &parse_errors[0];
            bail!(
                "failed to parse {} card file(s), first error in {}: {}",
                parse_errors.len(),
                first.path,
                first.error
            );
        }
        let (dag, effective_status, issues) = build_and_audit(&cards);
        let fatal: Vec<&DagIssue> = issues.iter().filter(|i| i.is_fatal_structural()).collect();
        if !fatal.is_empty() {
            bail!(
                "memory store DAG validation failed ({} structural error(s)): {}",
                fatal.len(),
                fatal[0]
            );
        }
        Ok(Self {
            root,
            cards_dir,
            cards,
            effective_status,
            dag,
            _mode: PhantomData,
        })
    }
}

impl MemoryStore<ReadWrite> {
    /// Open or initialize a memory directory for read-write operations (ingest, supersession, repair).
    ///
    /// Preserves an existing flat layout (when `root` already contains `*.md` cards and has no
    /// `cards/` subdirectory) so `open_rw` / `fsck --repair` always operates on the same layout
    /// audited by `open_read_only` / `fsck_dir`. Creates `root/cards/` only when initializing a
    /// brand-new or empty store.
    pub fn open_rw(dir: impl AsRef<Path>) -> Result<Self> {
        let root = dir.as_ref().to_path_buf();
        let cards_dir = resolve_cards_dir_rw(&root)?;
        let _guard = acquire_write_lock(&root)?;

        let (cards, parse_errors) = load_cards_from_dir(&cards_dir)?;
        if !parse_errors.is_empty() {
            let first = &parse_errors[0];
            bail!(
                "failed to parse {} card file(s), first error in {}: {}",
                parse_errors.len(),
                first.path,
                first.error
            );
        }
        let (dag, effective_status, issues) = build_and_audit(&cards);
        let fatal: Vec<&DagIssue> = issues.iter().filter(|i| i.is_fatal_structural()).collect();
        if !fatal.is_empty() {
            bail!(
                "memory store DAG validation failed ({} structural error(s)): {}",
                fatal.len(),
                fatal[0]
            );
        }
        Ok(Self {
            root,
            cards_dir,
            cards,
            effective_status,
            dag,
            _mode: PhantomData,
        })
    }

    fn reload_under_lock(&mut self) -> Result<()> {
        let (cards, parse_errors) = load_cards_from_dir(&self.cards_dir)?;
        if !parse_errors.is_empty() {
            let first = &parse_errors[0];
            bail!(
                "failed to parse {} card file(s) while reloading store, first error in {}: {}",
                parse_errors.len(),
                first.path,
                first.error
            );
        }
        let (dag, effective_status, issues) = build_and_audit(&cards);
        let fatal: Vec<&DagIssue> = issues.iter().filter(|i| i.is_fatal_structural()).collect();
        if !fatal.is_empty() {
            bail!(
                "memory store DAG validation failed while reloading ({} structural error(s)): {}",
                fatal.len(),
                fatal[0]
            );
        }
        self.cards = cards;
        self.dag = dag;
        self.effective_status = effective_status;
        Ok(())
    }

    /// Insert or update a card with full pre-write card + DAG validation, cross-handle locking,
    /// and atomic disk write.
    pub fn put_card(&mut self, card: Card) -> Result<()> {
        let rendered = render_and_validate_card(&card)?;
        let _guard = acquire_write_lock(&self.root)?;
        self.reload_under_lock()?;

        let mut candidate = self.cards.clone();
        candidate.insert(card.id.clone(), card.clone());
        let (dag, effective_status, issues) = build_and_audit(&candidate);
        let fatal: Vec<&DagIssue> = issues.iter().filter(|i| i.is_fatal_structural()).collect();
        if !fatal.is_empty() {
            bail!(
                "refusing card `{}`: DAG invariant violation: {}",
                card.id,
                fatal[0]
            );
        }

        let path = self.card_path(&card.id);
        atomic_write(&path, rendered.as_bytes())?;

        self.cards = candidate;
        self.dag = dag;
        self.effective_status = effective_status;
        Ok(())
    }

    /// Crash-safe 2-step supersession:
    /// 1. Atomically write `new_card` with `supersedes` containing `old_id`.
    /// 2. Atomically rewrite `old_id` with `status: superseded_by:<new_id>`.
    pub fn supersede(&mut self, old_id: &str, new_card: Card) -> Result<()> {
        self.supersede_with_fault(old_id, new_card, SupersedeFault::None)
    }

    /// 2-step supersession with an optional fault injection point between Step 1 and Step 2.
    ///
    /// Serialized across handles and processes via the store write lock, reloading disk state
    /// before validation so stale or concurrent handles cannot fork a supersession chain.
    /// After Step 1 commits on disk, the handle's in-memory view is immediately updated to
    /// reflect disk (new card present, old card's materialized `status` still untouched) so a
    /// failure before Step 2 never leaves the writer believing `old_id` is still active.
    pub fn supersede_with_fault(
        &mut self,
        old_id: &str,
        mut new_card: Card,
        fault: SupersedeFault,
    ) -> Result<()> {
        let _guard = acquire_write_lock(&self.root)?;
        self.reload_under_lock()?;

        if new_card.id == old_id {
            bail!("card `{old_id}` cannot supersede itself");
        }
        if self.cards.contains_key(&new_card.id) {
            bail!("new superseding card `{}` already exists", new_card.id);
        }
        let Some(existing_old) = self.cards.get(old_id) else {
            bail!("cannot supersede missing card `{old_id}`");
        };
        if !self.is_active(old_id) {
            bail!(
                "cannot supersede card `{old_id}`: already superseded ({:?}) — forks are forbidden",
                self.effective_status(old_id)
            );
        }
        if new_card.status != CardStatus::Active {
            bail!(
                "new superseding card `{}` must have `status: active`",
                new_card.id
            );
        }
        if !new_card.supersedes.iter().any(|s| s == old_id) {
            new_card.supersedes.push(old_id.to_string());
        }

        let mut updated_old = existing_old.clone();
        updated_old.status = CardStatus::SupersededBy(new_card.id.clone());

        let new_rendered = render_and_validate_card(&new_card)?;
        let old_rendered = render_and_validate_card(&updated_old)?;

        // Validate candidate DAG before touching disk.
        let mut candidate = self.cards.clone();
        candidate.insert(new_card.id.clone(), new_card.clone());
        candidate.insert(old_id.to_string(), updated_old.clone());
        let (dag, effective_status, issues) = build_and_audit(&candidate);
        let fatal: Vec<&DagIssue> = issues.iter().filter(|i| i.is_fatal_structural()).collect();
        if !fatal.is_empty() {
            bail!(
                "refusing supersession `{}` -> `{old_id}`: {}",
                new_card.id,
                fatal[0]
            );
        }

        // Step 1: atomically persist new card (`supersedes` is source of truth).
        let new_path = self.card_path(&new_card.id);
        atomic_write(&new_path, new_rendered.as_bytes())?;

        // Immediately publish the disk-accurate post-Step-1 graph into this handle (keeping
        // `old_id`'s materialized `status` field unchanged) so a fault or error in Step 2
        // cannot leave this handle thinking `old_id` is still active and permitting a fork.
        self.cards.insert(new_card.id.clone(), new_card.clone());
        let (step1_dag, step1_effective, _) = build_and_audit(&self.cards);
        self.dag = step1_dag;
        self.effective_status = step1_effective;

        if fault == SupersedeFault::AfterStep1 {
            bail!(
                "injected fault after supersession step 1 (wrote `{}`, skipped status update on `{old_id}`)",
                new_card.id
            );
        }

        // Step 2: atomically update old card's materialized status.
        let old_path = self.card_path(old_id);
        atomic_write(&old_path, old_rendered.as_bytes())?;

        self.cards = candidate;
        self.dag = dag;
        self.effective_status = effective_status;
        Ok(())
    }

    /// Repair materialized `status` mismatches derived from `supersedes` (finishing interrupted
    /// Step 2 writes). Refuses to repair if any unrepairable structural or parse error exists.
    ///
    /// Executes under the store write lock and repairs directly from the freshly audited disk
    /// card map so concurrent edits to card bodies are never overwritten with stale cache state.
    pub fn repair(&mut self) -> Result<FsckReport> {
        let _guard = acquire_write_lock(&self.root)?;
        let (mut disk_cards, parse_errors) = load_cards_from_dir(&self.cards_dir)?;
        let (_, _, dag_issues) = build_and_audit(&disk_cards);
        let initial = FsckReport {
            cards_scanned: disk_cards.len() + parse_errors.len(),
            parse_errors,
            dag_issues,
            repaired_cards: Vec::new(),
        };
        if initial.has_unrepairable() {
            bail!(
                "cannot repair memory store with unrepairable error(s): parse_errors={}, dag_issues={}",
                initial.parse_errors.len(),
                initial.dag_issues.len()
            );
        }

        let mut repaired = Vec::new();
        for issue in &initial.dag_issues {
            if let DagIssue::StatusMismatch {
                card_id,
                expected_status,
                ..
            } = issue
                && let Some(card) = disk_cards.get_mut(card_id)
            {
                card.status = expected_status.clone();
                let rendered = render_and_validate_card(card)?;
                let path = self.cards_dir.join(format!("{card_id}.md"));
                atomic_write(&path, rendered.as_bytes())?;
                repaired.push(card_id.clone());
            }
        }

        let (dag, effective_status, remaining) = build_and_audit(&disk_cards);
        self.cards = disk_cards;
        self.dag = dag;
        self.effective_status = effective_status;

        Ok(FsckReport {
            cards_scanned: self.cards.len(),
            parse_errors: Vec::new(),
            dag_issues: remaining,
            repaired_cards: repaired,
        })
    }

    fn card_path(&self, id: &str) -> PathBuf {
        self.cards_dir.join(format!("{id}.md"))
    }
}

/// Strictly read-only directory audit (`alex-memory fsck --dir <dir>`).
///
/// Collects all front-matter parse errors (including unknown keys) AND all DAG invariant
/// violations without writing a single byte to disk.
pub fn fsck_dir(dir: impl AsRef<Path>) -> Result<FsckReport> {
    let root = dir.as_ref();
    if !root.exists() {
        bail!("memory directory does not exist: {}", root.display());
    }
    let cards_dir = resolve_cards_dir_readonly(root);
    let (cards, parse_errors) = load_cards_from_dir(&cards_dir)?;
    let (_, _, dag_issues) = build_and_audit(&cards);
    Ok(FsckReport {
        cards_scanned: cards.len() + parse_errors.len(),
        parse_errors,
        dag_issues,
        repaired_cards: Vec::new(),
    })
}

fn resolve_cards_dir_readonly(root: &Path) -> PathBuf {
    let nested = root.join("cards");
    if nested.is_dir() {
        nested
    } else {
        root.to_path_buf()
    }
}

fn dir_has_card_files(dir: &Path) -> Result<bool> {
    if !dir.is_dir() {
        return Ok(false);
    }
    for entry in
        fs::read_dir(dir).with_context(|| format!("reading directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|s| s.to_str())
            && !name.starts_with('.')
            && name.ends_with(".md")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn resolve_cards_dir_rw(root: &Path) -> Result<PathBuf> {
    let nested = root.join("cards");
    if nested.is_dir() {
        return Ok(nested);
    }
    if dir_has_card_files(root)? {
        return Ok(root.to_path_buf());
    }
    fs::create_dir_all(&nested)
        .with_context(|| format!("creating cards directory {}", nested.display()))?;
    Ok(nested)
}

fn render_and_validate_card(card: &Card) -> Result<String> {
    card.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
    let rendered = card.to_markdown();
    Card::parse_markdown(&rendered).map_err(|e| {
        anyhow::anyhow!(
            "refusing card `{}`: serialized markdown failed loader roundtrip validation: {e}",
            card.id
        )
    })?;
    Ok(rendered)
}

/// Exclusive in-process + cross-process store write lock guard.
///
/// Field order ensures `_os_lock` drops (releasing OS `flock`) before `_in_proc_guard` drops.
struct StoreWriteGuard {
    _os_lock: File,
    _in_proc_guard: std::sync::MutexGuard<'static, ()>,
}

fn in_proc_lock_for(root: &Path) -> &'static Mutex<()> {
    static LOCKS: OnceLock<Mutex<BTreeMap<PathBuf, &'static Mutex<()>>>> = OnceLock::new();
    let table = LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let key = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut map = table.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(key)
        .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
}

fn acquire_write_lock(root: &Path) -> Result<StoreWriteGuard> {
    fs::create_dir_all(root)
        .with_context(|| format!("ensuring store root exists: {}", root.display()))?;
    let in_proc = in_proc_lock_for(root);
    let in_proc_guard = in_proc.lock().unwrap_or_else(|e| e.into_inner());
    let lock_path = root.join(".alex-memory.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("opening store lockfile {}", lock_path.display()))?;
    lock_file
        .lock()
        .with_context(|| format!("acquiring exclusive lock on {}", lock_path.display()))?;
    Ok(StoreWriteGuard {
        _os_lock: lock_file,
        _in_proc_guard: in_proc_guard,
    })
}

fn load_cards_from_dir(dir: &Path) -> Result<(BTreeMap<CardId, Card>, Vec<FileParseError>)> {
    let mut cards = BTreeMap::new();
    let mut parse_errors = Vec::new();
    if !dir.exists() {
        return Ok((cards, parse_errors));
    }

    let mut md_paths: Vec<PathBuf> = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("reading directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        // Ignore hidden/temp atomic write artifacts.
        if name.starts_with('.') || !name.ends_with(".md") {
            continue;
        }
        md_paths.push(path);
    }
    md_paths.sort();

    for path in md_paths {
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                parse_errors.push(FileParseError {
                    path: path.display().to_string(),
                    error: format!("failed to read UTF-8 card file: {e}"),
                });
                continue;
            }
        };
        match Card::parse_markdown(&raw) {
            Ok(card) => {
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                if stem != card.id {
                    parse_errors.push(FileParseError {
                        path: path.display().to_string(),
                        error: format!(
                            "filename stem `{stem}` does not match front-matter id `{}`",
                            card.id
                        ),
                    });
                    continue;
                }
                if cards.insert(card.id.clone(), card).is_some() {
                    parse_errors.push(FileParseError {
                        path: path.display().to_string(),
                        error: format!("duplicate card id `{stem}`"),
                    });
                }
            }
            Err(err) => {
                parse_errors.push(FileParseError {
                    path: path.display().to_string(),
                    error: err.to_string(),
                });
            }
        }
    }

    Ok((cards, parse_errors))
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Crash-safe atomic file write: write to same-directory temp file, `sync_all`, atomic `rename`,
/// plus best-effort parent directory `sync_all` on Unix.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot atomic_write path without parent: {}",
            path.display()
        )
    })?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid file name: {}", path.display()))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".tmp-{file_name}-{}-{seq}", std::process::id()));

    {
        let mut f = File::create(&tmp_path)
            .with_context(|| format!("creating temp file {}", tmp_path.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("writing temp file {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("syncing temp file {}", tmp_path.display()))?;
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("renaming {} -> {}", tmp_path.display(), path.display()));
    }

    #[cfg(unix)]
    {
        if let Ok(dir_handle) = File::open(parent) {
            let _ = dir_handle.sync_all();
        }
    }

    Ok(())
}
