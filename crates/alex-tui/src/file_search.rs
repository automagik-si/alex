//! Fast `.gitignore`-aware workspace fuzzy file search adapted from
//! `openai/codex` (`codex-rs/file-search/src/lib.rs` @ `57a86aa4a619b4df16421777106c529f88d16776`, Apache-2.0).
//!
//! Uses `ignore::WalkBuilder` + `nucleo` fuzzy matcher so `@file` autocomplete
//! stays instantaneous on large repositories without pulling in `codex-core`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;

use ignore::WalkBuilder;
use nucleo::pattern::{AtomKind, CaseMatching, Normalization, Pattern};
use nucleo::{Config, Matcher, Utf32Str};

/// A fuzzy-matched workspace file candidate for `@file` popup display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMatch {
    /// Relative POSIX-style path from the workspace root.
    pub path: String,
    /// Relevance score (higher is better).
    pub score: u32,
    /// Character (scalar) offsets into `path` that matched the query (sorted, deduplicated).
    pub indices: Vec<u32>,
}

/// Snapshot of workspace files discovered in the background, queried synchronously on keystroke.
#[derive(Clone)]
pub struct WorkspaceFileIndex {
    root: PathBuf,
    entries: Arc<RwLock<Vec<String>>>,
    walk_complete: Arc<AtomicBool>,
}

const MAX_INDEXED_FILES: usize = 50_000;

impl WorkspaceFileIndex {
    pub fn disabled() -> Self {
        Self { root: PathBuf::new(), entries: Default::default(), walk_complete: Arc::new(AtomicBool::new(true)) }
    }

    /// Spawn a lightweight background walker over `root` honoring `.gitignore`.
    pub fn spawn(root: PathBuf) -> Self {
        let entries = Arc::new(RwLock::new(Vec::new()));
        let walk_complete = Arc::new(AtomicBool::new(false));
        let entries_bg = Arc::clone(&entries);
        let done_bg = Arc::clone(&walk_complete);
        let root_bg = root.clone();

        let _ = thread::Builder::new().name("alex-file-index".into()).spawn(move || {
            let files = scan_workspace_files(&root_bg, MAX_INDEXED_FILES);
            if let Ok(mut guard) = entries_bg.write() {
                *guard = files;
            }
            done_bg.store(true, Ordering::Release);
        });

        Self { root, entries, walk_complete }
    }

    /// Build an index synchronously (useful in unit tests).
    pub fn build_sync(root: PathBuf) -> Self {
        let files = scan_workspace_files(&root, MAX_INDEXED_FILES);
        Self {
            root,
            entries: Arc::new(RwLock::new(files)),
            walk_complete: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn is_complete(&self) -> bool {
        self.walk_complete.load(Ordering::Acquire)
    }

    pub fn file_count(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Return up to `limit` fuzzy-matched workspace paths with highlight indices.
    pub fn search(&self, query: &str, limit: usize) -> Vec<FileMatch> {
        let Ok(guard) = self.entries.read() else {
            return Vec::new();
        };
        if limit == 0 {
            return Vec::new();
        }
        let q = query.trim();
        if q.is_empty() {
            return guard
                .iter()
                .take(limit)
                .map(|p| FileMatch { path: p.clone(), score: 0, indices: Vec::new() })
                .collect();
        }

        let mut matcher = Matcher::new(Config::DEFAULT.match_paths());
        let pattern = Pattern::new(q, CaseMatching::Smart, Normalization::Smart, AtomKind::Fuzzy);
        let mut buf = Vec::new();
        let mut indices = Vec::new();
        let mut scored: Vec<FileMatch> = Vec::new();

        for path in guard.iter() {
            indices.clear();
            let haystack = Utf32Str::new(path, &mut buf);
            if let Some(score) = pattern.indices(haystack, &mut matcher, &mut indices) {
                indices.sort_unstable();
                indices.dedup();
                scored.push(FileMatch {
                    path: path.clone(),
                    score,
                    indices: indices.clone(),
                });
            }
        }

        scored.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.path.len().cmp(&b.path.len()))
                .then_with(|| a.path.cmp(&b.path))
        });
        scored.truncate(limit);
        scored
    }
}

fn scan_workspace_files(root: &Path, cap: usize) -> Vec<String> {
    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .follow_links(false)
        .max_depth(Some(12))
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .ignore(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git"
                    | "node_modules"
                    | "target"
                    | ".next"
                    | "__pycache__"
                    | ".venv"
                    | ".alex-spill"
                    | ".cache"
                    | ".cargo"
                    | ".rustup"
                    | ".npm"
                    | ".pnpm-store"
                    | ".local"
            )
        });

    for (idx, entry) in builder.build().flatten().enumerate() {
        if out.len() >= cap || ((idx & 255) == 0 && std::time::Instant::now() >= deadline) {
            break;
        }
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        if let Ok(rel) = entry.path().strip_prefix(root) {
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if !rel_s.is_empty() {
                out.push(rel_s);
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn fuzzy_file_search_ranks_exact_matches_and_skips_ignored_dirs() {
        let dir = std::env::temp_dir().join(format!("alex-tui-fsearch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/ui")).unwrap();
        fs::create_dir_all(dir.join("target/debug")).unwrap();
        fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(dir.join("src/ui/composer.rs"), "// composer\n").unwrap();
        fs::write(dir.join("README.md"), "# alex\n").unwrap();
        fs::write(dir.join("target/debug/ignored.rs"), "// skip\n").unwrap();

        let idx = WorkspaceFileIndex::build_sync(dir.clone());
        assert!(idx.is_complete());
        assert_eq!(idx.file_count(), 3);

        let hits = idx.search("comp", 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "src/ui/composer.rs");
        assert!(!hits[0].indices.is_empty());

        let all = idx.search("", 2);
        assert_eq!(all.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
