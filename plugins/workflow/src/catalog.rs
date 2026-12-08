//! Zero-ceremony drop-in workflow catalog (`.alex/workflows/*.js` + `~/.alex/workflows/*.js`)
//! with static literal `export const meta = { ... }` parsing (zero JS evaluation at discovery)
//! and fail-closed divergent SHA-256 collision detection (RFC 0002).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use alex_protocol::workflow::{
    WorkflowMeta, WorkflowPhaseMeta, locate_export_meta_span, normalize_workflow_name as normalize_name,
    parse_static_meta, strip_export_meta,
};
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkflowSource {
    Global(PathBuf),
    Project(PathBuf),
}

impl WorkflowSource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Global(_) => "global",
            Self::Project(_) => "project",
        }
    }

    pub fn path(&self) -> &Path {
        match self {
            Self::Global(p) | Self::Project(p) => p.as_path(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowEntry {
    pub name: String,
    pub meta: WorkflowMeta,
    pub source: WorkflowSource,
    pub sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct WorkflowCatalog {
    entries: BTreeMap<String, WorkflowEntry>,
    collisions: Vec<String>,
}

impl WorkflowCatalog {
    /// Discover workflows from global `~/.alex/workflows/*.js` (or `ALEX_WORKFLOWS_DIR`)
    /// and project `<workspace>/.alex/workflows/*.js`.
    pub fn discover(workspace: &Path) -> Self {
        let global_dir = default_global_workflows_dir();
        let project_dir = workspace.join(".alex").join("workflows");
        Self::discover_from_dirs(global_dir.as_deref(), Some(project_dir.as_path()))
    }

    /// Deterministic loader taking explicit roots (global first, project second).
    /// Byte-identical SHA-256 duplicates across roots deduplicate silently;
    /// divergent files with the same workflow name are recorded as fail-closed collisions.
    pub fn discover_from_dirs(global_dir: Option<&Path>, project_dir: Option<&Path>) -> Self {
        let mut cat = Self::default();
        if let Some(dir) = global_dir {
            cat.load_dir(dir, false);
        }
        if let Some(dir) = project_dir {
            cat.load_dir(dir, true);
        }
        cat
    }

    fn load_dir(&mut self, root: &Path, is_project: bool) {
        let Ok(rd) = std::fs::read_dir(root) else {
            return;
        };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("js")))
            .collect();
        files.sort();

        for path in files {
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let sha256 = sha256_hex(raw.as_bytes());
            let meta = parse_static_meta(&raw).unwrap_or_else(|| WorkflowMeta {
                name: normalize_name(stem),
                description: format!("Dynamic workflow `{}`", normalize_name(stem)),
                when_to_use: String::new(),
                phases: Vec::new(),
            });
            let key = normalize_name(if meta.name.trim().is_empty() { stem } else { &meta.name });
            if key.is_empty() {
                continue;
            }
            let source = if is_project {
                WorkflowSource::Project(path.clone())
            } else {
                WorkflowSource::Global(path.clone())
            };
            if let Some(existing) = self.entries.get(&key) {
                if existing.sha256 == sha256 {
                    if is_project {
                        self.entries.insert(
                            key.clone(),
                            WorkflowEntry {
                                name: key,
                                meta,
                                source,
                                sha256,
                            },
                        );
                    }
                    continue;
                }
                let msg = format!(
                    "divergent workflow collision for `{key}`: {} (sha256={}) vs {} (sha256={}); remove or reconcile one copy before running",
                    existing.source.path().display(),
                    &existing.sha256[..12],
                    path.display(),
                    &sha256[..12],
                );
                self.collisions.push(msg);
                self.entries.remove(&key);
                continue;
            }
            self.entries.insert(
                key.clone(),
                WorkflowEntry {
                    name: key,
                    meta,
                    source,
                    sha256,
                },
            );
        }
    }

    pub fn list(&self) -> Vec<&WorkflowEntry> {
        self.entries.values().collect()
    }

    pub fn collisions(&self) -> &[String] {
        &self.collisions
    }

    pub fn resolve(&self, name: &str) -> Result<&WorkflowEntry> {
        let key = normalize_name(name);
        for c in &self.collisions {
            if c.contains(&format!("`{key}`")) {
                bail!("{c}");
            }
        }
        self.entries.get(&key).ok_or_else(|| {
            let avail: Vec<&str> = self.entries.keys().map(String::as_str).collect();
            if avail.is_empty() {
                anyhow!("unknown workflow `{key}` (no workflows found in .alex/workflows/ or ~/.alex/workflows/)")
            } else {
                anyhow!("unknown workflow `{key}`; available workflows: {}", avail.join(", "))
            }
        })
    }

    pub fn format_available_index(&self) -> Option<String> {
        if self.entries.is_empty() {
            return None;
        }
        let mut lines = Vec::with_capacity(self.entries.len() + 2);
        lines.push("<available_workflows>".to_string());
        for entry in self.entries.values() {
            let desc = if entry.meta.description.is_empty() {
                format!("Dynamic workflow `{}`", entry.name)
            } else {
                entry.meta.description.clone()
            };
            lines.push(format!("- `{}` ({}): {}", entry.name, entry.source.label(), desc));
        }
        lines.push("</available_workflows>".to_string());
        Some(lines.join("\n"))
    }
}

pub fn default_global_workflows_dir() -> Option<PathBuf> {
    if let Ok(override_dir) = std::env::var("ALEX_WORKFLOWS_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(alex_home) = std::env::var("ALEX_HOME") {
        let trimmed = alex_home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("workflows"));
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".alex").join("workflows"))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
