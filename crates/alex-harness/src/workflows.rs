//! Zero-JS dynamic workflow discovery & plugin bridge for Alex Core (RFC 0002).
//!
//! Mirrors `task_types.rs`:
//! - Global workflows:  `~/.alex/workflows/<name>.js` (override via `ALEX_WORKFLOWS_DIR`)
//! - Project workflows: `<workspace>/.alex/workflows/<name>.js`
//!
//! Security & KV invariants:
//! - ZERO JavaScript runtime (`rquickjs`) is compiled into Core `alex-harness` (`0 B` bloat).
//! - Metadata is extracted statically via `alex_protocol::workflow::parse_static_meta`.
//! - Byte-identical duplicates across global/project roots deduplicate; divergent collisions
//!   with the same name **fail closed** until disambiguated.
//! - `<available_workflows>` is injected into the parent's initial user message ONLY when at
//!   least one workflow exists (zero token tax in vanilla runs).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use alex_agentd::alex_llm::{ThinkingLevel, resolve_worker_model};
use alex_protocol::workflow::{
    WorkflowMeta, normalize_workflow_name, parse_static_meta,
};
use anyhow::{Result, anyhow, bail};
use sha2::{Digest, Sha256};

use crate::plugins::resolve_plugin_binary;

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowSpec {
    pub name: String,
    pub meta: WorkflowMeta,
    pub source: WorkflowSource,
    pub sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct WorkflowRegistry {
    specs: BTreeMap<String, WorkflowSpec>,
    collisions: Vec<String>,
}

impl WorkflowRegistry {
    /// Discover workflows from `~/.alex/workflows/*.js` (or `ALEX_WORKFLOWS_DIR`)
    /// and `<workspace>/.alex/workflows/*.js`.
    pub fn discover(workspace: &Path) -> Self {
        let global_dir = default_global_workflows_dir();
        let project_dir = workspace.join(".alex").join("workflows");
        Self::discover_from_dirs(global_dir.as_deref(), Some(project_dir.as_path()))
    }

    /// Deterministic loader taking explicit directories (used by production discovery & tests).
    pub fn discover_from_dirs(global_dir: Option<&Path>, project_dir: Option<&Path>) -> Self {
        let mut reg = Self::default();
        if let Some(dir) = global_dir {
            reg.load_dir(dir, false);
        }
        if let Some(dir) = project_dir {
            reg.load_dir(dir, true);
        }
        reg
    }

    fn load_dir(&mut self, root: &Path, is_project: bool) {
        let Ok(entries) = std::fs::read_dir(root) else {
            return;
        };
        let mut files: Vec<PathBuf> = entries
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
                name: normalize_workflow_name(stem),
                description: format!("Dynamic workflow `{}`", normalize_workflow_name(stem)),
                when_to_use: String::new(),
                phases: Vec::new(),
            });
            let key = normalize_workflow_name(if meta.name.trim().is_empty() { stem } else { &meta.name });
            if key.is_empty() {
                continue;
            }
            let source = if is_project {
                WorkflowSource::Project(path.clone())
            } else {
                WorkflowSource::Global(path.clone())
            };
            if let Some(existing) = self.specs.get(&key) {
                if existing.sha256 == sha256 {
                    if is_project {
                        self.specs.insert(
                            key.clone(),
                            WorkflowSpec {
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
                self.specs.remove(&key);
                continue;
            }
            self.specs.insert(
                key.clone(),
                WorkflowSpec {
                    name: key,
                    meta,
                    source,
                    sha256,
                },
            );
        }
    }

    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    pub fn list(&self) -> Vec<&WorkflowSpec> {
        self.specs.values().collect()
    }

    pub fn collisions(&self) -> &[String] {
        &self.collisions
    }

    pub fn resolve(&self, requested: &str) -> Result<&WorkflowSpec> {
        let key = normalize_workflow_name(requested);
        for c in &self.collisions {
            if c.contains(&format!("`{key}`")) {
                bail!("{c}");
            }
        }
        self.specs.get(&key).ok_or_else(|| {
            let avail: Vec<&str> = self.specs.keys().map(String::as_str).collect();
            if avail.is_empty() {
                anyhow!("unknown workflow `{key}` (no workflows found in .alex/workflows/ or ~/.alex/workflows/)")
            } else {
                anyhow!("unknown workflow `{key}`; available workflows: {}", avail.join(", "))
            }
        })
    }

    /// Compact XML index injected into the parent's initial user message (`K9`) ONLY when at least
    /// one workflow is discovered (zero token tax in vanilla runs).
    pub fn format_available_index(&self) -> Option<String> {
        if self.specs.is_empty() {
            return None;
        }
        let mut lines = Vec::with_capacity(self.specs.len() + 3);
        lines.push("<available_workflows>".to_string());
        lines.push("Spawn any workflow via `task({ \"workflow\": \"<name>\", \"args\": { ... } })`:".to_string());
        for spec in self.specs.values() {
            let desc = if spec.meta.description.is_empty() {
                format!("Dynamic workflow `{}`", spec.name)
            } else {
                spec.meta.description.clone()
            };
            if spec.meta.when_to_use.is_empty() {
                lines.push(format!("- `{}` ({}): {}", spec.name, spec.source.label(), desc));
            } else {
                lines.push(format!(
                    "- `{}` ({}): {} (when: {})",
                    spec.name,
                    spec.source.label(),
                    desc,
                    spec.meta.when_to_use
                ));
            }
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
    Some(alex_agentd::auth::alex_home_dir()?.join("workflows"))
}

/// Resolve the standalone `alex-workflow` plugin binary (supports `ALEX_WORKFLOW_BIN` test override).
pub fn resolve_workflow_plugin_bin() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("ALEX_WORKFLOW_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    resolve_plugin_binary("workflow")
}

/// Charter-honest model routing for workflow `agent(..., { model })` requests:
/// - Tier aliases (`worker`, `fast`, `haiku`, `sonnet`) -> `resolve_worker_model(parent_model)`.
/// - Heavy tier aliases (`reasoner`, `judge`, `opus`, `default`, `inherit`) or omitted -> `parent_model`.
/// - Explicit model identifier -> passed through (and subject to `should_fallback_worker_model`).
pub fn resolve_workflow_agent_model(parent_model: &str, requested: Option<&str>) -> String {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return resolve_worker_model(parent_model);
    };
    match raw.to_ascii_lowercase().as_str() {
        "worker" | "fast" | "light" | "haiku" | "sonnet" | "flash" | "flash_lite" => {
            resolve_worker_model(parent_model)
        }
        "reasoner" | "judge" | "heavy" | "opus" | "pro" | "default" | "inherit" => {
            parent_model.to_string()
        }
        _ => raw.to_string(),
    }
}

/// Optional thinking-effort override requested by a workflow `agent(..., { effort })` call.
pub fn resolve_workflow_agent_thinking(
    default_thinking: ThinkingLevel,
    requested: Option<&str>,
) -> ThinkingLevel {
    requested
        .and_then(|raw| ThinkingLevel::parse(raw).ok())
        .unwrap_or(default_thinking)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("alex-core-wf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discovery_handles_zero_overhead_dedupe_and_fail_closed_collision() {
        let empty = WorkflowRegistry::default();
        assert!(empty.is_empty());
        assert!(empty.format_available_index().is_none());

        let root = tmp_dir("disc");
        let global = root.join("global");
        let project = root.join("project");
        std::fs::create_dir_all(&global).unwrap();
        std::fs::create_dir_all(&project).unwrap();

        let shared = "export const meta = { name: 'council', description: 'Four-lens review', whenToUse: 'Design calls' };\nreturn { ok: true };\n";
        std::fs::write(global.join("council.js"), shared).unwrap();
        std::fs::write(project.join("council.js"), shared).unwrap();

        std::fs::write(global.join("gate.js"), "export const meta = { name: 'gate', description: 'v1' }; return { ok: true };").unwrap();
        std::fs::write(project.join("gate.js"), "export const meta = { name: 'gate', description: 'v2' }; return { ok: false };").unwrap();

        let reg = WorkflowRegistry::discover_from_dirs(Some(&global), Some(&project));
        assert_eq!(reg.list().len(), 1);
        let council = reg.resolve("council").unwrap();
        assert_eq!(council.meta.description, "Four-lens review");
        assert!(matches!(council.source, WorkflowSource::Project(_)));
        assert_eq!(reg.collisions().len(), 1);
        assert!(reg.resolve("gate").unwrap_err().to_string().contains("divergent workflow collision"));

        let idx = reg.format_available_index().unwrap();
        assert!(idx.contains("<available_workflows>"));
        assert!(idx.contains("`council` (project): Four-lens review (when: Design calls)"));
        assert!(!idx.contains("`gate`"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn charter_honest_model_and_thinking_routing() {
        assert_eq!(resolve_workflow_agent_model("alex-bench-nvfp4", Some("reasoner")), "alex-bench-nvfp4");
        assert_eq!(resolve_workflow_agent_model("alex-bench-nvfp4", Some("opus")), "alex-bench-nvfp4");
        assert_eq!(
            resolve_workflow_agent_model("alex-bench-nvfp4", Some("worker")),
            resolve_worker_model("alex-bench-nvfp4")
        );
        assert_eq!(
            resolve_workflow_agent_model("alex-bench-nvfp4", Some("custom-model-x")),
            "custom-model-x"
        );
        assert_eq!(resolve_workflow_agent_thinking(ThinkingLevel::High, Some("low")), ThinkingLevel::Low);
        assert_eq!(resolve_workflow_agent_thinking(ThinkingLevel::High, Some("invalid")), ThinkingLevel::High);
    }
}
