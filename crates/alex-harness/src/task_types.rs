//! CORPO LEVE `.md` task-type plugin loader for disposable `task` subagents.
//!
//! Dead simple — zero folders per type, zero YAML frontmatter:
//! - Built-in default: `standard` (disposable single-window worker optimized for `alex-swarm`)
//! - Global plugins:   `~/.alex/tasks/<name>.md` (override directory via `ALEX_TASKS_DIR`)
//! - Project plugins:  `<workspace>/.alex/tasks/<name>.md` (overrides global & builtin by filename)
//!
//! Each `.md` file is just a plain Markdown prompt. Its filename stem is the `task_type` name
//! (e.g. `.alex/tasks/reviewer.md` -> `task_type: "reviewer"`), and its first non-empty line is
//! used as the 1-line summary in `<available_task_types>`.
//!
//! Prefix-cache invariant (Lab Job 37 K9 + P1-2):
//! - System prompt `H_0` and tool declarations stay 100% byte-identical across parent & workers.
//! - Available task types are indexed in the parent's initial user message (`<available_task_types>`).
//! - The chosen task type's Markdown prompt is injected in the worker's user-message tail (`<task_type>`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use alex_agentd::alex_llm::WORKER_SOFT_CONTEXT_BUDGET;

pub const DEFAULT_TASK_TYPE_NAME: &str = "standard";
pub const DEFAULT_WORKER_MAX_TURNS: u64 = 40;

const STANDARD_TASK_PROMPT: &str = "\
You are a disposable single-window Alex `task` worker.
- Solve ONLY your assigned objective cleanly within this single context window (no compaction).
- Stay strictly inside your assigned file ownership (if specified).
- Verify your work before finishing (run targeted checks/tests when mutating code or configs).
- Keep tool output concise; do not dump giant files unnecessarily.
- When finished (or if blocked), return a crisp final report listing:
  1. Outcome (`done` or `blocked`)
  2. Exact files read/modified
  3. Verification commands & observed results
  4. Any unresolved blockers or follow-ups for the orchestrator.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskTypeSource {
    Builtin,
    Global(PathBuf),
    Project(PathBuf),
}

impl TaskTypeSource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Global(_) => "global",
            Self::Project(_) => "project",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTypeSpec {
    pub name: String,
    pub description: String,
    pub prompt: String,
    pub max_turns: u64,
    pub soft_context_tokens: u64,
    pub source: TaskTypeSource,
}

impl TaskTypeSpec {
    pub fn builtin_standard() -> Self {
        Self {
            name: DEFAULT_TASK_TYPE_NAME.to_string(),
            description: "General-purpose disposable single-window worker (default)".to_string(),
            prompt: STANDARD_TASK_PROMPT.to_string(),
            max_turns: DEFAULT_WORKER_MAX_TURNS,
            soft_context_tokens: WORKER_SOFT_CONTEXT_BUDGET,
            source: TaskTypeSource::Builtin,
        }
    }
}

/// Deterministic registry of discovered `.alex/tasks/<name>.md` specs.
#[derive(Debug, Clone)]
pub struct TaskTypeRegistry {
    specs: BTreeMap<String, TaskTypeSpec>,
    has_custom_plugins: bool,
}

impl Default for TaskTypeRegistry {
    fn default() -> Self {
        let mut specs = BTreeMap::new();
        specs.insert(DEFAULT_TASK_TYPE_NAME.to_string(), TaskTypeSpec::builtin_standard());
        Self { specs, has_custom_plugins: false }
    }
}

impl TaskTypeRegistry {
    /// Discover task types from built-in `standard`, global `~/.alex/tasks/*.md` (or `ALEX_TASKS_DIR`),
    /// and project-local `<workspace>/.alex/tasks/*.md` (highest priority).
    pub fn discover(workspace: &Path) -> Self {
        let global_dir = default_global_tasks_dir();
        let project_dir = workspace.join(".alex").join("tasks");
        Self::discover_from_dirs(global_dir.as_deref(), Some(project_dir.as_path()))
    }

    /// Deterministic loader taking explicit directories (used by both production discovery and tests).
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
            .filter(|p| p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")))
            .collect();
        files.sort();

        for path in files {
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let source = if is_project {
                TaskTypeSource::Project(path.clone())
            } else {
                TaskTypeSource::Global(path.clone())
            };
            if let Some(spec) = parse_task_markdown(stem, &raw, source) {
                self.specs.insert(spec.name.clone(), spec);
                self.has_custom_plugins = true;
            }
        }
    }

    /// Resolve a requested `task_type` (defaulting to `"standard"` when omitted or empty).
    pub fn resolve(&self, requested: Option<&str>) -> Result<&TaskTypeSpec, String> {
        let key = requested
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| DEFAULT_TASK_TYPE_NAME.to_string());
        self.specs.get(&key).ok_or_else(|| {
            let avail: Vec<&str> = self.specs.keys().map(String::as_str).collect();
            format!("unknown task_type `{key}`; available task types: {}", avail.join(", "))
        })
    }

    /// All registered task types in deterministic order (`standard` first, then alphabetical).
    pub fn list(&self) -> Vec<&TaskTypeSpec> {
        let mut out = Vec::with_capacity(self.specs.len());
        if let Some(std_spec) = self.specs.get(DEFAULT_TASK_TYPE_NAME) {
            out.push(std_spec);
        }
        for (name, spec) in &self.specs {
            if name != DEFAULT_TASK_TYPE_NAME {
                out.push(spec);
            }
        }
        out
    }

    pub fn has_custom_plugins(&self) -> bool {
        self.has_custom_plugins
    }

    /// Compact XML index injected into the parent's initial user message (`K9`) when custom
    /// `.alex/tasks/*.md` files exist. Returns `None` when only built-in `standard` is present.
    pub fn format_available_index(&self) -> Option<String> {
        if !self.has_custom_plugins {
            return None;
        }
        let mut lines = Vec::new();
        lines.push("<available_task_types>".to_string());
        for spec in self.list() {
            lines.push(format!("- `{}` ({}): {}", spec.name, spec.source.label(), spec.description));
        }
        lines.push("</available_task_types>".to_string());
        Some(lines.join("\n"))
    }
}

pub fn default_global_tasks_dir() -> Option<PathBuf> {
    if let Ok(override_dir) = std::env::var("ALEX_TASKS_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join(".alex").join("tasks"))
}

fn normalize_task_type_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '-' || lower == '_' {
            out.push(lower);
        } else if lower.is_whitespace() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn derive_description(body: &str, name: &str) -> String {
    for line in body.lines() {
        let trimmed = line.trim().trim_start_matches('#').trim();
        if !trimmed.is_empty() {
            let mut out: String = trimmed.chars().take(140).collect();
            if trimmed.chars().count() > 140 {
                out.push_str("...");
            }
            return out;
        }
    }
    format!("Custom `{name}` task type")
}

/// Parse a plain Markdown task-type prompt file (`<name>.md`). No frontmatter required.
pub fn parse_task_markdown(file_stem: &str, raw: &str, source: TaskTypeSource) -> Option<TaskTypeSpec> {
    let name = normalize_task_type_name(file_stem);
    let body = raw.replace("\r\n", "\n");
    let body = body.trim();
    if name.is_empty() || body.is_empty() {
        return None;
    }
    Some(TaskTypeSpec {
        description: derive_description(body, &name),
        name,
        prompt: body.to_string(),
        max_turns: DEFAULT_WORKER_MAX_TURNS,
        soft_context_tokens: WORKER_SOFT_CONTEXT_BUDGET,
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("alex-tasktypes-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn default_registry_has_builtin_standard_and_zero_overhead_index() {
        let reg = TaskTypeRegistry::default();
        assert!(!reg.has_custom_plugins());
        assert!(reg.format_available_index().is_none());

        let std_spec = reg.resolve(None).unwrap();
        assert_eq!(std_spec.name, "standard");
        assert_eq!(std_spec.soft_context_tokens, WORKER_SOFT_CONTEXT_BUDGET);
        assert_eq!(std_spec.source, TaskTypeSource::Builtin);

        assert!(reg.resolve(Some("STANDARD")).is_ok());
        assert!(reg.resolve(Some("missing")).is_err());
    }

    #[test]
    fn discovers_flat_markdown_files_with_project_override() {
        let root = make_temp_dir("flat");
        let global = root.join("global");
        let project = root.join("project");
        std::fs::create_dir_all(&global).unwrap();
        std::fs::create_dir_all(&project).unwrap();

        std::fs::write(global.join("reviewer.md"), "# Global Code Reviewer\nReview the diff carefully.\n").unwrap();
        std::fs::write(global.join("explorer.md"), "Map call sites and report concise findings.\n").unwrap();
        std::fs::write(global.join("notes.txt"), "ignored non-markdown file").unwrap();

        // Project overrides global `reviewer.md` simply by filename
        std::fs::write(project.join("reviewer.md"), "# Project Security Reviewer\nAudit auth boundaries.\n").unwrap();

        let reg = TaskTypeRegistry::discover_from_dirs(Some(&global), Some(&project));
        assert!(reg.has_custom_plugins());
        assert!(reg.resolve(Some("notes")).is_err());

        let rev = reg.resolve(Some("reviewer")).unwrap();
        assert_eq!(rev.description, "Project Security Reviewer");
        assert!(matches!(rev.source, TaskTypeSource::Project(_)));
        assert!(rev.prompt.contains("Audit auth boundaries"));

        let exp = reg.resolve(Some("explorer")).unwrap();
        assert_eq!(exp.description, "Map call sites and report concise findings.");
        assert!(matches!(exp.source, TaskTypeSource::Global(_)));

        let idx = reg.format_available_index().unwrap();
        assert!(idx.contains("<available_task_types>"));
        assert!(idx.contains("`standard` (builtin):"));
        assert!(idx.contains("`explorer` (global): Map call sites and report concise findings."));
        assert!(idx.contains("`reviewer` (project): Project Security Reviewer"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
