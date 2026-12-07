//! CORPO LEVE `TASKTYPE.md` plugin loader for disposable `task` subagents.
//!
//! Mirrors the `SKILL.md` convention so the base harness stays tiny while users and projects
//! can define custom task types without modifying or rebuilding `alex`:
//! - Built-in default: `standard` (disposable single-window worker optimized for `alex-swarm`)
//! - Global plugins:   `~/.alex/tasks/<name>/TASKTYPE.md` (override root via `ALEX_TASKS_DIR`)
//! - Project plugins:  `<workspace>/.alex/tasks/<name>/TASKTYPE.md` (overrides global & builtin)
//!
//! Prefix-cache invariant (Lab Job 37 K9 + P1-2):
//! - System prompt `H_0` and tool declarations stay 100% byte-identical across parent & workers.
//! - Available task types are indexed in the parent's initial user message (`<available_task_types>`).
//! - The chosen task type's prompt body is injected in the worker's user-message tail (`<task_type>`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use alex_agentd::alex_llm::WORKER_SOFT_CONTEXT_BUDGET;

pub const DEFAULT_TASK_TYPE_NAME: &str = "standard";
pub const DEFAULT_WORKER_MAX_TURNS: u64 = 40;
pub const MIN_WORKER_SOFT_CONTEXT_TOKENS: u64 = 8_192;
pub const MAX_WORKER_SOFT_CONTEXT_TOKENS: u64 = 61_440;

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
    pub read_only: bool,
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
            read_only: false,
            max_turns: DEFAULT_WORKER_MAX_TURNS,
            soft_context_tokens: WORKER_SOFT_CONTEXT_BUDGET,
            source: TaskTypeSource::Builtin,
        }
    }
}

/// Deterministic registry of discovered `TASKTYPE.md` specs.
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
    /// Discover task types from built-in `standard`, global `~/.alex/tasks` (or `ALEX_TASKS_DIR`),
    /// and project-local `<workspace>/.alex/tasks` (highest priority).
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
        let mut subdirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        subdirs.sort();

        for dir in subdirs {
            let Some(md_path) = find_tasktype_file(&dir) else {
                continue;
            };
            let Ok(raw) = std::fs::read_to_string(&md_path) else {
                continue;
            };
            let folder_name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(DEFAULT_TASK_TYPE_NAME);
            let source = if is_project {
                TaskTypeSource::Project(md_path.clone())
            } else {
                TaskTypeSource::Global(md_path.clone())
            };
            if let Some(spec) = parse_tasktype_markdown(folder_name, &raw, source) {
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
    /// `TASKTYPE.md` plugins exist. Returns `None` when only built-in `standard` is present so
    /// zero extra tokens are spent on baseline runs.
    pub fn format_available_index(&self) -> Option<String> {
        if !self.has_custom_plugins {
            return None;
        }
        let mut lines = Vec::new();
        lines.push("<available_task_types>".to_string());
        for spec in self.list() {
            let access = if spec.read_only { "read_only" } else { "read_write" };
            lines.push(format!(
                "- `{}` ({}, {}, max_turns={}): {}",
                spec.name,
                spec.source.label(),
                access,
                spec.max_turns,
                spec.description
            ));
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

fn find_tasktype_file(dir: &Path) -> Option<PathBuf> {
    for candidate in ["TASKTYPE.md", "tasktype.md"] {
        let p = dir.join(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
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

fn strip_yaml_quotes(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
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

/// Parse a `TASKTYPE.md` file with optional minimal `---` YAML frontmatter.
/// Supports `name`, `description`, `read_only`, `max_turns`, `soft_context_tokens`.
/// Plain markdown without frontmatter works seamlessly with sensible defaults.
pub fn parse_tasktype_markdown(folder_name: &str, raw: &str, source: TaskTypeSource) -> Option<TaskTypeSpec> {
    let content = raw.replace("\r\n", "\n");
    let mut name = normalize_task_type_name(folder_name);
    let mut description: Option<String> = None;
    let mut read_only = false;
    let mut max_turns = DEFAULT_WORKER_MAX_TURNS;
    let mut soft_context_tokens = WORKER_SOFT_CONTEXT_BUDGET;

    let body: &str = if let Some(after_open) = content.strip_prefix("---\n") {
        if let Some(close_idx) = after_open.find("\n---") {
            let fm = &after_open[..close_idx];
            let rest = &after_open[close_idx + 4..];
            let rest = rest.strip_prefix('\n').unwrap_or(rest);
            for line in fm.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let Some((k, v)) = trimmed.split_once(':') else {
                    continue;
                };
                let key = k.trim().to_ascii_lowercase();
                let val = strip_yaml_quotes(v);
                match key.as_str() {
                    "name" => {
                        let norm = normalize_task_type_name(&val);
                        if !norm.is_empty() {
                            name = norm;
                        }
                    }
                    "description" if !val.is_empty() => {
                        description = Some(val);
                    }
                    "read_only" | "readonly" => {
                        if let Some(b) = parse_bool(&val) {
                            read_only = b;
                        }
                    }
                    "max_turns" => {
                        if let Ok(n) = val.parse::<u64>() {
                            max_turns = n.clamp(1, 200);
                        }
                    }
                    "soft_context_tokens" | "context_budget" => {
                        if let Ok(n) = val.parse::<u64>() {
                            soft_context_tokens =
                                n.clamp(MIN_WORKER_SOFT_CONTEXT_TOKENS, MAX_WORKER_SOFT_CONTEXT_TOKENS);
                        }
                    }
                    _ => {}
                }
            }
            rest.trim()
        } else {
            content.trim()
        }
    } else {
        content.trim()
    };

    if name.is_empty() || body.is_empty() {
        return None;
    }

    let desc = description.unwrap_or_else(|| derive_description(body, &name));
    Some(TaskTypeSpec {
        name,
        description: desc,
        prompt: body.to_string(),
        read_only,
        max_turns,
        soft_context_tokens,
        source,
    })
}

fn parse_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Some(true),
        "false" | "no" | "0" => Some(false),
        _ => None,
    }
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
        assert!(!std_spec.read_only);
        assert_eq!(std_spec.soft_context_tokens, WORKER_SOFT_CONTEXT_BUDGET);
        assert_eq!(std_spec.source, TaskTypeSource::Builtin);

        assert!(reg.resolve(Some("STANDARD")).is_ok());
        assert!(reg.resolve(Some("missing")).is_err());
    }

    #[test]
    fn discovers_global_and_project_plugins_with_project_precedence() {
        let root = make_temp_dir("precedence");
        let global = root.join("global");
        let project = root.join("project");

        std::fs::create_dir_all(global.join("reviewer")).unwrap();
        std::fs::write(
            global.join("reviewer/TASKTYPE.md"),
            "---\nname: reviewer\ndescription: Global code reviewer\nread_only: true\nmax_turns: 20\nsoft_context_tokens: 32768\n---\nReview the diff carefully without modifying files.\n",
        )
        .unwrap();

        std::fs::create_dir_all(global.join("explorer")).unwrap();
        std::fs::write(
            global.join("explorer/TASKTYPE.md"),
            "# Codebase Explorer\nMap call sites and report concise findings.\n",
        )
        .unwrap();

        // Project overrides `reviewer` with stricter settings
        std::fs::create_dir_all(project.join("reviewer")).unwrap();
        std::fs::write(
            project.join("reviewer/TASKTYPE.md"),
            "---\ndescription: Project security reviewer\nread_only: true\nmax_turns: 15\n---\nAudit auth boundaries and SQL queries.\n",
        )
        .unwrap();

        let reg = TaskTypeRegistry::discover_from_dirs(Some(&global), Some(&project));
        assert!(reg.has_custom_plugins());

        let rev = reg.resolve(Some("reviewer")).unwrap();
        assert_eq!(rev.description, "Project security reviewer");
        assert!(rev.read_only);
        assert_eq!(rev.max_turns, 15);
        assert!(matches!(rev.source, TaskTypeSource::Project(_)));
        assert!(rev.prompt.contains("Audit auth boundaries"));

        // Plain markdown without frontmatter gets sensible defaults
        let exp = reg.resolve(Some("explorer")).unwrap();
        assert_eq!(exp.description, "Codebase Explorer");
        assert!(!exp.read_only);
        assert_eq!(exp.max_turns, DEFAULT_WORKER_MAX_TURNS);
        assert!(matches!(exp.source, TaskTypeSource::Global(_)));

        // Index is deterministic and lists standard first
        let idx = reg.format_available_index().unwrap();
        assert!(idx.contains("<available_task_types>"));
        assert!(idx.contains("`standard` (builtin, read_write"));
        assert!(idx.contains("`explorer` (global, read_write"));
        assert!(idx.contains("`reviewer` (project, read_only, max_turns=15): Project security reviewer"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clamps_soft_context_tokens_inside_single_window() {
        let spec = parse_tasktype_markdown(
            "huge",
            "---\nsoft_context_tokens: 999999\nmax_turns: 999\n---\nStay lean.\n",
            TaskTypeSource::Builtin,
        )
        .unwrap();
        assert_eq!(spec.soft_context_tokens, MAX_WORKER_SOFT_CONTEXT_TOKENS);
        assert_eq!(spec.max_turns, 200);
    }
}
