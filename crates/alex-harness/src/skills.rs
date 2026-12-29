//! Agent Skills (`SKILL.md`) discovery for Alex Core.
//!
//! Mirrors `task_types.rs` and `workflows.rs` with zero extra crate dependencies:
//! - Global skills:   `~/.alex/skills/<name>/SKILL.md` (override via `ALEX_SKILLS_DIR`, supports `:`-separated dirs)
//! - Project skills:  `<workspace>/.alex/skills/<name>/SKILL.md` (skipped when `ALEX_POLICY_LOCKED=1`)
//!
//! Prefix-cache invariant:
//! - System prompt `H_0` and `tools[]` remain 100% byte-identical across runs.
//! - `<available_skills>` is injected into Turn-1 user context ONLY when at least one skill is
//!   discovered (zero token tax in vanilla runs without skills).
//! - Only compact metadata (`name`, `SKILL.md` path, and 1-line `description`) is indexed; the
//!   agent reads full skill instructions on demand via `read`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_SKILL_HEADER_BYTES: usize = 8 * 1024;
const MAX_SKILL_DESCRIPTION_CHARS: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillSource {
    Global(PathBuf),
    Project(PathBuf),
}

impl SkillSource {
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
pub struct SkillSpec {
    pub name: String,
    pub description: String,
    pub path: PathBuf,
    pub source: SkillSource,
}

#[derive(Debug, Clone, Default)]
pub struct SkillRegistry {
    specs: BTreeMap<String, SkillSpec>,
}

impl SkillRegistry {
    /// Discover skills from `$ALEX_SKILLS_DIR` (or `~/.alex/skills`) and
    /// `<workspace>/.alex/skills` (skipped when `ALEX_POLICY_LOCKED=1`).
    pub fn discover(workspace: &Path) -> Self {
        let global_dirs = default_global_skills_dirs();
        let project_dir = if alex_agentd::auth::is_policy_locked() {
            None
        } else {
            Some(workspace.join(".alex").join("skills"))
        };
        Self::discover_from_dirs(&global_dirs, project_dir.as_deref())
    }

    /// Deterministic loader taking explicit directories (used by both production discovery and tests).
    pub fn discover_from_dirs(global_dirs: &[PathBuf], project_dir: Option<&Path>) -> Self {
        let mut reg = Self::default();
        for dir in global_dirs {
            reg.load_dir(dir, false);
        }
        if let Some(dir) = project_dir {
            reg.load_dir(dir, true);
        }
        reg
    }

    fn load_dir(&mut self, root: &Path, is_project: bool) {
        if !root.is_dir() {
            return;
        }
        // Support passing a single skill directory directly (`<root>/SKILL.md`).
        if let Some(direct_md) = find_skill_md(root) {
            let fallback = root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("skill");
            self.load_skill_file(&direct_md, fallback, is_project);
        }

        let Ok(entries) = fs::read_dir(root) else {
            return;
        };
        let mut subdirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        subdirs.sort();

        for subdir in subdirs {
            let Some(skill_md) = find_skill_md(&subdir) else {
                continue;
            };
            let Some(fallback) = subdir.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            self.load_skill_file(&skill_md, fallback, is_project);
        }
    }

    fn load_skill_file(&mut self, skill_md: &Path, fallback_name: &str, is_project: bool) {
        let Some(raw) = read_bounded_utf8(skill_md, MAX_SKILL_HEADER_BYTES) else {
            return;
        };
        let source = if is_project {
            SkillSource::Project(skill_md.to_path_buf())
        } else {
            SkillSource::Global(skill_md.to_path_buf())
        };
        if let Some(spec) = parse_skill_markdown(fallback_name, &raw, skill_md.to_path_buf(), source) {
            let key = spec.name.to_ascii_lowercase();
            self.specs.insert(key, spec);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    pub fn list(&self) -> Vec<&SkillSpec> {
        self.specs.values().collect()
    }

    /// Compact XML index injected into Turn-1 user context ONLY when at least one skill exists.
    pub fn format_available_index(&self) -> Option<String> {
        if self.specs.is_empty() {
            return None;
        }
        let mut lines = Vec::with_capacity(self.specs.len() + 3);
        lines.push("<available_skills>".to_string());
        lines.push(
            "Task/workspace skills discovered on disk. Before acting on any matching domain, read the full skill instructions via `read` at the listed `SKILL.md` path:"
                .to_string(),
        );
        for spec in self.specs.values() {
            if spec.description.is_empty() {
                lines.push(format!("- `{}` (`{}`)", spec.name, spec.path.display()));
            } else {
                lines.push(format!(
                    "- `{}` (`{}`): {}",
                    spec.name,
                    spec.path.display(),
                    spec.description
                ));
            }
        }
        lines.push("</available_skills>".to_string());
        Some(lines.join("\n"))
    }
}

pub fn default_global_skills_dirs() -> Vec<PathBuf> {
    if let Some(override_val) = std::env::var_os("ALEX_SKILLS_DIR").filter(|v| !v.is_empty()) {
        let dirs: Vec<PathBuf> = std::env::split_paths(&override_val)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        if !dirs.is_empty() {
            return dirs;
        }
    }
    alex_agentd::auth::alex_home_dir()
        .map(|h| vec![h.join("skills")])
        .unwrap_or_default()
}

fn find_skill_md(dir: &Path) -> Option<PathBuf> {
    let upper = dir.join("SKILL.md");
    if upper.is_file() {
        return Some(upper);
    }
    let lower = dir.join("skill.md");
    if lower.is_file() {
        return Some(lower);
    }
    None
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take((max_bytes.saturating_add(4)) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    let slice = if buf.len() > max_bytes { &buf[..max_bytes] } else { &buf[..] };
    let text = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(err) => std::str::from_utf8(&slice[..err.valid_up_to()]).ok()?,
    };
    Some(text.to_string())
}

/// Parse Agent Skills `SKILL.md` YAML frontmatter (`name`, `description`) with zero YAML crate bloat.
pub fn parse_skill_markdown(
    fallback_name: &str,
    raw: &str,
    path: PathBuf,
    source: SkillSource,
) -> Option<SkillSpec> {
    let cleaned = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    if cleaned.trim().is_empty() {
        return None;
    }

    let (frontmatter, body) = split_frontmatter(&cleaned);
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;

    if let Some(fm) = frontmatter {
        let fields = parse_simple_yaml_scalars(fm);
        if let Some(n) = fields.get("name").map(String::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            name = Some(n.to_string());
        }
        if let Some(d) = fields
            .get("description")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            description = Some(collapse_whitespace(d));
        }
    }

    let final_name = name.unwrap_or_else(|| fallback_name.trim().to_string());
    if final_name.is_empty() {
        return None;
    }

    let final_desc = description
        .or_else(|| first_body_summary_line(body))
        .map(|d| clip_chars(&d, MAX_SKILL_DESCRIPTION_CHARS))
        .unwrap_or_default();

    Some(SkillSpec {
        name: final_name,
        description: final_desc,
        path,
        source,
    })
}

fn split_frontmatter(text: &str) -> (Option<&str>, &str) {
    let mut lines = text.split_inclusive('\n');
    let Some(first_line) = lines.next() else {
        return (None, text);
    };
    if first_line.trim() != "---" {
        return (None, text);
    }
    let fm_start = first_line.len();
    let mut offset = fm_start;
    for line in lines {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            let fm = &text[fm_start..offset];
            let body = &text[offset + line.len()..];
            return (Some(fm), body);
        }
        offset += line.len();
    }
    (None, text)
}

fn parse_simple_yaml_scalars(fm: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let lines: Vec<&str> = fm.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || line.starts_with(' ') || line.starts_with('\t') {
            i += 1;
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            i += 1;
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();

        if matches!(val, ">" | ">-" | ">+" | "|" | "|-" | "|+") {
            let mut block_lines = Vec::new();
            i += 1;
            while i < lines.len() {
                let next = lines[i];
                if next.starts_with(' ') || next.starts_with('\t') {
                    block_lines.push(next.trim());
                    i += 1;
                } else if next.trim().is_empty() {
                    block_lines.push("");
                    i += 1;
                } else {
                    break;
                }
            }
            let joined = block_lines.join(" ");
            out.insert(key, collapse_whitespace(&joined));
            continue;
        }

        if val.is_empty() {
            // Possible multi-line plain scalar starting on the next indented line.
            let mut cont = Vec::new();
            i += 1;
            while i < lines.len() {
                let next = lines[i];
                if next.starts_with(' ') || next.starts_with('\t') {
                    let t = next.trim();
                    if !t.is_empty() && !t.starts_with('-') && !t.contains(": ") {
                        cont.push(t);
                    }
                    i += 1;
                } else {
                    break;
                }
            }
            if !cont.is_empty() {
                out.insert(key, collapse_whitespace(&cont.join(" ")));
            }
            continue;
        }

        let mut acc = unquote_yaml_scalar(val);
        i += 1;
        // Fold indented continuation lines for unquoted plain scalars.
        if !(val.starts_with('"') || val.starts_with('\'')) {
            while i < lines.len() {
                let next = lines[i];
                if next.starts_with(' ') || next.starts_with('\t') {
                    let t = next.trim();
                    if !t.is_empty() {
                        acc.push(' ');
                        acc.push_str(t);
                    }
                    i += 1;
                } else {
                    break;
                }
            }
        }
        out.insert(key, acc);
    }
    out
}

fn unquote_yaml_scalar(val: &str) -> String {
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        let inner = &val[1..val.len() - 1];
        return inner
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
            .replace("\\n", " ");
    }
    if val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'') {
        let inner = &val[1..val.len() - 1];
        return inner.replace("''", "'");
    }
    val.to_string()
}

fn first_body_summary_line(body: &str) -> Option<String> {
    let mut heading_fallback: Option<String> = None;
    for line in body.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("```") {
            continue;
        }
        if let Some(h) = t.strip_prefix('#') {
            if heading_fallback.is_none() {
                let text = h.trim_start_matches('#').trim();
                if !text.is_empty() {
                    heading_fallback = Some(collapse_whitespace(text));
                }
            }
            continue;
        }
        return Some(collapse_whitespace(t));
    }
    heading_fallback
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clip_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let truncated: String = s.chars().take(max_chars).collect();
    format!("{}…", truncated.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_registry_produces_zero_prompt_tokens() {
        let reg = SkillRegistry::default();
        assert!(reg.is_empty());
        assert!(reg.format_available_index().is_none());
    }

    #[test]
    fn discovers_agent_skills_frontmatter_multiline_and_precedence() {
        let root = std::env::temp_dir().join(format!("alex-skills-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let global = root.join("global");
        let project = root.join("project");
        fs::create_dir_all(global.join("cls-audit")).unwrap();
        fs::create_dir_all(global.join("pdf-tools")).unwrap();
        fs::create_dir_all(project.join("cls-audit")).unwrap();
        fs::create_dir_all(project.join("plain-skill")).unwrap();

        fs::write(
            global.join("cls-audit/SKILL.md"),
            "---\nname: cls-audit\ndescription: Global CLS guide\n---\n# Global\n",
        )
        .unwrap();
        fs::write(
            global.join("pdf-tools/SKILL.md"),
            "---\nname: pdf-tools\ndescription: >\n  Extract tables and verify\n  PDF layout accurately.\n---\n# PDF\n",
        )
        .unwrap();
        fs::write(
            project.join("cls-audit/SKILL.md"),
            "---\nname: cls-audit\ndescription: \"Project override: measure and eliminate CLS.\"\n---\n# Project\n",
        )
        .unwrap();
        fs::write(
            project.join("plain-skill/SKILL.md"),
            "# Plain Skill\n\nFollow this checklist when auditing layouts.\n",
        )
        .unwrap();

        let reg = SkillRegistry::discover_from_dirs(std::slice::from_ref(&global), Some(&project));
        assert_eq!(reg.list().len(), 3);

        let cls = reg.list().into_iter().find(|s| s.name == "cls-audit").unwrap();
        assert_eq!(cls.source.label(), "project");
        assert_eq!(cls.description, "Project override: measure and eliminate CLS.");
        assert_eq!(cls.path, project.join("cls-audit/SKILL.md"));

        let pdf = reg.list().into_iter().find(|s| s.name == "pdf-tools").unwrap();
        assert_eq!(pdf.source.label(), "global");
        assert_eq!(pdf.description, "Extract tables and verify PDF layout accurately.");

        let plain = reg.list().into_iter().find(|s| s.name == "plain-skill").unwrap();
        assert_eq!(plain.description, "Follow this checklist when auditing layouts.");

        let xml = reg.format_available_index().expect("non-empty skills index");
        assert!(xml.starts_with("<available_skills>\n"));
        assert!(xml.ends_with("\n</available_skills>"));
        assert!(xml.contains("`cls-audit`"));
        assert!(xml.contains("`pdf-tools`"));
        assert!(xml.contains("`plain-skill`"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discovers_direct_skill_md_at_root() {
        let root = std::env::temp_dir().join(format!("alex-skill-direct-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("web-perf");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("SKILL.md"),
            "---\nname: web-perf\ndescription: Audit Core Web Vitals.\n---\nBody\n",
        )
        .unwrap();

        let reg = SkillRegistry::discover_from_dirs(std::slice::from_ref(&dir), None);
        assert_eq!(reg.list().len(), 1);
        assert_eq!(reg.list()[0].name, "web-perf");
        assert_eq!(reg.list()[0].path, dir.join("SKILL.md"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discovers_repo_alex_guard_specialist_skill_cleanly() {
        let repo_skills_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("skills");
        let reg = SkillRegistry::discover_from_dirs(&[repo_skills_dir], None);
        let guard = reg
            .list()
            .into_iter()
            .find(|s| s.name == "alex-guard")
            .expect("expected skills/alex-guard/SKILL.md to be discovered");
        assert_eq!(guard.name, "alex-guard");
        assert!(!guard.description.is_empty());
        assert!(guard.description.chars().count() <= MAX_SKILL_DESCRIPTION_CHARS);
        assert!(guard.path.ends_with("alex-guard/SKILL.md"));
        let index = reg.format_available_index().expect("non-empty index");
        assert!(index.contains("`alex-guard`"));
    }
}
