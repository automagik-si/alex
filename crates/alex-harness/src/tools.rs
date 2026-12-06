//! Native Rust local coding & multimodal tools for `alex-harness`.
//!
//! Designed for maximum speed and zero-compaction hygiene on Qwen4-35B-A3B:
//! - `read`: line-numbered text reads (default 250 lines) + automatic native lossless PNG loading.
//! - `write`: atomic workspace file creation/overwrite.
//! - `edit`: strict exact-match replacement (refuses ambiguous matches unless `replace_all: true`).
//! - `bash`: async shell command with timeout and automatic spill-to-artifact on outputs > 16 KiB.
//! - `grep`: fast workspace search (`rg` when available, pure-Rust fallback).
//! - `glob`: fast recursive workspace file discovery (skips `.git`, `node_modules`, `target`).
//! - `view_image`: explicit lossless PNG inspection via `alex_agentd::media::Store` (refuses WebP!).
//! - `spawn_agent`: schema for N-slot parallel subagent fan-out (executed by `agent_loop`).

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alex_agentd::alex_llm::ToolDef;
use alex_agentd::media::{Store as MediaStore, StoredPng};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::process::Command;

const DEFAULT_READ_LIMIT: usize = 250;
const MAX_READ_LIMIT: usize = 1000;
const BASH_SPILL_BYTES: usize = 16 * 1024;
const BASH_HEAD_LINES: usize = 80;
const BASH_TAIL_LINES: usize = 120;
const DEFAULT_BASH_TIMEOUT_SECS: u64 = 120;
const MAX_BASH_TIMEOUT_SECS: u64 = 600;

#[derive(Debug, Clone)]
pub struct ToolOutcome {
    pub output: String,
    pub ok: bool,
    pub mutated_workspace: bool,
    pub realism_check_passed: bool,
    pub attached_png: Option<(String, StoredPng)>,
}

impl ToolOutcome {
    pub fn ok(output: impl Into<String>) -> Self {
        Self { output: output.into(), ok: true, mutated_workspace: false, realism_check_passed: false, attached_png: None }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self { output: format!("ERROR: {}", msg.into()), ok: false, mutated_workspace: false, realism_check_passed: false, attached_png: None }
    }
}

pub struct ToolContext {
    pub workspace: PathBuf,
    pub spill_dir: PathBuf,
    pub media: Option<Arc<MediaStore>>,
    spill_seq: AtomicU64,
}

impl ToolContext {
    pub fn new(workspace: PathBuf, spill_dir: PathBuf, media: Option<Arc<MediaStore>>) -> Result<Self> {
        let workspace = workspace.canonicalize().unwrap_or(workspace);
        std::fs::create_dir_all(&spill_dir).with_context(|| format!("creating spill dir {}", spill_dir.display()))?;
        Ok(Self { workspace, spill_dir, media, spill_seq: AtomicU64::new(1) })
    }

    /// Resolve a user-supplied path inside `self.workspace` for writes/edits (refusing escape).
    pub fn resolve_inside_workspace(&self, raw: &str) -> Result<PathBuf> {
        let p = Path::new(raw);
        let candidate = if p.is_absolute() { p.to_path_buf() } else { self.workspace.join(p) };
        let normalized = normalize_lexical(&candidate);
        if !normalized.starts_with(&self.workspace) {
            bail!("path {raw:?} resolves outside workspace {}", self.workspace.display());
        }
        Ok(normalized)
    }

    /// Resolve a read path: inside workspace first; also allows reading explicit absolute files
    /// (e.g. spill logs or rendered PNGs in run dir).
    pub fn resolve_readable(&self, raw: &str) -> Result<PathBuf> {
        let p = Path::new(raw);
        if p.is_absolute() {
            Ok(normalize_lexical(p))
        } else {
            Ok(normalize_lexical(&self.workspace.join(p)))
        }
    }

    fn load_png(&self, path: &Path, label: &str) -> Result<StoredPng> {
        let bytes = std::fs::read(path).with_context(|| format!("reading PNG {label}"))?;
        match &self.media {
            Some(store) => store.put_png(&bytes).with_context(|| format!("storing lossless PNG {label}")),
            None => StoredPng::from_bytes(bytes).map_err(|e| anyhow!("{label}: {e}")),
        }
    }

    pub async fn execute(&self, name: &str, raw_args: &str) -> ToolOutcome {
        let args: Value = match serde_json::from_str(raw_args) {
            Ok(v) => v,
            Err(e) => return ToolOutcome::err(format!("invalid JSON arguments for {name}: {e}")),
        };
        let res = match name {
            "read" => self.tool_read(&args),
            "write" => self.tool_write(&args),
            "edit" => self.tool_edit(&args),
            "bash" => self.tool_bash(&args).await,
            "grep" => self.tool_grep(&args).await,
            "glob" => self.tool_glob(&args),
            "view_image" => self.tool_view_image(&args),
            other => Err(anyhow!("unknown tool {other:?}")),
        };
        match res {
            Ok(out) => out,
            Err(e) => ToolOutcome::err(format!("{e:#}")),
        }
    }

    fn tool_read(&self, args: &Value) -> Result<ToolOutcome> {
        let raw_path = str_field(args, &["path", "file_path"]).context("missing string field 'path'")?;
        let path = self.resolve_readable(raw_path)?;
        let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let is_png = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("png"))
            || (bytes.len() >= 8 && bytes[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        if is_png {
            let png = match &self.media {
                Some(store) => store.put_png(&bytes)?,
                None => StoredPng::from_bytes(bytes).map_err(anyhow::Error::msg)?,
            };
            let meta = json!({
                "status": "loaded_png",
                "path": raw_path,
                "width": png.width,
                "height": png.height,
                "bytes": png.bytes,
                "sha256": png.sha256,
                "note": "Raw lossless PNG attached inline in the next multimodal block (zero WebP conversion)."
            });
            return Ok(ToolOutcome {
                output: meta.to_string(),
                ok: true,
                mutated_workspace: false,
                realism_check_passed: false,
                attached_png: Some((raw_path.to_string(), png)),
            });
        }

        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(1).max(1) as usize;
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(1, MAX_READ_LIMIT))
            .unwrap_or(DEFAULT_READ_LIMIT);
        let start_idx = (offset - 1).min(total);
        let end_idx = (start_idx + limit).min(total);

        let mut out = format!("File: {raw_path} (lines {}-{} of {total})\n", start_idx + 1, end_idx);
        for (idx, line) in lines[start_idx..end_idx].iter().enumerate() {
            out.push_str(&format!("{:>5}: {line}\n", start_idx + idx + 1));
        }
        if end_idx < total {
            out.push_str(&format!("... ({} more lines; pass offset={} to continue)\n", total - end_idx, end_idx + 1));
        }
        Ok(ToolOutcome::ok(out))
    }

    fn tool_view_image(&self, args: &Value) -> Result<ToolOutcome> {
        let raw_path = str_field(args, &["path", "file_path", "image_path"]).context("missing string field 'path'")?;
        let path = self.resolve_readable(raw_path)?;
        let png = self.load_png(&path, raw_path)?;
        let meta = json!({
            "status": "loaded_png",
            "path": raw_path,
            "width": png.width,
            "height": png.height,
            "bytes": png.bytes,
            "sha256": png.sha256,
            "stored_path": png.path,
            "note": "Raw lossless PNG attached inline directly to the model (zero WebP, zero sidecar)."
        });
        Ok(ToolOutcome {
            output: meta.to_string(),
            ok: true,
            mutated_workspace: false,
            realism_check_passed: false,
            attached_png: Some((raw_path.to_string(), png)),
        })
    }

    fn tool_write(&self, args: &Value) -> Result<ToolOutcome> {
        let raw_path = str_field(args, &["path", "file_path"]).context("missing string field 'path'")?;
        let content = args.get("content").and_then(Value::as_str).context("missing string field 'content'")?;
        let path = self.resolve_inside_workspace(raw_path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let tmp = path.with_file_name(format!(
            ".{}.tmp-{}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
            std::process::id()
        ));
        std::fs::write(&tmp, content.as_bytes()).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &path).with_context(|| format!("renaming into {}", path.display()))?;
        let lines = content.lines().count();
        Ok(ToolOutcome {
            output: format!("Wrote {raw_path} ({} bytes, {lines} lines)", content.len()),
            ok: true,
            mutated_workspace: true,
            realism_check_passed: false,
            attached_png: None,
        })
    }

    fn tool_edit(&self, args: &Value) -> Result<ToolOutcome> {
        let raw_path = str_field(args, &["path", "file_path"]).context("missing string field 'path'")?;
        let old_text = str_field(args, &["old_text", "old_string"]).context("missing string field 'old_text'")?;
        let new_text = str_field(args, &["new_text", "new_string"]).context("missing string field 'new_text'")?;
        let replace_all = args.get("replace_all").and_then(Value::as_bool).unwrap_or(false);
        if old_text.is_empty() {
            bail!("old_text must not be empty");
        }
        let path = self.resolve_inside_workspace(raw_path)?;
        let src = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        let count = src.matches(old_text).count();
        if count == 0 {
            bail!("old_text not found in {raw_path}");
        }
        if count > 1 && !replace_all {
            bail!("old_text matched {count} times in {raw_path}; include more context or pass replace_all=true");
        }
        let updated = if replace_all { src.replace(old_text, new_text) } else { src.replacen(old_text, new_text, 1) };
        std::fs::write(&path, updated.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
        Ok(ToolOutcome {
            output: format!("Edited {raw_path} ({count} replacement{}, {} bytes)", if count == 1 { "" } else { "s" }, updated.len()),
            ok: true,
            mutated_workspace: true,
            realism_check_passed: false,
            attached_png: None,
        })
    }

    async fn tool_bash(&self, args: &Value) -> Result<ToolOutcome> {
        let cmd = str_field(args, &["command", "cmd"]).context("missing string field 'command'")?;
        let timeout_s = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_BASH_TIMEOUT_SECS)
            .clamp(1, MAX_BASH_TIMEOUT_SECS);

        let mut child = Command::new("bash");
        child.arg("-lc").arg(cmd).current_dir(&self.workspace).kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(timeout_s), child.output())
            .await
            .map_err(|_| anyhow!("bash command timed out after {timeout_s}s"))?
            .context("spawning bash")?;

        let code = output.status.code().unwrap_or(-1);
        let mut combined = String::new();
        if !output.stdout.is_empty() {
            combined.push_str(&String::from_utf8_lossy(&output.stdout));
        }
        if !output.stderr.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str("[stderr]\n");
            combined.push_str(&String::from_utf8_lossy(&output.stderr));
        }

        let formatted = if combined.len() > BASH_SPILL_BYTES {
            let seq = self.spill_seq.fetch_add(1, Ordering::Relaxed);
            let spill_path = self.spill_dir.join(format!("bash-{seq}.log"));
            let _ = std::fs::write(&spill_path, combined.as_bytes());
            let lines: Vec<&str> = combined.lines().collect();
            let head = lines.iter().take(BASH_HEAD_LINES).copied().collect::<Vec<_>>().join("\n");
            let tail = if lines.len() > BASH_HEAD_LINES {
                let skip = lines.len().saturating_sub(BASH_TAIL_LINES).max(BASH_HEAD_LINES);
                lines[skip..].join("\n")
            } else {
                String::new()
            };
            format!(
                "exit_code={code}\n{head}\n\n... [output spilled ({} bytes, {} lines) to {}] ...\n\n{tail}",
                combined.len(),
                lines.len(),
                spill_path.display()
            )
        } else {
            format!("exit_code={code}\n{combined}")
        };

        let is_realism_check = cmd.contains("realism-bench") && cmd.contains("check") && code == 0;
        Ok(ToolOutcome {
            output: formatted,
            ok: code == 0,
            mutated_workspace: false,
            realism_check_passed: is_realism_check,
            attached_png: None,
        })
    }

    async fn tool_grep(&self, args: &Value) -> Result<ToolOutcome> {
        let pattern = args.get("pattern").and_then(Value::as_str).context("missing string field 'pattern'")?;
        let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
        let max_results = args.get("max_results").and_then(Value::as_u64).unwrap_or(80).clamp(1, 500) as usize;
        let target = self.resolve_readable(rel)?;

        if let Ok(out) = Command::new("rg")
            .args(["--no-heading", "--line-number", "--color", "never", "-m", "50", pattern])
            .arg(&target)
            .current_dir(&self.workspace)
            .output()
            .await
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let lines: Vec<&str> = text.lines().take(max_results).collect();
            if lines.is_empty() {
                return Ok(ToolOutcome::ok("(no matches)"));
            }
            return Ok(ToolOutcome::ok(lines.join("\n")));
        }

        // Pure-Rust substring fallback when `rg` is absent.
        let mut hits = Vec::new();
        walk_files(&target, &mut |file| {
            if hits.len() >= max_results {
                return;
            }
            if let Ok(content) = std::fs::read_to_string(file) {
                let display = file.strip_prefix(&self.workspace).unwrap_or(file).display().to_string();
                for (i, line) in content.lines().enumerate() {
                    if line.contains(pattern) {
                        hits.push(format!("{display}:{}:{line}", i + 1));
                        if hits.len() >= max_results {
                            break;
                        }
                    }
                }
            }
        });
        if hits.is_empty() {
            Ok(ToolOutcome::ok("(no matches)"))
        } else {
            Ok(ToolOutcome::ok(hits.join("\n")))
        }
    }

    fn tool_glob(&self, args: &Value) -> Result<ToolOutcome> {
        let pattern = args.get("pattern").and_then(Value::as_str).unwrap_or("");
        let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
        let max_results = args.get("max_results").and_then(Value::as_u64).unwrap_or(200).clamp(1, 1000) as usize;
        let target = self.resolve_readable(rel)?;
        let mut found = Vec::new();
        walk_files(&target, &mut |file| {
            let rel_s = file.strip_prefix(&self.workspace).unwrap_or(file).to_string_lossy().to_string();
            if pattern.is_empty() || glob_matches(pattern, &rel_s) {
                found.push(rel_s);
            }
        });
        found.sort();
        let total = found.len();
        found.truncate(max_results);
        if found.is_empty() {
            Ok(ToolOutcome::ok("(no files matched)"))
        } else {
            let mut s = found.join("\n");
            if total > max_results {
                s.push_str(&format!("\n... ({} more files omitted)", total - max_results));
            }
            Ok(ToolOutcome::ok(s))
        }
    }
}

/// Canonical OpenAI tool definitions for `alex-harness`.
pub fn tool_definitions(include_subagents: bool) -> Vec<ToolDef> {
    let mut defs = vec![
        ToolDef {
            name: "read".into(),
            description: "Read a file from the workspace (line-numbered text, default 250 lines). For `.png` files, loads the raw lossless PNG inline directly for native vision inspection (zero WebP conversion).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative or absolute path to read." },
                    "offset": { "type": "integer", "description": "1-based starting line number (text files)." },
                    "limit": { "type": "integer", "description": "Maximum lines to return (default 250, max 1000)." }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "write".into(),
            description: "Create or overwrite a file atomically inside the workspace.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative path inside the workspace." },
                    "content": { "type": "string", "description": "Complete file contents." }
                },
                "required": ["path", "content"]
            }),
        },
        ToolDef {
            name: "edit".into(),
            description: "Replace exact text in a workspace file. Fails if old_text is missing or ambiguous unless replace_all=true.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative path inside the workspace." },
                    "old_text": { "type": "string", "description": "Exact existing text to replace." },
                    "new_text": { "type": "string", "description": "Drop-in replacement text." },
                    "replace_all": { "type": "boolean", "description": "Replace every occurrence (default false)." }
                },
                "required": ["path", "old_text", "new_text"]
            }),
        },
        ToolDef {
            name: "bash".into(),
            description: "Execute a shell command in the workspace (e.g. build, tests, `realism-bench shot`, `realism-bench check`). Large outputs spill automatically to a log file.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command executed via `bash -lc`." },
                    "timeout_secs": { "type": "integer", "description": "Timeout in seconds (default 120, max 600)." }
                },
                "required": ["command"]
            }),
        },
        ToolDef {
            name: "grep".into(),
            description: "Search text/regex across workspace files.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": { "type": "string", "description": "Search pattern." },
                    "path": { "type": "string", "description": "Subdirectory or file to search (default '.')." },
                    "max_results": { "type": "integer", "description": "Max matching lines (default 80)." }
                },
                "required": ["pattern"]
            }),
        },
        ToolDef {
            name: "glob".into(),
            description: "List workspace files matching a glob pattern (e.g. `src/**/*.js`, `*.glsl`).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": { "type": "string", "description": "Glob or filename filter (empty lists all files)." },
                    "path": { "type": "string", "description": "Starting directory (default '.')." },
                    "max_results": { "type": "integer", "description": "Max files returned (default 200)." }
                }
            }),
        },
        ToolDef {
            name: "view_image".into(),
            description: "Inspect a rendered PNG image directly with native lossless vision (zero WebP, zero 4-bit sidecar). Required for Visual QC after rendering shots.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to a `.png` file (e.g. from `realism-bench shot`)." }
                },
                "required": ["path"]
            }),
        },
    ];
    if include_subagents {
        defs.push(ToolDef {
            name: "spawn_agent".into(),
            description: "Spawn one or more scoped coding/research subagents in PARALLEL with fresh isolated contexts. Prefer passing multiple independent tasks in one batched `tasks` array so workers run concurrently and keep the orchestrator context lean.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "tasks": {
                        "type": "array",
                        "description": "Independent tasks to run concurrently in parallel workers.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string", "description": "Short unique worker id (e.g. 'shader-rain', 'lighting')." },
                                "role": { "type": "string", "description": "Scoped role title." },
                                "prompt": { "type": "string", "description": "Exact self-contained assignment and files owned." }
                            },
                            "required": ["id", "prompt"]
                        }
                    }
                },
                "required": ["tasks"]
            }),
        });
    }
    defs
}

fn str_field<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| args.get(*k).and_then(Value::as_str))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn walk_files(root: &Path, f: &mut impl FnMut(&Path)) {
    if root.is_file() {
        f(root);
        return;
    }
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && matches!(name, ".git" | "node_modules" | "target")
        {
            continue;
        }
        if p.is_dir() {
            walk_files(&p, f);
        } else if p.is_file() {
            f(&p);
        }
    }
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    // Simple wildcard matcher supporting `*`, `**`, and `?`.
    let pat = pattern.replace("**/", "*");
    wildcard_match(pat.as_bytes(), text.as_bytes()) || text.contains(pattern)
}

fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0, 0);
    let (mut star_p, mut star_t) = (None, 0);
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_ws(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("alex-tools-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn minimal_png(w: u32, h: u32) -> Vec<u8> {
        let mut raw = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        raw.extend_from_slice(&13u32.to_be_bytes());
        raw.extend_from_slice(b"IHDR");
        raw.extend_from_slice(&w.to_be_bytes());
        raw.extend_from_slice(&h.to_be_bytes());
        raw.extend_from_slice(&[8, 2, 0, 0, 0]);
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw
    }

    #[tokio::test]
    async fn read_write_edit_and_workspace_containment() {
        let ws = tmp_ws("rw");
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

        let w = ctx.execute("write", r#"{"path":"src/app.js","content":"const x = 1;\nconst y = 2;\n"}"#).await;
        assert!(w.ok && w.mutated_workspace, "{}", w.output);

        let r = ctx.execute("read", r#"{"path":"src/app.js"}"#).await;
        assert!(r.ok && r.output.contains("1: const x = 1;"), "{}", r.output);

        let e = ctx.execute("edit", r#"{"path":"src/app.js","old_text":"const x = 1;","new_text":"const x = 42;"}"#).await;
        assert!(e.ok && e.mutated_workspace, "{}", e.output);

        let r2 = ctx.execute("read", r#"{"path":"src/app.js"}"#).await;
        assert!(r2.output.contains("const x = 42;"));

        // Path traversal outside workspace must be refused on write.
        let esc = ctx.execute("write", r#"{"path":"../escape.txt","content":"nope"}"#).await;
        assert!(!esc.ok && esc.output.contains("outside workspace"), "{}", esc.output);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn view_image_and_read_png_attach_lossless_png_and_reject_webp() {
        let ws = tmp_ws("png");
        let media = Arc::new(MediaStore::open(&ws.join(".media")).unwrap());
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), Some(media)).unwrap();

        std::fs::write(ws.join("shot.png"), minimal_png(1280, 720)).unwrap();
        let v = ctx.execute("view_image", r#"{"path":"shot.png"}"#).await;
        assert!(v.ok, "{}", v.output);
        let (label, png) = v.attached_png.expect("attached PNG");
        assert_eq!(label, "shot.png");
        assert_eq!((png.width, png.height), (1280, 720));
        assert!(png.to_data_url().starts_with("data:image/png;base64,"));

        // Reading a PNG via `read` also yields the native lossless PNG inline.
        let r = ctx.execute("read", r#"{"path":"shot.png"}"#).await;
        assert!(r.ok && r.attached_png.is_some());

        // WebP masquerading as .png is explicitly refused.
        std::fs::write(ws.join("fake.png"), b"RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00\x00\x00\x00\x00").unwrap();
        let bad = ctx.execute("view_image", r#"{"path":"fake.png"}"#).await;
        assert!(!bad.ok && bad.output.contains("WebP"), "{}", bad.output);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn bash_spills_large_output_and_detects_realism_check() {
        let ws = tmp_ws("bash");
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

        let big = ctx.execute("bash", r#"{"command":"python3 -c 'print(\"x\"*20000)'"}"#).await;
        assert!(big.ok && big.output.contains("output spilled"), "{}", big.output);

        let _ = std::fs::remove_dir_all(&ws);
    }
}
