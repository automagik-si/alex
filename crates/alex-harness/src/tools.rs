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

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use alex_agentd::alex_llm::{ContentPart, ToolDef};
use alex_agentd::media::{Store as MediaStore, StoredPng};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::process::Command;

use crate::codex_exec::{
    DEFAULT_SHELL_TIMEOUT_SECS, MAX_SHELL_TIMEOUT_SECS, run_shell_command,
};
use crate::image_ops::crop_and_zoom_png;
use crate::multimodal::{MediaKind, classify_media_path, load_local_media_part};
use crate::pty_exec::{
    BackgroundExitNotice, DEFAULT_PTY_COLS, DEFAULT_PTY_INPUT_YIELD_MS, DEFAULT_PTY_ROWS,
    DEFAULT_PTY_START_YIELD_MS, PtyPollOutput, PtySessionRegistry,
};

const DEFAULT_READ_LIMIT: usize = 250;
const MAX_READ_LIMIT: usize = 1000;
const MAX_READ_LINE_BYTES: usize = 2 * 1024;
const BASH_SPILL_BYTES: usize = 16 * 1024;
const BASH_HEAD_LINES: usize = 80;
const BASH_TAIL_LINES: usize = 120;
const BASH_SPILL_HEAD_BYTES: usize = 8 * 1024;
const BASH_SPILL_TAIL_BYTES: usize = 8 * 1024;
const EDIT_SNIPPET_CONTEXT_LINES: usize = 3;
const EDIT_SNIPPET_MAX_LINES: usize = 40;

#[derive(Debug, Clone)]
pub struct ToolOutcome {
    pub output: String,
    pub ok: bool,
    pub mutated_workspace: bool,
    pub realism_check_passed: bool,
    pub attached_png: Option<(String, StoredPng)>,
    pub attached_media: Vec<(String, ContentPart)>,
    /// Match tier for `edit` calls (e.g. `"exact"`, `"trimmed"`, `"normalized"`).
    pub match_kind: Option<&'static str>,
    /// Structured failure class for failed tool calls (especially `edit`).
    pub error_class: Option<&'static str>,
    /// Process exit code when reported by `bash` or `bash_input` (Telemetry v2).
    pub exit_code: Option<i32>,
    /// True when the tool hit its timeout budget (e.g. `bash` timeout).
    pub timed_out: bool,
}

impl ToolOutcome {
    pub fn ok(output: impl Into<String>) -> Self {
        Self {
            output: output.into(),
            ok: true,
            mutated_workspace: false,
            realism_check_passed: false,
            attached_png: None,
            attached_media: Vec::new(),
            match_kind: None,
            error_class: None,
            exit_code: None,
            timed_out: false,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            output: format!("ERROR: {}", msg.into()),
            ok: false,
            mutated_workspace: false,
            realism_check_passed: false,
            attached_png: None,
            attached_media: Vec::new(),
            match_kind: None,
            error_class: None,
            exit_code: None,
            timed_out: false,
        }
    }

    pub fn err_with_class(msg: impl Into<String>, error_class: &'static str) -> Self {
        let mut out = Self::err(msg);
        out.error_class = Some(error_class);
        out
    }
}

/// Classify an `edit` error message into a stable failure class for P0-1 telemetry.
pub fn classify_edit_error(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("invalid json") || lower.contains("missing string field") || lower.contains("missing ") {
        "invalid_args"
    } else if lower.contains("old_text must not be empty") {
        "empty_old_text"
    } else if lower.contains("matched ") && lower.contains("times") {
        "ambiguous"
    } else if lower.contains("not found in ") {
        "not_found"
    } else if lower.contains("modified on disk") || lower.contains("stale") {
        "stale_file"
    } else if lower.contains("outside workspace") {
        "outside_workspace"
    } else if lower.contains("no such file") || lower.contains("cannot find the file") || lower.contains("reading ") {
        "file_not_found"
    } else {
        "other"
    }
}

pub struct ToolContext {
    pub workspace: PathBuf,
    pub spill_dir: PathBuf,
    pub media: Option<Arc<MediaStore>>,
    /// When `true` (e.g. read-only `TASKTYPE.md` plugin or `read_only: true` task),
    /// mutating tools (`write`, `edit`, `bash`, `bash_input`) are refused cleanly.
    pub read_only: bool,
    spill_seq: AtomicU64,
    /// SHA-256 digests recorded on `read`/`write`/`edit` for stale-file protection (Lab Job 37 P1-3).
    read_digests: Mutex<HashMap<PathBuf, [u8; 32]>>,
    /// Live stateful PTY & background session registry (Lab Job 37 P1-1; kills all on Drop).
    pty_sessions: PtySessionRegistry,
}

impl ToolContext {
    pub fn new(workspace: PathBuf, spill_dir: PathBuf, media: Option<Arc<MediaStore>>) -> Result<Self> {
        Self::new_with_mode(workspace, spill_dir, media, false)
    }

    pub fn new_with_mode(
        workspace: PathBuf,
        spill_dir: PathBuf,
        media: Option<Arc<MediaStore>>,
        read_only: bool,
    ) -> Result<Self> {
        let workspace = workspace.canonicalize().unwrap_or(workspace);
        std::fs::create_dir_all(&spill_dir).with_context(|| format!("creating spill dir {}", spill_dir.display()))?;
        Ok(Self {
            workspace,
            spill_dir,
            media,
            read_only,
            spill_seq: AtomicU64::new(1),
            read_digests: Mutex::new(HashMap::new()),
            pty_sessions: PtySessionRegistry::new(),
        })
    }

    /// Spawn a scoped child `ToolContext` for a disposable `task` worker with its own isolated
    /// PTY registry (so worker subprocesses clean up on drop) and optional `read_only` enforcement.
    pub fn child_context(&self, read_only: bool) -> Result<Self> {
        Self::new_with_mode(
            self.workspace.clone(),
            self.spill_dir.clone(),
            self.media.clone(),
            self.read_only || read_only,
        )
    }

    pub fn drain_background_exits(&self) -> Vec<BackgroundExitNotice> {
        self.pty_sessions.drain_background_exits()
    }

    fn record_file_digest(&self, path: &Path, bytes: &[u8]) {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if let Ok(mut map) = self.read_digests.lock() {
            map.insert(path.to_path_buf(), digest);
        }
    }

    fn check_not_stale(&self, path: &Path, current_bytes: &[u8], display_path: &str) -> Result<()> {
        let recorded = self.read_digests.lock().ok().and_then(|map| map.get(path).copied());
        if let Some(prev) = recorded {
            let now: [u8; 32] = Sha256::digest(current_bytes).into();
            if now != prev {
                bail!(
                    "file {display_path} was modified on disk since last read (stale file); call `read(path={display_path:?})` before editing"
                );
            }
        }
        Ok(())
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
            Err(e) => {
                let msg = format!("invalid JSON arguments for {name}: {e}");
                return if name == "edit" {
                    ToolOutcome::err_with_class(msg, "invalid_args")
                } else {
                    ToolOutcome::err(msg)
                };
            }
        };
        if self.read_only && matches!(name, "write" | "edit" | "bash" | "bash_input") {
            return ToolOutcome::err_with_class(
                format!(
                    "tool `{name}` is disabled because this task runs with read_only=true; use read, grep, glob, view_image, view_media, or zoom_image"
                ),
                "read_only",
            );
        }
        let res = match name {
            "read" => self.tool_read(&args),
            "write" => self.tool_write(&args),
            "edit" => self.tool_edit(&args),
            "bash" => self.tool_bash(&args).await,
            "bash_input" => self.tool_bash_input(&args).await,
            "grep" => self.tool_grep(&args).await,
            "glob" => self.tool_glob(&args).await,
            "view_image" => self.tool_view_image(&args),
            "view_media" => self.tool_view_media(&args),
            "zoom_image" => self.tool_zoom_image(&args),
            "task" | "spawn_agent" => Err(anyhow!(
                "`{name}` is disabled in this context (disposable task workers and --no-subagents runs cannot delegate nested tasks). Declared tools: read, write, edit, bash, grep, glob, view_image, view_media, zoom_image"
            )),
            other => Err(anyhow!(
                "unknown tool {other:?}. Declared tools: read, write, edit, bash, grep, glob, view_image, view_media, zoom_image"
            )),
        };
        match res {
            Ok(out) => out,
            Err(e) => {
                let msg = format!("{e:#}");
                if name == "edit" {
                    let cls = classify_edit_error(&msg);
                    ToolOutcome::err_with_class(msg, cls)
                } else {
                    ToolOutcome::err(msg)
                }
            }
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
                attached_media: Vec::new(),
                match_kind: None,
                error_class: None,
                exit_code: None,
                timed_out: false,
            });
        }
        if classify_media_path(&path, &bytes).is_some()
            && let Ok(part) = load_local_media_part(&path, None)
        {
            let meta = json!({
                "status": "loaded_media",
                "path": raw_path,
                "bytes": bytes.len(),
                "note": "Native multimodal media attached inline in the next multimodal block."
            });
            return Ok(ToolOutcome {
                output: meta.to_string(),
                ok: true,
                mutated_workspace: false,
                realism_check_passed: false,
                attached_png: None,
                attached_media: vec![(raw_path.to_string(), part)],
                match_kind: None,
                error_class: None,
                exit_code: None,
                timed_out: false,
            });
        }

        self.record_file_digest(&path, &bytes);
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        let offset = arg_u64(args, "offset").unwrap_or(1).max(1) as usize;
        let limit = arg_u64(args, "limit")
            .map(|n| (n as usize).clamp(1, MAX_READ_LIMIT))
            .unwrap_or(DEFAULT_READ_LIMIT);
        let start_idx = (offset - 1).min(total);
        let end_idx = (start_idx + limit).min(total);

        let mut out = format!("File: {raw_path} (lines {}-{} of {total})\n", start_idx + 1, end_idx);
        for (idx, line) in lines[start_idx..end_idx].iter().enumerate() {
            if line.len() > MAX_READ_LINE_BYTES {
                let clipped = slice_utf8_prefix(line, MAX_READ_LINE_BYTES);
                out.push_str(&format!(
                    "{:>5}: {clipped}… [line truncated: {} bytes total]\n",
                    start_idx + idx + 1,
                    line.len()
                ));
            } else {
                out.push_str(&format!("{:>5}: {line}\n", start_idx + idx + 1));
            }
        }
        if end_idx < total {
            out.push_str(&format!("... ({} more lines; pass offset={} to continue)\n", total - end_idx, end_idx + 1));
        }
        Ok(ToolOutcome::ok(out))
    }

    fn tool_view_image(&self, args: &Value) -> Result<ToolOutcome> {
        let raw_path = str_field(args, &["path", "file_path", "image_path"]).context("missing string field 'path'")?;
        let path = self.resolve_readable(raw_path)?;
        let header = std::fs::read(&path)
            .map(|b| b.into_iter().take(16).collect::<Vec<u8>>())
            .unwrap_or_default();
        let is_png = matches!(classify_media_path(&path, &header), Some(MediaKind::Image { is_png: true, .. }));
        if !is_png && matches!(classify_media_path(&path, &header), Some(MediaKind::Image { .. })) {
            let part = load_local_media_part(&path, Some("high".into()))?;
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let meta = json!({
                "status": "loaded_image",
                "path": raw_path,
                "bytes": size,
                "note": "Native image attached inline directly to the model."
            });
            return Ok(ToolOutcome {
                output: meta.to_string(),
                ok: true,
                mutated_workspace: false,
                realism_check_passed: false,
                attached_png: None,
                attached_media: vec![(raw_path.to_string(), part)],
                match_kind: None,
                error_class: None,
                exit_code: None,
                timed_out: false,
            });
        }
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
            attached_media: Vec::new(),
            match_kind: None,
            error_class: None,
            exit_code: None,
            timed_out: false,
        })
    }

    fn tool_view_media(&self, args: &Value) -> Result<ToolOutcome> {
        let raw_path = str_field(args, &["path", "file_path", "media_path"]).context("missing string field 'path'")?;
        let detail = args.get("detail").and_then(Value::as_str).map(str::to_string);
        let path = self.resolve_readable(raw_path)?;
        let header = std::fs::read(&path)
            .map(|b| b.into_iter().take(16).collect::<Vec<u8>>())
            .unwrap_or_default();
        if matches!(classify_media_path(&path, &header), Some(MediaKind::Image { is_png: true, .. })) {
            return self.tool_view_image(args);
        }
        let part = load_local_media_part(&path, detail)?;
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let modality = match &part {
            ContentPart::ImagePng { .. } | ContentPart::ImageUrl { .. } => "image",
            ContentPart::InputAudio { .. } => "audio",
            ContentPart::MediaFile { mime_type, .. } if mime_type.starts_with("video/") => "video",
            _ => "document",
        };
        let meta = json!({
            "status": "loaded_media",
            "modality": modality,
            "path": raw_path,
            "bytes": size,
            "note": "Native multimodal media attached inline directly to the model."
        });
        Ok(ToolOutcome {
            output: meta.to_string(),
            ok: true,
            mutated_workspace: false,
            realism_check_passed: false,
            attached_png: None,
            attached_media: vec![(raw_path.to_string(), part)],
            match_kind: None,
            error_class: None,
            exit_code: None,
            timed_out: false,
        })
    }

    fn tool_zoom_image(&self, args: &Value) -> Result<ToolOutcome> {
        let raw_path = str_field(args, &["path", "file_path", "image_path"]).context("missing string field 'path'")?;
        let x1 = arg_u64(args, "x1").context("missing integer field 'x1' (0..=1000)")? as u32;
        let y1 = arg_u64(args, "y1").context("missing integer field 'y1' (0..=1000)")? as u32;
        let x2 = arg_u64(args, "x2").context("missing integer field 'x2' (0..=1000)")? as u32;
        let y2 = arg_u64(args, "y2").context("missing integer field 'y2' (0..=1000)")? as u32;
        let scale = arg_u64(args, "scale").unwrap_or(2) as u32;

        let path = self.resolve_readable(raw_path)?;
        let bytes = std::fs::read(&path).with_context(|| format!("reading PNG {raw_path}"))?;
        let zoomed = crop_and_zoom_png(&bytes, x1, y1, x2, y2, scale)?;
        let png = match &self.media {
            Some(store) => store.put_png(&zoomed.png_bytes).with_context(|| format!("storing zoomed PNG {raw_path}"))?,
            None => StoredPng::from_bytes(zoomed.png_bytes).map_err(|e| anyhow!("{raw_path}: {e}"))?,
        };
        let label = format!("{raw_path}#zoom({x1},{y1}-{x2},{y2}@{}x)", zoomed.scale);
        let meta = json!({
            "status": "zoomed_png",
            "path": raw_path,
            "src_width": zoomed.src_width,
            "src_height": zoomed.src_height,
            "crop_px": [zoomed.crop_x, zoomed.crop_y, zoomed.crop_w, zoomed.crop_h],
            "width": png.width,
            "height": png.height,
            "scale": zoomed.scale,
            "bytes": png.bytes,
            "sha256": png.sha256,
            "note": "Nearest-neighbor 32px-aligned lossless PNG crop attached inline."
        });
        Ok(ToolOutcome {
            output: meta.to_string(),
            ok: true,
            mutated_workspace: false,
            realism_check_passed: false,
            attached_png: Some((label, png)),
            attached_media: Vec::new(),
            match_kind: None,
            error_class: None,
            exit_code: None,
            timed_out: false,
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
        self.record_file_digest(&path, content.as_bytes());
        let lines = content.lines().count();
        Ok(ToolOutcome {
            output: format!("Wrote {raw_path} ({} bytes, {lines} lines)", content.len()),
            ok: true,
            mutated_workspace: true,
            realism_check_passed: false,
            attached_png: None,
            attached_media: Vec::new(),
            match_kind: None,
            error_class: None,
            exit_code: None,
            timed_out: false,
        })
    }

    fn tool_edit(&self, args: &Value) -> Result<ToolOutcome> {
        let raw_path = str_field(args, &["path", "file_path"]).context("missing string field 'path'")?;
        let hunks = parse_edit_hunks(args)?;
        let path = self.resolve_inside_workspace(raw_path)?;
        let src = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        self.check_not_stale(&path, src.as_bytes(), raw_path)?;

        let mut working = src;
        let mut total_replacements = 0usize;
        let mut last_match_kind: &'static str = "exact";
        let mut all_already_applied = true;
        let mut min_edit_line = usize::MAX;
        let mut max_edit_line = 0usize;

        let multi = hunks.len() > 1;
        for (idx, hunk) in hunks.iter().enumerate() {
            let applied = apply_edit_v2(
                &working,
                &hunk.old_text,
                &hunk.new_text,
                hunk.replace_all,
                hunk.line,
                raw_path,
            )
            .with_context(|| {
                if multi {
                    format!("edit hunk {}/{} failed (atomic: file untouched)", idx + 1, hunks.len())
                } else {
                    String::new()
                }
            });
            let res = match applied {
                Ok(r) => r,
                Err(e) => {
                    if multi {
                        return Err(e);
                    }
                    // Preserve clean root error message without blank context prefix for single edits.
                    return Err(anyhow!("{}", e.root_cause()));
                }
            };
            working = res.updated;
            total_replacements += res.count;
            last_match_kind = res.match_kind;
            if !res.already_applied {
                all_already_applied = false;
            }
            if let Some((start_line, end_line)) = res.edited_line_span {
                min_edit_line = min_edit_line.min(start_line);
                max_edit_line = max_edit_line.max(end_line);
            }
        }

        if all_already_applied {
            let snippet = if min_edit_line <= max_edit_line {
                format_post_edit_snippet(&working, min_edit_line, max_edit_line)
            } else {
                String::new()
            };
            let mut msg = format!(
                "No change written to {raw_path} (already_applied: new_text already exists uniquely at line {}; verify below before retrying)",
                min_edit_line.min(working.lines().count().max(1))
            );
            if !snippet.is_empty() {
                msg.push('\n');
                msg.push_str(&snippet);
            }
            return Ok(ToolOutcome {
                output: msg,
                ok: true,
                mutated_workspace: false,
                realism_check_passed: false,
                attached_png: None,
                attached_media: Vec::new(),
                match_kind: Some("already_applied"),
                error_class: None,
                exit_code: None,
                timed_out: false,
            });
        }

        // Atomic temp-file + rename write so failed hunks or crashes never leave half-edited files.
        let tmp = path.with_file_name(format!(
            ".{}.edit-tmp-{}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
            std::process::id()
        ));
        std::fs::write(&tmp, working.as_bytes()).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &path).with_context(|| format!("renaming into {}", path.display()))?;
        self.record_file_digest(&path, working.as_bytes());

        let reported_kind = if multi { "multi_hunk" } else { last_match_kind };
        let mut output = format!(
            "Edited {raw_path} ({total_replacements} replacement{}, {reported_kind} match, {} bytes)",
            if total_replacements == 1 { "" } else { "s" },
            working.len()
        );
        if min_edit_line <= max_edit_line {
            let snippet = format_post_edit_snippet(&working, min_edit_line, max_edit_line);
            if !snippet.is_empty() {
                output.push('\n');
                output.push_str(&snippet);
            }
        }

        Ok(ToolOutcome {
            output,
            ok: true,
            mutated_workspace: true,
            realism_check_passed: false,
            attached_png: None,
            attached_media: Vec::new(),
            match_kind: Some(reported_kind),
            error_class: None,
            exit_code: None,
            timed_out: false,
        })
    }

    async fn tool_bash(&self, args: &Value) -> Result<ToolOutcome> {
        let cmd = str_field(args, &["command", "cmd"]).context("missing string field 'command'")?;
        let use_pty = arg_bool(args, "pty").unwrap_or(false)
            || arg_bool(args, "background").unwrap_or(false)
            || args.get("yield_ms").is_some();
        if use_pty {
            let yield_ms = arg_u64(args, "yield_ms").unwrap_or(DEFAULT_PTY_START_YIELD_MS);
            let cols = arg_u64(args, "cols").map(|v| v as u16).unwrap_or(DEFAULT_PTY_COLS);
            let rows = arg_u64(args, "rows").map(|v| v as u16).unwrap_or(DEFAULT_PTY_ROWS);
            let poll = self.pty_sessions.start_session(cmd, &self.workspace, yield_ms, cols, rows).await?;
            return Ok(self.format_pty_outcome(poll));
        }

        let timeout = if let Some(ms) = arg_u64(args, "timeout_ms") {
            Duration::from_millis(ms.clamp(100, MAX_SHELL_TIMEOUT_SECS * 1000))
        } else {
            let secs = arg_u64(args, "timeout_secs")
                .unwrap_or(DEFAULT_SHELL_TIMEOUT_SECS)
                .clamp(1, MAX_SHELL_TIMEOUT_SECS);
            Duration::from_secs(secs)
        };

        let out = run_shell_command(cmd, &self.workspace, timeout).await?;
        let code = out.exit_code;
        let mut combined = String::new();
        if !out.stdout.is_empty() {
            combined.push_str(&out.stdout);
        }
        if !out.stderr.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str("[stderr]\n");
            combined.push_str(&out.stderr);
        }
        if out.timed_out {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&format!(
                "[timed out after {:.1}s — entire process group terminated; partial output above preserved. Pass a narrower command, use `glob`/`grep`, or raise `timeout_secs`.]",
                timeout.as_secs_f64()
            ));
        } else if out.pipes_forced_closed {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str("[note: background child kept stdout/stderr open after exit; pipe closed and process group cleaned up]");
        }

        let formatted = if combined.len() > BASH_SPILL_BYTES {
            let spilled = self.spill_output("bash", &combined);
            format!("exit_code={code}\n{spilled}")
        } else {
            format!("exit_code={code}\n{combined}")
        };

        Ok(ToolOutcome {
            output: formatted,
            ok: !out.timed_out && code == 0,
            mutated_workspace: false,
            realism_check_passed: false,
            attached_png: None,
            attached_media: Vec::new(),
            match_kind: None,
            error_class: if out.timed_out {
                Some("timeout")
            } else if code != 0 {
                Some("nonzero_exit")
            } else {
                None
            },
            exit_code: Some(code),
            timed_out: out.timed_out,
        })
    }

    async fn tool_bash_input(&self, args: &Value) -> Result<ToolOutcome> {
        let session_id = str_field(args, &["session_id", "id"]).context("missing string field 'session_id'")?;
        let chars = args.get("chars").or_else(|| args.get("input")).and_then(Value::as_str).unwrap_or("");
        let yield_ms = arg_u64(args, "yield_ms").unwrap_or(DEFAULT_PTY_INPUT_YIELD_MS);
        let kill = arg_bool(args, "kill").unwrap_or(false);
        let poll = self.pty_sessions.interact(session_id, chars, yield_ms, kill).await?;
        Ok(self.format_pty_outcome(poll))
    }

    fn format_pty_outcome(&self, poll: PtyPollOutput) -> ToolOutcome {
        let mut body = if poll.output.len() > BASH_SPILL_BYTES {
            self.spill_output("pty", &poll.output)
        } else {
            poll.output
        };
        if poll.awaiting_secret {
            if !body.is_empty() && !body.ends_with('\n') {
                body.push('\n');
            }
            body.push_str("[awaiting_secret: interactive password/passphrase prompt detected — do NOT type secrets; use non-interactive flags/keys or kill this session]");
        }
        let header = match (poll.status, poll.exit_code) {
            ("running", _) => format!(
                "status=running session_id={} (call `bash_input(session_id=\"{}\", chars=...)` to send input/poll, or `kill=true` to stop)",
                poll.session_id, poll.session_id
            ),
            (st, Some(code)) => format!("status={st} session_id={} exit_code={code}", poll.session_id),
            (st, None) => format!("status={st} session_id={}", poll.session_id),
        };
        let output = if body.is_empty() {
            header
        } else {
            format!("{header}\n{body}")
        };
        let ok = poll.status == "running" || poll.status == "killed" || poll.exit_code == Some(0);
        ToolOutcome {
            output,
            ok,
            mutated_workspace: false,
            realism_check_passed: false,
            attached_png: None,
            attached_media: Vec::new(),
            match_kind: None,
            error_class: if !ok { Some("pty_nonzero_exit") } else { None },
            exit_code: poll.exit_code,
            timed_out: false,
        }
    }

    fn spill_output(&self, tool_name: &str, combined: &str) -> String {
        let seq = self.spill_seq.fetch_add(1, Ordering::Relaxed);
        let spill_path = self.spill_dir.join(format!("{tool_name}-{seq}.log"));
        let _ = std::fs::write(&spill_path, combined.as_bytes());
        let lines: Vec<&str> = combined.lines().collect();
        let raw_head = lines.iter().take(BASH_HEAD_LINES).copied().collect::<Vec<_>>().join("\n");
        let head = slice_utf8_prefix(&raw_head, BASH_SPILL_HEAD_BYTES);
        let raw_tail = if lines.len() > BASH_HEAD_LINES {
            let skip = lines.len().saturating_sub(BASH_TAIL_LINES).max(BASH_HEAD_LINES);
            lines[skip..].join("\n")
        } else if combined.len() > BASH_SPILL_HEAD_BYTES {
            combined.to_string()
        } else {
            String::new()
        };
        let tail = slice_utf8_suffix(&raw_tail, BASH_SPILL_TAIL_BYTES);
        format!(
            "<persisted-output path=\"{}\" bytes=\"{}\" lines=\"{}\">\n{head}\n\n... [{} bytes spilled to disk; inspect specific ranges via `read(path=\"{}\", offset=..., limit=...)`] ...\n\n{tail}\n</persisted-output>",
            spill_path.display(),
            combined.len(),
            lines.len(),
            combined.len(),
            spill_path.display(),
        )
    }

    async fn tool_grep(&self, args: &Value) -> Result<ToolOutcome> {
        let pattern = args.get("pattern").and_then(Value::as_str).context("missing string field 'pattern'")?;
        let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
        let max_results = arg_u64(args, "max_results").unwrap_or(80).clamp(1, 500) as usize;
        let target = self.resolve_readable(rel)?;

        let mut rg = Command::new("rg");
        rg.args(["--no-heading", "--line-number", "--color", "never", "-m", "50", pattern])
            .arg(&target)
            .current_dir(&self.workspace)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(30), rg.output()).await {
            let text = String::from_utf8_lossy(&out.stdout);
            let lines: Vec<&str> = text.lines().take(max_results).collect();
            if lines.is_empty() {
                return Ok(ToolOutcome::ok("(no matches)"));
            }
            let joined = lines.join("\n");
            if joined.len() > BASH_SPILL_BYTES {
                return Ok(ToolOutcome::ok(self.spill_output("grep", &joined)));
            }
            return Ok(ToolOutcome::ok(joined));
        }

        // Pure-Rust substring fallback when `rg` is absent (non-blocking, symlink-safe, bounded, cancellable).
        let cancel = Arc::new(AtomicBool::new(false));
        let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
        let ws = self.workspace.clone();
        let pat_owned = pattern.to_string();
        let hits = tokio::task::spawn_blocking(move || {
            let mut hits = Vec::new();
            let mut budget = WalkBudget::new(cancel, 10, 50_000, 20);
            walk_files(&target, 0, &mut budget, &mut |file| {
                if hits.len() >= max_results {
                    return false;
                }
                if let Ok(meta) = std::fs::metadata(file)
                    && meta.len() > 2 * 1024 * 1024
                {
                    return true;
                }
                if let Ok(content) = std::fs::read_to_string(file) {
                    let display = file.strip_prefix(&ws).unwrap_or(file).display().to_string();
                    for (i, line) in content.lines().enumerate() {
                        if line.contains(&pat_owned) {
                            hits.push(format!("{display}:{}:{line}", i + 1));
                            if hits.len() >= max_results {
                                return false;
                            }
                        }
                    }
                }
                true
            });
            hits
        })
        .await
        .context("grep worker failed")?;
        if hits.is_empty() {
            Ok(ToolOutcome::ok("(no matches)"))
        } else {
            let joined = hits.join("\n");
            if joined.len() > BASH_SPILL_BYTES {
                Ok(ToolOutcome::ok(self.spill_output("grep", &joined)))
            } else {
                Ok(ToolOutcome::ok(joined))
            }
        }
    }

    async fn tool_glob(&self, args: &Value) -> Result<ToolOutcome> {
        let pattern = args.get("pattern").and_then(Value::as_str).unwrap_or("").to_string();
        let rel = args.get("path").and_then(Value::as_str).unwrap_or(".");
        let max_results = arg_u64(args, "max_results").unwrap_or(200).clamp(1, 1000) as usize;
        let target = self.resolve_readable(rel)?;
        let ws = self.workspace.clone();

        let cancel = Arc::new(AtomicBool::new(false));
        let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
        let (mut found, truncated_reason) = tokio::task::spawn_blocking(move || {
            let mut found = Vec::new();
            let mut budget = WalkBudget::new(cancel, 10, 100_000, 24);
            let hard_collect_cap = max_results.saturating_mul(4).max(1_000);
            walk_files(&target, 0, &mut budget, &mut |file| {
                let rel_s = file.strip_prefix(&ws).unwrap_or(file).to_string_lossy().to_string();
                if pattern.is_empty() || glob_matches(&pattern, &rel_s) {
                    found.push(rel_s);
                    if found.len() >= hard_collect_cap {
                        return false;
                    }
                }
                true
            });
            (found, budget.limit_reason())
        })
        .await
        .context("glob worker failed")?;

        found.sort();
        let total = found.len();
        found.truncate(max_results);
        if found.is_empty() {
            if let Some(reason) = truncated_reason {
                Ok(ToolOutcome::ok(format!("(no files matched before walk stopped: {reason}; pass a narrower `path`)")))
            } else {
                Ok(ToolOutcome::ok("(no files matched)"))
            }
        } else {
            let mut s = found.join("\n");
            if total > max_results {
                s.push_str(&format!("\n... ({} more files omitted)", total - max_results));
            }
            if let Some(reason) = truncated_reason {
                s.push_str(&format!("\n... (walk stopped early: {reason}; pass a narrower `path` to search deeper)"));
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
            description: "Apply surgical text edits to a workspace file and return a ±3 line verification snippet. Omit line-number prefixes (e.g. `12: `) shown by `read`. Supports either single edit (`old_text`/`new_text`) or atomic multi-hunk `edits: [{old_text, new_text, line?, replace_all?}]`. Optional 1-based `line` disambiguates repeated blocks; refuses stale files modified externally since last `read`.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative path inside the workspace." },
                    "old_text": { "type": "string", "description": "Existing text to replace (omit `read` line-number prefixes)." },
                    "new_text": { "type": "string", "description": "Drop-in replacement text." },
                    "line": { "type": "integer", "description": "Optional 1-based line hint to disambiguate multiple matches." },
                    "replace_all": { "type": "boolean", "description": "Replace every occurrence (default false)." },
                    "edits": {
                        "type": "array",
                        "description": "Optional atomic list of hunks applied all-or-nothing in order (alternative to top-level old_text/new_text).",
                        "items": {
                            "type": "object",
                            "properties": {
                                "old_text": { "type": "string" },
                                "new_text": { "type": "string" },
                                "line": { "type": "integer" },
                                "replace_all": { "type": "boolean" }
                            },
                            "required": ["old_text", "new_text"]
                        }
                    }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "bash".into(),
            description: "Execute a shell command (`bash -c`, isolated process group) in the workspace for builds, tests, git, and commands. Default mode is non-interactive (`stdin=/dev/null`, kills tree on timeout while preserving partial output). Pass `pty=true` (and optional `yield_ms`) to start an interactive PTY or background server/REPL (`gdb`, `python3 -i`, dev servers) and receive a `session_id` for `bash_input`. Prefer `glob` and `grep` over `bash` `find`/`grep`.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command executed via `bash -c`." },
                    "timeout_secs": { "type": "integer", "description": "Timeout in seconds for non-PTY commands (default 30, max 600; pass e.g. 180 for long builds/tests)." },
                    "pty": { "type": "boolean", "description": "Run attached to a real Unix PTY and keep alive if still running after `yield_ms` (default false)." },
                    "yield_ms": { "type": "integer", "description": "Milliseconds to wait before returning partial output + `session_id` in PTY mode (default 5000)." }
                },
                "required": ["command"]
            }),
        },
        ToolDef {
            name: "bash_input".into(),
            description: "Send stdin characters (e.g. commands + `\\n`, `\\u0003` Ctrl-C), poll incremental output (`chars=\"\"`), or terminate (`kill=true`) a running PTY session returned by `bash(pty=true)`.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string", "description": "Session ID returned by `bash(pty=true)` (e.g. `pty-1`)." },
                    "chars": { "type": "string", "description": "Characters to write to PTY stdin (include `\\n` to press Enter; omit or empty to poll output)." },
                    "yield_ms": { "type": "integer", "description": "Milliseconds to wait for new output (default 2000)." },
                    "kill": { "type": "boolean", "description": "Terminate the session process group immediately (default false)." }
                },
                "required": ["session_id"]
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
            description: "Inspect a PNG/JPEG/WebP/GIF image directly with native vision (raw lossless PNG with zero WebP conversion). Required for Visual QC after rendering shots.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to an image file (e.g. `.png`, `.jpg`, `.webp`)." }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "view_media".into(),
            description: "Inspect any local multimodal asset inline (images, audio WAV/MP3/OGG/FLAC, video MP4/MOV, or PDF documents) directly with native multimodal perception.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to an image, audio, video, or PDF file." },
                    "detail": { "type": "string", "description": "Optional image detail level (`low` | `high` | `auto`)." }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "zoom_image".into(),
            description: "Crop a normalized 0..1000 region of a PNG and nearest-neighbor zoom it (aligned to Qwen4VL's 32x32px patch grid) to inspect fine pixel artifacts, droplets, reflections, aliasing, or banding losslessly.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to a `.png` file." },
                    "x1": { "type": "integer", "description": "Left edge in 0..1000 normalized image coordinates." },
                    "y1": { "type": "integer", "description": "Top edge in 0..1000 normalized image coordinates." },
                    "x2": { "type": "integer", "description": "Right edge in 0..1000 normalized image coordinates (x2 > x1)." },
                    "y2": { "type": "integer", "description": "Bottom edge in 0..1000 normalized image coordinates (y2 > y1)." },
                    "scale": { "type": "integer", "description": "Nearest-neighbor integer zoom factor 1..4 (default 2)." }
                },
                "required": ["path", "x1", "y1", "x2", "y2"]
            }),
        },
    ];
    if include_subagents {
        defs.push(ToolDef {
            name: "task".into(),
            description: "Delegate one or more scoped, disposable single-context-window tasks to parallel workers (default task_type='standard'; custom TASKTYPE.md plugins are also supported). Use situationally: execute small surgical edits directly, and batch independent modules or noisy investigations into one `tasks` array so workers run concurrently and keep the orchestrator context clean.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "tasks": {
                        "type": "array",
                        "description": "Independent disposable tasks to run concurrently (each gets one bounded single-window context without compaction).",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string", "description": "Short unique task id (e.g. 'auth-fix', 'explore-tests')." },
                                "task_type": { "type": "string", "description": "Task plugin type name (default: 'standard', or any name listed in <available_task_types>)." },
                                "objective": { "type": "string", "description": "Exact self-contained objective, acceptance check, and expected report." },
                                "files": {
                                    "type": "array",
                                    "items": { "type": "string" },
                                    "description": "Optional non-overlapping file or directory paths owned by this task."
                                },
                                "read_only": { "type": "boolean", "description": "Optional override to restrict this task strictly to read/search/inspection tools." },
                                "max_turns": { "type": "integer", "description": "Optional per-task turn cap (default from task_type, typically 40)." }
                            },
                            "required": ["id", "objective"]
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

/// Schema-driven integer coercion (fixes B6: accepts JSON numbers OR stringified integers like `"600"`).
fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    let v = args.get(key)?;
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f >= 0.0
        && f.fract() == 0.0
    {
        return Some(f as u64);
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<u64>().ok();
    }
    None
}

/// Schema-driven boolean coercion (fixes B6: accepts JSON booleans OR `"true"`/`"false"`/`"1"`/`"0"`).
fn arg_bool(args: &Value, key: &str) -> Option<bool> {
    let v = args.get(key)?;
    if let Some(b) = v.as_bool() {
        return Some(b);
    }
    if let Some(n) = v.as_u64() {
        return match n {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
    }
    if let Some(s) = v.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        };
    }
    None
}

fn normalize_unicode_lookalikes(line: &str) -> String {
    line.trim_end()
        .chars()
        .map(|c| match c {
            '\u{2018}' | '\u{2019}' => '\'',
            '\u{201C}' | '\u{201D}' => '"',
            '\u{2013}' | '\u{2014}' => '-',
            '\u{00A0}' => ' ',
            other => other,
        })
        .collect()
}

struct EditHunk {
    old_text: String,
    new_text: String,
    replace_all: bool,
    line: Option<usize>,
}

struct EditApplyResult {
    updated: String,
    count: usize,
    match_kind: &'static str,
    already_applied: bool,
    edited_line_span: Option<(usize, usize)>,
}

fn parse_edit_hunks(args: &Value) -> Result<Vec<EditHunk>> {
    if let Some(arr) = args.get("edits").and_then(Value::as_array) {
        if arr.is_empty() {
            bail!("edits array must not be empty");
        }
        let mut hunks = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let old_text = str_field(item, &["old_text", "old_string"])
                .with_context(|| format!("edits[{i}] missing string field 'old_text'"))?
                .to_string();
            let new_text = str_field(item, &["new_text", "new_string"])
                .with_context(|| format!("edits[{i}] missing string field 'new_text'"))?
                .to_string();
            if old_text.is_empty() {
                bail!("edits[{i}]: old_text must not be empty");
            }
            let replace_all = arg_bool(item, "replace_all").unwrap_or(false);
            let line = arg_u64(item, "line").filter(|&n| n >= 1).map(|n| n as usize);
            hunks.push(EditHunk { old_text, new_text, replace_all, line });
        }
        return Ok(hunks);
    }

    let old_text = str_field(args, &["old_text", "old_string"]).context("missing string field 'old_text'")?.to_string();
    let new_text = str_field(args, &["new_text", "new_string"]).context("missing string field 'new_text'")?.to_string();
    if old_text.is_empty() {
        bail!("old_text must not be empty");
    }
    let replace_all = arg_bool(args, "replace_all").unwrap_or(false);
    let line = arg_u64(args, "line").filter(|&n| n >= 1).map(|n| n as usize);
    Ok(vec![EditHunk { old_text, new_text, replace_all, line }])
}

/// Strip copied `read` line-number prefixes (e.g. `"   12: code"`) if EVERY non-empty line carries one.
fn maybe_strip_line_number_prefixes(text: &str) -> Option<String> {
    let mut saw_non_empty = false;
    let mut out_lines: Vec<&str> = Vec::new();
    for line in text.split('\n') {
        let clean = line.strip_suffix('\r').unwrap_or(line);
        if clean.trim().is_empty() {
            out_lines.push(clean);
            continue;
        }
        saw_non_empty = true;
        let trimmed_start = clean.trim_start_matches([' ', '\t']);
        let digits_len = trimmed_start.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 || digits_len > 6 {
            return None;
        }
        let rest = &trimmed_start[digits_len..];
        if let Some(after) = rest.strip_prefix(": ") {
            out_lines.push(after);
        } else if rest == ":" {
            out_lines.push("");
        } else {
            return None;
        }
    }
    saw_non_empty.then(|| out_lines.join("\n"))
}

fn byte_offset_to_line_1based(src: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(src.len());
    src[..clamped].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Disambiguate multiple `(start_byte, end_byte)` matches using an optional 1-based `line_hint`.
/// Returns `Ok(Some(idx))` if `line_hint` picks a unique closest match, or `Ok(None)` if still ambiguous.
fn pick_by_line_hint(src: &str, ranges: &[(usize, usize)], line_hint: Option<usize>) -> Option<usize> {
    let target = line_hint?;
    let mut best_idx = None;
    let mut best_dist = usize::MAX;
    let mut tied = false;
    for (idx, &(start, _)) in ranges.iter().enumerate() {
        let line_no = byte_offset_to_line_1based(src, start);
        let dist = line_no.abs_diff(target);
        if dist < best_dist {
            best_dist = dist;
            best_idx = Some(idx);
            tied = false;
        } else if dist == best_dist {
            tied = true;
        }
    }
    if tied { None } else { best_idx }
}

fn leading_whitespace(line: &str) -> &str {
    let n = line.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
    &line[..n]
}

fn common_indent<'a>(lines: &[&'a str]) -> &'a str {
    let mut common: Option<&'a str> = None;
    for &l in lines {
        if l.trim().is_empty() {
            continue;
        }
        let ws = leading_whitespace(l);
        common = Some(match common {
            None => ws,
            Some(prev) => {
                let shared = prev
                    .bytes()
                    .zip(ws.bytes())
                    .take_while(|(a, b)| a == b)
                    .count();
                &prev[..shared]
            }
        });
    }
    common.unwrap_or("")
}

fn reindent_replacement(new_text: &str, old_base_indent: &str, target_base_indent: &str) -> String {
    let norm = new_text.replace("\r\n", "\n");
    let raw = norm.trim_end_matches('\n');
    let lines: Vec<&str> = raw.split('\n').collect();
    let new_base = common_indent(&lines);
    let strip_prefix = if !old_base_indent.is_empty()
        && lines.iter().filter(|l| !l.trim().is_empty()).all(|l| l.starts_with(old_base_indent))
    {
        old_base_indent
    } else {
        new_base
    };
    lines
        .into_iter()
        .map(|l| {
            if l.trim().is_empty() {
                String::new()
            } else {
                let body = l.strip_prefix(strip_prefix).unwrap_or(l.trim_start());
                format!("{target_base_indent}{body}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Format a compact line-numbered post-edit snippet (`±3` lines, capped at 40 lines) so the model
/// can verify its edit immediately without burning an extra `read` turn (Lab Job 37 P0-6).
fn format_post_edit_snippet(src: &str, edit_start_line: usize, edit_end_line: usize) -> String {
    let lines: Vec<&str> = src.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let start_1 = edit_start_line.saturating_sub(EDIT_SNIPPET_CONTEXT_LINES).max(1);
    let raw_end_1 = edit_end_line.saturating_add(EDIT_SNIPPET_CONTEXT_LINES).min(lines.len());
    let capped_end_1 = raw_end_1.min(start_1 + EDIT_SNIPPET_MAX_LINES - 1);
    let mut out = format!("Updated snippet (lines {start_1}-{capped_end_1} of {}):\n", lines.len());
    for line_no in start_1..=capped_end_1 {
        let line = lines[line_no - 1];
        if line.len() > MAX_READ_LINE_BYTES {
            let clipped = slice_utf8_prefix(line, MAX_READ_LINE_BYTES);
            out.push_str(&format!("{line_no:>5}: {clipped}…\n"));
        } else {
            out.push_str(&format!("{line_no:>5}: {line}\n"));
        }
    }
    if capped_end_1 < raw_end_1 {
        out.push_str(&format!("... ({} more edited lines omitted)\n", raw_end_1 - capped_end_1));
    }
    out.trim_end_matches('\n').to_string()
}

/// Apply `edit` v2 with multi-tier matching (`exact` -> `trimmed` -> `normalized` -> `indented`,
/// plus automatic `line_prefix_stripped`, optional `line` hint disambiguation, and `already_applied`
/// detection) while preserving strict ambiguity guards and nearest-line hints on miss (P0-6 + P1-3).
fn apply_edit_v2(
    src: &str,
    old_text: &str,
    new_text: &str,
    replace_all: bool,
    line_hint: Option<usize>,
    display_path: &str,
) -> Result<EditApplyResult> {
    if let Some(res) = try_apply_edit_tiers(src, old_text, new_text, replace_all, line_hint, display_path)? {
        return Ok(res);
    }

    // P0-6: Auto-strip copied `read` line-number prefixes (`   12: ...`) if every non-empty line has them.
    if let Some(clean_old) = maybe_strip_line_number_prefixes(old_text)
        && !clean_old.is_empty()
    {
        let clean_new = maybe_strip_line_number_prefixes(new_text).unwrap_or_else(|| new_text.to_string());
        if let Some(mut res) = try_apply_edit_tiers(src, &clean_old, &clean_new, replace_all, line_hint, display_path)? {
            res.match_kind = "line_prefix_stripped";
            return Ok(res);
        }
    }

    // P0-6: Detect `already_applied` when `old_text` is absent and `new_text` already exists uniquely once.
    let trimmed_new = new_text.trim();
    if trimmed_new != old_text.trim() && (trimmed_new.len() >= 6 || trimmed_new.contains('\n')) {
        let exact_new: Vec<(usize, usize)> = src
            .match_indices(new_text)
            .map(|(s, m)| (s, s + m.len()))
            .collect();
        if exact_new.len() == 1 {
            let start_line = byte_offset_to_line_1based(src, exact_new[0].0);
            let end_line = byte_offset_to_line_1based(src, exact_new[0].1.saturating_sub(1).max(exact_new[0].0));
            return Ok(EditApplyResult {
                updated: src.to_string(),
                count: 0,
                match_kind: "already_applied",
                already_applied: true,
                edited_line_span: Some((start_line, end_line)),
            });
        }
    }

    let hint = nearest_lines_hint(src, old_text);
    if hint.is_empty() {
        bail!("old_text not found in {display_path}");
    }
    bail!("old_text not found in {display_path}. Nearest lines:\n{hint}");
}

fn try_apply_edit_tiers(
    src: &str,
    old_text: &str,
    new_text: &str,
    replace_all: bool,
    line_hint: Option<usize>,
    display_path: &str,
) -> Result<Option<EditApplyResult>> {
    // Tier 1: Exact byte match.
    let exact_ranges: Vec<(usize, usize)> = src
        .match_indices(old_text)
        .map(|(s, m)| (s, s + m.len()))
        .collect();
    if !exact_ranges.is_empty() {
        let (selected, kind) = if exact_ranges.len() > 1 && !replace_all {
            if let Some(pick) = pick_by_line_hint(src, &exact_ranges, line_hint) {
                (vec![exact_ranges[pick]], "line_hint")
            } else {
                bail!(
                    "old_text matched {} times in {display_path}; include more context, pass `line`, or pass replace_all=true",
                    exact_ranges.len()
                );
            }
        } else {
            (exact_ranges, "exact")
        };
        let count = selected.len();
        let first_start_line = byte_offset_to_line_1based(src, selected[0].0);
        let new_lines_delta = new_text.bytes().filter(|&b| b == b'\n').count();
        let mut updated = src.to_string();
        for (start, end) in selected.into_iter().rev() {
            updated.replace_range(start..end, new_text);
        }
        return Ok(Some(EditApplyResult {
            updated,
            count,
            match_kind: kind,
            already_applied: false,
            edited_line_span: Some((first_start_line, first_start_line + new_lines_delta)),
        }));
    }

    // Tier 2, 3 & 4: Line-oriented trailing-whitespace/CRLF trim, Unicode look-alikes, then indentation-flexible.
    let src_lines = split_lines_with_spans(src);
    let old_norm_lf = old_text.replace("\r\n", "\n");
    let old_raw_lines: Vec<&str> = old_norm_lf.lines().collect();
    let old_lines: Vec<&str> = old_raw_lines.iter().map(|l| l.trim_end()).collect();
    if !old_lines.is_empty() && !src_lines.is_empty() {
        let try_line_tier = |tier_name: &'static str,
                             norm: fn(&str) -> String,
                             reindent: bool|
         -> Result<Option<EditApplyResult>> {
            let needle: Vec<String> = old_lines.iter().map(|l| norm(l)).collect();
            if reindent && !needle.iter().any(|l| l.len() >= 2) {
                return Ok(None);
            }
            let hay: Vec<String> = src_lines.iter().map(|(l, _, _)| norm(l)).collect();
            let win = needle.len();
            if win > hay.len() {
                return Ok(None);
            }
            let mut match_ranges: Vec<(usize, usize, usize)> = Vec::new();
            let mut i = 0;
            while i + win <= hay.len() {
                if hay[i..i + win] == needle[..] {
                    let start_byte = src_lines[i].1;
                    let end_byte = src_lines[i + win - 1].2;
                    match_ranges.push((start_byte, end_byte, i));
                    i += win;
                } else {
                    i += 1;
                }
            }
            if match_ranges.is_empty() {
                return Ok(None);
            }
            let (selected, kind) = if match_ranges.len() > 1 && !replace_all {
                let byte_ranges: Vec<(usize, usize)> = match_ranges.iter().map(|&(s, e, _)| (s, e)).collect();
                if let Some(pick) = pick_by_line_hint(src, &byte_ranges, line_hint) {
                    (vec![match_ranges[pick]], "line_hint")
                } else {
                    bail!(
                        "old_text ({tier_name} match) matched {} times in {display_path}; include more context, pass `line`, or pass replace_all=true",
                        match_ranges.len()
                    );
                }
            } else {
                (match_ranges, tier_name)
            };
            let count = selected.len();
            let first_line_1based = selected[0].2 + 1;
            let old_base_indent = common_indent(&old_raw_lines);
            let mut updated = src.to_string();
            let mut last_replacement_lines = 0usize;
            for (start, end, line_idx) in selected.into_iter().rev() {
                let replacement = if reindent {
                    let matched_src_lines: Vec<&str> = src_lines[line_idx..line_idx + win]
                        .iter()
                        .map(|(l, _, _)| *l)
                        .collect();
                    let target_indent = common_indent(&matched_src_lines);
                    reindent_replacement(new_text, old_base_indent, target_indent)
                } else {
                    new_text.trim_end_matches(['\r', '\n']).to_string()
                };
                last_replacement_lines = replacement.bytes().filter(|&b| b == b'\n').count();
                updated.replace_range(start..end, &replacement);
            }
            Ok(Some(EditApplyResult {
                updated,
                count,
                match_kind: kind,
                already_applied: false,
                edited_line_span: Some((first_line_1based, first_line_1based + last_replacement_lines)),
            }))
        };

        if let Some(res) = try_line_tier("trimmed", |l| l.trim_end().to_string(), false)? {
            return Ok(Some(res));
        }
        if let Some(res) = try_line_tier("normalized", normalize_unicode_lookalikes, false)? {
            return Ok(Some(res));
        }
        if let Some(res) = try_line_tier("indented", |l| normalize_unicode_lookalikes(l.trim()), true)? {
            return Ok(Some(res));
        }
    }

    Ok(None)
}

/// Split `src` into `(line_without_newline, start_byte, end_byte_excluding_newline)`.
fn split_lines_with_spans(src: &str) -> Vec<(&str, usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let bytes = src.as_bytes();
    while start < bytes.len() {
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'\n' {
            end += 1;
        }
        let line_end = if end > start && bytes[end - 1] == b'\r' { end - 1 } else { end };
        out.push((&src[start..line_end], start, line_end));
        start = if end < bytes.len() { end + 1 } else { end };
    }
    out
}

fn nearest_lines_hint(src: &str, old_text: &str) -> String {
    let anchor = old_text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_ascii_lowercase();
    if anchor.is_empty() {
        return String::new();
    }
    let anchor_tokens: Vec<&str> = anchor
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| t.len() >= 2)
        .collect();
    if anchor_tokens.is_empty() {
        return String::new();
    }
    let mut scored: Vec<(usize, usize, &str)> = src
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let low = line.to_ascii_lowercase();
            let hits = anchor_tokens.iter().filter(|t| low.contains(**t)).count();
            (hits > 0).then_some((hits, idx + 1, line))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(4);
    scored
        .into_iter()
        .map(|(_, line_no, line)| format!("  L{line_no}: {}", line.trim()))
        .collect::<Vec<_>>()
        .join("\n")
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

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct WalkBudget {
    cancel: Arc<AtomicBool>,
    deadline: std::time::Instant,
    visited: usize,
    max_entries: usize,
    max_depth: usize,
    stopped: bool,
    hit_timeout: bool,
    hit_entry_cap: bool,
}

impl WalkBudget {
    fn new(cancel: Arc<AtomicBool>, timeout_secs: u64, max_entries: usize, max_depth: usize) -> Self {
        Self {
            cancel,
            deadline: std::time::Instant::now() + Duration::from_secs(timeout_secs),
            visited: 0,
            max_entries,
            max_depth,
            stopped: false,
            hit_timeout: false,
            hit_entry_cap: false,
        }
    }

    fn stop(&mut self) {
        self.stopped = true;
    }

    fn should_stop(&mut self) -> bool {
        if self.stopped {
            return true;
        }
        if self.cancel.load(Ordering::Acquire) {
            self.stopped = true;
            return true;
        }
        if self.visited >= self.max_entries {
            self.hit_entry_cap = true;
            self.stopped = true;
            return true;
        }
        if (self.visited & 255) == 0 && std::time::Instant::now() >= self.deadline {
            self.hit_timeout = true;
            self.stopped = true;
            return true;
        }
        false
    }

    fn limit_reason(&self) -> Option<&'static str> {
        if self.hit_timeout {
            Some("10s time budget reached")
        } else if self.hit_entry_cap {
            Some("100k entry limit reached")
        } else {
            None
        }
    }
}

const WALK_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".cache",
    ".cargo",
    ".rustup",
    ".npm",
    ".pnpm-store",
    ".venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".alex-spill",
    ".tox",
];

fn walk_files(root: &Path, depth: usize, budget: &mut WalkBudget, f: &mut impl FnMut(&Path) -> bool) {
    if budget.should_stop() || depth > budget.max_depth {
        return;
    }
    if let Ok(meta) = std::fs::symlink_metadata(root) {
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_file() {
            if !f(root) {
                budget.stop();
            }
            return;
        }
    }
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for entry in rd.flatten() {
        if budget.should_stop() {
            return;
        }
        budget.visited += 1;
        let Ok(ft) = entry.file_type() else { continue };
        // Never follow symlinks (prevents infinite directory symlink loops!).
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            if let Some(name) = entry.file_name().to_str()
                && WALK_SKIP_DIRS.contains(&name)
            {
                continue;
            }
            walk_files(&p, depth + 1, budget, f);
        } else if ft.is_file() && !f(&p) {
            budget.stop();
            return;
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
    async fn bash_spills_large_output_into_persisted_output_block() {
        let ws = tmp_ws("bash");
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

        let big = ctx.execute("bash", r#"{"command":"python3 -c 'print(\"x\"*20000)'"}"#).await;
        assert!(big.ok && big.output.contains("<persisted-output ") && big.output.contains("</persisted-output>"), "{}", big.output);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn schema_coercion_handles_stringified_numbers_and_booleans() {
        let ws = tmp_ws("coerce");
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();
        std::fs::write(ws.join("a.txt"), "line1\nfoo\nfoo\nline4\n").unwrap();

        let r = ctx.execute("read", r#"{"path":"a.txt","offset":"2","limit":"2"}"#).await;
        assert!(r.ok && r.output.contains("lines 2-3 of 4"), "{}", r.output);

        let e = ctx
            .execute("edit", r#"{"path":"a.txt","old_text":"foo","new_text":"bar","replace_all":"true"}"#)
            .await;
        assert!(e.ok && e.output.contains("2 replacements"), "{}", e.output);

        let b = ctx.execute("bash", r#"{"command":"echo ok","timeout_secs":"15"}"#).await;
        assert!(b.ok && b.output.contains("ok"), "{}", b.output);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn edit_tolerates_trailing_whitespace_and_unicode_quotes_and_shows_nearest_lines() {
        let ws = tmp_ws("edittol");
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();
        std::fs::write(
            ws.join("shader.glsl"),
            "uniform float uTime;   \nuniform float uGain;\nconst char* title = \u{201C}Rain\u{201D};\n",
        )
        .unwrap();

        // Multi-line match where line 1 has trailing spaces on disk -> exact match fails, Tier 2 trimmed match succeeds.
        let e1 = ctx
            .execute(
                "edit",
                r#"{"path":"shader.glsl","old_text":"uniform float uTime;\nuniform float uGain;","new_text":"uniform float uTimeSec;\nuniform float uGain;"}"#,
            )
            .await;
        assert!(e1.ok && e1.output.contains("trimmed match"), "{}", e1.output);

        // Straight quotes matching curly Unicode quotes on disk -> Tier 3 normalized match succeeds.
        let e2 = ctx
            .execute("edit", r#"{"path":"shader.glsl","old_text":"const char* title = \"Rain\";","new_text":"const char* title = \"Storm\";"}"#)
            .await;
        assert!(e2.ok && e2.output.contains("normalized match"), "{}", e2.output);

        let miss = ctx
            .execute("edit", r#"{"path":"shader.glsl","old_text":"uniform float uTimeSec_MISSING;","new_text":"x"}"#)
            .await;
        assert!(!miss.ok && miss.output.contains("Nearest lines:") && miss.output.contains("L1:"), "{}", miss.output);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn glob_never_follows_symlink_cycles_and_completes_immediately() {
        let ws = tmp_ws("globcycle");
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        std::fs::write(ws.join("sub/my_profile.txt"), "ok\n").unwrap();
        std::os::unix::fs::symlink(&ws, ws.join("sub/loop_back")).unwrap();
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

        let out = tokio::time::timeout(
            Duration::from_secs(2),
            ctx.execute("glob", r#"{"pattern":"**/*profile*","path":"."}"#),
        )
        .await
        .expect("glob must not hang on symlink cycle");
        assert!(out.ok, "{}", out.output);
        assert!(out.output.contains("sub/my_profile.txt"), "{}", out.output);
        assert!(!out.output.contains("loop_back"), "{}", out.output);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn read_and_spill_cap_giant_single_line_minified_files_by_bytes() {
        let ws = tmp_ws("bytecaps");
        let giant_line = "x".repeat(200_000);
        std::fs::write(ws.join("bundle.min.js"), &giant_line).unwrap();
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

        let read_out = ctx.execute("read", r#"{"path":"bundle.min.js"}"#).await;
        assert!(read_out.ok);
        assert!(read_out.output.len() < 4_096, "read must byte-cap minified lines: {}", read_out.output.len());
        assert!(read_out.output.contains("line truncated"));

        let spilled = ctx.spill_output("bash", &giant_line);
        assert!(spilled.len() < 20_000, "spill_output must byte-cap single-line output: {}", spilled.len());

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn edit_v2_strips_line_prefixes_detects_already_applied_and_returns_snippet() {
        let ws = tmp_ws("editv2-p06");
        std::fs::write(
            ws.join("app.rs"),
            "fn main() {\n    let alpha = 1;\n    let beta = 2;\n    let gamma = 3;\n}\n",
        )
        .unwrap();
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

        // Model mistakenly copies `read`'s line-number prefixes into old_text and new_text -> auto-stripped!
        let e1 = ctx
            .execute(
                "edit",
                r#"{"path":"app.rs","old_text":"    2:     let alpha = 1;\n    3:     let beta = 2;","new_text":"    2:     let alpha = 10;\n    3:     let beta = 20;"}"#,
            )
            .await;
        assert!(e1.ok && e1.mutated_workspace, "{}", e1.output);
        assert_eq!(e1.match_kind, Some("line_prefix_stripped"));
        assert!(e1.output.contains("Updated snippet (lines"), "must return ±3 snippet: {}", e1.output);
        assert!(e1.output.contains("let alpha = 10;"), "{}", e1.output);

        // Retrying the exact same edit detects `already_applied` cleanly without failing!
        let e2 = ctx
            .execute(
                "edit",
                r#"{"path":"app.rs","old_text":"    let alpha = 1;\n    let beta = 2;","new_text":"    let alpha = 10;\n    let beta = 20;"}"#,
            )
            .await;
        assert!(e2.ok && !e2.mutated_workspace, "{}", e2.output);
        assert_eq!(e2.match_kind, Some("already_applied"));
        assert!(e2.output.contains("already_applied"), "{}", e2.output);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[tokio::test]
    async fn edit_v2_supports_atomic_multi_hunk_line_hint_reindent_and_stale_guard() {
        let ws = tmp_ws("editv2-p13");
        std::fs::write(
            ws.join("mod.rs"),
            "fn one() {\n    let x = 1;\n    return x;\n}\n\nfn two() {\n    let x = 1;\n    return x;\n}\n\nfn three() {\n        let deep = 10;\n        if deep > 0 {\n            println!(\"{deep}\");\n        }\n}\n",
        )
        .unwrap();
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

        // Read first to register digest for stale-file guard.
        let r = ctx.execute("read", r#"{"path":"mod.rs"}"#).await;
        assert!(r.ok);

        // 1. Line hint disambiguates the second `let x = 1;` cleanly!
        let e_hint = ctx
            .execute(
                "edit",
                r#"{"path":"mod.rs","old_text":"    let x = 1;","new_text":"    let x = 2;","line":7}"#,
            )
            .await;
        assert!(e_hint.ok, "{}", e_hint.output);
        assert_eq!(e_hint.match_kind, Some("line_hint"));
        let after_hint = std::fs::read_to_string(ws.join("mod.rs")).unwrap();
        assert!(after_hint.contains("fn one() {\n    let x = 1;"));
        assert!(after_hint.contains("fn two() {\n    let x = 2;"));

        // 2. Indentation-flexible tier matches 8-space block from 2-space old_text and re-indents new_text!
        let e_indent = ctx
            .execute(
                "edit",
                r#"{"path":"mod.rs","old_text":"  let deep = 10;\n  if deep > 0 {\n      println!(\"{deep}\");\n  }","new_text":"  let deep = 99;\n  if deep > 0 {\n      println!(\"v={deep}\");\n  }"}"#,
            )
            .await;
        assert!(e_indent.ok, "{}", e_indent.output);
        assert_eq!(e_indent.match_kind, Some("indented"));
        let after_indent = std::fs::read_to_string(ws.join("mod.rs")).unwrap();
        assert!(
            after_indent.contains("        let deep = 99;\n        if deep > 0 {\n            println!(\"v={deep}\");\n        }"),
            "expected preserved 8-space + 12-space nested indent:\n{after_indent}"
        );

        // 3. Atomic multi-hunk: failing 2nd hunk MUST leave file completely untouched!
        let before_atomic_fail = std::fs::read_to_string(ws.join("mod.rs")).unwrap();
        let e_atomic_fail = ctx
            .execute(
                "edit",
                r#"{"path":"mod.rs","edits":[{"old_text":"fn one() {","new_text":"fn one_renamed() {"},{"old_text":"NONEXISTENT_HUNK","new_text":"boom"}]}"#,
            )
            .await;
        assert!(!e_atomic_fail.ok, "{}", e_atomic_fail.output);
        assert_eq!(std::fs::read_to_string(ws.join("mod.rs")).unwrap(), before_atomic_fail);

        // 4. Atomic multi-hunk success updates both hunks cleanly.
        let e_atomic_ok = ctx
            .execute(
                "edit",
                r#"{"path":"mod.rs","edits":[{"old_text":"fn one() {","new_text":"fn one_v2() {"},{"old_text":"fn two() {","new_text":"fn two_v2() {"}]}"#,
            )
            .await;
        assert!(e_atomic_ok.ok, "{}", e_atomic_ok.output);
        assert_eq!(e_atomic_ok.match_kind, Some("multi_hunk"));
        let after_atomic = std::fs::read_to_string(ws.join("mod.rs")).unwrap();
        assert!(after_atomic.contains("fn one_v2() {") && after_atomic.contains("fn two_v2() {"));

        // 5. External modification triggers stale-file guard (`error_class = "stale_file"`).
        std::fs::write(ws.join("mod.rs"), format!("{after_atomic}// external edit\n")).unwrap();
        let e_stale = ctx
            .execute(
                "edit",
                r#"{"path":"mod.rs","old_text":"fn one_v2() {","new_text":"fn one_v3() {"}"#,
            )
            .await;
        assert!(!e_stale.ok, "{}", e_stale.output);
        assert_eq!(e_stale.error_class, Some("stale_file"));
        assert!(e_stale.output.contains("stale file"), "{}", e_stale.output);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bash_pty_and_bash_input_drive_interactive_python_repl() {
        let ws = tmp_ws("pty-tool");
        let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

        let start = ctx
            .execute("bash", r#"{"command":"python3 -i -q","pty":true,"yield_ms":2500}"#)
            .await;
        assert!(start.ok && start.output.contains("status=running") && start.output.contains("session_id=pty-"), "{}", start.output);
        let sid = start
            .output
            .split("session_id=")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();

        let step = ctx
            .execute("bash_input", &json!({"session_id": sid, "chars": "print(19 * 23)\n", "yield_ms": 2000}).to_string())
            .await;
        assert!(step.ok && step.output.contains("437"), "{}", step.output);

        let exit = ctx
            .execute("bash_input", &json!({"session_id": sid, "chars": "exit(0)\n", "yield_ms": 2000}).to_string())
            .await;
        assert!(exit.ok && exit.output.contains("status=exited") && exit.output.contains("exit_code=0"), "{}", exit.output);

        let _ = std::fs::remove_dir_all(&ws);
    }
}

fn slice_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn slice_utf8_suffix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}
