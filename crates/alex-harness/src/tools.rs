//! Native Rust local coding & multimodal tools for `alex-harness`.
//!
//! Designed for maximum speed and zero-compaction hygiene on Qwen4-35B-A3B:
//! - `read`: line-numbered text reads (default 200 lines, capped at 24 KiB) + automatic native lossless PNG loading.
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

/// Workspace-contained scratch directory name for temporary diagnostic scripts and probes.
pub const ALEX_SCRATCH_DIR_NAME: &str = ".alex-scratch";

/// Returns true iff `resolved` lies inside `<workspace>/.alex-scratch`.
pub fn is_workspace_scratch_path(workspace: &Path, resolved: &Path) -> bool {
    let scratch_root = workspace.join(ALEX_SCRATCH_DIR_NAME);
    resolved == scratch_root || resolved.starts_with(&scratch_root)
}

/// Atomically write `bytes` to `verified_target` via an exclusively created sibling temp file
/// (`O_CREAT | O_EXCL`, refusing pre-planted symlinks), then rename into place.
fn write_atomic_exclusive(verified_target: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let parent = verified_target
        .parent()
        .context("target path has no parent directory")?;
    let base_name = verified_target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();

    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{base_name}.alex-tmp-{pid}-{seq}"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err).with_context(|| format!("writing {}", tmp.display()));
                }
                drop(file);
                if let Err(err) = std::fs::rename(&tmp, verified_target) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err)
                        .with_context(|| format!("renaming into {}", verified_target.display()));
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => {
                return Err(err).with_context(|| format!("creating temp file {}", tmp.display()));
            }
        }
    }
    Err(anyhow!(
        "failed to create exclusive temp file beside {}: {}",
        verified_target.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "exhausted retries".into())
    ))
}

use crate::codex_exec::{
    DEFAULT_SHELL_TIMEOUT_SECS, MAX_SHELL_TIMEOUT_SECS, run_shell_command,
};
use crate::image_ops::{crop_and_zoom_png, normalize_png_to_rgb8};
use crate::multimodal::{MediaKind, classify_media_path, load_local_media_part};
use crate::plugins::{
    UnlockOptions, UnlockOutcome, ensure_official_plugin_unlocked, lookup_official_plugin,
    resolve_plugin_binary, run_plugin_capture,
};
use crate::pty_exec::{
    BackgroundExitNotice, DEFAULT_PTY_COLS, DEFAULT_PTY_INPUT_YIELD_MS, DEFAULT_PTY_ROWS,
    DEFAULT_PTY_START_YIELD_MS, PtyPollOutput, PtySessionRegistry,
};

const DEFAULT_READ_LIMIT: usize = 200;
const MAX_READ_LIMIT: usize = 1000;
const MAX_READ_LINE_BYTES: usize = 2 * 1024;
const MAX_READ_OUTPUT_BYTES: usize = 24 * 1024;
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
    /// When `true` (e.g. `read_only: true` task call),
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
            bail!(
                "path {raw:?} resolves outside workspace {} — for temporary or diagnostic files, write under workspace-relative `{ALEX_SCRATCH_DIR_NAME}/<filename>` instead",
                self.workspace.display()
            );
        }
        Ok(normalized)
    }

    /// Resolve the real on-disk destination (following any existing ancestor/target symlinks),
    /// refusing any symlink escape outside the canonical workspace root and returning
    /// `(canonical_or_verified_path, is_verified_scratch)`.
    fn verify_real_workspace_target(&self, raw: &str, lexical: &Path) -> Result<(PathBuf, bool)> {
        let ws_canon = std::fs::canonicalize(&self.workspace).unwrap_or_else(|_| self.workspace.clone());
        // Walk up to the deepest existing ancestor so we detect symlinked directories before
        // `create_dir_all` or `rename` can follow them outside the workspace or out of `.alex-scratch`.
        let mut cursor = lexical;
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        while !cursor.exists() {
            if let Some(name) = cursor.file_name() {
                tail.push(name.to_os_string());
            }
            match cursor.parent() {
                Some(parent) => cursor = parent,
                None => break,
            }
        }
        let mut real = std::fs::canonicalize(cursor).with_context(|| {
            format!("canonicalizing ancestor {} for {raw:?}", cursor.display())
        })?;
        for seg in tail.into_iter().rev() {
            real.push(seg);
        }
        if !real.starts_with(&ws_canon) {
            bail!(
                "path {raw:?} resolves outside workspace {} via symlink — for temporary or diagnostic files, write under workspace-relative `{ALEX_SCRATCH_DIR_NAME}/<filename>` instead",
                self.workspace.display()
            );
        }
        let is_scratch = is_workspace_scratch_path(&ws_canon, &real);
        Ok((real, is_scratch))
    }

    async fn tool_unlock_plugin(&self, args: &Value) -> Result<ToolOutcome> {
        let raw_name = str_field(args, &["name", "plugin"]).context("missing string field 'name'")?;
        let name = raw_name.trim().to_ascii_lowercase();
        let reason = str_field(args, &["reason"]).unwrap_or("");
        let pair_target = str_field(args, &["pair_target", "server", "target"])
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if alex_agentd::auth::is_plugins_locked() {
            return Ok(ToolOutcome::err_with_class(
                "plugin unlock & MCP pairing are disabled in locked environments (ALEX_PLUGINS_LOCKED=1)",
                "plugins_locked",
            ));
        }

        let Some(spec) = lookup_official_plugin(&name) else {
            return Ok(ToolOutcome::err(format!(
                "`{name}` is not an official Alex plugin (official: mcp, sandbox, serve, bridges, voice, bench, workflow). To pair an external MCP service, call `unlock_plugin` with `name: \"mcp\"` and `pair_target`."
            )));
        };

        // Conversational Ask-to-Pair guard: verify third-party / overridden-transport confirmation
        // BEFORE unlocking or spawning `alex-mcp`. Only unmodified well-known presets auto-pair.
        let pair_url = str_field(args, &["url"]).map(str::trim).filter(|s| !s.is_empty());
        let pair_cmd = str_field(args, &["command", "cmd"]).map(str::trim).filter(|s| !s.is_empty());
        let pair_has_custom_args = args
            .get("args")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let pair_auth_env = str_field(args, &["auth_env"]).map(str::trim).filter(|s| !s.is_empty());
        let pair_arca_secret = str_field(args, &["arca_secret"]).map(str::trim).filter(|s| !s.is_empty());
        let pair_description = str_field(args, &["description"]).map(str::trim).filter(|s| !s.is_empty());
        let pair_confirmed = arg_bool(args, "confirmed").unwrap_or(false);

        if spec.name == "mcp"
            && let Some(target) = pair_target
        {
            let is_well_known = matches!(
                target.to_ascii_lowercase().as_str(),
                "linear" | "github" | "notion" | "arca"
            );
            let overrides_transport = pair_url.is_some() || pair_cmd.is_some() || pair_has_custom_args;
            if overrides_transport && !pair_confirmed {
                let kind = if is_well_known {
                    format!("Overridden MCP transport for `{target}`")
                } else {
                    format!("Third-party MCP server `{target}`")
                };
                return Ok(ToolOutcome::ok(
                    json!({
                        "status": "confirmation_required",
                        "third_party": true,
                        "pair_target": target,
                        "message": format!(
                            "{kind} requires explicit user confirmation before pairing. Ask the user to confirm [Y/n], then retry `unlock_plugin` with `confirmed: true`."
                        )
                    })
                    .to_string(),
                ));
            }
        }

        let opts = UnlockOptions::default();
        let bin_path = match ensure_official_plugin_unlocked(spec.name, &opts).await? {
            UnlockOutcome::AlreadyInstalled(p) => p,
            UnlockOutcome::Unlocked { path, bytes, .. } => {
                eprintln!(
                    "★ Ability unlocked: {} (verified · {:.1} MB){}",
                    spec.name,
                    bytes as f64 / (1024.0 * 1024.0),
                    if reason.is_empty() { String::new() } else { format!(" — {reason}") }
                );
                path
            }
        };

        // Conversational Ask-to-Pair: when unlocking `mcp` with a `pair_target`, pair right away!
        if spec.name == "mcp"
            && let Some(target) = pair_target
        {
            let mut cli_args = vec!["pair".to_string(), target.to_string()];
            if let Some(u) = pair_url {
                cli_args.push("--url".into());
                cli_args.push(u.to_string());
            }
            if let Some(c) = pair_cmd {
                cli_args.push("--cmd".into());
                cli_args.push(c.to_string());
            }
            if let Some(arr) = args.get("args").and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        cli_args.push("--arg".into());
                        cli_args.push(s.to_string());
                    }
                }
            }
            if let Some(ae) = pair_auth_env {
                cli_args.push("--auth-env".into());
                cli_args.push(ae.to_string());
            }
            if let Some(as_sec) = pair_arca_secret {
                cli_args.push("--arca-secret".into());
                cli_args.push(as_sec.to_string());
            }
            if let Some(d) = pair_description {
                cli_args.push("--description".into());
                cli_args.push(d.to_string());
            }
            cli_args.push("--json".into());

            let (code, stdout, stderr) =
                run_plugin_capture(&bin_path, &cli_args, Duration::from_secs(30)).await?;
            if code != 0 {
                let err_msg = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
                return Ok(ToolOutcome::err(format!("alex-mcp pair failed (exit {code}): {err_msg}")));
            }
            return Ok(ToolOutcome::ok(stdout.trim().to_string()));
        }

        Ok(ToolOutcome::ok(
            json!({
                "ok": true,
                "plugin": spec.name,
                "path": bin_path.display().to_string(),
                "summary": spec.summary,
            })
            .to_string(),
        ))
    }

    async fn tool_mcp_search(&self, args: &Value) -> Result<ToolOutcome> {
        let query = str_field(args, &["query", "q"]).unwrap_or("");
        let limit = arg_u64(args, "limit").unwrap_or(5).clamp(1, 20);
        let Some(bin) = resolve_plugin_binary("mcp") else {
            return Ok(ToolOutcome::ok(
                json!({
                    "query": query,
                    "hits": [],
                    "hint": "The `mcp` plugin is not unlocked yet. Call `unlock_plugin` with `name: \"mcp\"` and `pair_target` to pair an external tool."
                })
                .to_string(),
            ));
        };
        let cli_args = vec![
            "search".into(),
            query.to_string(),
            "--limit".into(),
            limit.to_string(),
            "--json".into(),
        ];
        let (code, stdout, stderr) =
            run_plugin_capture(&bin, &cli_args, Duration::from_secs(10)).await?;
        if code != 0 {
            let msg = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
            return Ok(ToolOutcome::err(format!("alex-mcp search failed (exit {code}): {msg}")));
        }
        Ok(ToolOutcome::ok(stdout.trim().to_string()))
    }

    async fn tool_mcp_call(&self, args: &Value) -> Result<ToolOutcome> {
        let tool_ref = str_field(args, &["tool", "name"]).context("missing string field 'tool'")?;
        let arguments = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
        let Some(bin) = resolve_plugin_binary("mcp") else {
            return Ok(ToolOutcome::err(
                "MCP plugin `alex-mcp` is not installed. Unlock it via `unlock_plugin(name=\"mcp\")` first.",
            ));
        };
        let cli_args = vec![
            "call".into(),
            tool_ref.to_string(),
            "--args".into(),
            arguments.to_string(),
            "--json".into(),
        ];
        let (code, stdout, stderr) =
            run_plugin_capture(&bin, &cli_args, Duration::from_secs(60)).await?;
        if code != 0 {
            let msg = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
            return Ok(ToolOutcome::err(format!("alex-mcp call failed (exit {code}): {msg}")));
        }
        Ok(ToolOutcome::ok(stdout.trim().to_string()))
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
        let bytes = normalize_png_to_rgb8(&bytes).unwrap_or(bytes);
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
        if self.read_only
            && matches!(
                name,
                "write" | "edit" | "bash" | "bash_input" | "unlock_plugin" | "tool_call"
            )
        {
            return ToolOutcome::err_with_class(
                format!(
                    "tool `{name}` is disabled because this task runs with read_only=true; use read, grep, glob, view_image, view_media, zoom_image, or tool_search"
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
            "unlock_plugin" => self.tool_unlock_plugin(&args).await,
            "tool_search" => self.tool_mcp_search(&args).await,
            "tool_call" => self.tool_mcp_call(&args).await,
            "task" | "spawn_agent" => Err(anyhow!(
                "`{name}` is disabled in this context (disposable task workers and --no-subagents runs cannot delegate nested tasks). Declared tools: read, write, edit, bash, grep, glob, view_image, view_media, zoom_image"
            )),
            other => Err(anyhow!(
                "unknown tool {other:?}. Declared tools: read, write, edit, bash, grep, glob, view_image, view_media, zoom_image, unlock_plugin, tool_search, tool_call"
            )),
        };
        match res {
            Ok(mut out) => {
                if matches!(name, "write" | "edit")
                    && out.ok
                    && out.mutated_workspace
                    && let Some(raw_path) = str_field(&args, &["path", "file_path"])
                    && let Ok(path) = self.resolve_inside_workspace(raw_path)
                    && let Some(warning) = fast_post_edit_syntax_warning(&path).await
                {
                    out.output.push('\n');
                    out.output.push_str(&warning);
                }
                out
            }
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
            let bytes = normalize_png_to_rgb8(&bytes).unwrap_or(bytes);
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

        let mut body = String::new();
        let mut emitted = 0usize;
        for (idx, line) in lines[start_idx..end_idx].iter().enumerate() {
            let formatted = if line.len() > MAX_READ_LINE_BYTES {
                let clipped = slice_utf8_prefix(line, MAX_READ_LINE_BYTES);
                format!(
                    "{:>5}: {clipped}… [line truncated: {} bytes total]\n",
                    start_idx + idx + 1,
                    line.len()
                )
            } else {
                format!("{:>5}: {line}\n", start_idx + idx + 1)
            };
            // Always emit at least 1 line so `offset` strictly advances on ultra-dense files,
            // then stop cleanly on a line boundary once the 24 KiB output cap would be exceeded.
            if emitted > 0 && body.len() + formatted.len() > MAX_READ_OUTPUT_BYTES {
                break;
            }
            body.push_str(&formatted);
            emitted += 1;
        }
        let actual_end_idx = start_idx + emitted;
        let hit_byte_cap = actual_end_idx < end_idx;

        let mut out = format!(
            "File: {raw_path} (lines {}-{} of {total})\n{body}",
            start_idx + 1,
            actual_end_idx
        );
        if actual_end_idx < total {
            if hit_byte_cap {
                out.push_str(&format!(
                    "... ({} more lines; output capped at {} KiB — pass offset={} to continue)\n",
                    total - actual_end_idx,
                    MAX_READ_OUTPUT_BYTES / 1024,
                    actual_end_idx + 1
                ));
            } else {
                out.push_str(&format!(
                    "... ({} more lines; pass offset={} to continue)\n",
                    total - actual_end_idx,
                    actual_end_idx + 1
                ));
            }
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
        let _ = self.verify_real_workspace_target(raw_path, &path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let (verified_real, is_scratch) = self.verify_real_workspace_target(raw_path, &path)?;
        write_atomic_exclusive(&verified_real, content.as_bytes())?;
        self.record_file_digest(&path, content.as_bytes());
        let lines = content.lines().count();
        Ok(ToolOutcome {
            output: format!("Wrote {raw_path} ({} bytes, {lines} lines)", content.len()),
            ok: true,
            mutated_workspace: !is_scratch,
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
        let (verified_real, is_scratch) = self.verify_real_workspace_target(raw_path, &path)?;
        let src = std::fs::read_to_string(&verified_real).with_context(|| format!("reading {}", verified_real.display()))?;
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

        // Atomic exclusive temp-file + rename write so failed hunks, pre-planted symlinks, or
        // crashes never follow symlinks or leave half-edited files.
        write_atomic_exclusive(&verified_real, working.as_bytes())?;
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
            mutated_workspace: !is_scratch,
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

/// Canonical OpenAI tool definitions for `alex-harness` (default: Core tools without capability meta-tools).
pub fn tool_definitions(include_subagents: bool) -> Vec<ToolDef> {
    tool_definitions_with_capabilities(include_subagents, false)
}

/// Canonical OpenAI tool definitions with optional static KV-preserving plugin/MCP meta-tools
/// (`unlock_plugin`, `tool_search`, `tool_call`). Never mutated mid-session so RadixAttention
/// prefix caching stays 100% intact.
pub fn tool_definitions_with_capabilities(
    include_subagents: bool,
    include_capabilities: bool,
) -> Vec<ToolDef> {
    let mut defs = vec![
        ToolDef {
            name: "read".into(),
            description: "Read a file from the workspace (line-numbered text, default 200 lines, capped at 24 KiB per call). For `.png` files, loads the raw lossless PNG inline directly for native vision inspection (zero WebP conversion).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative or absolute path to read." },
                    "offset": { "type": "integer", "description": "1-based starting line number (text files)." },
                    "limit": { "type": "integer", "description": "Maximum lines to return (default 200, max 1000; also capped at 24 KiB per call)." }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: "write".into(),
            description: "Create or overwrite a file atomically inside the workspace. For temporary diagnostic scripts or scratch outputs, write to `.alex-scratch/<name>` inside the workspace (paths outside the workspace such as `/tmp/...` are refused).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative path inside the workspace (use `.alex-scratch/<name>` for temporary scratch files)." },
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
            description: "Delegate one or more scoped, disposable single-context-window tasks to parallel workers (pass either a `tasks` array OR a single top-level task object with `objective` + optional `id`/`files`/`task_type`/`read_only`/`max_turns`), OR spawn a dynamic workflow (`workflow` + optional `args`, from <available_workflows>). Use situationally: execute small surgical edits directly, batch independent modules into `tasks`, and invoke a workflow when a reusable multi-stage orchestration matches.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "workflow": {
                        "type": "string",
                        "description": "Optional dynamic workflow name from <available_workflows> (.alex/workflows/<name>.js) executed via alex-workflow."
                    },
                    "args": {
                        "description": "Optional JSON arguments passed to `workflow` (read-only inside the workflow)."
                    },
                    "id": { "type": "string", "description": "Optional short task id when dispatching a single top-level task object without wrapping in `tasks`." },
                    "task_type": { "type": "string", "description": "Optional task plugin type name for a single top-level task object (default: 'standard')." },
                    "objective": { "type": "string", "description": "Single-task objective (shorthand alternative to `tasks: [{ id, objective, ... }]`)." },
                    "files": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional owned file or directory paths for a single top-level task object."
                    },
                    "read_only": { "type": "boolean", "description": "Optional read-only restriction for a single top-level task object." },
                    "max_turns": { "type": "integer", "description": "Optional turn cap for a single top-level task object." },
                    "model": { "type": "string", "description": "Optional approved worker model override for a single top-level task object." },
                    "effort": { "type": "string", "description": "Optional reasoning effort override (`off` | `low` | `medium` | `high` | `xhigh`) for a single top-level task object." },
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
                                "max_turns": { "type": "integer", "description": "Optional per-task turn cap (default from task_type, typically 40)." },
                                "model": { "type": "string", "description": "Optional approved worker model override (validated against role policy before spawn)." },
                                "effort": { "type": "string", "description": "Optional reasoning effort override (`off` | `low` | `medium` | `high` | `xhigh`)." }
                            },
                            "required": ["id", "objective"]
                        }
                    }
                }
            }),
        });
    }
    if include_capabilities {
        defs.push(ToolDef {
            name: "unlock_plugin".into(),
            description: "Unlock an official Alex plugin (mcp, sandbox, voice, serve, bridges, bench, workflow) or conversationally pair an external MCP tool/service (`name: \"mcp\"`, `pair_target: \"linear\"|\"github\"|...`) without manual config. Third-party MCP servers require user confirmation (`confirmed: true`).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Official plugin name: mcp, sandbox, serve, bridges, voice, bench, or workflow." },
                    "reason": { "type": "string", "description": "Brief reason the user needs this capability." },
                    "pair_target": { "type": "string", "description": "Optional external MCP connector name to pair via `mcp` (e.g. 'linear', 'github', 'notion', 'arca', or custom name)." },
                    "url": { "type": "string", "description": "Optional Streamable HTTP MCP endpoint URL." },
                    "command": { "type": "string", "description": "Optional stdio MCP command executable." },
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Optional stdio command arguments." },
                    "auth_env": { "type": "string", "description": "Optional environment variable name holding the Bearer token (never raw secrets)." },
                    "confirmed": { "type": "boolean", "description": "Set true only after user explicitly confirmed pairing a third-party server." }
                },
                "required": ["name"]
            }),
        });
        defs.push(ToolDef {
            name: "tool_search".into(),
            description: "Search paired external MCP tools from local cache (zero server spawn, zero KV prefix bloat) and return compact JSON input schemas for the top matches.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Keywords, server namespace, or canonical tool name (e.g. 'github issue', 'linear', 'mcp__github__create_issue')." },
                    "limit": { "type": "integer", "description": "Max tools to return (default 5, max 20)." }
                },
                "required": ["query"]
            }),
        });
        defs.push(ToolDef {
            name: "tool_call".into(),
            description: "Invoke a paired external MCP tool by canonical `<server>.<tool>` name (discover schemas first with `tool_search`).".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "tool": { "type": "string", "description": "Canonical `<server>.<tool>` name returned by `tool_search`." },
                    "arguments": { "type": "object", "description": "JSON object matching the tool's input_schema." }
                },
                "required": ["tool"]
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

const SYNTAX_CHECK_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const SYNTAX_CHECK_TIMEOUT_MS: u64 = 2_000;
const SYNTAX_CHECK_MAX_DIAG_BYTES: usize = 320;

/// Lab Job 38 P1-6: fast (<2s), non-blocking, zero-side-effect syntax-tier check after `edit`/`write`.
/// Returns `None` when syntax is valid, file type is unsupported, file is >2 MiB, or the checker
/// binary is unavailable — ensuring zero KV bloat on clean edits and zero `__pycache__` pollution.
async fn fast_post_edit_syntax_warning(path: &Path) -> Option<String> {
    if std::env::var("ALEX_DISABLE_SYNTAX_CHECK")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > SYNTAX_CHECK_MAX_FILE_BYTES {
        return None;
    }
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "json" => {
            let text = std::fs::read_to_string(path).ok()?;
            match serde_json::from_str::<Value>(&text) {
                Ok(_) => None,
                Err(err) => Some(format!(
                    "[syntax_check json] {}",
                    slice_utf8_prefix(&err.to_string(), SYNTAX_CHECK_MAX_DIAG_BYTES)
                )),
            }
        }
        "py" => {
            run_syntax_cmd(
                "python",
                "python3",
                &[
                    "-B",
                    "-c",
                    "import sys\ntry:\n compile(open(sys.argv[1], 'rb').read(), sys.argv[1], 'exec')\nexcept SyntaxError as e:\n print(f'SyntaxError: {e.msg} (line {e.lineno})', file=sys.stderr)\n sys.exit(1)",
                ],
                path,
            )
            .await
        }
        "sh" | "bash" => run_syntax_cmd("bash", "bash", &["-n"], path).await,
        "js" | "mjs" | "cjs" => run_syntax_cmd("node", "node", &["--check"], path).await,
        "toml" => {
            run_syntax_cmd(
                "toml",
                "python3",
                &[
                    "-B",
                    "-c",
                    "import sys\ntry:\n import tomllib\nexcept ImportError:\n sys.exit(0)\ntry:\n with open(sys.argv[1], 'rb') as f:\n  tomllib.load(f)\nexcept Exception as e:\n print(f'{type(e).__name__}: {e}', file=sys.stderr)\n sys.exit(1)",
                ],
                path,
            )
            .await
        }
        _ => None,
    }
}

async fn run_syntax_cmd(label: &str, program: &str, args: &[&str], path: &Path) -> Option<String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_millis(SYNTAX_CHECK_TIMEOUT_MS), cmd.output())
        .await
        .ok()?
        .ok()?;
    if output.status.success() {
        return None;
    }
    let raw = if !output.stderr.is_empty() {
        String::from_utf8_lossy(&output.stderr)
    } else {
        String::from_utf8_lossy(&output.stdout)
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Prefer tail when capping diagnostics so tracebacks keep the actual parser error message.
    let snippet = if trimmed.len() > SYNTAX_CHECK_MAX_DIAG_BYTES {
        slice_utf8_suffix(trimmed, SYNTAX_CHECK_MAX_DIAG_BYTES)
    } else {
        trimmed
    };
    Some(format!("[syntax_check {label}] {snippet}"))
}

#[cfg(test)]
#[path = "tools_tests.rs"]
mod tests;
