//! Native privileged Owner subagent (`task` / `spawn_agent`), workflow (`alex-workflow`),
//! and paired MCP (`tool_search` / `tool_call`) execution for `alex-serve`.
//!
//! Keeps `crates/` at `0 B` Core bloat while giving Owner/Operator/Trainer turns in `alex-serve`
//! first-class parallel Meeseeks workers, dynamic workflows, and paired MCP tool access with
//! live `LiveTurnEvent` + `LiveChildMeta` SSE observability.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, ChatMessage, ContentPart, StreamEvent, StreamTurnOpts, ToolDef,
};
use alex_harness::agent_loop::{
    MAX_XML_TOOL_CALL_RECOVERIES_PER_SESSION, recover_leaked_xml_tool_calls,
    strip_leaked_xml_tool_calls,
};
use alex_harness::plugins::resolve_plugin_binary;
use alex_harness::prompt::{
    build_task_worker_initial_user_message, build_worker_system_prompt,
};
use alex_harness::tools::{ToolContext, ToolOutcome, tool_definitions_with_capabilities};
use alex_harness::workflows::{WorkflowRegistry, resolve_workflow_plugin_bin};
use alex_protocol::workflow::{CoreToPlugin, PluginToCore};
use base64::Engine as _;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Semaphore, mpsc, watch};

use crate::daemon::{LiveTurnEvent, redact_tool_preview, wait_cancelled};

pub(crate) const MAX_PARALLEL_SUBAGENTS: usize = 16;
const DEFAULT_SUBAGENT_MAX_TURNS: u32 = 40;
const MAX_SUBAGENT_MAX_TURNS: u32 = 64;
const MCP_SEARCH_TIMEOUT_SECS: u64 = 10;
const MCP_CALL_TIMEOUT_SECS: u64 = 60;
const WORKFLOW_TIMEOUT_SECS: u64 = 600;
const MAX_CHILD_ANSWER_CHARS: usize = 6_000;
pub(crate) const MAX_MCP_IMAGE_B64_BYTES: usize = 512 * 1024;
const MAX_MCP_IMAGES_PER_CALL: usize = 4;
pub(crate) const MAX_ROLLING_VISION_IMAGES: usize = 2;
const EARLIER_SCREENSHOT_OMITTED: &str = "[earlier screenshot omitted]";

/// True when `name` is the canonical subagent/workflow delegation tool (`task`)
/// or its legacy alias (`spawn_agent`).
pub(crate) fn is_subagent_tool(name: &str) -> bool {
    matches!(name, "task" | "spawn_agent")
}

/// True when `name` must be strictly gated behind `scope.is_privileged()`
/// (`Owner | Operator | Trainer`); `EndUser` and `Curator` are always denied.
pub(crate) fn is_privileged_only_tool(name: &str) -> bool {
    matches!(
        name,
        "task" | "spawn_agent" | "tool_search" | "tool_call" | "unlock_plugin" | "self_diagnose"
    )
}

#[derive(Debug, Clone)]
pub(crate) struct SpawnTaskSpec {
    pub id: String,
    pub label: String,
    pub task_type: String,
    pub role_prompt: String,
    pub objective: String,
    pub files: Vec<String>,
    pub slot: Option<String>,
    pub read_only: bool,
    pub max_turns: u32,
}

#[derive(Debug, Clone)]
pub(crate) enum SpawnAgentRequest {
    Workflow { name: String, args: Value },
    Tasks(Vec<SpawnTaskSpec>),
}

#[derive(Clone)]
pub(crate) struct OwnerSubagentRuntime {
    pub llm_cfg: AlexLlmConfig,
    pub tool_ctx: Arc<ToolContext>,
    pub workspace: PathBuf,
    pub data_dir: PathBuf,
    pub alex_dir: PathBuf,
    pub live_tx: Option<mpsc::UnboundedSender<LiveTurnEvent>>,
    pub cancel_rx: watch::Receiver<bool>,
}

#[derive(Debug, Clone)]
struct WorkerRunResult {
    id: String,
    label: String,
    ok: bool,
    status: String,
    turns: u32,
    duration_ms: u64,
    slot: Option<String>,
    output: String,
}

/// Parse `task` / `spawn_agent` JSON arguments into either a `workflow` request
/// or a validated batch of parallel Meeseeks `tasks`.
pub(crate) fn parse_spawn_agent_request(raw_args: &str) -> Result<SpawnAgentRequest, String> {
    let args: Value = serde_json::from_str(raw_args)
        .map_err(|e| format!("invalid JSON arguments for task/spawn_agent: {e}"))?;
    let Some(obj) = args.as_object() else {
        return Err("task/spawn_agent arguments must be a JSON object".to_string());
    };

    if let Some(wf) = obj
        .get("workflow")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_safe_workflow_slug(wf) {
            return Err(format!(
                "invalid workflow name `{wf}` (allowed: lowercase/alphanumeric, `-`, `_`, `.`)"
            ));
        }
        let wf_args = obj.get("args").cloned().unwrap_or_else(|| json!({}));
        return Ok(SpawnAgentRequest::Workflow {
            name: wf.to_string(),
            args: wf_args,
        });
    }

    if let Some(tasks_val) = obj.get("tasks") {
        let Some(arr) = tasks_val.as_array() else {
            return Err("`tasks` must be a JSON array".to_string());
        };
        if arr.is_empty() {
            return Err("`tasks` array must contain at least one task".to_string());
        }
        let mut parsed = Vec::with_capacity(arr.len());
        let mut seen_ids = HashSet::new();
        for (idx, item) in arr.iter().enumerate() {
            let spec = parse_single_task(item, idx)?;
            if !seen_ids.insert(spec.id.clone()) {
                return Err(format!("duplicate task id `{}` in `tasks` batch", spec.id));
            }
            parsed.push(spec);
        }
        return Ok(SpawnAgentRequest::Tasks(parsed));
    }

    // Defensive single-task shorthand (`{"objective": "...", ...}` or `{"task": "..."}`).
    if obj.get("objective").is_some() || obj.get("prompt").is_some() || obj.get("task").is_some() {
        let spec = parse_single_task(&args, 0)?;
        return Ok(SpawnAgentRequest::Tasks(vec![spec]));
    }

    Err("task/spawn_agent requires either `tasks: [{id, objective}]` or `workflow: \"<name>\"`".to_string())
}

fn parse_single_task(item: &Value, idx: usize) -> Result<SpawnTaskSpec, String> {
    let Some(obj) = item.as_object() else {
        return Err(format!("tasks[{idx}] must be a JSON object"));
    };
    let pick_str = |keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|k| {
            obj.get(*k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
    };

    let objective = pick_str(&["objective", "prompt", "task", "instruction"])
        .ok_or_else(|| format!("tasks[{idx}] missing non-empty `objective` (or `prompt`/`task`)"))?;
    let raw_id = pick_str(&["id", "worker_id", "name"])
        .unwrap_or_else(|| format!("meeseeks-{}", idx + 1));
    let id = sanitize_id(&raw_id, idx + 1);
    let task_type = pick_str(&["task_type", "kind"]).unwrap_or_else(|| "standard".to_string());
    let label = pick_str(&["label", "role", "title", "name"]).unwrap_or_else(|| id.clone());
    let role_prompt = pick_str(&["role", "system_hint"]).unwrap_or_else(|| {
        format!("Execute the assigned {task_type} task concisely and verify your result before reporting back.")
    });
    let slot = pick_str(&["slot", "slot_id", "desktop_slot"]);
    let files = obj
        .get("files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let read_only = obj
        .get("read_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let max_turns = obj
        .get("max_turns")
        .and_then(Value::as_u64)
        .map(|n| (n as u32).clamp(1, MAX_SUBAGENT_MAX_TURNS))
        .unwrap_or(DEFAULT_SUBAGENT_MAX_TURNS);

    Ok(SpawnTaskSpec {
        id,
        label,
        task_type,
        role_prompt,
        objective,
        files,
        slot,
        read_only,
        max_turns,
    })
}

fn sanitize_id(raw: &str, fallback_idx: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    for ch in raw.chars().take(48) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        format!("meeseeks-{fallback_idx}")
    } else {
        trimmed.to_string()
    }
}

fn is_safe_workflow_slug(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolve the MCP server registry directory (`servers.json`) when `ALEX_MCP_DIR` is not already
/// set in the environment, checking `<data_dir>/mcp`, `<alex_dir>/mcp`, and `/alex/runtime/daemon/mcp`.
pub(crate) fn resolve_daemon_mcp_dir(data_dir: &Path, alex_dir: &Path) -> Option<PathBuf> {
    if std::env::var_os("ALEX_MCP_DIR").is_some_and(|v| !v.is_empty()) {
        return None;
    }
    let candidates = [
        data_dir.join("mcp"),
        alex_dir.join("mcp"),
        PathBuf::from("/alex/runtime/daemon/mcp"),
    ];
    for dir in candidates {
        if dir.join("servers.json").is_file() {
            return Some(dir);
        }
    }
    None
}

fn resolve_mcp_binary() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("ALEX_MCP_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    if let Some(bin) = resolve_plugin_binary("mcp") {
        return Some(bin);
    }
    let system_bin = PathBuf::from("/usr/local/bin/alex-mcp");
    if is_executable_file(&system_bin) {
        return Some(system_bin);
    }
    None
}

fn resolve_workflow_binary() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("ALEX_WORKFLOW_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    if let Some(bin) = resolve_workflow_plugin_bin() {
        return Some(bin);
    }
    let system_bin = PathBuf::from("/usr/local/bin/alex-workflow");
    if is_executable_file(&system_bin) {
        return Some(system_bin);
    }
    None
}

/// Execute `tool_search` or `tool_call` on privileged turns (both parent Owner turns and Meeseeks
/// children). Delegates directly through `tool_ctx` by default, and transparently points `alex-mcp`
/// at `<data_dir>/mcp/servers.json` (e.g. `/alex/runtime/daemon/mcp/servers.json`) when
/// `ALEX_MCP_DIR` is not explicitly set in the process environment.
pub(crate) async fn execute_mcp_tool(
    tool_ctx: &ToolContext,
    data_dir: &Path,
    alex_dir: &Path,
    name: &str,
    raw_args: &str,
) -> ToolOutcome {
    execute_mcp_tool_with_overrides(tool_ctx, data_dir, alex_dir, name, raw_args, None, None).await
}

async fn execute_mcp_tool_with_overrides(
    tool_ctx: &ToolContext,
    data_dir: &Path,
    alex_dir: &Path,
    name: &str,
    raw_args: &str,
    bin_override: Option<PathBuf>,
    mcp_dir_override: Option<PathBuf>,
) -> ToolOutcome {
    if tool_ctx.read_only && name == "tool_call" {
        return ToolOutcome::err_with_class(
            "tool `tool_call` is disabled because this task runs with read_only=true; use read, grep, glob, view_image, view_media, zoom_image, or tool_search",
            "read_only",
        );
    }

    let tool_label = if name == "tool_call" {
        serde_json::from_str::<Value>(raw_args)
            .ok()
            .and_then(|v| {
                v.get("tool")
                    .or_else(|| v.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "tool_call".to_string())
    } else {
        name.to_string()
    };

    let custom_mcp_dir = mcp_dir_override.or_else(|| resolve_daemon_mcp_dir(data_dir, alex_dir));
    let custom_mcp_bin =
        bin_override.is_some() || std::env::var_os("ALEX_MCP_BIN").is_some_and(|v| !v.is_empty());
    let needs_direct_spawn = custom_mcp_dir.is_some()
        || custom_mcp_bin
        || (resolve_plugin_binary("mcp").is_none()
            && is_executable_file(Path::new("/usr/local/bin/alex-mcp")));

    if !needs_direct_spawn {
        let outcome = tool_ctx.execute(name, raw_args).await;
        return if name == "tool_call" {
            extract_mcp_multimodal_images(outcome, &tool_label)
        } else {
            outcome
        };
    }

    let args: Value = match serde_json::from_str(raw_args) {
        Ok(v) => v,
        Err(e) => return ToolOutcome::err(format!("invalid JSON arguments for {name}: {e}")),
    };

    let Some(bin) = bin_override.or_else(resolve_mcp_binary) else {
        if name == "tool_search" {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            return ToolOutcome::ok(
                json!({
                    "query": query,
                    "hits": [],
                    "hint": "The `mcp` plugin is not installed yet. Call `unlock_plugin` with `name: \"mcp\"` and `pair_target` to pair an external tool."
                })
                .to_string(),
            );
        }
        return ToolOutcome::err(
            "MCP plugin `alex-mcp` is not installed. Unlock it via `unlock_plugin(name=\"mcp\")` first.",
        );
    };

    let (cli_args, timeout_secs) = match name {
        "tool_search" => {
            let query = args
                .get("query")
                .or_else(|| args.get("q"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if query.is_empty() {
                return ToolOutcome::err("missing string field 'query'");
            }
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(5)
                .clamp(1, 20);
            (
                vec![
                    "search".to_string(),
                    query.to_string(),
                    "--limit".to_string(),
                    limit.to_string(),
                    "--json".to_string(),
                ],
                MCP_SEARCH_TIMEOUT_SECS,
            )
        }
        "tool_call" => {
            let Some(tool_ref) = args
                .get("tool")
                .or_else(|| args.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return ToolOutcome::err("missing string field 'tool'");
            };
            let arguments = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
            (
                vec![
                    "call".to_string(),
                    tool_ref.to_string(),
                    "--args".to_string(),
                    arguments.to_string(),
                    "--json".to_string(),
                ],
                MCP_CALL_TIMEOUT_SECS,
            )
        }
        _ => return tool_ctx.execute(name, raw_args).await,
    };

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.args(&cli_args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(mcp_dir) = &custom_mcp_dir {
        cmd.env("ALEX_MCP_DIR", mcp_dir);
        if std::env::var_os("ALEX_CACHE_DIR").is_none_or(|v| v.is_empty()) {
            let cache_dir = data_dir.join("cache");
            let _ = std::fs::create_dir_all(&cache_dir);
            cmd.env("ALEX_CACHE_DIR", cache_dir);
        }
    }

    match tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if out.status.success() {
                let outcome = ToolOutcome::ok(stdout);
                if name == "tool_call" {
                    extract_mcp_multimodal_images(outcome, &tool_label)
                } else {
                    outcome
                }
            } else {
                let code = out.status.code().unwrap_or(-1);
                let msg = if stderr.is_empty() { stdout } else { stderr };
                ToolOutcome::err(format!("alex-mcp {name} failed (exit {code}): {msg}"))
            }
        }
        Ok(Err(e)) => ToolOutcome::err(format!("failed to invoke {}: {e}", bin.display())),
        Err(_) => {
            let mut outcome = ToolOutcome::err(format!(
                "alex-mcp {name} timed out after {timeout_secs}s"
            ));
            outcome.timed_out = true;
            outcome
        }
    }
}

/// Strictly allowlisted MIME types for MCP multimodal vision pass-through.
fn normalize_allowed_image_mime(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "image/jpeg" => Some("image/jpeg"),
        "image/png" => Some("image/png"),
        "image/webp" => Some("image/webp"),
        _ => None,
    }
}

/// Validate a candidate base64 image payload fail-closed against the MIME allowlist,
/// 512 KiB base64 size cap, and standard base64 decoding.
fn validate_and_decode_image_b64(
    raw: &str,
    expected_mime: Option<&str>,
) -> Result<(&'static str, String, usize), &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty base64 payload");
    }

    let (mime, payload) = if let Some(rest) = trimmed.strip_prefix("data:") {
        let Some((header_mime, b64_part)) = rest.split_once(";base64,") else {
            return Err("invalid data URL format");
        };
        let Some(norm_header) = normalize_allowed_image_mime(header_mime) else {
            return Err("disallowed image MIME type");
        };
        if let Some(exp) = expected_mime {
            let Some(norm_exp) = normalize_allowed_image_mime(exp) else {
                return Err("disallowed image MIME type");
            };
            if norm_exp != norm_header {
                return Err("image MIME mismatch");
            }
        }
        (norm_header, b64_part.trim())
    } else {
        let Some(exp) = expected_mime.and_then(normalize_allowed_image_mime) else {
            return Err("disallowed image MIME type");
        };
        (exp, trimmed)
    };

    if payload.is_empty() {
        return Err("empty base64 payload");
    }
    if payload.len() > MAX_MCP_IMAGE_B64_BYTES {
        return Err("exceeds 512 KiB base64 limit");
    }

    let clean_b64 = if payload.bytes().any(|b| b.is_ascii_whitespace()) {
        payload
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>()
    } else {
        payload.to_string()
    };

    if clean_b64.is_empty() {
        return Err("empty base64 payload");
    }
    if clean_b64.len() > MAX_MCP_IMAGE_B64_BYTES {
        return Err("exceeds 512 KiB base64 limit");
    }

    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&clean_b64)
        .map_err(|_| "invalid base64 image payload")?;
    if decoded.is_empty() {
        return Err("empty decoded image");
    }
    Ok((mime, clean_b64, decoded.len()))
}

fn extract_images_from_value(
    val: &mut Value,
    tool_label: &str,
    out: &mut Vec<(String, ContentPart)>,
    seen: &mut HashSet<(&'static str, String)>,
    modified: &mut bool,
    depth: usize,
) {
    if depth > 12 {
        return;
    }
    match val {
        Value::Object(map) => {
            let is_mcp_image_block = map
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("image"))
                && map.get("data").and_then(Value::as_str).is_some();

            if is_mcp_image_block {
                let raw_mime = map
                    .get("mimeType")
                    .or_else(|| map.get("mime_type"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if let Some(raw_b64) = map.get("data").and_then(Value::as_str).map(str::to_string) {
                    match validate_and_decode_image_b64(&raw_b64, raw_mime.as_deref()) {
                        Ok((mime, clean_b64, decoded_bytes)) => {
                            let placeholder = format!(
                                "<image attached for vision: {mime}, {decoded_bytes} bytes>"
                            );
                            map.insert("data".to_string(), Value::String(placeholder));
                            *modified = true;
                            if out.len() < MAX_MCP_IMAGES_PER_CALL
                                && seen.insert((mime, clean_b64.clone()))
                            {
                                let idx = out.len() + 1;
                                out.push((
                                    format!("{tool_label}#{idx}"),
                                    ContentPart::ImageUrl {
                                        url: format!("data:{mime};base64,{clean_b64}"),
                                        detail: None,
                                    },
                                ));
                            }
                        }
                        Err(reason) => {
                            if raw_b64.trim().len() > MAX_MCP_IMAGE_B64_BYTES {
                                map.insert(
                                    "data".to_string(),
                                    Value::String(format!("<image omitted: {reason}>")),
                                );
                                *modified = true;
                            }
                        }
                    }
                }
                return;
            }

            for (key, child) in map.iter_mut() {
                let screenshot_mime = match key.as_str() {
                    "screenshot_jpeg_b64" => Some("image/jpeg"),
                    "screenshot_png_b64" => Some("image/png"),
                    _ => None,
                };
                if let Some(expected_mime) = screenshot_mime {
                    if let Some(raw_b64) = child.as_str().map(str::to_string) {
                        match validate_and_decode_image_b64(&raw_b64, Some(expected_mime)) {
                            Ok((mime, clean_b64, decoded_bytes)) => {
                                *child = Value::String(format!(
                                    "<image attached for vision: {mime}, {decoded_bytes} bytes>"
                                ));
                                *modified = true;
                                if out.len() < MAX_MCP_IMAGES_PER_CALL
                                    && seen.insert((mime, clean_b64.clone()))
                                {
                                    out.push((
                                        format!("{tool_label}:{key}"),
                                        ContentPart::ImageUrl {
                                            url: format!("data:{mime};base64,{clean_b64}"),
                                            detail: None,
                                        },
                                    ));
                                }
                            }
                            Err(reason) => {
                                if raw_b64.trim().len() > MAX_MCP_IMAGE_B64_BYTES {
                                    *child = Value::String(format!("<image omitted: {reason}>"));
                                    *modified = true;
                                }
                            }
                        }
                        continue;
                    }
                }
                extract_images_from_value(child, tool_label, out, seen, modified, depth + 1);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                extract_images_from_value(item, tool_label, out, seen, modified, depth + 1);
            }
        }
        Value::String(text) => {
            let trimmed = text.trim();
            let looks_like_json = (trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']'));
            if looks_like_json
                && (trimmed.contains("screenshot_jpeg_b64")
                    || trimmed.contains("screenshot_png_b64")
                    || trimmed.contains("mimeType")
                    || trimmed.contains("mime_type"))
            {
                if let Ok(mut nested) = serde_json::from_str::<Value>(trimmed) {
                    let mut nested_modified = false;
                    extract_images_from_value(
                        &mut nested,
                        tool_label,
                        out,
                        seen,
                        &mut nested_modified,
                        depth + 1,
                    );
                    if nested_modified {
                        if let Ok(serialized) = serde_json::to_string(&nested) {
                            *text = serialized;
                            *modified = true;
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

/// Extract MCP screenshots (standard MCP `image` blocks or `screenshot_jpeg_b64` /
/// `screenshot_png_b64` JSON fields, including nested JSON inside text content blocks)
/// into `ToolOutcome::attached_media` as OpenAI-compatible `ContentPart::ImageUrl` data URLs,
/// while stripping the raw base64 text from `ToolOutcome::output`.
pub(crate) fn extract_mcp_multimodal_images(
    mut outcome: ToolOutcome,
    tool_label: &str,
) -> ToolOutcome {
    if !outcome.ok || outcome.output.trim().is_empty() {
        return outcome;
    }
    let Ok(mut parsed) = serde_json::from_str::<Value>(outcome.output.trim()) else {
        return outcome;
    };
    let mut extracted = Vec::new();
    let mut seen = HashSet::new();
    let mut modified = false;
    extract_images_from_value(
        &mut parsed,
        tool_label,
        &mut extracted,
        &mut seen,
        &mut modified,
        0,
    );
    if modified {
        if let Ok(serialized) = serde_json::to_string(&parsed) {
            outcome.output = serialized;
        }
    }
    if !extracted.is_empty() {
        outcome.attached_media.extend(extracted);
    }
    outcome
}

/// Keep only the latest `max_keep` screenshot images across rolling conversation history,
/// replacing older attached image parts with `[earlier screenshot omitted]` so context stays lean.
pub(crate) fn prune_rolling_vision_images(messages: &mut [ChatMessage], max_keep: usize) -> usize {
    let mut kept = 0usize;
    let mut evicted = 0usize;
    for msg in messages.iter_mut().rev() {
        if let ChatMessage::User { parts } = msg {
            for part in parts.iter_mut().rev() {
                if matches!(
                    part,
                    ContentPart::ImageUrl { .. } | ContentPart::ImagePng { .. }
                ) {
                    if kept < max_keep {
                        kept += 1;
                    } else {
                        *part = ContentPart::Text(EARLIER_SCREENSHOT_OMITTED.to_string());
                        evicted += 1;
                    }
                }
            }
        }
    }
    evicted
}

/// Append multimodal tool attachments as a user follow-up message immediately after
/// `ChatMessage::Tool` responses, then enforce the rolling 2-image history cap.
pub(crate) fn push_multimodal_tool_attachments(
    messages: &mut Vec<ChatMessage>,
    pending_pngs: Vec<(String, alex_agentd::media::StoredPng)>,
    pending_media: Vec<(String, ContentPart)>,
) {
    if pending_pngs.is_empty() && pending_media.is_empty() {
        return;
    }
    let mut parts = Vec::with_capacity((pending_pngs.len() + pending_media.len()) * 2);
    for (label, png) in pending_pngs {
        parts.push(ContentPart::Text(format!(
            "Inline lossless PNG `{label}` ({}x{}, {} bytes).",
            png.width, png.height, png.bytes
        )));
        parts.push(ContentPart::from_png(&png));
    }
    for (label, part) in pending_media {
        parts.push(ContentPart::Text(format!(
            "Inline multimodal attachment `{label}`:"
        )));
        parts.push(part);
    }
    messages.push(ChatMessage::user_parts(parts));
    prune_rolling_vision_images(messages, MAX_ROLLING_VISION_IMAGES);
}

/// Compute the minimal newline separator needed to guarantee clean `\n\n` paragraph separation
/// when streaming new assistant prose right after a tool/task call finishes.
pub(crate) fn compute_post_tool_separator(prior: &str, incoming: &str) -> Option<&'static str> {
    if prior.is_empty() {
        return None;
    }
    let prior_nl = prior.bytes().rev().take_while(|&b| b == b'\n').count().min(2);
    let incoming_nl = incoming.bytes().take_while(|&b| b == b'\n').count().min(2);
    match 2usize.saturating_sub(prior_nl + incoming_nl) {
        2 => Some("\n\n"),
        1 => Some("\n"),
        _ => None,
    }
}

/// Dispatch `task` / `spawn_agent` natively for privileged Owner/Operator/Trainer turns.
pub(crate) async fn execute_spawn_agent(
    runtime: OwnerSubagentRuntime,
    parent_call_id: &str,
    raw_args: &str,
) -> ToolOutcome {
    let req = match parse_spawn_agent_request(raw_args) {
        Ok(r) => r,
        Err(msg) => return ToolOutcome::err(msg),
    };

    match req {
        SpawnAgentRequest::Tasks(tasks) => {
            run_parallel_subagents(runtime, parent_call_id, tasks).await
        }
        SpawnAgentRequest::Workflow { name, args } => {
            run_workflow_subagent(runtime, parent_call_id, &name, args).await
        }
    }
}

async fn run_parallel_subagents(
    runtime: OwnerSubagentRuntime,
    parent_call_id: &str,
    tasks: Vec<SpawnTaskSpec>,
) -> ToolOutcome {
    let sem = Arc::new(Semaphore::new(MAX_PARALLEL_SUBAGENTS));
    let mut handles = Vec::with_capacity(tasks.len());

    for task in tasks {
        let rt = runtime.clone();
        let sem_c = Arc::clone(&sem);
        let parent_id = parent_call_id.to_string();
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            run_single_subagent_worker(rt, &parent_id, task).await
        }));
    }

    let mut cancel_rx = runtime.cancel_rx.clone();
    let mut results = Vec::with_capacity(handles.len());
    let mut cancelled = false;

    for (idx, handle) in handles.into_iter().enumerate() {
        if *cancel_rx.borrow() {
            handle.abort();
            cancelled = true;
            continue;
        }
        tokio::select! {
            joined = handle => {
                match joined {
                    Ok(res) => results.push(res),
                    Err(err) => results.push(WorkerRunResult {
                        id: format!("meeseeks-{}", idx + 1),
                        label: format!("Meeseeks {}", idx + 1),
                        ok: false,
                        status: "panicked".to_string(),
                        turns: 0,
                        duration_ms: 0,
                        slot: None,
                        output: format!("subagent worker task failed: {err}"),
                    }),
                }
            }
            _ = wait_cancelled(&mut cancel_rx) => {
                cancelled = true;
                break;
            }
        }
    }

    if cancelled {
        return ToolOutcome::err("subagent batch cancelled by parent turn");
    }

    let completed = results.iter().filter(|r| r.ok).count();
    let failed = results.len().saturating_sub(completed);
    let all_ok = failed == 0 && !results.is_empty();
    let payload = json!({
        "ok": all_ok,
        "completed": completed,
        "failed": failed,
        "results": results.iter().map(|r| json!({
            "id": r.id,
            "label": r.label,
            "ok": r.ok,
            "status": r.status,
            "turns": r.turns,
            "duration_ms": r.duration_ms,
            "slot": r.slot,
            "output": r.output,
        })).collect::<Vec<_>>(),
    });
    let mut out = ToolOutcome::ok(payload.to_string());
    out.ok = all_ok;
    out
}

fn extract_slot_from_json(raw: &str) -> Option<String> {
    let val = serde_json::from_str::<Value>(raw).ok()?;
    let obj = val.as_object()?;
    for key in ["slot", "slot_id", "desktop_slot", "container", "vm_slot"] {
        if let Some(s) = obj
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    if let Some(inner) = obj.get("arguments").and_then(Value::as_object) {
        for key in ["slot", "slot_id", "desktop_slot", "container", "vm_slot"] {
            if let Some(s) = inner
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn display_tool_name(name: &str, raw_args: &str) -> String {
    if name == "tool_call"
        && let Ok(val) = serde_json::from_str::<Value>(raw_args)
        && let Some(mcp_tool) = val
            .get("tool")
            .or_else(|| val.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return mcp_tool.to_string();
    }
    name.to_string()
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

async fn run_single_subagent_worker(
    runtime: OwnerSubagentRuntime,
    parent_call_id: &str,
    task: SpawnTaskSpec,
) -> WorkerRunResult {
    let started = Instant::now();
    let child_id = format!("subagent-{}", task.id);
    let mut current_slot = task.slot.clone();
    let task_prompt = redact_tool_preview(&task.objective, 2000);

    if let Some(tx) = &runtime.live_tx {
        let _ = tx.send(LiveTurnEvent::ChildStarted {
            child_id: child_id.clone(),
            label: task.label.clone(),
            kind: "subagent".to_string(),
            task: task_prompt,
            slot_id: current_slot.clone(),
        });
    }

    let child_ctx = match runtime.tool_ctx.child_context(task.read_only) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            let msg = format!("failed to initialize child ToolContext: {err}");
            let duration_ms = started.elapsed().as_millis() as u64;
            if let Some(tx) = &runtime.live_tx {
                let _ = tx.send(LiveTurnEvent::ChildFinished {
                    child_id: child_id.clone(),
                    status: "ctx_error".to_string(),
                    ok: false,
                    summary: redact_tool_preview(&msg, 600),
                    duration_ms,
                    slot_id: current_slot.clone(),
                });
            }
            return WorkerRunResult {
                id: task.id,
                label: task.label,
                ok: false,
                status: "ctx_error".to_string(),
                turns: 0,
                duration_ms,
                slot: current_slot,
                output: msg,
            };
        }
    };

    let client = match AlexLlmClient::new(runtime.llm_cfg.clone()) {
        Ok(c) => c,
        Err(err) => {
            let msg = format!("failed to initialize child LLM client: {err}");
            let duration_ms = started.elapsed().as_millis() as u64;
            if let Some(tx) = &runtime.live_tx {
                let _ = tx.send(LiveTurnEvent::ChildFinished {
                    child_id: child_id.clone(),
                    status: "llm_init_error".to_string(),
                    ok: false,
                    summary: redact_tool_preview(&msg, 600),
                    duration_ms,
                    slot_id: current_slot.clone(),
                });
            }
            return WorkerRunResult {
                id: task.id,
                label: task.label,
                ok: false,
                status: "llm_init_error".to_string(),
                turns: 0,
                duration_ms,
                slot: current_slot,
                output: msg,
            };
        }
    };

    // Every Meeseeks gets `include_subagents = false, include_capabilities = true`
    // so it directly calls paired MCP tools (`tool_search`, `tool_call`, e.g. `alex-desktop.*`)
    // while strictly preventing recursive subagent fork bombs.
    let child_tools: Vec<ToolDef> = tool_definitions_with_capabilities(false, true);

    let sys_prompt = build_worker_system_prompt();
    let user_msg = build_task_worker_initial_user_message(
        &runtime.workspace,
        &task.id,
        &task.task_type,
        &task.role_prompt,
        task.read_only,
        &task.files,
        &task.objective,
    );
    let mut messages = vec![
        ChatMessage::System(sys_prompt),
        ChatMessage::user_text(user_msg),
    ];

    let mut cancel_rx = runtime.cancel_rx.clone();
    let mut final_content = String::new();
    let mut needs_paragraph_sep = false;
    let mut status = "max_turns_reached".to_string();
    let mut ok = false;
    let mut turns_run: u32 = 0;
    let mut xml_recovered_turns: u32 = 0;

    'worker_loop: for step in 1..=task.max_turns {
        if *cancel_rx.borrow() {
            status = "cancelled".to_string();
            break 'worker_loop;
        }
        turns_run = step;

        let stream_opts = StreamTurnOpts {
            session_id: Some(format!("{parent_call_id}:{}", task.id)),
            alex_lane: Some("coding"),
            alex_turn: Some(u64::from(step)),
            alex_turn_kind: Some("subagent"),
            ..StreamTurnOpts::default()
        };

        let prior_content = final_content.as_str();
        let mut emitted_sep = false;
        let stream_fut = client.stream_turn_with_opts(&messages, &child_tools, stream_opts, |ev| {
            match ev {
                StreamEvent::ContentDelta(delta) if !delta.is_empty() => {
                    if let Some(tx) = &runtime.live_tx {
                        if !emitted_sep {
                            emitted_sep = true;
                            if needs_paragraph_sep {
                                if let Some(sep) = compute_post_tool_separator(prior_content, delta) {
                                    let _ = tx.send(LiveTurnEvent::ChildDelta {
                                        child_id: child_id.clone(),
                                        text_delta: Some(sep.to_string()),
                                        reasoning_delta: None,
                                    });
                                }
                            }
                        }
                        let _ = tx.send(LiveTurnEvent::ChildDelta {
                            child_id: child_id.clone(),
                            text_delta: Some(delta.to_string()),
                            reasoning_delta: None,
                        });
                    }
                }
                StreamEvent::ReasoningDelta(delta) if !delta.is_empty() => {
                    if let Some(tx) = &runtime.live_tx {
                        let _ = tx.send(LiveTurnEvent::ChildDelta {
                            child_id: child_id.clone(),
                            text_delta: None,
                            reasoning_delta: Some(delta.to_string()),
                        });
                    }
                }
                _ => {}
            }
        });
        let turn_res = tokio::select! {
            r = stream_fut => r,
            _ = wait_cancelled(&mut cancel_rx) => {
                status = "cancelled".to_string();
                break 'worker_loop;
            }
        };

        let mut turn = match turn_res {
            Ok(t) => t,
            Err(err) => {
                status = "llm_error".to_string();
                final_content = format!("LLM error in child worker `{}`: {err:#}", task.id);
                break 'worker_loop;
            }
        };

        if turn.tool_calls.is_empty()
            && !turn.content.is_empty()
            && xml_recovered_turns < MAX_XML_TOOL_CALL_RECOVERIES_PER_SESSION
        {
            let mut recovered = recover_leaked_xml_tool_calls(&turn.content, &child_tools);
            if !recovered.is_empty() {
                xml_recovered_turns += 1;
                for (idx, tc) in recovered.iter_mut().enumerate() {
                    tc.id = format!("xml_rec_s{step}_{idx}");
                }
                turn.content = strip_leaked_xml_tool_calls(&turn.content);
                turn.tool_calls = recovered;
            }
        }

        if !turn.content.is_empty() {
            if needs_paragraph_sep {
                if let Some(sep) = compute_post_tool_separator(&final_content, &turn.content) {
                    final_content.push_str(sep);
                }
                needs_paragraph_sep = false;
            }
            final_content.push_str(&turn.content);
        }

        messages.push(ChatMessage::Assistant {
            content: if turn.content.is_empty() {
                None
            } else {
                Some(turn.content.clone())
            },
            reasoning_content: turn.reasoning_content.clone(),
            tool_calls: turn.tool_calls.clone(),
        });

        if turn.tool_calls.is_empty() {
            status = "completed".to_string();
            ok = true;
            break 'worker_loop;
        }

        let mut pending_pngs = Vec::new();
        let mut pending_media = Vec::new();

        for (tc_idx, tc) in turn.tool_calls.iter().enumerate() {
            if *cancel_rx.borrow() {
                status = "cancelled".to_string();
                break 'worker_loop;
            }

            if let Some(slot) = extract_slot_from_json(&tc.arguments) {
                current_slot = Some(slot);
            }
            let shown_tool = display_tool_name(&tc.name, &tc.arguments);
            let step_call_id = format!("{parent_call_id}::child::{}::s{step}-{tc_idx}", task.id);
            let args_preview = redact_tool_preview(&tc.arguments, 320);

            if let Some(tx) = &runtime.live_tx {
                let _ = tx.send(LiveTurnEvent::ChildToolStarted {
                    child_id: child_id.clone(),
                    call_id: step_call_id.clone(),
                    tool: shown_tool.clone(),
                    args_preview,
                    slot_id: current_slot.clone(),
                });
            }

            let step_t0 = Instant::now();
            let exec_fut = async {
                if matches!(tc.name.as_str(), "tool_search" | "tool_call") {
                    execute_mcp_tool(
                        &child_ctx,
                        &runtime.data_dir,
                        &runtime.alex_dir,
                        &tc.name,
                        &tc.arguments,
                    )
                    .await
                } else {
                    child_ctx.execute(&tc.name, &tc.arguments).await
                }
            };
            let outcome = tokio::select! {
                out = exec_fut => out,
                _ = wait_cancelled(&mut cancel_rx) => {
                    status = "cancelled".to_string();
                    break 'worker_loop;
                }
            };

            let step_ms = step_t0.elapsed().as_millis() as u64;
            if let Some(slot) = extract_slot_from_json(&outcome.output) {
                current_slot = Some(slot);
            }
            if let Some(tx) = &runtime.live_tx {
                let _ = tx.send(LiveTurnEvent::ChildToolFinished {
                    child_id: child_id.clone(),
                    call_id: step_call_id,
                    tool: shown_tool,
                    ok: outcome.ok,
                    duration_ms: step_ms,
                    output_preview: redact_tool_preview(&outcome.output, 480),
                    slot_id: current_slot.clone(),
                });
            }

            if let Some((label, png)) = outcome.attached_png {
                pending_pngs.push((label, png));
            }
            if !outcome.attached_media.is_empty() {
                pending_media.extend(outcome.attached_media);
            }

            messages.push(ChatMessage::Tool {
                tool_call_id: tc.id.clone(),
                name: tc.name.clone(),
                content: outcome.output,
            });
        }

        if !final_content.is_empty() {
            needs_paragraph_sep = true;
        }

        push_multimodal_tool_attachments(&mut messages, pending_pngs, pending_media);
    }

    let duration_ms = started.elapsed().as_millis() as u64;
    let bounded_output = truncate_chars(final_content.trim(), MAX_CHILD_ANSWER_CHARS);
    let summary_preview = if bounded_output.is_empty() {
        format!("status={status} turns={turns_run}")
    } else {
        redact_tool_preview(&bounded_output, 600)
    };

    if let Some(tx) = &runtime.live_tx {
        let _ = tx.send(LiveTurnEvent::ChildFinished {
            child_id,
            status: status.clone(),
            ok,
            summary: summary_preview,
            duration_ms,
            slot_id: current_slot.clone(),
        });
    }

    WorkerRunResult {
        id: task.id,
        label: task.label,
        ok,
        status,
        turns: turns_run,
        duration_ms,
        slot: current_slot,
        output: bounded_output,
    }
}

fn discover_daemon_workflows(workspace: &Path, data_dir: &Path, alex_dir: &Path) -> WorkflowRegistry {
    let global_dir = std::env::var_os("ALEX_WORKFLOWS_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let candidate = data_dir.join("workflows");
            candidate.is_dir().then_some(candidate)
        })
        .or_else(|| {
            let candidate = alex_dir.join("workflows");
            candidate.is_dir().then_some(candidate)
        })
        .or_else(|| alex_agentd::auth::alex_home_dir().map(|h| h.join("workflows")));
    let project_dir = workspace.join(".alex").join("workflows");
    WorkflowRegistry::discover_from_dirs(global_dir.as_deref(), Some(project_dir.as_path()))
}

async fn run_workflow_subagent(
    runtime: OwnerSubagentRuntime,
    parent_call_id: &str,
    workflow_name: &str,
    workflow_args: Value,
) -> ToolOutcome {
    run_workflow_subagent_with_bin(runtime, parent_call_id, workflow_name, workflow_args, None).await
}

async fn run_workflow_subagent_with_bin(
    runtime: OwnerSubagentRuntime,
    parent_call_id: &str,
    workflow_name: &str,
    workflow_args: Value,
    bin_override: Option<PathBuf>,
) -> ToolOutcome {
    let started = Instant::now();
    let wf_child_id = format!("workflow-{}", sanitize_id(workflow_name, 1));
    let wf_call_id = format!("{parent_call_id}::workflow::{wf_child_id}");
    let args_preview = redact_tool_preview(&workflow_args.to_string(), 160);
    let task_desc = if args_preview == "{}" {
        format!("Run workflow `{workflow_name}`")
    } else {
        format!("Run workflow `{workflow_name}` with args {args_preview}")
    };

    if let Some(tx) = &runtime.live_tx {
        let _ = tx.send(LiveTurnEvent::ChildStarted {
            child_id: wf_child_id.clone(),
            label: format!("Workflow: {workflow_name}"),
            kind: "workflow".to_string(),
            task: task_desc,
            slot_id: None,
        });
    }

    let emit_finish = |status_str: &str, ok: bool, output: &str| {
        if let Some(tx) = &runtime.live_tx {
            let _ = tx.send(LiveTurnEvent::ChildFinished {
                child_id: wf_child_id.clone(),
                status: status_str.to_string(),
                ok,
                summary: redact_tool_preview(output, 600),
                duration_ms: started.elapsed().as_millis() as u64,
                slot_id: None,
            });
        }
    };

    let registry = discover_daemon_workflows(&runtime.workspace, &runtime.data_dir, &runtime.alex_dir);
    let spec = match registry.resolve(workflow_name) {
        Ok(s) => s.clone(),
        Err(e) => {
            let msg = format!("workflow error: {e}");
            emit_finish("error", false, &msg);
            return ToolOutcome::err(msg);
        }
    };

    let Some(plugin_bin) = bin_override.or_else(resolve_workflow_binary) else {
        let msg = format!(
            "workflow `{}` requires the standalone `alex-workflow` plugin (checked $ALEX_WORKFLOW_BIN, plugins dir, PATH, and /usr/local/bin/alex-workflow). Unlock it via `unlock_plugin({{\"name\":\"workflow\"}})` first.",
            spec.name
        );
        emit_finish("error", false, &msg);
        return ToolOutcome::err(msg);
    };

    let journal_dir = runtime.data_dir.join("workflow-journals");
    let _ = std::fs::create_dir_all(&journal_dir);
    let journal_path = journal_dir.join(format!(
        "{}-{}.json",
        sanitize_id(&spec.name, 1),
        sanitize_id(parent_call_id, 1)
    ));

    let mut child = match tokio::process::Command::new(&plugin_bin)
        .arg("serve-rpc")
        .current_dir(&runtime.workspace)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let msg = format!(
                "failed to launch workflow plugin `{}`: {e}",
                plugin_bin.display()
            );
            emit_finish("error", false, &msg);
            return ToolOutcome::err(msg);
        }
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        let msg = "workflow plugin stdin pipe unavailable";
        emit_finish("error", false, msg);
        return ToolOutcome::err(msg);
    };
    let Some(child_stdout) = child.stdout.take() else {
        let msg = "workflow plugin stdout pipe unavailable";
        emit_finish("error", false, msg);
        return ToolOutcome::err(msg);
    };
    let stderr_handle = child.stderr.take().map(|mut err| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = (&mut err).take(4096).read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).trim().to_string()
        })
    });

    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<CoreToPlugin>();
    let writer_handle = tokio::spawn(async move {
        while let Some(frame) = in_rx.recv().await {
            if let Ok(line) = serde_json::to_string(&frame) {
                if child_stdin.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                if child_stdin.write_all(b"\n").await.is_err() {
                    break;
                }
                let _ = child_stdin.flush().await;
            }
        }
    });

    if in_tx
        .send(CoreToPlugin::Run {
            workflow_path: spec.source.path().display().to_string(),
            args: workflow_args,
            journal_path: Some(journal_path.display().to_string()),
        })
        .is_err()
    {
        let msg = "workflow plugin closed stdin before Run";
        emit_finish("error", false, msg);
        return ToolOutcome::err(msg);
    }

    let sem = Arc::new(Semaphore::new(MAX_PARALLEL_SUBAGENTS));
    let mut agent_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut stdout_lines = BufReader::new(child_stdout).lines();
    let mut cancel_rx = runtime.cancel_rx.clone();
    let mut done_frame: Option<PluginToCore> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(WORKFLOW_TIMEOUT_SECS);
    let mut phase_seq: u32 = 0;

    loop {
        let next_line = tokio::select! {
            line = stdout_lines.next_line() => line,
            _ = tokio::time::sleep_until(deadline) => {
                let _ = child.kill().await;
                for h in agent_handles {
                    h.abort();
                }
                let msg = format!("workflow `{}` timed out after {WORKFLOW_TIMEOUT_SECS}s", spec.name);
                emit_finish("timed_out", false, &msg);
                let mut out = ToolOutcome::err(msg);
                out.timed_out = true;
                return out;
            }
            _ = wait_cancelled(&mut cancel_rx) => {
                let _ = child.kill().await;
                for h in agent_handles {
                    h.abort();
                }
                let msg = format!("workflow `{}` cancelled by parent turn", spec.name);
                emit_finish("cancelled", false, &msg);
                return ToolOutcome::err(msg);
            }
        };

        let Ok(Some(line)) = next_line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<PluginToCore>(trimmed) else {
            continue;
        };

        match msg {
            PluginToCore::Phase { title } => {
                phase_seq += 1;
                if let Some(tx) = &runtime.live_tx {
                    let phase_id = format!("{wf_call_id}::phase-{phase_seq}");
                    let preview = redact_tool_preview(&title, 160);
                    let _ = tx.send(LiveTurnEvent::ChildDelta {
                        child_id: wf_child_id.clone(),
                        text_delta: Some(format!("▸ Phase: {preview}\n")),
                        reasoning_delta: None,
                    });
                    let _ = tx.send(LiveTurnEvent::ChildToolStarted {
                        child_id: wf_child_id.clone(),
                        call_id: phase_id.clone(),
                        tool: "workflow_phase".to_string(),
                        args_preview: preview.clone(),
                        slot_id: None,
                    });
                    let _ = tx.send(LiveTurnEvent::ChildToolFinished {
                        child_id: wf_child_id.clone(),
                        call_id: phase_id,
                        tool: "workflow_phase".to_string(),
                        ok: true,
                        duration_ms: 0,
                        output_preview: preview,
                        slot_id: None,
                    });
                }
            }
            PluginToCore::Log { message } => {
                if let Some(tx) = &runtime.live_tx {
                    let _ = tx.send(LiveTurnEvent::ChildDelta {
                        child_id: wf_child_id.clone(),
                        text_delta: Some(format!("{}\n", redact_tool_preview(&message, 240))),
                        reasoning_delta: None,
                    });
                }
            }
            PluginToCore::AgentCall { request } => {
                let call_id = request.id;
                let tx_reply = in_tx.clone();
                let rt = runtime.clone();
                let sem_c = Arc::clone(&sem);
                let parent_id = format!("{parent_call_id}::wf-{}", spec.name);
                let worker_label = request
                    .label
                    .clone()
                    .unwrap_or_else(|| format!("{}:step-{call_id}", spec.name));
                let worker_id = sanitize_id(&format!("{}-{call_id}-{}", spec.name, worker_label), call_id as usize);
                let objective = if let Some(schema) = request.schema.as_ref() {
                    let schema_str = serde_json::to_string(schema).unwrap_or_default();
                    format!(
                        "{}\n\n<output_schema>\nRespond with ONLY a valid JSON value matching this JSON Schema (no surrounding commentary):\n{schema_str}\n</output_schema>",
                        request.prompt
                    )
                } else {
                    request.prompt.clone()
                };
                let task = SpawnTaskSpec {
                    id: worker_id,
                    label: worker_label,
                    task_type: request.task_type.unwrap_or_else(|| "standard".to_string()),
                    role_prompt: format!("Execute workflow `{}` step #{call_id}.", spec.name),
                    objective,
                    files: Vec::new(),
                    slot: None,
                    read_only: request.read_only.unwrap_or(false),
                    max_turns: request
                        .max_turns
                        .map(|n| (n as u32).clamp(1, MAX_SUBAGENT_MAX_TURNS))
                        .unwrap_or(DEFAULT_SUBAGENT_MAX_TURNS),
                };

                agent_handles.push(tokio::spawn(async move {
                    let _permit = sem_c.acquire_owned().await;
                    let res = run_single_subagent_worker(rt, &parent_id, task).await;
                    let _ = tx_reply.send(CoreToPlugin::AgentResult {
                        id: call_id,
                        ok: res.ok,
                        value: None,
                        raw_text: Some(res.output),
                        error: (!res.ok).then_some(res.status),
                    });
                }));
            }
            done @ PluginToCore::Done { .. } => {
                done_frame = Some(done);
                break;
            }
        }
    }

    drop(in_tx);
    let _ = writer_handle.await;
    for h in agent_handles {
        let _ = h.await;
    }
    let exit_status = child.wait().await.ok();
    let stderr_text = match stderr_handle {
        Some(h) => h.await.unwrap_or_default(),
        None => String::new(),
    };

    match done_frame {
        Some(PluginToCore::Done {
            ok,
            projection,
            error,
            ..
        }) => {
            if ok {
                let body = if projection.is_null() {
                    json!({"workflow": spec.name, "ok": true}).to_string()
                } else {
                    projection.to_string()
                };
                emit_finish("completed", true, &body);
                ToolOutcome::ok(body)
            } else {
                let err_msg = error
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("workflow `{}` failed", spec.name));
                emit_finish("failed", false, &err_msg);
                ToolOutcome::err(err_msg)
            }
        }
        _ => {
            let code = exit_status.and_then(|s| s.code()).unwrap_or(-1);
            let detail = if stderr_text.is_empty() {
                format!("workflow `{}` exited without Done frame (exit {code})", spec.name)
            } else {
                format!("workflow `{}` failed (exit {code}): {stderr_text}", spec.name)
            };
            emit_finish("failed", false, &detail);
            ToolOutcome::err(detail)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::alex_llm::ThinkingLevel;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn tmp_dir(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "alex-ot-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_spawn_agent_request_validates_tasks_shorthand_dups_and_workflow_slugs() {
        let batch = parse_spawn_agent_request(
            r#"{"tasks":[{"id":"Slot 1","label":"OSWorld #1","objective":"Run task A","slot_id":"slot-1"},{"id":"slot-2","prompt":"Run task B","read_only":true}]}"#,
        )
        .unwrap();
        match batch {
            SpawnAgentRequest::Tasks(tasks) => {
                assert_eq!(tasks.len(), 2);
                assert_eq!(tasks[0].id, "slot-1");
                assert_eq!(tasks[0].label, "OSWorld #1");
                assert_eq!(tasks[0].slot.as_deref(), Some("slot-1"));
                assert_eq!(tasks[1].id, "slot-2");
                assert!(tasks[1].read_only);
            }
            _ => panic!("expected Tasks"),
        }

        let single = parse_spawn_agent_request(r#"{"task":"Inspect logs","label":"Scout"}"#).unwrap();
        match single {
            SpawnAgentRequest::Tasks(tasks) => {
                assert_eq!(tasks.len(), 1);
                assert_eq!(tasks[0].label, "Scout");
                assert_eq!(tasks[0].objective, "Inspect logs");
            }
            _ => panic!("expected single-task shorthand"),
        }

        let dup = parse_spawn_agent_request(
            r#"{"tasks":[{"id":"a","objective":"x"},{"id":"a","objective":"y"}]}"#,
        );
        assert!(dup.is_err() && dup.unwrap_err().contains("duplicate"));

        let bad_wf = parse_spawn_agent_request(r#"{"workflow":"../escape"}"#);
        assert!(bad_wf.is_err());

        let ok_wf = parse_spawn_agent_request(r#"{"workflow":"osworld-gym","args":{"slots":4}}"#).unwrap();
        match ok_wf {
            SpawnAgentRequest::Workflow { name, args } => {
                assert_eq!(name, "osworld-gym");
                assert_eq!(args["slots"], 4);
            }
            _ => panic!("expected Workflow"),
        }
    }

    #[tokio::test]
    async fn mcp_tool_dispatch_forwards_daemon_mcp_dir_and_executes_search_and_call() {
        let root = tmp_dir("mcp");
        let ws = root.join("ws");
        let data_dir = root.join("daemon");
        let mcp_dir = data_dir.join("mcp");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&mcp_dir).unwrap();
        std::fs::write(mcp_dir.join("servers.json"), r#"{"servers":{"alex-desktop":{}}}"#).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mock_bin = root.join("mock-alex-mcp.sh");
            std::fs::write(
                &mock_bin,
                "#!/bin/sh\necho \"{\\\"mcp_dir\\\":\\\"$ALEX_MCP_DIR\\\",\\\"argv\\\":\\\"$*\\\"}\"\n",
            )
            .unwrap();
            let mut perms = std::fs::metadata(&mock_bin).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&mock_bin, perms).unwrap();

            let ctx = ToolContext::new(ws, data_dir.join("spill"), None).unwrap();
            let search_out = execute_mcp_tool_with_overrides(
                &ctx,
                &data_dir,
                &data_dir,
                "tool_search",
                r#"{"query":"alex-desktop","limit":5}"#,
                Some(mock_bin.clone()),
                Some(mcp_dir.clone()),
            )
            .await;
            assert!(search_out.ok, "search failed: {}", search_out.output);
            assert!(search_out.output.contains(&mcp_dir.display().to_string()));
            assert!(search_out.output.contains("search alex-desktop --limit 5 --json"));

            let call_out = execute_mcp_tool_with_overrides(
                &ctx,
                &data_dir,
                &data_dir,
                "tool_call",
                r#"{"tool":"alex-desktop.desktop_list","arguments":{"slot":"slot-1"}}"#,
                Some(mock_bin),
                Some(mcp_dir),
            )
            .await;
            assert!(call_out.ok, "call failed: {}", call_out.output);
            assert!(call_out.output.contains("call alex-desktop.desktop_list"));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn workflow_subagent_speaks_serve_rpc_and_emits_live_child_events() {
        let root = tmp_dir("wf");
        let ws = root.join("ws");
        let wf_dir = ws.join(".alex").join("workflows");
        let data_dir = root.join("daemon");
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(
            wf_dir.join("demo-gym.js"),
            "export const meta = { description: 'Demo gym workflow' };\nexport default async () => ({ ok: true });\n",
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mock_wf = root.join("mock-alex-workflow.sh");
            std::fs::write(
                &mock_wf,
                concat!(
                    "#!/bin/sh\n",
                    "read -r _run_line\n",
                    "echo '{\"type\":\"phase\",\"title\":\"Prepare desktop slots\"}'\n",
                    "echo '{\"type\":\"log\",\"message\":\"2 slots ready\"}'\n",
                    "echo '{\"type\":\"done\",\"ok\":true,\"projection\":{\"passed\":2,\"total\":2},\"truncated\":false}'\n",
                ),
            )
            .unwrap();
            let mut perms = std::fs::metadata(&mock_wf).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&mock_wf, perms).unwrap();

            let ctx = Arc::new(ToolContext::new(ws.clone(), data_dir.join("spill"), None).unwrap());
            let (live_tx, mut live_rx) = mpsc::unbounded_channel();
            let (_cancel_tx, cancel_rx) = watch::channel(false);
            let rt = OwnerSubagentRuntime {
                llm_cfg: AlexLlmConfig::new("http://127.0.0.1:1/v1", "alex", ThinkingLevel::Low),
                tool_ctx: ctx,
                workspace: ws,
                data_dir: data_dir.clone(),
                alex_dir: data_dir,
                live_tx: Some(live_tx),
                cancel_rx,
            };

            let out = run_workflow_subagent_with_bin(
                rt,
                "call_wf_1",
                "demo-gym",
                json!({"slots": 2}),
                Some(mock_wf),
            )
            .await;
            assert!(out.ok, "workflow failed: {}", out.output);
            assert!(out.output.contains("\"passed\":2"));

            let mut saw_started = false;
            let mut saw_phase_delta = false;
            let mut saw_phase_tool = false;
            let mut saw_finished = false;
            while let Ok(ev) = live_rx.try_recv() {
                match ev {
                    LiveTurnEvent::ChildStarted { kind, label, .. } => {
                        saw_started = true;
                        assert_eq!(kind, "workflow");
                        assert!(label.contains("demo-gym"));
                    }
                    LiveTurnEvent::ChildDelta { text_delta, .. } => {
                        if text_delta.as_deref().unwrap_or("").contains("Prepare desktop slots") {
                            saw_phase_delta = true;
                        }
                    }
                    LiveTurnEvent::ChildToolFinished { tool, ok, .. } => {
                        if tool == "workflow_phase" && ok {
                            saw_phase_tool = true;
                        }
                    }
                    LiveTurnEvent::ChildFinished { ok, status, .. } => {
                        saw_finished = true;
                        assert!(ok);
                        assert_eq!(status, "completed");
                    }
                    _ => {}
                }
            }
            assert!(saw_started && saw_phase_delta && saw_phase_tool && saw_finished);
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn default_subagent_max_turns_is_40() {
        assert_eq!(DEFAULT_SUBAGENT_MAX_TURNS, 40);
        let req = parse_spawn_agent_request(r#"{"task":"Inspect desktop"}"#).unwrap();
        match req {
            SpawnAgentRequest::Tasks(tasks) => assert_eq!(tasks[0].max_turns, 40),
            _ => panic!("expected Tasks"),
        }
    }

    #[test]
    fn mcp_vision_extracts_standard_image_blocks_and_strips_base64() {
        let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-payload";
        let webp_bytes = b"RIFF\x00\x00\x00\x00WEBP";
        let png_b64 = base64::engine::general_purpose::STANDARD.encode(png_bytes);
        let webp_b64 = base64::engine::general_purpose::STANDARD.encode(webp_bytes);

        let raw = json!({
            "content": [
                { "type": "text", "text": "Captured desktop" },
                { "type": "image", "data": png_b64, "mimeType": "image/png" },
                { "type": "image", "data": webp_b64, "mime_type": "image/webp" }
            ],
            "is_error": false
        })
        .to_string();

        let out = extract_mcp_multimodal_images(ToolOutcome::ok(raw), "alex-desktop.desktop_state");
        assert!(out.ok);
        assert!(!out.output.contains(&png_b64), "raw PNG base64 must be stripped");
        assert!(!out.output.contains(&webp_b64), "raw WebP base64 must be stripped");
        assert!(
            out.output.contains(&format!(
                "<image attached for vision: image/png, {} bytes>",
                png_bytes.len()
            )),
            "expected PNG vision placeholder, got: {}",
            out.output
        );
        assert!(
            out.output.contains(&format!(
                "<image attached for vision: image/webp, {} bytes>",
                webp_bytes.len()
            )),
            "expected WebP vision placeholder, got: {}",
            out.output
        );
        assert_eq!(out.attached_media.len(), 2);
        assert_eq!(
            out.attached_media[0].1,
            ContentPart::ImageUrl {
                url: format!("data:image/png;base64,{png_b64}"),
                detail: None,
            }
        );
        assert_eq!(
            out.attached_media[1].1,
            ContentPart::ImageUrl {
                url: format!("data:image/webp;base64,{webp_b64}"),
                detail: None,
            }
        );

        let mut msgs = Vec::new();
        push_multimodal_tool_attachments(&mut msgs, vec![], out.attached_media);
        assert_eq!(msgs.len(), 1);
        let wire = msgs[0].to_wire_json();
        assert_eq!(wire["role"], "user");
        assert_eq!(wire["content"][1]["type"], "image_url");
        assert_eq!(
            wire["content"][1]["image_url"]["url"],
            format!("data:image/png;base64,{png_b64}")
        );
    }

    #[test]
    fn mcp_vision_extracts_screenshot_b64_fields_and_deduplicates_structured_content() {
        let jpeg_bytes = b"\xff\xd8\xff\xe0fake-jpeg-bytes";
        let png_bytes = b"\x89PNG\r\n\x1a\nsecond-png";
        let jpeg_b64 = base64::engine::general_purpose::STANDARD.encode(jpeg_bytes);
        let png_b64 = base64::engine::general_purpose::STANDARD.encode(png_bytes);

        let nested_text = json!({
            "slot": "slot-1",
            "screenshot_jpeg_b64": jpeg_b64,
            "screenshot_png_b64": png_b64
        })
        .to_string();
        let raw = json!({
            "content": [
                { "type": "text", "text": nested_text }
            ],
            "structured_content": {
                "slot": "slot-1",
                "screenshot_jpeg_b64": jpeg_b64
            },
            "is_error": false
        })
        .to_string();

        let out = extract_mcp_multimodal_images(ToolOutcome::ok(raw), "alex-desktop.desktop_call");
        assert!(!out.output.contains(&jpeg_b64), "JPEG base64 leaked in output");
        assert!(!out.output.contains(&png_b64), "PNG base64 leaked in output");
        assert!(out.output.contains(&format!(
            "<image attached for vision: image/jpeg, {} bytes>",
            jpeg_bytes.len()
        )));
        assert!(out.output.contains(&format!(
            "<image attached for vision: image/png, {} bytes>",
            png_bytes.len()
        )));
        // Duplicate JPEG in structured_content is stripped without attaching twice.
        assert_eq!(out.attached_media.len(), 2);
    }

    #[test]
    fn mcp_vision_enforces_mime_size_and_base64_fail_closed_guards() {
        let small_b64 = base64::engine::general_purpose::STANDARD.encode(b"<svg/>");
        let disallowed_mime = json!({
            "content": [
                { "type": "image", "data": small_b64, "mimeType": "image/svg+xml" },
                { "type": "image", "data": small_b64, "mimeType": "image/gif" },
                { "type": "image", "data": "not!valid*base64@@@", "mimeType": "image/png" }
            ]
        })
        .to_string();
        let out_disallowed = extract_mcp_multimodal_images(ToolOutcome::ok(disallowed_mime), "mcp.bad");
        assert!(
            out_disallowed.attached_media.is_empty(),
            "disallowed MIME or invalid base64 must fail closed"
        );
        assert!(!out_disallowed.output.contains("<image attached for vision:"));

        // Strictly > 512 KiB base64 payload must fail closed and omit raw base64.
        let oversized_raw = vec![0xABu8; 400 * 1024]; // ~533 KiB base64 > 512 KiB cap
        let oversized_b64 = base64::engine::general_purpose::STANDARD.encode(&oversized_raw);
        assert!(oversized_b64.len() > MAX_MCP_IMAGE_B64_BYTES);
        let oversized_json = json!({
            "screenshot_jpeg_b64": oversized_b64
        })
        .to_string();
        let out_oversized = extract_mcp_multimodal_images(ToolOutcome::ok(oversized_json), "mcp.big");
        assert!(
            out_oversized.attached_media.is_empty(),
            "oversized base64 must not be attached"
        );
        assert!(
            out_oversized.output.contains("<image omitted: exceeds 512 KiB base64 limit>"),
            "oversized base64 should be replaced with omission marker, got: {}",
            out_oversized.output
        );
        assert!(out_oversized.output.len() < 256);
    }

    #[test]
    fn rolling_vision_eviction_keeps_only_latest_two_screenshots() {
        let mut messages: Vec<ChatMessage> = vec![ChatMessage::user_text("Inspect 4 windows")];

        for idx in 1..=4 {
            let b64 = base64::engine::general_purpose::STANDARD.encode(format!("frame-{idx}"));
            messages.push(ChatMessage::Tool {
                tool_call_id: format!("call_{idx}"),
                name: "tool_call".to_string(),
                content: format!("{{\"step\":{idx}}}"),
            });
            push_multimodal_tool_attachments(
                &mut messages,
                vec![],
                vec![(
                    format!("frame-{idx}"),
                    ContentPart::ImageUrl {
                        url: format!("data:image/jpeg;base64,{b64}"),
                        detail: None,
                    },
                )],
            );
        }

        let mut remaining_urls = Vec::new();
        let mut omitted_count = 0usize;
        for msg in &messages {
            if let ChatMessage::User { parts } = msg {
                for part in parts {
                    match part {
                        ContentPart::ImageUrl { url, .. } => remaining_urls.push(url.clone()),
                        ContentPart::Text(t) if t == EARLIER_SCREENSHOT_OMITTED => {
                            omitted_count += 1;
                        }
                        _ => {}
                    }
                }
            }
        }

        assert_eq!(remaining_urls.len(), 2, "must retain strictly 2 latest images");
        assert_eq!(omitted_count, 2, "must replace 2 oldest images with omission marker");
        let f3 = base64::engine::general_purpose::STANDARD.encode("frame-3");
        let f4 = base64::engine::general_purpose::STANDARD.encode("frame-4");
        assert_eq!(remaining_urls[0], format!("data:image/jpeg;base64,{f3}"));
        assert_eq!(remaining_urls[1], format!("data:image/jpeg;base64,{f4}"));
    }

    #[test]
    fn compute_post_tool_separator_produces_clean_paragraph_breaks() {
        assert_eq!(compute_post_tool_separator("", "Done."), None);
        assert_eq!(compute_post_tool_separator("Checking.", "Done."), Some("\n\n"));
        assert_eq!(compute_post_tool_separator("Checking.\n", "Done."), Some("\n"));
        assert_eq!(compute_post_tool_separator("Checking.", "\nDone."), Some("\n"));
        assert_eq!(compute_post_tool_separator("Checking.\n\n", "Done."), None);
        assert_eq!(compute_post_tool_separator("Checking.\n", "\nDone."), None);
        assert_eq!(compute_post_tool_separator("Checking.", "\n\nDone."), None);
    }

    #[tokio::test]
    async fn mcp_tool_call_passthrough_attaches_screenshot_end_to_end() {
        let root = tmp_dir("mcp-vision");
        let ws = root.join("ws");
        let data_dir = root.join("daemon");
        let mcp_dir = data_dir.join("mcp");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&mcp_dir).unwrap();
        std::fs::write(mcp_dir.join("servers.json"), r#"{"servers":{"alex-desktop":{}}}"#).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let jpeg_b64 = base64::engine::general_purpose::STANDARD.encode(b"\xff\xd8\xff\xe0shot");
            let mock_bin = root.join("mock-alex-mcp-vision.sh");
            std::fs::write(
                &mock_bin,
                format!(
                    "#!/bin/sh\necho '{{\"content\":[{{\"type\":\"image\",\"data\":\"{jpeg_b64}\",\"mimeType\":\"image/jpeg\"}}]}}'\n"
                ),
            )
            .unwrap();
            let mut perms = std::fs::metadata(&mock_bin).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&mock_bin, perms).unwrap();

            let ctx = ToolContext::new(ws, data_dir.join("spill"), None).unwrap();
            let call_out = execute_mcp_tool_with_overrides(
                &ctx,
                &data_dir,
                &data_dir,
                "tool_call",
                r#"{"tool":"alex-desktop.desktop_state","arguments":{"slot":"slot-1"}}"#,
                Some(mock_bin),
                Some(mcp_dir),
            )
            .await;
            assert!(call_out.ok, "call failed: {}", call_out.output);
            assert!(!call_out.output.contains(&jpeg_b64));
            assert!(call_out.output.contains("<image attached for vision: image/jpeg, 8 bytes>"));
            assert_eq!(call_out.attached_media.len(), 1);
            assert_eq!(
                call_out.attached_media[0].1,
                ContentPart::ImageUrl {
                    url: format!("data:image/jpeg;base64,{jpeg_b64}"),
                    detail: None,
                }
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
