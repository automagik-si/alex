//! Canonical append-only JSONL session & orchestration telemetry log.
//!
//! Emits per-turn assistant usage (`input`, `cacheRead`, `output`, `reasoningTokens`),
//! verbatim `reasoning_content`, tool calls (including batched `spawn_agent` fan-outs),
//! Visual QC checkpoints, and final run summaries under:
//!   `<sessions_root>/<encoded-cwd>/<run_id>.jsonl`
//!   `<sessions_root>/<encoded-cwd>/<run_id>/<subagent_id>.jsonl`

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use alex_agentd::alex_llm::{
    AlexLlmConfig, GatewayHeaders, RetryIncident, TokenUsage, ToolCall, TurnTiming, resolve_alex_lane,
};
use alex_protocol::utc_ms;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OrchestrationStats {
    pub tool_calls_total: u64,
    pub parallel_tool_batches: u64,
    pub subagents_spawned: u64,
    pub max_parallel_subagents: u64,
}

/// Structured `edit` tool telemetry broken down by match tier and failure class (Lab Job 37 P0-1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditStats {
    pub attempts: u64,
    pub succeeded: u64,
    pub failed: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_match_kind: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_error_class: BTreeMap<String, u64>,
}

impl EditStats {
    pub fn is_empty(&self) -> bool {
        self.attempts == 0
    }

    pub fn record(&mut self, ok: bool, match_kind: Option<&str>, error_class: Option<&str>) {
        self.attempts += 1;
        if ok {
            self.succeeded += 1;
            let k = match_kind.unwrap_or("unknown").to_string();
            *self.by_match_kind.entry(k).or_insert(0) += 1;
        } else {
            self.failed += 1;
            let k = error_class.unwrap_or("other").to_string();
            *self.by_error_class.entry(k).or_insert(0) += 1;
        }
    }
}

/// Optional checkpoint generation identifier configured via `ALEX_CHECKPOINT_GEN_ID`
/// (fallback when the upstream server has not yet emitted `x-alex-checkpoint-gen`).
pub fn env_checkpoint_gen_id() -> Option<String> {
    std::env::var("ALEX_CHECKPOINT_GEN_ID")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Per-turn KV-cache & prefix-fingerprint observability snapshot (Telemetry v2 / Lab Job 38).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TurnKvMetrics {
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kv_hit_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predicted_kv_hit_pct: Option<f64>,
    pub compacted_before_turn: bool,
    pub kv_thrash: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prefix_mutated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_diff_msg_idx: Option<usize>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub header_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub msg_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_prefix_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub inline_images: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub new_media_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_set_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_wall_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_miss_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_max_tokens: Option<u32>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Aggregated LLM transient outage & retry incident telemetry across a run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentStats {
    pub total_retries: u64,
    pub recovered_turns: u64,
    pub fatal_incidents: u64,
    pub total_outage_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_kind: BTreeMap<String, u64>,
}

impl IncidentStats {
    pub fn is_empty(&self) -> bool {
        self.total_retries == 0 && self.fatal_incidents == 0
    }

    pub fn record(&mut self, inc: &RetryIncident) {
        if inc.exhausted {
            self.fatal_incidents += 1;
        } else {
            self.total_retries += 1;
            self.total_outage_ms = self.total_outage_ms.saturating_add(inc.delay_ms);
        }
        *self.by_kind.entry(inc.kind.clone()).or_insert(0) += 1;
    }
}

/// Per-tool execution counts, failures, timeouts, and cumulative wall time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolExecStats {
    pub calls: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub total_wall_ms: u64,
}

/// Run-level wall-clock attribution across LLM streaming, tools, compaction, and retry outages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeBreakdown {
    pub llm_wall_ms: u64,
    pub tool_wall_ms: u64,
    pub compaction_wall_ms: u64,
    pub retry_outage_ms: u64,
}

/// Structured `Task Bench` telemetry record emitted per delegated disposable `task` worker.
/// Privacy-scrubbed by design (zero prompt text, zero file paths, zero secrets) so aggregate
/// metrics can publish straight into Alexandria's Public Metrics DB (`ALEXANDRIA_METRICS_DB`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskBenchRecord {
    pub task_id: String,
    pub task_type: String,
    pub parent_model: String,
    pub worker_model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_route: Option<String>,
    pub fast: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_applied: Option<String>,
    pub batch_size: usize,
    pub read_only: bool,
    pub wall_ms: u64,
    pub turns: u64,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    pub reasoning_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kv_hit_pct: Option<f64>,
    pub peak_ctx_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub energy_wh: Option<f64>,
    pub ok: bool,
    pub exit_reason: String,
    pub mutated_workspace: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutated_files: Vec<String>,
}

/// Per-operation (`read`, `edit`, `write`, `bash`, `grep`, `glob`, `task`, `compaction`, ...)
/// context-injection, KV-carriage, cost (`USD`), and sustainability (`Wh`) attribution row.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OperationCostStats {
    pub calls: u64,
    pub wall_ms: u64,
    pub output_bytes: u64,
    /// Exact tokens injected into prompt history by this operation's outputs (prefilled uncached once).
    pub injected_tokens: u64,
    /// Cumulative token-turns those injected tokens lived in KV cache across subsequent turns before compaction/exit.
    pub carried_kv_token_turns: u64,
    /// Share of weighted context cost (`injected + carried_kv / 10`) across all operations in this run.
    #[serde(default)]
    pub context_share_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributed_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributed_energy_wh: Option<f64>,
}

/// Complete serverless/ephemeral mission economics & sustainability bill of materials.
/// Gateway-measured `USD` and `Wh` come strictly from `X-Alex-Cost-USD` / `X-Alex-Energy-Wh` headers
/// (never fabricated when absent), while token injection & KV carriage are always 100% exact.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EconomicsLedger {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_applied: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtasks_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_energy_wh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtasks_energy_wh: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_energy_wh: Option<f64>,
    /// Total tokens served straight from KV cache (avoided fresh prefill compute & energy).
    pub kv_cache_avoided_prefill_tokens: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_operation: BTreeMap<String, OperationCostStats>,
}

impl EconomicsLedger {
    pub fn is_empty(&self) -> bool {
        self.speed_applied.is_none()
            && self.total_cost_usd.is_none()
            && self.total_energy_wh.is_none()
            && self.kv_cache_avoided_prefill_tokens == 0
            && self.by_operation.is_empty()
    }

    /// Compute exact normalized `context_share_pct` and proportionally attribute measured `USD` / `Wh`
    /// across operations (plus adding delegated subtask measured `USD` / `Wh` directly to `"task"`).
    pub fn finalize(&mut self, subtasks: &[TaskBenchRecord]) {
        let mut sub_cost = 0.0f64;
        let mut has_sub_cost = false;
        let mut sub_wh = 0.0f64;
        let mut has_sub_wh = false;
        for t in subtasks {
            if let Some(c) = t.cost_usd {
                sub_cost += c;
                has_sub_cost = true;
            }
            if let Some(w) = t.energy_wh {
                sub_wh += w;
                has_sub_wh = true;
            }
        }
        self.subtasks_cost_usd = has_sub_cost.then_some(sub_cost);
        self.subtasks_energy_wh = has_sub_wh.then_some(sub_wh);
        self.total_cost_usd = match (self.parent_cost_usd, self.subtasks_cost_usd) {
            (Some(p), Some(s)) => Some(p + s),
            (Some(p), None) => Some(p),
            (None, Some(s)) => Some(s),
            (None, None) => None,
        };
        self.total_energy_wh = match (self.parent_energy_wh, self.subtasks_energy_wh) {
            (Some(p), Some(s)) => Some(p + s),
            (Some(p), None) => Some(p),
            (None, Some(s)) => Some(s),
            (None, None) => None,
        };

        let weight = |op: &OperationCostStats| -> f64 {
            (op.injected_tokens as f64) + (op.carried_kv_token_turns as f64) * 0.1
        };
        let total_weight: f64 = self.by_operation.values().map(weight).sum();
        for (op_name, row) in &mut self.by_operation {
            let share = if total_weight > 0.0 { weight(row) / total_weight } else { 0.0 };
            row.context_share_pct = (share * 10000.0).round() / 100.0;
            if let Some(pc) = self.parent_cost_usd {
                let extra = if op_name == "task" { sub_cost } else { 0.0 };
                row.attributed_cost_usd = Some(pc * share + extra);
            } else if op_name == "task" && has_sub_cost {
                row.attributed_cost_usd = Some(sub_cost);
            }
            if let Some(pw) = self.parent_energy_wh {
                let extra = if op_name == "task" { sub_wh } else { 0.0 };
                row.attributed_energy_wh = Some(pw * share + extra);
            } else if op_name == "task" && has_sub_wh {
                row.attributed_energy_wh = Some(sub_wh);
            }
        }
    }
}

/// Run-level counts of compaction, spiral/length/empty recovery, and non-blocking reminders.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStats {
    pub compactions: u64,
    pub spiral_recoveries: u64,
    pub length_resumes: u64,
    pub empty_nudges: u64,
    pub stuck_hints: u64,
    pub verification_reminders: u64,
}

impl RecoveryStats {
    pub fn is_empty(&self) -> bool {
        self.compactions == 0
            && self.spiral_recoveries == 0
            && self.length_resumes == 0
            && self.empty_nudges == 0
            && self.stuck_hints == 0
            && self.verification_reminders == 0
    }
}

/// Default fleet telemetry directory: `ALEX_TELEMETRY_DIR`, else `~/.alex/telemetry`.
pub fn default_telemetry_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_TELEMETRY_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".alex").join("telemetry")
}

/// Format UTC epoch milliseconds as `YYYY-MM-DD` (exact Howard Hinnant civil-from-days algorithm).
pub fn utc_date_slug(ts_utc_ms: u64) -> String {
    let z = (ts_utc_ms / 86_400_000) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Build a UTF-8-safe bounded head+tail preview of tool output for Telemetry v2 / ATIF logs.
pub fn bounded_tool_preview(raw: &str, max_bytes: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_string());
    }
    let head_budget = (max_bytes * 55) / 100;
    let tail_budget = max_bytes.saturating_sub(head_budget + 12);
    let head_end = trimmed.floor_char_boundary(head_budget.min(trimmed.len()));
    let tail_start = trimmed.ceil_char_boundary(trimmed.len().saturating_sub(tail_budget));
    if tail_start <= head_end {
        return Some(trimmed[..trimmed.floor_char_boundary(max_bytes)].to_string());
    }
    Some(format!("{}\n... [truncated]\n{}", &trimmed[..head_end], &trimmed[tail_start..]))
}

/// Default sessions root: `ALEX_SESSIONS_DIR`, else `~/.alex/sessions` (`$ALEX_HOME/sessions`).
pub fn default_sessions_root() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_SESSIONS_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    alex_agentd::auth::alex_home_dir()
        .unwrap_or_else(|| PathBuf::from(".alex"))
        .join("sessions")
}

/// Encode `cwd` into a safe directory slug matching `omp` / `realism-bench` run matching.
pub fn encode_cwd(cwd: &Path) -> String {
    let clean = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    let s = clean.to_string_lossy();
    let trimmed = if let Some(home) = std::env::var_os("HOME") {
        let h = PathBuf::from(home).to_string_lossy().to_string();
        s.strip_prefix(&h).unwrap_or(&s).to_string()
    } else {
        s.to_string()
    };
    trimmed
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect()
}

/// Sanitize an arbitrary identifier (`run_id`, `subagent_id`) into a single safe filename component
/// (replacing `/` and path separators so `REALISM_BENCH_RUN_ID=r-rain-window/2026...` never fails
/// with ENOENT and stays 1-level deep for `lmark` session JSONL discovery).
pub fn sanitize_slug(raw: &str, fallback: &str) -> String {
    let safe: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .collect();
    let cleaned = safe.replace("..", "_");
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() { fallback.to_string() } else { trimmed.to_string() }
}

/// Thread-safe append-only JSONL writer for one session (parent or subagent).
#[derive(Clone)]
pub struct SessionLog {
    path: PathBuf,
    subagents_dir: PathBuf,
    file: Arc<Mutex<File>>,
}

impl SessionLog {
    pub fn open_parent(sessions_root: &Path, cwd: &Path, run_id: &str) -> Result<Self> {
        let dir = sessions_root.join(encode_cwd(cwd));
        std::fs::create_dir_all(&dir).with_context(|| format!("creating session dir {}", dir.display()))?;
        let safe_id = sanitize_slug(run_id, "alex-run");
        let path = dir.join(format!("{safe_id}.jsonl"));
        let subagents_dir = dir.join(&safe_id);
        let file = OpenOptions::new().create(true).append(true).open(&path).with_context(|| format!("opening {}", path.display()))?;
        Ok(Self { path, subagents_dir, file: Arc::new(Mutex::new(file)) })
    }

    pub fn open_subagent(&self, subagent_id: &str) -> Result<Self> {
        std::fs::create_dir_all(&self.subagents_dir)
            .with_context(|| format!("creating subagent dir {}", self.subagents_dir.display()))?;
        let safe = sanitize_slug(subagent_id, "worker");
        let path = self.subagents_dir.join(format!("{safe}.jsonl"));
        let file = OpenOptions::new().create(true).append(true).open(&path).with_context(|| format!("opening {}", path.display()))?;
        Ok(Self { path, subagents_dir: self.subagents_dir.clone(), file: Arc::new(Mutex::new(file)) })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn subagents_dir(&self) -> &Path {
        &self.subagents_dir
    }

    pub fn write_record(&self, val: &Value) {
        if let Ok(mut f) = self.file.lock()
            && let Ok(line) = serde_json::to_string(val)
        {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
        }
    }

    pub fn record_meta(&self, run_id: &str, cwd: &Path, cfg: &AlexLlmConfig, visual_qc: bool, role: &str) {
        let mut rec = json!({
            "type": "session_meta",
            "ts_utc_ms": utc_ms(),
            "run_id": run_id,
            "role": role,
            "lane": resolve_alex_lane(&cfg.model, None),
            "cwd": cwd.display().to_string(),
            "model": cfg.model,
            "base_url": cfg.base_url,
            "thinking": cfg.thinking.as_str(),
            "visual_qc": visual_qc,
            "sampling": {
                "temperature": cfg.sampling.temperature,
                "top_p": cfg.sampling.top_p,
                "top_k": cfg.sampling.top_k,
                "presence_penalty": cfg.sampling.presence_penalty,
                "enable_thinking": cfg.sampling.enable_thinking,
                "preserve_thinking": cfg.sampling.preserve_thinking,
                "reasoning_effort": cfg.sampling.reasoning_effort,
                "max_tokens": cfg.max_tokens,
                "store": cfg.store,
            }
        });
        if let Some(gen_id) = env_checkpoint_gen_id() {
            rec["checkpoint_gen_id"] = json!(gen_id);
        }
        self.write_record(&rec);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_assistant_turn(
        &self,
        turn: u64,
        content: &str,
        reasoning_content: Option<&str>,
        tool_calls: &[ToolCall],
        usage: &TokenUsage,
        timing: &TurnTiming,
        kv: &TurnKvMetrics,
        finish_reason: Option<&str>,
    ) {
        let mut blocks: Vec<Value> = Vec::new();
        if let Some(rc) = reasoning_content {
            blocks.push(json!({ "type": "thinking", "thinking": rc }));
        }
        if !content.is_empty() {
            blocks.push(json!({ "type": "text", "text": content }));
        }
        for tc in tool_calls {
            let args_val: Value = serde_json::from_str(&tc.arguments).unwrap_or_else(|_| Value::String(tc.arguments.clone()));
            blocks.push(json!({
                "type": "toolCall",
                "id": tc.id,
                "name": tc.name,
                "arguments": args_val,
            }));
        }
        self.write_record(&json!({
            "type": "message",
            "ts_utc_ms": utc_ms(),
            "turn": turn,
            "finish_reason": finish_reason,
            "latency": timing,
            "kv_cache": kv,
            "message": {
                "role": "assistant",
                "content": blocks,
                "reasoning_content": reasoning_content,
                "usage": {
                    "input": usage.uncached_input(),
                    "cacheRead": usage.cached_tokens,
                    "cacheReadReported": usage.cached_tokens_reported,
                    "cacheWrite": 0,
                    "output": usage.completion_tokens,
                    "reasoningTokens": usage.reasoning_tokens,
                    "cost": { "total": 0.0 }
                }
            }
        }));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_tool_result(
        &self,
        turn: u64,
        call_id: &str,
        name: &str,
        ok: bool,
        bytes: usize,
        wall_ms: u64,
        exit_code: Option<i32>,
        timed_out: bool,
        png_sha256: Option<&str>,
        match_kind: Option<&str>,
        error_class: Option<&str>,
        output_preview: Option<&str>,
    ) {
        let mut rec = json!({
            "type": "tool_result",
            "ts_utc_ms": utc_ms(),
            "turn": turn,
            "tool_call_id": call_id,
            "name": name,
            "ok": ok,
            "output_bytes": bytes,
            "wall_ms": wall_ms,
            "png_sha256": png_sha256,
        });
        if let Some(code) = exit_code {
            rec["exit_code"] = json!(code);
        }
        if timed_out {
            rec["timed_out"] = json!(true);
        }
        if let Some(mk) = match_kind {
            rec["match_kind"] = json!(mk);
        }
        if let Some(ec) = error_class {
            rec["error_class"] = json!(ec);
        }
        if let Some(prev) = output_preview {
            rec["output_preview"] = json!(prev);
        }
        self.write_record(&rec);
    }

    pub fn record_retry_incident(&self, run_id: &str, turn: u64, inc: &RetryIncident) {
        let rec = json!({
            "type": "llm_retry_incident",
            "ts_utc_ms": inc.ts_utc_ms,
            "run_id": run_id,
            "turn": turn,
            "attempt": inc.attempt,
            "max_attempts": inc.max_attempts,
            "kind": inc.kind,
            "http_status": inc.http_status,
            "delay_ms": inc.delay_ms,
            "elapsed_outage_ms": inc.elapsed_outage_ms,
            "outage_budget_ms": inc.outage_budget_ms,
            "endpoint": inc.endpoint,
            "model": inc.model,
            "exhausted": inc.exhausted,
            "detail": inc.detail,
        });
        self.write_record(&rec);

        // Best-effort append to the daily fleet incident ledger for day-to-day SLA observability.
        let dir = default_telemetry_dir();
        if std::fs::create_dir_all(&dir).is_ok() {
            let file_path = dir.join(format!("incidents-{}.jsonl", utc_date_slug(inc.ts_utc_ms)));
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&file_path)
                && let Ok(line) = serde_json::to_string(&rec)
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    pub fn record_visual_qc(&self, turn: u64, passed: bool, reason: &str, check_passed: bool, pngs_inspected: u64) {
        self.write_record(&json!({
            "type": "visual_qc",
            "ts_utc_ms": utc_ms(),
            "turn": turn,
            "passed": passed,
            "reason": reason,
            "check_passed": check_passed,
            "pngs_inspected": pngs_inspected,
        }));
    }

    pub fn record_task_bench(&self, turn: u64, rec: &TaskBenchRecord) {
        self.write_record(&json!({
            "type": "task_bench",
            "ts_utc_ms": utc_ms(),
            "turn": turn,
            "task": rec,
        }));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_compaction(
        &self,
        turn: u64,
        reason: &str,
        stage: &str,
        before_tokens: u64,
        after_tokens: u64,
        before_msgs: usize,
        after_msgs: usize,
        wall_ms: u64,
    ) {
        self.write_record(&json!({
            "type": "compaction",
            "ts_utc_ms": utc_ms(),
            "turn": turn,
            "reason": reason,
            "stage": stage,
            "before_tokens": before_tokens,
            "after_tokens": after_tokens,
            "before_messages": before_msgs,
            "after_messages": after_msgs,
            "wall_ms": wall_ms,
        }));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_summary(
        &self,
        status: &str,
        cap_exit_reason: Option<&str>,
        turns: u64,
        wall_ms: u64,
        ttft_ms: Option<u64>,
        first_answer_ms: Option<u64>,
        decode_tok_s: f64,
        e2e_tok_s: f64,
        gateway_headers: &GatewayHeaders,
        usage: &TokenUsage,
        kv_cache_hit_pct: Option<f64>,
        kv_thrash_turns: u64,
        edit_stats: &EditStats,
        orch: &OrchestrationStats,
        time_breakdown: &TimeBreakdown,
        incident_stats: &IncidentStats,
        recovery_stats: &RecoveryStats,
        tool_stats: &BTreeMap<String, ToolExecStats>,
        fast: bool,
        delivery_attempt: u32,
        peak_context_tokens: u64,
        peak_context_pct: f64,
        single_window_solved: bool,
        task_bench: &[TaskBenchRecord],
        economics: &EconomicsLedger,
    ) {
        let mut latency = json!({
            "ttft_ms": ttft_ms,
            "first_answer_ms": first_answer_ms,
            "decode_tok_s": decode_tok_s,
            "e2e_tok_s": e2e_tok_s,
        });
        if !gateway_headers.is_empty() {
            latency["gateway_headers"] = json!(gateway_headers);
        }
        let mut rec = json!({
            "type": "run_summary",
            "ts_utc_ms": utc_ms(),
            "status": status,
            "turns": turns,
            "wall_ms": wall_ms,
            "fast": fast,
            "delivery_attempt": delivery_attempt,
            "peak_context_tokens": peak_context_tokens,
            "peak_context_pct": peak_context_pct,
            "single_window_solved": single_window_solved,
            "time_breakdown": time_breakdown,
            "latency": latency,
            "kv_cache": {
                "hit_pct": kv_cache_hit_pct,
                "thrash_turns": kv_thrash_turns,
            },
            "usage": {
                "prompt_tokens": usage.prompt_tokens,
                "uncached_input_tokens": usage.uncached_input(),
                "cached_tokens": usage.cached_tokens,
                "cached_tokens_reported": usage.cached_tokens_reported,
                "completion_tokens": usage.completion_tokens,
                "reasoning_tokens": usage.reasoning_tokens,
            },
            "orchestration": orch,
        });
        if let Some(gen_id) = gateway_headers
            .x_alex_checkpoint_gen
            .clone()
            .or_else(env_checkpoint_gen_id)
        {
            rec["checkpoint_gen_id"] = json!(gen_id);
        }
        if let Some(reason) = cap_exit_reason {
            rec["cap_exit_reason"] = json!(reason);
        }
        if !edit_stats.is_empty() {
            rec["edit_stats"] = json!(edit_stats);
        }
        if !incident_stats.is_empty() {
            rec["incident_stats"] = json!(incident_stats);
        }
        if !recovery_stats.is_empty() {
            rec["recovery_stats"] = json!(recovery_stats);
        }
        if !tool_stats.is_empty() {
            rec["tool_stats"] = json!(tool_stats);
        }
        if !task_bench.is_empty() {
            rec["task_bench"] = json!(task_bench);
        }
        if !economics.is_empty() {
            rec["economics"] = json!(economics);
        }
        self.write_record(&rec);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_parent_sanitizes_slash_bearing_realism_bench_run_id() {
        let root = std::env::temp_dir().join(format!("alex-sess-slash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ws = root.join("workspace");
        std::fs::create_dir_all(&ws).unwrap();

        let run_id = "r-rain-window/20261206-101226_alex-bf16";
        let log = SessionLog::open_parent(&root, &ws, run_id).unwrap();
        assert!(log.path().exists());
        assert_eq!(log.path().file_name().and_then(|n| n.to_str()), Some("r-rain-window_20261206-101226_alex-bf16.jsonl"));
        // Sibling subagent directory shares exact filename stem (matching lmark telemetry globbing).
        assert_eq!(log.subagents_dir().file_name().and_then(|n| n.to_str()), Some("r-rain-window_20261206-101226_alex-bf16"));
        let sub = log.open_subagent("rain/glass").unwrap();
        assert!(sub.path().exists());
        assert_eq!(sub.path().file_name().and_then(|n| n.to_str()), Some("rain_glass.jsonl"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn utc_date_slug_and_bounded_preview_are_exact_and_utf8_safe() {
        // 2026-12-07T00:00:00Z = 1796601600000 ms
        assert_eq!(utc_date_slug(1_796_601_600_000), "2026-12-07");
        assert_eq!(utc_date_slug(0), "1970-01-01");
        assert_eq!(bounded_tool_preview("   ", 200), None);
        assert_eq!(bounded_tool_preview("ok\n", 200).as_deref(), Some("ok"));
        let cjk = "你好世界测试数据".repeat(60);
        let prev = bounded_tool_preview(&cjk, 200).unwrap();
        assert!(prev.contains("... [truncated]"));
        assert!(prev.len() <= 220);
    }

    #[test]
    fn incident_stats_and_session_incident_record_capture_retries_and_exhaustion() {
        let root = std::env::temp_dir().join(format!("alex-inc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let log = SessionLog::open_parent(&root, &ws, "inc-run").unwrap();

        let inc = RetryIncident {
            ts_utc_ms: 1_796_601_600_000,
            attempt: 1,
            max_attempts: 10,
            kind: "http_502".into(),
            http_status: Some(502),
            delay_ms: 2_000,
            elapsed_outage_ms: 50,
            outage_budget_ms: 1_800_000,
            endpoint: "https://llm.automagik.si/v1/chat/completions".into(),
            model: "alex-bench-nvfp4".into(),
            exhausted: false,
            detail: "502 Bad Gateway".into(),
        };
        let mut stats = IncidentStats::default();
        stats.record(&inc);
        assert_eq!(stats.total_retries, 1);
        assert_eq!(stats.fatal_incidents, 0);
        assert_eq!(stats.total_outage_ms, 2_000);
        assert_eq!(stats.by_kind.get("http_502"), Some(&1));

        log.record_retry_incident("inc-run", 5, &inc);
        let raw = std::fs::read_to_string(log.path()).unwrap();
        assert!(raw.contains("\"type\":\"llm_retry_incident\""));
        assert!(raw.contains("\"kind\":\"http_502\""));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn record_meta_and_summary_emit_lane_and_checkpoint_gen_id() {
        let root = std::env::temp_dir().join(format!("alex-gen-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let log = SessionLog::open_parent(&root, &ws, "gen-run").unwrap();
        let cfg = AlexLlmConfig::new("https://llm.automagik.si/v1", "alex", alex_agentd::alex_llm::ThinkingLevel::High);
        log.record_meta("gen-run", &ws, &cfg, false, "orchestrator");

        let gh = GatewayHeaders {
            x_alex_checkpoint_gen: Some("alex-qwen4-gen04-sha256:cafe".into()),
            ..Default::default()
        };
        log.record_summary(
            "completed",
            None,
            3,
            1200,
            Some(100),
            Some(200),
            85.0,
            40.0,
            &gh,
            &TokenUsage::default(),
            Some(98.5),
            0,
            &EditStats::default(),
            &OrchestrationStats::default(),
            &TimeBreakdown::default(),
            &IncidentStats::default(),
            &RecoveryStats::default(),
            &BTreeMap::new(),
            false,
            1,
            4096,
            3.1,
            true,
            &[],
            &EconomicsLedger::default(),
        );
        let raw = std::fs::read_to_string(log.path()).unwrap();
        assert!(raw.contains("\"lane\":\"coding\""));
        assert!(raw.contains("\"checkpoint_gen_id\":\"alex-qwen4-gen04-sha256:cafe\""));
        let _ = std::fs::remove_dir_all(&root);
    }
}
