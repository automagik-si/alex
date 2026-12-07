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

use alex_agentd::alex_llm::{AlexLlmConfig, GatewayHeaders, TokenUsage, ToolCall, TurnTiming};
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

/// Per-turn KV-cache observability snapshot (Lab Job 37 P0-1).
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
}

/// Default sessions root: `ALEX_SESSIONS_DIR`, else `~/.alex-harness/sessions`.
pub fn default_sessions_root() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_SESSIONS_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".alex-harness").join("sessions")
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
        if let Ok(mut f) = self.file.lock() {
            if let Ok(line) = serde_json::to_string(val) {
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
        }
    }

    pub fn record_meta(&self, run_id: &str, cwd: &Path, cfg: &AlexLlmConfig, visual_qc: bool, role: &str) {
        self.write_record(&json!({
            "type": "session_meta",
            "ts_utc_ms": utc_ms(),
            "run_id": run_id,
            "role": role,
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
        }));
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
        png_sha256: Option<&str>,
        match_kind: Option<&str>,
        error_class: Option<&str>,
    ) {
        let mut rec = json!({
            "type": "tool_result",
            "ts_utc_ms": utc_ms(),
            "turn": turn,
            "tool_call_id": call_id,
            "name": name,
            "ok": ok,
            "output_bytes": bytes,
            "png_sha256": png_sha256,
        });
        if let Some(mk) = match_kind {
            rec["match_kind"] = json!(mk);
        }
        if let Some(ec) = error_class {
            rec["error_class"] = json!(ec);
        }
        self.write_record(&rec);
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

    pub fn record_compaction(&self, turn: u64, reason: &str, stage: &str, before_tokens: u64, after_tokens: u64, before_msgs: usize, after_msgs: usize) {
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
            "latency": latency,
            "kv_cache": {
                "hit_pct": kv_cache_hit_pct,
                "thrash_turns": kv_thrash_turns,
            },
            "usage": {
                "prompt_tokens": usage.prompt_tokens,
                "uncached_input_tokens": usage.uncached_input(),
                "cached_tokens": usage.cached_tokens,
                "completion_tokens": usage.completion_tokens,
                "reasoning_tokens": usage.reasoning_tokens,
            },
            "orchestration": orch,
        });
        if let Some(reason) = cap_exit_reason {
            rec["cap_exit_reason"] = json!(reason);
        }
        if !edit_stats.is_empty() {
            rec["edit_stats"] = json!(edit_stats);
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
}
