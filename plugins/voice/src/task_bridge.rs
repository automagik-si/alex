//! Voice → Async Disposable `task` Callback Bridge (RFC 0001 §6.2).
//!
//! Replaces the retired `crates/alex-tasks` crate by routing background voice requests
//! (*"check CI"*, *"summarize the diff"*, *"what's the weather?"*) through Core's exact
//! disposable `task` (`alex run --no-subagents --output-json ...`) non-blockingly, and
//! delivering concise speech-ready results back into the live voice loop with idempotent
//! `(task_id, result_sha256)` deduplication so answers never double-speak or vanish on reconnect.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

static TASK_SEQ: AtomicU64 = AtomicU64::new(1);

/// Request to execute a background disposable Core `task` on behalf of a live voice session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceTaskRequest {
    pub task_id: String,
    pub prompt: String,
    pub model: String,
    pub cwd: PathBuf,
    pub timeout_secs: u64,
    #[serde(default)]
    pub read_only: bool,
}

impl VoiceTaskRequest {
    pub fn new(prompt: impl Into<String>, cwd: PathBuf) -> Self {
        let seq = TASK_SEQ.fetch_add(1, Ordering::Relaxed);
        Self {
            task_id: format!("vtask-{}-{seq}", std::process::id()),
            prompt: prompt.into(),
            model: "alex-eco".into(),
            cwd,
            timeout_secs: 180,
            read_only: false,
        }
    }
}

/// Completed callback receipt delivered back to the live voice loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceTaskCallback {
    pub task_id: String,
    pub ok: bool,
    pub status: String,
    pub spoken_summary: String,
    pub result_sha256: String,
    pub elapsed_ms: u64,
}

/// Tracks delivered `(task_id, result_sha256)` pairs so reconnects or duplicate wakeups
/// never double-speak the same task result.
#[derive(Debug, Default)]
pub struct IdempotentCallbackLedger {
    delivered: HashSet<(String, String)>,
}

impl IdempotentCallbackLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` the first time `(task_id, result_sha256)` is seen, `false` on replay.
    pub fn mark_if_new(&mut self, cb: &VoiceTaskCallback) -> bool {
        self.delivered
            .insert((cb.task_id.clone(), cb.result_sha256.clone()))
    }

    pub fn delivered_count(&self) -> usize {
        self.delivered.len()
    }
}

/// Format an arbitrary agent answer into a concise, natural speech-ready summary
/// (strips fenced code blocks and caps spoken length cleanly on UTF-8 boundaries).
pub fn format_spoken_summary(raw: &str, max_chars: usize) -> String {
    let mut cleaned = Vec::new();
    let mut in_fence = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || trimmed.is_empty() {
            continue;
        }
        let plain = trimmed
            .trim_start_matches('#')
            .trim_start_matches('-')
            .trim_start_matches('*')
            .trim();
        if !plain.is_empty() {
            cleaned.push(plain.replace('`', ""));
        }
    }
    let joined = cleaned.join(" ");
    let compact: String = joined.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.is_empty() {
        return "Done.".to_string();
    }
    if compact.chars().count() <= max_chars {
        return compact;
    }
    let prefix: String = compact.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{}…", prefix.trim_end())
}

pub fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Resolve the Core `alex` binary used to run disposable background tasks.
pub fn resolve_alex_core_binary() -> PathBuf {
    if let Some(p) = std::env::var_os("ALEX_BIN").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(format!("alex{}", std::env::consts::EXE_SUFFIX));
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("alex")
}

/// Execute a single disposable Core `task` asynchronously and return its SHA-256-stamped callback.
pub async fn run_disposable_voice_task(
    alex_bin: &Path,
    req: &VoiceTaskRequest,
) -> Result<VoiceTaskCallback> {
    if req.prompt.trim().is_empty() {
        bail!("voice task prompt must not be empty");
    }
    let started = std::time::Instant::now();
    let seq = TASK_SEQ.fetch_add(1, Ordering::Relaxed);
    let report_path = std::env::temp_dir().join(format!(
        "alex-voice-task-{}-{seq}.json",
        std::process::id()
    ));

    let mut cmd = tokio::process::Command::new(alex_bin);
    cmd.args([
        "run",
        "--model",
        &req.model,
        "--no-subagents",
        "--quiet",
        "--cwd",
    ])
    .arg(&req.cwd)
    .arg("--output-json")
    .arg(&report_path)
    .args(["-p", &req.prompt])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    if req.read_only {
        cmd.arg("--no-tools");
    }

    let timeout = Duration::from_secs(req.timeout_secs.max(5));
    let output = match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(res) => res.with_context(|| format!("spawning Core `alex` binary at {}", alex_bin.display()))?,
        Err(_) => {
            let _ = std::fs::remove_file(&report_path);
            bail!(
                "voice background task `{}` timed out after {}s",
                req.task_id,
                req.timeout_secs
            );
        }
    };

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let parsed_report = std::fs::read_to_string(&report_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
    let _ = std::fs::remove_file(&report_path);

    let report_status = parsed_report
        .as_ref()
        .and_then(|v| v.get("status").and_then(|s| s.as_str()))
        .map(str::to_string);
    let report_answer = parsed_report
        .as_ref()
        .and_then(|v| v.get("final_answer").and_then(|s| s.as_str()))
        .map(str::to_string);
    let report_error = parsed_report
        .as_ref()
        .and_then(|v| v.get("error").and_then(|s| s.as_str()))
        .map(str::to_string);

    let report_ok = report_status
        .as_deref()
        .map(|s| s == "completed")
        .unwrap_or(true);
    let ok = output.status.success() && report_ok;
    let status = match (output.status.success(), report_status) {
        (true, Some(s)) => s,
        (true, None) => "completed".to_string(),
        (false, Some(s)) => s,
        (false, None) => "process_error".to_string(),
    };

    let raw_text = report_answer
        .filter(|s| !s.trim().is_empty())
        .or(report_error)
        .unwrap_or_else(|| {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !stdout.is_empty() {
                stdout
            } else {
                String::from_utf8_lossy(&output.stderr).trim().to_string()
            }
        });
    let spoken_summary = format_spoken_summary(&raw_text, 360);
    let result_sha256 = sha256_hex(&spoken_summary);

    Ok(VoiceTaskCallback {
        task_id: req.task_id.clone(),
        ok,
        status,
        spoken_summary,
        result_sha256,
        elapsed_ms,
    })
}

/// Spawn a disposable Core `task` in the background without blocking the live audio loop,
/// sending the completed `VoiceTaskCallback` over `tx` as soon as it finishes.
pub fn spawn_background_voice_task(
    alex_bin: PathBuf,
    req: VoiceTaskRequest,
    tx: mpsc::Sender<VoiceTaskCallback>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let cb = match run_disposable_voice_task(&alex_bin, &req).await {
            Ok(cb) => cb,
            Err(err) => {
                let spoken = format_spoken_summary(&format!("Background task failed: {err:#}"), 240);
                VoiceTaskCallback {
                    task_id: req.task_id,
                    ok: false,
                    status: "spawn_error".into(),
                    result_sha256: sha256_hex(&spoken),
                    spoken_summary: spoken,
                    elapsed_ms: 0,
                }
            }
        };
        let _ = tx.send(cb).await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spoken_summary_strips_code_fences_and_caps_utf8_cleanly() {
        let raw = "## Build Status\n```rust\nfn secret_code() {}\n```\n- All 225 checks passed cleanly on `dev`!";
        let s = format_spoken_summary(raw, 200);
        assert!(!s.contains("secret_code"), "code blocks should not be read aloud: {s}");
        assert!(s.contains("Build Status") && s.contains("225 checks passed cleanly on dev!"));

        let capped = format_spoken_summary("áéíóú ".repeat(40).as_str(), 20);
        assert!(capped.chars().count() <= 20 && capped.ends_with('…'));
    }

    #[test]
    fn idempotent_ledger_prevents_double_speaking_same_task_result() {
        let mut ledger = IdempotentCallbackLedger::new();
        let cb = VoiceTaskCallback {
            task_id: "vtask-1".into(),
            ok: true,
            status: "completed".into(),
            spoken_summary: "CI is green on dev.".into(),
            result_sha256: sha256_hex("CI is green on dev."),
            elapsed_ms: 420,
        };
        assert!(ledger.mark_if_new(&cb));
        assert!(!ledger.mark_if_new(&cb), "duplicate callback must not double-speak");
        assert_eq!(ledger.delivered_count(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn background_voice_task_runs_non_blocking_and_delivers_verified_callback() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("alex-voice-bridge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fake_alex = dir.join("fake-alex.sh");
        std::fs::write(
            &fake_alex,
            "#!/bin/sh\n\
             OUT=\"\"\n\
             while [ \"$#\" -gt 0 ]; do\n\
               if [ \"$1\" = \"--output-json\" ]; then OUT=\"$2\"; shift 2; continue; fi\n\
               shift\n\
             done\n\
             printf '{\"final_answer\":\"Tests are 100%% green.\"}\\n' > \"$OUT\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_alex, std::fs::Permissions::from_mode(0o755)).unwrap();

        let (tx, mut rx) = mpsc::channel(4);
        let req = VoiceTaskRequest::new("check CI", dir.clone());
        let expected_id = req.task_id.clone();
        let handle = spawn_background_voice_task(fake_alex, req, tx);

        let cb = rx.recv().await.expect("callback delivered");
        handle.await.unwrap();
        assert_eq!(cb.task_id, expected_id);
        assert!(cb.ok);
        assert_eq!(cb.status, "completed");
        assert_eq!(cb.spoken_summary, "Tests are 100% green.");
        assert_eq!(cb.result_sha256, sha256_hex("Tests are 100% green."));

        // Verify non-completed report status marks callback as failed even on exit 0!
        let fail_alex = dir.join("fail-alex.sh");
        std::fs::write(
            &fail_alex,
            "#!/bin/sh\n\
             OUT=\"\"\n\
             while [ \"$#\" -gt 0 ]; do\n\
               if [ \"$1\" = \"--output-json\" ]; then OUT=\"$2\"; shift 2; continue; fi\n\
               shift\n\
             done\n\
             printf '{\"status\":\"llm_error\",\"error\":\"upstream 503\",\"final_answer\":\"\"}\\n' > \"$OUT\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&fail_alex, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fail_req = VoiceTaskRequest::new("check CI", dir.clone());
        let fail_cb = run_disposable_voice_task(&fail_alex, &fail_req).await.unwrap();
        assert!(!fail_cb.ok, "llm_error report must never be marked ok=true");
        assert_eq!(fail_cb.status, "llm_error");
        assert!(fail_cb.spoken_summary.contains("upstream 503"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
