//! Workspace source digest and harness-executed completion gate.
//!
//! Closes the four holes identified in audit B9/B10:
//! 1. **Zero-edit hole:** compares live workspace digest against the run's initial digest.
//! 2. **Bash/sed-edit hole:** detects mutations made through ANY tool (`write`, `edit`, `bash`, subagents).
//! 3. **Substring check hole:** the harness runs `check_cmd` itself (never trusts `bash` command substrings
//!    like `true # realism-bench check`).
//! 4. **Stale-PNG & compaction holes:** tracks `last_png_digest` inside dedicated `GateState` OUTSIDE
//!    `messages` so Stage-2 compaction never erases gate state and stale pre-edit PNGs cannot satisfy QC.

use std::fs;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::process::Command;

pub const DEFAULT_GATE_MAX_BLOCKS: u32 = 8;
pub const DEFAULT_CHECK_TIMEOUT_SECS: u64 = 180;
/// Cap full-content hashing at 16 MiB so multi-GB datasets/checkpoints inside containers never stall digesting.
const MAX_HASH_FILE_BYTES: u64 = 16 * 1024 * 1024;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    ".realism-bench",
    ".lmark",
    ".alex-spill",
    "shots",
    "renders",
    ".next",
    ".cache",
];

const IGNORED_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "webp", "gif", "mp4", "webm", "log", "tmp",
];

/// Deterministic content digest of workspace source/asset files (excluding render outputs & build artifacts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDigest {
    pub digest: String,
    pub file_count: usize,
    pub newest_mtime_ms: u64,
}

pub fn compute_workspace_digest(workspace: &Path) -> WorkspaceDigest {
    let mut files = Vec::new();
    collect_source_files(workspace, workspace, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    let mut newest_mtime_ms = 0u64;
    for (rel, full) in &files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let mut file_len = 0u64;
        if let Ok(meta) = fs::metadata(full) {
            file_len = meta.len();
            if let Ok(modified) = meta.modified()
                && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
            {
                let ms = dur.as_millis() as u64;
                newest_mtime_ms = newest_mtime_ms.max(ms);
                if file_len > MAX_HASH_FILE_BYTES {
                    hasher.update(ms.to_le_bytes());
                }
            }
            hasher.update(file_len.to_le_bytes());
        }
        if file_len <= MAX_HASH_FILE_BYTES
            && let Ok(bytes) = fs::read(full)
        {
            hasher.update(&bytes);
        }
        hasher.update(b"\n");
    }
    let hex = format!("{:x}", hasher.finalize());
    WorkspaceDigest {
        digest: hex,
        file_count: files.len(),
        newest_mtime_ms,
    }
}

fn collect_source_files(root: &Path, dir: &Path, out: &mut Vec<(String, std::path::PathBuf)>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if name_s.starts_with('.') && name_s != ".env.example" {
            // Skip hidden tool/temp/cache files and directories (.git, .alex-spill, .file.tmp-*).
            if path.is_dir() || name_s.contains(".tmp-") {
                continue;
            }
        }
        if path.is_dir() {
            if IGNORED_DIRS.iter().any(|d| *d == name_s.as_ref()) {
                continue;
            }
            collect_source_files(root, &path, out);
        } else if path.is_file() {
            if let Some(ext) = path.extension().and_then(|e| e.to_str())
                && IGNORED_EXTENSIONS.iter().any(|ig| ext.eq_ignore_ascii_case(ig))
            {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
}

#[derive(Debug, Clone)]
pub struct GateConfig {
    pub enabled: bool,
    pub check_cmd: Option<String>,
    pub require_fresh_png: bool,
    pub require_workspace_change: bool,
    pub max_blocks: u32,
    pub check_timeout_secs: u64,
}

impl GateConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            check_cmd: None,
            require_fresh_png: false,
            require_workspace_change: false,
            max_blocks: DEFAULT_GATE_MAX_BLOCKS,
            check_timeout_secs: DEFAULT_CHECK_TIMEOUT_SECS,
        }
    }

    /// Build the default gate config for an orchestrator run.
    /// When `REALISM_BENCH_RUN_ID` / `LMARK_RUN_ID` is set or `--visual-qc` / `--check-cmd` is provided,
    /// the harness runs the decisive completion check itself before allowing the run to finish.
    pub fn for_run(
        enable_tools: bool,
        visual_qc: bool,
        explicit_check_cmd: Option<String>,
        in_realism_bench: bool,
    ) -> Self {
        if !enable_tools {
            return Self::disabled();
        }
        let check_cmd = explicit_check_cmd.filter(|s| !s.trim().is_empty()).or_else(|| {
            if visual_qc || in_realism_bench {
                Some("realism-bench check".to_string())
            } else {
                None
            }
        });
        let enabled = visual_qc || in_realism_bench || check_cmd.is_some();
        Self {
            enabled,
            check_cmd,
            require_fresh_png: visual_qc,
            require_workspace_change: visual_qc || in_realism_bench,
            max_blocks: DEFAULT_GATE_MAX_BLOCKS,
            check_timeout_secs: DEFAULT_CHECK_TIMEOUT_SECS,
        }
    }
}

#[derive(Debug, Clone)]
pub enum GateVerdict {
    Passed { detail: String },
    Blocked { attempt: u32, max_blocks: u32, reason: String, check_tail: Option<String> },
    Exhausted { reason: String, check_tail: Option<String> },
}

/// Durable completion-gate state kept OUTSIDE `messages` (immune to Stage-2 compaction).
#[derive(Debug, Clone)]
pub struct GateState {
    pub config: GateConfig,
    pub initial_digest: WorkspaceDigest,
    pub last_png_digest: Option<String>,
    pub last_check_passed_digest: Option<String>,
    pub pngs_inspected: u64,
    pub blocks: u32,
    pub gate_checked: bool,
    pub passed: bool,
}

impl GateState {
    pub fn new(workspace: &Path, config: GateConfig) -> Self {
        let initial_digest = if config.enabled {
            compute_workspace_digest(workspace)
        } else {
            WorkspaceDigest {
                digest: String::new(),
                file_count: 0,
                newest_mtime_ms: 0,
            }
        };
        let passed = !config.enabled;
        Self {
            config,
            initial_digest,
            last_png_digest: None,
            last_check_passed_digest: None,
            pngs_inspected: 0,
            blocks: 0,
            gate_checked: false,
            passed,
        }
    }

    /// Record a native PNG inspection tied to the CURRENT workspace digest.
    pub fn record_png_inspected(&mut self, workspace: &Path) {
        self.pngs_inspected += 1;
        if self.config.enabled {
            let cur = compute_workspace_digest(workspace);
            self.last_png_digest = Some(cur.digest);
        }
    }

    /// Record a native PNG inspection tied to an already-captured workspace digest (sampled at
    /// `view_image` completion time so a later tool in the same batch cannot make a pre-edit PNG
    /// appear fresh against post-edit files).
    pub fn record_png_inspected_with_digest(&mut self, capture_digest: Option<&str>, workspace: &Path) {
        self.pngs_inspected += 1;
        if self.config.enabled {
            self.last_png_digest = Some(match capture_digest {
                Some(d) => d.to_string(),
                None => compute_workspace_digest(workspace).digest,
            });
        }
    }

    /// Run all configured completion checks directly from the harness before accepting a stop turn.
    pub async fn evaluate(&mut self, workspace: &Path) -> GateVerdict {
        if !self.config.enabled {
            self.passed = true;
            return GateVerdict::Passed { detail: "gate disabled".to_string() };
        }

        let current = compute_workspace_digest(workspace);
        let mut missing: Vec<String> = Vec::new();
        let mut check_tail: Option<String> = None;

        if self.config.require_workspace_change && current.digest == self.initial_digest.digest {
            missing.push(
                "make the required workspace changes before concluding (workspace digest is unchanged from run start)"
                    .to_string(),
            );
        }

        if self.config.require_fresh_png && self.last_png_digest.as_deref() != Some(current.digest.as_str()) {
            missing.push(
                "render fresh checkpoint PNG(s) (e.g. `realism-bench shot`) and visually inspect them inline using `view_image` AFTER your latest edit"
                    .to_string(),
            );
        }

        if let Some(cmd) = self.config.check_cmd.clone()
            && self.last_check_passed_digest.as_deref() != Some(current.digest.as_str())
        {
            self.gate_checked = true;
            match run_check_command(workspace, &cmd, self.config.check_timeout_secs).await {
                Ok((0, _)) => {
                    self.last_check_passed_digest = Some(current.digest.clone());
                }
                Ok((code, tail)) => {
                    missing.push(format!("fix the completion check `{cmd}` (exited with code {code})"));
                    if !tail.is_empty() {
                        check_tail = Some(tail);
                    }
                }
                Err(err) => {
                    missing.push(format!("completion check `{cmd}` failed to run: {err}"));
                }
            }
        }

        if missing.is_empty() {
            self.passed = true;
            return GateVerdict::Passed {
                detail: "all completion gate checks satisfied".to_string(),
            };
        }

        self.passed = false;
        let reason = missing.join("; and ");
        if self.blocks >= self.config.max_blocks {
            return GateVerdict::Exhausted { reason, check_tail };
        }
        self.blocks += 1;
        GateVerdict::Blocked {
            attempt: self.blocks,
            max_blocks: self.config.max_blocks,
            reason,
            check_tail,
        }
    }
}

async fn run_check_command(workspace: &Path, cmd: &str, timeout_secs: u64) -> Result<(i32, String), String> {
    let mut child = Command::new("bash");
    child.arg("-lc").arg(cmd).current_dir(workspace).kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), child.output())
        .await
        .map_err(|_| format!("timed out after {timeout_secs}s"))?
        .map_err(|e| format!("spawning bash: {e}"))?;

    let code = output.status.code().unwrap_or(-1);
    let mut combined = String::new();
    if !output.stdout.is_empty() {
        combined.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    if !output.stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    let lines: Vec<&str> = combined.lines().collect();
    let tail_start = lines.len().saturating_sub(40);
    let mut tail = lines[tail_start..].join("\n");
    if tail.len() > 4_000 {
        let start = tail.len().saturating_sub(4_000);
        let safe_start = tail.ceil_char_boundary(start);
        tail = tail[safe_start..].to_string();
    }
    Ok((code, tail.trim().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_digest_detects_edits_and_ignores_png_renders() {
        let dir = std::env::temp_dir().join(format!("alex-gate-digest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/scene.js"), "export const a = 1;\n").unwrap();

        let d1 = compute_workspace_digest(&dir);
        assert_eq!(d1.file_count, 1);

        // Adding a rendered PNG or .alex-spill log must NOT change source digest.
        fs::write(dir.join("shot.png"), b"\x89PNG\r\n\x1a\nfake").unwrap();
        fs::create_dir_all(dir.join(".alex-spill")).unwrap();
        fs::write(dir.join(".alex-spill/bash-1.log"), "huge log").unwrap();
        let d2 = compute_workspace_digest(&dir);
        assert_eq!(d1.digest, d2.digest);

        // Editing source file via any tool MUST change digest.
        fs::write(dir.join("src/scene.js"), "export const a = 2;\n").unwrap();
        let d3 = compute_workspace_digest(&dir);
        assert_ne!(d1.digest, d3.digest);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn gate_blocks_zero_edit_stale_png_and_failing_check_then_passes() {
        let dir = std::env::temp_dir().join(format!("alex-gate-eval-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("scene.js"), "v0\n").unwrap();

        let cfg = GateConfig {
            enabled: true,
            check_cmd: Some("grep -q 'v2' scene.js".to_string()),
            require_fresh_png: true,
            require_workspace_change: true,
            max_blocks: 8,
            check_timeout_secs: 15,
        };
        let mut gate = GateState::new(&dir, cfg);

        // 1. Zero edits -> blocked!
        match gate.evaluate(&dir).await {
            GateVerdict::Blocked { reason, .. } => {
                assert!(reason.contains("unchanged from run start"), "{reason}");
            }
            other => panic!("expected Blocked on zero edit, got {other:?}"),
        }

        // 2. Edit to v1 + inspect PNG -> check still fails!
        fs::write(dir.join("scene.js"), "v1\n").unwrap();
        gate.record_png_inspected(&dir);
        match gate.evaluate(&dir).await {
            GateVerdict::Blocked { reason, .. } => {
                assert!(reason.contains("exited with code 1"), "{reason}");
            }
            other => panic!("expected Blocked on failing check, got {other:?}"),
        }

        // 3. Edit to v2 (check now passes, but PNG is stale from v1!) -> blocked!
        fs::write(dir.join("scene.js"), "v2\n").unwrap();
        match gate.evaluate(&dir).await {
            GateVerdict::Blocked { reason, .. } => {
                assert!(reason.contains("view_image"), "{reason}");
            }
            other => panic!("expected Blocked on stale PNG, got {other:?}"),
        }

        // 4. Inspect fresh PNG on v2 -> PASSED!
        gate.record_png_inspected(&dir);
        match gate.evaluate(&dir).await {
            GateVerdict::Passed { .. } => {}
            other => panic!("expected Passed, got {other:?}"),
        }
        assert!(gate.gate_checked);
        assert!(gate.passed);

        let _ = fs::remove_dir_all(&dir);
    }
}
