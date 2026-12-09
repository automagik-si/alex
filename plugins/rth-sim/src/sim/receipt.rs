//! Structured JSON receipts and CSV deadline sweep export (§3.4, §3.6).

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::sim::actors::EdgeCounters;
use crate::sim::latency::LatencySource;

/// Host metadata captured in receipts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub hostname: String,
    pub cpus: usize,
}

impl HostInfo {
    pub fn collect() -> Self {
        let hostname = get_hostname().unwrap_or_else(|| "unknown".to_string());
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            hostname,
            cpus,
        }
    }
}

/// Verdict for a single RTH invariant or backpressure check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantVerdict {
    pub id: String,
    pub passed: bool,
    pub harness: String,
    pub detail: String,
}

/// One row of the deadline sweep table (§3.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepRow {
    pub deadline_ms: f64,
    pub model: String,
    pub l1_wake: String,
    pub reflex_rate: f64,
    pub first_response_p99_ms: f64,
    pub corrections: u64,
    pub aborts: u64,
    pub tokens_saved: u64,
    pub latency_source: LatencySource,
}

/// Structured JSON receipt emitted by `run`, `sweep`, `check`, and `rt-smoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub schema_version: String,
    pub command: String,
    pub scenario_name: String,
    pub scenario_digest: String,
    pub seeds: Vec<u64>,
    pub git_sha: String,
    pub host: HostInfo,
    pub counters: EdgeCounters,
    pub invariants: Vec<InvariantVerdict>,
    pub sweep: Vec<SweepRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rt_telemetry: Option<serde_json::Value>,
    pub all_passed: bool,
}

impl Receipt {
    pub const SCHEMA_VERSION: &'static str = "alex-rth-sim.receipt.v1";

    pub fn new(
        command: impl Into<String>,
        scenario_name: impl Into<String>,
        scenario_digest: impl Into<String>,
        seeds: Vec<u64>,
        counters: EdgeCounters,
        invariants: Vec<InvariantVerdict>,
        sweep: Vec<SweepRow>,
    ) -> Self {
        let all_passed = invariants.iter().all(|v| v.passed);
        Self {
            schema_version: Self::SCHEMA_VERSION.to_string(),
            command: command.into(),
            scenario_name: scenario_name.into(),
            scenario_digest: scenario_digest.into(),
            seeds,
            git_sha: collect_git_sha(),
            host: HostInfo::collect(),
            counters,
            invariants,
            sweep,
            rt_telemetry: None,
            all_passed,
        }
    }

    pub fn write_json(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize receipt: {e}"))?;
        std::fs::write(path, format!("{body}\n"))
            .map_err(|e| format!("failed to write receipt {}: {e}", path.display()))
    }
}

/// Formats sweep rows as CSV with exact header:
/// `D,model,l1_wake,reflex_rate,first_response_p99,corrections,aborts,tokens_saved,latency_source`
pub fn format_sweep_csv(rows: &[SweepRow]) -> String {
    let mut out = String::from(
        "D,model,l1_wake,reflex_rate,first_response_p99,corrections,aborts,tokens_saved,latency_source\n",
    );
    for row in rows {
        let _ = writeln!(
            &mut out,
            "{:.0},{},{},{:.6},{:.3},{},{},{},{}",
            row.deadline_ms,
            row.model,
            row.l1_wake,
            row.reflex_rate,
            row.first_response_p99_ms,
            row.corrections,
            row.aborts,
            row.tokens_saved,
            row.latency_source.as_str()
        );
    }
    out
}

pub fn write_sweep_csv(path: &Path, rows: &[SweepRow]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    std::fs::write(path, format_sweep_csv(rows))
        .map_err(|e| format!("failed to write CSV {}: {e}", path.display()))
}

pub fn collect_git_sha() -> String {
    let output = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if s.is_empty() {
                "unknown".to_string()
            } else {
                s
            }
        }
        _ => "unknown".to_string(),
    }
}

fn get_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // Safety: `buf` is a valid writable byte buffer of length 256.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if rc == 0 {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if len > 0 {
                return Some(String::from_utf8_lossy(&buf[..len]).into_owned());
            }
        }
    }
    std::env::var("HOSTNAME").ok()
}
