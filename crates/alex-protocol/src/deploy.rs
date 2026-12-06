//! Deployment and instance identity, shared by the guest agent and the host controller.
//!
//! Four identities stay apart: the instance (persistent, lives on the state volume), the
//! session (the rolling conversation lineage on that instance), the deployment (one controller
//! activation of one exact artifact) and the boot (one process lifetime, `boot_id` / producer).

use serde::{Deserialize, Serialize};

/// Which exact artifact this process was launched as, by the controller's selection.
/// The agent verifies both hashes itself before it reports them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentIdentity {
    pub deployment_id: String,
    /// sha256 of the agent executable (the artifact id).
    pub artifact_id: String,
    /// sha256 of the exact `manifest.json` bytes the agent was launched with.
    pub manifest_sha256: String,
}

/// The persistent identity read from the instance state file on the state volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceIdentity {
    pub instance_id: String,
    pub session_id: String,
    /// The state schema on disk after this boot's checks (never newer than the agent supports).
    pub state_schema: u32,
    /// Journal length when this process opened it: everything before it was retained.
    pub journal_bytes_at_boot: u64,
    /// What survived into this process: one of `CONTEXT_STATUSES`. `restored`, `partial` and
    /// `not_restored` come with `context_restore`; an agent that predates context restore
    /// reports `CONTEXT_NOT_RESTORED`.
    pub context: String,
    /// Additive: the detail behind `context` (absent from agents that predate it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_restore: Option<ContextReport>,
}

/// The model-context restore decision of one boot (and its later updates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextReport {
    /// `restored`: the backend's whole conversation state equals what the previous process
    /// held at the snapshot watermark plus the folded journal tail. `partial`: some of it was
    /// reinstated (e.g. Gemini: prior turns re-sent as text history; audio and provider-side
    /// state are not). `not_restored`: nothing was (no, corrupt, incompatible or stale
    /// snapshot), and the context starts empty; history bytes are still retained.
    pub status: String,
    /// `backend_state` (the backend's own state was reinstated exactly), `text_history`
    /// (a reconstructed text approximation was given to the provider) or `none`.
    pub method: String,
    /// The snapshot format that was used (`rth.context-snapshot/v1`), if one was valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// Journal bytes the snapshot covers (its durable, hash-checked prefix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark: Option<u64>,
    /// Journal offset where this context lineage began: history before it was never in the
    /// model's context, even when the status is `restored`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_since: Option<u64>,
    /// Conversation turns in the restored context.
    pub turns: u64,
    /// Journal records after the watermark that were folded by the tail rule.
    pub tail_records: u64,
    /// Oldest turns dropped by the context bound over the lineage's life.
    pub truncated_turns: u64,
    pub detail: String,
}

pub const CONTEXT_RESTORED: &str = "restored";
pub const CONTEXT_PARTIAL: &str = "partial";
pub const CONTEXT_NONE: &str = "not_restored";

/// Every value `InstanceIdentity.context` may take.
pub const CONTEXT_STATUSES: &[&str] = &[CONTEXT_RESTORED, CONTEXT_PARTIAL, CONTEXT_NONE, CONTEXT_NOT_RESTORED];

/// Legacy value (agents before context restore): history bytes are retained across boots; the
/// model's conversation context is not rebuilt from them, and old commands are never replayed.
pub const CONTEXT_NOT_RESTORED: &str = "history_retained_model_context_not_restored";

/// Environment the controller sets on a managed launch.
pub const ENV_STATE: &str = "RTH_STATE";
pub const ENV_MANIFEST_SHA256: &str = "RTH_MANIFEST_SHA256";
pub const ENV_DEPLOYMENT_ID: &str = "RTH_DEPLOYMENT_ID";
/// Manifest file next to the agent executable inside an artifact directory.
pub const MANIFEST_FILE: &str = "manifest.json";
/// Executable name inside an artifact directory.
pub const AGENT_FILE: &str = "rth-agentd";
/// Default static Linux guest target matching the host CPU architecture.
#[cfg(target_arch = "aarch64")]
pub const DEFAULT_GUEST_TARGET: &str = "aarch64-unknown-linux-musl";
#[cfg(not(target_arch = "aarch64"))]
pub const DEFAULT_GUEST_TARGET: &str = "x86_64-unknown-linux-musl";

/// A fixed-size byte marker the agent embeds in its executable so a publisher can read the
/// state schema and protocol version the binary was compiled with, without running it
/// (it is a Linux guest binary; the publisher runs on the host).
pub const MARK_PREFIX: &[u8; 9] = b"RTH-MARK:";
pub const MARK_LEN: usize = 9 + 13 + 4 + 10 + 4 + 1;

/// `RTH-MARK:state_schema=NNNN;protocol=NNNN;`
pub const fn build_mark(state_schema: u16, protocol: u16) -> [u8; MARK_LEN] {
    let mut out = [0u8; MARK_LEN];
    let parts: [&[u8]; 3] = [b"RTH-MARK:", b"state_schema=", b";protocol="];
    let mut i = 0;
    let mut k = 0;
    while k < parts[0].len() {
        out[i] = parts[0][k];
        i += 1;
        k += 1;
    }
    k = 0;
    while k < parts[1].len() {
        out[i] = parts[1][k];
        i += 1;
        k += 1;
    }
    i = write4(&mut out, i, state_schema);
    k = 0;
    while k < parts[2].len() {
        out[i] = parts[2][k];
        i += 1;
        k += 1;
    }
    i = write4(&mut out, i, protocol);
    out[i] = b';';
    out
}

const fn write4(out: &mut [u8; MARK_LEN], at: usize, v: u16) -> usize {
    let digits = [(v / 1000) % 10, (v / 100) % 10, (v / 10) % 10, v % 10];
    let mut k = 0;
    while k < 4 {
        out[at + k] = b'0' + digits[k] as u8;
        k += 1;
    }
    at + 4
}

/// Every mark in `bytes`, as (state_schema, protocol). A well-formed binary has exactly one
/// distinct value.
pub fn find_marks(bytes: &[u8]) -> Vec<(u16, u16)> {
    let mut found = Vec::new();
    let mut i = 0;
    while i + MARK_LEN <= bytes.len() {
        if &bytes[i..i + MARK_PREFIX.len()] == MARK_PREFIX {
            if let Some(m) = parse_mark(&bytes[i..i + MARK_LEN]) {
                found.push(m);
            }
        }
        i += 1;
    }
    found.dedup();
    found
}

fn parse_mark(m: &[u8]) -> Option<(u16, u16)> {
    let s = std::str::from_utf8(m).ok()?;
    let rest = s.strip_prefix("RTH-MARK:state_schema=")?;
    let (schema, rest) = rest.split_at(4);
    let rest = rest.strip_prefix(";protocol=")?;
    let (proto, rest) = rest.split_at(4);
    if rest != ";" {
        return None;
    }
    Some((schema.parse().ok()?, proto.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_round_trips_and_is_found_inside_noise() {
        let mark = build_mark(1, 2);
        assert_eq!(&mark, b"RTH-MARK:state_schema=0001;protocol=0002;");
        let mut blob = vec![7u8; 100];
        blob.extend_from_slice(b"RTH-MARK:garbage");
        blob.extend_from_slice(&mark);
        blob.extend_from_slice(&[0u8; 50]);
        assert_eq!(find_marks(&blob), vec![(1, 2)]);
        assert!(find_marks(b"no mark here").is_empty());
    }
}
