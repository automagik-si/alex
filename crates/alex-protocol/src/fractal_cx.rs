//! Frozen v1 wire contract between Alex `FractalCx` per-person dispatcher and Arca Firecracker
//! ephemeral microVM controller (`/v1/microvms/*`).
//!
//! Zero extra crate dependencies beyond `serde` and `serde_json` (`0 B` Core bloat).
//! Shared verbatim with Arca (`crates/arca-mcp/src/http.rs` + `crates/arca-microvm/src/`):
//! - `POST   /v1/microvms/spawn`          (`alex.fractal_cx.spawn.v1`)
//! - `POST   /v1/microvms/{vm_id}/touch`
//! - `DELETE /v1/microvms/{vm_id}`
//! - `GET    /v1/microvms/events`         (`text/event-stream`, `alex.fractal_cx.event.v1`)
//!
//! Privacy & safety invariants:
//! - Person identifiers are strictly keyed HMAC digests (`"hmac:<hex>"`), NEVER raw PII.
//! - Ephemeral per-VM `daemon_token`s are NEVER emitted in SSE lifecycle events or inventory.
//! - Ephemeral microVMs mount rootfs read-only + ephemeral scratch and NEVER self-promote;
//!   generation promotion remains gated strictly on manual operator/Passkey approval.

use serde::{Deserialize, Serialize};

use crate::evolution::{FailureTaxonomyCode, is_valid_gen_id, is_valid_rfc3339_basic, is_valid_sha256_ref};

pub const FRACTAL_CX_SPAWN_SCHEMA_V1: &str = "alex.fractal_cx.spawn.v1";
pub const FRACTAL_CX_EVENT_SCHEMA_V1: &str = "alex.fractal_cx.event.v1";
pub const CX_SESSION_HANDLE_HEADER: &str = "X-Arca-Session-Handle";
pub const CX_SESSION_HANDLE_PREFIX: &str = "cx1.";

/// Hard upper bound on ephemeral microVM max TTL (24 hours, enforced by Arca).
pub const MAX_MICROVM_TTL_SECS: u64 = 86_400;

/// Validate the wire syntax of an Arca signed CX session handle (`§5.6`):
/// `cx1.<base64url(payload)>.<base64url(signature)>`.
pub fn is_valid_cx1_handle(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(CX_SESSION_HANDLE_PREFIX) else {
        return false;
    };
    let Some((payload_b64, sig_b64)) = rest.split_once('.') else {
        return false;
    };
    if sig_b64.contains('.') || payload_b64.is_empty() || sig_b64.is_empty() {
        return false;
    }
    let is_b64url = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    is_b64url(payload_b64) && is_b64url(sig_b64)
}

/// Decoded JSON payload carried inside an Arca `cx1.<payload>.<sig>` signed session handle (`§5.6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxSessionHandlePayload {
    pub cluster_id: String,
    pub node_id: String,
    pub pool: String,
    pub instance_id: String,
    pub tenant: String,
    pub exp_ms: u64,
}

/// Unified `arca-mvm-engine` guest role (`§3.7` / `§3.10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MicroVmRole {
    /// Ephemeral Fractal-CX per-person sandbox (`Role::Cx`: node-local `/data`, durable state in Brain).
    #[default]
    Cx,
    App,
    Function,
    Runner,
}

/// Validate a keyed zero-PII person hash (`"hmac:<32..128 lowercase hex>"`).
pub fn is_valid_person_key_hmac(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("hmac:") else {
        return false;
    };
    (32..=128).contains(&hex.len()) && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Network isolation policy applied to an ephemeral per-person Firecracker microVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MicroVmNetworkPolicy {
    /// Default: private tenant egress allowlist (inference gateway + tenant Brain + paired MCP).
    #[default]
    EgressAllowlist,
    /// Zero external network egress.
    Airgapped,
}

/// Resource & lease bounds for one ephemeral per-person Firecracker microVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmResources {
    pub vcpus: u32,
    pub mem_mib: u32,
    pub scratch_mib: u32,
    pub idle_ttl_s: u64,
    pub max_ttl_s: u64,
}

impl Default for MicroVmResources {
    fn default() -> Self {
        Self {
            vcpus: 1,
            mem_mib: 256,
            scratch_mib: 256,
            idle_ttl_s: 300,
            max_ttl_s: 3_600,
        }
    }
}

impl MicroVmResources {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.vcpus == 0 {
            errs.push("resources.vcpus must be >= 1".into());
        }
        if self.mem_mib < 64 {
            errs.push("resources.mem_mib must be >= 64".into());
        }
        if self.idle_ttl_s == 0 {
            errs.push("resources.idle_ttl_s must be >= 1".into());
        }
        if self.idle_ttl_s > self.max_ttl_s {
            errs.push(format!(
                "resources.idle_ttl_s ({}) exceeds max_ttl_s ({})",
                self.idle_ttl_s, self.max_ttl_s
            ));
        }
        if self.max_ttl_s > MAX_MICROVM_TTL_SECS {
            errs.push(format!(
                "resources.max_ttl_s ({}) exceeds limit ({MAX_MICROVM_TTL_SECS})",
                self.max_ttl_s
            ));
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// Lifecycle state reported by `POST /v1/microvms/spawn` and `GET /v1/microvms/events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MicroVmState {
    Spawning,
    Booting,
    Ready,
    Busy,
    Idle,
    Destroying,
    Destroyed,
    Error,
}

impl MicroVmState {
    /// True once the VM is no longer routable and must be evicted from dispatcher caches.
    pub fn is_terminal_or_evictable(self) -> bool {
        matches!(self, Self::Destroying | Self::Destroyed | Self::Error)
    }
}

fn default_spawn_schema() -> String {
    FRACTAL_CX_SPAWN_SCHEMA_V1.into()
}

/// 1) `POST /v1/microvms/spawn` / `cx_open` request (`alex.fractal_cx.spawn.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmSpawnRequest {
    #[serde(default = "default_spawn_schema")]
    pub schema: String,
    pub tenant_id: String,
    /// Unified Arca `PoolAdmission` pool name (`§3.10`: `cx_open { pool, image, ttl }`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// Unified `arca-mvm-engine` guest role (`§3.7`: defaults to `Role::Cx`).
    #[serde(default)]
    pub role: MicroVmRole,
    /// Keyed HMAC digest (`"hmac:<hex>"`); raw PII must NEVER be transmitted to Arca.
    pub person_key_hmac: String,
    pub session_id: String,
    pub idempotency_key: String,
    /// Pinned rootfs catalog reference (`<image>@sha256:...` or Arca approved catalog ID).
    pub rootfs_ref: String,
    pub gen_id: String,
    pub gen_sha256: String,
    pub resources: MicroVmResources,
    #[serde(default)]
    pub network_policy: MicroVmNetworkPolicy,
    /// Tenant-owned Arca secret names injected via ephemeral guest tmpfs (never on disk).
    #[serde(default)]
    pub secret_names: Vec<String>,
}

impl MicroVmSpawnRequest {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.schema != FRACTAL_CX_SPAWN_SCHEMA_V1 {
            errs.push(format!(
                "invalid spawn schema `{}` (expected `{FRACTAL_CX_SPAWN_SCHEMA_V1}`)",
                self.schema
            ));
        }
        if self.tenant_id.trim().is_empty() {
            errs.push("tenant_id must not be empty".into());
        }
        if !is_valid_person_key_hmac(&self.person_key_hmac) {
            errs.push(format!(
                "invalid person_key_hmac `{}` (expected `hmac:<32..128 lowercase hex>`)",
                self.person_key_hmac
            ));
        }
        if self.session_id.trim().is_empty() {
            errs.push("session_id must not be empty".into());
        }
        if self.idempotency_key.trim().is_empty() {
            errs.push("idempotency_key must not be empty".into());
        }
        if self.rootfs_ref.trim().is_empty() {
            errs.push("rootfs_ref must not be empty".into());
        }
        if !is_valid_gen_id(&self.gen_id) {
            errs.push(format!("invalid gen_id `{}`", self.gen_id));
        }
        if !is_valid_sha256_ref(&self.gen_sha256) {
            errs.push(format!("invalid gen_sha256 `{}`", self.gen_sha256));
        }
        if let Err(mut r_errs) = self.resources.validate() {
            errs.append(&mut r_errs);
        }
        for name in &self.secret_names {
            if name.trim().is_empty() || name.contains('/') || name.contains("..") {
                errs.push(format!("unsafe secret name `{name}`"));
            }
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// 1b) `POST /v1/microvms/spawn` / `cx_open` response (Arca waits boundedly for `/_alex/healthz` 200 before `ready`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmSpawnResponse {
    pub vm_id: String,
    pub boot_id: String,
    pub state: MicroVmState,
    /// Private tenant IPv4 HTTP endpoint (`http://<vm_ip>:7700`).
    pub endpoint: String,
    /// Ephemeral 256-bit per-VM Bearer token (NEVER persisted or emitted in SSE events!).
    pub daemon_token: String,
    /// Optional Arca kernel-signed session handle (`§5.6`: `cx1.<b64url(payload)>.<b64url(sig)>`).
    /// Pins follow-up requests to the issuing node (`X-Arca-Session-Handle`) — never re-placed on partition!
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_handle: Option<String>,
    pub expires_at: String,
    pub boot_ms: u64,
}

impl MicroVmSpawnResponse {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.vm_id.trim().is_empty() {
            errs.push("vm_id must not be empty".into());
        }
        if self.boot_id.trim().is_empty() {
            errs.push("boot_id must not be empty".into());
        }
        if !self.endpoint.starts_with("http://") && !self.endpoint.starts_with("https://") {
            errs.push(format!(
                "invalid microvm endpoint `{}` (expected http://<vm_ip>:7700)",
                self.endpoint
            ));
        }
        if self.daemon_token.trim().len() < 16 {
            errs.push("daemon_token must be at least 16 chars".into());
        }
        if let Some(handle) = &self.session_handle
            && !is_valid_cx1_handle(handle)
        {
            errs.push(format!(
                "invalid signed session_handle `{handle}` (expected cx1.<b64url>.<b64url>)"
            ));
        }
        if !is_valid_rfc3339_basic(&self.expires_at) {
            errs.push(format!("invalid RFC 3339 expires_at `{}`", self.expires_at));
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// 2) `POST /v1/microvms/{vm_id}/touch` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmTouchRequest {
    pub idle_ttl_s: u64,
}

/// 2b) `POST /v1/microvms/{vm_id}/touch` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmTouchResponse {
    pub vm_id: String,
    pub expires_at: String,
}

/// 4) `GET /v1/microvms/events` SSE payload (`alex.fractal_cx.event.v1`, zero PII, zero `daemon_token`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmLifecycleEvent {
    pub schema: String,
    pub seq: u64,
    pub ts: String,
    pub tenant_id: String,
    pub person_key_hmac: String,
    pub vm_id: String,
    pub boot_id: String,
    pub gen_id: String,
    pub state: MicroVmState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub failure_taxonomy_code: FailureTaxonomyCode,
}

impl MicroVmLifecycleEvent {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.schema != FRACTAL_CX_EVENT_SCHEMA_V1 {
            errs.push(format!(
                "invalid event schema `{}` (expected `{FRACTAL_CX_EVENT_SCHEMA_V1}`)",
                self.schema
            ));
        }
        if !is_valid_rfc3339_basic(&self.ts) {
            errs.push(format!("invalid RFC 3339 ts `{}`", self.ts));
        }
        if self.tenant_id.trim().is_empty() {
            errs.push("tenant_id must not be empty".into());
        }
        if !is_valid_person_key_hmac(&self.person_key_hmac) {
            errs.push(format!("invalid person_key_hmac `{}`", self.person_key_hmac));
        }
        if self.vm_id.trim().is_empty() {
            errs.push("vm_id must not be empty".into());
        }
        if !is_valid_gen_id(&self.gen_id) {
            errs.push(format!("invalid gen_id `{}`", self.gen_id));
        }
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    /// Format as a standard Arca SSE frame: `id: <seq>\nevent: microvm\ndata: <json>\n\n`.
    pub fn to_sse_frame(&self) -> Result<String, serde_json::Error> {
        let json = serde_json::to_string(self)?;
        Ok(format!("id: {}\nevent: microvm\ndata: {json}\n\n", self.seq))
    }
}

/// Parse one complete SSE block (separated by `\n\n`, ignoring `: keepalive` comments).
pub fn parse_sse_microvm_block(block: &str) -> Result<Option<MicroVmLifecycleEvent>, String> {
    let mut event_name: Option<&str> = None;
    let mut data_lines: Vec<&str> = Vec::new();
    for raw_line in block.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event_name = Some(rest.trim());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start());
        }
    }
    if data_lines.is_empty() {
        return Ok(None);
    }
    if let Some(ev) = event_name
        && ev != "microvm"
    {
        return Ok(None);
    }
    let payload = data_lines.join("\n");
    let parsed: MicroVmLifecycleEvent = serde_json::from_str(&payload)
        .map_err(|e| format!("invalid microvm SSE JSON `{payload}`: {e}"))?;
    Ok(Some(parsed))
}

/// Unified Arca Canvas telemetry event (`§5.8`: `GET /v1/canvas/fleet/stream`, `event: instance.lifecycle`).
/// Strictly zero personal/workload/handle/tenant/image bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetInstanceLifecycleEvent {
    pub node_id: String,
    pub pool: String,
    pub instance_id: String,
    /// `"booting" | "running" | "draining" | "destroyed"`
    pub state: String,
    #[serde(default)]
    pub boot_ms: u64,
    #[serde(default)]
    pub ram_mib: u64,
    #[serde(default)]
    pub at_ms: u64,
}

impl FleetInstanceLifecycleEvent {
    pub fn is_evictable(&self) -> bool {
        matches!(self.state.as_str(), "draining" | "destroyed")
    }
}

/// Parse one complete Arca `§5.8` `event: instance.lifecycle` SSE block.
pub fn parse_sse_fleet_lifecycle_block(block: &str) -> Result<Option<FleetInstanceLifecycleEvent>, String> {
    let mut event_name: Option<&str> = None;
    let mut data_lines: Vec<&str> = Vec::new();
    for raw_line in block.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event_name = Some(rest.trim());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start());
        }
    }
    if data_lines.is_empty() || event_name != Some("instance.lifecycle") {
        return Ok(None);
    }
    let payload = data_lines.join("\n");
    let parsed: FleetInstanceLifecycleEvent = serde_json::from_str(&payload)
        .map_err(|e| format!("invalid instance.lifecycle SSE JSON `{payload}`: {e}"))?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sha() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    fn sample_hmac() -> String {
        format!("hmac:{}", "b".repeat(64))
    }

    #[test]
    fn spawn_request_validates_ttl_hmac_and_secret_hygiene() {
        let mut req = MicroVmSpawnRequest {
            schema: FRACTAL_CX_SPAWN_SCHEMA_V1.into(),
            tenant_id: "tenant-alpha".into(),
            pool: Some("cx-default".into()),
            role: MicroVmRole::Cx,
            person_key_hmac: sample_hmac(),
            session_id: "sess-1".into(),
            idempotency_key: "idem-1".into(),
            rootfs_ref: "ghcr.io/automagik-si/alex@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            gen_id: "gen-0001".into(),
            gen_sha256: sample_sha(),
            resources: MicroVmResources::default(),
            network_policy: MicroVmNetworkPolicy::EgressAllowlist,
            secret_names: vec!["alex_llm_api_key".into(), "brain_v3_token".into()],
        };
        req.validate().unwrap();
        let wire = serde_json::to_string(&req).unwrap();
        assert_eq!(serde_json::from_str::<MicroVmSpawnRequest>(&wire).unwrap(), req);

        // Raw PII rejected (must be hmac:<hex>)
        req.person_key_hmac = "5511999999999".into();
        assert!(req.validate().is_err());
        req.person_key_hmac = sample_hmac();

        // idle_ttl_s > max_ttl_s rejected
        req.resources.idle_ttl_s = 7_200;
        req.resources.max_ttl_s = 3_600;
        assert!(req.validate().is_err());

        // max_ttl_s > 86400 rejected
        req.resources.idle_ttl_s = 300;
        req.resources.max_ttl_s = MAX_MICROVM_TTL_SECS + 1;
        assert!(req.validate().is_err());
        req.resources = MicroVmResources::default();

        // Path traversal secret rejected
        req.secret_names.push("../etc/passwd".into());
        assert!(req.validate().is_err());
    }

    #[test]
    fn sse_lifecycle_event_roundtrips_and_ignores_keepalive() {
        assert_eq!(parse_sse_microvm_block(": keepalive\n").unwrap(), None);

        let ev = MicroVmLifecycleEvent {
            schema: FRACTAL_CX_EVENT_SCHEMA_V1.into(),
            seq: 42,
            ts: "2026-12-08T14:00:00Z".into(),
            tenant_id: "tenant-alpha".into(),
            person_key_hmac: sample_hmac(),
            vm_id: "vm-01".into(),
            boot_id: "boot-01".into(),
            gen_id: "gen-0001".into(),
            state: MicroVmState::Destroyed,
            boot_ms: None,
            reason: Some("idle_ttl".into()),
            failure_taxonomy_code: FailureTaxonomyCode::None,
        };
        ev.validate().unwrap();
        let frame = ev.to_sse_frame().unwrap();
        assert!(frame.starts_with("id: 42\nevent: microvm\ndata: "));
        assert!(!frame.contains("daemon_token"));
        let parsed = parse_sse_microvm_block(&frame).unwrap().unwrap();
        assert_eq!(parsed, ev);
        assert!(parsed.state.is_terminal_or_evictable());
    }

    #[test]
    fn cx1_signed_session_handle_and_fleet_instance_lifecycle_validate() {
        assert!(is_valid_cx1_handle("cx1.eyJub2RlSWQiOiJnOSJ9.abc123_-XYZ"));
        assert!(!is_valid_cx1_handle("cx2.abc.def"));
        assert!(!is_valid_cx1_handle("cx1.onlyonepart"));
        assert!(!is_valid_cx1_handle("cx1.bad/char.sig"));

        let fleet_frame = "id: 99\nevent: instance.lifecycle\ndata: {\"nodeId\":\"g9\",\"pool\":\"cx-default\",\"instanceId\":\"vm-01\",\"state\":\"draining\",\"bootMs\":110,\"ramMib\":64,\"atMs\":1796750000000}\n\n";
        let ev = parse_sse_fleet_lifecycle_block(fleet_frame).unwrap().unwrap();
        assert_eq!(ev.instance_id, "vm-01");
        assert!(ev.is_evictable());
    }
}
