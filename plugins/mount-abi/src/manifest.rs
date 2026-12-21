//! `alex.mount.v1` manifest schema, canonical JCS serialization, catalog digests,
//! and domain-separated `alex.native_tool_attest.v1` attestation payload types.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::tool::{NativeToolDescriptor, validate_json_schema_definition};

pub const MOUNT_ABI_VERSION: &str = "alex.mount.v1";
pub const ORGAN_RPC_PROTOCOL: &str = "alex.organ.rpc.v1";
pub const MOUNT_TRANSPORT_STDIO_NDJSON: &str = "stdio.ndjson";
pub const NATIVE_TOOL_ATTEST_DOMAIN: &str = "alex.native_tool_attest.v1";
pub const PROMPT_ABI_V1: u32 = 1;

pub const MAX_MOUNTS_PER_ORGAN: usize = 32;
pub const MAX_MOUNT_TOOLS: usize = 256;
pub const MAX_MOUNT_ROUTES: usize = 64;
pub const MAX_MOUNT_SUBJECTS: usize = 64;
pub const MAX_MOUNT_WORKERS: usize = 32;
pub const MAX_WEBHOOK_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EGRESS_HOSTS: usize = 64;
pub const MAX_SECRETS_PER_MOUNT: usize = 64;

/// Capabilities a mounted Rust plugin may declare under `alex.mount.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountCapability {
    Tools,
    EgressGuard,
    WebhookIngress,
    NatsIngress,
    Workers,
    LogicalDestinations,
}

impl MountCapability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tools => "tools",
            Self::EgressGuard => "egress_guard",
            Self::WebhookIngress => "webhook_ingress",
            Self::NatsIngress => "nats_ingress",
            Self::Workers => "workers",
            Self::LogicalDestinations => "logical_destinations",
        }
    }
}

/// Extension block emitted by `--alex-manifest` for hot-mountable native Rust plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountManifestExtension {
    pub abi: String,
    pub transport: String,
    pub caps: Vec<MountCapability>,
    pub catalog_sha256: String,
}

impl MountManifestExtension {
    pub fn validate(&self) -> Result<()> {
        if self.abi != MOUNT_ABI_VERSION {
            bail!(
                "unsupported mount ABI `{}` (expected `{MOUNT_ABI_VERSION}`)",
                self.abi
            );
        }
        if self.transport != MOUNT_TRANSPORT_STDIO_NDJSON {
            bail!(
                "unsupported mount transport `{}` (expected `{MOUNT_TRANSPORT_STDIO_NDJSON}`)",
                self.transport
            );
        }
        if !is_valid_sha256_prefixed(&self.catalog_sha256) {
            bail!(
                "invalid catalog_sha256 `{}` (expected sha256:<64-lowercase-hex>)",
                self.catalog_sha256
            );
        }
        let mut seen = BTreeSet::new();
        for cap in &self.caps {
            if !seen.insert(*cap) {
                bail!("duplicate mount capability `{}`", cap.as_str());
            }
        }
        Ok(())
    }
}

/// Top-level `mounts.json` descriptor covered by signed `SHA256SUMS` via `assets_sha256_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountsFile {
    pub schema: String,
    pub organ_id: String,
    pub publisher: String,
    pub release_sequence: u64,
    pub mounts: Vec<MountSpec>,
}

impl MountsFile {
    pub fn validate(&self) -> Result<()> {
        if self.schema != MOUNT_ABI_VERSION {
            bail!(
                "unsupported mounts.json schema `{}` (expected `{MOUNT_ABI_VERSION}`)",
                self.schema
            );
        }
        validate_safe_slug("organ_id", &self.organ_id)?;
        validate_safe_slug("publisher", &self.publisher)?;
        if self.release_sequence == 0 {
            bail!("release_sequence must be >= 1 for monotonic rollback protection");
        }
        if self.mounts.is_empty() {
            bail!("mounts.json must declare at least one mount");
        }
        if self.mounts.len() > MAX_MOUNTS_PER_ORGAN {
            bail!(
                "mounts.json declares {} mounts (max {MAX_MOUNTS_PER_ORGAN})",
                self.mounts.len()
            );
        }
        let mut seen_ids = BTreeSet::new();
        let mut seen_tools = BTreeSet::new();
        let mut seen_routes = BTreeSet::new();
        let mut seen_destinations = BTreeSet::new();
        for m in &self.mounts {
            m.validate()?;
            if !seen_ids.insert(m.id.clone()) {
                bail!("duplicate mount id `{}` in mounts.json", m.id);
            }
            for t in &m.tools {
                if !seen_tools.insert(t.name.clone()) {
                    bail!(
                        "duplicate native tool name `{}` across mounts in mounts.json",
                        t.name
                    );
                }
            }
            for r in &m.routes {
                let key = (r.method.to_ascii_uppercase(), r.path.clone());
                if !seen_routes.insert(key.clone()) {
                    bail!(
                        "duplicate webhook route `{} {}` across mounts",
                        key.0,
                        key.1
                    );
                }
            }
            for dest in &m.grants.logical_destinations {
                let norm = dest.to_ascii_lowercase();
                if !seen_destinations.insert(norm.clone()) {
                    bail!(
                        "duplicate logical destination `{norm}` across mounts"
                    );
                }
            }
        }
        Ok(())
    }
}

/// Pinned mount specification for one sandboxed static Rust plugin binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountSpec {
    pub id: String,
    pub binary_path: String,
    pub artifact_sha256: String,
    pub manifest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_path: Option<String>,
    pub policy_sha256: String,
    pub catalog_sha256: String,
    #[serde(default)]
    pub capabilities: Vec<MountCapability>,
    #[serde(default)]
    pub grants: MountGrants,
    #[serde(default)]
    pub routes: Vec<WebhookRouteSpec>,
    #[serde(default)]
    pub subjects: Vec<NatsSubjectSpec>,
    #[serde(default)]
    pub workers: Vec<WorkerSpec>,
    #[serde(default)]
    pub tools: Vec<NativeToolDescriptor>,
    #[serde(default)]
    pub attestation_refs: BTreeMap<String, String>,
}

impl MountSpec {
    pub fn has_capability(&self, cap: MountCapability) -> bool {
        self.capabilities.contains(&cap)
    }

    pub fn grants_sha256(&self) -> String {
        compute_grants_sha256(&self.grants)
    }

    pub fn validate(&self) -> Result<()> {
        validate_safe_slug("mount id", &self.id)?;
        validate_relative_path("binary_path", &self.binary_path)?;
        if !is_valid_sha256_prefixed(&self.artifact_sha256) {
            bail!(
                "mount `{}` has invalid artifact_sha256 `{}`",
                self.id,
                self.artifact_sha256
            );
        }
        if !is_valid_sha256_prefixed(&self.manifest_sha256) {
            bail!(
                "mount `{}` has invalid manifest_sha256 `{}`",
                self.id,
                self.manifest_sha256
            );
        }
        if let Some(pp) = self.policy_path.as_deref() {
            validate_relative_path("policy_path", pp)?;
        }
        if !is_valid_sha256_prefixed(&self.policy_sha256) {
            bail!(
                "mount `{}` has invalid policy_sha256 `{}`",
                self.id,
                self.policy_sha256
            );
        }
        if !is_valid_sha256_prefixed(&self.catalog_sha256) {
            bail!(
                "mount `{}` has invalid catalog_sha256 `{}`",
                self.id,
                self.catalog_sha256
            );
        }
        let mut seen_caps = BTreeSet::new();
        for cap in &self.capabilities {
            if !seen_caps.insert(*cap) {
                bail!("mount `{}` has duplicate capability `{}`", self.id, cap.as_str());
            }
        }
        self.grants.validate(&self.id)?;

        if self.tools.len() > MAX_MOUNT_TOOLS {
            bail!(
                "mount `{}` declares {} tools (max {MAX_MOUNT_TOOLS})",
                self.id,
                self.tools.len()
            );
        }
        if !self.tools.is_empty() && !self.has_capability(MountCapability::Tools) {
            bail!(
                "mount `{}` declares tools without `tools` capability",
                self.id
            );
        }
        let mut seen_tool_names = BTreeSet::new();
        for tool in &self.tools {
            tool.validate()?;
            if !seen_tool_names.insert(tool.name.clone()) {
                bail!(
                    "mount `{}` has duplicate tool name `{}`",
                    self.id,
                    tool.name
                );
            }
            if tool.requires_attestation && !self.attestation_refs.contains_key(&tool.name) {
                bail!(
                    "mount `{}` tool `{}` requires attestation_refs entry (fail-closed)",
                    self.id,
                    tool.name
                );
            }
        }
        let computed_catalog = compute_catalog_sha256(&self.tools);
        if computed_catalog != self.catalog_sha256 {
            bail!(
                "mount `{}` catalog_sha256 mismatch: declared `{}`, computed `{computed_catalog}`",
                self.id,
                self.catalog_sha256
            );
        }

        for (tool_name, digest) in &self.attestation_refs {
            if !seen_tool_names.contains(tool_name) {
                bail!(
                    "mount `{}` attestation_refs references unknown tool `{tool_name}`",
                    self.id
                );
            }
            if !is_valid_sha256_prefixed(digest) {
                bail!(
                    "mount `{}` attestation_refs[`{tool_name}`] has invalid sha256 digest `{digest}`",
                    self.id
                );
            }
        }

        if self.routes.len() > MAX_MOUNT_ROUTES {
            bail!(
                "mount `{}` declares {} routes (max {MAX_MOUNT_ROUTES})",
                self.id,
                self.routes.len()
            );
        }
        if !self.routes.is_empty() && !self.has_capability(MountCapability::WebhookIngress) {
            bail!(
                "mount `{}` declares routes without `webhook_ingress` capability",
                self.id
            );
        }
        let mut seen_routes = BTreeSet::new();
        for route in &self.routes {
            route.validate(&self.id)?;
            let key = (route.method.to_ascii_uppercase(), route.path.clone());
            if !seen_routes.insert(key.clone()) {
                bail!(
                    "mount `{}` has duplicate webhook route `{} {}`",
                    self.id,
                    key.0,
                    key.1
                );
            }
        }

        if self.subjects.len() > MAX_MOUNT_SUBJECTS {
            bail!(
                "mount `{}` declares {} subjects (max {MAX_MOUNT_SUBJECTS})",
                self.id,
                self.subjects.len()
            );
        }
        if !self.subjects.is_empty() && !self.has_capability(MountCapability::NatsIngress) {
            bail!(
                "mount `{}` declares subjects without `nats_ingress` capability",
                self.id
            );
        }
        let mut seen_subjects = BTreeSet::new();
        for s in &self.subjects {
            s.validate(&self.id)?;
            if !seen_subjects.insert(s.subject.clone()) {
                bail!(
                    "mount `{}` has duplicate NATS subject `{}`",
                    self.id,
                    s.subject
                );
            }
        }

        if self.workers.len() > MAX_MOUNT_WORKERS {
            bail!(
                "mount `{}` declares {} workers (max {MAX_MOUNT_WORKERS})",
                self.id,
                self.workers.len()
            );
        }
        if !self.workers.is_empty() && !self.has_capability(MountCapability::Workers) {
            bail!(
                "mount `{}` declares workers without `workers` capability",
                self.id
            );
        }
        let mut seen_workers = BTreeSet::new();
        for w in &self.workers {
            w.validate(&self.id)?;
            if !seen_workers.insert(w.id.clone()) {
                bail!("mount `{}` has duplicate worker id `{}`", self.id, w.id);
            }
        }

        if !self.grants.logical_destinations.is_empty()
            && !self.has_capability(MountCapability::LogicalDestinations)
        {
            bail!(
                "mount `{}` declares logical_destinations without `logical_destinations` capability",
                self.id
            );
        }

        Ok(())
    }
}

/// Explicit destination-host and HTTP-header binding for a granted `__alex_secret_ref`.
/// Prevents a mounted plugin from exfiltrating a granted secret to another allowed egress host
/// or an unauthorized HTTP header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretBindingSpec {
    pub secret: String,
    pub hosts: Vec<String>,
    pub headers: Vec<String>,
}

/// Capability grants enforced by the host broker for a mount.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountGrants {
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    #[serde(default)]
    pub allow_http_write: bool,
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Optional explicit destination+header bindings for granted secrets.
    /// `HostEgressBroker` enforces these bindings fail-closed on every `__alex_secret_ref`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_bindings: Vec<SecretBindingSpec>,
    #[serde(default)]
    pub logical_destinations: Vec<String>,
    #[serde(default = "default_true")]
    pub require_egress_guard: bool,
    #[serde(default)]
    pub allow_pii_unscrub: bool,
}

fn default_true() -> bool {
    true
}

impl MountGrants {
    pub fn validate(&self, mount_id: &str) -> Result<()> {
        if self.egress_hosts.len() > MAX_EGRESS_HOSTS {
            bail!(
                "mount `{mount_id}` declares {} egress_hosts (max {MAX_EGRESS_HOSTS})",
                self.egress_hosts.len()
            );
        }
        for host in &self.egress_hosts {
            validate_hostname("egress_host", host)?;
        }
        for dest in &self.logical_destinations {
            validate_hostname("logical_destination", dest)?;
        }
        if self.secrets.len() > MAX_SECRETS_PER_MOUNT {
            bail!(
                "mount `{mount_id}` declares {} secrets (max {MAX_SECRETS_PER_MOUNT})",
                self.secrets.len()
            );
        }
        for s in &self.secrets {
            if !is_valid_secret_name(s) {
                bail!(
                    "mount `{mount_id}` has invalid secret name `{s}` (must match ^[A-Z][A-Z0-9_]{{0,63}}$)"
                );
            }
        }
        let mut seen_bound = BTreeSet::new();
        for binding in &self.secret_bindings {
            if !is_valid_secret_name(&binding.secret) {
                bail!(
                    "mount `{mount_id}` secret_binding has invalid secret name `{}`",
                    binding.secret
                );
            }
            if !self.secrets.iter().any(|s| s == &binding.secret) {
                bail!(
                    "mount `{mount_id}` secret_binding references ungranted secret `{}`",
                    binding.secret
                );
            }
            if !seen_bound.insert(binding.secret.clone()) {
                bail!(
                    "mount `{mount_id}` has duplicate secret_binding for `{}`",
                    binding.secret
                );
            }
            if binding.hosts.is_empty() {
                bail!(
                    "mount `{mount_id}` secret_binding for `{}` must declare at least one host",
                    binding.secret
                );
            }
            for host in &binding.hosts {
                validate_hostname("secret_binding.host", host)?;
                if !self.egress_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                    bail!(
                        "mount `{mount_id}` secret_binding for `{}` references host `{host}` not in egress_hosts",
                        binding.secret
                    );
                }
            }
            if binding.headers.is_empty() {
                bail!(
                    "mount `{mount_id}` secret_binding for `{}` must declare at least one header",
                    binding.secret
                );
            }
            for header in &binding.headers {
                if header.is_empty()
                    || header.len() > 64
                    || header != &header.to_ascii_lowercase()
                    || !header
                        .bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
                    || header.starts_with('-')
                    || header.ends_with('-')
                {
                    bail!(
                        "mount `{mount_id}` secret_binding for `{}` has invalid lowercase header `{header}`",
                        binding.secret
                    );
                }
            }
        }
        Ok(())
    }
}

/// Host-owned webhook ingress route mapped to `route.handle` / `webhook.receive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookRouteSpec {
    pub method: String,
    pub path: String,
    #[serde(default = "default_true")]
    pub require_auth: bool,
    #[serde(default = "default_webhook_max_body")]
    pub max_body_bytes: usize,
}

fn default_webhook_max_body() -> usize {
    256 * 1024
}

impl WebhookRouteSpec {
    pub fn validate(&self, mount_id: &str) -> Result<()> {
        let method = self.method.to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            bail!(
                "mount `{mount_id}` webhook route has unsupported HTTP method `{}`",
                self.method
            );
        }
        if !self.path.starts_with('/')
            || self.path.contains("..")
            || self.path.contains('?')
            || self.path.contains('#')
            || self.path.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            bail!(
                "mount `{mount_id}` webhook route has invalid path `{}`",
                self.path
            );
        }
        // Restrict mounted webhook routes strictly to dedicated `/webhooks/` or `/v1/webhooks/`
        // namespaces so mounts cannot shadow existing or future host `/v1/*` or `/_alex/*` routes.
        let in_webhook_ns = (self.path.starts_with("/webhooks/") && self.path.len() > "/webhooks/".len())
            || (self.path.starts_with("/v1/webhooks/") && self.path.len() > "/v1/webhooks/".len());
        if !in_webhook_ns {
            bail!(
                "mount `{mount_id}` webhook route `{}` must live under `/webhooks/<...>` or `/v1/webhooks/<...>`",
                self.path
            );
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > MAX_WEBHOOK_BODY_BYTES {
            bail!(
                "mount `{mount_id}` webhook route `{}` max_body_bytes={} out of range (1..={MAX_WEBHOOK_BODY_BYTES})",
                self.path,
                self.max_body_bytes
            );
        }
        Ok(())
    }
}

/// Host-owned NATS subject subscription mapped to `stimulus.deliver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatsSubjectSpec {
    pub subject: String,
    pub durable: String,
    #[serde(default = "default_nats_max_inflight")]
    pub max_inflight: u32,
    #[serde(default = "default_nats_ack_wait_ms")]
    pub ack_wait_ms: u64,
}

fn default_nats_max_inflight() -> u32 {
    32
}

fn default_nats_ack_wait_ms() -> u64 {
    30_000
}

impl NatsSubjectSpec {
    pub fn validate(&self, mount_id: &str) -> Result<()> {
        if self.subject.is_empty()
            || self.subject.len() > 256
            || self.subject.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            bail!(
                "mount `{mount_id}` has invalid NATS subject `{}`",
                self.subject
            );
        }
        validate_safe_slug("durable", &self.durable)?;
        if self.max_inflight == 0 || self.max_inflight > 1024 {
            bail!(
                "mount `{mount_id}` subject `{}` max_inflight={} out of range (1..=1024)",
                self.subject,
                self.max_inflight
            );
        }
        if self.ack_wait_ms < 100 || self.ack_wait_ms > 300_000 {
            bail!(
                "mount `{mount_id}` subject `{}` ack_wait_ms={} out of range (100..=300000)",
                self.subject,
                self.ack_wait_ms
            );
        }
        Ok(())
    }
}

/// Generation-leased background worker descriptor (`worker.start/tick/drain/stop`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerSpec {
    pub id: String,
    pub interval_ms: u64,
    pub lease_ttl_ms: u64,
    #[serde(default)]
    pub enabled_in_shadow: bool,
}

impl WorkerSpec {
    pub fn validate(&self, mount_id: &str) -> Result<()> {
        validate_safe_slug("worker id", &self.id)?;
        if self.interval_ms < 50 || self.interval_ms > 3_600_000 {
            bail!(
                "mount `{mount_id}` worker `{}` interval_ms={} out of range",
                self.id,
                self.interval_ms
            );
        }
        if self.lease_ttl_ms < 500 || self.lease_ttl_ms > 3_600_000 {
            bail!(
                "mount `{mount_id}` worker `{}` lease_ttl_ms={} out of range",
                self.id,
                self.lease_ttl_ms
            );
        }
        Ok(())
    }
}

/// Canonical capability flags bound into `alex.native_tool_attest.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeToolAttestFlags {
    pub allow_pii_unscrub: bool,
    pub egress_hosts: Vec<String>,
    pub http_write: bool,
    pub mutating: bool,
    pub secrets: Vec<String>,
}

/// Canonical payload for domain **`alex.native_tool_attest.v1`** (never inherits JS `tool_attest` v1).
///
/// Exact fields bound into canonical JCS JSON:
/// `{tenant, service, organ_id, plugin_id, tool, handler, artifact_sha256, policy_sha256, schema_sha256, prompt_abi, flags, grants_sha256}`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeToolAttestPayload {
    pub tenant: String,
    pub service: String,
    pub organ_id: String,
    pub plugin_id: String,
    pub tool: String,
    pub handler: String,
    pub artifact_sha256: String,
    pub policy_sha256: String,
    pub schema_sha256: String,
    pub prompt_abi: u32,
    pub flags: NativeToolAttestFlags,
    pub grants_sha256: String,
}

impl NativeToolAttestPayload {
    /// Emit deterministic RFC-8785-style sorted-key compact JSON.
    pub fn canonical_json(&self) -> String {
        let mut sorted_hosts = self.flags.egress_hosts.clone();
        sorted_hosts.sort();
        sorted_hosts.dedup();
        let mut sorted_secrets = self.flags.secrets.clone();
        sorted_secrets.sort();
        sorted_secrets.dedup();

        let val = json!({
            "artifact_sha256": self.artifact_sha256,
            "flags": {
                "allow_pii_unscrub": self.flags.allow_pii_unscrub,
                "egress_hosts": sorted_hosts,
                "http_write": self.flags.http_write,
                "mutating": self.flags.mutating,
                "secrets": sorted_secrets,
            },
            "grants_sha256": self.grants_sha256,
            "handler": self.handler,
            "organ_id": self.organ_id,
            "plugin_id": self.plugin_id,
            "policy_sha256": self.policy_sha256,
            "prompt_abi": self.prompt_abi,
            "schema_sha256": self.schema_sha256,
            "service": self.service,
            "tenant": self.tenant,
            "tool": self.tool,
        });
        canonical_json_value(&val)
    }

    /// Domain-separated signing bytes: `b"alex.native_tool_attest.v1\0" || canonical_jcs_json`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let canon = self.canonical_json();
        let mut out = Vec::with_capacity(NATIVE_TOOL_ATTEST_DOMAIN.len() + 1 + canon.len());
        out.extend_from_slice(NATIVE_TOOL_ATTEST_DOMAIN.as_bytes());
        out.push(0);
        out.extend_from_slice(canon.as_bytes());
        out
    }

    /// Deterministic `sha256:<64hex>` digest over the domain-separated signing bytes.
    pub fn args_digest(&self) -> String {
        sha256_prefixed(&self.signing_bytes())
    }
}

/// Signed `alex.native_tool_attest.v1` approval record verified independently at activation
/// and rechecked for expiry/revocation at every invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeToolAttestationRecord {
    pub domain: String,
    pub payload: NativeToolAttestPayload,
    pub args_digest: String,
    pub signer_key_id: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_receipt: Option<String>,
}

impl NativeToolAttestationRecord {
    /// Domain-separated canonical envelope bytes covered by the Ed25519 signature.
    ///
    /// Cryptographically binds `domain`, `payload` (via canonical JCS), `args_digest`,
    /// `signer_key_id`, `attestation_id`, `expires_at_ms`, and `webauthn_receipt` so none of
    /// expiry, revocation ID, signer ID, or WebAuthn receipt can be stripped or mutated.
    pub fn envelope_signing_bytes(&self) -> Vec<u8> {
        let payload_val: Value =
            serde_json::from_str(&self.payload.canonical_json()).expect("canonical payload JSON");
        let env = json!({
            "args_digest": self.args_digest,
            "attestation_id": self.attestation_id,
            "domain": self.domain,
            "expires_at_ms": self.expires_at_ms,
            "payload": payload_val,
            "signer_key_id": self.signer_key_id,
            "webauthn_receipt": self.webauthn_receipt,
        });
        let canon = canonical_json_value(&env);
        let mut out = Vec::with_capacity(NATIVE_TOOL_ATTEST_DOMAIN.len() + 1 + canon.len());
        out.extend_from_slice(NATIVE_TOOL_ATTEST_DOMAIN.as_bytes());
        out.push(0);
        out.extend_from_slice(canon.as_bytes());
        out
    }
}

/// Deterministic recursive sorted-key compact JSON serialization following RFC 8785 (JCS)
/// UTF-16 code-unit key ordering and IEEE-754 binary64 number semantics (§3.2.2.3).
pub fn canonical_json_value(value: &Value) -> String {
    fn write_canonical(v: &Value, out: &mut String) {
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                // RFC 8785 §3.2.2.3: ECMAScript Number::toString over IEEE-754 binary64.
                if let Some(f) = n.as_f64() {
                    write_jcs_f64(f, out);
                } else {
                    out.push_str(&n.to_string());
                }
            }
            Value::String(_) => {
                out.push_str(&serde_json::to_string(v).expect("string serializes"));
            }
            Value::Array(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_canonical(item, out);
                }
                out.push(']');
            }
            Value::Object(map) => {
                // RFC 8785 §3.2.3: sort property names by UTF-16 code units.
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (i, (k, val)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).expect("key serializes"));
                    out.push(':');
                    write_canonical(val, out);
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

/// Format a finite `f64` per RFC 8785 §3.2.2.3 (ECMAScript `Number::toString` radix 10)
/// using `serde_json`'s `ryu` shortest round-to-even decimal representation.
fn write_jcs_f64(f: f64, out: &mut String) {
    if !f.is_finite() || f == 0.0 {
        out.push('0');
        return;
    }
    let abs = if f < 0.0 {
        out.push('-');
        -f
    } else {
        f
    };
    // `serde_json::to_string(&abs)` delegates to `ryu` (exact IEEE-754 shortest round-to-even),
    // matching ECMAScript / RFC 8785 Appendix B midpoint tie-breaking bit-for-bit.
    let raw = serde_json::to_string(&abs).expect("finite f64 serializes");
    let (mant, base_exp) = if let Some((m, e)) = raw.split_once(['e', 'E']) {
        (m, e.parse::<i32>().expect("ryu exponent"))
    } else {
        (raw.as_str(), 0)
    };
    let (int_part, frac_part) = mant.split_once('.').unwrap_or((mant, ""));
    let mut all_digits = String::with_capacity(int_part.len() + frac_part.len());
    all_digits.push_str(int_part);
    all_digits.push_str(frac_part);
    let first_nz = all_digits.find(|c: char| c != '0').expect("non-zero f64");
    let last_nz = all_digits.rfind(|c: char| c != '0').expect("non-zero f64");
    let digits = &all_digits[first_nz..=last_nz];
    let exp = base_exp + (int_part.len() as i32) - 1 - (first_nz as i32);
    let k = digits.len() as i32;
    let n = exp + 1;
    if k <= n && n <= 21 {
        out.push_str(digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(digits);
    } else {
        if k == 1 {
            out.push_str(digits);
        } else {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
        }
        out.push_str(&exp.to_string());
    }
}

/// Lowercase `sha256:<64-hex>` digest.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn is_valid_sha256_prefixed(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Compute deterministic `catalog_sha256` across sorted tool descriptors.
pub fn compute_catalog_sha256(tools: &[NativeToolDescriptor]) -> String {
    let mut sorted = tools.to_vec();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let val = serde_json::to_value(&sorted).expect("tool descriptors serialize cleanly");
    let canonical = canonical_json_value(&val);
    sha256_prefixed(canonical.as_bytes())
}

/// Compute deterministic `grants_sha256` over normalized `MountGrants`.
pub fn compute_grants_sha256(grants: &MountGrants) -> String {
    let mut hosts = grants.egress_hosts.clone();
    hosts.sort();
    hosts.dedup();
    let mut secrets = grants.secrets.clone();
    secrets.sort();
    secrets.dedup();
    let mut dests = grants.logical_destinations.clone();
    dests.sort();
    dests.dedup();
    let mut obj = serde_json::Map::new();
    obj.insert("allow_http_write".into(), json!(grants.allow_http_write));
    obj.insert("allow_pii_unscrub".into(), json!(grants.allow_pii_unscrub));
    obj.insert("egress_hosts".into(), json!(hosts));
    obj.insert("logical_destinations".into(), json!(dests));
    obj.insert(
        "require_egress_guard".into(),
        json!(grants.require_egress_guard),
    );
    obj.insert("secrets".into(), json!(secrets));
    if !grants.secret_bindings.is_empty() {
        let mut norm_bindings: Vec<Value> = grants
            .secret_bindings
            .iter()
            .map(|b| {
                let mut bh = b.hosts.clone();
                bh.sort();
                bh.dedup();
                let mut bhd = b.headers.clone();
                bhd.sort();
                bhd.dedup();
                json!({
                    "headers": bhd,
                    "hosts": bh,
                    "secret": b.secret,
                })
            })
            .collect();
        norm_bindings.sort_by(|a, b| {
            a.get("secret")
                .and_then(Value::as_str)
                .cmp(&b.get("secret").and_then(Value::as_str))
        });
        obj.insert("secret_bindings".into(), Value::Array(norm_bindings));
    }
    let val = Value::Object(obj);
    sha256_prefixed(canonical_json_value(&val).as_bytes())
}

/// Validate a tool schema hash (`sha256:<64hex>`) over input+output schemas.
pub fn compute_tool_schema_sha256(input_schema: &Value, output_schema: &Value) -> Result<String> {
    validate_json_schema_definition(input_schema)?;
    validate_json_schema_definition(output_schema)?;
    let val = json!({
        "input_schema": input_schema,
        "output_schema": output_schema,
    });
    Ok(sha256_prefixed(canonical_json_value(&val).as_bytes()))
}

pub fn validate_safe_slug(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 64 {
        bail!("{label} `{value}` must be 1..=64 chars");
    }
    let bytes = value.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        bail!("{label} `{value}` must start with lowercase ASCII alphanumeric");
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'))
    {
        bail!("{label} `{value}` contains forbidden characters");
    }
    if value.contains("..") {
        bail!("{label} `{value}` cannot contain `..`");
    }
    Ok(())
}

pub fn validate_relative_path(label: &str, path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 256 {
        bail!("{label} `{path}` must be 1..=256 chars");
    }
    if path.starts_with('/') || path.starts_with('\\') || path.contains('\\') || path.contains('\0') {
        bail!("{label} `{path}` must be a clean relative POSIX path");
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("{label} `{path}` contains forbidden path segment `{seg}`");
        }
    }
    Ok(())
}

pub fn validate_hostname(label: &str, host: &str) -> Result<()> {
    if host.is_empty() || host.len() > 253 {
        bail!("{label} `{host}` invalid length");
    }
    if host != host.to_ascii_lowercase() {
        bail!("{label} `{host}` must be lowercase");
    }
    if host.contains('*') || host.contains('/') || host.contains(':') || host.contains('@') {
        bail!("{label} `{host}` must be a bare FQDN without wildcards/ports/schemes");
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        bail!("{label} `{host}` cannot be a raw IP literal");
    }
    for part in host.split('.') {
        if part.is_empty()
            || part.len() > 63
            || part.starts_with('-')
            || part.ends_with('-')
            || !part
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            bail!("{label} `{host}` has invalid DNS label `{part}`");
        }
    }
    Ok(())
}

pub fn is_valid_secret_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}
