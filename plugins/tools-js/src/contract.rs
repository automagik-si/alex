//! Static contract parsing, Arca `tool_attest` v1 canonical JSON, `.alex/alex.lock` digests,
//! and KV-preserving tail schema disclosure for single-file `tools/*.js` modules.
//!
//! Discovery and static validation NEVER evaluate untrusted JS: `export const meta = { ... }`
//! and `export const examples = [ ... ]` are extracted syntactically and validated fail-closed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub const TOOL_ATTEST_SCHEMA_VERSION: u32 = 1;
pub const PROMPT_ABI_V1: u32 = 1;
pub const MAX_EGRESS_HOSTS: usize = 16;

/// Compute lowercase 64-hex SHA-256 of exact bytes (used for `toolSha256`).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Compute Arca-prefixed SHA-256 digest (`sha256:[0-9a-f]{64}`), used in `.alex/alex.lock` and `argsDigest`.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Validate `sha256:[0-9a-f]{64}`.
pub fn is_valid_prefixed_sha256(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    is_valid_raw_sha256(hex)
}

/// Validate `[0-9a-f]{64}`.
pub fn is_valid_raw_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate tool identifier (`^[a-z][a-z0-9_]{0,63}$`).
pub fn is_valid_tool_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Validate Arca secret name (`^[A-Z][A-Z0-9_]{0,63}$`).
pub fn is_valid_secret_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_uppercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

/// Validate Arca tenant slug (`^[a-z2-7]{8}$`, 8-char base32).
pub fn is_valid_tenant_slug(tenant: &str) -> bool {
    let b = tenant.as_bytes();
    b.len() == 8 && b.iter().all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7'))
}

/// Validate Arca service slug (`^[a-z](?:[a-z0-9-]{0,38}[a-z0-9])?$`).
pub fn is_valid_service_slug(service: &str) -> bool {
    let b = service.as_bytes();
    if b.is_empty() || b.len() > 40 || !b[0].is_ascii_lowercase() {
        return false;
    }
    if b.len() == 1 {
        return true;
    }
    let last = b[b.len() - 1];
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    b[1..b.len() - 1]
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Validate an egress host FQDN strictly per Arca `tool_attest` v1:
/// lowercase FQDN, max 253 chars, at least one dot, NO wildcards, NO IP addresses, NO scheme/port/path.
pub fn is_valid_egress_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.bytes().any(|b| b.is_ascii_uppercase() || b.is_ascii_whitespace()) {
        return false;
    }
    if host.contains('*')
        || host.contains('/')
        || host.contains(':')
        || host.contains('?')
        || host.contains('#')
        || host.contains('@')
        || host.starts_with('.')
        || host.ends_with('.')
    {
        return false;
    }
    if host == "localhost" || host.ends_with(".localhost") || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    // Reject all-numeric last label (e.g. dotted decimal / octal IP tricks like 127.0.0.1 or 2130706433).
    if labels
        .last()
        .is_none_or(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    for label in labels {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
            return false;
        }
        if !b
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return false;
        }
    }
    true
}

/// Parsed static contract from `export const meta = { ... }` in a single-file `tools/<name>.js`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolMeta {
    pub name: String,
    pub description: String,
    #[serde(default = "default_parameters_schema")]
    pub parameters: Value,
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub http_write: bool,
    #[serde(default)]
    pub allow_pii_unscrub: bool,
}

fn default_parameters_schema() -> Value {
    json!({ "type": "object", "properties": {} })
}

impl ToolMeta {
    /// Normalize and validate all Arca capability constraints fail-closed.
    pub fn validate_and_normalize(&mut self) -> Result<()> {
        self.name = self.name.trim().to_string();
        if !is_valid_tool_name(&self.name) {
            bail!(
                "invalid tool name `{}` (must match ^[a-z][a-z0-9_]{{0,63}}$)",
                self.name
            );
        }
        self.description = self.description.trim().to_string();
        if self.description.is_empty() {
            bail!("tool `{}` must declare a non-empty description", self.name);
        }
        if !self.parameters.is_object() {
            bail!("tool `{}` parameters must be a JSON Schema object", self.name);
        }

        let mut host_set = BTreeSet::new();
        for raw_host in &self.egress_hosts {
            let trimmed = raw_host.trim();
            if !is_valid_egress_host(trimmed) {
                bail!(
                    "tool `{}` invalid egressHost `{raw_host}` (must be lowercase FQDN, no wildcards/IPs/ports)",
                    self.name
                );
            }
            host_set.insert(trimmed.to_string());
        }
        if host_set.len() > MAX_EGRESS_HOSTS {
            bail!(
                "tool `{}` declares {} egressHosts (max {})",
                self.name,
                host_set.len(),
                MAX_EGRESS_HOSTS
            );
        }
        self.egress_hosts = host_set.into_iter().collect();

        let mut secret_set = BTreeSet::new();
        for raw_secret in &self.secrets {
            let trimmed = raw_secret.trim();
            if !is_valid_secret_name(trimmed) {
                bail!(
                    "tool `{}` invalid secret name `{raw_secret}` (must match ^[A-Z][A-Z0-9_]{{0,63}}$)",
                    self.name
                );
            }
            secret_set.insert(trimmed.to_string());
        }
        self.secrets = secret_set.into_iter().collect();
        Ok(())
    }

    /// True if this tool requires an Arca Passkey `tool_attest` v1 capability grant.
    pub fn requires_passkey_attestation(&self) -> bool {
        self.http_write || self.allow_pii_unscrub
    }
}

/// Offline HTTP fixture entry embedded inside `export const examples = [...]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixtureEntry {
    #[serde(default = "default_get_method")]
    pub method: String,
    pub url: String,
    #[serde(default = "default_ok_status")]
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub json: Option<Value>,
    #[serde(default)]
    pub text: Option<String>,
}

fn default_get_method() -> String {
    "GET".into()
}

fn default_ok_status() -> u16 {
    200
}

/// Expected outcome for an inline tool example.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExampleExpectation {
    pub ok: bool,
    #[serde(default)]
    pub contains: Option<Value>,
    #[serde(default)]
    pub error_code: Option<String>,
}

/// Trusted host-injected authenticated session identity supplied outside LLM tool arguments.
///
/// Populated strictly by the host/MCP transport (`params._meta`), CLI host flags, or offline
/// `ToolExample.hostContext` — NEVER overridable by model-controlled `arguments` / `args`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostSessionContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_phone: Option<String>,
}

fn clean_opt_str(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

impl HostSessionContext {
    /// Trim all string fields and drop empty/whitespace-only values to `None`.
    pub fn normalized(&self) -> Self {
        Self {
            session_id: clean_opt_str(self.session_id.as_deref()),
            principal: clean_opt_str(self.principal.as_deref()),
            channel: clean_opt_str(self.channel.as_deref()),
            session_phone: clean_opt_str(self.session_phone.as_deref()),
        }
    }

    /// Overlay non-empty fields from `override_ctx` on top of `self` (used by CLI overrides over
    /// offline example fixtures).
    pub fn with_overrides(&self, override_ctx: &Self) -> Self {
        let base = self.normalized();
        let over = override_ctx.normalized();
        Self {
            session_id: over.session_id.or(base.session_id),
            principal: over.principal.or(base.principal),
            channel: over.channel.or(base.channel),
            session_phone: over.session_phone.or(base.session_phone),
        }
    }

    /// Combine a process-pinned host session context with per-call MCP `params._meta` context.
    /// Fails closed if a pinned field conflicts with a different per-call value.
    pub fn merge_with_pinned(pinned: &Self, per_call: &Self) -> Result<Self> {
        let p = pinned.normalized();
        let c = per_call.normalized();

        fn reconcile(field: &str, pinned: Option<String>, call: Option<String>) -> Result<Option<String>> {
            match (pinned, call) {
                (Some(pv), Some(cv)) if pv != cv => bail!(
                    "conflicting host session field `{field}`: per-call _meta cannot override pinned host session"
                ),
                (Some(pv), _) => Ok(Some(pv)),
                (None, Some(cv)) => Ok(Some(cv)),
                (None, None) => Ok(None),
            }
        }

        Ok(Self {
            session_id: reconcile("sessionId", p.session_id, c.session_id)?,
            principal: reconcile("principal", p.principal, c.principal)?,
            channel: reconcile("channel", p.channel, c.channel)?,
            session_phone: reconcile("sessionPhone", p.session_phone, c.session_phone)?,
        })
    }

    /// Parse trusted host session identity strictly from MCP JSON-RPC `params._meta`.
    ///
    /// Supports either:
    /// - nested `params._meta.session` or `params._meta.hostContext` object (strict schema), OR
    /// - flat keys `sessionId` / `principal` / `channel` / `sessionPhone` on `params._meta`
    ///   (ignoring unrelated standard MCP `_meta` keys such as `progressToken`).
    ///
    /// Fails closed on non-object `_meta`, ambiguous nested+flat keys, unknown nested keys,
    /// or non-string session field values.
    pub fn from_mcp_meta(meta: Option<&Value>) -> Result<Self> {
        let Some(meta_val) = meta else {
            return Ok(Self::default());
        };
        if meta_val.is_null() {
            return Ok(Self::default());
        }
        let Some(map) = meta_val.as_object() else {
            bail!("MCP params._meta must be a JSON object");
        };

        let nested_session = map.get("session");
        let nested_host_ctx = map.get("hostContext");
        if nested_session.is_some() && nested_host_ctx.is_some() {
            bail!("MCP params._meta cannot specify both `session` and `hostContext`");
        }

        let flat_keys = ["sessionId", "principal", "channel", "sessionPhone"];
        let has_flat = flat_keys.iter().any(|k| map.contains_key(*k));

        if let Some(nested) = nested_session.or(nested_host_ctx) {
            if has_flat {
                bail!("MCP params._meta cannot mix nested session/hostContext with flat session keys");
            }
            if nested.is_null() {
                return Ok(Self::default());
            }
            let parsed: Self = serde_json::from_value(nested.clone())
                .context("parsing MCP params._meta session/hostContext")?;
            return Ok(parsed.normalized());
        }

        fn opt_string_field(map: &Map<String, Value>, key: &str) -> Result<Option<String>> {
            match map.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(clean_opt_str(Some(s.as_str()))),
                Some(_) => bail!("MCP params._meta.{key} must be a string"),
            }
        }

        Ok(Self {
            session_id: opt_string_field(map, "sessionId")?,
            principal: opt_string_field(map, "principal")?,
            channel: opt_string_field(map, "channel")?,
            session_phone: opt_string_field(map, "sessionPhone")?,
        })
    }
}

/// One offline runnable example declared inside `export const examples = [...]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolExample {
    pub name: String,
    #[serde(default)]
    pub args: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_context: Option<HostSessionContext>,
    #[serde(default)]
    pub fixtures: Vec<FixtureEntry>,
    pub expect: ExampleExpectation,
}

/// Canonical Arca Passkey `tool_attest` v1 contract flags (`additionalProperties: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolAttestContractFlags {
    pub allow_pii_unscrub: bool,
    pub egress_hosts: Vec<String>,
    pub http_write: bool,
    pub secrets: Vec<String>,
}

/// Canonical Arca Passkey `tool_attest` v1 payload (`schemaVersion: 1`, `additionalProperties: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolAttestPayload {
    pub schema_version: u32,
    pub tenant: String,
    pub service: String,
    pub tool_path: String,
    pub tool_sha256: String,
    pub prompt_abi: u32,
    pub contract_flags: ToolAttestContractFlags,
}

impl ToolAttestPayload {
    /// Construct and validate an exact Arca `tool_attest` v1 payload bound to `tool_sha256` and flags.
    pub fn build(
        tenant: &str,
        service: &str,
        tool_path: &str,
        tool_sha256: &str,
        meta: &ToolMeta,
    ) -> Result<Self> {
        if !is_valid_tenant_slug(tenant) {
            bail!("invalid tenant `{tenant}` (must match ^[a-z2-7]{{8}}$)");
        }
        if !is_valid_service_slug(service) {
            bail!(
                "invalid service `{service}` (must match ^[a-z](?:[a-z0-9-]{{0,38}}[a-z0-9])?$)"
            );
        }
        let expected_path = format!("tools/{}.js", meta.name);
        if tool_path != expected_path {
            bail!("toolPath `{tool_path}` must match canonical `{expected_path}`");
        }
        if !is_valid_raw_sha256(tool_sha256) {
            bail!("toolSha256 `{tool_sha256}` must be 64 lowercase hex chars");
        }
        let mut normalized = meta.clone();
        normalized.validate_and_normalize()?;
        Ok(Self {
            schema_version: TOOL_ATTEST_SCHEMA_VERSION,
            tenant: tenant.to_string(),
            service: service.to_string(),
            tool_path: tool_path.to_string(),
            tool_sha256: tool_sha256.to_string(),
            prompt_abi: PROMPT_ABI_V1,
            contract_flags: ToolAttestContractFlags {
                allow_pii_unscrub: normalized.allow_pii_unscrub,
                egress_hosts: normalized.egress_hosts,
                http_write: normalized.http_write,
                secrets: normalized.secrets,
            },
        })
    }

    /// Emit deterministic sorted-key compact JSON per Arca `argsDigest` contract.
    pub fn canonical_json(&self) -> String {
        let mut flags = Map::new();
        flags.insert(
            "allowPiiUnscrub".into(),
            Value::Bool(self.contract_flags.allow_pii_unscrub),
        );
        flags.insert(
            "egressHosts".into(),
            Value::Array(
                self.contract_flags
                    .egress_hosts
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
        flags.insert(
            "httpWrite".into(),
            Value::Bool(self.contract_flags.http_write),
        );
        flags.insert(
            "secrets".into(),
            Value::Array(
                self.contract_flags
                    .secrets
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );

        let mut root = Map::new();
        root.insert("contractFlags".into(), Value::Object(flags));
        root.insert("promptAbi".into(), json!(self.prompt_abi));
        root.insert("schemaVersion".into(), json!(self.schema_version));
        root.insert("service".into(), Value::String(self.service.clone()));
        root.insert("tenant".into(), Value::String(self.tenant.clone()));
        root.insert("toolPath".into(), Value::String(self.tool_path.clone()));
        root.insert("toolSha256".into(), Value::String(self.tool_sha256.clone()));

        serde_json::to_string(&Value::Object(root)).expect("canonical map serializes cleanly")
    }

    /// Deterministic `sha256:<64hex>` `argsDigest` over canonical sorted-key JSON.
    pub fn args_digest(&self) -> String {
        sha256_prefixed(self.canonical_json().as_bytes())
    }
}

/// Signed/recorded Arca Passkey attestation file stored alongside operator approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAttestationRecord {
    pub payload: ToolAttestPayload,
    pub args_digest: String,
    /// Optional Passkey / Arca receipt identifier or signature blob.
    #[serde(default)]
    pub passkey_receipt: Option<String>,
}

impl ToolAttestationRecord {
    /// Verify fail-closed that this attestation matches the exact tool source bytes & flags.
    pub fn verify_matches(&self, tool_sha256: &str, meta: &ToolMeta) -> Result<()> {
        if self.payload.schema_version != TOOL_ATTEST_SCHEMA_VERSION {
            bail!(
                "unsupported tool_attest schemaVersion {}",
                self.payload.schema_version
            );
        }
        let recomputed = ToolAttestPayload::build(
            &self.payload.tenant,
            &self.payload.service,
            &self.payload.tool_path,
            tool_sha256,
            meta,
        )?;
        if recomputed != self.payload {
            bail!(
                "tool_attest payload mismatch for `{}` (toolSha256 or contractFlags changed since attestation)",
                meta.name
            );
        }
        let expected_digest = recomputed.args_digest();
        if self.args_digest != expected_digest {
            bail!(
                "tool_attest argsDigest mismatch: expected `{expected_digest}`, got `{}`",
                self.args_digest
            );
        }
        if self
            .passkey_receipt
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            bail!(
                "tool `{}` requires a non-empty Arca passkeyReceipt in tool_attest record",
                meta.name
            );
        }
        Ok(())
    }
}

/// One locked tool entry inside `.alex/alex.lock` (`sha256:[0-9a-f]{64}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedToolEntry {
    pub path: String,
    pub sha256: String,
    #[serde(default)]
    pub http_write: bool,
    #[serde(default)]
    pub allow_pii_unscrub: bool,
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_digest: Option<String>,
}

/// `.alex/alex.lock` lockfile following the 5-entry Corpo Leve Specialist Template contract.
/// Preserves all sibling top-level keys and tables (`[dataguard]`, `[simworld]`, `[core]`,
/// `template`, etc.) losslessly when updating `[tools]` / `generation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlexLockfile {
    #[serde(default = "default_lock_channel")]
    pub channel: String,
    #[serde(default = "default_lock_prompt_abi")]
    pub prompt_abi: u32,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub tools: BTreeMap<String, LockedToolEntry>,
    /// Preserved sibling top-level keys and plugin tables (never clobbered by `tools-js` / `plugin-creator`).
    #[serde(flatten)]
    pub extra: BTreeMap<String, toml::Value>,
}

fn default_lock_channel() -> String {
    "security".into()
}

fn default_lock_prompt_abi() -> u32 {
    PROMPT_ABI_V1
}

impl Default for AlexLockfile {
    fn default() -> Self {
        Self {
            channel: default_lock_channel(),
            prompt_abi: default_lock_prompt_abi(),
            generation: 0,
            tools: BTreeMap::new(),
            extra: BTreeMap::new(),
        }
    }
}

impl AlexLockfile {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading lockfile {}", path.display()))?;
        let lock: Self =
            toml::from_str(&raw).with_context(|| format!("parsing lockfile {}", path.display()))?;
        lock.validate()?;
        Ok(lock)
    }

    pub fn validate(&self) -> Result<()> {
        if self.prompt_abi != PROMPT_ABI_V1 {
            bail!("unsupported prompt_abi {} in alex.lock", self.prompt_abi);
        }
        for (name, entry) in &self.tools {
            if !is_valid_tool_name(name) {
                bail!("invalid tool name `{name}` in alex.lock");
            }
            if !is_valid_prefixed_sha256(&entry.sha256) {
                bail!(
                    "tool `{name}` in alex.lock has invalid digest `{}` (expected sha256:[0-9a-f]{{64}})",
                    entry.sha256
                );
            }
            if let Some(att) = &entry.attestation_digest
                && !is_valid_prefixed_sha256(att)
            {
                bail!("tool `{name}` in alex.lock has invalid attestation_digest `{att}`");
            }
        }
        Ok(())
    }

    /// Write `.alex/alex.lock` atomically (temp file + rename), ordering all scalar keys before
    /// tables so TOML serialization never triggers `ValueAfterTable` while preserving all sibling
    /// sections (`[dataguard]`, `[simworld]`, `[core]`, `template`, etc.) losslessly.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let mut root = toml::map::Map::new();
        // 1. Top-level scalar fields first
        root.insert("channel".into(), toml::Value::String(self.channel.clone()));
        root.insert("prompt_abi".into(), toml::Value::Integer(self.prompt_abi as i64));
        root.insert("generation".into(), toml::Value::Integer(self.generation as i64));
        for (k, v) in &self.extra {
            if !matches!(v, toml::Value::Table(_)) && !matches!(k.as_str(), "channel" | "prompt_abi" | "generation" | "tools") {
                root.insert(k.clone(), v.clone());
            }
        }
        // 2. Preserved sibling tables
        for (k, v) in &self.extra {
            if matches!(v, toml::Value::Table(_)) && k != "tools" {
                root.insert(k.clone(), v.clone());
            }
        }
        // 3. Managed `[tools.*]` table
        if !self.tools.is_empty() {
            let tools_val = toml::Value::try_from(&self.tools)
                .context("converting locked tools map to TOML")?;
            root.insert("tools".into(), tools_val);
        }

        let body = toml::to_string_pretty(&toml::Value::Table(root))
            .context("serializing alex.lock")?;
        let tmp = path.with_extension(format!("lock.tmp.{}", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
                .with_context(|| format!("creating temp lockfile {}", tmp.display()))?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)
            .with_context(|| format!("atomically replacing {}", path.display()))?;
        Ok(())
    }
}

/// Complete statically parsed single-file JS tool (`tools/<name>.js`).
#[derive(Debug, Clone)]
pub struct ParsedToolFile {
    pub path: String,
    pub source: String,
    pub sha256_raw: String,
    pub sha256_prefixed: String,
    pub meta: ToolMeta,
    pub examples: Vec<ToolExample>,
    pub runnable_body: String,
}

/// Parse a `tools/<name>.js` file statically WITHOUT executing JS.
pub fn parse_tool_source(relative_path: &str, source: &str) -> Result<ParsedToolFile> {
    let meta_span = locate_export_const_literal(source, "meta", b'{', b'}')
        .ok_or_else(|| anyhow!("{relative_path}: missing static `export const meta = {{ ... }}`"))?;
    let meta_json_str = js_literal_to_json(&source[meta_span.1..meta_span.2])
        .with_context(|| format!("{relative_path}: parsing static `export const meta`"))?;
    let mut meta: ToolMeta = serde_json::from_str(&meta_json_str)
        .with_context(|| format!("{relative_path}: deserializing `export const meta`"))?;
    meta.validate_and_normalize()?;

    let mut examples: Vec<ToolExample> = Vec::new();
    let examples_span = locate_export_const_literal(source, "examples", b'[', b']');
    if let Some((_, start, end)) = examples_span {
        let ex_json = js_literal_to_json(&source[start..end])
            .with_context(|| format!("{relative_path}: parsing static `export const examples`"))?;
        examples = serde_json::from_str(&ex_json)
            .with_context(|| format!("{relative_path}: deserializing `export const examples`"))?;
    }

    let runnable_body = strip_tool_exports(source, meta_span, examples_span)?;
    let sha256_raw = sha256_hex(source.as_bytes());
    let sha256_prefixed = format!("sha256:{sha256_raw}");

    Ok(ParsedToolFile {
        path: relative_path.to_string(),
        source: source.to_string(),
        sha256_raw,
        sha256_prefixed,
        meta,
        examples,
        runnable_body,
    })
}

/// Locate `export const <ident> = <open>...<close>;?` skipping comments and strings.
/// Returns `(stmt_start, literal_start, literal_end_exclusive)`.
pub fn locate_export_const_literal(
    source: &str,
    ident: &str,
    open_ch: u8,
    close_ch: u8,
) -> Option<(usize, usize, usize)> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        // Skip comments and strings when scanning for top-level `export`
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'`' {
            let q = bytes[i];
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"export") {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after_export = i + 6;
            let next_ok = after_export < n && bytes[after_export].is_ascii_whitespace();
            if prev_ok && next_ok {
                let stmt_start = i;
                let mut p = skip_ws(bytes, after_export);
                if bytes[p..].starts_with(b"const")
                    && p + 5 < n
                    && bytes[p + 5].is_ascii_whitespace()
                {
                    p = skip_ws(bytes, p + 5);
                    if bytes[p..].starts_with(ident.as_bytes()) {
                        let after_ident = p + ident.len();
                        let ident_end_ok = after_ident < n
                            && !(bytes[after_ident].is_ascii_alphanumeric()
                                || bytes[after_ident] == b'_');
                        if ident_end_ok {
                            p = skip_ws(bytes, after_ident);
                            if p < n && bytes[p] == b'=' {
                                p = skip_ws(bytes, p + 1);
                                if p < n && bytes[p] == open_ch {
                                    let lit_start = p;
                                    if let Some(lit_end) =
                                        find_matching_delim(bytes, lit_start, open_ch, close_ch)
                                    {
                                        return Some((stmt_start, lit_start, lit_end));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn find_matching_delim(bytes: &[u8], start: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    let n = bytes.len();
    let mut i = start;
    let mut depth = 0usize;
    while i < n {
        let b = bytes[i];
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            let q = b;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == open_ch {
            depth += 1;
        } else if b == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

/// Convert a JS object/array literal (supporting comments, single quotes, unquoted keys,
/// trailing commas) into strict JSON without evaluating JS.
pub fn js_literal_to_json(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(raw.len() + 32);
    let mut i = 0usize;
    // Track whether the next identifier in an object context could be an unquoted property key.
    while i < n {
        let b = bytes[i];
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        if b == b'"' {
            out.push('"');
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    out.push('\\');
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    out.push('"');
                    i += 1;
                    break;
                }
                let ch = raw[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if b == b'\'' {
            out.push('"');
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    let next = bytes[i + 1];
                    if next == b'\'' {
                        out.push('\'');
                    } else {
                        out.push('\\');
                        out.push(next as char);
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    out.push('"');
                    i += 1;
                    break;
                }
                if bytes[i] == b'"' {
                    out.push_str("\\\"");
                    i += 1;
                    continue;
                }
                let ch = raw[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if b == b',' {
            // Strip trailing commas before `}` or `]`.
            let mut look = i + 1;
            while look < n {
                if bytes[look].is_ascii_whitespace() {
                    look += 1;
                } else if look + 1 < n && bytes[look] == b'/' && bytes[look + 1] == b'/' {
                    while look < n && bytes[look] != b'\n' {
                        look += 1;
                    }
                } else if look + 1 < n && bytes[look] == b'/' && bytes[look + 1] == b'*' {
                    look += 2;
                    while look + 1 < n && !(bytes[look] == b'*' && bytes[look + 1] == b'/') {
                        look += 1;
                    }
                    look = (look + 2).min(n);
                } else {
                    break;
                }
            }
            if look < n && (bytes[look] == b'}' || bytes[look] == b']') {
                i += 1;
                continue;
            }
            out.push(',');
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            let ident = &raw[start..i];
            let mut look = skip_ws(bytes, i);
            while look + 1 < n && bytes[look] == b'/' && bytes[look + 1] == b'*' {
                look += 2;
                while look + 1 < n && !(bytes[look] == b'*' && bytes[look + 1] == b'/') {
                    look += 1;
                }
                look = skip_ws(bytes, (look + 2).min(n));
            }
            if look < n && bytes[look] == b':' {
                out.push('"');
                out.push_str(ident);
                out.push('"');
            } else {
                out.push_str(ident);
            }
            continue;
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

/// Remove `export const meta` / `export const examples` statements and rewrite `export default`
/// into an assignment `__tool_default = ...` so QuickJS evaluates the single-file ES module
/// cleanly inside our isolated sandbox function.
fn strip_tool_exports(
    source: &str,
    meta_span: (usize, usize, usize),
    examples_span: Option<(usize, usize, usize)>,
) -> Result<String> {
    let mut remove_spans: Vec<(usize, usize)> = Vec::new();
    let extend_semi = |end: usize| -> usize {
        let mut e = skip_ws(source.as_bytes(), end);
        if e < source.len() && source.as_bytes()[e] == b';' {
            e += 1;
        }
        e
    };
    remove_spans.push((meta_span.0, extend_semi(meta_span.2)));
    if let Some((s, _, e)) = examples_span {
        remove_spans.push((s, extend_semi(e)));
    }
    remove_spans.sort_by_key(|(s, _)| *s);

    let mut stripped = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for (s, e) in remove_spans {
        if s > cursor {
            stripped.push_str(&source[cursor..s]);
        }
        cursor = e;
    }
    if cursor < source.len() {
        stripped.push_str(&source[cursor..]);
    }

    // Rewrite `export default` -> `const __tool_default =`
    let Some(idx) = find_top_level_export_default(&stripped) else {
        bail!("tool module must export `export default async function run(args, ctx) {{ ... }}`");
    };
    let mut out = String::with_capacity(stripped.len() + 32);
    out.push_str(&stripped[..idx]);
    out.push_str("const __tool_default =");
    out.push_str(&stripped[idx + "export default".len()..]);
    Ok(out)
}

/// Remove optional `export const meta = { ... }` and `export const examples = [ ... ]`
/// declarations and detect whether the remaining script uses modern `export default` or
/// legacy top-level workflow syntax.
///
/// Returns `(runnable_source, is_modern_export_default)`.
/// When `is_modern_export_default` is `true`, `export default` is rewritten to
/// `const __tool_default =` so it can be evaluated inside the hardened function scope.
pub fn prepare_merged_js_source(source: &str) -> (String, bool) {
    let mut remove_spans: Vec<(usize, usize)> = Vec::new();
    let extend_semi = |end: usize| -> usize {
        let mut e = skip_ws(source.as_bytes(), end);
        if e < source.len() && source.as_bytes()[e] == b';' {
            e += 1;
        }
        e
    };
    if let Some((s, _, e)) = locate_export_const_literal(source, "meta", b'{', b'}') {
        remove_spans.push((s, extend_semi(e)));
    }
    if let Some((s, _, e)) = locate_export_const_literal(source, "examples", b'[', b']') {
        remove_spans.push((s, extend_semi(e)));
    }
    remove_spans.sort_by_key(|(s, _)| *s);

    let mut stripped = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for (s, e) in remove_spans {
        if s > cursor {
            stripped.push_str(&source[cursor..s]);
        }
        cursor = e;
    }
    if cursor < source.len() {
        stripped.push_str(&source[cursor..]);
    }

    if let Some(idx) = find_top_level_export_default(&stripped) {
        let mut out = String::with_capacity(stripped.len() + 32);
        out.push_str(&stripped[..idx]);
        out.push_str("const __tool_default =");
        out.push_str(&stripped[idx + "export default".len()..]);
        (out, true)
    } else {
        (stripped, false)
    }
}

pub(crate) fn find_top_level_export_default(src: &str) -> Option<usize> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'`' {
            let q = bytes[i];
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"export default") {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after = i + "export default".len();
            let next_ok = after < n && bytes[after].is_ascii_whitespace();
            if prev_ok && next_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Static MCP dispatcher tool definitions — NEVER mutated on hot-load so Block 0 stays byte-identical
/// across turns (`>=99%` Radix KV cache preservation).
pub fn static_dispatcher_tools() -> Vec<Value> {
    vec![
        json!({
            "name": "tools_js_list",
            "description": "List active sandboxed JS tools and their capability badges.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "tools_js_schema",
            "description": "Fetch the full JSON parameter schema and contract for one JS tool.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": { "name": { "type": "string" } },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "tools_js_call",
            "description": "Invoke a sandboxed JS tool by name with JSON arguments.",
            "inputSchema": {
                "type": "object",
                "required": ["name", "args"],
                "properties": {
                    "name": { "type": "string" },
                    "args": { "type": "object" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "tools_js_reload",
            "description": "Hot-swap the QuickJS tool catalog between turns and return tail schema disclosure for newly added or updated tools.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
    ]
}

/// Render an append-only tail `<tool_disclosure>` block for hot-loaded tools so the session
/// prefix (Block 0) remains byte-identical (`>=99%` Radix KV hit).
pub fn render_tail_tool_disclosure(generation: u64, tools: &[&ToolMeta]) -> String {
    if tools.is_empty() {
        return String::new();
    }
    let mut out = format!("<tool_disclosure generation=\"{generation}\">\n");
    for meta in tools {
        let mode = if meta.http_write { "write" } else { "read-only" };
        let schema_compact = serde_json::to_string(&meta.parameters).unwrap_or_else(|_| "{}".into());
        out.push_str(&format!(
            "- `{}` ({mode}): {} | params={schema_compact}\n",
            meta.name, meta.description
        ));
    }
    out.push_str("Invoke via `tools_js_call({\"name\": \"...\", \"args\": {...}})`.\n</tool_disclosure>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arca_validators_enforce_exact_schemas() {
        assert!(is_valid_secret_name("STRIPE_API_KEY"));
        assert!(is_valid_secret_name("A"));
        assert!(!is_valid_secret_name("lower_key"));
        assert!(!is_valid_secret_name("1BAD"));
        assert!(!is_valid_secret_name("BAD-DASH"));

        assert!(is_valid_egress_host("viacep.com.br"));
        assert!(is_valid_egress_host("api.example-service.io"));
        assert!(!is_valid_egress_host("*.example.com"));
        assert!(!is_valid_egress_host("127.0.0.1"));
        assert!(!is_valid_egress_host("169.254.169.254"));
        assert!(!is_valid_egress_host("localhost"));
        assert!(!is_valid_egress_host("API.Example.com"));
        assert!(!is_valid_egress_host("api.example.com:443"));

        assert!(is_valid_tenant_slug("ab234567"));
        assert!(!is_valid_tenant_slug("ab189012")); // 1, 8, 9 invalid base32
        assert!(!is_valid_tenant_slug("short"));

        assert!(is_valid_service_slug("cx-router-1"));
        assert!(is_valid_service_slug("a"));
        assert!(!is_valid_service_slug("1bad"));
        assert!(!is_valid_service_slug("bad-"));
    }

    #[test]
    fn canonical_tool_attest_v1_produces_deterministic_sorted_key_json_and_digest() {
        let mut meta = ToolMeta {
            name: "lookup_postal_code".into(),
            description: "Lookup postal code".into(),
            parameters: json!({"type": "object"}),
            egress_hosts: vec!["z.example.com".into(), "a.example.com".into()],
            secrets: vec!["B_KEY".into(), "A_KEY".into()],
            http_write: true,
            allow_pii_unscrub: false,
        };
        meta.validate_and_normalize().unwrap();
        let sha = "a".repeat(64);
        let payload = ToolAttestPayload::build(
            "abcd2345",
            "demo-svc",
            "tools/lookup_postal_code.js",
            &sha,
            &meta,
        )
        .unwrap();
        let canon = payload.canonical_json();
        assert_eq!(
            canon,
            format!(
                "{{\"contractFlags\":{{\"allowPiiUnscrub\":false,\"egressHosts\":[\"a.example.com\",\"z.example.com\"],\"httpWrite\":true,\"secrets\":[\"A_KEY\",\"B_KEY\"]}},\"promptAbi\":1,\"schemaVersion\":1,\"service\":\"demo-svc\",\"tenant\":\"abcd2345\",\"toolPath\":\"tools/lookup_postal_code.js\",\"toolSha256\":\"{sha}\"}}"
            )
        );
        let digest = payload.args_digest();
        assert!(is_valid_prefixed_sha256(&digest));

        let record = ToolAttestationRecord {
            payload,
            args_digest: digest,
            passkey_receipt: Some("arca-passkey:v1:stub".into()),
        };
        record.verify_matches(&sha, &meta).unwrap();
        // Tampered source hash fails closed!
        let bad_sha = "b".repeat(64);
        assert!(record.verify_matches(&bad_sha, &meta).is_err());
    }
}
