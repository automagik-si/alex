//! `alex-organ.toml` manifest schema (`alex.organ.manifest.v1`), directory-FD anchored
//! (`openat` + `O_NOFOLLOW | O_NONBLOCK`) path containment, signature-bound `SHA256SUMS`
//! full asset coverage, and Ed25519 signing/verification (`aws-lc-rs`, zero `ring`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const ORGAN_MANIFEST_SCHEMA_V1: &str = "alex.organ.manifest.v1";
pub const MAX_CAPABILITIES: usize = 64;
pub const MAX_SUBSCRIPTIONS: usize = 64;
pub const MAX_TOPICS_PER_SUBSCRIPTION: usize = 32;
pub const MAX_DECLARED_WORKFLOWS: usize = 64;
pub const MAX_SUBSCRIPTION_PRIORITY: u16 = 1_000;
pub const MAX_DEBOUNCE_MS: u64 = 60_000;
pub const MAX_DRAIN_TIMEOUT_MS: u64 = 30_000;
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
pub const MAX_ASSET_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_TOTAL_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ASSET_FILES: usize = 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub const ALLOWED_EXPERT_ADAPTERS: &[&str] =
    &["qwen4_moe.nvfp4.v1", "qwen4_moe.nvfp4.mini.v1"];

/// Built-in `alex` CLI commands and official plugin namespaces that external organs MUST NOT shadow.
pub const RESERVED_ORGAN_IDS: &[&str] = &[
    "help",
    "login",
    "whoami",
    "auth",
    "logout",
    "update",
    "self-update",
    "upgrade",
    "plugins",
    "stop",
    "tui",
    "models",
    "run",
    "mcp",
    "sandbox",
    "serve",
    "daemon",
    "app-server",
    "bridges",
    "codex",
    "claude",
    "voice",
    "bench",
    "workflow",
    "workflows",
    "dataguard",
    "guard",
    "system1",
    "simworld",
    "vault",
    "router",
    "organ",
    "expert",
    "tools-js",
    "ontology",
    "memory",
    "plugin-creator",
    "rth-sim",
];

/// Data-locality tier enforced fail-closed (default: `LocalPrivate`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DataTier {
    #[default]
    LocalPrivate,
    EnterpriseDPA,
    SyntheticOnly,
}

impl DataTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalPrivate => "LocalPrivate",
            Self::EnterpriseDPA => "EnterpriseDPA",
            Self::SyntheticOnly => "SyntheticOnly",
        }
    }
}

/// Closed routing mode for an organ's stimulus subscription (`[[subscribes]]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    Ignore,
    ListenPassively,
    RunWorkflow,
    WakeFractalRouter,
    InvokeOrgan,
}

impl RouteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::ListenPassively => "listen_passively",
            Self::RunWorkflow => "run_workflow",
            Self::WakeFractalRouter => "wake_fractal_router",
            Self::InvokeOrgan => "invoke_organ",
        }
    }
}

/// Top-level `alex-organ.toml` manifest (`alex.organ.manifest.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganManifest {
    pub schema: String,
    pub organ: OrganMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<OrganSignature>,
    #[serde(default)]
    pub requires: OrganRequires,
    pub provides: OrganProvides,
    #[serde(default)]
    pub subscribes: Vec<OrganSubscription>,
    pub teardown: OrganTeardownConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganMetadata {
    pub id: String,
    pub version: String,
    pub display_name: String,
    pub description: String,
    pub license: String,
    #[serde(default)]
    pub data_tier: DataTier,
    pub substrate_model: String,
    pub substrate_revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganSignature {
    pub domain: String,
    pub algorithm: String,
    pub publisher_pks_hash: String,
    pub publisher_pubkey_hex: String,
    pub manifest_sha256: String,
    pub sig_hex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganRequires {
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub optional_capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganProvides {
    pub workflows_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_manifest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompts_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets_sha256: Option<String>,
    /// Cryptographic SHA-256 digest (`sha256:<64-hex>`) of the `assets_sha256` (`SHA256SUMS`)
    /// file, bound into the canonical signed manifest so tampering with assets + `SHA256SUMS`
    /// together always invalidates the Ed25519 signature!
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets_sha256_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expert_slice: Option<ExpertSliceSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpertSliceSpec {
    #[serde(default)]
    pub enabled: bool,
    pub adapter: String,
    pub release_dir: String,
    pub anchor_file: String,
    pub expected_release_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganSubscription {
    pub id: String,
    pub topics: Vec<String>,
    pub priority: u16,
    pub route_mode: RouteMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_id: Option<String>,
    #[serde(default = "default_effort")]
    pub default_effort: String,
    #[serde(default)]
    pub declared_workflows: Vec<String>,
    #[serde(default)]
    pub debounce_ms: u64,
}

fn default_effort() -> String {
    "off".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganTeardownConfig {
    pub policy: String,
    pub drain_timeout_ms: u64,
    #[serde(default = "default_true")]
    pub rollback_expert_on_detach: bool,
}

fn default_true() -> bool {
    true
}

/// Host verification policy for `verify_organ_directory` / `attach`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganVerificationPolicy {
    /// Pinned 32-byte Ed25519 publisher public keys (64-hex each). Required in production mode.
    pub pinned_pubkeys_hex: Vec<String>,
    /// Explicit local dev opt-in to attach unsigned local directories (default: `false`).
    pub allow_unsigned_dev: bool,
    /// When `true` (production / public billing), unsigned organs are ALWAYS refused even if
    /// `allow_unsigned_dev` is set.
    pub public_billing_mode: bool,
}

impl Default for OrganVerificationPolicy {
    fn default() -> Self {
        Self {
            pinned_pubkeys_hex: Vec::new(),
            allow_unsigned_dev: false,
            public_billing_mode: true,
        }
    }
}

impl OrganVerificationPolicy {
    pub fn local_unsigned_dev() -> Self {
        Self {
            pinned_pubkeys_hex: Vec::new(),
            allow_unsigned_dev: true,
            public_billing_mode: false,
        }
    }

    pub fn pinned(pubkeys_hex: Vec<String>) -> Self {
        Self {
            pinned_pubkeys_hex: pubkeys_hex,
            allow_unsigned_dev: false,
            public_billing_mode: true,
        }
    }

    pub fn requires_signature(&self) -> bool {
        self.public_billing_mode || !self.allow_unsigned_dev
    }
}

/// On-disk public key descriptor produced by `alex-organ keygen`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherPublicKeyFile {
    pub schema: String,
    pub algorithm: String,
    pub publisher_pubkey_hex: String,
    pub publisher_pks_hash: String,
}

/// Immutable, cryptographically verified asset bytes captured through anchored directory FDs
/// during `verify_organ_directory` so `OrganHost` consumes verified content without reopening
/// mutable filesystem paths.
///
/// Custom `Debug` omits raw file contents so debug-logging errors or handles never discloses
/// prompt/workflow/tool payload bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedAssetSnapshot {
    files: BTreeMap<String, Vec<u8>>,
}

impl std::fmt::Debug for VerifiedAssetSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let total_bytes: usize = self.files.values().map(Vec::len).sum();
        f.debug_struct("VerifiedAssetSnapshot")
            .field("file_count", &self.files.len())
            .field("total_bytes", &total_bytes)
            .finish()
    }
}

impl VerifiedAssetSnapshot {
    pub fn get(&self, rel_path: &str) -> Option<&[u8]> {
        self.files.get(rel_path).map(Vec::as_slice)
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }
}

impl OrganManifest {
    /// Strict static structural validation of all manifest fields (fail-closed).
    pub fn validate_schema(&self) -> Result<()> {
        if self.schema != ORGAN_MANIFEST_SCHEMA_V1 {
            bail!(
                "unsupported organ manifest schema `{}` (expected `{ORGAN_MANIFEST_SCHEMA_V1}`)",
                self.schema
            );
        }
        if !is_valid_organ_id(&self.organ.id) {
            bail!(
                "invalid or reserved organ.id `{}` (expected non-reserved ^[a-z0-9][a-z0-9._-]{{0,63}}$ without `..`)",
                self.organ.id
            );
        }
        if !is_valid_semver(&self.organ.version) || self.organ.version.len() > 128 {
            bail!("invalid SemVer 2.0.0 organ.version `{}` (must be valid SemVer and <= 128 bytes)", self.organ.version);
        }
        if !has_non_whitespace_char(&self.organ.display_name) || self.organ.display_name.len() > 128 {
            bail!("organ.display_name must be non-empty and <= 128 bytes");
        }
        if !has_non_whitespace_char(&self.organ.description) || self.organ.description.len() > 1024 {
            bail!("organ.description must be non-empty and <= 1024 bytes");
        }
        if !has_non_whitespace_char(&self.organ.license) || self.organ.license.len() > 128 {
            bail!("organ.license must be non-empty and <= 128 bytes");
        }
        if !has_non_whitespace_char(&self.organ.substrate_model)
            || self.organ.substrate_model.len() > 256
        {
            bail!("organ.substrate_model must be non-empty and <= 256 bytes");
        }
        if !is_hex_len(&self.organ.substrate_revision, 40) {
            bail!(
                "organ.substrate_revision `{}` must be a pinned 40-char lowercase hex SHA",
                self.organ.substrate_revision
            );
        }

        // Spatial Coeffects (`[requires]`).
        validate_capability_list("requires.capabilities", &self.requires.capabilities)?;
        validate_capability_list(
            "requires.optional_capabilities",
            &self.requires.optional_capabilities,
        )?;

        // Provides relative paths (structural check before anchored directory walk).
        validate_relative_path_str("provides.workflows_dir", &self.provides.workflows_dir)?;
        if let Some(p) = self.provides.tools_manifest.as_deref() {
            validate_relative_path_str("provides.tools_manifest", p)?;
        }
        if let Some(p) = self.provides.prompts_dir.as_deref() {
            validate_relative_path_str("provides.prompts_dir", p)?;
        }
        if let Some(p) = self.provides.memory_schema.as_deref() {
            validate_relative_path_str("provides.memory_schema", p)?;
        }
        if let Some(p) = self.provides.assets_sha256.as_deref() {
            validate_relative_path_str("provides.assets_sha256", p)?;
        }
        if let Some(dig) = self.provides.assets_sha256_digest.as_deref() {
            if self.provides.assets_sha256.is_none() {
                bail!("provides.assets_sha256_digest requires provides.assets_sha256");
            }
            validate_sha256_prefixed("provides.assets_sha256_digest", dig)?;
        }
        if let Some(es) = &self.provides.expert_slice {
            if !ALLOWED_EXPERT_ADAPTERS.contains(&es.adapter.as_str()) {
                bail!(
                    "provides.expert_slice.adapter `{}` is not supported (expected one of {:?})",
                    es.adapter,
                    ALLOWED_EXPERT_ADAPTERS
                );
            }
            validate_relative_path_str("provides.expert_slice.release_dir", &es.release_dir)?;
            validate_relative_path_str("provides.expert_slice.anchor_file", &es.anchor_file)?;
            validate_expert_release_digest(
                "provides.expert_slice.expected_release_digest",
                &es.expected_release_digest,
            )?;
        }

        // Subscriptions (`[[subscribes]]`).
        if self.subscribes.len() > MAX_SUBSCRIPTIONS {
            bail!(
                "subscribes len={} exceeds max {MAX_SUBSCRIPTIONS}",
                self.subscribes.len()
            );
        }
        let mut seen_sub_ids = BTreeSet::new();
        for sub in &self.subscribes {
            if !is_valid_identifier(&sub.id) {
                bail!("invalid subscribes.id `{}`", sub.id);
            }
            if !seen_sub_ids.insert(sub.id.clone()) {
                bail!("duplicate subscribes.id `{}`", sub.id);
            }
            if sub.topics.is_empty() || sub.topics.len() > MAX_TOPICS_PER_SUBSCRIPTION {
                bail!(
                    "subscribes `{}` topics len={} must be 1..={MAX_TOPICS_PER_SUBSCRIPTION}",
                    sub.id,
                    sub.topics.len()
                );
            }
            for topic in &sub.topics {
                if !is_valid_topic_pattern(topic) {
                    bail!("subscribes `{}` has invalid topic glob `{topic}`", sub.id);
                }
            }
            if sub.priority > MAX_SUBSCRIPTION_PRIORITY {
                bail!(
                    "subscribes `{}` priority={} exceeds max {MAX_SUBSCRIPTION_PRIORITY}",
                    sub.id,
                    sub.priority
                );
            }
            if sub.debounce_ms > MAX_DEBOUNCE_MS {
                bail!(
                    "subscribes `{}` debounce_ms={} exceeds max {MAX_DEBOUNCE_MS}",
                    sub.id,
                    sub.debounce_ms
                );
            }
            if !matches!(sub.default_effort.as_str(), "off" | "low" | "high" | "xhigh") {
                bail!(
                    "subscribes `{}` has invalid default_effort `{}` (expected off|low|high|xhigh)",
                    sub.id,
                    sub.default_effort
                );
            }
            if sub.declared_workflows.len() > MAX_DECLARED_WORKFLOWS {
                bail!(
                    "subscribes `{}` declared_workflows len={} exceeds max {MAX_DECLARED_WORKFLOWS}",
                    sub.id,
                    sub.declared_workflows.len()
                );
            }
            let mut seen_wf = BTreeSet::new();
            for wf in &sub.declared_workflows {
                if wf.trim().is_empty() || wf != wf.trim() {
                    bail!(
                        "subscribes `{}` declared_workflows contains blank or whitespace-padded ID `{wf}`",
                        sub.id
                    );
                }
                if !seen_wf.insert(wf.clone()) {
                    bail!(
                        "subscribes `{}` declared_workflows contains duplicate ID `{wf}`",
                        sub.id
                    );
                }
            }
            match sub.route_mode {
                RouteMode::RunWorkflow => {
                    let wf = sub.workflow_id.as_deref().unwrap_or("");
                    if wf.trim().is_empty() || wf != wf.trim() {
                        bail!(
                            "subscribes `{}` with route_mode=run_workflow requires exact non-empty workflow_id",
                            sub.id
                        );
                    }
                }
                RouteMode::InvokeOrgan => {
                    let h = sub.handler_id.as_deref().unwrap_or("");
                    if h.trim().is_empty() || h != h.trim() {
                        bail!(
                            "subscribes `{}` with route_mode=invoke_organ requires exact non-empty handler_id",
                            sub.id
                        );
                    }
                }
                _ => {
                    if let Some(wf) = sub.workflow_id.as_deref()
                        && (wf.trim().is_empty() || wf != wf.trim())
                    {
                        bail!("subscribes `{}` workflow_id must be exact non-empty when set", sub.id);
                    }
                    if let Some(h) = sub.handler_id.as_deref()
                        && (h.trim().is_empty() || h != h.trim())
                    {
                        bail!("subscribes `{}` handler_id must be exact non-empty when set", sub.id);
                    }
                }
            }
        }

        // Temporal Inverse (`[teardown]`).
        if self.teardown.policy != "lifo_strict" {
            bail!(
                "teardown.policy `{}` unsupported (must be `lifo_strict`)",
                self.teardown.policy
            );
        }
        if self.teardown.drain_timeout_ms == 0 || self.teardown.drain_timeout_ms > MAX_DRAIN_TIMEOUT_MS {
            bail!(
                "teardown.drain_timeout_ms={} out of bounds (must be 1..={MAX_DRAIN_TIMEOUT_MS})",
                self.teardown.drain_timeout_ms
            );
        }

        Ok(())
    }
}

/// Compute the deterministic canonical SHA-256 digest of an [`OrganManifest`] with `[signature]`
/// omitted (`SHA-256(canonical_json_bytes)` per RFC 0006 §2.1), returning `(raw_32_bytes, "sha256:<64-hex>")`.
///
/// Domain separation (`"alex.organ.manifest.v1\0" || digest_raw`) is applied strictly when
/// constructing the Ed25519 signing message.
pub fn canonical_manifest_sha256(manifest: &OrganManifest) -> Result<([u8; 32], String)> {
    let mut unsigned = manifest.clone();
    unsigned.signature = None;
    let val = serde_json::to_value(&unsigned)?;
    let canon = canonicalize_json_value(&val);
    let bytes = serde_json::to_vec(&canon)?;
    let dig: [u8; 32] = Sha256::digest(&bytes).into();
    Ok((dig, format!("sha256:{}", hex_encode(&dig))))
}

/// Generate a fresh Ed25519 publisher keypair (`aws-lc-rs`) writing the public key descriptor JSON
/// and `0600` private PKCS#8 DER hex key file (never logs key bytes).
///
/// Refuses same-file destinations and refuses overwriting existing key files (`O_CREAT | O_EXCL`),
/// cleaning up the secret key if creating the public descriptor fails so no existing key is ever
/// clobbered or left mismatched.
pub fn generate_ed25519_keypair_files(
    out_pub: &Path,
    out_sec: &Path,
) -> Result<PublisherPublicKeyFile> {
    if paths_refer_to_same_destination(out_pub, out_sec)? {
        bail!(
            "refusing keygen with identical public and secret output paths ({} == {})",
            out_pub.display(),
            out_sec.display()
        );
    }
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
        .map_err(|_| anyhow!("generating Ed25519 keypair via aws-lc-rs"))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("parsing generated Ed25519 PKCS#8"))?;
    let pub_bytes = kp.public_key().as_ref();
    let pub_hex = hex_encode(pub_bytes);
    let pks_hash = format!("sha256:{}", hex_encode(&Sha256::digest(pub_bytes)));

    let pub_file = PublisherPublicKeyFile {
        schema: ORGAN_MANIFEST_SCHEMA_V1.into(),
        algorithm: "ed25519".into(),
        publisher_pubkey_hex: pub_hex,
        publisher_pks_hash: pks_hash,
    };
    let pub_json = serde_json::to_vec_pretty(&pub_file)?;
    let sec_hex = hex_encode(pkcs8.as_ref());

    // Create secret key strictly exclusively (`O_CREAT | O_EXCL`, 0600) — never clobbers existing!
    write_new_file_exclusive(out_sec, sec_hex.as_bytes(), true)?;
    if let Err(err) = write_new_file_exclusive(out_pub, &pub_json, false) {
        if let Err(rm_err) = fs::remove_file(out_sec)
            && rm_err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(err.context(format!(
                "additionally failed to remove newly created secret key {} during rollback: {rm_err}",
                out_sec.display()
            )));
        }
        return Err(err);
    }
    Ok(pub_file)
}

fn paths_refer_to_same_destination(a: &Path, b: &Path) -> Result<bool> {
    if a == b {
        return Ok(true);
    }
    let Some(a_name) = a.file_name() else {
        bail!("output path `{}` must name a file", a.display());
    };
    let Some(b_name) = b.file_name() else {
        bail!("output path `{}` must name a file", b.display());
    };
    let a_parent = match a.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let b_parent = match b.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a_parent), fs::canonicalize(b_parent)) {
        return Ok(ca == cb && a_name == b_name);
    }
    Ok(false)
}

fn write_new_file_exclusive(path: &Path, data: &[u8], private_0600: bool) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    let mode: u32 = if private_0600 { 0o600 } else { 0o644 };
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).with_context(|| {
        format!(
            "creating new key file {} (refusing to overwrite existing file)",
            path.display()
        )
    })?;
    // Explicitly enforce final mode on the opened FD (immune to restrictive process umasks).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(mode)) {
            drop(file);
            let mut base_err = anyhow::Error::new(err)
                .context(format!("setting permissions {:04o} on {}", mode, path.display()));
            if let Err(rm_err) = fs::remove_file(path)
                && rm_err.kind() != std::io::ErrorKind::NotFound
            {
                base_err = base_err.context(format!(
                    "additionally failed to unlink partial key file {} during rollback: {rm_err}",
                    path.display()
                ));
            }
            return Err(base_err);
        }
    }
    if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let mut base_err = anyhow::Error::new(err)
            .context(format!("writing/syncing key file {}", path.display()));
        if let Err(rm_err) = fs::remove_file(path)
            && rm_err.kind() != std::io::ErrorKind::NotFound
        {
            base_err = base_err.context(format!(
                "additionally failed to unlink partial key file {} during rollback: {rm_err}",
                path.display()
            ));
        }
        return Err(base_err);
    }
    Ok(())
}

pub fn load_public_key_file(path: &Path) -> Result<PublisherPublicKeyFile> {
    let bytes = read_regular_file_capped(path, MAX_MANIFEST_BYTES)?;
    let parsed: PublisherPublicKeyFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing publisher public key {}", path.display()))?;
    if parsed.schema != ORGAN_MANIFEST_SCHEMA_V1 {
        bail!(
            "unsupported publisher public key schema `{}` (expected `{ORGAN_MANIFEST_SCHEMA_V1}`)",
            parsed.schema
        );
    }
    if parsed.algorithm != "ed25519" {
        bail!("unsupported publisher key algorithm `{}`", parsed.algorithm);
    }
    let pk_bytes = hex_decode_exact(&parsed.publisher_pubkey_hex, 32)?;
    let expected_hash = format!("sha256:{}", hex_encode(&Sha256::digest(&pk_bytes)));
    if parsed.publisher_pks_hash != expected_hash {
        bail!("publisher_pks_hash does not match publisher_pubkey_hex");
    }
    Ok(parsed)
}

/// Sign an [`OrganManifest`] in memory (callers signing a directory should prefer
/// [`sign_organ_directory`] which also computes & binds `provides.assets_sha256_digest`).
pub fn sign_organ_manifest(
    manifest: &OrganManifest,
    sign_key_path: &Path,
) -> Result<OrganManifest> {
    manifest.validate_schema()?;
    let key_bytes = read_regular_file_capped(sign_key_path, 16 * 1024)?;
    let key_hex = std::str::from_utf8(&key_bytes)
        .context("reading Ed25519 signing key file")?
        .trim();
    let pkcs8 = hex_decode_vec(key_hex)?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| anyhow!("loading Ed25519 signing key from {}", sign_key_path.display()))?;

    let (digest_raw, digest_prefixed) = canonical_manifest_sha256(manifest)?;
    let signing_msg = build_signing_message(&digest_raw);
    let sig = kp.sign(&signing_msg);

    let pub_bytes = kp.public_key().as_ref();
    let pks_hash = format!("sha256:{}", hex_encode(&Sha256::digest(pub_bytes)));

    let mut signed = manifest.clone();
    signed.signature = Some(OrganSignature {
        domain: ORGAN_MANIFEST_SCHEMA_V1.into(),
        algorithm: "ed25519".into(),
        publisher_pks_hash: pks_hash,
        publisher_pubkey_hex: hex_encode(pub_bytes),
        manifest_sha256: digest_prefixed,
        sig_hex: hex_encode(sig.as_ref()),
    });
    Ok(signed)
}

/// Anchor-read `alex-organ.toml` and `SHA256SUMS` inside `organ_dir`, verify full asset coverage,
/// bind `provides.assets_sha256_digest`, sign with Ed25519, and atomically write the signed
/// manifest back to `organ_dir/alex-organ.toml` (symlink-safe, zero partial writes).
pub fn sign_organ_directory(organ_dir: &Path, sign_key_path: &Path) -> Result<OrganManifest> {
    let root = AnchoredDir::open_root(organ_dir)?;
    let raw_bytes = root.read_contained_file("alex-organ.toml", MAX_MANIFEST_BYTES)?;
    let raw_str = std::str::from_utf8(&raw_bytes).context("alex-organ.toml must be valid UTF-8")?;
    let mut manifest: OrganManifest =
        toml::from_str(raw_str).context("parsing alex-organ.toml")?;
    manifest.validate_schema()?;

    let sums_rel = manifest.provides.assets_sha256.clone().ok_or_else(|| {
        anyhow!("signing an organ requires `provides.assets_sha256` (e.g. `SHA256SUMS`)")
    })?;
    let sums_bytes = root.read_contained_file(&sums_rel, MAX_MANIFEST_BYTES)?;
    let sums_digest = format!("sha256:{}", hex_encode(&Sha256::digest(&sums_bytes)));
    manifest.provides.assets_sha256_digest = Some(sums_digest.clone());

    // Verify all declared assets + SHA256SUMS coverage BEFORE signing!
    let snapshot = collect_and_verify_assets(&root, &manifest, Some((&sums_bytes, &sums_digest)))?;
    if snapshot
        .paths()
        .any(|p| p.eq_ignore_ascii_case("alex-organ.toml"))
    {
        bail!(
            "SHA256SUMS must not include `alex-organ.toml` (signing mutates the manifest file and would self-invalidate)"
        );
    }

    let signed = sign_organ_manifest(&manifest, sign_key_path)?;
    let out_toml = toml::to_string_pretty(&signed)?;
    root.write_file_atomic("alex-organ.toml", out_toml.as_bytes())?;
    Ok(signed)
}

/// Full fail-closed anchored verification of an organ directory (`alex-organ.toml` + Ed25519
/// signature + bound `SHA256SUMS` digest + anchored `openat` traversal of all provided files).
pub fn verify_organ_directory(
    organ_dir: &Path,
    policy: &OrganVerificationPolicy,
) -> Result<(OrganManifest, PathBuf, String, VerifiedAssetSnapshot)> {
    let root = AnchoredDir::open_root(organ_dir)?;
    let raw_bytes = root.read_contained_file("alex-organ.toml", MAX_MANIFEST_BYTES)?;
    let raw_str = std::str::from_utf8(&raw_bytes).context("alex-organ.toml must be valid UTF-8")?;
    let manifest: OrganManifest =
        toml::from_str(raw_str).context("parsing alex-organ.toml (alex.organ.manifest.v1)")?;
    manifest.validate_schema()?;

    let (digest_raw, digest_prefixed) = canonical_manifest_sha256(&manifest)?;
    verify_manifest_signature(&manifest, &digest_raw, &digest_prefixed, policy)?;

    let must_bind_assets = manifest.signature.is_some() || policy.requires_signature();
    let sums_check = match (
        manifest.provides.assets_sha256.as_deref(),
        manifest.provides.assets_sha256_digest.as_deref(),
    ) {
        (Some(sums_rel), Some(expected_sums_digest)) => {
            let sums_bytes = root.read_contained_file(sums_rel, MAX_MANIFEST_BYTES)?;
            let actual_digest = format!("sha256:{}", hex_encode(&Sha256::digest(&sums_bytes)));
            if actual_digest != expected_sums_digest {
                bail!(
                    "bound assets_sha256_digest mismatch: manifest pins `{expected_sums_digest}`, `{sums_rel}` hashed to `{actual_digest}` (fail-closed)"
                );
            }
            Some((sums_bytes, expected_sums_digest.to_string()))
        }
        (Some(sums_rel), None) => {
            if must_bind_assets {
                bail!(
                    "signed/production organ `{}` MUST bind `provides.assets_sha256_digest` for `{sums_rel}` (fail-closed)",
                    manifest.organ.id
                );
            }
            let sums_bytes = root.read_contained_file(sums_rel, MAX_MANIFEST_BYTES)?;
            let actual_digest = format!("sha256:{}", hex_encode(&Sha256::digest(&sums_bytes)));
            Some((sums_bytes, actual_digest))
        }
        (None, _) => {
            if must_bind_assets {
                bail!(
                    "signed/production organ `{}` MUST declare `provides.assets_sha256` and `provides.assets_sha256_digest` (fail-closed)",
                    manifest.organ.id
                );
            }
            None
        }
    };

    let snapshot = collect_and_verify_assets(
        &root,
        &manifest,
        sums_check
            .as_ref()
            .map(|(bytes, dig)| (bytes.as_slice(), dig.as_str())),
    )?;

    Ok((manifest, root.canon_path().to_path_buf(), digest_prefixed, snapshot))
}

/// Walk every file in all declared `[provides]` paths via anchored directory FDs (rejecting
/// symlinks and hardlinks at every level), capture immutable bytes, and verify complete
/// `SHA256SUMS` coverage whenever `sums` is supplied.
fn collect_and_verify_assets(
    root: &AnchoredDir,
    manifest: &OrganManifest,
    sums: Option<(&[u8], &str)>,
) -> Result<VerifiedAssetSnapshot> {
    let mut required_files: BTreeSet<String> = BTreeSet::new();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    let mut visited_entries: usize = 0;

    // 1. Walk declared directories & files through anchored directory FDs under one shared budget.
    root.walk_dir_files(
        &manifest.provides.workflows_dir,
        &mut required_files,
        &mut files,
        &mut total_bytes,
        &mut visited_entries,
    )?;
    if let Some(p) = manifest.provides.tools_manifest.as_deref() {
        root.capture_single_file(
            p,
            &mut required_files,
            &mut files,
            &mut total_bytes,
            &mut visited_entries,
        )?;
    }
    if let Some(p) = manifest.provides.prompts_dir.as_deref() {
        root.walk_dir_files(
            p,
            &mut required_files,
            &mut files,
            &mut total_bytes,
            &mut visited_entries,
        )?;
    }
    if let Some(p) = manifest.provides.memory_schema.as_deref() {
        root.capture_single_file(
            p,
            &mut required_files,
            &mut files,
            &mut total_bytes,
            &mut visited_entries,
        )?;
    }
    if let Some(es) = &manifest.provides.expert_slice
        && es.enabled
    {
        root.walk_dir_files(
            &es.release_dir,
            &mut required_files,
            &mut files,
            &mut total_bytes,
            &mut visited_entries,
        )?;
        root.capture_single_file(
            &es.anchor_file,
            &mut required_files,
            &mut files,
            &mut total_bytes,
            &mut visited_entries,
        )?;
    }

    // 2. If SHA256SUMS is present, verify EVERY entry AND enforce 100% coverage of all
    //    discovered provided assets!
    if let Some((sums_bytes, _)) = sums {
        let raw = std::str::from_utf8(sums_bytes).context("SHA256SUMS must be valid UTF-8")?;
        let mut seen_paths = BTreeSet::new();

        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((hex_dig, rel_part)) = trimmed.split_once(char::is_whitespace) else {
                bail!("malformed SHA256SUMS line {}", idx + 1);
            };
            if !is_hex_len(hex_dig, 64) {
                bail!("invalid SHA-256 hex digest on SHA256SUMS line {}", idx + 1);
            }
            let rel_path = rel_part.trim_start();
            validate_relative_path_str("SHA256SUMS entry", rel_path)?;
            if !seen_paths.insert(rel_path.to_string()) {
                bail!("duplicate asset entry `{rel_path}` in SHA256SUMS");
            }

            let content = if let Some(existing) = files.get(rel_path) {
                existing.as_slice()
            } else {
                visited_entries = visited_entries.saturating_add(1);
                if visited_entries > MAX_ASSET_FILES {
                    bail!("organ asset traversal exceeds max entry budget ({MAX_ASSET_FILES})");
                }
                let bytes = root.read_contained_file(rel_path, MAX_ASSET_FILE_BYTES)?;
                total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                if total_bytes > MAX_TOTAL_SNAPSHOT_BYTES || files.len() >= MAX_ASSET_FILES {
                    bail!("organ asset snapshot exceeds safety budget");
                }
                files.insert(rel_path.to_string(), bytes);
                files.get(rel_path).unwrap().as_slice()
            };
            let actual = hex_encode(&Sha256::digest(content));
            if actual != hex_dig {
                bail!("SHA256SUMS mismatch for `{rel_path}`: expected `{hex_dig}`, got `{actual}`");
            }
        }

        if seen_paths.is_empty() {
            bail!("SHA256SUMS declared zero asset entries (fail-closed)");
        }
        for req_file in &required_files {
            if !seen_paths.contains(req_file) {
                bail!(
                    "provided asset `{req_file}` is not covered by SHA256SUMS (fail-closed)"
                );
            }
        }
    }

    Ok(VerifiedAssetSnapshot { files })
}

fn verify_manifest_signature(
    manifest: &OrganManifest,
    digest_raw: &[u8; 32],
    digest_prefixed: &str,
    policy: &OrganVerificationPolicy,
) -> Result<()> {
    let Some(sig) = &manifest.signature else {
        if policy.public_billing_mode {
            bail!(
                "refusing unsigned organ `{}` in public/production mode (fail-closed)",
                manifest.organ.id
            );
        }
        if !policy.allow_unsigned_dev {
            bail!(
                "refusing unsigned organ `{}` without explicit `--allow-unsigned-dev`",
                manifest.organ.id
            );
        }
        return Ok(());
    };

    if sig.domain != ORGAN_MANIFEST_SCHEMA_V1 {
        bail!(
            "invalid signature.domain `{}` (expected `{ORGAN_MANIFEST_SCHEMA_V1}`)",
            sig.domain
        );
    }
    if sig.algorithm != "ed25519" {
        bail!("unsupported signature.algorithm `{}` (expected `ed25519`)", sig.algorithm);
    }
    if sig.manifest_sha256 != digest_prefixed {
        bail!(
            "manifest_sha256 mismatch: manifest claims `{}`, computed `{digest_prefixed}`",
            sig.manifest_sha256
        );
    }

    let pub_bytes = hex_decode_exact(&sig.publisher_pubkey_hex, 32)
        .context("decoding signature.publisher_pubkey_hex")?;
    let computed_pks_hash = format!("sha256:{}", hex_encode(&Sha256::digest(&pub_bytes)));
    if sig.publisher_pks_hash != computed_pks_hash {
        bail!("signature.publisher_pks_hash does not match publisher_pubkey_hex");
    }

    if policy.pinned_pubkeys_hex.is_empty() {
        if policy.requires_signature() {
            bail!(
                "no pinned publisher public key configured (pass --pubkey or ALEX_ORGAN_PUBKEY_HEX; fail-closed)"
            );
        }
    } else {
        let normalized = sig.publisher_pubkey_hex.to_ascii_lowercase();
        if !policy
            .pinned_pubkeys_hex
            .iter()
            .any(|k| k.trim().eq_ignore_ascii_case(&normalized))
        {
            bail!(
                "organ publisher key `{}` is not in host pinned_pubkeys (fail-closed)",
                sig.publisher_pks_hash
            );
        }
    }

    let sig_bytes = hex_decode_exact(&sig.sig_hex, 64).context("decoding signature.sig_hex")?;
    let signing_msg = build_signing_message(digest_raw);
    let pk = UnparsedPublicKey::new(&ED25519, &pub_bytes);
    pk.verify(&signing_msg, &sig_bytes)
        .map_err(|_| anyhow!("Ed25519 signature verification failed for organ `{}`", manifest.organ.id))?;
    Ok(())
}

fn build_signing_message(digest_raw: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(ORGAN_MANIFEST_SCHEMA_V1.len() + 1 + 32);
    msg.extend_from_slice(ORGAN_MANIFEST_SCHEMA_V1.as_bytes());
    msg.push(0);
    msg.extend_from_slice(digest_raw);
    msg
}

/// Directory-FD anchored root handle eliminating path-reopen symlink TOCTOU on Unix via `openat`.
struct AnchoredDir {
    canon_root: PathBuf,
    #[cfg(unix)]
    root_fd: std::os::fd::OwnedFd,
}

impl AnchoredDir {
    fn open_root(organ_dir: &Path) -> Result<Self> {
        let root_meta = fs::symlink_metadata(organ_dir)
            .with_context(|| format!("inspecting organ directory {}", organ_dir.display()))?;
        if root_meta.file_type().is_symlink() {
            bail!("refusing symlink organ root directory {}", organ_dir.display());
        }
        if !root_meta.file_type().is_dir() {
            bail!("organ root {} is not a directory", organ_dir.display());
        }
        let canon_root = fs::canonicalize(organ_dir)
            .with_context(|| format!("canonicalizing organ root {}", organ_dir.display()))?;

        #[cfg(unix)]
        let root_fd = {
            use std::ffi::CString;
            use std::os::fd::FromRawFd as _;
            use std::os::unix::ffi::OsStrExt as _;
            let c_path = CString::new(organ_dir.as_os_str().as_bytes())
                .context("organ root contains NUL byte")?;
            let fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("opening anchored organ root {}", organ_dir.display()));
            }
            unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
        };

        Ok(Self {
            canon_root,
            #[cfg(unix)]
            root_fd,
        })
    }

    fn canon_path(&self) -> &Path {
        &self.canon_root
    }

    fn open_contained_file(&self, rel: &str) -> Result<File> {
        validate_relative_path_str("path", rel)?;
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
            use std::os::unix::ffi::OsStrExt as _;
            use std::os::unix::fs::MetadataExt as _;

            let comps: Vec<&std::ffi::OsStr> = Path::new(rel)
                .components()
                .map(|c| match c {
                    Component::Normal(s) => Ok(s),
                    _ => bail!("non-normal component in `{rel}`"),
                })
                .collect::<Result<Vec<_>>>()?;
            if comps.is_empty() {
                bail!("empty relative path");
            }
            let mut held: Option<OwnedFd> = None;
            let mut cur_fd = self.root_fd.as_raw_fd();
            for dir_seg in &comps[..comps.len() - 1] {
                let c_seg = CString::new(dir_seg.as_bytes()).context("invalid path segment")?;
                let next_fd = unsafe {
                    libc::openat(
                        cur_fd,
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if next_fd < 0 {
                    return Err(std::io::Error::last_os_error())
                        .with_context(|| format!("traversing anchored directory `{rel}`"));
                }
                let owned = unsafe { OwnedFd::from_raw_fd(next_fd) };
                cur_fd = owned.as_raw_fd();
                held = Some(owned);
            }
            let c_leaf = CString::new(comps[comps.len() - 1].as_bytes())
                .context("invalid leaf segment")?;
            let leaf_fd = unsafe {
                libc::openat(
                    cur_fd,
                    c_leaf.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            drop(held);
            if leaf_fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("opening anchored file `{rel}`"));
            }
            let file = unsafe { File::from_raw_fd(leaf_fd) };
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                bail!("refusing non-regular file `{rel}` inside organ root");
            }
            if meta.nlink() > 1 {
                bail!("refusing hard-linked file `{rel}` (nlink={}) inside organ root", meta.nlink());
            }
            Ok(file)
        }
        #[cfg(not(unix))]
        {
            let full = self.canon_root.join(rel);
            let canon = fs::canonicalize(&full)?;
            if !canon.starts_with(&self.canon_root) {
                bail!("path `{rel}` escapes organ root");
            }
            let file = File::open(&canon)?;
            if !file.metadata()?.file_type().is_file() {
                bail!("refusing non-regular file `{rel}`");
            }
            Ok(file)
        }
    }

    fn read_contained_file(&self, rel: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let file = self.open_contained_file(rel)?;
        let mut buf = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .with_context(|| format!("reading `{rel}`"))?;
        if (buf.len() as u64) > max_bytes {
            bail!("file `{rel}` exceeds max size cap ({max_bytes} bytes)");
        }
        Ok(buf)
    }

    fn capture_single_file(
        &self,
        rel: &str,
        required_files: &mut BTreeSet<String>,
        files: &mut BTreeMap<String, Vec<u8>>,
        total_bytes: &mut u64,
        visited_entries: &mut usize,
    ) -> Result<()> {
        self.capture_single_file_inner(rel, required_files, files, total_bytes, visited_entries, true)
    }

    fn capture_single_file_inner(
        &self,
        rel: &str,
        required_files: &mut BTreeSet<String>,
        files: &mut BTreeMap<String, Vec<u8>>,
        total_bytes: &mut u64,
        visited_entries: &mut usize,
        charge_visit: bool,
    ) -> Result<()> {
        validate_relative_path_str("asset", rel)?;
        required_files.insert(rel.to_string());
        if !files.contains_key(rel) {
            if charge_visit {
                *visited_entries = visited_entries.saturating_add(1);
                if *visited_entries > MAX_ASSET_FILES {
                    bail!("organ asset traversal exceeds max entry budget ({MAX_ASSET_FILES})");
                }
            }
            let bytes = self.read_contained_file(rel, MAX_ASSET_FILE_BYTES)?;
            *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if *total_bytes > MAX_TOTAL_SNAPSHOT_BYTES || files.len() >= MAX_ASSET_FILES {
                bail!("organ asset snapshot exceeds safety budget");
            }
            files.insert(rel.to_string(), bytes);
        }
        Ok(())
    }

    fn walk_dir_files(
        &self,
        rel_dir: &str,
        required_files: &mut BTreeSet<String>,
        files: &mut BTreeMap<String, Vec<u8>>,
        total_bytes: &mut u64,
        visited_entries: &mut usize,
    ) -> Result<()> {
        validate_relative_path_str("dir", rel_dir)?;
        #[cfg(unix)]
        {
            let start_fd = self.open_anchored_dir_fd(rel_dir)?;
            self.walk_anchored_dir_fd(
                start_fd,
                rel_dir,
                0,
                required_files,
                files,
                total_bytes,
                visited_entries,
            )
        }
        #[cfg(not(unix))]
        {
            let abs_dir = self.canon_root.join(rel_dir);
            let mut stack = vec![(abs_dir, rel_dir.to_string(), 0usize)];
            while let Some((cur_abs, cur_rel, depth)) = stack.pop() {
                if depth > 32 {
                    bail!("organ directory `{cur_rel}` exceeds maximum nesting depth (32)");
                }
                for entry in fs::read_dir(&cur_abs)
                    .with_context(|| format!("listing directory `{cur_rel}`"))?
                {
                    let entry = entry?;
                    // Charge every enumerated child once (matching Unix walk), including overlapping walks.
                    *visited_entries = visited_entries.saturating_add(1);
                    if *visited_entries > MAX_ASSET_FILES {
                        bail!("organ asset traversal exceeds max entry budget ({MAX_ASSET_FILES})");
                    }
                    let name = entry
                        .file_name()
                        .into_string()
                        .map_err(|_| anyhow!("non-UTF8 filename in `{cur_rel}`"))?;
                    let child_rel = format!("{cur_rel}/{name}");
                    let ft = entry.file_type()?;
                    if ft.is_symlink() {
                        bail!("refusing symlink `{child_rel}` inside organ directory");
                    }
                    if ft.is_dir() {
                        stack.push((entry.path(), child_rel, depth + 1));
                    } else if ft.is_file() {
                        self.capture_single_file_inner(
                            &child_rel,
                            required_files,
                            files,
                            total_bytes,
                            visited_entries,
                            false,
                        )?;
                    } else {
                        bail!("refusing special/non-regular entry `{child_rel}` inside organ directory");
                    }
                }
            }
            Ok(())
        }
    }

    /// Atomically create a temporary file and rename it onto `filename` strictly relative to the
    /// anchored `root_fd` (`openat` + `renameat` on Unix — immune to concurrent root renames!).
    fn write_file_atomic(&self, filename: &str, data: &[u8]) -> Result<()> {
        validate_relative_path_str("manifest", filename)?;
        if filename.contains('/') || filename.contains('\\') {
            bail!("write_file_atomic expects a direct child filename inside root");
        }
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::fd::{AsRawFd as _, FromRawFd as _};
            let dir_fd = self.root_fd.as_raw_fd();
            let c_target = CString::new(filename).context("invalid target filename")?;

            // Refuse overwriting a symlink or non-regular file at the anchored target.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(dir_fd, c_target.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
            };
            if rc == 0 {
                let kind = st.st_mode & libc::S_IFMT;
                if kind == libc::S_IFLNK {
                    bail!("refusing to write through symlink `{filename}`");
                }
                if kind != libc::S_IFREG {
                    bail!("refusing to overwrite non-regular file `{filename}`");
                }
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(err).with_context(|| format!("fstatat target `{filename}`"));
                }
            }

            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(
                ".{filename}.tmp.{}.{}.{}",
                std::process::id(),
                seq,
                now_nanos()
            );
            let c_tmp = CString::new(tmp_name.as_str()).context("invalid tmp filename")?;
            let tmp_fd = unsafe {
                libc::openat(
                    dir_fd,
                    c_tmp.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_NONBLOCK
                        | libc::O_CLOEXEC,
                    0o644 as libc::c_uint,
                )
            };
            if tmp_fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("creating anchored temp file `{tmp_name}`"));
            }
            let mut tmp_file = unsafe { File::from_raw_fd(tmp_fd) };
            if let Err(err) = tmp_file.write_all(data).and_then(|()| tmp_file.sync_all()) {
                drop(tmp_file);
                unsafe {
                    libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
                }
                return Err(err.into());
            }
            drop(tmp_file);
            let rename_rc = unsafe { libc::renameat(dir_fd, c_tmp.as_ptr(), dir_fd, c_target.as_ptr()) };
            if rename_rc != 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
                }
                return Err(err).with_context(|| format!("renaming `{tmp_name}` onto `{filename}`"));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            write_regular_atomic(&self.canon_root.join(filename), data, false)
        }
    }

    #[cfg(unix)]
    fn open_anchored_dir_fd(&self, rel: &str) -> Result<std::os::fd::OwnedFd> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        use std::os::unix::ffi::OsStrExt as _;
        let mut held: Option<OwnedFd> = None;
        let mut cur_fd = self.root_fd.as_raw_fd();
        for comp in Path::new(rel).components() {
            let Component::Normal(seg) = comp else {
                bail!("non-normal component in `{rel}`");
            };
            let c_seg = CString::new(seg.as_bytes()).context("invalid path segment")?;
            let next_fd = unsafe {
                libc::openat(
                    cur_fd,
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if next_fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("opening anchored directory `{rel}`"));
            }
            let owned = unsafe { OwnedFd::from_raw_fd(next_fd) };
            cur_fd = owned.as_raw_fd();
            held = Some(owned);
        }
        held.ok_or_else(|| anyhow!("empty directory path `{rel}`"))
    }

    /// Enumerate and open every child strictly relative to the retained directory FD
    /// (`fdopendir` + `fstatat(AT_SYMLINK_NOFOLLOW)` + `openat(O_NOFOLLOW | O_NONBLOCK)`),
    /// eliminating any pathname re-resolution TOCTOU across the entire tree.
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn walk_anchored_dir_fd(
        &self,
        dir_fd: std::os::fd::OwnedFd,
        rel_dir: &str,
        depth: usize,
        required_files: &mut BTreeSet<String>,
        files: &mut BTreeMap<String, Vec<u8>>,
        total_bytes: &mut u64,
        visited_entries: &mut usize,
    ) -> Result<()> {
        use std::ffi::{CStr, CString};
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        use std::os::unix::fs::MetadataExt as _;

        if depth > 32 {
            bail!("organ directory `{rel_dir}` exceeds maximum nesting depth (32)");
        }

        // Duplicate dir_fd for `fdopendir` (which consumes its FD on `closedir`), while keeping
        // `dir_fd` open for all `fstatat` / `openat` child operations.
        let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("duplicating anchored dir fd for `{rel_dir}`"));
        }
        let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
        if dir_ptr.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(dup_fd);
            }
            return Err(err).with_context(|| format!("fdopendir on `{rel_dir}`"));
        }

        struct DirGuard(*mut libc::DIR);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
        let guard = DirGuard(dir_ptr);

        let mut child_names: Vec<String> = Vec::new();
        loop {
            unsafe { clear_errno() };
            let entry = unsafe { libc::readdir(dir_ptr) };
            if entry.is_null() {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(err).with_context(|| format!("readdir on `{rel_dir}`"));
                }
                break;
            }
            let name_c = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name = name_c
                .to_str()
                .map_err(|_| anyhow!("non-UTF8 filename in `{rel_dir}`"))?;
            if name == "." || name == ".." {
                continue;
            }
            // Charge EVERY discovered entry (directories AND files) against one shared snapshot-wide budget.
            *visited_entries = visited_entries.saturating_add(1);
            if *visited_entries > MAX_ASSET_FILES {
                bail!("organ asset traversal exceeds max entry budget ({MAX_ASSET_FILES})");
            }
            child_names.push(name.to_string());
        }
        drop(guard);
        child_names.sort();

        let parent_raw = dir_fd.as_raw_fd();
        for name in child_names {
            let child_rel = format!("{rel_dir}/{name}");
            let c_name = CString::new(name.as_str()).context("invalid child filename")?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(parent_raw, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("fstatat `{child_rel}`"));
            }
            match st.st_mode & libc::S_IFMT {
                libc::S_IFLNK => bail!("refusing symlink `{child_rel}` inside organ directory"),
                libc::S_IFDIR => {
                    let sub_fd = unsafe {
                        libc::openat(
                            parent_raw,
                            c_name.as_ptr(),
                            libc::O_RDONLY
                                | libc::O_DIRECTORY
                                | libc::O_NOFOLLOW
                                | libc::O_NONBLOCK
                                | libc::O_CLOEXEC,
                        )
                    };
                    if sub_fd < 0 {
                        return Err(std::io::Error::last_os_error())
                            .with_context(|| format!("openat subdir `{child_rel}`"));
                    }
                    let owned_sub = unsafe { OwnedFd::from_raw_fd(sub_fd) };
                    self.walk_anchored_dir_fd(
                        owned_sub,
                        &child_rel,
                        depth + 1,
                        required_files,
                        files,
                        total_bytes,
                        visited_entries,
                    )?;
                }
                libc::S_IFREG => {
                    required_files.insert(child_rel.clone());
                    if !files.contains_key(&child_rel) {
                        let file_fd = unsafe {
                            libc::openat(
                                parent_raw,
                                c_name.as_ptr(),
                                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                            )
                        };
                        if file_fd < 0 {
                            return Err(std::io::Error::last_os_error())
                                .with_context(|| format!("openat file `{child_rel}`"));
                        }
                        let file = unsafe { File::from_raw_fd(file_fd) };
                        let meta = file.metadata()?;
                        if !meta.file_type().is_file() {
                            bail!("refusing non-regular file `{child_rel}`");
                        }
                        if meta.nlink() > 1 {
                            bail!(
                                "refusing hard-linked file `{child_rel}` (nlink={}) inside organ root",
                                meta.nlink()
                            );
                        }
                        let mut buf = Vec::new();
                        file.take(MAX_ASSET_FILE_BYTES.saturating_add(1))
                            .read_to_end(&mut buf)
                            .with_context(|| format!("reading `{child_rel}`"))?;
                        if (buf.len() as u64) > MAX_ASSET_FILE_BYTES {
                            bail!("file `{child_rel}` exceeds max size cap ({MAX_ASSET_FILE_BYTES} bytes)");
                        }
                        *total_bytes = total_bytes.saturating_add(buf.len() as u64);
                        if *total_bytes > MAX_TOTAL_SNAPSHOT_BYTES || files.len() >= MAX_ASSET_FILES
                        {
                            bail!("organ asset snapshot exceeds safety budget");
                        }
                        files.insert(child_rel, buf);
                    }
                }
                _ => bail!("refusing special/non-regular entry `{child_rel}` inside organ directory"),
            }
        }
        Ok(())
    }
}

/// Clear thread-local `errno` before `libc::readdir` so `NULL` unambiguously distinguishes EOF
/// (`errno == 0`) from an I/O error (`errno != 0`). Fails to compile on any unmapped Unix target
/// rather than silently becoming a no-op.
#[cfg(unix)]
unsafe fn clear_errno() {
    #[cfg(any(target_os = "linux", target_os = "l4re", target_os = "dragonfly"))]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    unsafe {
        *libc::__error() = 0;
    }
    #[cfg(any(target_os = "netbsd", target_os = "openbsd", target_os = "android"))]
    unsafe {
        *libc::__errno() = 0;
    }
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    unsafe {
        *libc::___errno() = 0;
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "l4re",
        target_os = "dragonfly",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "android",
        target_os = "illumos",
        target_os = "solaris",
    )))]
    compile_error!("unsupported Unix target for clear_errno");
}

/// Read a standalone regular file with `O_NOFOLLOW | O_NONBLOCK`, `nlink <= 1`, and strict size cap.
pub fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("opening file {}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!("refusing non-regular file {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() > 1 {
            bail!("refusing hard-linked file {} (nlink={})", path.display(), meta.nlink());
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("reading file {}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        bail!("file {} exceeds max size cap ({max_bytes} bytes)", path.display());
    }
    Ok(buf)
}

pub(crate) fn write_private_atomic(path: &Path, data: &[u8]) -> Result<()> {
    write_regular_atomic(path, data, true)
}

pub(crate) fn write_regular_atomic(path: &Path, data: &[u8], private_0600: bool) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("refusing to write through symlink {}", path.display());
        }
        if !meta.file_type().is_file() {
            bail!("refusing to overwrite non-regular file {}", path.display());
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid target filename {}", path.display()))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{fname}.tmp.{}.{}.{}",
        std::process::id(),
        seq,
        now_nanos()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mode = if private_0600 { 0o600 } else { 0o644 };
        opts.mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut tmp_file: File = opts
        .open(&tmp_path)
        .with_context(|| format!("creating temp file {}", tmp_path.display()))?;
    #[cfg(unix)]
    if private_0600 {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = tmp_file.metadata()?;
        if (meta.permissions().mode() & 0o7777) != 0o600 {
            tmp_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    if let Err(err) = tmp_file.write_all(data).and_then(|()| tmp_file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(tmp_file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn validate_capability_list(field: &str, caps: &[String]) -> Result<()> {
    if caps.len() > MAX_CAPABILITIES {
        bail!("{field} len={} exceeds max {MAX_CAPABILITIES}", caps.len());
    }
    let mut seen = BTreeSet::new();
    for cap in caps {
        if !is_valid_capability_id(cap) {
            bail!("{field} contains invalid capability ID `{cap}`");
        }
        if !seen.insert(cap.clone()) {
            bail!("{field} contains duplicate capability ID `{cap}`");
        }
    }
    Ok(())
}

fn validate_relative_path_str(field: &str, raw: &str) -> Result<()> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains("//")
    {
        bail!(
            "{field} `{raw}` must be a canonical relative POSIX path without leading/trailing/duplicate slashes or whitespace"
        );
    }
    // Reject raw `.` / `..` / empty segments BEFORE `Path::components()`, because Rust's
    // `Path::components()` normalizes away trailing `/.` segments!
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("{field} `{raw}` must not contain `.`, `..`, or empty path segments");
        }
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        bail!("{field} `{raw}` must be relative (absolute paths forbidden)");
    }
    let mut count = 0usize;
    for comp in p.components() {
        match comp {
            Component::Normal(_) => count += 1,
            Component::CurDir => bail!("{field} `{raw}` must not contain `.` segments"),
            Component::ParentDir => bail!("{field} `{raw}` must not contain `..` traversal"),
            Component::RootDir | Component::Prefix(_) => {
                bail!("{field} `{raw}` must be relative to organ root")
            }
        }
    }
    if count == 0 {
        bail!("{field} `{raw}` must reference a path inside organ root");
    }
    Ok(())
}

fn validate_sha256_prefixed(field: &str, val: &str) -> Result<()> {
    let Some(hex) = val.strip_prefix("sha256:") else {
        bail!("{field} `{val}` must start with `sha256:`");
    };
    if !is_hex_len(hex, 64) {
        bail!("{field} `{val}` must be `sha256:` followed by 64 lowercase hex chars");
    }
    Ok(())
}

/// Validate `provides.expert_slice.expected_release_digest` matching `alex-expert`'s SHA3-256
/// `release_digest` representation: either bare 64 lowercase hex chars (producer wire format) or
/// explicitly prefixed `sha3-256:<64-lowercase-hex>`. Rejects mislabeled `sha256:` digests.
fn validate_expert_release_digest(field: &str, val: &str) -> Result<()> {
    let hex = val.strip_prefix("sha3-256:").unwrap_or(val);
    if !is_hex_len(hex, 64) {
        bail!(
            "{field} `{val}` must be a 64-char lowercase SHA3-256 hex digest (optionally prefixed with `sha3-256:`)"
        );
    }
    Ok(())
}

pub fn is_valid_identifier(id: &str) -> bool {
    let b = id.as_bytes();
    if b.is_empty() || b.len() > 64 || id.contains("..") {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn is_valid_organ_id(id: &str) -> bool {
    is_valid_identifier(id) && !RESERVED_ORGAN_IDS.contains(&id)
}

pub fn is_valid_capability_id(cap: &str) -> bool {
    let b = cap.as_bytes();
    if b.is_empty() || b.len() > 96 || cap.contains("..") || cap.starts_with('.') || cap.ends_with('.') {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

/// Full strict SemVer 2.0.0 grammar validation (rejects leading zeroes like `01.2.3`,
/// trailing hyphens like `1.2.3-`, empty identifiers like `1.2.3-a..b`, and `1.2.3+`;
/// does not impose an artificial length cap — product bounds live in `validate_schema`).
pub fn is_valid_semver(v: &str) -> bool {
    if v.is_empty() {
        return false;
    }
    let (without_build, build) = match v.split_once('+') {
        Some((l, r)) => (l, Some(r)),
        None => (v, None),
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((l, r)) => (l, Some(r)),
        None => (without_build, None),
    };
    let core_parts: Vec<&str> = core.split('.').collect();
    if core_parts.len() != 3 || !core_parts.iter().all(|p| is_semver_numeric(p)) {
        return false;
    }
    if let Some(pre_str) = pre {
        if pre_str.is_empty() {
            return false;
        }
        for id in pre_str.split('.') {
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
            if id.bytes().all(|b| b.is_ascii_digit()) && !is_semver_numeric(id) {
                return false;
            }
        }
    }
    if let Some(build_str) = build {
        if build_str.is_empty() {
            return false;
        }
        for id in build_str.split('.') {
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
        }
    }
    true
}

fn is_semver_numeric(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'))
}

pub fn is_valid_topic_pattern(topic: &str) -> bool {
    if topic.is_empty() || topic.len() > 128 {
        return false;
    }
    let segs: Vec<&str> = topic.split('.').collect();
    if segs.is_empty() {
        return false;
    }
    segs.iter().all(|seg| {
        *seg == "*"
            || *seg == "**"
            || (!seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'))
    })
}

fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn has_non_whitespace_char(s: &str) -> bool {
    s.chars().any(|c| !c.is_whitespace() && c != '\u{FEFF}')
}

fn canonicalize_json_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, val) in map {
                sorted.insert(k.clone(), canonicalize_json_value(val));
            }
            let mut out = serde_json::Map::new();
            for (k, val) in sorted {
                out.insert(k, val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_vec(hex: &str) -> Result<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        bail!("hex string has odd length");
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_decode_exact(hex: &str, expected_bytes: usize) -> Result<Vec<u8>> {
    let v = hex_decode_vec(hex)?;
    if v.len() != expected_bytes {
        bail!(
            "expected {expected_bytes} bytes ({} hex chars), got {}",
            expected_bytes * 2,
            hex.len()
        );
    }
    Ok(v)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte"),
    }
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

use std::time::UNIX_EPOCH;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_semver_and_reserved_ids_fail_closed() {
        assert!(is_valid_semver("0.1.0"));
        assert!(is_valid_semver("1.2.3-alpha.1+build.42"));
        assert!(is_valid_semver(&format!("1.2.3+{}", "a".repeat(200))));
        assert!(!is_valid_semver("01.2.3"));
        assert!(!is_valid_semver("1.02.3"));
        assert!(!is_valid_semver("1.2.3-"));
        assert!(!is_valid_semver("1.2.3+"));
        assert!(!is_valid_semver("1.2.3-01"));
        assert!(!is_valid_semver("1.2.3-a..b"));

        assert!(is_valid_organ_id("my-custom-organ"));
        for reserved in [
            "auth", "update", "stop", "tui", "run", "mcp", "serve", "router", "organ", "voice",
            "vault", "expert", "workflow",
        ] {
            assert!(!is_valid_organ_id(reserved), "reserved ID `{reserved}` must be rejected");
        }

        // Expert release digest matches alex-expert's SHA3-256 format (bare 64-hex or sha3-256:).
        assert!(validate_expert_release_digest("d", &"a".repeat(64)).is_ok());
        assert!(validate_expert_release_digest("d", &format!("sha3-256:{}", "b".repeat(64))).is_ok());
        assert!(validate_expert_release_digest("d", &format!("sha256:{}", "a".repeat(64))).is_err());
        assert!(validate_expert_release_digest("d", &"A".repeat(64)).is_err());
    }

    #[test]
    fn canonical_manifest_sha256_matches_rfc0006_direct_canonical_json_vector() {
        let m = OrganManifest {
            schema: ORGAN_MANIFEST_SCHEMA_V1.into(),
            organ: OrganMetadata {
                id: "vector-organ".into(),
                version: "1.0.0".into(),
                display_name: "Vector".into(),
                description: "Independent RFC 0006 hash vector".into(),
                license: "Apache-2.0".into(),
                data_tier: DataTier::LocalPrivate,
                substrate_model: "RadixArk/Qwen4-35B-A3B-NVFP4".into(),
                substrate_revision: "b5e5f103d0413640b83981af5b9cb932fd0e6d53".into(),
            },
            signature: None,
            requires: OrganRequires::default(),
            provides: OrganProvides {
                workflows_dir: ".alex/workflows".into(),
                tools_manifest: None,
                prompts_dir: None,
                memory_schema: None,
                assets_sha256: None,
                assets_sha256_digest: None,
                expert_slice: None,
            },
            subscribes: vec![],
            teardown: OrganTeardownConfig {
                policy: "lifo_strict".into(),
                drain_timeout_ms: 5_000,
                rollback_expert_on_detach: true,
            },
        };
        let (_, prefixed) = canonical_manifest_sha256(&m).unwrap();
        // Independent pinned SHA-256 test vector computed externally over RFC 0006 canonical JSON.
        assert_eq!(
            prefixed,
            "sha256:fcd384c9785d43ab4c65a8528f17fb84876694942e01bd2d6a03becd8dd23f67",
            "canonical_manifest_sha256 must match pinned independent RFC 0006 SHA-256 vector"
        );
    }
}
