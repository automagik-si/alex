//! `alex-organ.toml` manifest schema (`alex.organ.manifest.v1`), fail-closed path containment,
//! `SHA256SUMS` verification, and Ed25519 signing/verification (`aws-lc-rs`, zero `ring`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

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

pub const ALLOWED_EXPERT_ADAPTERS: &[&str] =
    &["qwen4_moe.nvfp4.v1", "qwen4_moe.nvfp4.mini.v1"];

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
                "invalid organ.id `{}` (expected ^[a-z0-9][a-z0-9._-]{{0,63}}$ without `..`)",
                self.organ.id
            );
        }
        if !is_valid_semver(&self.organ.version) {
            bail!("invalid SemVer organ.version `{}`", self.organ.version);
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

        // Provides relative paths (structural check before filesystem containment).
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
            validate_sha256_prefixed(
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
            if !is_valid_organ_id(&sub.id) {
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
                _ => {
                    if let Some(wf) = sub.workflow_id.as_deref()
                        && (wf.trim().is_empty() || wf != wf.trim())
                    {
                        bail!("subscribes `{}` workflow_id must be exact non-empty when set", sub.id);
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
/// omitted, returning `(raw_32_bytes, "sha256:<64-hex>")`.
pub fn canonical_manifest_sha256(manifest: &OrganManifest) -> Result<([u8; 32], String)> {
    let mut unsigned = manifest.clone();
    unsigned.signature = None;
    let val = serde_json::to_value(&unsigned)?;
    let canon = canonicalize_json_value(&val);
    let bytes = serde_json::to_vec(&canon)?;
    let mut h = Sha256::new();
    h.update(b"alex.organ.manifest.v1\0");
    h.update(&bytes);
    let dig: [u8; 32] = h.finalize().into();
    Ok((dig, format!("sha256:{}", hex_encode(&dig))))
}

/// Generate a fresh Ed25519 publisher keypair (`aws-lc-rs`) writing the public key descriptor JSON
/// and `0600` private PKCS#8 DER hex key file (never logs key bytes).
pub fn generate_ed25519_keypair_files(
    out_pub: &Path,
    out_sec: &Path,
) -> Result<PublisherPublicKeyFile> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
        .map_err(|_| anyhow!("generating Ed25519 keypair via aws-lc-rs"))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("parsing generated Ed25519 PKCS#8"))?;
    let pub_bytes = kp.public_key().as_ref();
    let pub_hex = hex_encode(pub_bytes);
    let mut h = Sha256::new();
    h.update(pub_bytes);
    let pks_hash = format!("sha256:{}", hex_encode(&h.finalize()));

    write_private_atomic(out_sec, hex_encode(pkcs8.as_ref()).as_bytes())?;
    let pub_file = PublisherPublicKeyFile {
        schema: ORGAN_MANIFEST_SCHEMA_V1.into(),
        algorithm: "ed25519".into(),
        publisher_pubkey_hex: pub_hex,
        publisher_pks_hash: pks_hash,
    };
    let pub_json = serde_json::to_vec_pretty(&pub_file)?;
    write_regular_atomic(out_pub, &pub_json, false)?;
    Ok(pub_file)
}

pub fn load_public_key_file(path: &Path) -> Result<PublisherPublicKeyFile> {
    let bytes = read_regular_file_capped(path, MAX_MANIFEST_BYTES)?;
    let parsed: PublisherPublicKeyFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing publisher public key {}", path.display()))?;
    if parsed.algorithm != "ed25519" {
        bail!("unsupported publisher key algorithm `{}`", parsed.algorithm);
    }
    let pk_bytes = hex_decode_exact(&parsed.publisher_pubkey_hex, 32)?;
    let mut h = Sha256::new();
    h.update(&pk_bytes);
    let expected_hash = format!("sha256:{}", hex_encode(&h.finalize()));
    if parsed.publisher_pks_hash != expected_hash {
        bail!("publisher_pks_hash does not match publisher_pubkey_hex");
    }
    Ok(parsed)
}

/// Sign an [`OrganManifest`] using an Ed25519 PKCS#8 hex key file and return the signed manifest.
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
    let mut signing_msg = Vec::with_capacity(ORGAN_MANIFEST_SCHEMA_V1.len() + 1 + 32);
    signing_msg.extend_from_slice(ORGAN_MANIFEST_SCHEMA_V1.as_bytes());
    signing_msg.push(0);
    signing_msg.extend_from_slice(&digest_raw);
    let sig = kp.sign(&signing_msg);

    let pub_bytes = kp.public_key().as_ref();
    let mut h = Sha256::new();
    h.update(pub_bytes);
    let pks_hash = format!("sha256:{}", hex_encode(&h.finalize()));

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

/// Full fail-closed verification of an organ directory (`alex-organ.toml` + signature + path
/// containment + `SHA256SUMS` asset hashes).
pub fn verify_organ_directory(
    organ_dir: &Path,
    policy: &OrganVerificationPolicy,
) -> Result<(OrganManifest, PathBuf, String, usize)> {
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

    let manifest_path = resolve_contained_path(&canon_root, "alex-organ.toml", false)?;
    let raw_bytes = read_regular_file_capped(&manifest_path, MAX_MANIFEST_BYTES)?;
    let raw_str = std::str::from_utf8(&raw_bytes).context("alex-organ.toml must be valid UTF-8")?;
    let manifest: OrganManifest =
        toml::from_str(raw_str).context("parsing alex-organ.toml (alex.organ.manifest.v1)")?;
    manifest.validate_schema()?;

    let (digest_raw, digest_prefixed) = canonical_manifest_sha256(&manifest)?;
    verify_manifest_signature(&manifest, &digest_raw, &digest_prefixed, policy)?;

    // Verify all declared relative paths exist and are strictly contained (no symlinks/hardlinks).
    let _ = resolve_contained_path(&canon_root, &manifest.provides.workflows_dir, true)?;
    if let Some(p) = manifest.provides.tools_manifest.as_deref() {
        let f = resolve_contained_path(&canon_root, p, false)?;
        let _ = read_regular_file_capped(&f, MAX_MANIFEST_BYTES)?;
    }
    if let Some(p) = manifest.provides.prompts_dir.as_deref() {
        let _ = resolve_contained_path(&canon_root, p, true)?;
    }
    if let Some(p) = manifest.provides.memory_schema.as_deref() {
        let f = resolve_contained_path(&canon_root, p, false)?;
        let _ = read_regular_file_capped(&f, MAX_MANIFEST_BYTES)?;
    }
    if let Some(es) = &manifest.provides.expert_slice
        && es.enabled
    {
        let _ = resolve_contained_path(&canon_root, &es.release_dir, true)?;
        let f = resolve_contained_path(&canon_root, &es.anchor_file, false)?;
        let _ = read_regular_file_capped(&f, MAX_MANIFEST_BYTES)?;
    }

    let verified_assets = if let Some(sums_rel) = manifest.provides.assets_sha256.as_deref() {
        let sums_path = resolve_contained_path(&canon_root, sums_rel, false)?;
        verify_sha256sums(&canon_root, &sums_path)?
    } else {
        0
    };

    Ok((manifest, canon_root, digest_prefixed, verified_assets))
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
    let mut h = Sha256::new();
    h.update(&pub_bytes);
    let computed_pks_hash = format!("sha256:{}", hex_encode(&h.finalize()));
    if sig.publisher_pks_hash != computed_pks_hash {
        bail!("signature.publisher_pks_hash does not match publisher_pubkey_hex");
    }

    // Fail-closed key pinning: never trust an arbitrary self-signed keypair unless pinned
    // (or explicitly opted into unsigned local dev).
    if policy.pinned_pubkeys_hex.is_empty() {
        if policy.public_billing_mode || !policy.allow_unsigned_dev {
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
    let mut signing_msg = Vec::with_capacity(ORGAN_MANIFEST_SCHEMA_V1.len() + 1 + 32);
    signing_msg.extend_from_slice(ORGAN_MANIFEST_SCHEMA_V1.as_bytes());
    signing_msg.push(0);
    signing_msg.extend_from_slice(digest_raw);

    let pk = UnparsedPublicKey::new(&ED25519, &pub_bytes);
    pk.verify(&signing_msg, &sig_bytes)
        .map_err(|_| anyhow!("Ed25519 signature verification failed for organ `{}`", manifest.organ.id))?;
    Ok(())
}

fn verify_sha256sums(canon_root: &Path, sums_path: &Path) -> Result<usize> {
    let raw_bytes = read_regular_file_capped(sums_path, MAX_MANIFEST_BYTES)?;
    let raw = std::str::from_utf8(&raw_bytes).context("SHA256SUMS must be valid UTF-8")?;
    let mut seen_paths = BTreeSet::new();
    let mut verified = 0usize;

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
        if rel_path.is_empty() {
            bail!("missing path on SHA256SUMS line {}", idx + 1);
        }
        if !seen_paths.insert(rel_path.to_string()) {
            bail!("duplicate asset entry `{rel_path}` in SHA256SUMS");
        }
        let full = resolve_contained_path(canon_root, rel_path, false)?;
        let content = read_regular_file_capped(&full, MAX_ASSET_FILE_BYTES)?;
        let mut h = Sha256::new();
        h.update(&content);
        let actual = hex_encode(&h.finalize());
        if actual != hex_dig {
            bail!(
                "SHA256SUMS mismatch for `{rel_path}`: expected `{hex_dig}`, got `{actual}`"
            );
        }
        verified += 1;
    }

    if verified == 0 {
        bail!("SHA256SUMS file {} declared zero asset entries", sums_path.display());
    }
    Ok(verified)
}

/// Resolve a relative path strictly inside `canon_root`, rejecting `..`, absolute paths,
/// symlinks at ANY path component, and hardlinks (`nlink > 1`) on files.
pub fn resolve_contained_path(
    canon_root: &Path,
    rel: &str,
    expect_dir: bool,
) -> Result<PathBuf> {
    validate_relative_path_str("path", rel)?;
    let mut cur = canon_root.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur)
                    .with_context(|| format!("path `{rel}` missing inside organ root"))?;
                if meta.file_type().is_symlink() {
                    bail!("refusing symlink component `{}` inside organ root", cur.display());
                }
            }
            _ => bail!("refusing non-normal path component in `{rel}`"),
        }
    }
    let canon = fs::canonicalize(&cur)
        .with_context(|| format!("canonicalizing `{rel}` inside organ root"))?;
    if !canon.starts_with(canon_root) {
        bail!("path `{rel}` escapes organ root boundary (fail-closed)");
    }
    let meta = fs::symlink_metadata(&canon)?;
    if expect_dir {
        if !meta.file_type().is_dir() {
            bail!("expected directory for `{rel}` inside organ root");
        }
    } else {
        if !meta.file_type().is_file() {
            bail!("expected regular file for `{rel}` inside organ root");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if meta.nlink() > 1 {
                bail!("refusing hard-linked file `{rel}` (nlink={}) inside organ root", meta.nlink());
            }
        }
    }
    Ok(canon)
}

/// Read a regular file with `O_NOFOLLOW | O_NONBLOCK`, `nlink <= 1`, and strict size cap.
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
    let tmp_path = parent.join(format!(
        ".{fname}.tmp.{}.{}",
        std::process::id(),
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
    if raw.is_empty() || raw != raw.trim() || raw.contains('\0') {
        bail!("{field} must be a non-empty relative path without surrounding whitespace");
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

pub fn is_valid_organ_id(id: &str) -> bool {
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

pub fn is_valid_capability_id(cap: &str) -> bool {
    let b = cap.as_bytes();
    if b.is_empty() || b.len() > 96 || cap.contains("..") || cap.starts_with('.') || cap.ends_with('.') {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn is_valid_semver(v: &str) -> bool {
    let core = v.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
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
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_decode_exact(hex: &str, expected_bytes: usize) -> Result<Vec<u8>> {
    let v = hex_decode_vec(hex)?;
    if v.len() != expected_bytes {
        bail!("expected {expected_bytes} bytes ({} hex chars), got {}", expected_bytes * 2, hex.len());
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
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}
