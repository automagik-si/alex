//! External host-provisioned Ed25519 trust keys, monotonic release rollback/replay protection,
//! and independent `alex.native_tool_attest.v1` signature + expiry/revocation verification.
//!
//! JS `tool_attest` v1 records (`alex_tools_js::contract::ToolAttestationRecord`) remain 100%
//! untouched and byte-exact; native tool substitutions NEVER silently inherit JS approvals.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use alex_mount_abi::{
    NATIVE_TOOL_ATTEST_DOMAIN, NativeToolAttestPayload, NativeToolAttestationRecord,
};
use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

/// External host-provisioned Ed25519 trust store scoped strictly to `(publisher, organ_id)`.
#[derive(Debug, Clone, Default)]
pub struct TrustKeyStore {
    /// Allowed lowercase 64-hex Ed25519 public keys keyed by `(publisher, organ_id)`.
    scoped_keys: BTreeMap<(String, String), BTreeSet<String>>,
    /// Revoked lowercase 64-hex Ed25519 public keys (checked fail-closed before acceptance).
    revoked_pubkeys: BTreeSet<String>,
}

impl TrustKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Authorize an Ed25519 publisher public key strictly for `(publisher, organ_id)`.
    pub fn allow_key(
        &mut self,
        publisher: impl Into<String>,
        organ_id: impl Into<String>,
        pubkey_hex: impl Into<String>,
    ) -> Result<()> {
        let key = pubkey_hex.into().to_ascii_lowercase();
        decode_hex_32(&key)?;
        self.scoped_keys
            .entry((publisher.into(), organ_id.into()))
            .or_default()
            .insert(key);
        Ok(())
    }

    pub fn revoke_pubkey(&mut self, pubkey_hex: &str) {
        self.revoked_pubkeys.insert(pubkey_hex.to_ascii_lowercase());
    }

    /// Verify that `pubkey_hex` is provisioned for `(publisher, organ_id)` and not revoked.
    pub fn verify_publisher_scope(
        &self,
        publisher: &str,
        organ_id: &str,
        pubkey_hex: &str,
    ) -> Result<()> {
        let norm = pubkey_hex.to_ascii_lowercase();
        decode_hex_32(&norm)?;
        if self.revoked_pubkeys.contains(&norm) {
            bail!("publisher Ed25519 key is revoked for ({publisher}, {organ_id})");
        }
        let Some(allowed) = self
            .scoped_keys
            .get(&(publisher.to_string(), organ_id.to_string()))
        else {
            bail!(
                "no host-provisioned Ed25519 trust keys configured for ({publisher}, {organ_id})"
            );
        };
        if !allowed.contains(&norm) {
            bail!(
                "publisher Ed25519 key is not authorized for ({publisher}, {organ_id})"
            );
        }
        Ok(())
    }

    /// Load host-provisioned Ed25519 trust keys from a host-owned JSON file:
    /// `{ "keys": [{ "publisher": "...", "organ_id": "...", "pubkey_hex": "..." }], "revoked": [...] }`.
    pub fn load_from_file(path: &std::path::Path) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct KeyEntry {
            publisher: String,
            organ_id: String,
            pubkey_hex: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct TrustFile {
            #[serde(default)]
            keys: Vec<KeyEntry>,
            #[serde(default)]
            revoked: Vec<String>,
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading host trust keys {}", path.display()))?;
        let parsed: TrustFile = serde_json::from_str(&raw)
            .with_context(|| format!("parsing host trust keys {}", path.display()))?;
        let mut store = Self::new();
        for k in parsed.keys {
            store.allow_key(k.publisher, k.organ_id, k.pubkey_hex)?;
        }
        for r in parsed.revoked {
            store.revoke_pubkey(&r);
        }
        Ok(store)
    }

    /// Return the set of active (non-revoked) allowed publisher pubkeys for `(publisher, organ_id)`.
    pub fn allowed_keys_for(&self, publisher: &str, organ_id: &str) -> Vec<String> {
        self.scoped_keys
            .get(&(publisher.to_string(), organ_id.to_string()))
            .map(|set| {
                set.iter()
                    .filter(|k| !self.revoked_pubkeys.contains(*k))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RollbackState {
    /// Durable monotonic active generation committed atomically with release state.
    #[serde(default)]
    durable_generation: u64,
    /// Highest accepted `release_sequence` per `publisher::organ_id`.
    last_sequence: BTreeMap<String, u64>,
    /// Previously seen manifest digests per `publisher::organ_id` (anti-replay).
    seen_manifest_digests: BTreeMap<String, BTreeSet<String>>,
}

/// Persistent anti-rollback, anti-replay, and durable generation state scoped by
/// `(publisher, organ_id)` and committed in a single atomic file rename.
pub struct RollbackGuard {
    path: Option<PathBuf>,
    state: Mutex<RollbackState>,
}

impl RollbackGuard {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            state: Mutex::new(RollbackState::default()),
        }
    }

    pub fn load_or_create(path: PathBuf) -> Result<Self> {
        let state = if path.is_file() {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("reading mount state {}", path.display()))?;
            serde_json::from_str(&raw)
                .with_context(|| format!("parsing mount state {}", path.display()))?
        } else {
            RollbackState::default()
        };
        Ok(Self {
            path: Some(path),
            state: Mutex::new(state),
        })
    }

    pub fn durable_generation(&self) -> u64 {
        self.state
            .lock()
            .expect("rollback guard lock")
            .durable_generation
    }

    fn write_state_atomic(path: &Path, candidate: &RollbackState) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(candidate)?;
        let mut f = fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, &bytes)?;
        f.sync_all()?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Check without mutating whether `(publisher, organ_id, release_sequence, manifest_digest)`
    /// strictly advances the monotonic release sequence and is not a replayed manifest digest.
    pub fn check_fresh(
        &self,
        publisher: &str,
        organ_id: &str,
        release_sequence: u64,
        manifest_digest: &str,
    ) -> Result<()> {
        if release_sequence == 0 {
            bail!("release_sequence must be >= 1");
        }
        let scope = format!("{publisher}::{organ_id}");
        let guard = self.state.lock().expect("rollback guard lock");
        if let Some(&prev) = guard.last_sequence.get(&scope)
            && release_sequence <= prev
        {
            bail!(
                "release rollback rejected for ({publisher}, {organ_id}): sequence {release_sequence} <= last accepted {prev}"
            );
        }
        if guard
            .seen_manifest_digests
            .get(&scope)
            .is_some_and(|seen| seen.contains(manifest_digest))
        {
            bail!(
                "replayed manifest digest `{manifest_digest}` rejected for ({publisher}, {organ_id})"
            );
        }
        Ok(())
    }

    /// Commit an accepted release sequence, manifest digest, and next durable generation
    /// transactionally in ONE single atomic file write + fsync + rename BEFORE mutating memory.
    pub fn commit_generation_and_release(
        &self,
        next_generation: u64,
        publisher: &str,
        organ_id: &str,
        release_sequence: u64,
        manifest_digest: &str,
    ) -> Result<()> {
        let scope = format!("{publisher}::{organ_id}");
        let mut guard = self.state.lock().expect("rollback guard lock");
        if next_generation <= guard.durable_generation {
            bail!(
                "non-monotonic mount generation commit rejected: {next_generation} <= {}",
                guard.durable_generation
            );
        }
        if let Some(&prev) = guard.last_sequence.get(&scope)
            && release_sequence <= prev
        {
            bail!(
                "concurrent release rollback rejected for ({publisher}, {organ_id}): sequence {release_sequence} <= {prev}"
            );
        }
        if guard
            .seen_manifest_digests
            .get(&scope)
            .is_some_and(|seen| seen.contains(manifest_digest))
        {
            bail!(
                "concurrent manifest replay rejected for ({publisher}, {organ_id})"
            );
        }
        let mut candidate = guard.clone();
        candidate.durable_generation = next_generation;
        candidate.last_sequence.insert(scope.clone(), release_sequence);
        candidate
            .seen_manifest_digests
            .entry(scope)
            .or_default()
            .insert(manifest_digest.to_string());
        if let Some(path) = &self.path {
            Self::write_state_atomic(path, &candidate)?;
        }
        *guard = candidate;
        Ok(())
    }

    /// Commit a monotonic durable generation transition (e.g. crash recovery or unmount)
    /// in the same single atomic state file.
    pub fn commit_generation(&self, next_generation: u64) -> Result<()> {
        let mut guard = self.state.lock().expect("rollback guard lock");
        if next_generation < guard.durable_generation {
            bail!(
                "non-monotonic mount generation commit rejected: {next_generation} < {}",
                guard.durable_generation
            );
        }
        let mut candidate = guard.clone();
        candidate.durable_generation = next_generation;
        if let Some(path) = &self.path {
            Self::write_state_atomic(path, &candidate)?;
        }
        *guard = candidate;
        Ok(())
    }

    /// Commit an accepted release sequence + manifest digest transactionally:
    /// writes and renames the durable file BEFORE mutating in-memory state.
    pub fn commit_accepted(
        &self,
        publisher: &str,
        organ_id: &str,
        release_sequence: u64,
        manifest_digest: &str,
    ) -> Result<()> {
        let next = self.durable_generation().saturating_add(1);
        self.commit_generation_and_release(
            next,
            publisher,
            organ_id,
            release_sequence,
            manifest_digest,
        )
    }
}

/// Independent trusted Ed25519 verifier for `alex.native_tool_attest.v1`.
///
/// Enforces domain separation (`alex.native_tool_attest.v1\0`), fresh approval binding,
/// key trust, expiry, and revocation at BOTH activation and every invocation.
#[derive(Debug, Default)]
pub struct NativeAttestationVerifier {
    /// Trusted Ed25519 public keys keyed by `signer_key_id`.
    verifier_keys: Mutex<BTreeMap<String, Vec<u8>>>,
    revoked_key_ids: Mutex<BTreeSet<String>>,
    revoked_attestation_ids: Mutex<BTreeSet<String>>,
}

impl NativeAttestationVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_trusted_signer(&self, key_id: impl Into<String>, pubkey_hex: &str) -> Result<()> {
        let raw = decode_hex_32(pubkey_hex)?;
        self.verifier_keys
            .lock()
            .expect("verifier keys lock")
            .insert(key_id.into(), raw.to_vec());
        Ok(())
    }

    /// Load independent trusted attestation verifier Ed25519 keys (and optional revocations)
    /// from an external host-owned JSON file:
    /// `{"signers": [{"key_id": "...", "pubkey_hex": "..."}], "revoked_signers": [...], "revoked_attestations": [...]}`
    /// or a flat object `{"<key_id>": "<64-hex-pubkey>"}`.
    pub fn load_signers_from_file(&self, path: &Path) -> Result<usize> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading native attestation signers {}", path.display()))?;
        let val: serde_json::Value = serde_json::from_str(&raw)
            .with_context(|| format!("parsing native attestation signers {}", path.display()))?;
        let obj = val.as_object().ok_or_else(|| {
            anyhow!(
                "attestation signers file {} must be a JSON object",
                path.display()
            )
        })?;
        let mut loaded = 0usize;
        if let Some(signers) = obj.get("signers").and_then(serde_json::Value::as_array) {
            for entry in signers {
                let key_id = entry
                    .get("key_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("attestation signer entry missing `key_id`"))?;
                let pubkey_hex = entry
                    .get("pubkey_hex")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("attestation signer entry missing `pubkey_hex`"))?;
                self.add_trusted_signer(key_id, pubkey_hex)?;
                loaded += 1;
            }
            if let Some(revs) = obj
                .get("revoked_signers")
                .and_then(serde_json::Value::as_array)
            {
                for r in revs {
                    let s = r
                        .as_str()
                        .ok_or_else(|| anyhow!("revoked_signers entry must be string"))?;
                    self.revoke_signer(s);
                }
            }
            if let Some(revs) = obj
                .get("revoked_attestations")
                .and_then(serde_json::Value::as_array)
            {
                for r in revs {
                    let s = r
                        .as_str()
                        .ok_or_else(|| anyhow!("revoked_attestations entry must be string"))?;
                    self.revoke_attestation(s);
                }
            }
        } else {
            for (key_id, pub_val) in obj {
                let pubkey_hex = pub_val.as_str().ok_or_else(|| {
                    anyhow!(
                        "attestation signer `{key_id}` in {} must map to a hex pubkey string",
                        path.display()
                    )
                })?;
                self.add_trusted_signer(key_id, pubkey_hex)?;
                loaded += 1;
            }
        }
        Ok(loaded)
    }

    pub fn revoke_signer(&self, key_id: &str) {
        self.revoked_key_ids
            .lock()
            .expect("revoked keys lock")
            .insert(key_id.to_string());
    }

    pub fn revoke_attestation(&self, attestation_id: &str) {
        self.revoked_attestation_ids
            .lock()
            .expect("revoked attestations lock")
            .insert(attestation_id.to_string());
    }

    /// Full cryptographic + payload + expiry + revocation check performed at mount activation.
    /// Returns the verified 32-byte signer public key so invocation checks bind to the exact key.
    pub fn verify_at_activation(
        &self,
        record: &NativeToolAttestationRecord,
        expected_payload: &NativeToolAttestPayload,
        expected_ref_digest: &str,
        now_ms: u64,
    ) -> Result<Vec<u8>> {
        if record.domain != NATIVE_TOOL_ATTEST_DOMAIN {
            bail!(
                "native tool attestation domain `{}` rejected (expected `{NATIVE_TOOL_ATTEST_DOMAIN}`; JS tool_attest v1 cannot be inherited)",
                record.domain
            );
        }
        if &record.payload != expected_payload {
            bail!(
                "alex.native_tool_attest.v1 payload mismatch for tool `{}` (artifact/policy/schema/grants/flags changed since approval)",
                expected_payload.tool
            );
        }
        let recomputed_digest = expected_payload.args_digest();
        if record.args_digest != recomputed_digest {
            bail!(
                "alex.native_tool_attest.v1 args_digest mismatch: expected `{recomputed_digest}`, got `{}`",
                record.args_digest
            );
        }
        if expected_ref_digest != recomputed_digest {
            bail!(
                "mounts.json attestation_refs digest mismatch for `{}`: expected `{expected_ref_digest}`, got `{recomputed_digest}`",
                expected_payload.tool
            );
        }
        if record
            .webauthn_receipt
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            bail!(
                "alex.native_tool_attest.v1 for `{}` requires a non-empty webauthn_receipt",
                expected_payload.tool
            );
        }

        let pubkey = {
            let keys = self.verifier_keys.lock().expect("verifier keys lock");
            keys.get(&record.signer_key_id).cloned().ok_or_else(|| {
                anyhow!(
                    "untrusted native attestation signer_key_id `{}`",
                    record.signer_key_id
                )
            })?
        };
        self.recheck_at_invocation(record, &pubkey, now_ms)?;

        let sig_bytes = decode_hex_64(&record.signature_hex)?;
        let signing_bytes = record.envelope_signing_bytes();
        UnparsedPublicKey::new(&ED25519, &pubkey)
            .verify(&signing_bytes, &sig_bytes)
            .map_err(|_| {
                anyhow!(
                    "invalid Ed25519 signature on alex.native_tool_attest.v1 envelope for `{}`",
                    expected_payload.tool
                )
            })?;
        Ok(pubkey)
    }

    /// Fast fail-closed trust, exact-key binding, expiry & revocation check re-run at EVERY native tool invocation.
    pub fn recheck_at_invocation(
        &self,
        record: &NativeToolAttestationRecord,
        expected_pubkey: &[u8],
        now_ms: u64,
    ) -> Result<()> {
        if record.domain != NATIVE_TOOL_ATTEST_DOMAIN {
            bail!("invalid native attestation domain `{}`", record.domain);
        }
        {
            let keys = self.verifier_keys.lock().expect("verifier keys lock");
            let Some(live_pk) = keys.get(&record.signer_key_id) else {
                bail!(
                    "native attestation signer `{}` is no longer in the trusted verifier key store",
                    record.signer_key_id
                );
            };
            if live_pk.as_slice() != expected_pubkey {
                bail!(
                    "native attestation signer `{}` public key was rotated/replaced since approval (fail-closed)",
                    record.signer_key_id
                );
            }
        }
        if self
            .revoked_key_ids
            .lock()
            .expect("revoked keys lock")
            .contains(&record.signer_key_id)
        {
            bail!(
                "native attestation signer `{}` has been revoked",
                record.signer_key_id
            );
        }
        if let Some(att_id) = record.attestation_id.as_deref()
            && self
                .revoked_attestation_ids
                .lock()
                .expect("revoked attestations lock")
                .contains(att_id)
        {
            bail!("native attestation `{att_id}` has been revoked");
        }
        if let Some(exp) = record.expires_at_ms
            && now_ms >= exp
        {
            bail!(
                "native attestation for `{}` expired at {exp} (now={now_ms})",
                record.payload.tool
            );
        }
        Ok(())
    }
}

/// Sign a canonical `alex.native_tool_attest.v1` record with an Ed25519 PKCS#8 keypair.
pub fn sign_native_tool_attestation(
    payload: NativeToolAttestPayload,
    signer_key_id: impl Into<String>,
    pkcs8_hex: &str,
    attestation_id: Option<String>,
    expires_at_ms: Option<u64>,
    webauthn_receipt: impl Into<String>,
) -> Result<(NativeToolAttestationRecord, String)> {
    let pkcs8 = decode_hex_vec(pkcs8_hex)?;
    let keypair = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| anyhow!("invalid Ed25519 PKCS#8 private key"))?;
    let pubkey_hex = encode_hex(keypair.public_key().as_ref());
    let args_digest = payload.args_digest();
    let mut record = NativeToolAttestationRecord {
        domain: NATIVE_TOOL_ATTEST_DOMAIN.into(),
        payload,
        args_digest,
        signer_key_id: signer_key_id.into(),
        signature_hex: String::new(),
        attestation_id,
        expires_at_ms,
        webauthn_receipt: Some(webauthn_receipt.into()),
    };
    let signing_bytes = record.envelope_signing_bytes();
    let sig = keypair.sign(&signing_bytes);
    record.signature_hex = encode_hex(sig.as_ref());
    Ok((record, pubkey_hex))
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(crate) fn decode_hex_vec(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("odd hex length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow!("invalid hex char"))?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow!("invalid hex char"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn decode_hex_32(s: &str) -> Result<[u8; 32]> {
    let v = decode_hex_vec(s)?;
    v.try_into()
        .map_err(|_| anyhow!("expected 32-byte (64-hex) Ed25519 key"))
}

fn decode_hex_64(s: &str) -> Result<[u8; 64]> {
    let v = decode_hex_vec(s)?;
    v.try_into()
        .map_err(|_| anyhow!("expected 64-byte (128-hex) Ed25519 signature"))
}
