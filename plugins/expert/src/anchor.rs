//! External fail-closed `ChannelAnchor`, keypair file hygiene (`0600`), and atomic `current` symlink swap.
//!
//! Security invariants (Shaka Job 52C §2.3–§2.5):
//! - `ChannelAnchor` MUST live strictly outside `--store` (enforced via `alex-vault`'s
//!   `ensure_path_outside_vault_dir`, covering symlinks, dangling symlinks, and `..` traversal).
//! - Missing anchor fails closed; created ONLY by `anchor init`.
//! - Persisted atomically mode `0600` via `alex_vault::store::write_private_atomic`.
//! - `highest_seq` is strictly monotonic (never decremented by `rollback`).
//! - Secret signing keys are written mode `0600` via `write_private_atomic` and read ONLY via
//!   `--sign-key-file <PATH>` into `Zeroizing` memory.

use crate::statement::{StatementError, decode_hex_32, validate_channel_name};
use alex_vault::crypto::{
    CryptoError, PqcSigningPublicKeys, PqcSigningSecretBundle, PqcSigningSecretKeys,
    generate_pqc_signing_keypairs, hex_lower, random_bytes_32,
};
use alex_vault::store::{VaultError, ensure_path_outside_vault_dir, write_private_atomic};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const ANCHOR_FORMAT_VERSION: u32 = 1;
pub const KEYFILE_FORMAT_VERSION: u32 = 1;

/// On-disk public key JSON file (`pub.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyFile {
    pub format_version: u32,
    pub publisher_pks_hash: String,
    pub publisher_pks: PqcSigningPublicKeys,
}

/// On-disk secret signing key file (`sec.key`, mode `0600`).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SecretKeyFile {
    format_version: u32,
    #[zeroize(skip)]
    publisher_pks: PqcSigningPublicKeys,
    secret_bundle: PqcSigningSecretBundle,
}

/// Metadata recorded for each accepted release in a channel (supports P5 rollback).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedReleaseRecord {
    pub release_digest: String,
    pub output_root: String,
    pub base_root: String,
    pub seq: u64,
    pub adapter_id: String,
    pub accepted_at: u64,
}

/// Audit log line recorded on channel init, splice, and rollback transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorAuditEntry {
    pub action: String,
    pub timestamp: u64,
    pub seq: u64,
    pub from_release_digest: Option<String>,
    pub to_release_digest: Option<String>,
    pub output_root: Option<String>,
}

/// External fail-closed anti-rollback channel anchor (stored strictly outside `--store`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelAnchor {
    pub format_version: u32,
    pub channel: String,
    pub publisher_pks: PqcSigningPublicKeys,
    pub publisher_pks_hash: String,
    pub highest_seq: u64,
    pub current_release_digest: Option<String>,
    pub current_output_root: Option<String>,
    pub accepted_releases: Vec<AcceptedReleaseRecord>,
    pub audit_log: Vec<AnchorAuditEntry>,
}

#[derive(Debug, Error)]
pub enum AnchorError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "anchor file `{0}` does not exist (fail-closed; initialize explicitly with `alex-expert anchor init`)"
    )]
    Missing(PathBuf),
    #[error(
        "anchor file `{0}` already exists (refusing to overwrite existing anti-rollback anchor)"
    )]
    AlreadyExists(PathBuf),
    #[error("anchor containment violation: {0}")]
    Containment(String),
    #[error("corrupted anchor or key file `{path}`: {reason}")]
    CorruptFile { path: String, reason: String },
    #[error("invalid current symlink target or output_root `{0}`")]
    InvalidOutputRoot(String),
    #[error("release directory `{0}` does not exist")]
    MissingReleaseDir(PathBuf),
    #[error(transparent)]
    Statement(#[from] StatementError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("vault storage error: {0}")]
    Vault(#[from] VaultError),
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Sync a directory entry table to durable storage.
pub fn fsync_dir(dir: &Path) -> Result<(), std::io::Error> {
    let f = File::open(dir)?;
    f.sync_all()
}

/// Enforce that `anchor_path` resides strictly outside `store_dir` (reusing vault's S5/B4 guard).
pub fn enforce_anchor_outside_store(
    store_dir: &Path,
    anchor_path: &Path,
) -> Result<(), AnchorError> {
    ensure_path_outside_vault_dir(store_dir, anchor_path, "channel anchor")
        .map_err(|e| AnchorError::Containment(e.to_string()))
}

/// Generate a fresh dual-PQC signing keypair and write `out_pub` + mode-`0600` `out_sec`
/// atomically. Never prints or leaks secret key material.
pub fn write_keypair_files(out_pub: &Path, out_sec: &Path) -> Result<PublicKeyFile, AnchorError> {
    let (pks, sks) = generate_pqc_signing_keypairs()?;
    let pks_hash = pks.canonical_hash_hex();

    let pub_file = PublicKeyFile {
        format_version: KEYFILE_FORMAT_VERSION,
        publisher_pks_hash: pks_hash,
        publisher_pks: pks.clone(),
    };
    let pub_bytes = serde_json::to_vec_pretty(&pub_file).map_err(|e| AnchorError::CorruptFile {
        path: out_pub.display().to_string(),
        reason: e.to_string(),
    })?;

    if let Some(parent) = out_pub.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    write_public_atomic(out_pub, &pub_bytes)?;

    if let Some(parent) = out_sec.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let sec_file = SecretKeyFile {
        format_version: KEYFILE_FORMAT_VERSION,
        publisher_pks: pks,
        secret_bundle: sks.to_bundle(),
    };
    let sec_bytes = Zeroizing::new(serde_json::to_vec_pretty(&sec_file).map_err(|e| {
        AnchorError::CorruptFile {
            path: out_sec.display().to_string(),
            reason: e.to_string(),
        }
    })?);
    write_private_atomic(out_sec, sec_bytes.as_slice())?;
    if let Some(parent) = out_sec.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = fsync_dir(parent);
    }

    Ok(pub_file)
}

/// Load a public key file (`pub.json`) and verify its self-consistent `publisher_pks_hash`.
pub fn load_public_key_file(path: &Path) -> Result<PublicKeyFile, AnchorError> {
    let raw = fs::read_to_string(path)?;
    let parsed: PublicKeyFile =
        serde_json::from_str(&raw).map_err(|e| AnchorError::CorruptFile {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
    if parsed.format_version != KEYFILE_FORMAT_VERSION {
        return Err(AnchorError::CorruptFile {
            path: path.display().to_string(),
            reason: format!("unsupported format_version {}", parsed.format_version),
        });
    }
    let computed = parsed.publisher_pks.canonical_hash_hex();
    if computed != parsed.publisher_pks_hash {
        return Err(AnchorError::CorruptFile {
            path: path.display().to_string(),
            reason: format!(
                "publisher_pks_hash mismatch: file says {}, computed {computed}",
                parsed.publisher_pks_hash
            ),
        });
    }
    Ok(parsed)
}

/// Load a signing keypair from `--sign-key-file <PATH>` into `Zeroizing` memory.
pub fn load_signing_key_file(
    path: &Path,
) -> Result<(PqcSigningPublicKeys, PqcSigningSecretKeys), AnchorError> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(AnchorError::CorruptFile {
            path: path.display().to_string(),
            reason: "sign key path must be a regular file".into(),
        });
    }
    let raw = Zeroizing::new(fs::read(path)?);
    let parsed: SecretKeyFile =
        serde_json::from_slice(raw.as_slice()).map_err(|e| AnchorError::CorruptFile {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
    if parsed.format_version != KEYFILE_FORMAT_VERSION {
        return Err(AnchorError::CorruptFile {
            path: path.display().to_string(),
            reason: format!(
                "unsupported keyfile format_version {}",
                parsed.format_version
            ),
        });
    }
    let sks = PqcSigningSecretKeys::from_bundle(&parsed.secret_bundle)?;
    Ok((parsed.publisher_pks.clone(), sks))
}

impl ChannelAnchor {
    /// Initialize a brand-new `ChannelAnchor` on disk (`0600` via `write_private_atomic`).
    /// Refuses to overwrite an existing anchor file.
    pub fn init(
        anchor_path: &Path,
        publisher_pks: PqcSigningPublicKeys,
        channel: &str,
        store_dir_opt: Option<&Path>,
    ) -> Result<Self, AnchorError> {
        validate_channel_name(channel)?;
        if let Some(store) = store_dir_opt {
            enforce_anchor_outside_store(store, anchor_path)?;
        }
        if anchor_path.exists() || fs::symlink_metadata(anchor_path).is_ok() {
            return Err(AnchorError::AlreadyExists(anchor_path.to_path_buf()));
        }

        let publisher_pks_hash = publisher_pks.canonical_hash_hex();
        let anchor = Self {
            format_version: ANCHOR_FORMAT_VERSION,
            channel: channel.to_string(),
            publisher_pks,
            publisher_pks_hash,
            highest_seq: 0,
            current_release_digest: None,
            current_output_root: None,
            accepted_releases: Vec::new(),
            audit_log: vec![AnchorAuditEntry {
                action: "init".into(),
                timestamp: now_unix_secs(),
                seq: 0,
                from_release_digest: None,
                to_release_digest: None,
                output_root: None,
            }],
        };
        anchor.save(anchor_path, store_dir_opt)?;
        Ok(anchor)
    }

    /// Load and validate `ChannelAnchor`. Fails closed if missing, inside `store_dir`, or corrupted.
    pub fn load(anchor_path: &Path, store_dir_opt: Option<&Path>) -> Result<Self, AnchorError> {
        if let Some(store) = store_dir_opt {
            enforce_anchor_outside_store(store, anchor_path)?;
        }
        let raw = match fs::read_to_string(anchor_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(AnchorError::Missing(anchor_path.to_path_buf()));
            }
            Err(e) => return Err(AnchorError::Io(e)),
        };

        let anchor: Self = serde_json::from_str(&raw).map_err(|e| AnchorError::CorruptFile {
            path: anchor_path.display().to_string(),
            reason: e.to_string(),
        })?;
        anchor.validate_invariants(anchor_path)?;
        Ok(anchor)
    }

    /// Validate internal consistency of the loaded anchor.
    pub fn validate_invariants(&self, path: &Path) -> Result<(), AnchorError> {
        if self.format_version != ANCHOR_FORMAT_VERSION {
            return Err(AnchorError::CorruptFile {
                path: path.display().to_string(),
                reason: format!("unsupported anchor format_version {}", self.format_version),
            });
        }
        validate_channel_name(&self.channel)?;
        let computed = self.publisher_pks.canonical_hash_hex();
        if computed != self.publisher_pks_hash {
            return Err(AnchorError::CorruptFile {
                path: path.display().to_string(),
                reason: format!(
                    "publisher_pks_hash mismatch: anchor says {}, computed {computed}",
                    self.publisher_pks_hash
                ),
            });
        }
        for rec in &self.accepted_releases {
            if rec.seq > self.highest_seq {
                return Err(AnchorError::CorruptFile {
                    path: path.display().to_string(),
                    reason: format!(
                        "accepted release seq {} exceeds highest_seq {}",
                        rec.seq, self.highest_seq
                    ),
                });
            }
        }
        Ok(())
    }

    /// Atomically persist the anchor with mode `0600` via `write_private_atomic` + parent dir `fsync`.
    pub fn save(
        &self,
        anchor_path: &Path,
        store_dir_opt: Option<&Path>,
    ) -> Result<(), AnchorError> {
        if let Some(store) = store_dir_opt {
            enforce_anchor_outside_store(store, anchor_path)?;
        }
        if let Some(parent) = anchor_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| AnchorError::CorruptFile {
            path: anchor_path.display().to_string(),
            reason: e.to_string(),
        })?;
        write_private_atomic(anchor_path, &bytes)?;
        if let Some(parent) = anchor_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = fsync_dir(parent);
        }
        Ok(())
    }

    /// Look up an accepted release by its `release_digest` hex string.
    pub fn find_accepted_release(&self, release_digest: &str) -> Option<&AcceptedReleaseRecord> {
        self.accepted_releases
            .iter()
            .find(|r| r.release_digest == release_digest)
    }

    /// Check whether `output_root_hex` is referenced by any accepted release.
    pub fn has_accepted_output_root(&self, output_root_hex: &str) -> bool {
        self.accepted_releases
            .iter()
            .any(|r| r.output_root == output_root_hex)
    }
}

/// Atomically replace `<store_dir>/current` with a relative symlink to `releases/<output_root_hex>`.
pub fn swap_current_symlink(store_dir: &Path, output_root_hex: &str) -> Result<(), AnchorError> {
    decode_hex_32(output_root_hex)
        .map_err(|_| AnchorError::InvalidOutputRoot(output_root_hex.to_string()))?;

    let rel_target = PathBuf::from("releases").join(output_root_hex);
    let abs_target = store_dir.join(&rel_target);
    if !abs_target.is_dir() {
        return Err(AnchorError::MissingReleaseDir(abs_target));
    }

    let nonce = hex_lower(&random_bytes_32()[..8]);
    let tmp_link = store_dir.join(format!(".current.tmp.{nonce}"));
    let final_link = store_dir.join("current");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&rel_target, &tmp_link)?;
    }
    #[cfg(not(unix))]
    {
        return Err(AnchorError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "atomic symlink swap requires Unix",
        )));
    }

    if let Err(e) = fs::rename(&tmp_link, &final_link) {
        let _ = fs::remove_file(&tmp_link);
        return Err(AnchorError::Io(e));
    }
    let _ = fsync_dir(store_dir);
    Ok(())
}

/// Read `<store_dir>/current` symlink and return the pointed `output_root_hex` if present.
pub fn read_current_output_root(store_dir: &Path) -> Result<Option<String>, AnchorError> {
    let link = store_dir.join("current");
    match fs::read_link(&link) {
        Ok(target) => {
            let name = target
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| AnchorError::InvalidOutputRoot(target.display().to_string()))?;
            Ok(Some(name.to_string()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AnchorError::Io(e)),
    }
}

fn write_public_atomic(path: &Path, bytes: &[u8]) -> Result<(), AnchorError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AnchorError::Io(std::io::Error::other("invalid target filename")))?;
    let nonce = hex_lower(&random_bytes_32()[..8]);
    let tmp_path = parent.join(format!(".{fname}.tmp.{nonce}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AnchorError::Io(e));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AnchorError::Io(e));
    }
    let _ = fsync_dir(parent);
    Ok(())
}
