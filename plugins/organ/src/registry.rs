//! Persistent external organ registry (`~/.alex/organs/registry.json`).
//!
//! Zero edits to `OFFICIAL_PLUGINS` in Core: external domain organs live cleanly in this
//! exclusively locked (`flock` on Unix), `0600` atomic JSON registry bounded by `MAX_MANIFEST_BYTES`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::lifecycle::{OrganState, TeardownHandle, VerifiedOrgan};
use crate::manifest::{
    DataTier, MAX_MANIFEST_BYTES, ORGAN_MANIFEST_SCHEMA_V1, read_regular_file_capped,
    write_private_atomic,
};

pub const ORGAN_REGISTRY_SCHEMA_V1: &str = "alex.organ.registry.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganRegistryEntry {
    pub organ_id: String,
    pub version: String,
    pub display_name: String,
    pub root_dir: PathBuf,
    pub manifest_sha256: String,
    pub data_tier: DataTier,
    pub substrate_model: String,
    pub substrate_revision: String,
    pub required_capabilities: Vec<String>,
    pub optional_capabilities: Vec<String>,
    pub state: OrganState,
    pub teardown: TeardownHandle,
    pub attached_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganRegistry {
    pub schema: String,
    pub organs: BTreeMap<String, OrganRegistryEntry>,
}

impl Default for OrganRegistry {
    fn default() -> Self {
        Self {
            schema: ORGAN_REGISTRY_SCHEMA_V1.into(),
            organs: BTreeMap::new(),
        }
    }
}

impl OrganRegistry {
    pub fn default_path() -> PathBuf {
        if let Some(p) = std::env::var_os("ALEX_ORGAN_REGISTRY").filter(|v| !v.is_empty()) {
            return PathBuf::from(p);
        }
        let home = std::env::var_os("ALEX_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".alex"))
            })
            .unwrap_or_else(|| PathBuf::from(".alex"));
        home.join("organs").join("registry.json")
    }

    /// Execute an atomic, exclusively locked (`flock` on Unix) read-modify-write transaction on
    /// the persistent organ registry.
    pub fn with_locked<T, F>(path: &Path, op: F) -> Result<T>
    where
        F: FnOnce(&mut Self) -> Result<T>,
    {
        let _lock = acquire_registry_lock(path)?;
        let mut reg = Self::load(path)?;
        let out = op(&mut reg)?;
        reg.save(path)?;
        Ok(out)
    }

    pub fn load(path: &Path) -> Result<Self> {
        match fs::symlink_metadata(path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("inspecting organ registry {}", path.display()));
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing symlink organ registry {}", path.display());
            }
            Ok(_) => {}
        }
        let bytes = read_regular_file_capped(path, MAX_MANIFEST_BYTES)?;
        let parsed: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing organ registry {}", path.display()))?;
        if parsed.schema != ORGAN_REGISTRY_SCHEMA_V1 {
            bail!(
                "unsupported organ registry schema `{}` (expected `{ORGAN_REGISTRY_SCHEMA_V1}`)",
                parsed.schema
            );
        }
        Ok(parsed)
    }

    fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        if (bytes.len() as u64) > MAX_MANIFEST_BYTES {
            bail!(
                "serialized organ registry ({} bytes) exceeds max allowed size ({MAX_MANIFEST_BYTES} bytes)",
                bytes.len()
            );
        }
        write_private_atomic(path, &bytes)
    }

    /// Record a verified organ in the offline CLI registry (`Registered` if all required
    /// coeffects are satisfied, `Dormant` if any are missing — never falsely claims live
    /// `Active` before a daemon host binds runtime resources!).
    pub fn record_verified(
        &mut self,
        verified: &VerifiedOrgan,
        replace: bool,
    ) -> Result<&OrganRegistryEntry> {
        let m = verified.manifest();
        let id = &m.organ.id;
        if self.organs.contains_key(id) && !replace {
            bail!("organ `{id}` is already registered (pass --replace to atomically update)");
        }
        let state = if verified.missing_capabilities().is_empty() {
            OrganState::Registered
        } else {
            OrganState::Dormant {
                missing_capabilities: verified.missing_capabilities().to_vec(),
            }
        };
        let entry = OrganRegistryEntry {
            organ_id: id.clone(),
            version: m.organ.version.clone(),
            display_name: m.organ.display_name.clone(),
            root_dir: verified.root_dir().to_path_buf(),
            manifest_sha256: verified.manifest_sha256().to_string(),
            data_tier: m.organ.data_tier,
            substrate_model: m.organ.substrate_model.clone(),
            substrate_revision: m.organ.substrate_revision.clone(),
            required_capabilities: m.requires.capabilities.clone(),
            optional_capabilities: m.requires.optional_capabilities.clone(),
            state,
            teardown: TeardownHandle::new(id.clone()),
            attached_at_ms: now_ms(),
        };
        self.organs.insert(id.clone(), entry);
        Ok(self.organs.get(id).expect("just inserted"))
    }

    pub fn remove(&mut self, organ_id: &str) -> Result<OrganRegistryEntry> {
        self.organs
            .remove(organ_id)
            .ok_or_else(|| anyhow::anyhow!("organ `{organ_id}` is not registered"))
    }
}

struct RegistryLockGuard {
    _file: File,
}

fn acquire_registry_lock(registry_path: &Path) -> Result<RegistryLockGuard> {
    if let Some(parent) = registry_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let lock_path = PathBuf::from(format!("{}.lock", registry_path.display()));
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(&lock_path)
        .with_context(|| format!("opening organ registry lock {}", lock_path.display()))?;
    if !file.metadata()?.file_type().is_file() {
        bail!("organ registry lock {} is not a regular file", lock_path.display());
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("acquiring flock on {}", lock_path.display()));
        }
    }
    Ok(RegistryLockGuard { _file: file })
}

pub fn manifest_schema_version() -> &'static str {
    ORGAN_MANIFEST_SCHEMA_V1
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
