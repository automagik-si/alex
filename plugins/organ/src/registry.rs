//! Persistent external organ registry (`~/.alex/organs/registry.json`).
//!
//! Zero edits to `OFFICIAL_PLUGINS` in Core: external domain organs live cleanly in this
//! `0600` atomic JSON registry (opened with `O_NOFOLLOW | O_NONBLOCK` on Unix).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::lifecycle::{AttachedOrgan, OrganState, TeardownHandle};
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

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            // Check symlink_metadata too so a dangling symlink still fails closed!
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && meta.file_type().is_symlink()
            {
                bail!("refusing dangling symlink organ registry {}", path.display());
            }
            return Ok(Self::default());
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

    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_private_atomic(path, &bytes)
    }

    pub fn record_attached(&mut self, attached: &AttachedOrgan, replace: bool) -> Result<()> {
        let id = &attached.verified.manifest.organ.id;
        if self.organs.contains_key(id) && !replace {
            bail!("organ `{id}` is already attached (pass --replace to atomically hot-swap)");
        }
        let m = &attached.verified.manifest;
        let entry = OrganRegistryEntry {
            organ_id: id.clone(),
            version: m.organ.version.clone(),
            display_name: m.organ.display_name.clone(),
            root_dir: attached.verified.root_dir.clone(),
            manifest_sha256: attached.verified.manifest_sha256.clone(),
            data_tier: m.organ.data_tier,
            substrate_model: m.organ.substrate_model.clone(),
            substrate_revision: m.organ.substrate_revision.clone(),
            required_capabilities: m.requires.capabilities.clone(),
            optional_capabilities: m.requires.optional_capabilities.clone(),
            state: attached.state.clone(),
            teardown: attached.teardown.clone(),
            attached_at_ms: now_ms(),
        };
        self.organs.insert(id.clone(), entry);
        Ok(())
    }

    pub fn remove(&mut self, organ_id: &str) -> Result<OrganRegistryEntry> {
        self.organs
            .remove(organ_id)
            .ok_or_else(|| anyhow::anyhow!("organ `{organ_id}` is not attached"))
    }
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
