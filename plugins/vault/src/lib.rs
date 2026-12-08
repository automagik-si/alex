//! `alex-vault` — Sovereign Post-Quantum Secret Vault & Agent Broker Plugin.
//!
//! Compliant with NIST Post-Quantum Cryptography standards (December 2026 CNSA 2.0 Category 5):
//! - **FIPS 203 (`ML-KEM-1024`) + `X25519`** Hybrid Key Encapsulation
//! - **FIPS 204 (`ML-DSA-87`) + FIPS 205 (`SLH-DSA-SHAKE-256f`)** Dual Orthogonal Digital Signatures
//! - **FIPS 197 (`AES-256`) + RFC 8452 (`AES-256-GCM-SIV`)** Nonce-Misuse-Resistant AAD-Locked Envelopes
//! - **FIPS 202 (`SHA3-512`) + FIPS 180-4 (`HMAC-SHA-512`) + RFC 9106 (`Argon2id`)**
//!
//! Zero external Vaultwarden/Bitwarden runtime dependency. Importers for external vaults plug into
//! [`VaultImporter`] cleanly in future milestones.

pub mod audit;
pub mod crypto;
pub mod detect;
pub mod store;

use crate::store::{UnlockedVault, VaultError};
use std::path::PathBuf;

/// Future importer contract (e.g. Bitwarden/Vaultwarden export, 1Password, BWS) without coupling
/// the sovereign runtime to any external vault server.
pub trait VaultImporter {
    fn source_name(&self) -> &'static str;
    fn import_into(&self, vault: &mut UnlockedVault, namespace: &str) -> Result<usize, VaultError>;
}

/// Default vault directory (`$ALEX_VAULT_DIR` or `~/.alex/vault`).
pub fn default_vault_dir() -> PathBuf {
    if let Ok(d) = std::env::var("ALEX_VAULT_DIR")
        && !d.trim().is_empty()
    {
        return PathBuf::from(d);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    PathBuf::from(home).join(".alex").join("vault")
}
