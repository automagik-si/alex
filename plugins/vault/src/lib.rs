//! `alex-vault` — Sovereign Post-Quantum Secret Vault & Agent Broker Plugin (`alex-pqc-v1`).
//!
//! Hardened per Lab Job 44 (`L1–L3`, `L5`, `L7–L10`):
//! - **Hybrid KEM (`L8`):** NIST FIPS 203 `ML-KEM-1024` + RFC 7748 `X25519` (`was_contributory`)
//!   combined via NIST SP 800-56C Rev. 2 §4.1 one-step `SHA3-256` (`Z || T || FixedInfo`), with
//!   family-agnostic `components` ready for `HQC-5` at KAT gate.
//! - **Dual Orthogonal Signatures (`L10`):** NIST FIPS 204 `ML-DSA-87` + NIST FIPS 205
//!   `SLH-DSA-SHAKE-256f` with distinct domain-tagged contexts (`manifest` | `receipt` | `checkpoint`).
//! - **Full-Envelope Integrity & Anti-Rollback (`L1`):** Canonical binary framing `canon(x)`,
//!   sorted `SHA3-256` Merkle `entries_root`, and off-file monotonic anti-rollback `counter`.
//! - **Owner KEK (`L2`):** `>= 90`-bit passphrase entropy floor + hardware-calibrated `Argon2id`
//!   + optional non-file device factor (FIDO2 / TPM / Secure Enclave).
//! - **Post-Compromise `rekey` (`L3`) & Least-Privilege Access Groups (`L5`).**
//!
//! Zero external Vaultwarden/Bitwarden runtime dependency.

pub mod audit;
pub mod canon;
pub mod crypto;
pub mod detect;
pub mod store;

use crate::store::{UnlockedVault, VaultError};
use std::path::PathBuf;

/// Future importer contract (Bitwarden/1Password/BWS) without coupling runtime to external servers.
pub trait VaultImporter {
    fn source_name(&self) -> &'static str;
    fn import_into(&self, vault: &mut UnlockedVault, namespace: &str) -> Result<usize, VaultError>;
}

pub fn default_vault_dir() -> PathBuf {
    if let Ok(d) = std::env::var("ALEX_VAULT_DIR")
        && !d.trim().is_empty()
    {
        return PathBuf::from(d);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    PathBuf::from(home).join(".alex").join("vault")
}
