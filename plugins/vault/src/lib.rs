//! `alex-vault` — Sovereign Post-Quantum Secret Vault & Agent Broker Plugin (`alex-pqc-v1`).
//!
//! Hardened per Lab Job 44 (`L1–L3`, `L5`, `L7–L10`) + Shaka Re-Audit (`B1–B5`, `N1–N7`):
//! - **Hybrid KEM (`L8`):** NIST FIPS 203 `ML-KEM-1024` + RFC 7748 `X25519` (`was_contributory`)
//!   combined via NIST SP 800-56C Rev. 2 §4.1 one-step `SHA3-256` (`Z || T || FixedInfo`), with
//!   family-agnostic `components` ready for `HQC-5` at KAT gate.
//! - **Dual Orthogonal Signatures (`L10`, `B1`, `B5`):** NIST FIPS 204 `ML-DSA-87` + NIST FIPS 205
//!   `SLH-DSA-SHAKE-256f` with distinct domain-tagged contexts (`manifest` | `receipt` | `checkpoint`),
//!   owner signing-key binding inside AEAD `master_identity_box`, box `TrustAnchor`, and signed
//!   audit key-rotation schedule.
//! - **Full-Envelope Integrity & Anti-Rollback (`L1`, `B4`):** Canonical binary framing `canon(x)`,
//!   sorted `SHA3-256` Merkle `entries_root`, and fail-closed external monotonic `counter` anchor
//!   stored outside the vault directory (plus box `TrustAnchor.min_counter`).
//! - **Owner KEK (`L2`, `B3`, `N2`, `N4`, `N5`):** Unbiased ~184-bit CSPRNG passphrase generated
//!   by default via `OsRng`; user-supplied passphrases accepted ONLY together with a mandatory
//!   external device factor (`>= 16 B`, e.g. OS keychain / hardware-derived static secret file or
//!   env var), length-framed into SP 800-56C `SHA3-256` over hardware-calibrated `Argon2id`.
//! - **Post-Compromise `rekey` (`L3`, `B5`, `N7`) & Owner-Granted Access Groups (`L5`, `B2`, `N6`).**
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
