//! Alex External Organ Attachment Plugin (`alex.organ.manifest.v1`, RFC 0006 Primitive A).
//!
//! Enables external domain repositories to attach cleanly to `automagik-si/alex` without
//! editing `OFFICIAL_PLUGINS` or forking the harness (`0 B` Core bloat):
//! - Signed `alex-organ.toml` manifest verification (Ed25519 via `aws-lc-rs`, pinned publisher keys,
//!   bound `SHA256SUMS` asset inventory digest covering all provided files)
//! - Directory-FD anchored (`openat` + `O_NOFOLLOW | O_NONBLOCK`) path containment on Unix with
//!   zero intermediate-component symlink TOCTOU and `nlink <= 1` hardlink rejection (canonicalized
//!   root containment fallback on non-Unix targets)
//! - Spatial Coeffects (`[requires]`): reactive `Active <-> Dormant(missing)` transitions gated on
//!   clean teardown
//! - Temporal Inverse (`[teardown]`): transactional LIFO `TeardownHandle` retaining failed inverses
//!   for retry and always rolling back expert splices on failed attach or suspension
//! - Exclusive-locked (`flock`), `0600` atomic persistent registry (`~/.alex/organs/registry.json`)

pub mod lifecycle;
pub mod manifest;
pub mod registry;

pub use lifecycle::{
    AttachError, AttachedOrgan, CoeffectSnapshot, OrganHost, OrganLifecycle, OrganManager,
    OrganState, TeardownHandle, TeardownReceipt, TeardownStep, VerifiedOrgan,
};
pub use manifest::{
    DataTier, ExpertSliceSpec, MAX_DECLARED_WORKFLOWS, MAX_DRAIN_TIMEOUT_MS, MAX_SUBSCRIPTIONS,
    ORGAN_MANIFEST_SCHEMA_V1, OrganManifest, OrganMetadata, OrganProvides, OrganRequires,
    OrganSignature, OrganSubscription, OrganTeardownConfig, OrganVerificationPolicy,
    PublisherPublicKeyFile, RESERVED_ORGAN_IDS, RouteMode, VerifiedAssetSnapshot,
    canonical_manifest_sha256, generate_ed25519_keypair_files, is_valid_organ_id, is_valid_semver,
    load_public_key_file, sign_organ_directory, sign_organ_manifest, verify_organ_directory,
};
pub use registry::{OrganRegistry, OrganRegistryEntry};
