//! Alex External Organ Attachment Plugin (`alex.organ.manifest.v1`, RFC 0006 Primitive A).
//!
//! Enables external domain repositories to attach cleanly to `automagik-si/alex` without
//! editing `OFFICIAL_PLUGINS` or forking the harness (`0 B` Core bloat):
//! - Signed `alex-organ.toml` manifest verification (Ed25519 via `aws-lc-rs`, pinned publisher keys)
//! - Strict path containment (no `..`, no symlinks via `O_NOFOLLOW | O_NONBLOCK`, no hardlinks)
//! - Spatial Coeffects (`[requires]`): reactive `Active <-> Dormant(missing)` transitions
//! - Temporal Inverse (`[teardown]`): transactional LIFO `TeardownHandle` with zero leaked state
//! - Hardened `0600` atomic persistent registry (`~/.alex/organs/registry.json`)

pub mod lifecycle;
pub mod manifest;
pub mod registry;

pub use lifecycle::{
    AttachedOrgan, CoeffectSnapshot, NoopOrganHost, OrganHost, OrganLifecycle, OrganManager,
    OrganState, TeardownHandle, TeardownReceipt, TeardownStep, VerifiedOrgan,
};
pub use manifest::{
    DataTier, ExpertSliceSpec, MAX_DECLARED_WORKFLOWS, MAX_DRAIN_TIMEOUT_MS, MAX_SUBSCRIPTIONS,
    ORGAN_MANIFEST_SCHEMA_V1, OrganManifest, OrganMetadata, OrganProvides, OrganRequires,
    OrganSignature, OrganSubscription, OrganTeardownConfig, OrganVerificationPolicy,
    PublisherPublicKeyFile, RouteMode, canonical_manifest_sha256, generate_ed25519_keypair_files,
    load_public_key_file, sign_organ_manifest, verify_organ_directory,
};
pub use registry::{OrganRegistry, OrganRegistryEntry};
