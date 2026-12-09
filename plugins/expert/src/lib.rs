//! `alex-expert` — Tier 0 NVFP4 MoE Expert Splice Engine (0 B added to `alex` Core).
//!
//! Provides whole-slot `ReplaceTensor` packaging, dual post-quantum (`ML-DSA-87` +
//! `SLH-DSA-SHAKE-256f`, `SigDomain::ExpertRelease`) signing and verification, directory-form
//! OCI release bundles, copy-on-write (`clonefile` / `FICLONE`) shard splicing with explicit
//! `--allow-copy` fallback, read-only base model admission tables, and fail-closed external
//! channel anti-rollback anchors.

pub mod adapter;
pub mod admit;
pub mod anchor;
pub mod clone;
pub mod oci;
pub mod offsets;
pub mod splice;
pub mod st_header;
pub mod statement;
