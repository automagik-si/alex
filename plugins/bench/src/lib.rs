//! Unified `Alex-Bench` scientific evaluator plugin (`plugins/bench/`, RFC 0001 §9).
//!
//! Combines:
//! - Concurrent HTTP/gateway evals (`eval`: `aime2025`, `gpqa`, `ifbench`, `unfold-voice`, `unfold-memory`)
//! - Pure deterministic voice & protocol contract core (`fixture`, `registry`, `timeline`, `scorer`,
//!   `audio`, `stats`, `results`, `contained`) with non-compensable Critical Vetoes
//! - Decoupled live-endpoint transport adapter (`runner`, `contract_run`, zero legacy VM coupling)
//! - Canonical `bench_receipt_v1` v2.0 schema & fail-closed contamination/privacy gate (`receipt`)
//! - Exp K0 Knowledge benchmarks (`knowledge`: pinned Brain datasets, exact `brain-autokb-grade`
//!   split kernel, deterministic scorers, false-gap/write-seal contracts, Known-Bad Canaries)

pub mod audio;
pub mod contained;
pub mod contract_run;
pub mod eval;
pub mod fixture;
pub mod knowledge;
pub mod receipt;
pub mod registry;
pub mod results;
pub mod runner;
pub mod scorer;
pub mod stats;
pub mod timeline;
pub mod util;

use std::path::PathBuf;

/// `bench/` at the workspace root unless overridden.
pub fn default_bench_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../bench")
}
