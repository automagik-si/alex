//! RTH-Bench slice A (council/13 section 6A): an open task registry, a headless timeline
//! runner over the real wire protocol, deterministic scorers and immutable result dirs.
//!
//! Pure parts (`fixture`, `registry`, `timeline`, `scorer`, `stats`, `results`) never touch
//! the network or the VM; `runner` speaks TCP to an agent; `vm` and `run` own rth-bench-vm.

pub mod audio;
pub mod contained;
pub mod eval;
pub mod fixture;
pub mod registry;
pub mod results;
pub mod run;
pub mod runner;
pub mod scorer;
pub mod stats;
pub mod timeline;
pub mod util;
pub mod vm;

use std::path::PathBuf;

/// `bench/` at the workspace root unless overridden.
pub fn default_bench_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../bench")
}

/// Same default as the rth app: the cross-compiled guest binary in the workspace target dir.
pub fn default_agent_dir() -> PathBuf {
    match std::env::var_os("ALEX_AGENTD_DIR").or_else(|| std::env::var_os("RTH_AGENTD_DIR")) {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../target/{}/release", alex_protocol::deploy::DEFAULT_GUEST_TARGET)),
    }
}
