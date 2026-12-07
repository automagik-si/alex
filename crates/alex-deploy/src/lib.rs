//! The deployment boundary (council/27).
//!
//! * `store`: immutable, content-addressed artifact directories, each with a manifest.
//! * `record`: the controller's transactional activation record (pure state machine).
//! * `durable`: atomic, fsynced writes and the append-only transition log.
//! * `controller`: selects an exact artifact, launches it in the box, checks health,
//!   recovers the previous exact artifact on failure, converges after a crash.
//! * `selfrepo`: the instance's persistent self repository on its state volume.
//! * `migrate`: the one-time move of a legacy-layout box (rth-core) onto the store mount.
//! * `recreate`: re-create a managed box's sandbox with a changed spec (the Gemini secret),
//!   keeping its volume, identity and history, then activate an artifact on it.

pub mod controller;
pub mod durable;
pub mod manifest;
pub mod migrate;
pub mod record;
pub mod recreate;
pub mod selfrepo;
pub mod source;
pub mod store;

/// Host data dir: `ALEX_DATA_DIR`, `RTH_DATA_DIR` (legacy), `ALEX_HOME`, else `~/.alex`.
pub fn data_dir() -> std::path::PathBuf {
    if let Some(d) = std::env::var_os("ALEX_DATA_DIR")
        .or_else(|| std::env::var_os("RTH_DATA_DIR"))
        .or_else(|| std::env::var_os("ALEX_HOME"))
        .filter(|v| !v.is_empty())
    {
        return d.into();
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(|| ".".into());
    home.join(".alex")
}
