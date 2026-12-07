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

fn expand_tilde(raw: &str) -> std::path::PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~"
        && let Some(home) = std::env::var_os("HOME")
    {
        return std::path::PathBuf::from(home);
    }
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return std::path::PathBuf::from(home).join(rest);
    }
    std::path::PathBuf::from(trimmed)
}

/// Host data dir: `ALEX_DATA_DIR`, `RTH_DATA_DIR` (legacy), `ALEX_HOME`, else `~/.alex`.
pub fn data_dir() -> std::path::PathBuf {
    for var in ["ALEX_DATA_DIR", "RTH_DATA_DIR", "ALEX_HOME"] {
        if let Some(d) = std::env::var_os(var) {
            let s = d.to_string_lossy();
            if !s.trim().is_empty() {
                return expand_tilde(&s);
            }
        }
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(|| ".".into());
    home.join(".alex")
}
