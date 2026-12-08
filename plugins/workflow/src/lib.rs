//! Standalone Rust workflow engine plugin (`alex-workflow`, RFC 0002).
//!
//! Embeds QuickJS-NG (`rquickjs`) strictly inside the plugin binary (0 B added to Alex Core,
//! zero Node/Bun/Python runtime dependency) to execute 6-primitive semi-deterministic JS
//! workflows discovered from `.alex/workflows/*.js` and `~/.alex/workflows/*.js`.

pub mod catalog;
pub mod protocol;
pub mod runtime;
