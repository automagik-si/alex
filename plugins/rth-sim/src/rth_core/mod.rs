//! Production RTH core primitives (`alex-rth-sim` -> future `plugins/rth` extraction).
//!
//! All hot-path types in this module are strictly allocation-free, lock-free where shared
//! across threads, and `loom`-compatible under `cfg(loom)`.

pub(crate) mod atomic;
pub mod event;
pub mod gate;
pub mod mailbox;
pub mod policy;
pub mod ticket;
pub mod triple;
