//! `alex-router`: Customer-neutral Alex Router v1 (`0 B` Core bloat).
//!
//! Architecture:
//! - ONE locked primary serving engine (`Qwen4-35B-A3B-NVFP4` with `k=16 + Eq. 4 token_alpha`)
//! - Prompt-tail effort routing (`off` + grammar / `low` / `high` / `xhigh`) keeping system &
//!   shared history prefixes byte-identical for `>= 98%` Radix KV cache reuse
//! - Streaming `StemKey-256` Spin-Loop early-exit detector (`cos >= 0.94` over sliding `<think>`
//!   windows) to abort runaway reasoning loops before wasting output tokens
//! - Test-driven coding verifier cascade (`high` -> verify -> `xhigh` -> heavy on 2nd fail) and
//!   shared-Radix hard-math `maj@3` -> heavy open-weight escalation ONLY on `0/3` disagreement
//!   (strictly capped at `max 2 local + 1 heavy`, zero oracle cheating)
//! - Canonical SHA-256 frozen router config digest verified fail-closed at startup.

pub mod cascade;
pub mod classify;
pub mod config;
pub mod fractal;
pub mod server;
pub mod spin_loop;
