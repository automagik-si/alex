//! `alex-plugin-creator` — Operator-only Cordis creator-mode plugin for Alex.
//!
//! NEVER loaded on customer turns. Provides `draft`, offline 5-gate `verify`, canonical Arca
//! `tool_attest` v1 emission (`attest`), and fail-closed lockfile promotion (`load`) with
//! append-only tail `<tool_disclosure>` for `>=99%` Radix KV cache preservation.

pub mod draft;
pub mod verify;
