//! `alex-tools-js` — Production QuickJS-NG runtime for single-file `tools/*.js` modules.
//!
//! Zero Core bloat: runs as an independent plugin exposing a static MCP dispatcher surface
//! (`tools_js_list`, `tools_js_schema`, `tools_js_call`, `tools_js_reload`) with append-only
//! tail schema disclosure (`>=99%` Radix KV preservation), capability-scoped PQ TLS 1.3 egress,
//! blind `/run/arca-secrets/<lower_name>` header injection, and fail-closed Arca `tool_attest` v1
//! capability gating.

pub mod contract;
pub mod guard;
pub mod host_abi;
pub mod runtime;
pub mod transport;
