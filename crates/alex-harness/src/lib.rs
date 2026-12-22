//! Automagik-native headless coding, multimodal, and TUI agent runtime Core (`alex-harness`).
//!
//! Substrate-agnostic Core (RFC 0001): zero dependencies on MCP (`rmcp`), audio/voice,
//! HTTP/WebSocket servers, or microVM crates. All optional capabilities live under `plugins/`.

pub mod agent_loop;
pub mod codex_exec;
pub mod compaction;
pub mod crash;
pub mod dataguard_bridge;
pub mod gate;
pub mod image_ops;
pub mod live_view;
pub mod multimodal;
pub mod plugins;
pub mod prompt;
pub mod pty_exec;
pub mod roles;
pub mod runtime_token;
pub mod session_log;
pub mod sign_in;
pub mod skills;
pub mod task_types;
pub mod tools;
pub mod tui_session;
pub mod turn_guard;
pub mod verifier;
pub mod workflows;
