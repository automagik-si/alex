//! Host-side pieces and Automagik-native headless coding harness (`alex-harness`).

pub mod agent_loop;
pub mod anthropic_bridge;
pub mod audio;
pub mod call;
pub mod codex_exec;
pub mod codex_rpc;
pub mod compaction;
pub mod crash;
pub mod daemon;
pub mod devices;
pub mod gate;
pub mod host;
pub mod image_ops;
pub mod live_view;
pub mod multimodal;
pub mod prompt;
pub mod pty_exec;
pub mod session_log;
pub mod task_types;
pub mod tools;
pub mod tui_session;
pub mod turn_guard;
pub mod verifier;
pub mod voice;
#[cfg(target_os = "macos")]
pub mod vpio;
