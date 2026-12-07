//! Host-side pieces and Automagik-native headless coding harness (`alex-harness`).

pub mod agent_loop;
pub mod anthropic_bridge;
#[cfg(feature = "voice")]
pub mod audio;
#[cfg(feature = "voice")]
pub mod call;
pub mod codex_exec;
pub mod codex_rpc;
pub mod compaction;
pub mod crash;
pub mod daemon;
#[cfg(feature = "voice")]
pub mod devices;
pub mod gate;
#[cfg(feature = "voice")]
pub mod host;
pub mod image_ops;
pub mod live_view;
pub mod multimodal;
pub mod plugins;
pub mod prompt;
pub mod pty_exec;
pub mod runtime_token;
pub mod session_log;
pub mod task_types;
pub mod tools;
pub mod tui_session;
pub mod turn_guard;
pub mod verifier;
#[cfg(feature = "voice")]
pub mod voice;
#[cfg(all(feature = "voice", target_os = "macos"))]
pub mod vpio;
