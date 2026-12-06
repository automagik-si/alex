//! Host-side pieces and Automagik-native headless coding harness (`alex-harness`).

pub mod agent_loop;
pub mod audio;
pub mod call;
pub mod crash;
pub mod daemon;
pub mod devices;
pub mod host;
pub mod live_view;
pub mod session_log;
pub mod tools;
pub mod tui_session;
pub mod voice;
#[cfg(target_os = "macos")]
pub mod vpio;
