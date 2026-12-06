//! Host-side pieces and Automagik-native headless coding harness (`alex-harness`).

pub mod agent_loop;
pub mod audio;
pub mod call;
pub mod crash;
pub mod devices;
pub mod gate;
pub mod host;
pub mod live_view;
pub mod prompt;
pub mod session_log;
pub mod tools;
pub mod voice;
#[cfg(target_os = "macos")]
pub mod vpio;
