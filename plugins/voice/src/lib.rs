//! `alex-voice-plugin`: Live audio, AEC/VAD, macOS VPIO, duplex voice host, and
//! non-blocking disposable `task` callback delegation (RFC 0001 §6.2).

pub mod audio;
pub mod audio_gate;
pub mod call;
pub mod devices;
pub mod host;
pub mod task_bridge;
pub mod voice;
#[cfg(target_os = "macos")]
pub mod vpio;
