//! Prints what host status reports as `voice_device.mic_mode` (council/32). It reads
//! `AVCaptureDevice.activeMicrophoneMode` / `preferredMicrophoneMode`, class properties: no
//! device is opened and no audio unit is created.
//!   cargo run -q -p rth --example mic_mode
fn main() {
    #[cfg(target_os = "macos")]
    println!("{}", alex_voice_plugin::vpio::mic_mode());
    #[cfg(not(target_os = "macos"))]
    println!("{{\"active\": \"unknown\", \"note\": \"not macOS\"}}");
}
