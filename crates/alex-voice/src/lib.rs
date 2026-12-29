//! Voice core for the host: everything between the microphone/speaker devices and the
//! protocol, with no device in it.
//!
//! - [`queue::PlayQueue`]: the bounded native playback queue, tagged by playback epoch.
//! - [`owner::SpeechOwner`]: the one owner of speech output (controller attachments only):
//!   per-response epochs, the epoch fence, and the local barge-in flush.
//! - [`vad::Vad`]: a simple energy voice-activity detector for local speech onset.
//! - [`mic::MicChunker`]: microphone PCM → `user_audio` frames with chunk/sample offsets.
//! - [`echo::EchoMonitor`]: the rendered-audio reference aligned to the microphone (echo probe,
//!   and the echo-referenced gate, a named fallback for a raw microphone).
//! - [`resample::Resampler`] and [`wav`]: format plumbing.

pub mod echo;
pub mod gate;
pub mod mic;
pub mod owner;
pub mod queue;
pub mod resample;
pub mod sim;
pub mod vad;
pub mod wav;

/// Lower-case hex of a digest.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Little-endian s16 bytes → samples (a trailing odd byte is ignored).
pub fn samples_from_le(bytes: &[u8]) -> Vec<i16> {
    bytes.as_chunks::<2>().0.iter().map(|b| i16::from_le_bytes([b[0], b[1]])).collect()
}

/// Samples → little-endian s16 bytes.
pub fn le_from_samples(samples: &[i16]) -> Vec<u8> {
    samples.iter().flat_map(|s| s.to_le_bytes()).collect()
}
