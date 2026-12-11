//! Tier 0 flat-line digital-silence auto-mute + pluggable `AudioTurnGate` trait & wire types
//! (`alex.voice.audio_gate.v1`).
//!
//! Kept strictly zero-heavy-dep pure Rust inside `crates/alex-voice` (which sits in Core's
//! dependency graph via `alex-agentd`). All neural ONNX / HTTP sidecar Tier 1–3 inference and
//! Blind A/B swapping live strictly in `plugins/voice` and `plugins/serve` (`0 B` Core bloat).

use crate::vad::{Vad, VadConfig, VadEvent};

pub const AUDIO_GATE_SCHEMA_V1: &str = "alex.voice.audio_gate.v1";

/// Closed action set emitted by the Tier 0–3 audio gate before waking STT or the main LLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum GateAction {
    #[cfg_attr(feature = "serde", serde(rename = "flat_silent", alias = "silence"))]
    Silence,
    IgnoreSideTalk,
    ListenPassively,
    Backchannel,
    SpeechStart,
    FloorTake,
    SpeechEnd,
    Act,
    Speak,
}

impl GateAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Silence => "flat_silent",
            Self::IgnoreSideTalk => "ignore_side_talk",
            Self::ListenPassively => "listen_passively",
            Self::Backchannel => "backchannel",
            Self::SpeechStart => "speech_start",
            Self::FloorTake => "floor_take",
            Self::SpeechEnd => "speech_end",
            Self::Act => "act",
            Self::Speak => "speak",
        }
    }

    /// True if this action is a passive non-interrupting classification
    /// (`Backchannel`, `IgnoreSideTalk`, `ListenPassively`).
    pub fn is_passive_override(self) -> bool {
        matches!(self, Self::IgnoreSideTalk | Self::ListenPassively | Self::Backchannel)
    }

    /// True if this action should interrupt active assistant playback (barge-in).
    /// Backchannels ("uh-huh", "sim"), passive listening, and side-talk MUST NOT interrupt!
    pub fn triggers_barge_in(self) -> bool {
        matches!(self, Self::SpeechStart | Self::FloorTake | Self::Act | Self::Speak)
    }

    /// True if this action should wake downstream STT / main LLM processing.
    pub fn wakes_downstream(self) -> bool {
        matches!(
            self,
            Self::SpeechStart | Self::FloorTake | Self::SpeechEnd | Self::Act | Self::Speak
        )
    }
}

/// License classification for audio gate models (fail-closed hygiene for public billing/builds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum LicenseClass {
    Permissive,
    InternalOnly,
}

impl LicenseClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Permissive => "permissive",
            Self::InternalOnly => "internal_only",
        }
    }
}

/// Wire decision emitted by any Tier 0–3 audio gate (`alex.voice.audio_gate.v1`).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct GateDecision {
    pub tier: u8,
    pub action: GateAction,
    pub speech_prob: f32,
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub turn_end_prob: Option<f32>,
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub backchannel_prob: Option<f32>,
    #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
    pub primary_speaker_prob: Option<f32>,
    pub latency_us: u64,
    pub model_id: String,
    pub license_class: LicenseClass,
}

impl GateDecision {
    pub fn tier0_flatline() -> Self {
        Self {
            tier: 0,
            action: GateAction::Silence,
            speech_prob: 0.0,
            turn_end_prob: None,
            backchannel_prob: None,
            primary_speaker_prob: None,
            latency_us: 0,
            model_id: "tier0-flatline-guard".into(),
            license_class: LicenseClass::Permissive,
        }
    }
}

/// Tier 0 digital-silence / muted-mic flat-line detector configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FlatlineConfig {
    /// Sample rate (Hz). Default: `16_000`.
    pub sample_rate: u32,
    /// Frame duration (ms). Default: `20` (320 samples at 16 kHz).
    pub frame_ms: u32,
    /// Peak `|sample|` at or below which a frame is considered flat-line digital silence.
    /// Default: `4` (≈ -78 dBFS, catches muted mics, zeroed buffers, and 1–2 LSB ADC dither).
    pub flatline_peak_i16: i16,
    /// Number of consecutive flat-line frames required before entering auto-mute (default: `15` = 300 ms).
    pub flatline_frames: u32,
}

impl Default for FlatlineConfig {
    fn default() -> Self {
        Self {
            sample_rate: 16_000,
            frame_ms: 20,
            flatline_peak_i16: 4,
            flatline_frames: 15,
        }
    }
}

/// Pure-Rust zero-allocation Tier 0 flat-line guard.
///
/// When the microphone stream is digitally silent / muted (`peak_i16 <= flatline_peak_i16` for
/// `flatline_frames` consecutive frames) OR explicitly hardware-muted, [`FlatlineGuard::check_chunk`]
/// returns `true` (auto-muted) in O(N) integer ops with zero heap allocations, allowing the caller
/// to bypass Tier 1–3 neural VAD, STT, and LLM calls completely (0% GPU / minimal CPU waste).
#[derive(Debug, Clone)]
pub struct FlatlineGuard {
    cfg: FlatlineConfig,
    frame_len: usize,
    in_frame: usize,
    frame_peak: i16,
    flat_run: u32,
    auto_muted: bool,
    explicit_muted: bool,
    total_frames: u64,
    bypassed_frames: u64,
}

impl FlatlineGuard {
    pub fn new(mut cfg: FlatlineConfig) -> Self {
        cfg.flatline_frames = cfg.flatline_frames.max(1);
        let frame_len = (cfg.sample_rate as usize * cfg.frame_ms as usize / 1000).max(1);
        Self {
            cfg,
            frame_len,
            in_frame: 0,
            frame_peak: 0,
            flat_run: 0,
            auto_muted: false,
            explicit_muted: false,
            total_frames: 0,
            bypassed_frames: 0,
        }
    }

    pub fn config(&self) -> FlatlineConfig {
        self.cfg
    }

    pub fn set_explicit_muted(&mut self, muted: bool) {
        self.explicit_muted = muted;
        if muted {
            self.auto_muted = true;
        } else {
            self.auto_muted = false;
            self.flat_run = 0;
        }
    }

    pub fn is_explicit_muted(&self) -> bool {
        self.explicit_muted
    }

    pub fn is_auto_muted(&self) -> bool {
        self.explicit_muted || self.auto_muted
    }

    pub fn bypassed_frames(&self) -> u64 {
        self.bypassed_frames
    }

    pub fn total_frames(&self) -> u64 {
        self.total_frames
    }

    pub fn reset(&mut self) {
        self.in_frame = 0;
        self.frame_peak = 0;
        self.flat_run = 0;
        self.auto_muted = false;
    }

    /// Inspect a PCM16 chunk with zero heap allocation.
    /// Returns `true` when the ENTIRE chunk is suppressed by Tier 0 flat-line / explicit mute
    /// (safe to skip Tier 1–3 inference completely!), or `false` when non-flat audio is present.
    pub fn is_chunk_suppressed(&mut self, samples: &[i16]) -> bool {
        if samples.is_empty() {
            return self.is_auto_muted();
        }
        if self.explicit_muted {
            let frames = (samples.len() / self.frame_len).max(1) as u64;
            self.total_frames += frames;
            self.bypassed_frames += frames;
            return true;
        }

        let mut any_non_flat = false;
        let threshold = self.cfg.flatline_peak_i16.saturating_abs();
        for &s in samples {
            let abs_s = if s == i16::MIN { i16::MAX } else { s.abs() };
            if abs_s > self.frame_peak {
                self.frame_peak = abs_s;
            }
            if abs_s > threshold {
                any_non_flat = true;
                self.flat_run = 0;
                self.auto_muted = false;
            }
            self.in_frame += 1;
            if self.in_frame == self.frame_len {
                self.total_frames += 1;
                if self.frame_peak <= threshold {
                    self.flat_run = self.flat_run.saturating_add(1);
                    if self.flat_run >= self.cfg.flatline_frames {
                        self.auto_muted = true;
                        self.bypassed_frames += 1;
                    }
                } else {
                    self.flat_run = 0;
                    self.auto_muted = false;
                }
                self.in_frame = 0;
                self.frame_peak = 0;
            }
        }
        !any_non_flat && self.auto_muted
    }
}

/// Pluggable audio turn-taking gate (`crates/alex-voice` pure-Rust trait).
/// Energy VAD stays the built-in zero-dep default; Tier 1–3 ONNX/sidecar gates implement this
/// trait or drive it from `plugins/voice` and `plugins/serve`.
pub trait AudioTurnGate: Send {
    fn process_16k(&mut self, samples: &[i16]) -> Vec<GateDecision>;
    fn speaking(&self) -> bool;
    fn reset(&mut self);
    fn model_id(&self) -> &str;
    fn tier(&self) -> u8;
}

/// Built-in zero-dep default gate: Tier 0 [`FlatlineGuard`] followed by [`Vad`] (`-38 dBFS` RMS).
pub struct EnergyAudioGate {
    flatline: FlatlineGuard,
    vad: Vad,
}

impl EnergyAudioGate {
    pub fn new(flatline_cfg: FlatlineConfig, vad_cfg: VadConfig) -> Self {
        Self {
            flatline: FlatlineGuard::new(flatline_cfg),
            vad: Vad::new(vad_cfg),
        }
    }

    pub fn flatline(&self) -> &FlatlineGuard {
        &self.flatline
    }

    pub fn flatline_mut(&mut self) -> &mut FlatlineGuard {
        &mut self.flatline
    }

    pub fn vad(&self) -> &Vad {
        &self.vad
    }

    /// Toggle hardware/explicit mute. If muting while an utterance is currently open, immediately
    /// resets VAD state and returns a Tier 0 `SpeechEnd` so the caller can close the turn even if
    /// no subsequent microphone audio chunks arrive.
    pub fn set_explicit_muted(&mut self, muted: bool) -> Option<GateDecision> {
        self.flatline.set_explicit_muted(muted);
        if muted && self.vad.speaking() {
            self.vad = Vad::new(self.vad.config());
            return Some(GateDecision {
                tier: 0,
                action: GateAction::SpeechEnd,
                speech_prob: 0.0,
                turn_end_prob: Some(1.0),
                backchannel_prob: None,
                primary_speaker_prob: None,
                latency_us: 0,
                model_id: "tier0-flatline-guard".into(),
                license_class: LicenseClass::Permissive,
            });
        }
        None
    }
}

impl Default for EnergyAudioGate {
    fn default() -> Self {
        Self::new(FlatlineConfig::default(), VadConfig::default())
    }
}

impl AudioTurnGate for EnergyAudioGate {
    fn process_16k(&mut self, samples: &[i16]) -> Vec<GateDecision> {
        let suppressed = self.flatline.is_chunk_suppressed(samples);
        // Hardware/explicit mute MUST NEVER forward live microphone samples to the VAD!
        // If an utterance was open, close it cleanly via SpeechEnd and reset VAD state.
        if self.flatline.is_explicit_muted() {
            if self.vad.speaking() {
                self.vad = Vad::new(self.vad.config());
                return vec![GateDecision {
                    tier: 0,
                    action: GateAction::SpeechEnd,
                    speech_prob: 0.0,
                    turn_end_prob: Some(1.0),
                    backchannel_prob: None,
                    primary_speaker_prob: None,
                    latency_us: 0,
                    model_id: "tier0-flatline-guard".into(),
                    license_class: LicenseClass::Permissive,
                }];
            }
            return Vec::new();
        }
        // Tier 0 flat-line short-circuit when not currently inside an open utterance:
        // guarantees 0 allocations & 0 downstream work during flat-line periods while letting
        // an active utterance still close cleanly via hang frames!
        if suppressed && !self.vad.speaking() {
            return Vec::new();
        }
        let events = self.vad.push(samples);
        let db = self.vad.last_dbfs();
        let speech_prob = ((db + 60.0) / 45.0).clamp(0.0, 1.0);
        let mut out = Vec::with_capacity(events.len());
        for ev in events {
            let action = match ev {
                VadEvent::SpeechStart { .. } => GateAction::SpeechStart,
                VadEvent::SpeechEnd { .. } => GateAction::SpeechEnd,
            };
            out.push(GateDecision {
                tier: 1,
                action,
                speech_prob,
                turn_end_prob: matches!(action, GateAction::SpeechEnd).then_some(1.0),
                backchannel_prob: None,
                primary_speaker_prob: None,
                latency_us: 0,
                model_id: "energy-vad-v1".into(),
                license_class: LicenseClass::Permissive,
            });
        }
        out
    }

    fn speaking(&self) -> bool {
        self.vad.speaking()
    }

    fn reset(&mut self) {
        self.flatline.reset();
        self.vad = Vad::new(self.vad.config());
    }

    fn model_id(&self) -> &str {
        "energy-vad-v1"
    }

    fn tier(&self) -> u8 {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vad::tone;

    #[test]
    fn flatline_guard_auto_mutes_on_digital_silence_and_wakes_immediately_on_speech() {
        let mut guard = FlatlineGuard::new(FlatlineConfig::default());
        // 15 frames * 320 samples = 4800 samples of 0..=4 LSB dither -> enters auto-mute.
        let silence = vec![2i16; 320 * 20];
        assert!(guard.is_chunk_suppressed(&silence));
        assert!(guard.is_auto_muted());
        assert!(guard.bypassed_frames() >= 5);

        // Subsequent silent chunk stays suppressed with 0 allocations.
        assert!(guard.is_chunk_suppressed(&vec![0i16; 320 * 10]));
        assert!(guard.is_auto_muted());

        // Single loud speech frame wakes immediately.
        let speech = tone(250.0, -14.0, 40, 16_000);
        assert!(!guard.is_chunk_suppressed(&speech));
        assert!(!guard.is_auto_muted());
    }

    #[test]
    fn energy_audio_gate_skips_flatline_but_closes_open_utterance_cleanly() {
        let mut gate = EnergyAudioGate::default();
        // Flatline before speech: suppressed, zero events.
        assert!(gate.process_16k(&vec![0i16; 16 * 1000]).is_empty());
        assert!(gate.flatline().is_auto_muted());

        // Speech starts -> wakes cleanly.
        let start_ev = gate.process_16k(&tone(240.0, -12.0, 200, 16_000));
        assert_eq!(start_ev.len(), 1);
        assert_eq!(start_ev[0].action, GateAction::SpeechStart);
        assert!(gate.speaking());

        // Trailing flatline still closes the open utterance via SpeechEnd, then re-enters auto-mute!
        let end_ev = gate.process_16k(&vec![0i16; 16 * 800]);
        assert_eq!(end_ev.len(), 1);
        assert_eq!(end_ev[0].action, GateAction::SpeechEnd);
        assert!(!gate.speaking());
        assert!(gate.flatline().is_auto_muted());
    }

    #[test]
    fn backchannel_and_side_talk_never_trigger_barge_in_or_downstream_wake() {
        assert!(!GateAction::Backchannel.triggers_barge_in());
        assert!(!GateAction::IgnoreSideTalk.triggers_barge_in());
        assert!(!GateAction::ListenPassively.triggers_barge_in());
        assert!(!GateAction::Backchannel.wakes_downstream());
        assert!(GateAction::FloorTake.triggers_barge_in());
        assert!(GateAction::FloorTake.wakes_downstream());
        assert!(GateAction::Speak.triggers_barge_in());
        assert!(GateAction::Act.wakes_downstream());
    }

    #[test]
    fn explicit_mute_closes_open_utterance_without_forwarding_audio_and_unmute_recovers() {
        let mut gate = EnergyAudioGate::default();
        let speech = tone(240.0, -12.0, 200, 16_000);
        let start = gate.process_16k(&speech);
        assert_eq!(start.len(), 1);
        assert_eq!(start[0].action, GateAction::SpeechStart);
        assert!(gate.speaking());

        // Hardware mute during open utterance closes it cleanly even if loud audio arrives.
        gate.flatline_mut().set_explicit_muted(true);
        let close = gate.process_16k(&speech);
        assert_eq!(close.len(), 1);
        assert_eq!(close[0].action, GateAction::SpeechEnd);
        assert!(!gate.speaking());

        // Subsequent loud audio while muted returns empty with 0 VAD activity.
        assert!(gate.process_16k(&speech).is_empty());
        assert!(!gate.speaking());

        // Unmuting clears auto_muted + flat_run cleanly.
        gate.flatline_mut().set_explicit_muted(false);
        assert!(!gate.flatline().is_auto_muted());
        let after_unmute = gate.process_16k(&speech);
        assert_eq!(after_unmute.len(), 1);
        assert_eq!(after_unmute[0].action, GateAction::SpeechStart);
    }

    #[test]
    fn flatline_guard_clamps_zero_frames() {
        let guard = FlatlineGuard::new(FlatlineConfig {
            flatline_frames: 0,
            ..FlatlineConfig::default()
        });
        assert_eq!(guard.config().flatline_frames, 1);
    }
}
