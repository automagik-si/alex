//! Tier 0–3 Cascaded Audio Turn-Taking Gate (`alex.voice.audio_gate.v1`), Fail-Closed
//! Permissive Model License Policy, and Blind A/B Voice Profile Swapper (`alex.voice.blind_ab.v1`).
//!
//! Lives strictly inside `plugins/voice` (reused by `plugins/serve`) — `0 B` Core bloat.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alex_voice::gate::{
    AUDIO_GATE_SCHEMA_V1, AudioTurnGate, EnergyAudioGate, FlatlineConfig, FlatlineGuard,
    GateAction, GateDecision, LicenseClass,
};
use alex_voice::le_from_samples;
use alex_voice::vad::VadConfig;
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const BLIND_AB_SCHEMA_V1: &str = "alex.voice.blind_ab.v1";
pub const MAX_SIDECAR_RESPONSE_BYTES: usize = 256 * 1024;
pub const MAX_BLIND_AB_ARMS: usize = 8;

/// Verified permissive model allowlist (default for all public builds & billing).
pub const PERMISSIVE_AUDIO_GATE_MODELS: &[(&str, &str, u8)] = &[
    ("tier0-flatline-guard", "Apache-2.0", 0),
    ("energy-vad-v1", "Apache-2.0", 1),
    ("istupakov/firered-vad-onnx", "Apache-2.0", 1),
    ("silero-vad", "MIT", 1),
    ("strangelab/silero-vad-v6.3-16k-onnx-fp16-storage", "MIT", 1),
    ("pipecat-ai/backchannel-detector", "BSD-2-Clause", 2),
    ("p99lab/turn-1-mini", "Apache-2.0", 2),
    ("charcot-ai/marimba", "Apache-2.0", 2),
    ("abacusai/Smaug-Audio-Decisions-0.7B", "Apache-2.0", 3),
    ("neuphonic/neudecide", "Apache-2.0", 3),
];

/// Models blocked from public `alex` / billing due to NC, proprietary, revenue-cap, or anti-compete terms.
/// Permitted ONLY for internal local benchmarks when `--allow-internal-bench-models` is explicitly passed.
pub const INTERNAL_ONLY_BENCH_MODELS: &[(&str, &str)] = &[
    ("istupakov/ten-vad-onnx", "ten-vad-license (Agora anti-compete restriction)"),
    ("ai-coustics/vad-voice-focus", "ai-coustics proprietary license (.aicmodel)"),
    ("ai-coustics/quail-voice-focus", "ai-coustics proprietary license (.aicmodel)"),
    ("ai-coustics/rook", "ai-coustics proprietary license"),
    ("Qwen-Audio-3.1-Jev-Tiny", "CC BY-NC-SA 4.0 (non-commercial)"),
    ("audio-cpp/Audio-Decision", "CC BY-NC-SA 4.0 (non-commercial)"),
    ("fishaudio/drama-3", "revenue cap (<$500K/yr) & Section III(c) hosted TTS/voice-cloning ban"),
    ("LiquidAI/LFM3-1.7B", "LFM Open License v1.0 (<$10M/yr revenue cap)"),
    ("LiquidAI/LFM3-Omni-2B", "LFM Open License v1.0 (<$10M/yr revenue cap)"),
    ("llamaindex/OCRia-nano", "revenue/funding cap (<$2M) & competing-service ban"),
];

/// Fail-closed model license gate for Tier 1–3 voice models.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelLicensePolicy {
    /// Explicit opt-in for internal local benchmarking only (default `false`).
    #[serde(default)]
    pub allow_internal_bench_models: bool,
    /// When `true` (public billing / production), internal-only models are ALWAYS refused
    /// even if `allow_internal_bench_models` was set.
    #[serde(default = "default_true")]
    pub public_billing_mode: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ModelLicensePolicy {
    fn default() -> Self {
        Self {
            allow_internal_bench_models: false,
            public_billing_mode: true,
        }
    }
}

impl ModelLicensePolicy {
    pub fn internal_bench_opt_in() -> Self {
        Self {
            allow_internal_bench_models: true,
            public_billing_mode: false,
        }
    }

    /// Combine two policies fail-closed: public billing wins over internal opt-in, and internal
    /// bench models are allowed ONLY when BOTH policies explicitly allow them and neither is in
    /// public billing mode.
    pub fn strictest(a: Self, b: Self) -> Self {
        let public_billing_mode = a.public_billing_mode || b.public_billing_mode;
        Self {
            public_billing_mode,
            allow_internal_bench_models: !public_billing_mode
                && a.allow_internal_bench_models
                && b.allow_internal_bench_models,
        }
    }

    /// Classify a model ID and fail closed if not permitted under this policy.
    pub fn check_model_license(&self, model_id: &str) -> Result<LicenseClass> {
        let trimmed = model_id.trim();
        if trimmed.is_empty() {
            bail!("empty audio gate model_id (fail-closed)");
        }
        if let Some((_, _, _)) = PERMISSIVE_AUDIO_GATE_MODELS
            .iter()
            .find(|(id, _, _)| id.eq_ignore_ascii_case(trimmed))
        {
            return Ok(LicenseClass::Permissive);
        }

        let is_known_internal = INTERNAL_ONLY_BENCH_MODELS
            .iter()
            .find(|(id, _)| id.eq_ignore_ascii_case(trimmed))
            .map(|(_, reason)| *reason)
            .or_else(|| {
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("ai-coustics/") {
                    Some("ai-coustics proprietary model family")
                } else if lower.contains("ten-vad") {
                    Some("ten-vad-license anti-compete restriction")
                } else if lower.contains("jev-tiny") {
                    Some("CC BY-NC-SA 4.0 (non-commercial)")
                } else if lower.contains("drama-3") {
                    Some("revenue cap (<$500K/yr) & hosted TTS/voice-cloning restriction")
                } else if lower.contains("lfm3") {
                    Some("LFM Open License v1.0 (<$10M/yr revenue cap)")
                } else if lower.contains("ocria") {
                    Some("revenue/funding cap (<$2M) & competing-service restriction")
                } else {
                    None
                }
            });

        if let Some(reason) = is_known_internal {
            if self.public_billing_mode {
                bail!(
                    "refusing non-permissive model `{trimmed}` ({reason}) in public billing mode (fail-closed)"
                );
            }
            if !self.allow_internal_bench_models {
                bail!(
                    "refusing internal-only model `{trimmed}` ({reason}) without explicit `--allow-internal-bench-models`"
                );
            }
            return Ok(LicenseClass::InternalOnly);
        }

        bail!(
            "unrecognized audio gate model `{trimmed}` is not on the verified permissive allowlist (fail-closed)"
        );
    }
}

/// Configured audio gate stack for a call or Blind A/B arm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoiceGateProfile {
    pub profile_id: String,
    /// Human-readable gate stack descriptor (e.g. `"tier0+firered-vad+backchannel+turn1"` or `"tier0+marimba"`).
    pub gate_stack: String,
    /// Ordered model IDs active in this profile (every ID is verified against `ModelLicensePolicy`).
    pub model_ids: Vec<String>,
    /// Optional HTTP sidecar URL (`POST /v1/audio/gate`) serving Tier 1–3 ONNX/GPU inference.
    /// When `None`, runs the pure-Rust Tier 0 `FlatlineGuard` + Tier 1 `EnergyAudioGate` locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar_url: Option<String>,
    /// Per-chunk HTTP sidecar timeout in ms (default `250`, bounded `20..=5000`).
    #[serde(default = "default_sidecar_timeout_ms")]
    pub sidecar_timeout_ms: u64,
    /// Optional voice slug override for TTS on this arm (e.g. `"alex-ptbr"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice: Option<String>,
    /// Optional Tier 0 flatline override.
    #[serde(default)]
    pub flatline: FlatlineConfig,
}

fn default_sidecar_timeout_ms() -> u64 {
    250
}

impl VoiceGateProfile {
    pub fn energy_default() -> Self {
        Self {
            profile_id: "energy-baseline-v1".into(),
            gate_stack: "tier0+energy-vad-v1".into(),
            model_ids: vec!["tier0-flatline-guard".into(), "energy-vad-v1".into()],
            sidecar_url: None,
            sidecar_timeout_ms: default_sidecar_timeout_ms(),
            voice: None,
            flatline: FlatlineConfig::default(),
        }
    }

    pub fn validate(&self, policy: &ModelLicensePolicy) -> Result<Vec<LicenseClass>> {
        if self.profile_id.trim().is_empty() {
            bail!("VoiceGateProfile.profile_id must be non-empty");
        }
        if self.model_ids.is_empty() {
            bail!("VoiceGateProfile `{}` must declare at least one model_id", self.profile_id);
        }
        let mut classes = Vec::with_capacity(self.model_ids.len());
        for mid in &self.model_ids {
            classes.push(policy.check_model_license(mid)?);
        }
        if let Some(url) = self.sidecar_url.as_deref() {
            validate_sidecar_url(url, &self.profile_id)?;
        }
        Ok(classes)
    }
}

/// Refuse non-HTTP(S) schemes and non-loopback plaintext `http://` sidecar URLs (fail-closed SSRF guard).
pub fn validate_sidecar_url(raw_url: &str, profile_id: &str) -> Result<()> {
    let trimmed = raw_url.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .with_context(|| format!("VoiceGateProfile `{profile_id}` has invalid sidecar_url"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("VoiceGateProfile `{profile_id}` sidecar_url must not contain embedded credentials");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("VoiceGateProfile `{profile_id}` sidecar_url missing host"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let is_loopback = host.eq_ignore_ascii_case("localhost")
                || host == "127.0.0.1"
                || host == "::1"
                || host == "[::1]";
            if !is_loopback {
                bail!(
                    "VoiceGateProfile `{profile_id}` refuses non-loopback plaintext http:// sidecar_url (use https:// or loopback http://127.0.0.1 / [::1] / localhost)"
                );
            }
            Ok(())
        }
        other => bail!(
            "VoiceGateProfile `{profile_id}` sidecar_url has unsupported scheme `{other}` (expected https or loopback http)"
        ),
    }
}

/// Request wire payload sent to a Tier 1–3 ONNX / GPU sidecar (`POST /v1/audio/gate`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarGateRequest {
    pub schema: String,
    pub session_id: String,
    pub sample_rate: u32,
    pub pcm16_le_base64: String,
    pub assistant_speaking: bool,
    pub model_ids: Vec<String>,
}

/// Response wire payload returned by a Tier 1–3 ONNX / GPU sidecar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidecarGateResponse {
    #[serde(default)]
    pub schema: String,
    pub decisions: Vec<GateDecision>,
}

/// Runtime Tier 0–3 audio gate combining zero-alloc Tier 0 [`FlatlineGuard`], local
/// [`EnergyAudioGate`], and optional Tier 1–3 ONNX/GPU HTTP sidecar with fail-closed license
/// enforcement on both configured models AND returned sidecar decisions.
pub struct CascadedAudioGate {
    profile: VoiceGateProfile,
    policy: ModelLicensePolicy,
    flatline: FlatlineGuard,
    energy: EnergyAudioGate,
    http: Option<reqwest::Client>,
    speaking: bool,
    false_trigger_count: u64,
    tier0_suppressed_chunks: u64,
    sidecar_fallback_count: u64,
    in_sidecar_fallback: bool,
    fallback_owns_turn: bool,
    fallback_quiet_chunks: u32,
}

impl CascadedAudioGate {
    pub fn new(profile: VoiceGateProfile, policy: ModelLicensePolicy) -> Result<Self> {
        profile.validate(&policy)?;
        let http = if profile.sidecar_url.is_some() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let timeout = Duration::from_millis(profile.sidecar_timeout_ms.clamp(20, 5_000));
            Some(
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(timeout)
                    .build()
                    .context("building PQ-TLS client for audio gate sidecar")?,
            )
        } else {
            None
        };
        let flatline = FlatlineGuard::new(profile.flatline);
        let energy = EnergyAudioGate::new(profile.flatline, VadConfig::default());
        Ok(Self {
            profile,
            policy,
            flatline,
            energy,
            http,
            speaking: false,
            false_trigger_count: 0,
            tier0_suppressed_chunks: 0,
            sidecar_fallback_count: 0,
            in_sidecar_fallback: false,
            fallback_owns_turn: false,
            fallback_quiet_chunks: 0,
        })
    }

    pub fn profile(&self) -> &VoiceGateProfile {
        &self.profile
    }

    /// Toggle hardware/explicit mute. When muting during an open utterance, immediately closes
    /// the turn and returns a Tier 0 `SpeechEnd` so the caller does not wait for another audio chunk.
    pub fn set_explicit_muted(&mut self, muted: bool) -> Option<GateDecision> {
        self.flatline.set_explicit_muted(muted);
        let _ = self.energy.set_explicit_muted(muted);
        if muted && self.speaking {
            self.speaking = false;
            self.in_sidecar_fallback = false;
            self.fallback_owns_turn = false;
            self.fallback_quiet_chunks = 0;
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

    pub fn speaking(&self) -> bool {
        self.speaking
    }

    pub fn tier0_suppressed_chunks(&self) -> u64 {
        self.tier0_suppressed_chunks
    }

    pub fn sidecar_fallback_count(&self) -> u64 {
        self.sidecar_fallback_count
    }

    pub fn false_trigger_count(&self) -> u64 {
        self.false_trigger_count
    }

    pub fn record_false_trigger(&mut self) {
        self.false_trigger_count = self.false_trigger_count.saturating_add(1);
    }

    pub fn reset(&mut self) {
        self.flatline.reset();
        self.energy.reset();
        self.speaking = false;
        self.in_sidecar_fallback = false;
        self.fallback_owns_turn = false;
        self.fallback_quiet_chunks = 0;
    }

    /// Evaluate one 16 kHz mono PCM16 chunk through Tier 0 -> Tier 1–3.
    pub async fn evaluate_16k(
        &mut self,
        session_id: &str,
        samples_16k: &[i16],
        assistant_speaking: bool,
    ) -> Result<Vec<GateDecision>> {
        // Explicit mute MUST close any open utterance immediately even on empty/final chunks
        // and NEVER forward live microphone audio to the sidecar or VAD.
        if self.flatline.is_explicit_muted() {
            if !samples_16k.is_empty() {
                let _ = self.flatline.is_chunk_suppressed(samples_16k);
                self.tier0_suppressed_chunks = self.tier0_suppressed_chunks.saturating_add(1);
            }
            if self.speaking {
                self.speaking = false;
                self.energy.reset();
                self.in_sidecar_fallback = false;
                self.fallback_owns_turn = false;
                self.fallback_quiet_chunks = 0;
                return Ok(vec![GateDecision {
                    tier: 0,
                    action: GateAction::SpeechEnd,
                    speech_prob: 0.0,
                    turn_end_prob: Some(1.0),
                    backchannel_prob: None,
                    primary_speaker_prob: None,
                    latency_us: 0,
                    model_id: "tier0-flatline-guard".into(),
                    license_class: LicenseClass::Permissive,
                }]);
            }
            return Ok(Vec::new());
        }
        if samples_16k.is_empty() {
            return Ok(Vec::new());
        }

        // Tier 0: zero-allocation flat-line auto-mute when not inside an active utterance.
        let suppressed = self.flatline.is_chunk_suppressed(samples_16k);
        if suppressed && !self.speaking {
            self.tier0_suppressed_chunks = self.tier0_suppressed_chunks.saturating_add(1);
            return Ok(Vec::new());
        }

        // If the fallback energy VAD opened the current utterance during a sidecar outage, keep
        // feeding it until it emits `SpeechEnd` so sidecar recovery with empty batches cannot
        // strand the open turn!
        if self.fallback_owns_turn && self.energy.speaking() {
            let started = Instant::now();
            let mut decisions = self.energy.process_16k(samples_16k);
            let elapsed_us = started.elapsed().as_micros() as u64;
            for d in &mut decisions {
                d.latency_us = elapsed_us;
                self.update_speaking_state(d.action);
            }
            if !self.energy.speaking() {
                self.fallback_owns_turn = false;
                self.in_sidecar_fallback = false;
            }
            return Ok(decisions);
        }

        // Tier 1–3 sidecar path (ONNX firered-vad / backchannel-detector / turn-1-mini / GPU marimba / Smaug / neudecide).
        if let (Some(url), Some(http)) = (self.profile.sidecar_url.as_deref(), self.http.as_ref()) {
            let started = Instant::now();
            let pcm_bytes = le_from_samples(samples_16k);
            let req = SidecarGateRequest {
                schema: AUDIO_GATE_SCHEMA_V1.into(),
                session_id: session_id.into(),
                sample_rate: 16_000,
                pcm16_le_base64: B64.encode(pcm_bytes),
                assistant_speaking,
                model_ids: self.profile.model_ids.clone(),
            };
            let sidecar_outcome = fetch_sidecar_response(http, url, &req).await;
            match sidecar_outcome {
                Ok(parsed) => {
                    let elapsed_us = started.elapsed().as_micros() as u64;
                    // Phase 1: Validate EVERY decision against license policy BEFORE mutating any state!
                    let mut validated = Vec::with_capacity(parsed.decisions.len());
                    for mut d in parsed.decisions {
                        if d.tier > 3 {
                            bail!("sidecar returned invalid gate tier {}", d.tier);
                        }
                        let lic = self.policy.check_model_license(&d.model_id)?;
                        d.license_class = lic;
                        if d.latency_us == 0 {
                            d.latency_us = elapsed_us;
                        }
                        validated.push(d);
                    }
                    // Phase 2: Resolve cross-tier precedence cleanly (bidirectional: higher-tier
                    // active overrides lower-tier passive; higher/equal-tier passive overrides
                    // lower/equal-tier active).
                    let resolved = resolve_decision_batch(validated);
                    // Phase 3: Commit state changes atomically only after full validation.
                    self.in_sidecar_fallback = false;
                    self.fallback_quiet_chunks = 0;
                    for d in &resolved {
                        self.update_speaking_state(d.action);
                    }
                    return Ok(resolved);
                }
                Err(_) => {
                    // Transient transport / timeout / oversized / malformed sidecar response:
                    // record fallback telemetry and reset stale energy VAD on outage entry.
                    self.sidecar_fallback_count = self.sidecar_fallback_count.saturating_add(1);
                    if !self.in_sidecar_fallback {
                        self.energy.reset();
                        self.in_sidecar_fallback = true;
                        self.fallback_quiet_chunks = 0;
                    }
                    // If the sidecar opened this utterance before failing, `self.energy` never saw
                    // onset and cannot emit `SpeechEnd` on its own — reconcile trailing silence!
                    if self.speaking && !self.energy.speaking() {
                        let chunk_quiet = suppressed || chunk_rms_dbfs(samples_16k) < -38.0;
                        if chunk_quiet {
                            self.fallback_quiet_chunks =
                                self.fallback_quiet_chunks.saturating_add(1);
                            if suppressed || self.fallback_quiet_chunks >= 2 {
                                self.speaking = false;
                                self.fallback_quiet_chunks = 0;
                                return Ok(vec![GateDecision {
                                    tier: 1,
                                    action: GateAction::SpeechEnd,
                                    speech_prob: 0.0,
                                    turn_end_prob: Some(1.0),
                                    backchannel_prob: None,
                                    primary_speaker_prob: None,
                                    latency_us: started.elapsed().as_micros() as u64,
                                    model_id: "energy-vad-v1".into(),
                                    license_class: LicenseClass::Permissive,
                                }]);
                            }
                            return Ok(Vec::new());
                        } else {
                            self.fallback_quiet_chunks = 0;
                            return Ok(Vec::new());
                        }
                    }
                }
            }
        }

        // Pure-Rust Tier 0 + Tier 1 energy path / fallback.
        let started = Instant::now();
        let mut decisions = self.energy.process_16k(samples_16k);
        let elapsed_us = started.elapsed().as_micros() as u64;
        for d in &mut decisions {
            d.latency_us = elapsed_us;
            self.update_speaking_state(d.action);
        }
        if self.in_sidecar_fallback && self.energy.speaking() {
            self.fallback_owns_turn = true;
        } else if !self.energy.speaking() {
            self.fallback_owns_turn = false;
        }
        Ok(decisions)
    }

    fn update_speaking_state(&mut self, action: GateAction) {
        match action {
            GateAction::SpeechStart | GateAction::FloorTake | GateAction::Act | GateAction::Speak => {
                self.speaking = true;
            }
            GateAction::SpeechEnd => {
                self.speaking = false;
            }
            GateAction::Silence
            | GateAction::IgnoreSideTalk
            | GateAction::ListenPassively
            | GateAction::Backchannel => {}
        }
    }
}

async fn fetch_sidecar_response(
    http: &reqwest::Client,
    url: &str,
    req: &SidecarGateRequest,
) -> Result<SidecarGateResponse> {
    let mut resp = http.post(url).json(req).send().await?;
    if !resp.status().is_success() {
        bail!("sidecar HTTP {}", resp.status());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len().saturating_add(chunk.len()) > MAX_SIDECAR_RESPONSE_BYTES {
            bail!(
                "sidecar response exceeded {MAX_SIDECAR_RESPONSE_BYTES} byte cap"
            );
        }
        body.extend_from_slice(&chunk);
    }
    let parsed: SidecarGateResponse = serde_json::from_slice(&body)?;
    Ok(parsed)
}

/// Resolve a sidecar decision batch deterministically across tiers so the gate and live
/// session always agree on one non-contradictory chunk outcome:
/// - If `max_passive_tier >= max_active_tier`, passive overrides (`Backchannel`, `IgnoreSideTalk`,
///   `ListenPassively`) suppress all lower-or-equal-tier active triggers (`SpeechStart`,
///   `FloorTake`, `Act`, `Speak`).
/// - If `max_active_tier > max_passive_tier` (e.g., Tier 3 `FloorTake` overriding Tier 2
///   `Backchannel`), the higher-tier active decision suppresses the lower-tier passive decision.
pub fn resolve_decision_batch(decisions: Vec<GateDecision>) -> Vec<GateDecision> {
    let max_passive_tier = decisions
        .iter()
        .filter(|d| d.action.is_passive_override())
        .map(|d| d.tier)
        .max();
    let max_active_tier = decisions
        .iter()
        .filter(|d| d.action.triggers_barge_in())
        .map(|d| d.tier)
        .max();
    match (max_passive_tier, max_active_tier) {
        (Some(passive_tier), Some(active_tier)) if passive_tier >= active_tier => decisions
            .into_iter()
            .filter(|d| !(d.action.triggers_barge_in() && d.tier <= passive_tier))
            .collect(),
        (Some(_passive_tier), Some(active_tier)) => decisions
            .into_iter()
            .filter(|d| !(d.action.is_passive_override() && d.tier < active_tier))
            .collect(),
        _ => decisions,
    }
}

fn chunk_rms_dbfs(samples: &[i16]) -> f32 {
    if samples.is_empty() {
        return -120.0;
    }
    let sum_sq: f64 = samples
        .iter()
        .map(|&s| {
            let x = s as f64 / 32768.0;
            x * x
        })
        .sum();
    let rms = (sum_sq / samples.len() as f64).sqrt();
    if rms > 0.0 {
        (20.0 * rms.log10()) as f32
    } else {
        -120.0
    }
}

/// Config file loaded for Blind A/B voice dogfooding (`ALEX_LIVE_AB_CONFIG`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindAbConfig {
    #[serde(default = "default_ab_schema")]
    pub schema: String,
    /// Secret randomization salt so arm labels (`arm_a`/`arm_b`) cannot be guessed from session IDs.
    pub salt: String,
    pub profiles: Vec<VoiceGateProfile>,
    #[serde(default)]
    pub policy: ModelLicensePolicy,
}

fn default_ab_schema() -> String {
    BLIND_AB_SCHEMA_V1.into()
}

/// Client-visible opaque arm assignment (NEVER reveals `revealed_profile_id` or `model_ids`!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueArmAssignment {
    pub schema: String,
    pub session_id: String,
    pub call_id: String,
    pub arm_label: String,
}

/// Sealed JSONL receipt (`alex.voice.blind_ab.v1`) written strictly to the operator log file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlindAbReceipt {
    pub schema: String,
    pub timestamp_ms: u64,
    pub session_id: String,
    pub call_id: String,
    pub arm_label: String,
    pub revealed_profile_id: String,
    pub gate_stack: String,
    pub model_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barge_in_ms: Option<u64>,
    pub false_trigger_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preference_vote: Option<String>,
}

/// Blind A/B voice profile swapper behind one live call/mic endpoint.
#[derive(Debug, Clone)]
pub struct BlindAbSwapper {
    cfg: BlindAbConfig,
    log_path: Option<PathBuf>,
}

impl BlindAbSwapper {
    pub fn new(cfg: BlindAbConfig, log_path: Option<PathBuf>) -> Result<Self> {
        if cfg.profiles.len() < 2 || cfg.profiles.len() > MAX_BLIND_AB_ARMS {
            bail!(
                "BlindAbConfig requires between 2 and {MAX_BLIND_AB_ARMS} voice profiles (got {})",
                cfg.profiles.len()
            );
        }
        if cfg.salt.trim().is_empty() {
            bail!("BlindAbConfig.salt must be non-empty");
        }
        let mut seen = std::collections::BTreeSet::new();
        for p in &cfg.profiles {
            p.validate(&cfg.policy)?;
            if !seen.insert(p.profile_id.clone()) {
                bail!("duplicate profile_id `{}` in BlindAbConfig", p.profile_id);
            }
        }
        Ok(Self { cfg, log_path })
    }

    pub fn load_from_path(config_path: &Path, log_path: Option<PathBuf>) -> Result<Self> {
        let raw = fs::read_to_string(config_path)
            .with_context(|| format!("reading Blind A/B config {}", config_path.display()))?;
        let cfg: BlindAbConfig = serde_json::from_str(&raw)
            .with_context(|| format!("parsing Blind A/B config {}", config_path.display()))?;
        Self::new(cfg, log_path)
    }

    pub fn policy(&self) -> ModelLicensePolicy {
        self.cfg.policy
    }

    pub fn log_path(&self) -> Option<&Path> {
        self.log_path.as_deref()
    }

    pub fn arm_count(&self) -> usize {
        self.cfg.profiles.len()
    }

    /// Deterministically assign an opaque arm label (`arm_a`, `arm_b`, ...) and its backing
    /// [`VoiceGateProfile`] for `(session_id, call_id)`.
    ///
    /// Crucially, the mapping from `(arm_a, arm_b)` -> `profiles[i]` is ALSO permuted per
    /// `session_id` using `salt`, so listeners cannot learn that `arm_a` is always profile 0!
    pub fn assign(&self, session_id: &str, call_id: &str) -> (OpaqueArmAssignment, VoiceGateProfile) {
        let n = self.cfg.profiles.len();
        let slot = keyed_index(&self.cfg.salt, "slot", session_id, call_id, n);
        let perm_offset = keyed_index(&self.cfg.salt, "perm", session_id, "", n);
        let profile_idx = (slot + perm_offset) % n;
        let arm_label = arm_label_for_slot(slot);
        let opaque = OpaqueArmAssignment {
            schema: BLIND_AB_SCHEMA_V1.into(),
            session_id: session_id.into(),
            call_id: call_id.into(),
            arm_label,
        };
        (opaque, self.cfg.profiles[profile_idx].clone())
    }

    /// Resolve an opaque `arm_label` back to its profile for `(session_id, call_id)` when logging
    /// a sealed operator receipt or preference vote.
    pub fn reveal_for_arm(
        &self,
        session_id: &str,
        _call_id: &str,
        arm_label: &str,
    ) -> Option<&VoiceGateProfile> {
        let n = self.cfg.profiles.len();
        let slot = slot_from_arm_label(arm_label)?;
        if slot >= n {
            return None;
        }
        let perm_offset = keyed_index(&self.cfg.salt, "perm", session_id, "", n);
        let profile_idx = (slot + perm_offset) % n;
        self.cfg.profiles.get(profile_idx)
    }

    /// Validate a vote string strictly against THIS swapper's configured arm count
    /// (`win`, `loss`, `tie`, or `arm_a..arm_<n>` where `slot < self.cfg.profiles.len()`).
    pub fn is_valid_vote_for_config(&self, vote: &str) -> bool {
        let v = vote.trim();
        if v.eq_ignore_ascii_case("win")
            || v.eq_ignore_ascii_case("loss")
            || v.eq_ignore_ascii_case("tie")
        {
            return true;
        }
        slot_from_arm_label(v).is_some_and(|slot| slot < self.cfg.profiles.len())
    }

    /// Append a sealed receipt line (`alex.voice.blind_ab.v1`) to the operator JSONL log.
    ///
    /// Fails closed if `log_path` is unset, `preference_vote` is invalid for the configured arm
    /// count, or `log_path` is a symlink (`O_NOFOLLOW` on Unix). Enforces `0600` permissions on
    /// the opened file descriptor even for pre-existing files.
    pub fn record_receipt(&self, receipt: &BlindAbReceipt) -> Result<()> {
        let Some(path) = self.log_path.as_deref() else {
            bail!("blind A/B receipt log path is not configured");
        };
        if let Some(vote) = receipt.preference_vote.as_deref()
            && !self.is_valid_vote_for_config(vote)
        {
            bail!(
                "invalid blind A/B preference_vote `{vote}` for {}-arm experiment",
                self.cfg.profiles.len()
            );
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(not(unix))]
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                bail!("refusing to write blind A/B receipt log to symlink {}", path.display());
            }
        }
        let mut file = opts
            .open(path)
            .with_context(|| format!("opening blind A/B receipt log {}", path.display()))?;
        let file_meta = file.metadata()?;
        if !file_meta.file_type().is_file() {
            bail!("blind A/B receipt log {} is not a regular file", path.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = file_meta.permissions().mode() & 0o7777;
            if mode != 0o600 {
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("restricting permissions to 0600 on {}", path.display()))?;
            }
        }
        let line = serde_json::to_string(receipt)?;
        writeln!(file, "{line}")?;
        file.flush()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_receipt(
        &self,
        opaque: &OpaqueArmAssignment,
        profile: &VoiceGateProfile,
        ttft_ms: Option<u64>,
        barge_in_ms: Option<u64>,
        false_trigger_count: u64,
        preference_vote: Option<String>,
    ) -> BlindAbReceipt {
        BlindAbReceipt {
            schema: BLIND_AB_SCHEMA_V1.into(),
            timestamp_ms: now_ms(),
            session_id: opaque.session_id.clone(),
            call_id: opaque.call_id.clone(),
            arm_label: opaque.arm_label.clone(),
            revealed_profile_id: profile.profile_id.clone(),
            gate_stack: profile.gate_stack.clone(),
            model_ids: profile.model_ids.clone(),
            ttft_ms,
            barge_in_ms,
            false_trigger_count,
            preference_vote,
        }
    }
}

/// Unblinded aggregate stats computed by `alex voice ab-report --log FILE`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BlindAbProfileStats {
    pub profile_id: String,
    pub gate_stack: String,
    pub calls: u64,
    pub wins: u64,
    pub ties: u64,
    pub losses: u64,
    pub total_false_triggers: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean_ttft_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean_barge_in_ms: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BlindAbReport {
    pub schema: String,
    pub total_receipts: usize,
    pub profiles: Vec<BlindAbProfileStats>,
}

pub fn summarize_blind_ab_log(path: &Path) -> Result<BlindAbReport> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading blind A/B log {}", path.display()))?;
    #[derive(Default)]
    struct Acc {
        gate_stack: String,
        calls: u64,
        wins: u64,
        ties: u64,
        losses: u64,
        false_triggers: u64,
        ttft_sum: u128,
        ttft_n: u64,
        barge_sum: u128,
        barge_n: u64,
    }
    let mut by_profile: BTreeMap<String, Acc> = BTreeMap::new();
    let mut seen_calls: HashSet<String> = HashSet::new();
    let mut total_receipts = 0usize;

    for (idx, line) in raw.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let rec: BlindAbReceipt = serde_json::from_str(t)
            .with_context(|| format!("parsing blind A/B receipt line {}", idx + 1))?;
        // Deduplicate retried votes for the same call_id (first persisted receipt wins).
        if !rec.call_id.trim().is_empty() && !seen_calls.insert(rec.call_id.clone()) {
            continue;
        }
        total_receipts += 1;
        let acc = by_profile.entry(rec.revealed_profile_id).or_default();
        if acc.gate_stack.is_empty() {
            acc.gate_stack = rec.gate_stack;
        }
        acc.calls += 1;
        acc.false_triggers += rec.false_trigger_count;
        if let Some(ms) = rec.ttft_ms {
            acc.ttft_sum += ms as u128;
            acc.ttft_n += 1;
        }
        if let Some(ms) = rec.barge_in_ms {
            acc.barge_sum += ms as u128;
            acc.barge_n += 1;
        }
        if let Some(vote) = rec.preference_vote.as_deref() {
            let v = vote.trim().to_ascii_lowercase();
            if v == "tie" {
                acc.ties += 1;
            } else if v == rec.arm_label.to_ascii_lowercase() || v == "win" {
                acc.wins += 1;
            } else if v.starts_with("arm_") || v == "loss" {
                acc.losses += 1;
            }
        }
    }

    let profiles = by_profile
        .into_iter()
        .map(|(profile_id, a)| BlindAbProfileStats {
            profile_id,
            gate_stack: a.gate_stack,
            calls: a.calls,
            wins: a.wins,
            ties: a.ties,
            losses: a.losses,
            total_false_triggers: a.false_triggers,
            mean_ttft_ms: (a.ttft_n > 0).then(|| (a.ttft_sum as f64 / a.ttft_n as f64 * 10.0).round() / 10.0),
            mean_barge_in_ms: (a.barge_n > 0).then(|| (a.barge_sum as f64 / a.barge_n as f64 * 10.0).round() / 10.0),
        })
        .collect();

    Ok(BlindAbReport {
        schema: BLIND_AB_SCHEMA_V1.into(),
        total_receipts,
        profiles,
    })
}

fn keyed_index(salt: &str, domain: &str, session_id: &str, call_id: &str, modulo: usize) -> usize {
    let mut h = Sha256::new();
    h.update(b"alex.voice.blind_ab.v1\0");
    h.update(domain.as_bytes());
    h.update(b"\0");
    h.update(salt.as_bytes());
    h.update(b"\0");
    h.update(session_id.as_bytes());
    h.update(b"\0");
    h.update(call_id.as_bytes());
    let dig = h.finalize();
    let v = u64::from_le_bytes(dig[..8].try_into().unwrap());
    (v as usize) % modulo.max(1)
}

/// Bounded set of valid preference vote strings (`arm_a..=arm_h`, `win`, `loss`, `tie`).
pub fn is_valid_preference_vote(vote: &str) -> bool {
    let v = vote.trim();
    if v.eq_ignore_ascii_case("win")
        || v.eq_ignore_ascii_case("loss")
        || v.eq_ignore_ascii_case("tie")
    {
        return true;
    }
    slot_from_arm_label(v).is_some_and(|slot| slot < MAX_BLIND_AB_ARMS)
}

fn arm_label_for_slot(slot: usize) -> String {
    let ch = (b'a' + (slot % MAX_BLIND_AB_ARMS) as u8) as char;
    format!("arm_{ch}")
}

fn slot_from_arm_label(label: &str) -> Option<usize> {
    let rest = label.trim().strip_prefix("arm_")?;
    if rest.len() == 1 {
        let b = rest.as_bytes()[0].to_ascii_lowercase();
        if b.is_ascii_lowercase() {
            return Some((b - b'a') as usize);
        }
    }
    None
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn license_policy_allows_verified_permissive_and_blocks_nc_or_proprietary_fail_closed() {
        let default_pol = ModelLicensePolicy::default();
        for (id, _, _) in PERMISSIVE_AUDIO_GATE_MODELS {
            assert_eq!(default_pol.check_model_license(id).unwrap(), LicenseClass::Permissive);
        }
        for (id, _) in INTERNAL_ONLY_BENCH_MODELS {
            assert!(default_pol.check_model_license(id).is_err(), "{id} MUST fail closed by default");
        }
        assert!(default_pol.check_model_license("ai-coustics/future-model").is_err());
        assert!(default_pol.check_model_license("unknown/unreviewed-model").is_err());

        // Even with allow_internal_bench_models=true, public_billing_mode=true STILL refuses NC/proprietary!
        let billing_pol = ModelLicensePolicy {
            allow_internal_bench_models: true,
            public_billing_mode: true,
        };
        assert!(billing_pol.check_model_license("istupakov/ten-vad-onnx").is_err());

        // Local internal bench opt-in unlocks ONLY known internal bench models (unknown still rejected).
        let bench_pol = ModelLicensePolicy::internal_bench_opt_in();
        assert_eq!(
            bench_pol.check_model_license("istupakov/ten-vad-onnx").unwrap(),
            LicenseClass::InternalOnly
        );
        assert_eq!(
            bench_pol.check_model_license("Qwen-Audio-3.1-Jev-Tiny").unwrap(),
            LicenseClass::InternalOnly
        );
        assert!(bench_pol.check_model_license("unknown/unreviewed-model").is_err());
    }

    #[test]
    fn blind_ab_swapper_emits_opaque_arms_and_summarizes_sealed_receipts() {
        let dir = std::env::temp_dir().join(format!("alex-voice-ab-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("ab.jsonl");

        let p0 = VoiceGateProfile {
            profile_id: "firered-turn1-cpu".into(),
            gate_stack: "tier0+firered-vad+backchannel+turn1".into(),
            model_ids: vec![
                "istupakov/firered-vad-onnx".into(),
                "pipecat-ai/backchannel-detector".into(),
                "p99lab/turn-1-mini".into(),
            ],
            sidecar_url: None,
            sidecar_timeout_ms: 250,
            voice: Some("alex-ptbr".into()),
            flatline: FlatlineConfig::default(),
        };
        let p1 = VoiceGateProfile {
            profile_id: "marimba-ptbr-gpu".into(),
            gate_stack: "tier0+marimba+smaug".into(),
            model_ids: vec![
                "charcot-ai/marimba".into(),
                "abacusai/Smaug-Audio-Decisions-0.7B".into(),
            ],
            sidecar_url: None,
            sidecar_timeout_ms: 250,
            voice: Some("alex-ptbr".into()),
            flatline: FlatlineConfig::default(),
        };

        let swapper = BlindAbSwapper::new(
            BlindAbConfig {
                schema: BLIND_AB_SCHEMA_V1.into(),
                salt: "unit-fixture-nonce".into(),
                profiles: vec![p0, p1],
                policy: ModelLicensePolicy::default(),
            },
            Some(log_path.clone()),
        )
        .unwrap();

        let (opaque1, prof1) = swapper.assign("sess-1", "call-1");
        let opaque_json = serde_json::to_string(&opaque1).unwrap();
        assert!(!opaque_json.contains("marimba") && !opaque_json.contains("firered"));
        assert!(opaque1.arm_label == "arm_a" || opaque1.arm_label == "arm_b");
        assert_eq!(
            swapper.reveal_for_arm("sess-1", "call-1", &opaque1.arm_label).unwrap().profile_id,
            prof1.profile_id
        );

        let rec = swapper.build_receipt(
            &opaque1,
            &prof1,
            Some(142),
            Some(95),
            0,
            Some(opaque1.arm_label.clone()),
        );
        swapper.record_receipt(&rec).unwrap();

        let report = summarize_blind_ab_log(&log_path).unwrap();
        assert_eq!(report.total_receipts, 1);
        assert_eq!(report.profiles.len(), 1);
        assert_eq!(report.profiles[0].profile_id, prof1.profile_id);
        assert_eq!(report.profiles[0].wins, 1);
        assert_eq!(report.profiles[0].mean_ttft_ms, Some(142.0));

        // Duplicate call_id retry MUST NOT double-count!
        swapper.record_receipt(&rec).unwrap();
        let report_dedup = summarize_blind_ab_log(&log_path).unwrap();
        assert_eq!(report_dedup.total_receipts, 1);
        assert_eq!(report_dedup.profiles[0].calls, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn expanded_denylist_strictest_policy_and_sidecar_url_guard_fail_closed() {
        let default_pol = ModelLicensePolicy::default();
        assert_eq!(
            default_pol
                .check_model_license("strangelab/silero-vad-v6.3-16k-onnx-fp16-storage")
                .unwrap(),
            LicenseClass::Permissive
        );
        for restricted in [
            "fishaudio/drama-3",
            "LiquidAI/LFM3-1.7B",
            "LiquidAI/LFM3-Omni-2B",
            "llamaindex/OCRia-nano",
        ] {
            assert!(
                default_pol.check_model_license(restricted).is_err(),
                "{restricted} must fail closed in public mode"
            );
        }

        // Stricter policy intersection prevents an A/B config from disabling public billing mode.
        let strict = ModelLicensePolicy::strictest(
            ModelLicensePolicy::default(),
            ModelLicensePolicy::internal_bench_opt_in(),
        );
        assert!(strict.public_billing_mode);
        assert!(!strict.allow_internal_bench_models);
        assert!(strict.check_model_license("istupakov/ten-vad-onnx").is_err());

        // Sidecar URL guard allows https:// and loopback http://, rejects non-loopback http://.
        assert!(validate_sidecar_url("http://127.0.0.1:8080/v1/audio/gate", "p").is_ok());
        assert!(validate_sidecar_url("http://[::1]:8080/v1/audio/gate", "p").is_ok());
        assert!(validate_sidecar_url("https://gate.example.com/v1/audio/gate", "p").is_ok());
        assert!(validate_sidecar_url("http://169.254.169.254/latest", "p").is_err());
        assert!(validate_sidecar_url("http://example.com/v1/audio/gate", "p").is_err());
        assert!(validate_sidecar_url("file:///etc/passwd", "p").is_err());
    }

    #[test]
    fn resolve_decision_batch_suppresses_lower_tier_speech_start_on_passive_override() {
        let batch = vec![
            GateDecision {
                tier: 1,
                action: GateAction::SpeechStart,
                speech_prob: 0.9,
                turn_end_prob: None,
                backchannel_prob: None,
                primary_speaker_prob: None,
                latency_us: 100,
                model_id: "istupakov/firered-vad-onnx".into(),
                license_class: LicenseClass::Permissive,
            },
            GateDecision {
                tier: 2,
                action: GateAction::Backchannel,
                speech_prob: 0.8,
                turn_end_prob: None,
                backchannel_prob: Some(0.95),
                primary_speaker_prob: None,
                latency_us: 300,
                model_id: "pipecat-ai/backchannel-detector".into(),
                license_class: LicenseClass::Permissive,
            },
        ];
        let resolved = resolve_decision_batch(batch);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].action, GateAction::Backchannel);
        assert!(!resolved[0].action.triggers_barge_in());

        // Higher-tier active (Tier 3 FloorTake) MUST override lower-tier passive (Tier 2 Backchannel)
        // so both gate.speaking() and /v1/live agree on a single non-contradictory outcome!
        let override_batch = vec![
            GateDecision {
                tier: 2,
                action: GateAction::Backchannel,
                speech_prob: 0.8,
                turn_end_prob: None,
                backchannel_prob: Some(0.6),
                primary_speaker_prob: None,
                latency_us: 300,
                model_id: "pipecat-ai/backchannel-detector".into(),
                license_class: LicenseClass::Permissive,
            },
            GateDecision {
                tier: 3,
                action: GateAction::FloorTake,
                speech_prob: 0.95,
                turn_end_prob: None,
                backchannel_prob: None,
                primary_speaker_prob: Some(0.96),
                latency_us: 900,
                model_id: "abacusai/Smaug-Audio-Decisions-0.7B".into(),
                license_class: LicenseClass::Permissive,
            },
        ];
        let resolved2 = resolve_decision_batch(override_batch);
        assert_eq!(resolved2.len(), 1);
        assert_eq!(resolved2[0].action, GateAction::FloorTake);
        assert!(resolved2[0].action.triggers_barge_in());
    }

    #[test]
    fn receipt_log_hardens_existing_0644_file_and_rejects_bad_votes_and_arm_overflow() {
        assert!(is_valid_preference_vote("arm_a"));
        assert!(is_valid_preference_vote("arm_h"));
        assert!(is_valid_preference_vote("tie"));
        assert!(!is_valid_preference_vote("arm_i"));
        assert!(!is_valid_preference_vote("arbitrary-string"));

        let dir = std::env::temp_dir().join(format!("alex-voice-ab-perms-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("preexisting.jsonl");
        fs::write(&log_path, "").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&log_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let make_prof = |id: &str| VoiceGateProfile {
            profile_id: id.into(),
            gate_stack: "tier0+energy-vad-v1".into(),
            model_ids: vec!["energy-vad-v1".into()],
            sidecar_url: None,
            sidecar_timeout_ms: 250,
            voice: None,
            flatline: FlatlineConfig::default(),
        };

        // > 8 profiles rejected (no modulo wrap).
        let too_many: Vec<_> = (0..9).map(|i| make_prof(&format!("p{i}"))).collect();
        assert!(
            BlindAbSwapper::new(
                BlindAbConfig {
                    schema: BLIND_AB_SCHEMA_V1.into(),
                    salt: "unit-fixture-nonce".into(),
                    profiles: too_many,
                    policy: ModelLicensePolicy::default(),
                },
                Some(log_path.clone()),
            )
            .is_err()
        );

        let swapper = BlindAbSwapper::new(
            BlindAbConfig {
                schema: BLIND_AB_SCHEMA_V1.into(),
                salt: "unit-fixture-nonce".into(),
                profiles: vec![make_prof("p0"), make_prof("p1")],
                policy: ModelLicensePolicy::default(),
            },
            Some(log_path.clone()),
        )
        .unwrap();
        let (op, prof) = swapper.assign("s", "c");

        // Invalid vote & out-of-range arm for 2-arm config both fail closed!
        let bad = swapper.build_receipt(&op, &prof, None, None, 0, Some("spoof".into()));
        assert!(swapper.record_receipt(&bad).is_err());
        let bad_arm = swapper.build_receipt(&op, &prof, None, None, 0, Some("arm_h".into()));
        assert!(swapper.record_receipt(&bad_arm).is_err());

        // Valid vote succeeds and tightens pre-existing 0644 file to 0600.
        let good = swapper.build_receipt(&op, &prof, None, None, 0, Some("tie".into()));
        swapper.record_receipt(&good).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "pre-existing receipt log must be tightened to 0600");
        }

        // Symlink log_path fails closed.
        #[cfg(unix)]
        {
            let link = dir.join("link.jsonl");
            std::os::unix::fs::symlink(&log_path, &link).unwrap();
            let link_swapper = BlindAbSwapper::new(
                BlindAbConfig {
                    schema: BLIND_AB_SCHEMA_V1.into(),
                    salt: "unit-fixture-nonce".into(),
                    profiles: vec![make_prof("p0"), make_prof("p1")],
                    policy: ModelLicensePolicy::default(),
                },
                Some(link),
            )
            .unwrap();
            assert!(link_swapper.record_receipt(&good).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
