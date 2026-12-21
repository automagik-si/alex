//! Negotiated audio I/O for Studio. The existing chat owns inference, history and tools.
//! Bind credentials to individual endpoints before sending any audio.
use super::*;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tokio::task::JoinSet;

/// Atomically claim the single caller-turn TTFA sample strictly at first PCM audio dispatch.
/// If an earlier acknowledgment synthesis fails before dispatching PCM, the flag stays `false`
/// so the subsequent same-turn Brain summary still reports the true caller-turn TTFA once!
type TtfaClaim = Option<(Instant, Arc<AtomicBool>)>;

fn claim_turn_ttfa(claim: &TtfaClaim) -> Option<u64> {
    claim.as_ref().and_then(|(started, claimed)| {
        if !claimed.swap(true, Ordering::SeqCst) {
            Some(started.elapsed().as_millis() as u64)
        } else {
            None
        }
    })
}

const RATE: u32 = 24_000;
const HOP: usize = 400;

// An invalid Unicode override must not look like an absent override.
pub(super) fn setting(name: &str) -> Option<String> {
    std::env::var_os(name).map(|v| v.into_string().unwrap_or_default())
}

pub(super) struct Endpoint {
    url: reqwest::Url,
    auth: Option<HeaderValue>,
}

impl Endpoint {
    pub(super) fn new(
        raw: &str,
        base: &str,
        gateway_key: Option<&str>,
        selector: &str,
        read: &impl Fn(&str) -> Option<String>,
    ) -> Option<Self> {
        let url = reqwest::Url::parse(raw).ok()?;
        let mut endpoint = Self { url, auth: None };
        let url = &endpoint.url;
        if !url.username().is_empty()
            || url.password().is_some()
            || !(url.scheme() == "https" || url.scheme() == "http" && endpoint.loopback())
        {
            return None;
        }
        let key = if let Some(name) = read(selector) {
            let name = name.trim();
            // Resolve only the named variable. The gateway resolver has fallback sources.
            if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return None;
            }
            read(name)?
        } else if let Some(key) = gateway_key {
            let gateway = reqwest::Url::parse(base).ok()?;
            if !matches!(gateway.scheme(), "http" | "https")
                || !gateway.username().is_empty()
                || gateway.password().is_some()
            {
                return None;
            }
            if gateway.origin() != url.origin() {
                return Some(endpoint);
            }
            key.to_owned()
        } else {
            return Some(endpoint);
        };
        let key = key.trim();
        if key.is_empty() || !key.bytes().all(|c| c.is_ascii_graphic()) {
            return None;
        }
        let mut header = HeaderValue::from_str(&format!("Bearer {key}")).ok()?;
        header.set_sensitive(true);
        endpoint.auth = Some(header);
        Some(endpoint)
    }

    fn loopback(&self) -> bool {
        matches!(
            self.url.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]")
        )
    }

    pub(super) fn post(&self, http: &reqwest::Client) -> reqwest::RequestBuilder {
        let request = http.post(self.url.clone());
        match &self.auth {
            Some(header) => request.header(AUTHORIZATION, header.clone()),
            None => request,
        }
    }
}

struct Profile {
    stt: Endpoint,
    tts: Endpoint,
    model: String,
    language: String,
    tts_model: Option<String>,
    voice: Option<String>,
    local: bool,
    stream_tts: bool,
    stream_pcm_rate: u32,
}

impl Profile {
    fn configured(
        cfg: &LiveVoiceConfig,
        gateway_key: Option<&str>,
        read: impl Fn(&str) -> Option<String>,
    ) -> Option<Self> {
        let endpoint = |url: &Option<String>, selector: &str| {
            Endpoint::new(
                url.as_deref()?,
                &cfg.llm_base_url,
                gateway_key,
                selector,
                &read,
            )
        };
        let stt = endpoint(&cfg.stt_url, "ALEX_LIVE_STT_API_KEY_ENV")?;
        let tts = endpoint(&cfg.tts_url, "ALEX_LIVE_TTS_API_KEY_ENV")?;
        let nonempty = |name: &str| {
            read(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let vp = cfg.voice_profile.as_ref();
        let model = nonempty("ALEX_LIVE_STT_MODEL")
            .or_else(|| vp.and_then(|p| p.stt_model.clone()))
            .or_else(|| {
                vp.is_some()
                    .then(|| cfg.stt_model.trim().to_owned())
                    .filter(|v| !v.is_empty())
            })?;
        if model.contains(['\r', '\n']) {
            return None;
        }
        // Strict operator-env precedence with safe omission (matching native STT):
        // - Unset env and unset repo profile -> preserves default `"pt"`.
        // - Explicit valid BCP-47/ISO-639 tag -> kept for legacy TTS (`recognize` normalizes to ISO-639).
        // - Explicit opt-out (`auto`/`off`/`none`) or malformed nonempty tag (e.g. `pt_BR`, `pt-1`)
        //   -> stored as empty string so STT omits `language` without disabling the Studio audio
        //      session (`audio_unconfigured`) or falling back to repo `.alex/voice.json`.
        let sanitize_profile_lang = |raw: String| {
            let trimmed = raw.trim();
            if super::normalize_stt_language(trimmed).is_some() {
                trimmed.to_owned()
            } else {
                String::new()
            }
        };
        let language = match nonempty("ALEX_LIVE_LANGUAGE") {
            Some(raw) => sanitize_profile_lang(raw),
            None => vp
                .and_then(|p| p.language.clone())
                .map(sanitize_profile_lang)
                .unwrap_or_else(|| "pt".into()),
        };
        let local = stt.loopback() && tts.loopback();
        let tts_model =
            nonempty("ALEX_LIVE_TTS_MODEL").or_else(|| vp.and_then(|p| p.tts_model.clone()));
        let stream_tts = tts_model.is_some()
            && match nonempty("ALEX_LIVE_TTS_STREAM") {
                Some(v) => {
                    v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
                }
                None => vp.and_then(|p| p.stream_tts).unwrap_or(false),
            };
        let stream_pcm_rate = match nonempty("ALEX_LIVE_TTS_PCM_RATE") {
            Some(v) => v
                .parse::<u32>()
                .ok()
                .filter(|r| (8_000..=96_000).contains(r))
                .unwrap_or(RATE),
            None => vp.and_then(|p| p.stream_pcm_rate).unwrap_or(RATE),
        };
        Some(Self {
            stt,
            tts,
            model,
            language,
            local,
            tts_model,
            voice: nonempty("ALEX_LIVE_TTS_VOICE").or_else(|| vp.and_then(|p| p.voice.clone())),
            stream_tts,
            stream_pcm_rate,
        })
    }

    fn speech_payload(&self, text: &str) -> Value {
        let Some(model) = &self.tts_model else {
            let mut payload = json!({"text":text,"format":"wav"});
            if !self.language.is_empty() {
                payload["language"] = json!(self.language);
            }
            return payload;
        };
        let mut payload =
            json!({"input":text,"model":model,"response_format":"wav","stream":false});
        if let Some(voice) = &self.voice {
            payload["voice"] = json!(voice);
        }
        payload
    }

    fn streaming_pcm_payload(&self, text: &str) -> Option<Value> {
        let model = self.tts_model.as_ref()?;
        let mut payload =
            json!({"input":text,"model":model,"response_format":"pcm","stream":true});
        if let Some(voice) = &self.voice {
            payload["voice"] = json!(voice);
        }
        Some(payload)
    }
}

struct Capture {
    vad: Vad,
    pre: VecDeque<i16>,
    speech: Vec<i16>,
    start: u64,
    next: u64,
    overlap: bool,
}

impl Capture {
    fn new(next: u64) -> Self {
        Self {
            vad: Vad::new(VadConfig {
                sample_rate: RATE,
                // 55 VAD frames * 20 ms = 1,100 ms silence hold: provides clean headroom for
                // natural 800-900 ms mid-sentence listing pauses plus trailing breath/fade
                // without prematurely splitting multi-item caller enumerations.
                hang_frames: 55,
                ..Default::default()
            }),
            pre: VecDeque::new(),
            speech: vec![],
            start: 0,
            next,
            overlap: false,
        }
    }

    fn append(
        &mut self,
        samples: &[i16],
        suppressed: bool,
        overlap: bool,
    ) -> Option<(u64, u64, bool, Vec<i16>)> {
        let was_speaking = self.vad.speaking();
        // Suppression affects detection only. The ASR buffer keeps the routed residual.
        self.vad.push(if suppressed { &[0; HOP] } else { samples });
        if !was_speaking && self.vad.speaking() {
            self.start = self.next - self.pre.len() as u64;
            self.overlap = overlap;
            self.speech.extend(self.pre.drain(..));
        }
        self.next += HOP as u64;
        if !was_speaking && !self.vad.speaking() {
            self.pre.extend(samples);
            while self.pre.len() > RATE as usize / 4 {
                self.pre.pop_front();
            }
            return None;
        }
        self.speech.extend_from_slice(samples);
        if self.vad.speaking() && self.speech.len() < RATE as usize * 25 {
            return None;
        }
        let mut at16 = Vec::new();
        Resampler::new(RATE, VAD_SAMPLE_RATE).process_i16(&self.speech, &mut at16);
        let out = (self.start, self.next, self.overlap, at16);
        *self = Self::new(self.next);
        Some(out)
    }
}

async fn recognize(http: &reqwest::Client, profile: &Profile, samples: &[i16]) -> Option<String> {
    let wav = encode_mono_wav_16bit(samples, VAD_SAMPLE_RATE);
    let stt_lang = super::normalize_stt_language(&profile.language);
    let (content_type, body) = build_stt_multipart(&wav, &profile.model, stt_lang.as_deref());
    let response = profile
        .stt
        .post(http)
        .header("content-type", content_type)
        .body(body)
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let parsed: Value = response.json().await.ok()?;
    Some(parsed["text"].as_str()?.trim().to_owned())
}

async fn speak(http: &reqwest::Client, p: &Profile, text: &str) -> Option<Vec<u8>> {
    let mut response = p
        .tts
        .post(http)
        .json(&p.speech_payload(text))
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if data.len() + chunk.len() > 8_000_000 {
            return None;
        }
        data.extend_from_slice(&chunk);
    }
    let decoded = wav::parse(&data).ok()?;
    if !(8000..=96000).contains(&decoded.sample_rate)
        || decoded.channels != 1
        || decoded.mono.len() > decoded.sample_rate as usize * 45
    {
        return None;
    }
    let pcm = decoded.to_i16_at(RATE);
    if pcm.len() > RATE as usize * 45 || pcm.iter().all(|s| *s == 0) {
        return None;
    }
    Some(le_from_samples(&pcm))
}

const FRAME_BYTES: usize = 4800; // 100 ms @ 24 kHz mono PCM16 (2400 samples)
const MAX_STREAM_PCM_BYTES: usize = (RATE as usize) * 2 * 45;

/// Strip Markdown/code/URLs/emojis and expand text-chat shorthand into natural spoken prose
/// before TTS synthesis (delegates to the single canonical normalizer in `live_voice.rs`).
pub(super) fn sanitize_spoken_prose_for_tts(raw: &str) -> String {
    super::normalize_spoken_text_for_tts(raw)
}

pub(super) fn split_speakable_sentences(text: &str) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let prose = sanitize_spoken_prose_for_tts(trimmed);
    if prose.is_empty() || looks_unspeakable_raw_output(&prose) {
        return Vec::new();
    }
    let mut sentences = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = prose.chars().collect();
    let len = chars.len();
    let mut i = 0;
    while i < len {
        let ch = chars[i];
        current.push(ch);
        let at_newline = ch == '\n';
        let at_punct = matches!(ch, '.' | '!' | '?' | '…');
        let next_is_ws_or_end = i + 1 >= len || chars[i + 1].is_whitespace();
        let prev_is_digit = i > 0 && chars[i - 1].is_ascii_digit();
        let next_is_digit = i + 1 < len && chars[i + 1].is_ascii_digit();
        let is_decimal = ch == '.' && prev_is_digit && next_is_digit;
        if (at_newline || (at_punct && !is_decimal && next_is_ws_or_end)) && !current.trim().is_empty()
        {
            let seg = current.trim().to_string();
            current.clear();
            if !looks_unspeakable_raw_output(&seg) {
                sentences.push(seg);
            }
        }
        i += 1;
    }
    let tail = current.trim();
    if !tail.is_empty() && !looks_unspeakable_raw_output(tail) {
        sentences.push(tail.to_string());
    }
    // Cap each sentence cue cleanly at <= 1200 Unicode chars to match wire invariant.
    let mut out = Vec::new();
    for seg in sentences {
        if seg.chars().count() <= 1200 {
            out.push(seg);
        } else {
            let truncated: String = seg.chars().take(1200).collect();
            if !looks_unspeakable_raw_output(&truncated) {
                out.push(truncated);
            }
        }
    }
    out
}

/// Emit a single cue's PCM bytes in 100 ms (`4800` B) `output_audio.delta` frames, checking
/// cancellation between chunks so barge-in stops immediately.
/// Apply a subtle 6ms (144-sample @ 24 kHz) half-cosine edge taper to the very start and
/// very end of a complete sentence PCM buffer (never internal chunk boundaries) so sentence
/// transitions are click-free without introducing mid-sentence modulation.
fn taper_sentence_pcm_edges(pcm: &[u8]) -> Vec<u8> {
    let usable = pcm.len() & !1;
    let mut samples = samples_from_le(&pcm[..usable]);
    let n = samples.len();
    if n >= 64 {
        let fade = 144usize.min(n / 4);
        let denom = fade as f32;
        for i in 0..fade {
            let w = 0.5 * (1.0 - (std::f32::consts::PI * (i as f32) / denom).cos());
            samples[i] = ((samples[i] as f32) * w).round() as i16;
            let tail = n - 1 - i;
            samples[tail] = ((samples[tail] as f32) * w).round() as i16;
        }
    }
    le_from_samples(&samples)
}

/// RAII guard guaranteeing EVERY `voice.tap.tts_dispatch` is paired with EXACTLY ONE
/// `voice.tap.tts_complete` — even if the TTS task is aborted mid-stream via `JoinHandle::abort()`.
struct TtsDispatchGuard {
    epoch: u64,
    cue: u64,
    sent_samples: usize,
    finished: bool,
    out: mpsc::UnboundedSender<Value>,
}

impl TtsDispatchGuard {
    fn emit_dispatch(
        out: &mpsc::UnboundedSender<Value>,
        epoch: u64,
        cue: u64,
        spoken_text: &str,
        mouth_ttfa_ms: Option<u64>,
        streaming: bool,
    ) -> Self {
        let _ = out.send(json!({
            "type": "voice.tap.tts_dispatch",
            "epoch": epoch,
            "turn_id": cue,
            "spoken_text": spoken_text,
            "sample_rate_hz": RATE,
            "mouth_ttfa_ms": mouth_ttfa_ms,
            "streaming": streaming,
        }));
        Self {
            epoch,
            cue,
            sent_samples: 0,
            finished: false,
            out: out.clone(),
        }
    }

    fn record_samples(&mut self, samples: usize) {
        self.sent_samples = self.sent_samples.saturating_add(samples);
    }

    fn finish(mut self, truncated: bool) {
        if !self.finished {
            self.finished = true;
            let _ = self.out.send(json!({
                "type": "voice.tap.tts_complete",
                "epoch": self.epoch,
                "turn_id": self.cue,
                "sample_rate_hz": RATE,
                "tts_truncated": truncated,
                "samples": self.sent_samples,
            }));
        }
    }
}

impl Drop for TtsDispatchGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            let _ = self.out.send(json!({
                "type": "voice.tap.tts_complete",
                "epoch": self.epoch,
                "turn_id": self.cue,
                "sample_rate_hz": RATE,
                "tts_truncated": true,
                "samples": self.sent_samples,
            }));
        }
    }
}

/// Epoch-gated sender guaranteeing:
/// 1) ZERO stale `output_audio.delta` / `turn.start` / `turn.done` frames from a background TTS
///    task can ever land in `out` AFTER `output_audio.cleared` advances the epoch;
/// 2) First-frame TTFA claiming (`claim_turn_ttfa`) is committed atomically alongside successful
///    delivery of the first non-empty PCM frame (never consumed if cancelled during WAV prep!).
#[derive(Clone)]
struct EpochOut {
    out: mpsc::UnboundedSender<Value>,
    gate: Arc<std::sync::Mutex<u64>>,
}

impl EpochOut {
    fn new(out: mpsc::UnboundedSender<Value>) -> Self {
        Self {
            out,
            gate: Arc::new(std::sync::Mutex::new(0)),
        }
    }

    fn advance_and_clear(&self, epoch: &mut u64, last_cue: u64) {
        let mut g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        *epoch += 1;
        *g = *epoch;
        let _ = self.out.send(json!({
            "type": "output_audio.cleared",
            "epoch": *epoch,
            "turn_id": last_cue,
        }));
    }

    fn send_if_epoch(&self, expected_epoch: u64, value: Value) -> bool {
        let g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        if *g != expected_epoch {
            return false;
        }
        self.out.send(value).is_ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_first_pcm_frame(
        &self,
        expected_epoch: u64,
        cue: u64,
        text: &str,
        streaming: bool,
        ttfa_claim: &TtfaClaim,
        is_first_sentence: bool,
        first_chunk: &[u8],
    ) -> Option<TtsDispatchGuard> {
        let g = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        if *g != expected_epoch {
            return None;
        }
        let delta_frame = json!({
            "type": "output_audio.delta",
            "epoch": expected_epoch,
            "turn_id": cue,
            "seq": 0,
            "audio": B64.encode(first_chunk),
            "sample_rate": RATE,
        });
        let start_frame = json!({
            "type": "turn.start",
            "epoch": expected_epoch,
            "turn_id": cue,
            "text": text,
        });
        if self.out.is_closed() {
            return None;
        }
        let ttfa_ms = if is_first_sentence {
            claim_turn_ttfa(ttfa_claim)
        } else {
            None
        };
        let mut guard = TtsDispatchGuard::emit_dispatch(
            &self.out,
            expected_epoch,
            cue,
            text,
            ttfa_ms,
            streaming,
        );
        if self.out.send(start_frame).is_err() {
            guard.finish(true);
            return None;
        }
        if self.out.send(delta_frame).is_err() {
            guard.finish(true);
            return None;
        }
        guard.record_samples(first_chunk.len() / 2);
        Some(guard)
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_pcm_buffer(
    pcm: &[u8],
    epoch: u64,
    cue: u64,
    text: &str,
    ttfa_claim: &TtfaClaim,
    is_first_sentence: bool,
    out: &EpochOut,
    cancel_rx: &watch::Receiver<bool>,
) -> bool {
    let tapered = taper_sentence_pcm_edges(pcm);
    let mut sent_samples = 0usize;
    let mut guard: Option<TtsDispatchGuard> = None;
    let mut seq = 0usize;
    for chunk in tapered.chunks(FRAME_BYTES) {
        if *cancel_rx.borrow() {
            if let Some(g) = guard.take() {
                g.finish(true);
            }
            return false;
        }
        // Always emit even byte count (i16 aligned).
        let usable = chunk.len() & !1;
        if usable == 0 {
            continue;
        }
        let slice = &chunk[..usable];
        if guard.is_none() {
            let Some(g) = out.begin_first_pcm_frame(
                epoch,
                cue,
                text,
                false,
                ttfa_claim,
                is_first_sentence,
                slice,
            ) else {
                return false;
            };
            guard = Some(g);
            sent_samples += usable / 2;
            seq = 1;
            continue;
        }
        if !out.send_if_epoch(
            epoch,
            json!({
                "type": "output_audio.delta",
                "epoch": epoch,
                "turn_id": cue,
                "seq": seq,
                "audio": B64.encode(slice),
                "sample_rate": RATE,
            }),
        ) {
            if let Some(g) = guard.take() {
                g.finish(true);
            }
            return false;
        }
        seq += 1;
        sent_samples += usable / 2;
        if let Some(g) = guard.as_mut() {
            g.record_samples(usable / 2);
        }
    }
    let Some(g) = guard.take() else {
        return false;
    };
    if *cancel_rx.borrow() || sent_samples == 0 {
        g.finish(true);
        return false;
    }
    g.finish(false);
    out.send_if_epoch(
        epoch,
        json!({
            "type": "turn.done",
            "epoch": epoch,
            "turn_id": cue,
            "samples": sent_samples,
        }),
    )
}

/// Stream TTS incrementally using `response_format: "pcm", stream: true` when enabled,
/// automatically decoding WAV if the server responds with a RIFF header or falling back
/// cleanly to standard `speak()` if the server rejects streaming PCM.
#[allow(clippy::too_many_arguments)]
async fn stream_cue_incremental(
    http: &reqwest::Client,
    profile: &Profile,
    text: &str,
    epoch: u64,
    cue: u64,
    ttfa_claim: &TtfaClaim,
    is_first_sentence: bool,
    out: &EpochOut,
    cancel_rx: &watch::Receiver<bool>,
) -> bool {
    if *cancel_rx.borrow() {
        return false;
    }
    if profile.stream_tts
        && let Some(payload) = profile.streaming_pcm_payload(text)
    {
        if let Ok(mut resp) = profile.tts.post(http).json(&payload).send().await
            && resp.status().is_success()
        {
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            let mut is_wav = content_type.contains("wav");
            let mut probed = is_wav;
            let mut wav_buf = Vec::new();
            let mut raw_carry = Vec::new();
            let mut pcm_carry = Vec::new();
            let mut resampler = if profile.stream_pcm_rate != RATE {
                Some(Resampler::new(profile.stream_pcm_rate, RATE))
            } else {
                None
            };
            let mut seq = 0usize;
            let mut total_samples = 0usize;
            let mut total_bytes = 0usize;
            let mut dispatch_guard: Option<TtsDispatchGuard> = None;
            let mut failed = false;

            loop {
                let chunk = match resp.chunk().await {
                    Ok(Some(c)) => c,
                    Ok(None) => break,
                    Err(_) => {
                        // Fail closed on stream read errors — NEVER treat truncated audio as EOF!
                        failed = true;
                        break;
                    }
                };
                if *cancel_rx.borrow() {
                    if let Some(g) = dispatch_guard.take() {
                        g.finish(true);
                    }
                    return false;
                }
                if chunk.is_empty() {
                    continue;
                }
                total_bytes += chunk.len();
                if total_bytes > MAX_STREAM_PCM_BYTES.max(8_000_000) {
                    failed = true;
                    break;
                }
                if !probed {
                    raw_carry.extend_from_slice(&chunk);
                    if raw_carry.len() < 4 {
                        continue;
                    }
                    probed = true;
                    if &raw_carry[..4] == b"RIFF" {
                        is_wav = true;
                        wav_buf.extend_from_slice(&raw_carry);
                        raw_carry.clear();
                        continue;
                    }
                } else if is_wav {
                    wav_buf.extend_from_slice(&chunk);
                    continue;
                } else {
                    raw_carry.extend_from_slice(&chunk);
                }

                // Convert raw incoming bytes (i16-aligned) into 24 kHz output PCM bytes.
                let usable_in = raw_carry.len() & !1;
                if usable_in > 0 {
                    let drained: Vec<u8> = raw_carry.drain(..usable_in).collect();
                    if let Some(rs) = resampler.as_mut() {
                        let in_samples = samples_from_le(&drained);
                        let mut out_samples = Vec::new();
                        rs.process_i16(&in_samples, &mut out_samples);
                        pcm_carry.extend_from_slice(&le_from_samples(&out_samples));
                    } else {
                        pcm_carry.extend_from_slice(&drained);
                    }
                }

                // Keep a 5ms (120-sample = 240-byte @ 24 kHz) lookback buffer so the final
                // EOF flush can apply a smooth cosine fade-out ramp and eliminate abrupt
                // mid-word/end-of-stream PCM steps on any streaming TTS backend.
                const EOF_FADE_BYTES: usize = 240;
                while pcm_carry.len() >= FRAME_BYTES + EOF_FADE_BYTES {
                    let frame: Vec<u8> = pcm_carry.drain(..FRAME_BYTES).collect();
                    if dispatch_guard.is_none() {
                        let Some(g) = out.begin_first_pcm_frame(
                            epoch,
                            cue,
                            text,
                            true,
                            ttfa_claim,
                            is_first_sentence,
                            &frame,
                        ) else {
                            return false;
                        };
                        dispatch_guard = Some(g);
                        seq = 1;
                        total_samples += FRAME_BYTES / 2;
                        continue;
                    }
                    if !out.send_if_epoch(
                        epoch,
                        json!({
                            "type": "output_audio.delta",
                            "epoch": epoch,
                            "turn_id": cue,
                            "seq": seq,
                            "audio": B64.encode(&frame),
                            "sample_rate": RATE,
                        }),
                    ) {
                        if let Some(g) = dispatch_guard.take() {
                            g.finish(true);
                        }
                        return false;
                    }
                    seq += 1;
                    let n = FRAME_BYTES / 2;
                    total_samples += n;
                    if let Some(g) = dispatch_guard.as_mut() {
                        g.record_samples(n);
                    }
                }
            }

            if *cancel_rx.borrow() {
                if let Some(g) = dispatch_guard.take() {
                    g.finish(true);
                }
                return false;
            }
            if failed {
                if let Some(g) = dispatch_guard.take() {
                    g.finish(true);
                }
                let _ = out.send_if_epoch(epoch, json!({"type": "error", "code": "tts_failed", "epoch": epoch}));
                return false;
            }
            if is_wav {
                if let Ok(decoded) = wav::parse(&wav_buf)
                    && (8000..=96000).contains(&decoded.sample_rate)
                    && decoded.channels == 1
                    && decoded.mono.len() <= decoded.sample_rate as usize * 45
                {
                    let pcm = decoded.to_i16_at(RATE);
                    if !pcm.is_empty()
                        && pcm.len() <= RATE as usize * 45
                        && !pcm.iter().all(|s| *s == 0)
                    {
                        return emit_pcm_buffer(
                            &le_from_samples(&pcm),
                            epoch,
                            cue,
                            text,
                            ttfa_claim,
                            is_first_sentence,
                            out,
                            cancel_rx,
                        );
                    }
                }
                let _ = out.send_if_epoch(epoch, json!({"type": "error", "code": "tts_failed", "epoch": epoch}));
                return false;
            }
            let tail_usable = pcm_carry.len() & !1;
            if tail_usable > 0 {
                // Apply a smooth 5ms (up to 120 samples @ 24 kHz) raised-cosine fade-out ramp
                // on the final flushed PCM samples so streaming cues never terminate abruptly.
                let mut tail_samples = samples_from_le(&pcm_carry[..tail_usable]);
                let fade_n = tail_samples.len().min(120);
                let start_fade = tail_samples.len() - fade_n;
                for k in 0..fade_n {
                    let denom = (fade_n.saturating_sub(1)).max(1) as f32;
                    let gain = 0.5 * (1.0 + (std::f32::consts::PI * (k as f32) / denom).cos());
                    tail_samples[start_fade + k] =
                        ((tail_samples[start_fade + k] as f32) * gain).round() as i16;
                }
                let tail_bytes = le_from_samples(&tail_samples);
                for chunk_slice in tail_bytes.chunks(FRAME_BYTES) {
                    if dispatch_guard.is_none() {
                        let Some(g) = out.begin_first_pcm_frame(
                            epoch,
                            cue,
                            text,
                            true,
                            ttfa_claim,
                            is_first_sentence,
                            chunk_slice,
                        ) else {
                            return false;
                        };
                        dispatch_guard = Some(g);
                        seq = 1;
                        total_samples += chunk_slice.len() / 2;
                    } else {
                        if !out.send_if_epoch(
                            epoch,
                            json!({
                                "type": "output_audio.delta",
                                "epoch": epoch,
                                "turn_id": cue,
                                "seq": seq,
                                "audio": B64.encode(chunk_slice),
                                "sample_rate": RATE,
                            }),
                        ) {
                            if let Some(g) = dispatch_guard.take() {
                                g.finish(true);
                            }
                            return false;
                        }
                        seq += 1;
                        let n = chunk_slice.len() / 2;
                        total_samples += n;
                        if let Some(g) = dispatch_guard.as_mut() {
                            g.record_samples(n);
                        }
                    }
                }
            }
            if let Some(g) = dispatch_guard.take() {
                if total_samples > 0 {
                    g.finish(false);
                    return out.send_if_epoch(
                        epoch,
                        json!({
                            "type": "turn.done",
                            "epoch": epoch,
                            "turn_id": cue,
                            "samples": total_samples,
                        }),
                    );
                }
                g.finish(true);
                let _ = out.send_if_epoch(epoch, json!({"type": "error", "code": "tts_failed", "epoch": epoch}));
                return false;
            }
        }
    }

    // Fallback / default WAV mode (reached ONLY when zero streaming PCM frames were emitted):
    let Some(pcm) = speak(http, profile, text).await else {
        let _ = out.send_if_epoch(epoch, json!({"type": "error", "code": "tts_failed", "epoch": epoch}));
        return false;
    };
    if *cancel_rx.borrow() {
        return false;
    }
    emit_pcm_buffer(&pcm, epoch, cue, text, ttfa_claim, is_first_sentence, out, cancel_rx)
}

/// Speak one or more sentences with 1-sentence lookahead prefetch (for WAV mode) or direct
/// incremental PCM streaming (for streaming mode), aborting promptly on barge-in.
#[allow(clippy::too_many_arguments)]
async fn speak_sentences_v2(
    http: reqwest::Client,
    profile: Arc<Profile>,
    sentences: Vec<String>,
    epoch: u64,
    first_cue: u64,
    ttfa_claim: TtfaClaim,
    out: EpochOut,
    cancel_rx: watch::Receiver<bool>,
) {
    if sentences.is_empty() {
        return;
    }
    if profile.stream_tts {
        // Streaming PCM starts emitting within ~200ms per sentence; run sequentially in order
        // so chunk order stays strict while checking cancellation on every chunk.
        for (idx, sentence) in sentences.into_iter().enumerate() {
            if *cancel_rx.borrow() {
                break;
            }
            let cue = first_cue + idx as u64;
            if !stream_cue_incremental(
                &http,
                &profile,
                &sentence,
                epoch,
                cue,
                &ttfa_claim,
                idx == 0,
                &out,
                &cancel_rx,
            )
            .await
            {
                break;
            }
        }
        return;
    }

    // WAV mode: prefetch sentence N+1 concurrently while emitting sentence N so inter-sentence
    // pauses drop to ~0 ms!
    let mut iter = sentences.into_iter().enumerate();
    let spawn_synth = |text: String| {
        let h = http.clone();
        let p = Arc::clone(&profile);
        tokio::spawn(async move { speak(&h, &p, &text).await })
    };

    let Some((first_idx, first_text)) = iter.next() else {
        return;
    };
    let mut current = (first_idx, first_text.clone(), spawn_synth(first_text));
    let mut prefetched = iter
        .next()
        .map(|(idx, text)| (idx, text.clone(), spawn_synth(text)));

    loop {
        if *cancel_rx.borrow() {
            current.2.abort();
            if let Some((_, _, h)) = prefetched.take() {
                h.abort();
            }
            break;
        }
        let (idx, text, handle) = current;
        let mut cancel_watch = cancel_rx.clone();
        let pcm_res = tokio::select! {
            res = handle => res.ok().flatten(),
            _ = cancel_watch.changed() => None,
        };
        if *cancel_rx.borrow() {
            if let Some((_, _, h)) = prefetched.take() {
                h.abort();
            }
            break;
        }
        let Some(pcm) = pcm_res else {
            let _ = out.send_if_epoch(epoch, json!({"type":"error","code":"tts_failed","epoch":epoch}));
            if let Some((_, _, h)) = prefetched.take() {
                h.abort();
            }
            break;
        };
        let cue = first_cue + idx as u64;
        if !emit_pcm_buffer(&pcm, epoch, cue, &text, &ttfa_claim, idx == 0, &out, &cancel_rx) {
            if let Some((_, _, h)) = prefetched.take() {
                h.abort();
            }
            break;
        }
        match prefetched.take() {
            Some(next_item) => {
                current = next_item;
                prefetched = iter
                    .next()
                    .map(|(n_idx, n_text)| (n_idx, n_text.clone(), spawn_synth(n_text)));
            }
            None => break,
        }
    }
}

pub(super) async fn run(
    cfg: &LiveVoiceConfig,
    gateway_key: Option<&str>,
    input: mpsc::UnboundedReceiver<Value>,
    out: mpsc::UnboundedSender<Value>,
) {
    let Some(profile) = Profile::configured(cfg, gateway_key, setting) else {
        let _ = out.send(json!({"type":"error","code":"audio_unconfigured"}));
        return;
    };
    serve(profile, input, out).await;
}

pub(super) async fn run_v2(
    cfg: &LiveVoiceConfig,
    gateway_key: Option<&str>,
    brain_starter: Option<VoiceBrainStarter>,
    initial_session: Option<&Value>,
    input: mpsc::UnboundedReceiver<Value>,
    out: mpsc::UnboundedSender<Value>,
) {
    let Some(profile) = Profile::configured(cfg, gateway_key, setting) else {
        let _ = out.send(json!({"type":"error","code":"audio_unconfigured"}));
        return;
    };
    serve_v2(
        cfg.clone(),
        gateway_key.map(str::to_owned),
        profile,
        brain_starter,
        initial_session.cloned(),
        input,
        out,
    )
    .await;
}

fn push_v2_history(history: &mut Vec<Value>, role: &str, text: String) {
    if text.trim().is_empty() {
        return;
    }
    history.push(json!({ "role": role, "content": text }));
    while history.len() > MAX_HISTORY_MESSAGES {
        history.remove(0);
    }
}

fn history_as_pairs(history: &[Value]) -> Vec<(String, String)> {
    history
        .iter()
        .filter_map(|v| {
            let role = v.get("role").and_then(Value::as_str)?.to_string();
            let content = v.get("content").and_then(Value::as_str)?.to_string();
            if content.trim().is_empty() {
                None
            } else {
                Some((role, content))
            }
        })
        .collect()
}

fn apply_v2_session_fields(
    sess: &Value,
    instructions: &mut String,
    history: &mut Vec<Value>,
) {
    if let Some(inst) = sess.get("instructions").and_then(Value::as_str)
        && !inst.trim().is_empty()
    {
        *instructions = inst.trim().to_string();
    }
    if let Some(items) = sess.get("history").and_then(Value::as_array) {
        history.clear();
        for item in items {
            let role = item.get("role").and_then(Value::as_str).unwrap_or("user");
            let content = item
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if !content.is_empty() && matches!(role, "user" | "assistant") {
                push_v2_history(history, role, content.to_string());
            }
        }
    }
}

struct ActiveBrain {
    job_id: String,
    origin_turn_seq: u64,
    survived_barge_in: bool,
    brain_call_count: u64,
    workspace_tool_count: u64,
    summary_count: u64,
    cancel_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct JobSummaryContext {
    job_id: String,
    origin_turn_seq: u64,
    survived_barge_in: bool,
    brain_call_count: u64,
    workspace_tool_count: u64,
}

const DEFAULT_CLAUSE_HOLD_FLUSH_MS: u64 = 2_000;

async fn serve_v2(
    cfg: LiveVoiceConfig,
    api_key: Option<String>,
    profile: Profile,
    brain_starter: Option<VoiceBrainStarter>,
    initial_session: Option<Value>,
    input: mpsc::UnboundedReceiver<Value>,
    out: mpsc::UnboundedSender<Value>,
) {
    serve_v2_with_clause_hold_flush(
        cfg,
        api_key,
        profile,
        brain_starter,
        initial_session,
        input,
        out,
        Duration::from_millis(DEFAULT_CLAUSE_HOLD_FLUSH_MS),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_v2_with_clause_hold_flush(
    cfg: LiveVoiceConfig,
    api_key: Option<String>,
    profile: Profile,
    brain_starter: Option<VoiceBrainStarter>,
    initial_session: Option<Value>,
    mut input: mpsc::UnboundedReceiver<Value>,
    out: mpsc::UnboundedSender<Value>,
    clause_hold_flush: Duration,
) {
    ensure_rustls_provider();
    let cfg = Arc::new(cfg);
    let profile = Arc::new(profile);
    let Ok(http) = live_http_builder()
        .pool_idle_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(25))
        .build()
    else {
        let _ = out.send(json!({"type":"error","code":"http_unavailable"}));
        return;
    };

    let mut instructions = "You are Alex, a warm, concise voice-first assistant.".to_string();
    let mut history: Vec<Value> = Vec::new();
    if let Some(sess) = initial_session.as_ref() {
        apply_v2_session_fields(sess, &mut instructions, &mut history);
    }
    let mut inertia = ExpressionInertia::default();

    let _ = out.send(json!({
        "type": "studio.ready",
        "mode": "studio.voice.v2",
        "channel": "voice_call",
        "local": profile.local,
        "sample_rate": RATE,
        "sample_rate_hz": RATE,
        "streaming_tts": profile.stream_tts,
    }));

    let mut enabled = false;
    let mut capture = Capture::new(0);
    let mut capture_gen = 0u64;
    let mut epoch = 0u64;
    let mut turn_seq = 0u64;
    let mut next_cue = 1u64;
    let mut next_candidate_seq = 0u64;
    let mut utterance_started_at: Option<Instant> = None;
    let mut utterance_ttfa_claimed = Arc::new(AtomicBool::new(false));
    let mut brain_call_count = 0u64;
    let mut workspace_tool_count = 0u64;
    let mut summary_count = 0u64;
    struct PendingCandidate {
        id: String,
        epoch: u64,
        issued_at: Instant,
    }
    const CANDIDATE_TTL: Duration = Duration::from_secs(30);
    let mut pending_candidates: VecDeque<PendingCandidate> = VecDeque::new();
    let mut accepted_utterances: VecDeque<String> = VecDeque::new();
    let mut asr: JoinSet<(u64, u64, u64, bool, Option<String>)> = JoinSet::new();

    let (mouth_tx, mut mouth_rx) = mpsc::unbounded_channel::<(
        u64,
        Option<JobSummaryContext>,
        Result<VoiceBrainDecision, String>,
    )>();
    let (brain_ev_tx, mut brain_ev_rx) = mpsc::unbounded_channel::<(String, VoiceBrainEvent)>();

    let mut mouth_cancel: Option<watch::Sender<bool>> = None;
    let mut mouth_llm_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut tts_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut active_brain: Option<ActiveBrain> = None;
    // Queues at most ONE same-turn Brain completion summary when Brain finishes while its own
    // working ack TTS is still playing; invalidated immediately on any newer user turn / cancel.
    let mut pending_summary: Option<(JobSummaryContext, String)> = None;
    let mut pending_clause_buffer: Option<(String, Instant)> = None;
    let mut clause_flush_deadline: Option<tokio::time::Instant> = None;
    let epoch_out = EpochOut::new(out.clone());

    let cancel_mouth = |epoch: &mut u64,
                        mouth_cancel: &mut Option<watch::Sender<bool>>,
                        mouth_llm_task: &mut Option<tokio::task::JoinHandle<()>>,
                        tts_task: &mut Option<tokio::task::JoinHandle<()>>,
                        epoch_out: &EpochOut,
                        last_cue: u64| {
        if let Some(tx) = mouth_cancel.take() {
            let _ = tx.send(true);
        }
        if let Some(h) = mouth_llm_task.take() {
            h.abort();
        }
        if let Some(h) = tts_task.take() {
            h.abort();
        }
        // Advance epoch gate & enqueue `output_audio.cleared` atomically under the same mutex
        // so ZERO stale `output_audio.delta` frames can ever land after `output_audio.cleared`!
        epoch_out.advance_and_clear(epoch, last_cue);
    };

    let spawn_tts = |text: String,
                     epoch: &mut u64,
                     next_cue: &mut u64,
                     ttfa_claim: TtfaClaim,
                     mouth_cancel: &mut Option<watch::Sender<bool>>,
                     tts_task: &mut Option<tokio::task::JoinHandle<()>>,
                     http: &reqwest::Client,
                     profile: &Arc<Profile>,
                     epoch_out: &EpochOut| {
        let sentences = split_speakable_sentences(&text);
        if sentences.is_empty() {
            return;
        }
        // If replacing an active in-flight TTS stream, advance epoch + emit output_audio.cleared
        // atomically under `epoch_out` so no stale frames can interleave!
        if let Some(prev) = tts_task.take() {
            let was_running = !prev.is_finished();
            prev.abort();
            if was_running {
                if let Some(tx) = mouth_cancel.take() {
                    let _ = tx.send(true);
                }
                epoch_out.advance_and_clear(epoch, next_cue.saturating_sub(1));
            }
        }
        let cancel_rx = match mouth_cancel.as_ref() {
            Some(tx) => tx.subscribe(),
            None => {
                let (tx, rx) = watch::channel(false);
                *mouth_cancel = Some(tx);
                rx
            }
        };
        let first_cue = *next_cue;
        *next_cue += sentences.len() as u64;
        *tts_task = Some(tokio::spawn(speak_sentences_v2(
            http.clone(),
            Arc::clone(profile),
            sentences,
            *epoch,
            first_cue,
            ttfa_claim,
            epoch_out.clone(),
            cancel_rx,
        )));
    };

    loop {
        tokio::select! {
            event = input.recv() => {
                let Some(event) = event else { break };
                match event["type"].as_str().unwrap_or("") {
                    "studio.start" if !enabled && (profile.local || event["allow_remote"] == true) => {
                        enabled = true;
                        let _ = out.send(json!({"type": "studio.started", "mode": "studio.voice.v2"}));
                    }
                    "studio.stop" if enabled => {
                        enabled = false;
                        turn_seq += 1;
                        capture_gen += 1;
                        capture = Capture::new(0);
                        asr = JoinSet::new();
                        pending_candidates.clear();
                        pending_clause_buffer = None;
                        clause_flush_deadline = None;
                        pending_summary = None;
                        cancel_mouth(&mut epoch, &mut mouth_cancel, &mut mouth_llm_task, &mut tts_task, &epoch_out, next_cue.saturating_sub(1));
                        let _ = out.send(json!({"type": "studio.stopped"}));
                    }
                    "session.instructions" => {
                        apply_v2_session_fields(&event, &mut instructions, &mut history);
                    }
                    "session.close" => {
                        // Detach Brain forwarder on End/disconnect WITHOUT killing delegated
                        // Brain work (only explicit stop-work `cancel_brain: true` cancels Brain).
                        if let Some(brain) = active_brain.take() {
                            brain.task.abort();
                        }
                        cancel_mouth(&mut epoch, &mut mouth_cancel, &mut mouth_llm_task, &mut tts_task, &epoch_out, next_cue.saturating_sub(1));
                        break;
                    }
                    "response.cancel" if enabled => {
                        // Explicit stop-work (`cancel_brain: true`) MUST carry an exact, non-empty
                        // `job_id` matching the active Brain BEFORE clearing speech or cancelling!
                        if event["cancel_brain"] == true {
                            let Some(target_job) = event["job_id"]
                                .as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            else {
                                continue;
                            };
                            let matches = active_brain
                                .as_ref()
                                .is_some_and(|b| b.job_id == target_job);
                            if !matches {
                                continue;
                            }
                            pending_summary = None;
                            pending_clause_buffer = None;
                            clause_flush_deadline = None;
                            cancel_mouth(&mut epoch, &mut mouth_cancel, &mut mouth_llm_task, &mut tts_task, &epoch_out, next_cue.saturating_sub(1));
                            if event["reset_input"] == true {
                                capture_gen += 1;
                                capture = Capture::new(0);
                                asr = JoinSet::new();
                                pending_candidates.clear();
                            }
                            if let Some(brain) = active_brain.take() {
                                let _ = brain.cancel_tx.send(true);
                                brain.task.abort();
                                let _ = out.send(json!({
                                    "type": "brain.done",
                                    "job_id": brain.job_id,
                                    "status": "cancelled",
                                    "content": "",
                                }));
                            }
                        } else {
                            // Local barge-in invalidates speech epoch WITHOUT killing High Brain.
                            let delegated_brain_survived = if let Some(b) = active_brain.as_mut() {
                                if event["barge_in"] == true {
                                    b.survived_barge_in = true;
                                }
                                true
                            } else {
                                false
                            };
                            pending_summary = None;
                            pending_clause_buffer = None;
                            clause_flush_deadline = None;
                            cancel_mouth(&mut epoch, &mut mouth_cancel, &mut mouth_llm_task, &mut tts_task, &epoch_out, next_cue.saturating_sub(1));
                            if event["reset_input"] == true {
                                capture_gen += 1;
                                capture = Capture::new(0);
                                asr = JoinSet::new();
                                pending_candidates.clear();
                            }
                            // Only emit `voice.tap.barge_in` on genuine barge-in events (not mute!).
                            if event["barge_in"] == true {
                                let _ = out.send(json!({
                                    "type": "voice.tap.barge_in",
                                    "epoch": epoch,
                                    "barge_in_detected_ms": event["barge_in_detected_ms"],
                                    "local_audio_stopped_ms": event["local_audio_stopped_ms"],
                                    "vad_trigger_source": event["vad_trigger_source"]
                                        .as_str()
                                        .unwrap_or("near_end"),
                                    "delegated_brain_survived": delegated_brain_survived,
                                }));
                            }
                        }
                    }
                    "voice.mute_state" if enabled => {
                        let _ = out.send(json!({
                            "type": "voice.tap.mute_state",
                            "muted": event["muted"] == true,
                            "ts_ms": event["ts_ms"],
                        }));
                    }
                    "input_audio.resync" if enabled => {
                        capture_gen += 1;
                        capture = Capture::new(0);
                        asr = JoinSet::new();
                        pending_candidates.clear();
                        pending_clause_buffer = None;
                        clause_flush_deadline = None;
                    }
                    "input_audio.append" if enabled => {
                        let data = event["audio"]
                            .as_str()
                            .filter(|v| v.len() < 1100)
                            .and_then(|v| B64.decode(v).ok());
                        let Some(data) = data.filter(|bytes| bytes.len() == HOP * 2) else {
                            continue;
                        };
                        let offset = event["offset"].as_u64().unwrap_or(capture.next);
                        if offset != capture.next {
                            // Never fatally tear down a live call on transient AudioWorklet jitter
                            // or mute/unmute resync — cleanly re-anchor capture & discard pre-resync ASR!
                            capture_gen += 1;
                            capture = Capture::new(offset);
                            asr = JoinSet::new();
                            pending_candidates.clear();
                            pending_clause_buffer = None;
                            clause_flush_deadline = None;
                        }
                        if let Some((start, end, overlap, pcm)) = capture.append(
                            &samples_from_le(&data),
                            event["suppressed"] == true,
                            event["overlap"] == true,
                        ) {
                            // Bound ASR to 1 active utterance; drop stale in-flight ASR rather
                            // than crashing the session with `asr_backlog`.
                            if !asr.is_empty() {
                                asr.abort_all();
                            }
                            let (p, h) = (Arc::clone(&profile), http.clone());
                            let cap_gen = capture_gen;
                            asr.spawn(async move { (cap_gen, start, end, overlap, recognize(&h, &p, &pcm).await) });
                        }
                    }
                    "voice.utterance" if enabled => {
                        let text = event["text"].as_str().unwrap_or("").trim().to_owned();
                        if text.is_empty() {
                            continue;
                        }
                        // Enforce exact epoch binding when provided (never accept stale or forged epochs).
                        let ev_epoch = event["epoch"].as_u64();
                        if let Some(ev_ep) = ev_epoch
                            && ev_ep != epoch
                        {
                            continue;
                        }
                        // Prune expired server-issued candidates before matching.
                        let now = Instant::now();
                        pending_candidates.retain(|c| now.duration_since(c.issued_at) <= CANDIDATE_TTL);

                        let cid_opt = event["candidate_id"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let uid_opt = event["utterance_id"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .or(cid_opt);
                        // Require a dedup identity on ALL utterance frames (including text-only)
                        // so replays can never bypass `(session, utterance_id)` deduplication!
                        let Some(uid) = uid_opt else {
                            continue;
                        };
                        if let Some(cid) = cid_opt {
                            let expected_epoch = ev_epoch.unwrap_or(epoch);
                            if let Some(pos) = pending_candidates
                                .iter()
                                .position(|c| c.id == cid && c.epoch == expected_epoch)
                            {
                                pending_candidates.remove(pos);
                            } else {
                                continue;
                            }
                        } else if ev_epoch.is_none() {
                            // Text-only utterance frames must also bind to the current epoch.
                            continue;
                        }
                        if accepted_utterances.iter().any(|u| u == uid) {
                            continue;
                        }
                        if accepted_utterances.len() >= 64 {
                            accepted_utterances.pop_front();
                        }
                        accepted_utterances.push_back(uid.to_string());

                        // Semantic turn-taking / incomplete-clause hold (multi-pause enumeration guard):
                        // If a previous incomplete fragment was held within 8s, combine it with this
                        // continuation turn; if the combined utterance still ends on an incomplete
                        // clause ("Eu tenho.", "43 anos e", trailing connector), hold silently (0 TTS!)
                        // with a bounded flush timer (~2s) so it NEVER hangs permanently if the caller
                        // stops speaking — and STILL advance `turn_seq` + cancel Mouth + clear
                        // `pending_summary` so stale Brain completions never talk over the hold!
                        clause_flush_deadline = None;
                        let combined_text = if let Some((prev_frag, held_at)) = pending_clause_buffer.take() {
                            if held_at.elapsed() <= Duration::from_secs(8) {
                                format!("{prev_frag} {text}")
                            } else {
                                text
                            }
                        } else {
                            text
                        };
                        if super::is_incomplete_spoken_clause(&combined_text) {
                            turn_seq += 1;
                            pending_summary = None;
                            cancel_mouth(&mut epoch, &mut mouth_cancel, &mut mouth_llm_task, &mut tts_task, &epoch_out, next_cue.saturating_sub(1));
                            pending_clause_buffer = Some((combined_text, Instant::now()));
                            clause_flush_deadline = Some(tokio::time::Instant::now() + clause_hold_flush);
                            let _ = out.send(json!({
                                "type": "voice.mouth.silence",
                                "epoch": epoch,
                                "reason": "incomplete_clause_hold",
                            }));
                            continue;
                        }

                        // New caller utterance advances turn_seq, resets per-turn counters,
                        // invalidates any pending summary, and cancels stale Mouth speech — NEVER Brain!
                        turn_seq += 1;
                        utterance_started_at = Some(Instant::now());
                        utterance_ttfa_claimed = Arc::new(AtomicBool::new(false));
                        brain_call_count = 0;
                        workspace_tool_count = 0;
                        summary_count = 0;
                        pending_summary = None;
                        cancel_mouth(&mut epoch, &mut mouth_cancel, &mut mouth_llm_task, &mut tts_task, &epoch_out, next_cue.saturating_sub(1));
                        push_v2_history(&mut history, "user", combined_text);
                        let (c_tx, _c_rx) = watch::channel(false);
                        mouth_cancel = Some(c_tx);
                        let cur_epoch = epoch;
                        let http_c = http.clone();
                        let cfg_c = Arc::clone(&cfg);
                        let inst_c = instructions.clone();
                        let hist_c = history.clone();
                        let expr_state = inertia.snapshot();
                        let allow_del = brain_starter.is_some();
                        let key_c = api_key.clone();
                        let m_tx = mouth_tx.clone();
                        mouth_llm_task = Some(tokio::spawn(async move {
                            let res = decide_voice_action(
                                &http_c,
                                &cfg_c,
                                &inst_c,
                                &hist_c,
                                expr_state,
                                allow_del,
                                key_c.as_deref(),
                            )
                            .await;
                            let _ = m_tx.send((cur_epoch, None, res));
                        }));
                    }
                    "studio.speak" if enabled && event["epoch"] == epoch => {
                        let raw_text = event["text"].as_str().unwrap_or("").trim().to_owned();
                        let text = sanitize_spoken_prose_for_tts(&raw_text);
                        if !text.is_empty() && !looks_unspeakable_raw_output(&text) {
                            let ttfa_claim = utterance_started_at
                                .map(|t| (t, Arc::clone(&utterance_ttfa_claimed)));
                            spawn_tts(text, &mut epoch, &mut next_cue, ttfa_claim, &mut mouth_cancel, &mut tts_task, &http, &profile, &epoch_out);
                        }
                    }
                    _ => {}
                }
            }
            Some(result) = asr.join_next(), if !asr.is_empty() => {
                match result {
                    Ok((res_gen, _, _, _, _)) if res_gen != capture_gen => {
                        // Discard stale pre-resync ASR result so it can never consume a fresh barge-in!
                    }
                    Ok((_, start, end, overlap, Some(text))) if !text.trim().is_empty() => {
                        next_candidate_seq += 1;
                        let cid = format!("cand-{next_candidate_seq}");
                        if pending_candidates.len() >= 16 {
                            pending_candidates.pop_front();
                        }
                        pending_candidates.push_back(PendingCandidate {
                            id: cid.clone(),
                            epoch,
                            issued_at: Instant::now(),
                        });
                        let _ = out.send(json!({
                            "type": "input_transcript.added",
                            "candidate_id": cid,
                            "text": text,
                            "epoch": epoch,
                            "s_start": start,
                            "s_end": end,
                            "overlap": overlap,
                        }));
                    }
                    Ok((_, _, _, _, Some(_))) => {}
                    Err(e) if e.is_cancelled() => {}
                    _ => {
                        let _ = out.send(json!({"type": "error", "code": "asr_failed", "epoch": epoch}));
                    }
                }
            }
            Some((tag_epoch, for_job, decision)) = mouth_rx.recv() => {
                mouth_llm_task = None;
                if tag_epoch != epoch {
                    continue;
                }
                match decision {
                    Ok(VoiceBrainDecision::Silent) => {
                        let _ = out.send(json!({
                            "type": "voice.mouth.silence",
                            "epoch": epoch,
                            "job_id": for_job.as_ref().map(|j| j.job_id.as_str()),
                        }));
                    }
                    Ok(VoiceBrainDecision::Speak { text, expression, intensity }) => {
                        let mut clean_spoken = sanitize_spoken_prose_for_tts(&text);
                        let job_id_ref = for_job.as_ref().map(|j| j.job_id.as_str());
                        if clean_spoken.is_empty() {
                            if !text.trim().is_empty() {
                                // Mouth answered with code/table/markup that normalized away;
                                // never leave the caller with zero audio frames.
                                let last_user = history
                                    .iter()
                                    .rev()
                                    .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
                                    .and_then(|m| m.get("content").and_then(Value::as_str))
                                    .unwrap_or("");
                                let looks_pt = last_user.chars().any(|c| "áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ".contains(c))
                                    || last_user.to_ascii_lowercase().contains("você")
                                    || last_user.to_ascii_lowercase().contains("por favor")
                                    || last_user.to_ascii_lowercase().contains("tabela");
                                clean_spoken = if looks_pt {
                                    "Deixei os detalhes escritos no chat para você acompanhar.".to_string()
                                } else {
                                    "I put those exact details in the chat for you.".to_string()
                                };
                            } else {
                                let _ = out.send(json!({
                                    "type": "voice.mouth.silence",
                                    "epoch": epoch,
                                    "job_id": job_id_ref,
                                }));
                                continue;
                            }
                        }
                        // Scope turn metrics strictly to the originating turn / Brain job so an
                        // overlapping Turn 2 never inherits Turn 1's `delegated_brain_survived`
                        // or overwrites Turn 1's Brain counters!
                        let (emit_brain_calls, emit_tools, emit_summaries, survived_flag, ttfa_claim) =
                            if let Some(ref jctx) = for_job {
                                if jctx.origin_turn_seq == turn_seq {
                                    summary_count += 1;
                                }
                                let claim = if jctx.origin_turn_seq == turn_seq {
                                    utterance_started_at
                                        .map(|t| (t, Arc::clone(&utterance_ttfa_claimed)))
                                } else {
                                    None
                                };
                                (
                                    jctx.brain_call_count,
                                    jctx.workspace_tool_count,
                                    1u64,
                                    jctx.survived_barge_in,
                                    claim,
                                )
                            } else {
                                let claim = utterance_started_at
                                    .map(|t| (t, Arc::clone(&utterance_ttfa_claimed)));
                                let same_turn_survived = active_brain
                                    .as_ref()
                                    .is_some_and(|b| b.origin_turn_seq == turn_seq && b.survived_barge_in);
                                (
                                    brain_call_count,
                                    workspace_tool_count,
                                    summary_count,
                                    same_turn_survived,
                                    claim,
                                )
                            };
                        if let Some(expr) = expression {
                            inertia.record_settled(Some(expr));
                        }
                        push_v2_history(&mut history, "assistant", clean_spoken.clone());
                        let _ = out.send(json!({
                            "type": "voice.mouth.reply",
                            "epoch": epoch,
                            "job_id": job_id_ref,
                            "text": clean_spoken,
                            "expression": expression.map(Expression::as_str),
                            "intensity": intensity,
                        }));
                        // Note: `mouth_ttfa_ms` is measured strictly ONCE per caller turn at first
                        // PCM audio dispatch (`voice.tap.tts_dispatch`), never before TTS synthesis!
                        let _ = out.send(json!({
                            "type": "voice.tap.turn_metrics",
                            "epoch": epoch,
                            "job_id": job_id_ref,
                            "mouth_ttfa_ms": Value::Null,
                            "brain_admitted_ms": Value::Null,
                            "brain_call_count": emit_brain_calls,
                            "workspace_tool_count": emit_tools,
                            "summary_count": emit_summaries,
                            "delegated_brain_survived": survived_flag,
                        }));
                        spawn_tts(clean_spoken, &mut epoch, &mut next_cue, ttfa_claim, &mut mouth_cancel, &mut tts_task, &http, &profile, &epoch_out);
                    }
                    Ok(VoiceBrainDecision::Delegate { prompt, ack }) => {
                        // 1. Check admission BEFORE mutating any active job or speaking a working ack!
                        if let Some(existing) = active_brain.as_ref() {
                            let busy_msg = "Já estou concluindo a tarefa anterior — assim que terminar ou se quiser que eu pare, me avise.";
                            let _ = out.send(json!({
                                "type": "brain.busy",
                                "active_job_id": existing.job_id,
                                "epoch": epoch,
                            }));
                            push_v2_history(&mut history, "assistant", busy_msg.to_string());
                            let _ = out.send(json!({
                                "type": "voice.mouth.reply",
                                "epoch": epoch,
                                "text": busy_msg,
                            }));
                            let ttfa_claim = utterance_started_at
                                .map(|t| (t, Arc::clone(&utterance_ttfa_claimed)));
                            spawn_tts(
                                busy_msg.to_string(),
                                &mut epoch,
                                &mut next_cue,
                                ttfa_claim,
                                &mut mouth_cancel,
                                &mut tts_task,
                                &http,
                                &profile,
                                &epoch_out,
                            );
                            continue;
                        }
                        let Some(starter) = &brain_starter else {
                            let fallback = ack
                                .as_deref()
                                .map(sanitize_spoken_prose_for_tts)
                                .filter(|s| !s.is_empty());
                            if let Some(clean_fb) = fallback {
                                push_v2_history(&mut history, "assistant", clean_fb.clone());
                                let _ = out.send(json!({
                                    "type": "voice.mouth.reply",
                                    "epoch": epoch,
                                    "text": clean_fb,
                                }));
                                let ttfa_claim = utterance_started_at
                                    .map(|t| (t, Arc::clone(&utterance_ttfa_claimed)));
                                spawn_tts(clean_fb, &mut epoch, &mut next_cue, ttfa_claim, &mut mouth_cancel, &mut tts_task, &http, &profile, &epoch_out);
                            } else {
                                let _ = out.send(json!({
                                    "type": "voice.mouth.silence",
                                    "epoch": epoch,
                                }));
                            }
                            continue;
                        };
                        let hist_pairs = history_as_pairs(&history);
                        let admitted_job_id = match starter(prompt.clone(), hist_pairs, Some(instructions.clone())).await {
                            Ok((job_id, mut ev_rx, cancel_tx)) => {
                                brain_call_count += 1;
                                let brain_admitted_ms =
                                    utterance_started_at.map(|t| t.elapsed().as_millis() as u64);
                                let _ = out.send(json!({
                                    "type": "brain.started",
                                    "job_id": job_id,
                                    "prompt": prompt,
                                    "epoch": epoch,
                                }));
                                let _ = out.send(json!({
                                    "type": "voice.tap.turn_metrics",
                                    "epoch": epoch,
                                    "job_id": job_id,
                                    "mouth_ttfa_ms": Value::Null,
                                    "brain_admitted_ms": brain_admitted_ms,
                                    "brain_call_count": brain_call_count,
                                    "workspace_tool_count": workspace_tool_count,
                                    "summary_count": summary_count,
                                    "delegated_brain_survived": false,
                                }));
                                let b_tx = brain_ev_tx.clone();
                                let jid_c = job_id.clone();
                                let task = tokio::spawn(async move {
                                    while let Some(ev) = ev_rx.recv().await {
                                        if b_tx.send((jid_c.clone(), ev)).is_err() {
                                            break;
                                        }
                                    }
                                });
                                active_brain = Some(ActiveBrain {
                                    job_id: job_id.clone(),
                                    origin_turn_seq: turn_seq,
                                    survived_barge_in: false,
                                    brain_call_count,
                                    workspace_tool_count: 0,
                                    summary_count: 0,
                                    cancel_tx,
                                    task,
                                });
                                Some(job_id)
                            }
                            Err(err) => {
                                let _ = out.send(json!({
                                    "type": "brain.done",
                                    "job_id": "err",
                                    "status": "failed",
                                    "content": "",
                                    "error": err,
                                }));
                                let _ = out.send(json!({
                                    "type": "voice.mouth.silence",
                                    "epoch": epoch,
                                }));
                                None
                            }
                        };
                        // 2. Speak working ack ONLY after verified Brain admission with valid job_id!
                        //    If the Mouth LLM omitted `ack` (or emitted unspeakable text), always
                        //    synthesize a concise natural wait ack so callers never sit in silence!
                        if let Some(job_id) = admitted_job_id {
                            let caller_utterance = history
                                .iter()
                                .rev()
                                .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
                                .and_then(|m| m.get("content").and_then(Value::as_str))
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(&prompt);
                            let clean_ack = ack
                                .as_deref()
                                .map(sanitize_spoken_prose_for_tts)
                                .filter(|s| !s.is_empty() && !looks_unspeakable_raw_output(s))
                                .unwrap_or_else(|| super::fallback_delegate_ack(caller_utterance));
                            inertia.record_working(Expression::Focused);
                            push_v2_history(&mut history, "assistant", clean_ack.clone());
                            let _ = out.send(json!({
                                "type": "voice.mouth.ack",
                                "epoch": epoch,
                                "job_id": job_id,
                                "text": clean_ack,
                                "expression": Expression::Focused.as_str(),
                            }));
                            let ttfa_claim = utterance_started_at
                                .map(|t| (t, Arc::clone(&utterance_ttfa_claimed)));
                            spawn_tts(
                                clean_ack,
                                &mut epoch,
                                &mut next_cue,
                                ttfa_claim,
                                &mut mouth_cancel,
                                &mut tts_task,
                                &http,
                                &profile,
                                &epoch_out,
                            );
                        }
                    }
                    Err(err) => {
                        let category = if err.contains("HTTP 5") || err.contains("5xx") {
                            "upstream_http_5xx"
                        } else if err.contains("HTTP 4") || err.contains("4xx") {
                            "upstream_http_4xx"
                        } else {
                            "upstream_transport_or_decode_error"
                        };
                        eprintln!(
                            "[alex-serve] live_voice mouth_failed epoch={epoch} category={category}"
                        );
                        let _ = out.send(json!({
                            "type": "error",
                            "code": "mouth_failed",
                            "message": category,
                            "epoch": epoch,
                        }));
                    }
                }
                if tts_task.is_none()
                    && mouth_llm_task.is_none()
                    && let Some((jctx, raw_summary)) = pending_summary.take()
                    && jctx.origin_turn_seq == turn_seq
                {
                    let mut summary_history = history.clone();
                    let bounded_summary = truncate_utf8(&raw_summary, 3000);
                    push_v2_history(
                        &mut summary_history,
                        "user",
                        format!(
                            "[Delegated task completed; speak ONE brief, natural human takeaway in 1-2 sentences — never read code, JSON, or tables]: {bounded_summary}"
                        ),
                    );
                    let cur_epoch = epoch;
                    let http_c = http.clone();
                    let cfg_c = Arc::clone(&cfg);
                    let inst_c = instructions.clone();
                    let expr_state = inertia.snapshot();
                    let key_c = api_key.clone();
                    let m_tx = mouth_tx.clone();
                    mouth_llm_task = Some(tokio::spawn(async move {
                        let res = decide_voice_action(
                            &http_c,
                            &cfg_c,
                            &inst_c,
                            &summary_history,
                            expr_state,
                            false,
                            key_c.as_deref(),
                        )
                        .await;
                        let _ = m_tx.send((cur_epoch, Some(jctx), res));
                    }));
                }
            }
            Some((job_id, ev)) = brain_ev_rx.recv() => {
                if active_brain.as_ref().is_none_or(|b| b.job_id != job_id) {
                    continue;
                }
                match ev {
                    VoiceBrainEvent::ToolStarted { name } => {
                        let (j_calls, j_tools, j_summaries, brain_survived) = {
                            let b = active_brain.as_mut().unwrap();
                            b.workspace_tool_count += 1;
                            if b.origin_turn_seq == turn_seq {
                                workspace_tool_count = b.workspace_tool_count;
                            }
                            (
                                b.brain_call_count,
                                b.workspace_tool_count,
                                b.summary_count,
                                b.survived_barge_in,
                            )
                        };
                        let _ = out.send(json!({
                            "type": "brain.tool",
                            "job_id": job_id,
                            "name": name,
                            "status": "running",
                        }));
                        let _ = out.send(json!({
                            "type": "voice.tap.turn_metrics",
                            "epoch": epoch,
                            "job_id": job_id,
                            "mouth_ttfa_ms": Value::Null,
                            "brain_admitted_ms": Value::Null,
                            "brain_call_count": j_calls,
                            "workspace_tool_count": j_tools,
                            "summary_count": j_summaries,
                            "delegated_brain_survived": brain_survived,
                        }));
                    }
                    VoiceBrainEvent::ToolFinished { name, ok } => {
                        let _ = out.send(json!({
                            "type": "brain.tool",
                            "job_id": job_id,
                            "name": name,
                            "status": if ok { "done" } else { "error" },
                        }));
                    }
                    VoiceBrainEvent::ContentDelta(delta) => {
                        let _ = out.send(json!({
                            "type": "brain.delta",
                            "job_id": job_id,
                            "delta": delta,
                        }));
                    }
                    VoiceBrainEvent::Finished { ok, cancelled, content, error } => {
                        let Some(finished_brain) = active_brain.take() else {
                            continue;
                        };
                        let status = if cancelled {
                            "cancelled"
                        } else if ok {
                            "completed"
                        } else {
                            "failed"
                        };
                        let _ = out.send(json!({
                            "type": "brain.done",
                            "job_id": job_id,
                            "status": status,
                            "content": content,
                            "error": error,
                        }));
                        if cancelled {
                            continue;
                        }
                        // If studio was stopped OR a newer user/Mouth turn superseded this Brain
                        // job, keep `brain.done` visible in chat without launching summary TTS!
                        if !enabled || finished_brain.origin_turn_seq != turn_seq {
                            continue;
                        }
                        let raw_summary = if !content.trim().is_empty() {
                            content.trim().to_string()
                        } else if let Some(err) = error.as_deref() {
                            format!("Não consegui concluir a tarefa: {err}")
                        } else {
                            let _ = out.send(json!({
                                "type": "voice.mouth.silence",
                                "epoch": epoch,
                                "job_id": job_id,
                            }));
                            continue;
                        };
                        let jctx = JobSummaryContext {
                            job_id: job_id.clone(),
                            origin_turn_seq: finished_brain.origin_turn_seq,
                            survived_barge_in: finished_brain.survived_barge_in,
                            brain_call_count: finished_brain.brain_call_count,
                            workspace_tool_count: finished_brain.workspace_tool_count,
                        };
                        let mouth_busy = mouth_llm_task.as_ref().is_some_and(|h| !h.is_finished())
                            || tts_task.as_ref().is_some_and(|h| !h.is_finished());
                        if mouth_busy {
                            // Brain finished while its own same-turn ack TTS is still playing:
                            // queue ONE pending summary to speak the instant speech goes idle!
                            pending_summary = Some((jctx, raw_summary));
                            continue;
                        }
                        // Ask the fast off-thinking Mouth for ONE clean spoken takeaway
                        // (allow_delegation = false so it never loops back into Delegate!).
                        let mut summary_history = history.clone();
                        let bounded_summary = truncate_utf8(&raw_summary, 3000);
                        push_v2_history(
                            &mut summary_history,
                            "user",
                            format!(
                                "[Delegated task completed; speak ONE brief, natural human takeaway in 1-2 sentences — never read code, JSON, or tables]: {bounded_summary}"
                            ),
                        );
                        let cur_epoch = epoch;
                        let http_c = http.clone();
                        let cfg_c = Arc::clone(&cfg);
                        let inst_c = instructions.clone();
                        let expr_state = inertia.snapshot();
                        let key_c = api_key.clone();
                        let m_tx = mouth_tx.clone();
                        mouth_llm_task = Some(tokio::spawn(async move {
                            let res = decide_voice_action(
                                &http_c,
                                &cfg_c,
                                &inst_c,
                                &summary_history,
                                expr_state,
                                false,
                                key_c.as_deref(),
                            )
                            .await;
                            let _ = m_tx.send((cur_epoch, Some(jctx), res));
                        }));
                    }
                }
            }
            _ = async {
                if let Some(dl) = clause_flush_deadline {
                    tokio::time::sleep_until(dl).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if clause_flush_deadline.is_some() => {
                clause_flush_deadline = None;
                if let Some((held_text, _)) = pending_clause_buffer.take()
                    && enabled
                {
                    turn_seq += 1;
                    utterance_started_at = Some(Instant::now());
                    utterance_ttfa_claimed = Arc::new(AtomicBool::new(false));
                    brain_call_count = 0;
                    workspace_tool_count = 0;
                    summary_count = 0;
                    pending_summary = None;
                    cancel_mouth(&mut epoch, &mut mouth_cancel, &mut mouth_llm_task, &mut tts_task, &epoch_out, next_cue.saturating_sub(1));
                    push_v2_history(&mut history, "user", held_text);
                    let (c_tx, _c_rx) = watch::channel(false);
                    mouth_cancel = Some(c_tx);
                    let cur_epoch = epoch;
                    let http_c = http.clone();
                    let cfg_c = Arc::clone(&cfg);
                    let inst_c = instructions.clone();
                    let hist_c = history.clone();
                    let expr_state = inertia.snapshot();
                    let allow_del = brain_starter.is_some();
                    let key_c = api_key.clone();
                    let m_tx = mouth_tx.clone();
                    mouth_llm_task = Some(tokio::spawn(async move {
                        let res = decide_voice_action(
                            &http_c,
                            &cfg_c,
                            &inst_c,
                            &hist_c,
                            expr_state,
                            allow_del,
                            key_c.as_deref(),
                        )
                        .await;
                        let _ = m_tx.send((cur_epoch, None, res));
                    }));
                }
            }
            _ = async {
                if let Some(h) = tts_task.as_mut() {
                    let _ = h.await;
                }
            }, if tts_task.is_some() => {
                tts_task = None;
                if enabled
                    && let Some((jctx, raw_summary)) = pending_summary.take()
                    && jctx.origin_turn_seq == turn_seq
                    && !mouth_llm_task.as_ref().is_some_and(|h| !h.is_finished())
                {
                    let mut summary_history = history.clone();
                    let bounded_summary = truncate_utf8(&raw_summary, 3000);
                    push_v2_history(
                        &mut summary_history,
                        "user",
                        format!(
                            "[Delegated task completed; speak ONE brief, natural human takeaway in 1-2 sentences — never read code, JSON, or tables]: {bounded_summary}"
                        ),
                    );
                    let cur_epoch = epoch;
                    let http_c = http.clone();
                    let cfg_c = Arc::clone(&cfg);
                    let inst_c = instructions.clone();
                    let expr_state = inertia.snapshot();
                    let key_c = api_key.clone();
                    let m_tx = mouth_tx.clone();
                    mouth_llm_task = Some(tokio::spawn(async move {
                        let res = decide_voice_action(
                            &http_c,
                            &cfg_c,
                            &inst_c,
                            &summary_history,
                            expr_state,
                            false,
                            key_c.as_deref(),
                        )
                        .await;
                        let _ = m_tx.send((cur_epoch, Some(jctx), res));
                    }));
                }
            }
        }
    }

    // Detach Brain forwarder on disconnect WITHOUT killing delegated Brain work.
    if let Some(brain) = active_brain.take() {
        brain.task.abort();
    }
    if let Some(tx) = mouth_cancel.take() {
        let _ = tx.send(true);
    }
    if let Some(h) = mouth_llm_task.take() {
        h.abort();
    }
    if let Some(h) = tts_task.take() {
        h.abort();
    }
}

async fn serve(
    profile: Profile,
    mut input: mpsc::UnboundedReceiver<Value>,
    out: mpsc::UnboundedSender<Value>,
) {
    ensure_rustls_provider();
    let profile = Arc::new(profile);
    let Ok(http) = live_http_builder().timeout(Duration::from_secs(25)).build() else {
        let _ = out.send(json!({"type":"error","code":"http_unavailable"}));
        return;
    };
    let _ = out.send(json!({"type":"studio.ready","local":profile.local,"sample_rate":RATE}));
    let mut enabled = false;
    let mut capture = Capture::new(0);
    let mut epoch = 0u64;
    let mut last_cue = 0u64;
    let mut asr = JoinSet::new();
    let mut tts = JoinSet::new();
    loop {
        tokio::select! {
            event=input.recv()=>{
                let Some(event)=event else { break };
                match event["type"].as_str().unwrap_or("") {
                    "studio.start" if !enabled && (profile.local || event["allow_remote"]==true) => {
                        enabled=true;
                        let _=out.send(json!({"type":"studio.started"}));
                    }
                    "session.close"=>break,
                    "response.cancel" if enabled=>{
                        epoch+=1;
                        tts=JoinSet::new();
                        if event["reset_input"]==true {
                            capture=Capture::new(0);
                            asr=JoinSet::new();
                        }
                        let _=out.send(json!({"type":"output_audio.cleared","epoch":epoch,"turn_id":last_cue}));
                    }
                    "studio.speak" if enabled && event["epoch"]==epoch=>{
                        let raw_text=event["text"].as_str().unwrap_or("").trim().to_owned();
                        let cue=event["turn_id"].as_u64().unwrap_or(0);
                        let text = sanitize_spoken_prose_for_tts(&raw_text);
                        if !tts.is_empty() || cue<=last_cue || text.is_empty() || looks_unspeakable_raw_output(&text) || raw_text.chars().count()>1200 {
                            let _=out.send(json!({"type":"error","code":"invalid_cue","epoch":epoch}));
                            continue;
                        }
                        last_cue=cue;
                        let (p,h)=(profile.clone(),http.clone());
                        tts.spawn(async move {(epoch,cue,speak(&h,&p,&text).await)});
                    }
                    "input_audio.append" if enabled=>{
                        let data=event["audio"].as_str().filter(|v|v.len()<1100).and_then(|v|B64.decode(v).ok());
                        let Some(data)=data.filter(|bytes| bytes.len()==HOP*2 && event["offset"]==capture.next) else {
                            let _=out.send(json!({"type":"error","code":"capture_gap"}));
                            break;
                        };
                        if let Some((start,end,overlap,pcm))=capture.append(&samples_from_le(&data),event["suppressed"]==true,event["overlap"]==true){
                            if !asr.is_empty(){
                                let _=out.send(json!({"type":"error","code":"asr_backlog"}));
                                break;
                            }
                            let (p,h)=(profile.clone(),http.clone());
                            asr.spawn(async move {(start,end,overlap,recognize(&h,&p,&pcm).await)});
                        }
                    }
                    _=>{let _=out.send(json!({"type":"error","code":"unexpected_event"}));}
                }
            }
            Some(result)=asr.join_next(), if !asr.is_empty()=>{
                match result {
                    Ok((start,end,overlap,Some(text)))=>{
                        let _=out.send(json!({"type":"input_transcript.added","text":text,"epoch":epoch,
                            "s_start":start,"s_end":end,"overlap":overlap}));
                    }
                    Err(e) if e.is_cancelled()=>{}
                    _=>{let _=out.send(json!({"type":"error","code":"asr_failed"}));}
                }
            }
            Some(result)=tts.join_next(), if !tts.is_empty()=>{
                match result {
                    Ok((tag,cue,Some(pcm))) if tag==epoch=>{
                        for (seq,chunk) in pcm.chunks(4800).enumerate(){
                            if out.send(json!({"type":"output_audio.delta","epoch":tag,"turn_id":cue,
                                "seq":seq,"audio":B64.encode(chunk),"sample_rate":RATE})).is_err(){return;}
                        }
                        let _=out.send(json!({"type":"turn.done","epoch":tag,"turn_id":cue,"samples":pcm.len()/2}));
                    }
                    Ok((tag,_,_)) if tag!=epoch=>{}
                    Err(e) if e.is_cancelled()=>{}
                    _=>{let _=out.send(json!({"type":"error","code":"tts_failed","epoch":epoch}));}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onset_keeps_leading_audio_and_suppressed_echo_cannot_open_a_turn() {
        let mut capture = Capture::new(0);
        for _ in 0..18 {
            assert!(capture.append(&[6000; HOP], true, true).is_none());
        }
        assert!(!capture.vad.speaking());
        for _ in 0..9 {
            assert!(capture.append(&[2000; HOP], false, true).is_none());
        }
        let (start, end, overlap, pcm) = (0..80)
            .find_map(|_| capture.append(&[0; HOP], false, false))
            .unwrap();
        assert!(start < 18 * HOP as u64 && end > 27 * HOP as u64 && overlap);
        assert!(pcm.iter().filter(|s| **s == 2000).count() > 2000);
    }

    #[test]
    fn double_talk_near_end_opens_turn_during_playback_overlap() {
        let mut capture = Capture::new(0);
        // Active playback overlap with near-end speech (`suppressed = false`, `overlap = true`)
        // MUST open a live turn cleanly (double-talk barge-in).
        for _ in 0..10 {
            assert!(capture.append(&[4500; HOP], false, true).is_none());
        }
        assert!(capture.vad.speaking(), "near-end double-talk must open VAD during playback");
        let (start, end, overlap, pcm) = (0..80)
            .find_map(|_| capture.append(&[0; HOP], false, false))
            .expect("double-talk turn must close cleanly");
        assert!(overlap && end > start && !pcm.is_empty());
    }

    #[test]
    fn mid_list_920ms_pause_does_not_split_utterance_before_1100ms_hang() {
        let mut capture = Capture::new(0);
        // Segment 1: caller begins enumerating items.
        for _ in 0..12 {
            assert!(capture.append(&[3500; HOP], false, false).is_none());
        }
        assert!(capture.vad.speaking());
        // Natural ~933 ms pause (56 hops * 16.67 ms: e.g. 800 ms thinking pause + ~120 ms trailing fade)
        // MUST keep the utterance open instead of splitting mid-list.
        for _ in 0..56 {
            assert!(
                capture.append(&[0; HOP], false, false).is_none(),
                "933 ms mid-list pause must not prematurely close utterance"
            );
        }
        assert!(capture.vad.speaking());
        // Segment 2: caller resumes enumeration -> still same utterance.
        for _ in 0..12 {
            assert!(capture.append(&[3500; HOP], false, false).is_none());
        }
        // Final silence: assert exact 55-frame (1,100 ms) boundary — first 66 silent hops
        // remain open, and the 67th silent hop flushes the combined utterance.
        for hop in 0..66 {
            assert!(
                capture.append(&[0; HOP], false, false).is_none(),
                "final silence hop {hop} must not flush before exact 55-frame (1,100 ms) hang boundary"
            );
        }
        let (start, end, overlap, pcm) = capture
            .append(&[0; HOP], false, false)
            .expect("67th final silence hop must flush at exact 55-frame (1,100 ms) hang boundary");
        assert!(!overlap && end > start);
        // `Capture::append` resamples 24 kHz -> 16 kHz (2/3 ratio), so each 12-hop segment
        // contributes ~8*HOP voiced samples; >= 12*HOP proves BOTH segments stayed combined.
        assert!(
            pcm.iter().filter(|s| **s == 3500).count() >= 12 * HOP,
            "both speech segments must be preserved inside one combined utterance"
        );
    }
}

#[cfg(test)]
mod transport {
    use super::*;

    #[tokio::test]
    async fn studio_sends_only_approved_audio_and_keeps_chat_as_single_owner() {
        let origin = super::super::tests::spawn_mock_http_server(|header, body| {
            assert!(!header.to_lowercase().contains("authorization:"));
            if header.starts_with("POST /asr ") {
                assert!(body.windows(4).any(|b| b == b"RIFF"));
                assert!(String::from_utf8_lossy(&body).contains("name=\"language\"\r\n\r\npt"));
                return (200, "application/json", br#"{"text":"example"}"#.to_vec());
            }
            assert!(header.starts_with("POST /say "));
            (200, "audio/wav", encode_mono_wav_16bit(&[512; 3000], RATE))
        })
        .await;
        let p = Profile {
            stt: Endpoint::new(&format!("{origin}/asr"), &origin, None, "unused", &|_| None)
                .unwrap(),
            tts: Endpoint::new(&format!("{origin}/say"), &origin, None, "unused", &|_| None)
                .unwrap(),
            voice: None,
            tts_model: None,
            model: "fixture".into(),
            language: "pt".into(),
            local: false,
            stream_tts: false,
            stream_pcm_rate: RATE,
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let (out, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve(p, rx, out));
        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(events.recv().await.unwrap()["type"], "studio.ready");
            tx.send(json!({"type":"studio.start","allow_remote":false}))
                .unwrap();
            assert_eq!(events.recv().await.unwrap()["type"], "error");
            tx.send(json!({"type":"studio.start","allow_remote":true}))
                .unwrap();
            assert_eq!(events.recv().await.unwrap()["type"], "studio.started");
            for i in 0..100 {
                let audio = le_from_samples(&[if i < 18 { 1000 } else { 0 }; HOP]);
                tx.send(
                    json!({"type":"input_audio.append","offset":i*HOP,"audio":B64.encode(audio)}),
                )
                .unwrap();
            }
            assert_eq!(events.recv().await.unwrap()["text"], "example");
            tx.send(json!({"type":"studio.speak","turn_id":1,"epoch":0,"text":"test"}))
                .unwrap();
            for i in 0..2 {
                let delta = events.recv().await.unwrap();
                assert_eq!(delta["type"], "output_audio.delta");
                assert_eq!(delta["seq"], i);
                assert_eq!(delta["turn_id"], 1);
            }
            assert_eq!(events.recv().await.unwrap()["samples"], 3000);
            tx.send(json!({"type":"response.cancel","reset_input":true}))
                .unwrap();
            assert_eq!(events.recv().await.unwrap()["epoch"], 1);
            tx.send(json!({"type":"input_audio.append","offset":400,"audio":B64.encode([0;800])}))
                .unwrap();
            assert_eq!(events.recv().await.unwrap()["code"], "capture_gap");
            task.await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod gateway_tests {
    use super::super::tests::spawn_mock_http_server;
    use super::*;

    fn config(base: &str, stt: &str, tts: &str) -> LiveVoiceConfig {
        LiveVoiceConfig {
            llm_base_url: format!("{base}/v1"),
            llm_model: "fixture".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: Some(format!("{tts}/speech")),
            stt_url: Some(format!("{stt}/transcriptions")),
            stt_model: "fixture".into(),
            voice_dir: None,
            output_sample_rate: RATE,
            voice_persona_prompt: None,
            voice_profile: None,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        }
    }

    #[test]
    fn studio_profile_inherits_confined_voice_profile_and_gateway_auth_with_env_override() {
        let vp = super::super::ConfinedVoiceProfile {
            use_gateway_audio: Some(true),
            stt_model: Some("whisper-1".into()),
            tts_model: Some("vox-tts-1".into()),
            voice: Some("studio-pt".into()),
            language: Some("pt-BR".into()),
            stream_tts: Some(true),
            stream_pcm_rate: Some(48_000),
        };
        let mut cfg = LiveVoiceConfig {
            llm_base_url: "https://gateway.example.org/v1".into(),
            llm_model: "fixture".into(),
            api_key_env: None,
            allow_unauthenticated: false,
            tts_url: None,
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: RATE,
            voice_persona_prompt: None,
            voice_profile: None,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        };
        cfg.apply_confined_voice_profile_with_env(vp, |_| None);

        // Zero audio env vars: Studio profile resolves from `.alex/voice.json` + same-origin gateway auth!
        let p = Profile::configured(&cfg, Some("gw-secret"), |_| None)
            .expect("confined voice profile + gateway base URL must configure Studio profile");
        assert_eq!(p.model, "whisper-1");
        assert_eq!(p.tts_model.as_deref(), Some("vox-tts-1"));
        assert_eq!(p.voice.as_deref(), Some("studio-pt"));
        assert_eq!(p.language, "pt-BR");
        assert!(p.stream_tts);
        assert_eq!(p.stream_pcm_rate, 48_000);
        assert!(!p.local);
        assert_eq!(
            p.stt.auth.as_ref().and_then(|v| v.to_str().ok()),
            Some("Bearer gw-secret")
        );
        assert_eq!(
            p.tts.auth.as_ref().and_then(|v| v.to_str().ok()),
            Some("Bearer gw-secret")
        );

        // Operator env vars ALWAYS override `.alex/voice.json` (including disabling streaming!).
        let p_env = Profile::configured(&cfg, Some("gw-secret"), |k| match k {
            "ALEX_LIVE_STT_MODEL" => Some("env-stt".into()),
            "ALEX_LIVE_TTS_MODEL" => Some("env-tts".into()),
            "ALEX_LIVE_TTS_VOICE" => Some("env-voice".into()),
            "ALEX_LIVE_LANGUAGE" => Some("en".into()),
            "ALEX_LIVE_TTS_STREAM" => Some("false".into()),
            "ALEX_LIVE_TTS_PCM_RATE" => Some("24000".into()),
            _ => None,
        })
        .expect("env overrides must configure Studio profile");
        assert_eq!(p_env.model, "env-stt");
        assert_eq!(p_env.tts_model.as_deref(), Some("env-tts"));
        assert_eq!(p_env.voice.as_deref(), Some("env-voice"));
        assert_eq!(p_env.language, "en");
        assert!(!p_env.stream_tts, "ALEX_LIVE_TTS_STREAM=false must override profile stream_tts=true");
        assert_eq!(p_env.stream_pcm_rate, 24_000);

        // Nonempty invalid operator ALEX_LIVE_TTS_STREAM / ALEX_LIVE_TTS_PCM_RATE must default
        // safely (false / RATE) instead of falling back to repo .alex/voice.json!
        let p_invalid_env = Profile::configured(&cfg, Some("gw-secret"), |k| match k {
            "ALEX_LIVE_TTS_STREAM" => Some("bogus".into()),
            "ALEX_LIVE_TTS_PCM_RATE" => Some("999999".into()),
            _ => None,
        })
        .expect("invalid stream/rate env must fall back to safe defaults");
        assert!(
            !p_invalid_env.stream_tts,
            "nonempty invalid ALEX_LIVE_TTS_STREAM must default safely to false, not repo profile"
        );
        assert_eq!(
            p_invalid_env.stream_pcm_rate, RATE,
            "nonempty invalid ALEX_LIVE_TTS_PCM_RATE must default safely to RATE, not repo profile"
        );

        // Invalid or opt-out ALEX_LIVE_LANGUAGE (e.g. `pt_BR`, `off`, `pt-1`) must NOT disable
        // the Studio audio session (`None` / `audio_unconfigured`) and must NOT fall back to repo
        // `.alex/voice.json` `pt-BR`; it stores `""` so STT and legacy TTS omit `language`.
        for raw_lang in ["pt_BR", "off", "none", "auto", "pt-1"] {
            let p_bad_lang = Profile::configured(&cfg, Some("gw-secret"), |k| {
                (k == "ALEX_LIVE_LANGUAGE").then(|| raw_lang.into())
            })
            .expect("invalid/opt-out ALEX_LIVE_LANGUAGE must not disable Studio audio");
            assert_eq!(
                p_bad_lang.language, "",
                "ALEX_LIVE_LANGUAGE={raw_lang} must omit language instead of falling back to repo"
            );
        }

        // Default-language parity: Studio defaults to `"pt"` when neither env nor repo sets language.
        let mut cfg_no_lang = cfg.clone();
        cfg_no_lang.voice_profile = None;
        let p_default = Profile::configured(&cfg_no_lang, Some("gw-secret"), |k| {
            (k == "ALEX_LIVE_STT_MODEL").then(|| "whisper-1".into())
        })
        .expect("Studio profile without language must still configure");
        assert_eq!(p_default.language, "pt");
    }

    #[tokio::test]
    async fn studio_recognize_normalizes_bcp47_language_to_iso639_and_omits_auto() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen);
        let origin = spawn_mock_http_server(move |head, body| {
            assert!(head.starts_with("POST /asr "));
            seen_srv
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&body).to_string());
            (200, "application/json", br#"{"text":"ok"}"#.to_vec())
        })
        .await;
        let http = super::super::live_http_builder().build().unwrap();
        let make_profile = |lang: &str| Profile {
            stt: Endpoint::new(&format!("{origin}/asr"), &origin, None, "unused", &|_| None)
                .unwrap(),
            tts: Endpoint::new(&format!("{origin}/say"), &origin, None, "unused", &|_| None)
                .unwrap(),
            model: "whisper-1".into(),
            language: lang.into(),
            tts_model: None,
            voice: None,
            local: true,
            stream_tts: false,
            stream_pcm_rate: RATE,
        };

        assert_eq!(
            recognize(&http, &make_profile("pt-BR"), &[500i16; 480]).await.as_deref(),
            Some("ok")
        );
        assert_eq!(
            recognize(&http, &make_profile("auto"), &[500i16; 480]).await.as_deref(),
            Some("ok")
        );
        let bodies = seen.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2);
        assert!(
            bodies[0].contains("name=\"language\"\r\n\r\npt\r\n"),
            "Studio STT must normalize pt-BR -> ISO-639-1 pt, got: {}",
            bodies[0]
        );
        assert!(
            !bodies[1].contains("name=\"language\""),
            "Studio STT must omit multipart language field when language=auto"
        );

        // Legacy native TTS payload omits `language` when cleared (e.g. invalid/opt-out env).
        let cleared = make_profile("");
        assert_eq!(cleared.speech_payload("oi"), json!({"text": "oi", "format": "wav"}));
    }

    fn profile(cfg: &LiveVoiceConfig, env: &[(&str, &str)]) -> Option<Profile> {
        Profile::configured(cfg, Some("gateway-test"), |name| {
            if name == "ALEX_LIVE_STT_MODEL" {
                return Some("fixture".into());
            }
            env.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        })
    }

    fn has_header(head: &str, name: &str, expected: &str) -> bool {
        head.lines().any(|line| {
            line.split_once(':')
                .is_some_and(|(k, v)| k.eq_ignore_ascii_case(name) && v.trim() == expected)
        })
    }

    async fn mock(expected: Option<&'static str>) -> String {
        spawn_mock_http_server(move |head,body| {
            assert!(has_header(&head,"user-agent","alex-live-voice/0.5"));
            match expected {
                Some(value)=>assert!(has_header(&head,"authorization",value)),
                None=>assert!(!head.to_ascii_lowercase().contains("authorization:")),
            }
            if head.starts_with("POST /transcriptions ") {
                return (200,"application/json",br#"{"text":"heard"}"#.to_vec());
            }
            assert!(head.starts_with("POST /speech "));
            let payload:Value=serde_json::from_slice(&body).unwrap();
            assert!(payload==json!({"input":"test","model":"speech","voice":"alto","response_format":"wav","stream":false}));
            (200,"audio/wav",encode_mono_wav_16bit(&[250;400],RATE))
        }).await
    }

    async fn check(http: &reqwest::Client, cfg: &LiveVoiceConfig, overrides: &[(&str, &str)]) {
        let mut vars = vec![
            ("ALEX_LIVE_TTS_MODEL", "speech"),
            ("ALEX_LIVE_TTS_VOICE", "  alto "),
        ];
        vars.extend_from_slice(overrides);
        let p = profile(cfg, &vars).unwrap();
        assert!(recognize(http, &p, &[10; 100]).await.as_deref() == Some("heard"));
        assert!(speak(http, &p, "test").await.is_some());
    }

    #[tokio::test]
    async fn audio_auth_is_scoped_per_request_and_voice_reaches_the_wire() {
        ensure_rustls_provider();
        let http = live_http_builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let gateway = mock(Some("Bearer gateway-test")).await;
        let other = mock(None).await;
        check(&http, &config(&gateway, &gateway, &other), &[]).await;
        check(&http, &config(&gateway, &other, &gateway), &[]).await;
        let stt = mock(Some("Bearer input-test")).await;
        let tts = mock(Some("Bearer output-test")).await;
        check(
            &http,
            &config(&gateway, &stt, &tts),
            &[
                ("ALEX_LIVE_STT_API_KEY_ENV", "INPUT_KEY"),
                ("INPUT_KEY", "input-test"),
                ("ALEX_LIVE_TTS_API_KEY_ENV", "OUTPUT_KEY"),
                ("OUTPUT_KEY", "output-test"),
            ],
        )
        .await;
    }

    #[test]
    fn only_matching_scheme_host_and_effective_port_inherit_authorization() {
        let endpoint = |url| {
            Endpoint::new(
                url,
                "https://localhost/v1",
                Some("fixture"),
                "unused",
                &|_| None,
            )
        };
        assert!(
            endpoint("https://LOCALHOST:443/audio")
                .unwrap()
                .auth
                .unwrap()
                .is_sensitive()
        );
        for url in [
            "http://localhost/audio",
            "https://127.0.0.1/audio",
            "https://localhost:8443/audio",
        ] {
            assert!(endpoint(url).unwrap().auth.is_none());
        }
        assert!(endpoint("https://user@localhost/audio").is_none());
    }

    #[test]
    fn invalid_explicit_key_cannot_fall_back_to_gateway_or_anonymous_access() {
        let base = "https://localhost";
        let cfg = config(base, base, base);
        for selector in ["ALEX_LIVE_STT_API_KEY_ENV", "ALEX_LIVE_TTS_API_KEY_ENV"] {
            assert!(profile(&cfg, &[(selector, "")]).is_none());
            assert!(profile(&cfg, &[(selector, "missing")]).is_none());
            assert!(
                profile(
                    &cfg,
                    &[(selector, "invalid name"), ("invalid name", "test")]
                )
                .is_none()
            );
            assert!(profile(&cfg, &[(selector, "KEY"), ("KEY", "  ")]).is_none());
            assert!(profile(&cfg, &[(selector, "KEY"), ("KEY", "bad\nvalue")]).is_none());
        }
    }

    #[test]
    fn missing_voice_is_omitted_and_native_payload_stays_unchanged() {
        let base = "https://localhost";
        let cfg = config(base, base, base);
        for voice in [None, Some("   ")] {
            let mut env = vec![("ALEX_LIVE_TTS_MODEL", "speech")];
            if let Some(value) = voice {
                env.push(("ALEX_LIVE_TTS_VOICE", value));
            }
            let payload = profile(&cfg, &env).unwrap().speech_payload("test");
            assert!(payload.get("voice").is_none());
        }
        let native = profile(&cfg, &[("ALEX_LIVE_TTS_VOICE", "alto")]).unwrap();
        assert_eq!(
            native.speech_payload("test"),
            json!({"text":"test","language":"pt","format":"wav"})
        );
    }

    #[test]
    fn split_speakable_sentences_preserves_decimals_and_skips_code() {
        let parts = split_speakable_sentences(
            "Preço de 3.5 reais. Tudo certo!\n{\"raw\":true}\nQual o próximo passo?",
        );
        assert_eq!(
            parts,
            vec![
                "Preço de 3.5 reais.",
                "Tudo certo!",
                "Qual o próximo passo?",
            ]
        );
        let cleaned = split_speakable_sentences(
            "*Qual a sua cidade?* 😊\n- *E quantas pessoas?*\n+ **Ação** rápida!\n* Item asterisco.\n• Item bolinha.\n> Citação simples.\n## Título curto.\n-3,5 °C em São Paulo.\nOlá😊mundo!\nBom dia 1️⃣!",
        );
        assert_eq!(
            cleaned,
            vec![
                "Qual a sua cidade?",
                "E quantas pessoas?",
                "Ação rápida!",
                "Item asterisco.",
                "Item bolinha.",
                "Citação simples.",
                "Título curto.",
                "-3,5 °C em São Paulo.",
                "Olá mundo!",
                "Bom dia 1!",
            ]
        );
        for preserved in ["-3,5 °C em São Paulo.", "+3", "#123", ">5"] {
            assert_eq!(sanitize_spoken_prose_for_tts(preserved), preserved);
        }
    }

    #[tokio::test]
    async fn studio_v2_resyncs_capture_and_runs_brain_before_ack_with_barge_in_isolation() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let llm_calls = Arc::new(AtomicUsize::new(0));
        let llm_calls_c = Arc::clone(&llm_calls);
        let origin = spawn_mock_http_server(move |head, body| {
            if head.starts_with("POST /transcriptions ") {
                return (200, "application/json", br#"{"text":"verifica o repo"}"#.to_vec());
            }
            if head.starts_with("POST /speech ") {
                return (200, "audio/wav", encode_mono_wav_16bit(&[600; 2400], RATE));
            }
            if head.starts_with("POST /v1/chat/completions ") {
                let req: Value = serde_json::from_slice(&body).unwrap();
                // Mouth MUST always run with enable_thinking: false!
                assert_eq!(req["chat_template_kwargs"]["enable_thinking"], json!(false));
                let call_idx = llm_calls_c.fetch_add(1, Ordering::SeqCst);
                if call_idx == 0 {
                    // Turn 1: Mouth delegates to High Brain with a brief ack.
                    let resp = json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_del_1",
                                    "type": "function",
                                    "function": {
                                        "name": "delegate",
                                        "arguments": "{\"prompt\":\"check repository status\",\"ack\":\"Deixa comigo, já estou olhando.\"}"
                                    }
                                }]
                            }
                        }]
                    });
                    return (200, "application/json", serde_json::to_vec(&resp).unwrap());
                } else {
                    // Turn 2: Mouth summarizes completed Brain result into 1 spoken sentence.
                    let resp = json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_spk_1",
                                    "type": "function",
                                    "function": {
                                        "name": "speak",
                                        "arguments": "{\"text\":\"Pronto, o repositório está limpo e os testes passaram.\",\"expression\":\"happy\"}"
                                    }
                                }]
                            }
                        }]
                    });
                    return (200, "application/json", serde_json::to_vec(&resp).unwrap());
                }
            }
            (404, "text/plain", b"not found".to_vec())
        })
        .await;

        let cfg = config(&origin, &origin, &origin);
        let prof = profile(&cfg, &[("ALEX_LIVE_TTS_MODEL", "speech")]).unwrap();

        let (brain_ev_tx_slot, brain_ev_rx_slot) =
            tokio::sync::oneshot::channel::<(mpsc::UnboundedSender<VoiceBrainEvent>, watch::Receiver<bool>)>();
        let brain_ev_tx_slot = Arc::new(tokio::sync::Mutex::new(Some(brain_ev_tx_slot)));
        let brain_starter: VoiceBrainStarter = Arc::new(move |_prompt, _hist, _sys| {
            let slot = Arc::clone(&brain_ev_tx_slot);
            Box::pin(async move {
                let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                let (cancel_tx, cancel_rx) = watch::channel(false);
                if let Some(sender) = slot.lock().await.take() {
                    let _ = sender.send((ev_tx, cancel_rx));
                }
                Ok(("job-brain-1".to_string(), ev_rx, cancel_tx))
            })
        });

        let (tx, rx) = mpsc::unbounded_channel();
        let (out, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve_v2(
            cfg,
            None,
            prof,
            Some(brain_starter),
            Some(json!({"instructions": "Custom persona prompt."})),
            rx,
            out,
        ));

        tokio::time::timeout(Duration::from_secs(5), async {
            let ready = events.recv().await.unwrap();
            assert_eq!(ready["type"], "studio.ready");
            assert_eq!(ready["mode"], "studio.voice.v2");

            tx.send(json!({"type": "studio.start", "allow_remote": true})).unwrap();
            let started = events.recv().await.unwrap();
            assert_eq!(started["type"], "studio.started");

            // Jump offset + explicit resync MUST NOT fail with capture_gap!
            tx.send(json!({"type": "input_audio.resync"})).unwrap();
            let audio = le_from_samples(&[1200; HOP]);
            tx.send(json!({"type": "input_audio.append", "offset": 4000, "audio": B64.encode(&audio)})).unwrap();
            for i in 1..100u64 {
                let frame = le_from_samples(&[if i < 18 { 1200 } else { 0 }; HOP]);
                tx.send(json!({
                    "type": "input_audio.append",
                    "offset": 4000 + i * HOP as u64,
                    "audio": B64.encode(&frame),
                }))
                .unwrap();
            }
            let stt = events.recv().await.unwrap();
            assert_eq!(stt["type"], "input_transcript.added");
            assert_eq!(stt["text"], "verifica o repo");
            let cid = stt["candidate_id"].as_str().unwrap().to_string();

            // Send accepted utterance with server-issued candidate_id + epoch ->
            // Mouth delegates -> brain.started MUST arrive BEFORE voice.mouth.ack!
            tx.send(json!({
                "type": "voice.utterance",
                "candidate_id": cid,
                "utterance_id": cid,
                "epoch": stt["epoch"],
                "text": "verifica o repo"
            }))
            .unwrap();
            let mut seen_order = Vec::new();
            let mut saw_ack_audio = false;
            while !saw_ack_audio {
                let ev = events.recv().await.unwrap();
                let ty = ev["type"].as_str().unwrap_or("").to_string();
                if matches!(ty.as_str(), "brain.started" | "voice.mouth.ack" | "turn.done") {
                    seen_order.push(ty.clone());
                }
                if ty == "turn.done" {
                    saw_ack_audio = true;
                }
            }
            assert_eq!(seen_order[0], "brain.started");
            assert_eq!(seen_order[1], "voice.mouth.ack");

            let (brain_tx, brain_cancel_rx) = brain_ev_rx_slot.await.unwrap();
            // Local barge-in (`cancel_brain` omitted/false) MUST NOT cancel High Brain!
            tx.send(json!({"type": "response.cancel"})).unwrap();
            let cleared = events.recv().await.unwrap();
            assert_eq!(cleared["type"], "output_audio.cleared");
            assert!(!*brain_cancel_rx.borrow(), "local barge-in must leave High Brain running");

            // Stream redacted tool progress + content delta + Finished from High Brain.
            brain_tx.send(VoiceBrainEvent::ToolStarted { name: "git_status".into() }).unwrap();
            brain_tx.send(VoiceBrainEvent::ToolFinished { name: "git_status".into(), ok: true }).unwrap();
            brain_tx.send(VoiceBrainEvent::ContentDelta("All clean.".into())).unwrap();
            brain_tx
                .send(VoiceBrainEvent::Finished {
                    ok: true,
                    cancelled: false,
                    content: "All clean and green.".into(),
                    error: None,
                })
                .unwrap();

            let mut saw_tool_run = false;
            let mut saw_tool_done = false;
            let mut saw_brain_done = false;
            let mut saw_mouth_summary = false;
            let mut saw_summary_audio = false;
            while !saw_summary_audio {
                let ev = events.recv().await.unwrap();
                match ev["type"].as_str().unwrap_or("") {
                    "brain.tool" if ev["status"] == "running" => {
                        assert_eq!(ev["name"], "git_status");
                        saw_tool_run = true;
                    }
                    "brain.tool" if ev["status"] == "done" => saw_tool_done = true,
                    "brain.done" => {
                        assert_eq!(ev["status"], "completed");
                        saw_brain_done = true;
                    }
                    "voice.mouth.reply" => {
                        assert_eq!(ev["job_id"], "job-brain-1");
                        saw_mouth_summary = true;
                    }
                    "turn.done" => saw_summary_audio = true,
                    _ => {}
                }
            }
            assert!(saw_tool_run && saw_tool_done && saw_brain_done && saw_mouth_summary);

            tx.send(json!({"type": "session.close"})).unwrap();
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn studio_v2_streams_incremental_pcm_when_enabled() {
        let origin = spawn_mock_http_server(move |head, body| {
            if head.starts_with("POST /speech ") {
                let payload: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(payload["response_format"], json!("pcm"));
                assert_eq!(payload["stream"], json!(true));
                // 3000 mono i16 samples = 6000 bytes -> 2 frames (4800B + 1200B).
                return (200, "application/octet-stream", le_from_samples(&[400; 3000]));
            }
            (404, "text/plain", b"not found".to_vec())
        })
        .await;
        let cfg = config(&origin, &origin, &origin);
        let prof = profile(
            &cfg,
            &[("ALEX_LIVE_TTS_MODEL", "speech"), ("ALEX_LIVE_TTS_STREAM", "true")],
        )
        .unwrap();
        assert!(prof.stream_tts);

        let (tx, rx) = mpsc::unbounded_channel();
        let (out, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve_v2(cfg, None, prof, None, None, rx, out));

        tokio::time::timeout(Duration::from_secs(5), async {
            let ready = events.recv().await.unwrap();
            assert_eq!(ready["streaming_tts"], json!(true));
            tx.send(json!({"type": "studio.start", "allow_remote": true})).unwrap();
            let _ = events.recv().await.unwrap();
            tx.send(json!({"type": "studio.speak", "epoch": 0, "text": "Olá mundo."})).unwrap();

            let tap = events.recv().await.unwrap();
            assert_eq!(tap["type"], "voice.tap.tts_dispatch");
            assert_eq!(tap["spoken_text"], "Olá mundo.");
            assert_eq!(tap["sample_rate_hz"], RATE);
            let start = events.recv().await.unwrap();
            assert_eq!(start["type"], "turn.start");
            let d0 = events.recv().await.unwrap();
            assert_eq!(d0["type"], "output_audio.delta");
            assert_eq!(d0["seq"], 0);
            let d1 = events.recv().await.unwrap();
            assert_eq!(d1["type"], "output_audio.delta");
            assert_eq!(d1["seq"], 1);
            let tap_done = events.recv().await.unwrap();
            assert_eq!(tap_done["type"], "voice.tap.tts_complete");
            assert_eq!(tap_done["tts_truncated"], false);
            let done = events.recv().await.unwrap();
            assert_eq!(done["type"], "turn.done");
            assert_eq!(done["samples"], 3000);

            tx.send(json!({"type": "session.close"})).unwrap();
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn studio_v2_resamples_48khz_pcm_and_rejects_duplicate_candidate_or_wrong_job_cancel() {
        let origin = spawn_mock_http_server(move |head, body| {
            if head.starts_with("POST /speech ") {
                let payload: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(payload["response_format"], json!("pcm"));
                assert_eq!(payload["stream"], json!(true));
                // 48 kHz -> 24 kHz: 4800 input i16 samples -> ~2400 output i16 samples!
                return (200, "application/octet-stream", le_from_samples(&[300; 4800]));
            }
            if head.starts_with("POST /v1/chat/completions ") {
                let resp = json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "call_del_r2",
                                "type": "function",
                                "function": {
                                    "name": "delegate",
                                    "arguments": "{\"prompt\":\"deep task\",\"ack\":\"Já estou nisso.\"}"
                                }
                            }]
                        }
                    }]
                });
                return (200, "application/json", serde_json::to_vec(&resp).unwrap());
            }
            (404, "text/plain", b"not found".to_vec())
        })
        .await;
        let cfg = config(&origin, &origin, &origin);
        let prof = profile(
            &cfg,
            &[
                ("ALEX_LIVE_TTS_MODEL", "speech"),
                ("ALEX_LIVE_TTS_STREAM", "true"),
                ("ALEX_LIVE_TTS_PCM_RATE", "48000"),
            ],
        )
        .unwrap();
        assert_eq!(prof.stream_pcm_rate, 48_000);

        let (cancel_slot_tx, cancel_slot_rx) = tokio::sync::oneshot::channel::<watch::Receiver<bool>>();
        let cancel_slot = Arc::new(tokio::sync::Mutex::new(Some(cancel_slot_tx)));
        let brain_starter: VoiceBrainStarter = Arc::new(move |_p, _h, _s| {
            let slot = Arc::clone(&cancel_slot);
            Box::pin(async move {
                let (_ev_tx, ev_rx) = mpsc::unbounded_channel();
                let (c_tx, c_rx) = watch::channel(false);
                if let Some(s) = slot.lock().await.take() {
                    let _ = s.send(c_rx);
                }
                Ok(("job-r2-active".to_string(), ev_rx, c_tx))
            })
        });

        let (tx, rx) = mpsc::unbounded_channel();
        let (out, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve_v2(cfg, None, prof, Some(brain_starter), None, rx, out));

        tokio::time::timeout(Duration::from_secs(5), async {
            let _ = events.recv().await.unwrap(); // studio.ready
            tx.send(json!({"type": "studio.start", "allow_remote": true})).unwrap();
            let _ = events.recv().await.unwrap(); // studio.started

            // 1. 48 kHz streaming PCM resamples cleanly down to ~2400 samples @ 24 kHz!
            tx.send(json!({"type": "studio.speak", "epoch": 0, "text": "Teste 48k."})).unwrap();
            let tap = events.recv().await.unwrap();
            assert_eq!(tap["type"], "voice.tap.tts_dispatch");
            assert_eq!(tap["spoken_text"], "Teste 48k.");
            assert_eq!(tap["sample_rate_hz"], RATE);
            let start = events.recv().await.unwrap();
            assert_eq!(start["type"], "turn.start");
            let got_samples = loop {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "turn.done" {
                    break ev["samples"].as_u64().unwrap();
                }
            };
            assert!(
                (2380..=2420).contains(&got_samples),
                "48k->24k resample should emit ~2400 samples, got {got_samples}"
            );

            // 2. Utterance with utterance_id admits Brain; replaying same utterance_id is deduplicated!
            tx.send(json!({"type": "voice.utterance", "utterance_id": "utt-1", "epoch": 0, "text": "run task"})).unwrap();
            let mut saw_brain_started = false;
            while !saw_brain_started {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "brain.started" {
                    assert_eq!(ev["job_id"], "job-r2-active");
                    saw_brain_started = true;
                }
            }
            let brain_cancel_rx = cancel_slot_rx.await.unwrap();

            // 3. Blank or stale-job cancel MUST NOT clear speech OR kill `job-r2-active`!
            tx.send(json!({"type": "response.cancel", "cancel_brain": true, "job_id": ""})).unwrap();
            tx.send(json!({"type": "response.cancel", "cancel_brain": true, "job_id": "job-old"})).unwrap();
            // Text-only utterance without utterance_id/epoch MUST be dropped without killing ack!
            tx.send(json!({"type": "voice.utterance", "text": "unbounded replay"})).unwrap();
            // Wait for ack turn.done (proving blank/stale cancel_brain did NOT emit output_audio.cleared)!
            loop {
                let ev = events.recv().await.unwrap();
                assert_ne!(
                    ev["type"], "output_audio.cleared",
                    "stale/blank cancel_brain must not clear current speech"
                );
                if ev["type"] == "turn.done" {
                    break;
                }
            }
            assert!(!*brain_cancel_rx.borrow(), "wrong/blank job_id cancel must not kill active Brain");

            // 4. Closing session WITHOUT explicit stop-work MUST NOT kill active Brain!
            tx.send(json!({"type": "session.close"})).unwrap();
            task.await.unwrap();
            assert!(!*brain_cancel_rx.borrow(), "session.close must not kill delegated Brain");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn voice_v2_emits_gv1_to_gv4_benchmark_taps_and_preserves_brain_on_barge_in() {
        let seen_tts = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_tts_c = Arc::clone(&seen_tts);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);

        let origin = super::super::tests::spawn_mock_http_server(move |header, body| {
            if header.starts_with("POST /v1/chat/completions") {
                let n = calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let req: Value = serde_json::from_slice(&body).unwrap_or_default();
                let sys = req["messages"][0]["content"].as_str().unwrap_or("");
                assert!(
                    sys.contains("channel=voice_call"),
                    "Mouth system prompt MUST always contain server-owned channel=voice_call register"
                );
                let resp = if n == 0 {
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "delegate",
                                        "arguments": "{\"prompt\":\"check status\",\"ack\":\"Blz vc, vou olhar https://example.com agora 😊\"}"
                                    }
                                }]
                            }
                        }]
                    })
                } else if n == 1 {
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_2",
                                    "type": "function",
                                    "function": {
                                        "name": "speak",
                                        "arguments": "{\"text\":\"Pronto vc, **tudo** certo tb!\"}"
                                    }
                                }]
                            }
                        }]
                    })
                } else {
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_3",
                                    "type": "function",
                                    "function": {
                                        "name": "speak",
                                        "arguments": "{\"text\":\"Turno dois sem delegar.\"}"
                                    }
                                }]
                            }
                        }]
                    })
                };
                return (200, "application/json", resp.to_string().into_bytes());
            }
            if header.starts_with("POST /say ") {
                let req: Value = serde_json::from_slice(&body).unwrap_or_default();
                if let Some(inp) = req["text"].as_str().or_else(|| req["input"].as_str()) {
                    seen_tts_c.lock().unwrap().push(inp.to_string());
                }
                return (200, "audio/wav", encode_mono_wav_16bit(&[600; 4800], RATE));
            }
            (404, "text/plain", b"not found".to_vec())
        })
        .await;

        let cfg = config(&origin, &format!("{origin}/asr"), &format!("{origin}/say"));
        let prof = Profile {
            stt: Endpoint::new(&format!("{origin}/asr"), &origin, None, "unused", &|_| None).unwrap(),
            tts: Endpoint::new(&format!("{origin}/say"), &origin, None, "unused", &|_| None).unwrap(),
            voice: None,
            tts_model: None,
            model: "fixture".into(),
            language: "pt".into(),
            local: true,
            stream_tts: false,
            stream_pcm_rate: RATE,
        };

        let (brain_ev_tx_slot, brain_ev_tx_rx) = tokio::sync::oneshot::channel();
        let slot = Arc::new(tokio::sync::Mutex::new(Some(brain_ev_tx_slot)));
        let brain_starter: VoiceBrainStarter = Arc::new(move |_prompt, _hist, _sys| {
            let slot = Arc::clone(&slot);
            Box::pin(async move {
                let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                let (c_tx, _c_rx) = watch::channel(false);
                if let Some(s) = slot.lock().await.take() {
                    let _ = s.send(ev_tx);
                }
                Ok(("job-gv-1".to_string(), ev_rx, c_tx))
            })
        });

        let (tx, rx) = mpsc::unbounded_channel();
        let (out, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve_v2(
            cfg,
            None,
            prof,
            Some(brain_starter),
            Some(json!({ "instructions": "Raw chat SOUL that says use vc and markdown" })),
            rx,
            out,
        ));

        tokio::time::timeout(Duration::from_secs(5), async {
            let ready = events.recv().await.unwrap();
            assert_eq!(ready["type"], "studio.ready");
            assert_eq!(ready["channel"], "voice_call");
            assert_eq!(ready["sample_rate_hz"], RATE);

            tx.send(json!({"type": "studio.start", "allow_remote": true})).unwrap();
            assert_eq!(events.recv().await.unwrap()["type"], "studio.started");

            // Mute transition tap (G-V4)
            tx.send(json!({"type": "voice.mute_state", "muted": true, "ts_ms": 1234})).unwrap();
            let mute_tap = events.recv().await.unwrap();
            assert_eq!(mute_tap["type"], "voice.tap.mute_state");
            assert_eq!(mute_tap["muted"], true);

            // Utterance triggers Brain delegation + normalized ack (G-V1 + G-V3)
            tx.send(json!({"type": "voice.utterance", "utterance_id": "utt-gv-1", "epoch": 0, "text": "Verifica isso"})).unwrap();
            let brain_tx = brain_ev_tx_rx.await.unwrap();
            let mut saw_dispatch = false;
            let mut saw_admitted_metric = false;
            while !(saw_dispatch && saw_admitted_metric) {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "voice.tap.turn_metrics" && ev["brain_call_count"] == 1 {
                    assert!(ev["brain_admitted_ms"].is_u64());
                    saw_admitted_metric = true;
                }
                if ev["type"] == "voice.tap.tts_dispatch" {
                    let spoken = ev["spoken_text"].as_str().unwrap();
                    assert!(spoken.contains("Beleza você"), "shorthand must normalize: {spoken}");
                    assert!(!spoken.contains("https://"), "URL must be stripped: {spoken}");
                    assert_eq!(ev["sample_rate_hz"], RATE);
                    saw_dispatch = true;
                }
            }

            // Local barge-in while Brain is running -> emits voice.tap.barge_in with delegated_brain_survived=true (G-V2)!
            tx.send(json!({
                "type": "response.cancel",
                "reset_input": false,
                "cancel_brain": false,
                "barge_in": true,
                "barge_in_detected_ms": 1000,
                "local_audio_stopped_ms": 1004,
                "vad_trigger_source": "near_end"
            })).unwrap();
            let mut saw_barge_tap = false;
            while !saw_barge_tap {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "voice.tap.barge_in" {
                    assert_eq!(ev["delegated_brain_survived"], true);
                    assert_eq!(ev["vad_trigger_source"], "near_end");
                    saw_barge_tap = true;
                }
            }

            // Brain emits 1 tool + completes -> emits workspace_tool_count=1 and summary_count=1 with normalized prose!
            brain_tx.send(VoiceBrainEvent::ToolStarted { name: "read_file".into() }).unwrap();
            brain_tx.send(VoiceBrainEvent::ToolFinished { name: "read_file".into(), ok: true }).unwrap();
            brain_tx.send(VoiceBrainEvent::Finished {
                ok: true,
                cancelled: false,
                content: "Status clean.".into(),
                error: None,
            }).unwrap();

            let mut saw_summary_metric = false;
            let mut saw_summary_dispatch = false;
            let mut saw_complete = false;
            while !(saw_summary_metric && saw_summary_dispatch && saw_complete) {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "voice.tap.turn_metrics" && ev["summary_count"] == 1 {
                    assert_eq!(ev["workspace_tool_count"], 1);
                    assert_eq!(ev["delegated_brain_survived"], true, "summary must preserve delegated_brain_survived=true");
                    assert!(ev["mouth_ttfa_ms"].is_null(), "mouth_ttfa_ms must be measured at tts_dispatch, not pre-TTS");
                    saw_summary_metric = true;
                }
                if ev["type"] == "voice.tap.tts_dispatch" && saw_summary_metric {
                    assert!(
                        ev["mouth_ttfa_ms"].is_null(),
                        "delayed Brain summary MUST NOT emit a duplicate mouth_ttfa_ms after ack already emitted Turn 1 TTFA"
                    );
                    saw_summary_dispatch = true;
                }
                if ev["type"] == "voice.tap.tts_complete" && ev["tts_truncated"] == false && saw_summary_metric {
                    saw_complete = true;
                }
            }

            // Undelegated Turn 2 MUST reset per-turn counts to 0/0/0 (no leak from Turn 1),
            // and a non-barge-in mute cancel MUST NOT emit a bogus `voice.tap.barge_in`!
            tx.send(json!({"type": "response.cancel", "reset_input": true, "cancel_brain": false})).unwrap();
            let cleared_epoch = loop {
                let ev = events.recv().await.unwrap();
                assert_ne!(ev["type"], "voice.tap.barge_in", "non-barge-in cancel must not emit barge_in tap");
                if ev["type"] == "output_audio.cleared" {
                    break ev["epoch"].as_u64().unwrap();
                }
            };
            tx.send(json!({"type": "voice.utterance", "utterance_id": "utt-gv-2", "epoch": cleared_epoch, "text": "Tudo bem?"})).unwrap();
            let mut saw_turn2_clean = false;
            while !saw_turn2_clean {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "voice.tap.turn_metrics" && ev["job_id"].is_null() {
                    assert_eq!(ev["brain_call_count"], 0);
                    assert_eq!(ev["workspace_tool_count"], 0);
                    assert_eq!(ev["summary_count"], 0);
                    assert_eq!(ev["delegated_brain_survived"], false);
                    saw_turn2_clean = true;
                }
            }

            // Verify RAII TtsDispatchGuard emits tts_complete(tts_truncated=true) even on JoinHandle::abort()!
            let (abort_tx, mut abort_rx) = mpsc::unbounded_channel();
            let abort_handle = tokio::spawn(async move {
                let mut g = TtsDispatchGuard::emit_dispatch(&abort_tx, 9, 99, "Abort test", Some(42), true);
                g.record_samples(2400);
                std::future::pending::<()>().await;
                drop(g);
            });
            let d_ev = abort_rx.recv().await.unwrap();
            assert_eq!(d_ev["type"], "voice.tap.tts_dispatch");
            abort_handle.abort();
            let c_ev = abort_rx.recv().await.unwrap();
            assert_eq!(c_ev["type"], "voice.tap.tts_complete");
            assert_eq!(c_ev["tts_truncated"], true);
            assert_eq!(c_ev["samples"], 2400);

            let tts_inputs = seen_tts.lock().unwrap().clone();
            assert!(tts_inputs.iter().any(|s| s.contains("Pronto você, tudo certo também!")));
            assert!(tts_inputs.iter().all(|s| !s.contains(" vc") && !s.contains("**") && !s.contains("https://")));

            tx.send(json!({"type": "session.close"})).unwrap();
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn voice_v2_overlapping_turn2_isolates_turn1_brain_metrics_and_survival_flag() {
        let llm_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let llm_calls_c = Arc::clone(&llm_calls);
        let origin = super::super::tests::spawn_mock_http_server(move |header, _body| {
            if header.starts_with("POST /v1/chat/completions") {
                let n = llm_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let resp = if n == 0 {
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_ov_1",
                                    "type": "function",
                                    "function": {
                                        "name": "delegate",
                                        "arguments": "{\"prompt\":\"check repo\",\"ack\":\"Verificando.\"}"
                                    }
                                }]
                            }
                        }]
                    })
                } else {
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_ov_2",
                                    "type": "function",
                                    "function": {
                                        "name": "speak",
                                        "arguments": "{\"text\":\"Tudo bem por aqui.\"}"
                                    }
                                }]
                            }
                        }]
                    })
                };
                return (200, "application/json", resp.to_string().into_bytes());
            }
            if header.starts_with("POST /say ") {
                return (200, "audio/wav", encode_mono_wav_16bit(&[0i16; 480], RATE));
            }
            (404, "text/plain", b"not found".to_vec())
        })
        .await;

        let cfg = config(&origin, &format!("{origin}/asr"), &format!("{origin}/say"));
        let prof = Profile {
            stt: Endpoint::new(&format!("{origin}/asr"), &origin, None, "unused", &|_| None).unwrap(),
            tts: Endpoint::new(&format!("{origin}/say"), &origin, None, "unused", &|_| None).unwrap(),
            voice: None,
            tts_model: None,
            model: "fixture".into(),
            language: "pt".into(),
            local: true,
            stream_tts: false,
            stream_pcm_rate: RATE,
        };

        let (brain_ev_tx_slot, brain_ev_tx_rx) = tokio::sync::oneshot::channel();
        let slot = Arc::new(tokio::sync::Mutex::new(Some(brain_ev_tx_slot)));
        let brain_starter: VoiceBrainStarter = Arc::new(move |_prompt, _hist, _sys| {
            let slot = Arc::clone(&slot);
            Box::pin(async move {
                let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                let (c_tx, _c_rx) = watch::channel(false);
                if let Some(s) = slot.lock().await.take() {
                    let _ = s.send(ev_tx);
                }
                Ok(("job-ov-1".to_string(), ev_rx, c_tx))
            })
        });

        let (tx, rx) = mpsc::unbounded_channel();
        let (out, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve_v2(cfg, None, prof, Some(brain_starter), None, rx, out));

        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(events.recv().await.unwrap()["type"], "studio.ready");
            tx.send(json!({"type": "studio.start"})).unwrap();
            assert_eq!(events.recv().await.unwrap()["type"], "studio.started");

            // Turn 1 delegates job-ov-1 + barge-in while job-ov-1 is still running.
            tx.send(json!({"type": "voice.utterance", "utterance_id": "ov-1", "epoch": 0, "text": "Verifica"})).unwrap();
            let brain_tx = brain_ev_tx_rx.await.unwrap();
            let mut ep_after_turn1 = 0u64;
            loop {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "output_audio.cleared" {
                    ep_after_turn1 = ev["epoch"].as_u64().unwrap();
                }
                if ev["type"] == "voice.tap.turn_metrics" && ev["job_id"] == "job-ov-1" {
                    assert_eq!(
                        ev["delegated_brain_survived"],
                        false,
                        "delegated_brain_survived MUST be false at admission before barge-in"
                    );
                    break;
                }
            }
            tx.send(json!({"type": "response.cancel", "barge_in": true, "cancel_brain": false})).unwrap();
            let ep_after_barge = loop {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "output_audio.cleared" {
                    break ev["epoch"].as_u64().unwrap();
                }
            };
            assert!(ep_after_barge > ep_after_turn1);

            // Turn 2 arrives BEFORE job-ov-1 finishes -> unrelated reply must have job_id=null & delegated_brain_survived=false!
            tx.send(json!({"type": "voice.utterance", "utterance_id": "ov-2", "epoch": ep_after_barge, "text": "Oi"})).unwrap();
            loop {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "voice.tap.turn_metrics" && ev["job_id"].is_null() {
                    assert_eq!(ev["brain_call_count"], 0);
                    assert_eq!(ev["workspace_tool_count"], 0);
                    assert_eq!(ev["delegated_brain_survived"], false, "Turn 2 reply must NOT inherit Turn 1 Brain survival");
                    break;
                }
            }

            // Now Turn 1's still-running Brain emits a tool -> MUST carry Turn 1's job-scoped counters (1/1), NOT Turn 2's 0/0!
            brain_tx.send(VoiceBrainEvent::ToolStarted { name: "grep".into() }).unwrap();
            loop {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "voice.tap.turn_metrics" && ev["job_id"] == "job-ov-1" {
                    assert_eq!(ev["brain_call_count"], 1);
                    assert_eq!(ev["workspace_tool_count"], 1);
                    assert_eq!(ev["delegated_brain_survived"], true);
                    break;
                }
            }

            tx.send(json!({"type": "session.close"})).unwrap();
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn voice_v2_failed_ack_preserves_summary_ttfa_and_resync_aborts_stale_asr() {
        let llm_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let llm_calls_c = Arc::clone(&llm_calls);
        let tts_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tts_calls_c = Arc::clone(&tts_calls);
        let asr_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let asr_calls_c = Arc::clone(&asr_calls);

        let origin = super::super::tests::spawn_mock_http_server(move |header, _body| {
            if header.starts_with("POST /v1/chat/completions") {
                let n = llm_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let resp = if n == 0 {
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_r4_1",
                                    "type": "function",
                                    "function": {
                                        "name": "delegate",
                                        "arguments": "{\"prompt\":\"check\",\"ack\":\"Verificando.\"}"
                                    }
                                }]
                            }
                        }]
                    })
                } else {
                    json!({
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_r4_2",
                                    "type": "function",
                                    "function": {
                                        "name": "speak",
                                        "arguments": "{\"text\":\"Tudo pronto agora.\"}"
                                    }
                                }]
                            }
                        }]
                    })
                };
                return (200, "application/json", resp.to_string().into_bytes());
            }
            if header.starts_with("POST /say ") {
                let n = tts_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    // First synthesis (ack) fails with HTTP 500 -> MUST NOT consume caller-turn TTFA!
                    return (500, "text/plain", b"tts backend error".to_vec());
                }
                return (200, "audio/wav", encode_mono_wav_16bit(&[700; 480], RATE));
            }
            if header.starts_with("POST /asr ") {
                let n = asr_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    // Slow pre-resync ASR that would normally return after resync!
                    std::thread::sleep(Duration::from_millis(250));
                    return (200, "application/json", br#"{"text":"STALE_PRE_RESYNC"}"#.to_vec());
                }
                return (200, "application/json", br#"{"text":"FRESH_POST_RESYNC"}"#.to_vec());
            }
            (404, "text/plain", b"not found".to_vec())
        })
        .await;

        let cfg = config(&origin, &format!("{origin}/asr"), &format!("{origin}/say"));
        let prof = Profile {
            stt: Endpoint::new(&format!("{origin}/asr"), &origin, None, "unused", &|_| None).unwrap(),
            tts: Endpoint::new(&format!("{origin}/say"), &origin, None, "unused", &|_| None).unwrap(),
            voice: None,
            tts_model: None,
            model: "fixture".into(),
            language: "pt".into(),
            local: true,
            stream_tts: false,
            stream_pcm_rate: RATE,
        };

        let (brain_ev_tx_slot, brain_ev_tx_rx) = tokio::sync::oneshot::channel();
        let slot = Arc::new(tokio::sync::Mutex::new(Some(brain_ev_tx_slot)));
        let brain_starter: VoiceBrainStarter = Arc::new(move |_prompt, _hist, _sys| {
            let slot = Arc::clone(&slot);
            Box::pin(async move {
                let (ev_tx, ev_rx) = mpsc::unbounded_channel();
                let (c_tx, _c_rx) = watch::channel(false);
                if let Some(s) = slot.lock().await.take() {
                    let _ = s.send(ev_tx);
                }
                Ok(("job-r4-1".to_string(), ev_rx, c_tx))
            })
        });

        let (tx, rx) = mpsc::unbounded_channel();
        let (out, mut events) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve_v2(cfg, None, prof, Some(brain_starter), None, rx, out));

        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(events.recv().await.unwrap()["type"], "studio.ready");
            tx.send(json!({"type": "studio.start"})).unwrap();
            assert_eq!(events.recv().await.unwrap()["type"], "studio.started");

            // 1. Trigger a pre-resync utterance through capture (loud voiced hops + trailing silence),
            //    immediately send `input_audio.resync` while slow ASR is in flight, and confirm
            //    STALE_PRE_RESYNC is NEVER emitted!
            let loud_pcm = B64.encode(le_from_samples(&vec![4000i16; HOP]));
            let quiet_pcm = B64.encode(le_from_samples(&vec![0i16; HOP]));
            let mut off = 0u64;
            for _ in 0..16 {
                tx.send(json!({"type": "input_audio.append", "audio": loud_pcm, "offset": off, "suppressed": false, "overlap": false})).unwrap();
                off += HOP as u64;
            }
            for _ in 0..80 {
                tx.send(json!({"type": "input_audio.append", "audio": quiet_pcm, "offset": off, "suppressed": false, "overlap": false})).unwrap();
                off += HOP as u64;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            tx.send(json!({"type": "input_audio.resync"})).unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            while let Ok(ev) = events.try_recv() {
                assert_ne!(
                    ev["text"].as_str(),
                    Some("STALE_PRE_RESYNC"),
                    "pre-resync ASR result must be aborted/dropped on input_audio.resync"
                );
            }

            // 2. Caller turn whose ack TTS fails HTTP 500 -> Brain summary MUST still claim & emit
            //    numeric `mouth_ttfa_ms` on first PCM dispatch!
            tx.send(json!({"type": "voice.utterance", "utterance_id": "r4-ttfa-1", "epoch": 0, "text": "Verifica"})).unwrap();
            let brain_tx = brain_ev_tx_rx.await.unwrap();
            loop {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "error" && ev["code"] == "tts_failed" {
                    break;
                }
            }
            brain_tx.send(VoiceBrainEvent::Finished {
                ok: true,
                cancelled: false,
                content: "Concluído.".into(),
                error: None,
            }).unwrap();

            loop {
                let ev = events.recv().await.unwrap();
                if ev["type"] == "voice.tap.tts_dispatch" {
                    assert!(
                        ev["mouth_ttfa_ms"].is_u64(),
                        "summary after failed ack MUST emit numeric mouth_ttfa_ms, got {ev}"
                    );
                    break;
                }
            }

            tx.send(json!({"type": "session.close"})).unwrap();
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn r5_epoch_out_prevents_stale_audio_after_clear_and_preserves_ttfa_on_cancelled_wav_prep() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let eout = EpochOut::new(tx);
        let mut epoch = 0u64;
        let claim: TtfaClaim = Some((Instant::now(), Arc::new(AtomicBool::new(false))));
        let (cancel_tx, cancel_rx) = watch::channel(true); // already cancelled before first frame!

        // Cancelled WAV prep MUST NOT consume TTFA claim or emit any frame!
        let fake_pcm = vec![1u8; FRAME_BYTES * 2];
        let ok = emit_pcm_buffer(&fake_pcm, epoch, 1, "Oi", &claim, true, &eout, &cancel_rx);
        assert!(!ok);
        assert!(
            !claim.as_ref().unwrap().1.load(Ordering::SeqCst),
            "cancelled WAV prep before first PCM delivery must NOT consume TTFA claim"
        );
        assert!(rx.try_recv().is_err(), "cancelled WAV prep must emit 0 events");

        // Now advance epoch & clear -> stale epoch=0 writes MUST be dropped atomically!
        let _ = cancel_tx.send(false);
        eout.advance_and_clear(&mut epoch, 1);
        assert_eq!(epoch, 1);
        assert!(
            eout.begin_first_pcm_frame(0, 1, "stale", false, &claim, true, &fake_pcm[..FRAME_BYTES])
                .is_none(),
            "stale epoch=0 MUST NOT emit frames after output_audio.cleared(epoch=1)"
        );
        assert!(!eout.send_if_epoch(0, json!({"type": "output_audio.delta", "epoch": 0})));
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev["type"], "output_audio.cleared");
        assert!(rx.try_recv().is_err(), "ZERO stale audio frames allowed after output_audio.cleared");

        // Current epoch=1 commits TTFA claim strictly alongside first PCM frame delivery!
        let ok2 = emit_pcm_buffer(&fake_pcm, epoch, 2, "Oi", &claim, true, &eout, &cancel_rx);
        assert!(ok2);
        assert!(claim.as_ref().unwrap().1.load(Ordering::SeqCst));
        let mut saw_dispatch = false;
        let mut saw_delta = false;
        while let Ok(ev) = rx.try_recv() {
            if ev["type"] == "voice.tap.tts_dispatch" {
                assert!(ev["mouth_ttfa_ms"].is_u64());
                saw_dispatch = true;
            }
            if ev["type"] == "output_audio.delta" {
                assert_eq!(ev["epoch"], 1);
                saw_delta = true;
            }
        }
        assert!(saw_dispatch && saw_delta);
    }

    #[tokio::test]
    async fn r8_incomplete_clause_hold_delegate_fallback_ack_and_studio_speak_normalize_first() {
        use std::sync::Mutex as StdMutex;

        // 1. Direct unit check on `is_incomplete_spoken_clause` (multi-pause family enumeration).
        assert!(crate::live_voice::is_incomplete_spoken_clause("Eu tenho."));
        assert!(crate::live_voice::is_incomplete_spoken_clause("Minha esposa tem."));
        assert!(crate::live_voice::is_incomplete_spoken_clause("43 anos e"));
        assert!(crate::live_voice::is_incomplete_spoken_clause("Quero cotar para..."));
        assert!(!crate::live_voice::is_incomplete_spoken_clause("Oi!"));
        assert!(!crate::live_voice::is_incomplete_spoken_clause("Quanto custa o plano?"));
        assert!(!crate::live_voice::is_incomplete_spoken_clause(
            "Eu tenho 43 anos, minha esposa tem 35 e dois filhos de 5 e 8 anos em Fortaleza."
        ));

        // 2. End-to-end run_v2 test:
        //    (a) Incomplete clause fragments ("Eu tenho." -> "43 anos e") are held silently (0 TTS, 0 Mouth calls!)
        //        and combined into the complete final utterance!
        //    (b) Mouth returning Delegate { ack: None } still speaks fallback ack (non-zero PCM audio!)
        //    (c) `studio.speak` with markdown ("**Oi**, tudo bem?") normalizes BEFORE filter & speaks!
        let seen_user_prompts = Arc::new(StdMutex::new(Vec::<String>::new()));
        let seen_prompts_srv = Arc::clone(&seen_user_prompts);
        let tts_texts = Arc::new(StdMutex::new(Vec::<String>::new()));
        let tts_texts_srv = Arc::clone(&tts_texts);

        let origin = super::super::tests::spawn_mock_http_server(move |header, raw_body| {
            let body: Value = serde_json::from_slice(&raw_body).unwrap_or(Value::Null);
            if header.starts_with("POST /v1/chat/completions") {
                let user_msg = body["messages"]
                    .as_array()
                    .and_then(|arr| {
                        arr.iter()
                            .rev()
                            .find(|m| m["role"].as_str() == Some("user"))
                            .and_then(|m| m["content"].as_str())
                    })
                    .unwrap_or("")
                    .to_string();
                seen_prompts_srv.lock().unwrap().push(user_msg);
                // Return Delegate with `ack` OMITTED to prove fallback ack synthesis!
                let reply = json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "tc-del-r8",
                                "type": "function",
                                "function": {
                                    "name": "delegate",
                                    "arguments": "{\"prompt\":\"Cotar plano para 4 pessoas\"}"
                                }
                            }]
                        }
                    }]
                });
                return (200, "application/json", serde_json::to_vec(&reply).unwrap());
            }
            if header.starts_with("POST /say ") {
                let txt = body["input"]
                    .as_str()
                    .or_else(|| body["text"].as_str())
                    .unwrap_or("")
                    .to_string();
                tts_texts_srv.lock().unwrap().push(txt);
                return (200, "audio/wav", encode_mono_wav_16bit(&[900; 480], RATE));
            }
            (200, "application/json", b"{}".to_vec())
        })
        .await;

        let cfg = config(&origin, &format!("{origin}/asr"), &format!("{origin}/say"));
        let prof = Profile {
            stt: Endpoint::new(&format!("{origin}/asr"), &origin, None, "unused", &|_| None).unwrap(),
            tts: Endpoint::new(&format!("{origin}/say"), &origin, None, "unused", &|_| None).unwrap(),
            model: "fixture".into(),
            language: "pt".into(),
            local: true,
            tts_model: None,
            voice: None,
            stream_tts: false,
            stream_pcm_rate: RATE,
        };
        let brain_starter: VoiceBrainStarter = Arc::new(|_prompt, _hist, _inst| {
            Box::pin(async move {
                let (_tx, rx) = mpsc::unbounded_channel();
                let (c_tx, _c_rx) = watch::channel(false);
                Ok(("job-r8-1".to_string(), rx, c_tx))
            })
        });

        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve_v2(
            cfg,
            None,
            prof,
            Some(brain_starter),
            None,
            in_rx,
            out_tx,
        ));

        assert_eq!(out_rx.recv().await.unwrap()["type"], "studio.ready");
        in_tx.send(json!({"type": "studio.start"})).unwrap();
        assert_eq!(out_rx.recv().await.unwrap()["type"], "studio.started");

        // Fragment 1: "Eu tenho." -> MUST advance turn_seq + cancel Mouth + emit cleared + silence!
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "f1", "epoch": 0, "text": "Eu tenho."}))
            .unwrap();
        let mut ep_after_f1 = 0u64;
        let mut saw_hold1 = false;
        for _ in 0..4 {
            let ev = out_rx.recv().await.unwrap();
            if let Some(ep) = ev["epoch"].as_u64() {
                ep_after_f1 = ep;
            }
            if ev["type"] == "voice.mouth.silence" && ev["reason"] == "incomplete_clause_hold" {
                saw_hold1 = true;
                break;
            }
        }
        assert!(saw_hold1, "Fragment 1 must trigger incomplete_clause_hold");

        // Fragment 2: "43 anos e" -> STILL incomplete, held silently!
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "f2", "epoch": ep_after_f1, "text": "43 anos e"}))
            .unwrap();
        let mut ep_after_f2 = ep_after_f1;
        let mut saw_hold2 = false;
        for _ in 0..4 {
            let ev = out_rx.recv().await.unwrap();
            if let Some(ep) = ev["epoch"].as_u64() {
                ep_after_f2 = ep;
            }
            if ev["type"] == "voice.mouth.silence" && ev["reason"] == "incomplete_clause_hold" {
                saw_hold2 = true;
                break;
            }
        }
        assert!(saw_hold2, "Fragment 2 must trigger incomplete_clause_hold");
        assert!(seen_user_prompts.lock().unwrap().is_empty(), "incomplete fragments must not invoke Mouth");

        // Fragment 3: finishes the 4-person family list -> combines all 3 fragments & speaks fallback ack!
        in_tx
            .send(json!({
                "type": "voice.utterance",
                "utterance_id": "f3",
                "epoch": ep_after_f2,
                "text": "minha esposa tem 35 e dois filhos de 5 e 8 anos em Fortaleza."
            }))
            .unwrap();
        let mut saw_ack = false;
        let mut saw_audio = false;
        let mut cur_epoch = ep_after_f2;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && (!saw_ack || !saw_audio) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(500), out_rx.recv()).await {
                if let Some(ep) = ev["epoch"].as_u64() {
                    cur_epoch = ep;
                }
                if ev["type"] == "voice.mouth.ack" {
                    assert!(!ev["text"].as_str().unwrap_or("").trim().is_empty());
                    saw_ack = true;
                }
                if ev["type"] == "output_audio.delta" {
                    saw_audio = true;
                }
            }
        }
        assert!(saw_ack && saw_audio, "Delegate with ack:None must synthesize fallback ack PCM");
        let prompts = seen_user_prompts.lock().unwrap().clone();
        assert_eq!(prompts.len(), 1);
        assert!(
            prompts[0].contains("Eu tenho.") && prompts[0].contains("43 anos e") && prompts[0].contains("Fortaleza"),
            "Mouth must receive full combined multi-pause utterance, got: {:?}",
            prompts
        );

        // `studio.speak` with inline markdown ("**Oi**, tudo bem?") MUST normalize BEFORE filter & speak!
        in_tx
            .send(json!({"type": "studio.speak", "epoch": cur_epoch, "text": "**Oi**, tudo bem?"}))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            tts_texts
                .lock()
                .unwrap()
                .iter()
                .any(|t| t.contains("Oi") && !t.contains("**")),
            "studio.speak must normalize markdown before filtering: {:?}",
            tts_texts.lock().unwrap()
        );

        in_tx.send(json!({"type": "session.close"})).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn r9_clause_classifier_bounded_flush_timer_brain_isolation_and_cancel_resync_cleanup() {
        use super::super::is_incomplete_spoken_clause;

        // 1. Classifier precision: complete PT-BR/EN confirmations, negations & commands MUST NEVER
        //    be held; genuine mid-sentence pauses (incl. accent-free PT-BR) MUST be held!
        for complete in [
            "Sim, quero.",
            "Não tenho.",
            "Nao tenho.",
            "Eu não tenho.",
            "Eu nao tenho.",
            "I do.",
            "Yes, I do.",
            "Please cancel that.",
            "I don't have.",
            "Ok.",
            "Pode seguir.",
            "Qual o valor?",
        ] {
            assert!(
                !is_incomplete_spoken_clause(complete),
                "complete utterance `{complete}` must NOT be held"
            );
        }
        for incomplete in [
            "Eu tenho.",
            "Minha esposa tem.",
            "43 anos e",
            "Quero cotar para",
            "O plano do",
            "Entao,",
            "Eu quero...",
        ] {
            assert!(
                is_incomplete_spoken_clause(incomplete),
                "incomplete utterance `{incomplete}` MUST be held"
            );
        }
        // Prompt contract must NOT reference nonexistent `silence` tool.
        assert!(!super::super::VOICE_CALL_CHANNEL_REGISTER.contains("`silence` tool"));

        // 2. Live serve_v2 test with fast 90ms bounded flush timer:
        //    (a) Held incomplete clause flushes automatically when caller stays silent (never hangs!).
        //    (b) Overlapping Brain completion during hold emits `brain.done` WITHOUT interrupting hold!
        //    (c) `response.cancel`, `input_audio.resync`, and `input_audio.append` offset jump ALL
        //        wipe `pending_clause_buffer` so subsequent turns NEVER concatenate stale fragments!
        let seen_user_prompts: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen_user_prompts);
        let brain_ev_holder: Arc<std::sync::Mutex<Option<mpsc::UnboundedSender<VoiceBrainEvent>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let brain_ev_c = Arc::clone(&brain_ev_holder);
        let mouth_mode = Arc::new(std::sync::Mutex::new(String::from("speak")));
        let mouth_mode_c = Arc::clone(&mouth_mode);

        let origin = super::super::tests::spawn_mock_http_server(move |header, raw_body| {
            if header.starts_with("POST /say ") {
                return (200, "audio/wav", encode_mono_wav_16bit(&[120i16; 400], RATE));
            }
            let req_json: Value = serde_json::from_slice(&raw_body).unwrap_or(Value::Null);
            if let Some(last_u) = req_json["messages"]
                .as_array()
                .and_then(|arr| arr.iter().rev().find(|m| m["role"] == "user"))
                .and_then(|m| m["content"].as_str())
            {
                seen_c.lock().unwrap().push(last_u.to_string());
            }
            let mode = mouth_mode_c.lock().unwrap().clone();
            if mode == "delegate_unspeakable" {
                // Unspeakable raw JSON ack -> normalize/fallback must synthesize clean spoken ack!
                let payload = json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "call_r9_1",
                                "type": "function",
                                "function": {
                                    "name": "delegate",
                                    "arguments": "{\"prompt\":\"check plan\",\"ack\":\"{\\\"raw\\\":1}\"}"
                                }
                            }]
                        }
                    }]
                });
                (200, "application/json", payload.to_string().into_bytes())
            } else {
                let payload = json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "Entendido, vou te ajudar."
                        }
                    }]
                });
                (200, "application/json", payload.to_string().into_bytes())
            }
        })
        .await;

        let cfg = config(&origin, &format!("{origin}/asr"), &format!("{origin}/say"));
        let prof = Profile {
            stt: Endpoint::new(&format!("{origin}/asr"), &origin, None, "unused", &|_| None).unwrap(),
            tts: Endpoint::new(&format!("{origin}/say"), &origin, None, "unused", &|_| None).unwrap(),
            model: "fixture".into(),
            language: "pt".into(),
            local: true,
            tts_model: None,
            voice: None,
            stream_tts: false,
            stream_pcm_rate: RATE,
        };
        let brain_starter: VoiceBrainStarter = Arc::new(move |_prompt, _hist, _inst| {
            let holder = Arc::clone(&brain_ev_c);
            Box::pin(async move {
                let (tx, rx) = mpsc::unbounded_channel();
                *holder.lock().unwrap() = Some(tx);
                let (c_tx, _c_rx) = watch::channel(false);
                Ok(("job-r9-1".to_string(), rx, c_tx))
            })
        });

        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve_v2_with_clause_hold_flush(
            cfg,
            None,
            prof,
            Some(brain_starter),
            None,
            in_rx,
            out_tx,
            Duration::from_millis(90),
        ));

        assert_eq!(out_rx.recv().await.unwrap()["type"], "studio.ready");
        in_tx.send(json!({"type": "studio.start"})).unwrap();
        assert_eq!(out_rx.recv().await.unwrap()["type"], "studio.started");

        // (a) Bounded flush timer: send lone "Eu tenho." -> holds immediately, then flushes at ~90ms!
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "t-flush-1", "epoch": 0, "text": "Eu tenho."}))
            .unwrap();
        let mut cur_epoch = 0u64;
        let mut saw_hold = false;
        let mut saw_flushed_speech = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && (!saw_hold || !saw_flushed_speech) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(250), out_rx.recv()).await {
                if let Some(ep) = ev["epoch"].as_u64() {
                    cur_epoch = ep;
                }
                if ev["type"] == "voice.mouth.silence" && ev["reason"] == "incomplete_clause_hold" {
                    saw_hold = true;
                }
                if ev["type"] == "voice.mouth.reply" {
                    saw_flushed_speech = true;
                }
            }
        }
        assert!(saw_hold, "lone incomplete clause must emit hold");
        assert!(saw_flushed_speech, "bounded flush timer MUST auto-flush held clause into Mouth");
        assert_eq!(seen_user_prompts.lock().unwrap().as_slice(), &["Eu tenho."]);

        // (b) Overlapping Brain completion during incomplete-clause hold + unspeakable Delegate ack:
        //     Start Brain on Turn 2, then hold Turn 3 ("Quero cotar para"), finish Brain during hold
        //     -> `brain.done` arrives, ZERO summary TTS talks over the silent hold!
        *mouth_mode.lock().unwrap() = "delegate_unspeakable".into();
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "t-brain-1", "epoch": cur_epoch, "text": "Verifica meu plano."}))
            .unwrap();
        let mut saw_brain_ack = false;
        let dl2 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl2 && !saw_brain_ack {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(250), out_rx.recv()).await {
                if let Some(ep) = ev["epoch"].as_u64() {
                    cur_epoch = ep;
                }
                if ev["type"] == "voice.mouth.ack" {
                    let ack_txt = ev["text"].as_str().unwrap_or("");
                    assert_eq!(
                        ack_txt,
                        "Um instante, estou verificando isso agora.",
                        "PT-BR caller with English delegation prompt & unspeakable JSON ack MUST emit exact PT-BR fallback"
                    );
                    saw_brain_ack = true;
                }
            }
        }
        assert!(saw_brain_ack, "delegate with unspeakable ack must emit clean spoken fallback ack");

        *mouth_mode.lock().unwrap() = "speak".into();
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "t-hold-brain", "epoch": cur_epoch, "text": "Quero cotar para"}))
            .unwrap();
        // Wait for hold event, then immediately finish old Brain job while still inside hold!
        let mut hold_ok = false;
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), out_rx.recv()).await {
            if let Some(ep) = ev["epoch"].as_u64() {
                cur_epoch = ep;
            }
            if ev["type"] == "voice.mouth.silence" && ev["reason"] == "incomplete_clause_hold" {
                hold_ok = true;
                break;
            }
        }
        assert!(hold_ok);
        if let Some(btx) = brain_ev_holder.lock().unwrap().take() {
            let _ = btx.send(VoiceBrainEvent::Finished {
                ok: true,
                cancelled: false,
                content: "Old brain result that must NOT talk over silent hold.".into(),
                error: None,
            });
        }
        // Cancel hold immediately via `response.cancel` so `pending_clause_buffer` is wiped before flush!
        in_tx
            .send(json!({"type": "response.cancel", "barge_in": false}))
            .unwrap();
        let mut saw_brain_done = false;
        let mut saw_brain_summary_prompt = false;
        let dl3 = Instant::now() + Duration::from_millis(220);
        while Instant::now() < dl3 {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await {
                if let Some(ep) = ev["epoch"].as_u64() {
                    cur_epoch = ep;
                }
                if ev["type"] == "brain.done" {
                    saw_brain_done = true;
                }
            }
        }
        if seen_user_prompts
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("Old brain result"))
        {
            saw_brain_summary_prompt = true;
        }
        assert!(saw_brain_done, "brain.done must still be forwarded to chat");
        assert!(
            !saw_brain_summary_prompt,
            "old Brain completion must NEVER interrupt a newer incomplete-clause hold"
        );

        // (c) `input_audio.resync` and offset jump MUST wipe `pending_clause_buffer` so the next
        //     complete turn NEVER concatenates the pre-resync fragment!
        seen_user_prompts.lock().unwrap().clear();
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "t-stale-1", "epoch": cur_epoch, "text": "Eu tenho."}))
            .unwrap();
        let mut saw_hold1 = false;
        let dl_h1 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl_h1 {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(100), out_rx.recv()).await {
                if let Some(ep) = ev["epoch"].as_u64() {
                    cur_epoch = ep;
                }
                if ev["type"] == "voice.mouth.silence" && ev["reason"] == "incomplete_clause_hold" {
                    saw_hold1 = true;
                    break;
                }
            }
        }
        assert!(saw_hold1, "t-stale-1 must confirm incomplete_clause_hold before resync");
        in_tx.send(json!({"type": "input_audio.resync"})).unwrap();
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "t-fresh-1", "epoch": cur_epoch, "text": "Sim, quero."}))
            .unwrap();
        let dl4 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl4 && seen_user_prompts.lock().unwrap().is_empty() {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(100), out_rx.recv()).await
                && let Some(ep) = ev["epoch"].as_u64()
            {
                cur_epoch = ep;
            }
        }
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await {
            if let Some(ep) = ev["epoch"].as_u64() {
                cur_epoch = ep;
            }
        }
        assert_eq!(
            seen_user_prompts.lock().unwrap().as_slice(),
            &["Sim, quero."],
            "input_audio.resync must wipe pending_clause_buffer and Sim, quero. must dispatch immediately"
        );

        // Also test offset jump in `input_audio.append` clears `pending_clause_buffer`!
        seen_user_prompts.lock().unwrap().clear();
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "t-stale-2", "epoch": cur_epoch, "text": "43 anos e"}))
            .unwrap();
        let mut saw_hold2 = false;
        let dl_h2 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl_h2 {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(100), out_rx.recv()).await {
                if let Some(ep) = ev["epoch"].as_u64() {
                    cur_epoch = ep;
                }
                if ev["type"] == "voice.mouth.silence" && ev["reason"] == "incomplete_clause_hold" {
                    saw_hold2 = true;
                    break;
                }
            }
        }
        assert!(saw_hold2, "t-stale-2 must confirm incomplete_clause_hold before offset jump");
        let silent_hop = B64.encode(vec![0u8; HOP * 2]);
        in_tx
            .send(json!({"type": "input_audio.append", "offset": 99999u64, "audio": silent_hop}))
            .unwrap();
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "t-fresh-2", "epoch": cur_epoch, "text": "Nao tenho."}))
            .unwrap();
        let dl5 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl5 && seen_user_prompts.lock().unwrap().is_empty() {
            let _ = tokio::time::timeout(Duration::from_millis(100), out_rx.recv()).await;
        }
        assert_eq!(
            seen_user_prompts.lock().unwrap().as_slice(),
            &["Nao tenho."],
            "offset jump must wipe pending_clause_buffer and Nao tenho. must dispatch immediately"
        );

        // (d) R10: Accent-free PT-BR vs English fallback_delegate_ack + `studio.stop` during active
        //     delegation STILL emits `brain.done` to chat WITHOUT launching summary TTS!
        assert_eq!(
            super::super::fallback_delegate_ack("Quero cotar plano de saude por favor"),
            "Um instante, estou verificando isso agora."
        );
        assert_eq!(
            super::super::fallback_delegate_ack("check my billing status"),
            "One moment while I check that for you."
        );

        // Drain any remaining events from t-fresh-2 before starting delegation.
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await {
            if let Some(ep) = ev["epoch"].as_u64() {
                cur_epoch = ep;
            }
        }
        seen_user_prompts.lock().unwrap().clear();
        *mouth_mode.lock().unwrap() = "delegate_unspeakable".into();
        in_tx
            .send(json!({"type": "voice.utterance", "utterance_id": "t-stop-del", "epoch": cur_epoch, "text": "Verifica o plano por favor."}))
            .unwrap();
        let mut ack_stop_seen = false;
        let dl6 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl6 && !ack_stop_seen {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(100), out_rx.recv()).await {
                if ev["type"] == "voice.mouth.ack" {
                    ack_stop_seen = true;
                }
            }
        }
        assert!(ack_stop_seen);
        // Stop studio while Brain is active, then finish Brain -> brain.done MUST arrive, ZERO
        // summary Mouth LLM prompt or TTS may launch while disabled!
        in_tx.send(json!({"type": "studio.stop"})).unwrap();
        let mut saw_stopped = false;
        let dl7 = Instant::now() + Duration::from_secs(1);
        while Instant::now() < dl7 && !saw_stopped {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(100), out_rx.recv()).await {
                if ev["type"] == "studio.stopped" {
                    saw_stopped = true;
                }
            }
        }
        assert!(saw_stopped, "studio.stop must emit studio.stopped");
        seen_user_prompts.lock().unwrap().clear();
        if let Some(btx) = brain_ev_holder.lock().unwrap().take() {
            let _ = btx.send(VoiceBrainEvent::Finished {
                ok: true,
                cancelled: false,
                content: "Post-stop brain result that must NOT launch summary TTS.".into(),
                error: None,
            });
        }
        let mut saw_post_stop_brain_done = false;
        let mut saw_post_stop_audio = false;
        let dl8 = Instant::now() + Duration::from_millis(250);
        while Instant::now() < dl8 {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await {
                if ev["type"] == "brain.done" {
                    saw_post_stop_brain_done = true;
                }
                if ev["type"] == "output_audio.delta" || ev["type"] == "voice.mouth.reply" {
                    saw_post_stop_audio = true;
                }
            }
        }
        assert!(saw_post_stop_brain_done, "brain.done must still emit to chat after studio.stop");
        assert!(!saw_post_stop_audio, "studio.stop MUST NOT launch summary TTS when Brain finishes");
        assert!(
            !seen_user_prompts
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.contains("Post-stop brain result")),
            "studio.stop MUST NOT invoke Mouth summary LLM when disabled"
        );

        in_tx.send(json!({"type": "session.close"})).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
