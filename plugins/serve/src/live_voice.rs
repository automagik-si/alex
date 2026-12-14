//! Native Rust FramelessBidi `/v1/live` realtime voice engine (`0 B` Core bloat).
//!
//! Serves both:
//! - Direct WebSocket upgrades on `ws://<host>:<port>/v1/live`
//! - In-process channels inside `codex_rpc.rs` (`thread/realtime/*`) when `ALEX_LIVE_VOICE_URL` is unset
//!
//! Design invariants:
//! 1. **Conscious speech (never a screen-reader):** Speaking is an explicit decision via the
//!    `speak` tool (or filtered conversational prose on explicit `speakable` / voice turns).
//!    `commentary` updates silent session awareness only and NEVER triggers unsolicited TTS.
//!    Structured code/JSON/markdown blocks are never read aloud.
//! 2. **Delegation loop:** Complex/structured tasks emit `delegation.created` so the host
//!    coding/agent turn runs quietly on screen, then returns a concise takeaway via
//!    `delegation.context.append` (`channel: "speakable"`).
//! 3. **Lab Job 56 Drama 3 wire contract:** Always sends lossless 44.1 kHz `.wav` + verbatim `.txt`
//!    references INLINE (`references: [{ data, media_type: "audio/wav", text }]`, NO `data:` prefix,
//!    NEVER `/v1/audio/voices`), with golden verified sampling (`temperature: 1.0`, `top_p: 0.9`,
//!    `top_k: 30`, `stream: false`, `response_format: "wav"`), resampled cleanly to mono PCM16 via
//!    `alex_voice::wav::parse` + `alex_voice::resample::Resampler`.
//! 4. **Optional OpenAI-compatible STT (`ALEX_LIVE_STT_URL`):** Uses `alex_voice::vad::Vad` for
//!    true barge-in cancellation + speech endpointing, wrapping utterances in RIFF/WAV for
//!    `POST /v1/audio/transcriptions` when configured.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alex_agentd::alex_llm::{ensure_rustls_provider, resolve_api_key_with_source};
use alex_voice::gate::GateAction;
use alex_voice::resample::Resampler;
use alex_voice::{le_from_samples, samples_from_le, wav};
use alex_voice_plugin::audio_gate::{
    BlindAbSwapper, CascadedAudioGate, ModelLicensePolicy, OpaqueArmAssignment, VoiceGateProfile,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

use crate::expression::{
    Expression, ExpressionInertia, ExpressionSource, ExpressionUpdate,
    apply_drama3_expression_tag,
};

mod studio;

pub const DEFAULT_LIVE_LLM_MODEL: &str = "alex-voice";
pub const DEFAULT_LIVE_OUTPUT_SAMPLE_RATE: u32 = 24_000;
const VAD_SAMPLE_RATE: u32 = 16_000;
/// 100 ms of 24 kHz mono PCM16 = 2400 samples = 4800 bytes per `output_audio.delta` chunk.
const OUTPUT_CHUNK_MS: usize = 100;
const MAX_HISTORY_MESSAGES: usize = 24;
const MAX_STT_UTT_SAMPLES: usize = VAD_SAMPLE_RATE as usize * 30; // 30 s safety cap

/// Configuration for the native FramelessBidi `/v1/live` realtime engine.
#[derive(Debug, Clone)]
pub struct LiveVoiceConfig {
    /// Upstream OpenAI-compatible `/v1` base URL for the fast voice brain.
    pub llm_base_url: String,
    /// Voice-lane model ID (default: `ALEX_LIVE_LLM_MODEL` or `"alex-voice"`).
    pub llm_model: String,
    /// Optional env var holding API key for `llm_base_url`.
    pub api_key_env: Option<String>,
    /// Allow unauthenticated LLM calls (for loopback mocks/local servers).
    pub allow_unauthenticated: bool,
    /// Drama 3 `/v1/audio/speech` URL (`None` disables audio synthesis while keeping transcripts).
    pub tts_url: Option<String>,
    /// Optional OpenAI-compatible `/v1/audio/transcriptions` URL for live mic STT.
    pub stt_url: Option<String>,
    /// STT model name sent in multipart `model` field (default `"whisper-1"`).
    pub stt_model: String,
    /// Directory containing lossless 44.1 kHz `<voice>.wav` + verbatim `<voice>.txt` pairs.
    pub voice_dir: Option<PathBuf>,
    /// Target mono PCM16 sample rate emitted on `output_audio.delta` (default 24_000 Hz).
    pub output_sample_rate: u32,
    /// Optional Tier 1–3 audio gate profile (when `None`, runs pure-Rust Tier 0 FlatlineGuard + Tier 1 energy VAD).
    pub audio_gate_profile: Option<VoiceGateProfile>,
    /// Model license policy for Tier 1–3 audio gate models (default: permissive-only fail-closed).
    pub audio_gate_policy: ModelLicensePolicy,
    /// Optional Blind A/B swapper JSON config path (`ALEX_LIVE_AB_CONFIG`).
    pub blind_ab_config_path: Option<PathBuf>,
    /// Optional Blind A/B sealed JSONL receipt log path (`ALEX_LIVE_AB_LOG`).
    pub blind_ab_log_path: Option<PathBuf>,
}

impl LiveVoiceConfig {
    pub fn from_env_with_base(
        base_url: &str,
        api_key_env: Option<String>,
        allow_unauthenticated: bool,
    ) -> Self {
        let llm_base_url = env_non_empty("ALEX_LIVE_LLM_URL")
            .unwrap_or_else(|| base_url.trim_end_matches('/').to_string());
        let llm_model =
            env_non_empty("ALEX_LIVE_LLM_MODEL").unwrap_or_else(|| DEFAULT_LIVE_LLM_MODEL.into());
        let tts_url = match std::env::var("ALEX_LIVE_TTS_URL") {
            Ok(v) => {
                let t = v.trim().to_string();
                if t.is_empty() || t.eq_ignore_ascii_case("off") || t.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(t)
                }
            }
            Err(_) => None,
        };
        let stt_url = env_non_empty("ALEX_LIVE_STT_URL");
        let stt_model = env_non_empty("ALEX_LIVE_STT_MODEL").unwrap_or_else(|| "whisper-1".into());
        let voice_dir = env_non_empty("ALEX_LIVE_VOICE_DIR")
            .map(PathBuf::from)
            .or_else(discover_default_voice_dir);
        let allow_internal = env_non_empty("ALEX_LIVE_ALLOW_INTERNAL_BENCH_MODELS")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let audio_gate_policy = if allow_internal {
            ModelLicensePolicy::internal_bench_opt_in()
        } else {
            ModelLicensePolicy::default()
        };
        let audio_gate_profile = env_non_empty("ALEX_LIVE_GATE_URL").map(|url| {
            let models: Vec<String> = env_non_empty("ALEX_LIVE_GATE_MODELS")
                .map(|s| {
                    s.split(',')
                        .map(|m| m.trim().to_string())
                        .filter(|m| !m.is_empty())
                        .collect()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| vec!["istupakov/firered-vad-onnx".into()]);
            VoiceGateProfile {
                profile_id: "env-sidecar-gate".into(),
                gate_stack: format!("tier0+{}", models.join("+")),
                model_ids: models,
                sidecar_url: Some(url),
                sidecar_timeout_ms: 250,
                voice: None,
                flatline: Default::default(),
            }
        });
        let blind_ab_config_path = env_non_empty("ALEX_LIVE_AB_CONFIG").map(PathBuf::from);
        let blind_ab_log_path = env_non_empty("ALEX_LIVE_AB_LOG").map(PathBuf::from);

        Self {
            llm_base_url,
            llm_model,
            api_key_env,
            allow_unauthenticated,
            tts_url,
            stt_url,
            stt_model,
            voice_dir,
            output_sample_rate: DEFAULT_LIVE_OUTPUT_SAMPLE_RATE,
            audio_gate_profile,
            audio_gate_policy,
            blind_ab_config_path,
            blind_ab_log_path,
        }
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn discover_default_voice_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let candidates = [
        home.join(".automagik/alex-bench-preview/voices"),
        home.join(".alex/voices"),
    ];
    candidates.into_iter().find(|p| p.is_dir())
}

/// Sanitize a voice ID slug (`alex-en`, `alex-ptbr`, `alex-es`, `alex-en-deep`, `alex-en-bright`)
/// to prevent path traversal when resolving `<voice>.{wav,txt}`.
pub fn is_safe_voice_id(voice: &str) -> bool {
    !voice.is_empty()
        && voice.len() <= 32
        && voice
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

#[derive(Debug, Clone)]
pub struct LoadedVoiceRef {
    pub wav_b64: String,
    pub transcript: String,
}

fn load_inline_voice_reference(voice_dir: Option<&Path>, voice_id: &str) -> Option<LoadedVoiceRef> {
    let dir = voice_dir?;
    if !is_safe_voice_id(voice_id) {
        return None;
    }
    let wav_path = dir.join(format!("{voice_id}.wav"));
    let txt_path = dir.join(format!("{voice_id}.txt"));
    let wav_bytes = std::fs::read(&wav_path).ok()?;
    let transcript = std::fs::read_to_string(&txt_path).ok()?.trim().to_string();
    if wav_bytes.is_empty() || transcript.is_empty() {
        return None;
    }
    // Lab Job 56 invariant: raw base64 with NO `data:` prefix!
    Some(LoadedVoiceRef {
        wav_b64: B64.encode(&wav_bytes),
        transcript,
    })
}

/// Build the exact Lab Job 56 Drama 3 JSON request body (`reference_sampling=true` golden contract).
pub fn build_drama3_payload(
    text: &str,
    voice_ref: Option<&LoadedVoiceRef>,
) -> Value {
    let mut body = json!({
        "input": text,
        "temperature": 1.0,
        "top_p": 0.9,
        "top_k": 30,
        "stream": false,
        "response_format": "wav",
    });
    if let Some(vref) = voice_ref {
        body["references"] = json!([{
            "data": vref.wav_b64,
            "media_type": "audio/wav",
            "text": vref.transcript,
        }]);
    }
    body
}

/// Produce a sanitized, user-safe transport error summary that never echoes internal
/// URLs, Tailscale IPs, or hostnames into WebSocket/UI error events.
fn describe_transport_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "upstream timed out"
    } else if err.is_connect() {
        "could not connect to upstream"
    } else if err.is_body() || err.is_decode() {
        "failed reading upstream response"
    } else {
        "upstream connection closed or reset"
    }
}

/// Synthesize a single spoken utterance via Drama 3 and resample lossless 44.1 kHz WAV -> target
/// mono PCM16 (`output_sample_rate`). Retries once on a transport/send error so stale keep-alive
/// sockets (e.g. uvicorn's 5s idle close) recover transparently.
async fn synthesize_drama3_pcm(
    http: &reqwest::Client,
    tts_url: &str,
    text: &str,
    voice_ref: Option<&LoadedVoiceRef>,
    output_sample_rate: u32,
) -> Result<(Vec<u8>, u32), String> {
    let payload = build_drama3_payload(text, voice_ref);
    let mut last_err = None;
    let mut resp_opt = None;
    for attempt in 0..2 {
        let mut req = http
            .post(tts_url)
            .json(&payload)
            .timeout(Duration::from_secs(30));
        if attempt > 0 {
            req = req.header(reqwest::header::CONNECTION, "close");
        }
        match req.send().await {
            Ok(resp) => {
                resp_opt = Some(resp);
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let resp = match resp_opt {
        Some(r) => r,
        None => {
            let reason = last_err
                .as_ref()
                .map(describe_transport_error)
                .unwrap_or("upstream connection closed or reset");
            return Err(format!("Drama 3 TTS request failed: {reason}"));
        }
    };
    if !resp.status().is_success() {
        let code = resp.status();
        let err_txt = resp.text().await.unwrap_or_default();
        return Err(format!("Drama 3 TTS HTTP {code}: {}", truncate_utf8(&err_txt, 200)));
    }
    let wav_bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Drama 3 TTS body read failed: {}", describe_transport_error(&e)))?;
    let decoded = wav::parse(&wav_bytes).map_err(|e| format!("Drama 3 WAV decode failed: {e}"))?;
    let target_rate = output_sample_rate.max(8_000);
    let pcm_i16 = decoded.to_i16_at(target_rate);
    Ok((le_from_samples(&pcm_i16), target_rate))
}

/// Encode mono PCM16 samples into a standard 44-byte RIFF/WAV buffer for OpenAI `/v1/audio/transcriptions`.
pub fn encode_mono_wav_16bit(samples: &[i16], sample_rate: u32) -> Vec<u8> {
    let data = le_from_samples(samples);
    let data_len = data.len() as u32;
    let mut buf = Vec::with_capacity(44 + data.len());
    buf.extend_from_slice(b"RIFF");
    buf.extend_from_slice(&(36u32.saturating_add(data_len)).to_le_bytes());
    buf.extend_from_slice(b"WAVEfmt ");
    buf.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    buf.extend_from_slice(&1u16.to_le_bytes()); // PCM format tag
    buf.extend_from_slice(&1u16.to_le_bytes()); // mono
    buf.extend_from_slice(&sample_rate.to_le_bytes());
    buf.extend_from_slice(&(sample_rate.saturating_mul(2)).to_le_bytes()); // byte rate
    buf.extend_from_slice(&2u16.to_le_bytes()); // block align
    buf.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    buf.extend_from_slice(b"data");
    buf.extend_from_slice(&data_len.to_le_bytes());
    buf.extend_from_slice(&data);
    buf
}

/// Build an RFC 7578 `multipart/form-data` body for OpenAI-compatible `POST /v1/audio/transcriptions`
/// without pulling any extra crate dependencies.
fn build_stt_multipart(wav_bytes: &[u8], model: &str, language: Option<&str>) -> (String, Vec<u8>) {
    let boundary = format!("----AlexLiveStt{}", uuid::Uuid::new_v4().simple());
    let mut body = Vec::with_capacity(wav_bytes.len() + 512);
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        b"Content-Disposition: form-data; name=\"file\"; filename=\"utterance.wav\"\r\n",
    );
    body.extend_from_slice(b"Content-Type: audio/wav\r\n\r\n");
    body.extend_from_slice(wav_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"model\"\r\n\r\n");
    body.extend_from_slice(model.as_bytes());
    if let Some(lang) = language {
        body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"language\"\r\n\r\n");
        body.extend_from_slice(lang.as_bytes());
    }
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

fn live_http_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent("alex-live-voice/0.5")
        .redirect(reqwest::redirect::Policy::none())
}

async fn transcribe_utterance_stt(
    http: &reqwest::Client,
    stt_url: &str,
    cfg: &LiveVoiceConfig,
    samples_16k: &[i16],
    api_key: Option<&str>,
) -> Result<String, String> {
    let wav_bytes = encode_mono_wav_16bit(samples_16k, VAD_SAMPLE_RATE);
    let (content_type, body) = build_stt_multipart(&wav_bytes, &cfg.stt_model, None);
    let endpoint = studio::Endpoint::new(
        stt_url,
        &cfg.llm_base_url,
        api_key,
        "ALEX_LIVE_STT_API_KEY_ENV",
        &studio::setting,
    )
    .ok_or_else(|| "Invalid STT endpoint configuration".to_string())?;
    let resp = endpoint
        .post(http)
        .header("content-type", content_type)
        .body(body)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("STT request failed: {}", describe_transport_error(&e)))?;
    if !resp.status().is_success() {
        let code = resp.status();
        return Err(format!("STT HTTP {code}"));
    }
    let parsed: Value = resp
        .json()
        .await
        .map_err(|e| format!("STT JSON decode failed: {}", describe_transport_error(&e)))?;
    Ok(parsed
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string())
}

/// Split spoken text cleanly into short sentences so the first sentence starts playing
/// quickly while preserving Drama 3 `stream: false` single-utterance quality.
pub fn split_spoken_sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        cur.push(c);
        let is_end = matches!(c, '.' | '!' | '?' | '\n');
        let next_ws_or_eof = chars.peek().is_none_or(|n| n.is_whitespace());
        if is_end && next_ws_or_eof && cur.trim().chars().count() >= 12 {
            let trimmed = cur.trim().to_string();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
            cur.clear();
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

/// Deterministic guard preventing raw code blocks, JSON objects, or long markdown tables from
/// ever being screen-read aloud if a model answers in plain text without calling `speak`.
pub fn looks_unspeakable_raw_output(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains("```") {
        return true;
    }
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return true;
    }
    // Markdown tables or multi-line structured dumps should stay on screen, never read aloud.
    let pipe_lines = trimmed.lines().filter(|l| l.contains(" | ")).count();
    if pipe_lines >= 2 {
        return true;
    }
    false
}

/// Unbiased base capability contract appended to session instructions so Alex decides consciously
/// whether to speak, delegate structured work, or stay silent.
const CONSCIOUS_SPEECH_SYSTEM_ADDENDUM: &str = "\n\n\
Voice output policy (conscious speech):\n\
- Speaking aloud is always your deliberate choice — never act like a screen-reader.\n\
- Call `speak` ONLY when a brief, natural spoken sentence genuinely helps the listener, written strictly for the ear (no code, JSON, URLs, tables, or markdown).\n\
- Call `delegate` when the listener asks for coding, file work, deep research, or structured output on screen.\n\
- If the input is background commentary or does not need voice output, stay silent (call no tool and reply with an empty response).";

#[derive(Debug, Clone, PartialEq)]
enum VoiceBrainDecision {
    Silent,
    Speak {
        text: String,
        expression: Option<Expression>,
        intensity: Option<f32>,
    },
    Delegate {
        prompt: String,
        ack: Option<String>,
    },
}

fn build_voice_tools(allow_delegation: bool) -> Value {
    let mut tools = vec![json!({
        "type": "function",
        "function": {
            "name": "speak",
            "description": "Consciously speak a short, natural human response aloud to the listener. Never pass code, JSON, tables, or markdown.",
            "parameters": {
                "type": "object",
                "properties": {
                    "text": {
                        "type": "string",
                        "description": "Concise, natural spoken wording written for the ear."
                    },
                    "expression": {
                        "type": "string",
                        "enum": Expression::ALL,
                        "description": "Optional conscious emotional state for this spoken reply."
                    },
                    "intensity": {
                        "type": "number",
                        "minimum": 0.0,
                        "maximum": 1.0,
                        "description": "Optional expression intensity between 0.0 and 1.0."
                    }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        }
    })];
    if allow_delegation {
        tools.push(json!({
            "type": "function",
            "function": {
                "name": "delegate",
                "description": "Delegate coding, file inspection, tool execution, or structured screen output to the main agent turn.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "prompt": {
                            "type": "string",
                            "description": "Clear task prompt for the main agent turn."
                        },
                        "ack": {
                            "type": "string",
                            "description": "Optional brief spoken acknowledgment while the task starts."
                        }
                    },
                    "required": ["prompt"],
                    "additionalProperties": false
                }
            }
        }));
    }
    Value::Array(tools)
}

fn build_voice_decision_payload(
    cfg: &LiveVoiceConfig,
    messages: Vec<Value>,
    allow_delegation: bool,
) -> Value {
    json!({
        "model": cfg.llm_model,
        "messages": messages,
        "tools": build_voice_tools(allow_delegation),
        "tool_choice": "auto",
        "temperature": 0.3,
        "max_tokens": 384,
        "stream": false,
        // Keep voice routing fast (~150ms) and prevent <think> from exhausting
        // max_tokens mid-<tool_call> on Qwen4/SGLang reasoning-capable routes.
        "chat_template_kwargs": {
            "enable_thinking": false,
        },
    })
}

async fn decide_voice_action(
    http: &reqwest::Client,
    cfg: &LiveVoiceConfig,
    instructions: &str,
    history: &[Value],
    expression_state: (Option<Expression>, u64),
    allow_delegation: bool,
    api_key: Option<&str>,
) -> Result<VoiceBrainDecision, String> {
    let mut messages = Vec::with_capacity(history.len() + 2);
    messages.push(json!({
        "role": "system",
        "content": format!("{instructions}{CONSCIOUS_SPEECH_SYSTEM_ADDENDUM}"),
    }));
    messages.extend(history.iter().cloned());
    // Append rolling expression inertia ONLY as a transient tail hint (never saved into
    // `state.history` and never mutating the cached system prompt prefix).
    if let (Some(curr_expr), dwell_secs) = expression_state {
        let hint = format!(
            "\n[expression-state: current={} (held {}s) — hold naturally unless tone shifted]",
            curr_expr.as_str(),
            dwell_secs
        );
        if let Some(last) = messages.last_mut()
            && last.get("role").and_then(Value::as_str) == Some("user")
            && let Some(content) = last.get("content").and_then(Value::as_str)
        {
            let updated = format!("{content}{hint}");
            last["content"] = Value::String(updated);
        } else {
            messages.push(json!({ "role": "user", "content": hint.trim() }));
        }
    }

    let url = format!("{}/chat/completions", cfg.llm_base_url.trim_end_matches('/'));
    let payload = build_voice_decision_payload(cfg, messages, allow_delegation);

    let mut last_err = None;
    let mut resp_opt = None;
    for attempt in 0..2 {
        let mut req = http
            .post(&url)
            .json(&payload)
            .timeout(Duration::from_secs(25));
        if let Some(k) = api_key {
            req = req.bearer_auth(k);
        }
        if attempt > 0 {
            req = req.header(reqwest::header::CONNECTION, "close");
        }
        match req.send().await {
            Ok(resp) => {
                resp_opt = Some(resp);
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let resp = match resp_opt {
        Some(r) => r,
        None => {
            let reason = last_err
                .as_ref()
                .map(describe_transport_error)
                .unwrap_or("upstream connection closed or reset");
            return Err(format!("voice LLM request failed: {reason}"));
        }
    };
    if !resp.status().is_success() {
        let code = resp.status();
        let err_txt = resp.text().await.unwrap_or_default();
        return Err(format!(
            "voice LLM HTTP {code}: {}",
            truncate_utf8(&err_txt, 200)
        ));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("voice LLM JSON decode failed: {}", describe_transport_error(&e)))?;
    let msg = body
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| c.get("message"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
        for call in calls {
            let name = call
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let args_raw = call
                .get("function")
                .and_then(|f| f.get("arguments"))
                .and_then(Value::as_str)
                .unwrap_or("{}");
            let args: Value = serde_json::from_str(args_raw).unwrap_or_else(|_| json!({}));
            if name == "delegate" && allow_delegation {
                let prompt = args
                    .get("prompt")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let ack = args
                    .get("ack")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if !prompt.is_empty() {
                    return Ok(VoiceBrainDecision::Delegate { prompt, ack });
                }
            } else if name == "speak" {
                let text = args
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let expression = args
                    .get("expression")
                    .or_else(|| args.get("mood"))
                    .and_then(Value::as_str)
                    .and_then(Expression::parse);
                let intensity = args
                    .get("intensity")
                    .and_then(Value::as_f64)
                    .map(|v| (v as f32).clamp(0.0, 1.0));
                if !text.is_empty() && !looks_unspeakable_raw_output(&text) {
                    return Ok(VoiceBrainDecision::Speak {
                        text,
                        expression,
                        intensity,
                    });
                }
                return Ok(VoiceBrainDecision::Silent);
            }
        }
    }

    // Fallback: if a small voice model replied directly with short conversational prose
    // (never code/JSON/markdown tables), accept it cleanly; otherwise stay silent.
    let plain = msg
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if plain.is_empty() || looks_unspeakable_raw_output(&plain) {
        Ok(VoiceBrainDecision::Silent)
    } else {
        Ok(VoiceBrainDecision::Speak {
            text: plain,
            expression: None,
            intensity: None,
        })
    }
}

fn extract_content_text(ev: &Value) -> String {
    if let Some(arr) = ev.get("content").and_then(Value::as_array) {
        let joined = arr
            .iter()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n");
        if !joined.trim().is_empty() {
            return joined;
        }
    }
    ev.get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

struct LiveSessionState {
    session_id: String,
    instructions: String,
    voice: String,
    allow_delegation: bool,
    ack_filler: bool,
    input_sample_rate: u32,
    output_sample_rate: u32,
    history: Arc<Mutex<Vec<Value>>>,
    expression_inertia: Arc<Mutex<ExpressionInertia>>,
    gate: CascadedAudioGate,
    blind_ab: Option<(BlindAbSwapper, OpaqueArmAssignment, VoiceGateProfile)>,
    blind_voice_locked: bool,
    ab_vote_recorded: bool,
    utterance_accepted: bool,
    last_barge_in_ms: Option<u64>,
    last_ttft_ms: Arc<std::sync::atomic::AtomicU64>,
    in_resampler: Resampler,
    speech_buf_16k: Vec<i16>,
    announced_missing_stt: bool,
    active_cancel: Option<watch::Sender<bool>>,
    active_task: Option<tokio::task::JoinHandle<()>>,
}

impl LiveSessionState {
    fn new(cfg: &LiveVoiceConfig) -> Result<Self, String> {
        let input_sample_rate = DEFAULT_LIVE_OUTPUT_SAMPLE_RATE;
        let session_id = format!("live_{}", uuid::Uuid::new_v4().simple());
        let call_id = format!("call_{}", uuid::Uuid::new_v4().simple());
        let mut voice = "alex-en".to_string();
        let mut blind_voice_locked = false;

        let blind_ab = match cfg.blind_ab_config_path.as_deref() {
            Some(p) => {
                let swapper = BlindAbSwapper::load_from_path(p, cfg.blind_ab_log_path.clone())
                    .map_err(|_| {
                        "blind A/B audio gate configuration failed validation".to_string()
                    })?;
                let (opaque, prof) = swapper.assign(&session_id, &call_id);
                if let Some(v) = prof.voice.as_deref()
                    && is_safe_voice_id(v)
                {
                    voice = v.to_string();
                    blind_voice_locked = true;
                }
                Some((swapper, opaque, prof))
            }
            None => None,
        };

        let gate_profile = blind_ab
            .as_ref()
            .map(|(_, _, p)| p.clone())
            .or_else(|| cfg.audio_gate_profile.clone())
            .unwrap_or_else(VoiceGateProfile::energy_default);
        let gate_policy = match blind_ab.as_ref() {
            Some((sw, _, _)) => ModelLicensePolicy::strictest(cfg.audio_gate_policy, sw.policy()),
            None => cfg.audio_gate_policy,
        };
        let is_blind = blind_ab.is_some();
        let gate = CascadedAudioGate::new(gate_profile, gate_policy).map_err(|err| {
            if is_blind {
                "audio gate initialization failed".to_string()
            } else {
                format!("audio gate initialization failed: {err:#}")
            }
        })?;

        Ok(Self {
            session_id,
            instructions: "You are Alex, a warm, concise voice-first assistant.".into(),
            voice,
            allow_delegation: true,
            ack_filler: true,
            input_sample_rate,
            output_sample_rate: cfg.output_sample_rate,
            history: Arc::new(Mutex::new(Vec::new())),
            expression_inertia: Arc::new(Mutex::new(ExpressionInertia::default())),
            gate,
            blind_ab,
            blind_voice_locked,
            ab_vote_recorded: false,
            utterance_accepted: false,
            last_barge_in_ms: None,
            last_ttft_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            in_resampler: Resampler::new(input_sample_rate, VAD_SAMPLE_RATE),
            speech_buf_16k: Vec::new(),
            announced_missing_stt: false,
            active_cancel: None,
            active_task: None,
        })
    }

    /// Client-visible voice identifier: kept neutral (`"blind"`) during Blind A/B sessions so
    /// distinct arm voice slugs never unblind the listener before voting.
    fn visible_voice(&self) -> &str {
        if self.blind_ab.is_some() {
            "blind"
        } else {
            &self.voice
        }
    }

    fn is_assistant_speaking(&mut self) -> bool {
        if self.active_task.as_ref().is_some_and(|h| h.is_finished()) {
            self.active_task = None;
            self.active_cancel = None;
        }
        self.active_task.is_some()
    }

    async fn push_history(&self, role: &str, content: String) {
        push_history_shared(&self.history, role, content).await;
    }

    fn cancel_active_speech(&mut self, out_tx: &mpsc::UnboundedSender<Value>, emit_clear: bool) {
        if let Some(tx) = self.active_cancel.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.active_task.take() {
            handle.abort();
            if emit_clear {
                let _ = out_tx.send(json!({ "type": "output_audio.cleared" }));
            }
        }
    }
}

/// Emit one consciously spoken reply (optional `expression.updated` + transcript + Drama 3
/// audio chunks + `turn.done`), respecting instant barge-in cancellation on `cancel_rx`.
#[allow(clippy::too_many_arguments)]
async fn speak_and_emit(
    http: &reqwest::Client,
    cfg: &LiveVoiceConfig,
    voice_ref: Option<&LoadedVoiceRef>,
    text: &str,
    expression: Option<Expression>,
    intensity: Option<f32>,
    output_sample_rate: u32,
    out_tx: &mpsc::UnboundedSender<Value>,
    cancel_rx: &watch::Receiver<bool>,
    is_blind: bool,
    ttft_slot: &Arc<std::sync::atomic::AtomicU64>,
    turn_started: std::time::Instant,
) {
    let trimmed = text.trim();
    if trimmed.is_empty() || *cancel_rx.borrow() {
        return;
    }
    let mut recorded_ttft = false;
    if let Some(expr) = expression {
        let update = ExpressionUpdate::some(expr, intensity, ExpressionSource::Voice);
        let _ = out_tx.send(update.to_frameless_event());
    }
    let sentences = split_spoken_sentences(trimmed);
    let mut spoken_all = String::new();
    let chunk_bytes = (output_sample_rate as usize * OUTPUT_CHUNK_MS / 1000).max(320) * 2;

    for (idx, sentence) in sentences.iter().enumerate() {
        if *cancel_rx.borrow() {
            return;
        }
        if !spoken_all.is_empty() {
            spoken_all.push(' ');
        }
        spoken_all.push_str(sentence);

        if out_tx
            .send(json!({
                "type": "output_transcript.added",
                "item": { "text": sentence },
            }))
            .is_ok()
            && !recorded_ttft
        {
            let elapsed_ms = (turn_started.elapsed().as_millis() as u64).max(1);
            ttft_slot.store(elapsed_ms, std::sync::atomic::Ordering::Relaxed);
            recorded_ttft = true;
        }

        if let Some(tts_url) = cfg.tts_url.as_deref() {
            // Apply subtle Drama 3 delivery tag on the opening sentence only if the text lacks one.
            let tts_input = if idx == 0 {
                apply_drama3_expression_tag(sentence, expression)
            } else {
                sentence.to_string()
            };
            match synthesize_drama3_pcm(http, tts_url, &tts_input, voice_ref, output_sample_rate)
                .await
            {
                Ok((pcm_bytes, actual_rate)) => {
                    for chunk in pcm_bytes.chunks(chunk_bytes) {
                        if *cancel_rx.borrow() {
                            return;
                        }
                        let _ = out_tx.send(json!({
                            "type": "output_audio.delta",
                            "audio": B64.encode(chunk),
                            "sample_rate": actual_rate,
                        }));
                    }
                }
                Err(err) => {
                    let msg = if is_blind {
                        "tts backend error".to_string()
                    } else {
                        err
                    };
                    let _ = out_tx.send(json!({
                        "type": "error",
                        "message": msg,
                    }));
                }
            }
        }
    }

    if *cancel_rx.borrow() {
        return;
    }
    let _ = out_tx.send(json!({
        "type": "turn.done",
        "turn": {
            "role": "assistant",
            "transcript": spoken_all,
        }
    }));
}

async fn push_history_shared(history: &Arc<Mutex<Vec<Value>>>, role: &str, content: String) {
    if content.trim().is_empty() {
        return;
    }
    let mut g = history.lock().await;
    g.push(json!({ "role": role, "content": content }));
    if g.len() > MAX_HISTORY_MESSAGES {
        let drain = g.len() - MAX_HISTORY_MESSAGES;
        g.drain(0..drain);
    }
}

fn spawn_voice_brain_turn(
    state: &mut LiveSessionState,
    cfg: Arc<LiveVoiceConfig>,
    http: reqwest::Client,
    out_tx: mpsc::UnboundedSender<Value>,
    api_key: Option<String>,
) {
    state.cancel_active_speech(&out_tx, true);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let instructions = state.instructions.clone();
    let history_shared = Arc::clone(&state.history);
    let inertia_shared = Arc::clone(&state.expression_inertia);
    let allow_delegation = state.allow_delegation;
    let ack_filler = state.ack_filler;
    let voice_id = state.voice.clone();
    let out_rate = state.output_sample_rate;
    let is_blind = state.blind_ab.is_some();
    let ttft_slot = Arc::clone(&state.last_ttft_ms);

    let handle = tokio::spawn(async move {
        let turn_started = std::time::Instant::now();
        let voice_ref = load_inline_voice_reference(cfg.voice_dir.as_deref(), &voice_id);
        let history_snap = history_shared.lock().await.clone();
        let expr_snap = inertia_shared.lock().await.snapshot();
        let decision = match decide_voice_action(
            &http,
            &cfg,
            &instructions,
            &history_snap,
            expr_snap,
            allow_delegation,
            api_key.as_deref(),
        )
        .await
        {
            Ok(d) => d,
            Err(e) => {
                let msg = if is_blind {
                    "voice brain error".to_string()
                } else {
                    e
                };
                let _ = out_tx.send(json!({ "type": "error", "message": msg }));
                return;
            }
        };
        if *cancel_rx.borrow() {
            return;
        }
        match decision {
            VoiceBrainDecision::Silent => {}
            VoiceBrainDecision::Speak {
                text,
                expression,
                intensity,
            } => {
                if let Some(expr) = expression {
                    inertia_shared.lock().await.record_settled(Some(expr));
                }
                speak_and_emit(
                    &http,
                    &cfg,
                    voice_ref.as_ref(),
                    &text,
                    expression,
                    intensity,
                    out_rate,
                    &out_tx,
                    &cancel_rx,
                    is_blind,
                    &ttft_slot,
                    turn_started,
                )
                .await;
                if !*cancel_rx.borrow() {
                    push_history_shared(&history_shared, "assistant", text).await;
                }
            }
            VoiceBrainDecision::Delegate { prompt, ack } => {
                if ack_filler
                    && let Some(ack_text) = ack.as_deref()
                    && !looks_unspeakable_raw_output(ack_text)
                {
                    inertia_shared.lock().await.record_working(Expression::Focused);
                    speak_and_emit(
                        &http,
                        &cfg,
                        voice_ref.as_ref(),
                        ack_text,
                        Some(Expression::Focused),
                        Some(0.6),
                        out_rate,
                        &out_tx,
                        &cancel_rx,
                        is_blind,
                        &ttft_slot,
                        turn_started,
                    )
                    .await;
                    if !*cancel_rx.borrow() {
                        push_history_shared(&history_shared, "assistant", ack_text.to_string()).await;
                    }
                }
                if *cancel_rx.borrow() {
                    return;
                }
                let del_id = format!("del_{}", uuid::Uuid::new_v4().simple());
                let _ = out_tx.send(json!({
                    "type": "delegation.created",
                    "item": {
                        "id": del_id,
                        "type": "delegation",
                        "content": [{ "type": "input_text", "text": prompt }],
                    }
                }));
            }
        }
    });

    state.active_cancel = Some(cancel_tx);
    state.active_task = Some(handle);
}

/// Core transport-agnostic FramelessBidi `/v1/live` session loop.
/// Drives both WebSocket `/v1/live` and in-process `codex_rpc` realtime threads identically.
pub async fn run_live_voice_session(
    cfg: LiveVoiceConfig,
    mut in_rx: mpsc::UnboundedReceiver<Value>,
    out_tx: mpsc::UnboundedSender<Value>,
) {
    ensure_rustls_provider();
    let cfg = Arc::new(cfg);
    // Keep idle pool timeout strictly below uvicorn's 5s HTTP/1.1 keep-alive window
    // so paused turns never write POST /v1/audio/speech onto a closed socket.
    let Ok(http) = live_http_builder().pool_idle_timeout(Duration::from_secs(3)).build() else {
        let _ = out_tx.send(json!({"type":"error","code":"http_unavailable"}));
        return;
    };

    let api_key = resolve_api_key_with_source(None, cfg.api_key_env.as_deref())
        .map(|(k, _)| k)
        .filter(|k| !k.is_empty());

    let mut state = match LiveSessionState::new(&cfg) {
        Ok(s) => s,
        Err(msg) => {
            let _ = out_tx.send(json!({
                "type": "error",
                "message": msg,
            }));
            return;
        }
    };

    let mut session_payload = json!({
        "id": state.session_id,
        "voice": state.visible_voice(),
        "sample_rate": state.output_sample_rate,
        "stt_enabled": cfg.stt_url.is_some(),
        "tts_enabled": cfg.tts_url.is_some(),
    });
    // Blind A/B: expose ONLY opaque arm_label (NEVER revealed_profile_id, voice slug, or model_ids!).
    if let Some((_, opaque, _)) = &state.blind_ab {
        session_payload["ab_arm_label"] = json!(opaque.arm_label);
        session_payload["ab_call_id"] = json!(opaque.call_id);
    }
    let _ = out_tx.send(json!({
        "type": "session.started",
        "session": session_payload,
    }));

    while let Some(frame) = in_rx.recv().await {
        let ev_type = frame.get("type").and_then(Value::as_str).unwrap_or("");
        match ev_type {
            "session.update" => {
                if frame.pointer("/session/mode").and_then(Value::as_str) == Some("studio.audio.v1") {
                    state.cancel_active_speech(&out_tx, false);
                    studio::run(&cfg, api_key.as_deref(), in_rx, out_tx).await;
                    return;
                }
                if let Some(sess) = frame.get("session") {
                    if let Some(inst) = sess.get("instructions").and_then(Value::as_str)
                        && !inst.trim().is_empty()
                    {
                        state.instructions = inst.to_string();
                    }
                    if !state.blind_voice_locked
                        && let Some(v) = sess.get("voice").and_then(Value::as_str)
                        && is_safe_voice_id(v)
                    {
                        state.voice = v.to_string();
                    }
                    if let Some(del) = sess.get("delegation") {
                        if let Some(t) = del.get("type").and_then(Value::as_str) {
                            state.allow_delegation = t != "none" && t != "disabled";
                        }
                        if let Some(ack) = del.get("ack_filler").and_then(Value::as_bool) {
                            state.ack_filler = ack;
                        }
                    }
                    if let Some(sr) = sess
                        .get("sample_rate")
                        .or_else(|| sess.get("sampleRate"))
                        .and_then(Value::as_u64)
                        && (8_000..=48_000).contains(&sr)
                    {
                        state.output_sample_rate = sr as u32;
                    }
                    if let Some(isr) = sess
                        .get("input_sample_rate")
                        .or_else(|| sess.get("inputSampleRate"))
                        .and_then(Value::as_u64)
                        && (8_000..=48_000).contains(&isr)
                        && isr as u32 != state.input_sample_rate
                    {
                        state.input_sample_rate = isr as u32;
                        state.in_resampler = Resampler::new(state.input_sample_rate, VAD_SAMPLE_RATE);
                    }
                    if let Some(items) = sess.get("initial_items").and_then(Value::as_array) {
                        for item in items {
                            let role = item.get("role").and_then(Value::as_str).unwrap_or("user");
                            let txt = extract_content_text(item);
                            if !txt.trim().is_empty() {
                                state.push_history(role, txt).await;
                            }
                        }
                    }
                }
                let _ = out_tx.send(json!({
                    "type": "session.updated",
                    "session": {
                        "id": state.session_id,
                        "voice": state.visible_voice(),
                        "sample_rate": state.output_sample_rate,
                        "stt_enabled": cfg.stt_url.is_some(),
                        "tts_enabled": cfg.tts_url.is_some(),
                    }
                }));
            }
            "session.context.append" => {
                let channel = frame
                    .get("channel")
                    .and_then(Value::as_str)
                    .unwrap_or("commentary");
                let text = extract_content_text(&frame);
                if text.trim().is_empty() {
                    continue;
                }
                if channel == "speakable" {
                    state.push_history("user", text).await;
                    spawn_voice_brain_turn(
                        &mut state,
                        Arc::clone(&cfg),
                        http.clone(),
                        out_tx.clone(),
                        api_key.clone(),
                    );
                } else {
                    // `commentary` silently updates session awareness — NEVER triggers TTS!
                    state
                        .push_history("system", format!("[Silent context update] {text}"))
                        .await;
                }
            }
            "delegation.context.append" => {
                let channel = frame
                    .get("channel")
                    .and_then(Value::as_str)
                    .unwrap_or("commentary");
                let text = extract_content_text(&frame);
                if text.trim().is_empty() {
                    continue;
                }
                if channel == "speakable" {
                    state
                        .push_history(
                            "user",
                            format!(
                                "[Delegated task completed; speak a brief, natural human takeaway if helpful — never read code or raw data]: {text}"
                            ),
                        )
                        .await;
                    spawn_voice_brain_turn(
                        &mut state,
                        Arc::clone(&cfg),
                        http.clone(),
                        out_tx.clone(),
                        api_key.clone(),
                    );
                } else {
                    state
                        .push_history("system", format!("[Delegation status] {text}"))
                        .await;
                }
            }
            "input_audio.append" => {
                let Some(stt_url) = cfg.stt_url.as_deref() else {
                    if !state.announced_missing_stt {
                        state.announced_missing_stt = true;
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": "No live STT backend configured (set ALEX_LIVE_STT_URL to an OpenAI-compatible /v1/audio/transcriptions endpoint); text commentary/speakable turns remain active.",
                        }));
                    }
                    continue;
                };
                let Some(audio_b64) = frame.get("audio").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(pcm_bytes) = B64.decode(audio_b64.as_bytes()) else {
                    continue;
                };
                let raw_samples = samples_from_le(&pcm_bytes);
                let mut resampled_16k = Vec::new();
                state.in_resampler.process_i16(&raw_samples, &mut resampled_16k);
                let assistant_speaking = state.is_assistant_speaking();
                let decisions = match state
                    .gate
                    .evaluate_16k(&state.session_id, &resampled_16k, assistant_speaking)
                    .await
                {
                    Ok(ds) => ds,
                    Err(err) => {
                        let msg = if state.blind_ab.is_some() {
                            "audio gate rejected frame".to_string()
                        } else {
                            format!("audio gate failed closed: {err:#}")
                        };
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": msg,
                        }));
                        continue;
                    }
                };

                // Replay resolved decisions in exact order (matching `CascadedAudioGate::speaking`)
                // so mixed sequences like `[SpeechEnd, FloorTake]` and `[SpeechStart, SpeechEnd]`
                // maintain identical utterance state while passive overrides never trigger barge-in
                // or enter the STT buffer.
                let chunk_is_passive = decisions.iter().any(|d| d.action.is_passive_override());
                let mut buffered_chunk = false;
                let mut barge_in_done = false;
                let mut completed_utts: Vec<Vec<i16>> = Vec::new();

                for (idx, d) in decisions.iter().enumerate() {
                    // Emit opaque gate decision telemetry: when Blind A/B is active, omit
                    // tier, latency_us, model_id, and license_class so CPU vs GPU arms cannot
                    // be unblinded during the call!
                    if d.action != GateAction::Silence {
                        let ev = if let Some((_, opaque, _)) = &state.blind_ab {
                            json!({
                                "type": "gate.decision",
                                "action": d.action.as_str(),
                                "speech_prob": d.speech_prob,
                                "arm_label": opaque.arm_label,
                            })
                        } else {
                            json!({
                                "type": "gate.decision",
                                "tier": d.tier,
                                "action": d.action.as_str(),
                                "speech_prob": d.speech_prob,
                                "latency_us": d.latency_us,
                                "model_id": d.model_id,
                                "license_class": d.license_class.as_str(),
                            })
                        };
                        let _ = out_tx.send(ev);
                    }
                    if !chunk_is_passive && d.action.triggers_barge_in() {
                        state.utterance_accepted = true;
                        if !barge_in_done {
                            barge_in_done = true;
                            if assistant_speaking {
                                state.last_barge_in_ms = Some(d.latency_us / 1000);
                            }
                            // True instant barge-in ONLY on SpeechStart/FloorTake/Act/Speak —
                            // Backchannel / IgnoreSideTalk / ListenPassively NEVER interrupt!
                            state.cancel_active_speech(&out_tx, true);
                        }
                        if !buffered_chunk {
                            let room =
                                MAX_STT_UTT_SAMPLES.saturating_sub(state.speech_buf_16k.len());
                            if room > 0 {
                                state.speech_buf_16k.extend_from_slice(
                                    &resampled_16k[..resampled_16k.len().min(room)],
                                );
                            }
                            buffered_chunk = true;
                        }
                    } else if d.action == GateAction::SpeechEnd {
                        let was_accepted = std::mem::take(&mut state.utterance_accepted);
                        let has_later_onset = !chunk_is_passive
                            && decisions[idx + 1..]
                                .iter()
                                .any(|later| later.action.triggers_barge_in());
                        if was_accepted && !chunk_is_passive && !buffered_chunk && !has_later_onset
                        {
                            let room =
                                MAX_STT_UTT_SAMPLES.saturating_sub(state.speech_buf_16k.len());
                            if room > 0 {
                                state.speech_buf_16k.extend_from_slice(
                                    &resampled_16k[..resampled_16k.len().min(room)],
                                );
                            }
                            buffered_chunk = true;
                        }
                        let utt = std::mem::take(&mut state.speech_buf_16k);
                        if was_accepted && !utt.is_empty() {
                            completed_utts.push(utt);
                        }
                    }
                }
                if !buffered_chunk && !chunk_is_passive && state.utterance_accepted {
                    let room = MAX_STT_UTT_SAMPLES.saturating_sub(state.speech_buf_16k.len());
                    if room > 0 {
                        state
                            .speech_buf_16k
                            .extend_from_slice(&resampled_16k[..resampled_16k.len().min(room)]);
                    }
                }
                for utt in completed_utts {
                    match transcribe_utterance_stt(
                        &http,
                        stt_url,
                        &cfg,
                        &utt,
                        api_key.as_deref(),
                    )
                    .await
                    {
                        Ok(transcript) if !transcript.is_empty() => {
                            let _ = out_tx.send(json!({
                                "type": "input_transcript.added",
                                "item": { "text": transcript },
                            }));
                            let _ = out_tx.send(json!({
                                "type": "turn.done",
                                "turn": { "role": "user", "transcript": transcript },
                            }));
                            state.push_history("user", transcript).await;
                            // If a later onset in the same batch already gave the user the floor
                            // (e.g. `[SpeechEnd, FloorTake]`), suppress the stale reply to the
                            // closed utterance while the user is actively speaking.
                            if !state.utterance_accepted {
                                spawn_voice_brain_turn(
                                    &mut state,
                                    Arc::clone(&cfg),
                                    http.clone(),
                                    out_tx.clone(),
                                    api_key.clone(),
                                );
                            }
                        }
                        Ok(_) => {
                            state.gate.record_false_trigger();
                        }
                        Err(err) => {
                            let msg = if state.blind_ab.is_some() {
                                "stt backend error".to_string()
                            } else {
                                err
                            };
                            let _ = out_tx.send(json!({ "type": "error", "message": msg }));
                        }
                    }
                }
            }
            "ab.vote" => {
                if let Some((swapper, opaque, prof)) = &state.blind_ab {
                    if state.ab_vote_recorded {
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": "blind A/B vote already recorded for this call",
                        }));
                        continue;
                    }
                    let Some(vote) = frame
                        .get("preference_vote")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    else {
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": "missing or blank blind A/B preference_vote",
                        }));
                        continue;
                    };
                    if !swapper.is_valid_vote_for_config(&vote) {
                        let _ = out_tx.send(json!({
                            "type": "error",
                            "message": "invalid blind A/B preference_vote for configured arms",
                        }));
                        continue;
                    }
                    // Strictly server-measured telemetry (never trust client-supplied counters or ttft_ms!).
                    let raw_ttft = state.last_ttft_ms.load(std::sync::atomic::Ordering::Relaxed);
                    let ttft_ms = (raw_ttft > 0).then_some(raw_ttft);
                    let rec = swapper.build_receipt(
                        opaque,
                        prof,
                        ttft_ms,
                        state.last_barge_in_ms,
                        state.gate.false_trigger_count(),
                        Some(vote),
                    );
                    match swapper.record_receipt(&rec) {
                        Ok(()) => {
                            state.ab_vote_recorded = true;
                            let _ = out_tx.send(json!({
                                "type": "ab.vote.recorded",
                                "arm_label": opaque.arm_label,
                                "call_id": opaque.call_id,
                            }));
                        }
                        Err(_) => {
                            let _ = out_tx.send(json!({
                                "type": "error",
                                "message": "failed to persist blind A/B vote",
                            }));
                        }
                    }
                }
            }
            "input_audio.commit" => {
                if let Some(stt_url) = cfg.stt_url.as_deref()
                    && !state.speech_buf_16k.is_empty()
                {
                    let utt = std::mem::take(&mut state.speech_buf_16k);
                    match transcribe_utterance_stt(
                        &http,
                        stt_url,
                        &cfg,
                        &utt,
                        api_key.as_deref(),
                    )
                    .await
                    {
                        Ok(transcript) if !transcript.is_empty() => {
                            let _ = out_tx.send(json!({
                                "type": "input_transcript.added",
                                "item": { "text": transcript },
                            }));
                            let _ = out_tx.send(json!({
                                "type": "turn.done",
                                "turn": { "role": "user", "transcript": transcript },
                            }));
                            state.push_history("user", transcript).await;
                            spawn_voice_brain_turn(
                                &mut state,
                                Arc::clone(&cfg),
                                http.clone(),
                                out_tx.clone(),
                                api_key.clone(),
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            let msg = if state.blind_ab.is_some() {
                                "stt backend error".to_string()
                            } else {
                                err
                            };
                            let _ = out_tx.send(json!({ "type": "error", "message": msg }));
                        }
                    }
                }
            }
            "input_audio.interrupt" | "response.cancel" => {
                state.cancel_active_speech(&out_tx, true);
            }
            "session.close" => {
                state.cancel_active_speech(&out_tx, false);
                break;
            }
            _ => {}
        }
    }

    state.cancel_active_speech(&out_tx, false);
}

/// Upgrade an HTTP request on `/v1/live` to a FramelessBidi WebSocket session.
pub async fn serve_live_voice_websocket<S>(cfg: LiveVoiceConfig, mut stream: S, sec_ws_key: &str)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let accept = ws_accept_key(sec_ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(handshake.as_bytes()).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    let ws = WebSocketStream::from_raw_socket(stream, WsRole::Server, None).await;
    let (mut ws_tx, mut ws_rx) = ws.split();

    let (in_tx, in_rx) = mpsc::unbounded_channel::<Value>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();

    let engine_task = tokio::spawn(run_live_voice_session(cfg, in_rx, out_tx));
    let writer_task = tokio::spawn(async move {
        while let Some(ev) = out_rx.recv().await {
            if let Ok(text) = serde_json::to_string(&ev)
                && ws_tx.send(WsMessage::Text(text.into())).await.is_err()
            {
                break;
            }
        }
        let _ = ws_tx.close().await;
    });

    while let Some(Ok(frame)) = ws_rx.next().await {
        match frame {
            WsMessage::Text(txt) => {
                if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                    let is_close = val.get("type").and_then(Value::as_str) == Some("session.close");
                    let _ = in_tx.send(val);
                    if is_close {
                        break;
                    }
                }
            }
            WsMessage::Close(_) => break,
            _ => {}
        }
    }

    let _ = in_tx.send(json!({ "type": "session.close" }));
    drop(in_tx);
    let _ = engine_task.await;
    writer_task.abort();
}

/// RFC 6455 Sec-WebSocket-Accept key computation (uses tungstenite's standard SHA-1 helper).
fn ws_accept_key(sec_ws_key: &str) -> String {
    tokio_tungstenite::tungstenite::handshake::derive_accept_key(sec_ws_key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    pub(super) async fn spawn_mock_http_server(
        handler: impl Fn(String, Vec<u8>) -> (u16, &'static str, Vec<u8>) + Send + Sync + 'static,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let content_len: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = buf[header_end + 4..].to_vec();
                    while body.len() < content_len {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    let (code, ctype, resp_body) = h(head, body);
                    let resp_head = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp_head.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn drama3_payload_matches_lab_job_56_contract_and_filters_unspeakable() {
        let vref = LoadedVoiceRef {
            wav_b64: "UklGRg==".into(),
            transcript: "Oi, tudo certo por aqui.".into(),
        };
        let body = build_drama3_payload("Tudo ótimo!", Some(&vref));
        assert_eq!(body["temperature"], 1.0);
        assert_eq!(body["top_p"], 0.9);
        assert_eq!(body["top_k"], 30);
        assert_eq!(body["stream"], false);
        assert_eq!(body["response_format"], "wav");
        assert_eq!(body["references"][0]["data"], "UklGRg==");
        assert_eq!(body["references"][0]["media_type"], "audio/wav");
        assert!(!body["references"][0]["data"].as_str().unwrap().starts_with("data:"));

        assert!(looks_unspeakable_raw_output("```rust\nfn main() {}\n```"));
        assert!(looks_unspeakable_raw_output("{\"status\":\"ok\"}"));
        assert!(!looks_unspeakable_raw_output("All set — your tests are green."));
        assert!(is_safe_voice_id("alex-ptbr"));
        assert!(!is_safe_voice_id("../etc/passwd"));
    }

    #[tokio::test]
    async fn live_voice_session_enforces_conscious_speech_inline_drama3_and_silent_commentary() {
        let tmp = std::env::temp_dir().join(format!("alv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // Write a tiny valid lossless 44.1 kHz WAV reference + verbatim transcript.
        let ref_samples: Vec<i16> = (0..441).map(|i| ((i as f32 * 0.1).sin() * 4000.0) as i16).collect();
        let ref_wav = encode_mono_wav_16bit(&ref_samples, 44_100);
        std::fs::write(tmp.join("alex-ptbr.wav"), &ref_wav).unwrap();
        std::fs::write(tmp.join("alex-ptbr.txt"), "Oi! Tudo certo por aqui.").unwrap();

        let tts_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tts_hits_srv = Arc::clone(&tts_hits);
        let saw_inline_ref = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_inline_ref_srv = Arc::clone(&saw_inline_ref);
        let mock_wav = encode_mono_wav_16bit(&vec![1200i16; 4410], 44_100); // 100 ms @ 44.1 kHz
        let mock_wav_c = mock_wav.clone();

        let mock_url = spawn_mock_http_server(move |head, body| {
            let body_val: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
            if head.starts_with("POST /v1/audio/speech") {
                tts_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let ok_params = body_val["temperature"] == 1.0
                    && body_val["top_p"] == 0.9
                    && body_val["top_k"] == 30
                    && body_val["stream"] == false
                    && body_val["response_format"] == "wav"
                    && body_val["references"][0]["media_type"] == "audio/wav"
                    && !body_val["references"][0]["data"]
                        .as_str()
                        .unwrap_or("")
                        .starts_with("data:");
                if ok_params {
                    saw_inline_ref_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                (200, "audio/wav", mock_wav_c.clone())
            } else {
                // Conscious LLM returns `speak` tool call.
                let reply = json!({
                    "id": "cmpl_live_1",
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "call_speak_1",
                                "type": "function",
                                "function": {
                                    "name": "speak",
                                    "arguments": "{\"text\":\"Tudo certo por aqui!\",\"expression\":\"warm\"}"
                                }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                });
                (200, "application/json", serde_json::to_vec(&reply).unwrap())
            }
        })
        .await;

        let cfg = LiveVoiceConfig {
            llm_base_url: format!("{mock_url}/v1"),
            llm_model: "alex-voice".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: Some(format!("{mock_url}/v1/audio/speech")),
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: Some(tmp.clone()),
            output_sample_rate: 24_000,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        };

        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_live_voice_session(cfg, in_rx, out_tx));

        // 1. session.started arrives first.
        let started = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(started["type"], "session.started");

        // 2. session.update forwards voice=alex-ptbr cleanly.
        in_tx
            .send(json!({
                "type": "session.update",
                "session": { "voice": "alex-ptbr", "instructions": "Be brief." }
            }))
            .unwrap();
        let updated = tokio::time::timeout(Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated["type"], "session.updated");
        assert_eq!(updated["session"]["voice"], "alex-ptbr");

        // 3. `commentary` channel MUST remain 100% silent (0 TTS calls, 0 unsolicited frames)!
        in_tx
            .send(json!({
                "type": "session.context.append",
                "channel": "commentary",
                "content": [{ "type": "input_text", "text": "User opened a JSON file." }]
            }))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(tts_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 4. `speakable` channel triggers conscious `speak` -> Drama 3 44.1kHz -> resampled 24kHz PCM16!
        in_tx
            .send(json!({
                "type": "session.context.append",
                "channel": "speakable",
                "content": [{ "type": "input_text", "text": "Oi Alex, tudo bem?" }]
            }))
            .unwrap();

        let mut saw_transcript = false;
        let mut saw_audio_24k = false;
        let mut saw_turn_done = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && !saw_turn_done {
            let ev = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            match ev["type"].as_str() {
                Some("output_transcript.added") => {
                    assert_eq!(ev["item"]["text"], "Tudo certo por aqui!");
                    saw_transcript = true;
                }
                Some("output_audio.delta") => {
                    assert_eq!(ev["sample_rate"], 24_000);
                    assert!(!ev["audio"].as_str().unwrap_or("").is_empty());
                    saw_audio_24k = true;
                }
                Some("turn.done") => {
                    assert_eq!(ev["turn"]["role"], "assistant");
                    saw_turn_done = true;
                }
                _ => {}
            }
        }

        assert!(saw_transcript && saw_audio_24k && saw_turn_done);
        assert!(saw_inline_ref.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(tts_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        let _ = in_tx.send(json!({ "type": "session.close" }));
        let _ = task.await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn live_voice_websocket_upgrade_speaks_frameless_bidi() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            let head_end = loop {
                let n = sock.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p;
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]);
            let key = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_string())
                })
                .unwrap();
            let cfg = LiveVoiceConfig {
                llm_base_url: "http://127.0.0.1:9/v1".into(),
                llm_model: "alex-voice".into(),
                api_key_env: None,
                allow_unauthenticated: true,
                tts_url: None,
                stt_url: None,
                stt_model: "whisper-1".into(),
                voice_dir: None,
                output_sample_rate: 24_000,
                audio_gate_profile: None,
                audio_gate_policy: ModelLicensePolicy::default(),
                blind_ab_config_path: None,
                blind_ab_log_path: None,
            };
            serve_live_voice_websocket(cfg, sock, &key).await;
        });

        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/v1/live"))
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let v1: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
        assert_eq!(v1["type"], "session.started");

        ws.send(WsMessage::Text(
            json!({ "type": "session.update", "session": { "voice": "alex-es" } })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let v2: Value = serde_json::from_str(second.to_text().unwrap()).unwrap();
        assert_eq!(v2["type"], "session.updated");
        assert_eq!(v2["session"]["voice"], "alex-es");

        ws.send(WsMessage::Text(json!({ "type": "session.close" }).to_string().into()))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(3), srv).await;
    }

    #[test]
    fn voice_decision_payload_disables_thinking_with_headroom() {
        let cfg = LiveVoiceConfig {
            llm_base_url: "http://127.0.0.1:8000/v1".into(),
            llm_model: "alex".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: None,
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        };
        let payload = build_voice_decision_payload(
            &cfg,
            vec![json!({ "role": "user", "content": "Hello" })],
            true,
        );
        assert_eq!(payload["max_tokens"], 384);
        assert_eq!(payload["chat_template_kwargs"]["enable_thinking"], false);
        assert_eq!(payload["tool_choice"], "auto");
        assert_eq!(payload["stream"], false);
    }

    #[tokio::test]
    async fn drama3_tts_retries_once_on_dropped_connection_and_sanitizes_errors() {
        ensure_rustls_provider();
        let wav_ok = encode_mono_wav_16bit(&vec![1200i16; 882], 44_100);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let wav_bg = wav_ok.clone();

        let srv = tokio::spawn(async move {
            for idx in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                if idx == 0 {
                    // Simulate uvicorn closing an idle keep-alive socket abruptly before responding.
                    drop(sock);
                } else {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        wav_bg.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&wav_bg).await;
                }
            }
        });

        let http = reqwest::Client::builder()
            .pool_idle_timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let url = format!("http://{addr}/v1/audio/speech");
        let (pcm, rate) = synthesize_drama3_pcm(&http, &url, "Hello again.", None, 24_000)
            .await
            .expect("retry after stale socket drop should succeed");
        assert_eq!(rate, 24_000);
        assert!(!pcm.is_empty());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        let _ = srv.await;

        // Now hit a dead port and confirm the error message NEVER leaks internal URL/host/port.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_url = format!("http://{dead_addr}/v1/audio/speech");
        let err = synthesize_drama3_pcm(&http, &dead_url, "Hello.", None, 24_000)
            .await
            .expect_err("closed port must fail");
        assert!(
            !err.contains("127.0.0.1") && !err.contains("http://") && !err.contains(&dead_addr.port().to_string()),
            "sanitized error must not leak internal URL/host/port: {err}"
        );
    }

    #[tokio::test]
    async fn voice_brain_emits_expression_updated_and_applies_drama3_tag() {
        ensure_rustls_provider();
        let tools = build_voice_tools(false);
        let enum_vals = tools[0]["function"]["parameters"]["properties"]["expression"]["enum"]
            .as_array()
            .expect("speak.expression must expose canonical closed enum");
        assert_eq!(enum_vals.len(), 7);
        assert!(enum_vals.iter().any(|v| v == "pleased"));
        assert!(enum_vals.iter().any(|v| v == "delighted"));

        let wav_ok = encode_mono_wav_16bit(&vec![900i16; 882], 44_100);
        let tts_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tts_addr = tts_listener.local_addr().unwrap();
        let seen_tts_input = Arc::new(Mutex::new(String::new()));
        let seen_bg = Arc::clone(&seen_tts_input);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = tts_listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body)) = req.split_once("\r\n\r\n")
                    && let Ok(v) = serde_json::from_str::<Value>(body)
                    && let Some(inp) = v.get("input").and_then(Value::as_str)
                {
                    *seen_bg.lock().await = inp.to_string();
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    wav_ok.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&wav_ok).await;
            }
        });

        let http = reqwest::Client::new();
        let cfg = LiveVoiceConfig {
            llm_base_url: "http://127.0.0.1:9/v1".into(),
            llm_model: "alex".into(),
            api_key_env: None,
            allow_unauthenticated: true,
            tts_url: Some(format!("http://{tts_addr}/v1/audio/speech")),
            stt_url: None,
            stt_model: "whisper-1".into(),
            voice_dir: None,
            output_sample_rate: 24_000,
            audio_gate_profile: None,
            audio_gate_policy: ModelLicensePolicy::default(),
            blind_ab_config_path: None,
            blind_ab_log_path: None,
        };
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let ttft_slot = Arc::new(std::sync::atomic::AtomicU64::new(0));
        speak_and_emit(
            &http,
            &cfg,
            None,
            "Everything is ready whenever you are.",
            Some(Expression::Pleased),
            Some(0.8),
            24_000,
            &out_tx,
            &cancel_rx,
            false,
            &ttft_slot,
            std::time::Instant::now(),
        )
        .await;
        drop(out_tx);

        let mut saw_expr = false;
        let mut saw_clean_transcript = false;
        while let Some(ev) = out_rx.recv().await {
            if ev["type"] == "expression.updated" {
                assert_eq!(ev["expression"], "pleased");
                assert_eq!(ev["intensity"], 0.8);
                assert_eq!(ev["source"], "voice");
                saw_expr = true;
            } else if ev["type"] == "output_transcript.added" {
                assert_eq!(ev["item"]["text"], "Everything is ready whenever you are.");
                saw_clean_transcript = true;
            }
        }
        assert!(saw_expr && saw_clean_transcript);
        assert_eq!(
            seen_tts_input.lock().await.as_str(),
            "(warm) Everything is ready whenever you are."
        );
    }
}
