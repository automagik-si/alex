//! Gemini Live backend (Developer API, BidiGenerateContent over WebSocket) behind the
//! session port.
//!
//! Contract (council/17 §1): send `setup` with AUDIO response modality and output audio
//! transcription, await `setupComplete`, then `clientContent` text turns. The server streams
//! `serverContent`: 24 kHz s16le PCM in `modelTurn.parts[].inlineData`, the spoken text in
//! `outputTranscription`, and `interrupted` / `turnComplete` to end a turn. No affective or
//! thinking flags (3.8 removed `enable_affective_dialog` and does not support `thinking_level`).
//! Proactive audio: the 3.8 model card says it is permanently enabled and that
//! `proactive_audio: false` is an error, while the Live capabilities guide documents
//! `proactivity.proactiveAudio` on v1beta (not for 3.1). RTH sent no proactivity field before
//! council/32, so the trial says nothing about it; the field is sent only when
//! `RTH_GEMINI_PROACTIVE=1` (or the build knob), after a setup probe against the exact model.
//!
//! Turn-taking knobs (council/32, each separately toggled, each named in the `gemini ready`
//! log line with the setup's hash):
//! - `RTH_GEMINI_VAD` = `server` (default: no `realtimeInputConfig`, the provider's own
//!   defaults). `low-v1` sends `realtimeInputConfig.automaticActivityDetection` with
//!   START_SENSITIVITY_LOW, 300 ms prefix padding and 900 ms silence; measured live in council/32
//!   it detected 3 of 12 scripted utterances (the default: most of them), so it is NOT the
//!   default. `silence-v1` sends only `silenceDurationMs: 900` (fewer replies that start while
//!   the user pauses mid-sentence; not yet measured live). Trial knobs: they affect turn starts
//!   and completion, not echo, and not who was addressed.
//! - `RTH_GEMINI_POLICY` = `ptbr-addressee-v1` (default): a versioned system instruction:
//!   reply only when addressed, stay silent in side conversations (including a phone on
//!   speaker, and while RTH itself is speaking), Brazilian Portuguese by default, follow an
//!   explicit language switch, be brief. A SOFT policy: instruction compliance is not a hard
//!   gate. `none` sends none. After it comes the persona slot (persona.rs): the shared RTH
//!   persona by default, or `RTH_GEMINI_SYSTEM` in its place (where it was always appended).
//!   `RTH_GEMINI_PERSONA` = `rth-persona-v2` (default) | `rth-persona-v1` | `none`; `none` leaves
//!   the slot empty: with no extra text that is exactly the setup measured in council/32 (setup
//!   id `b1e6d74d6e933ad7`).
//! - Language: no `speechConfig.languageCode` (native-audio models choose the language and do
//!   not support an explicit code). `RTH_GEMINI_TRANSCRIPTION_LANGS=pt-BR` adds
//!   `inputAudioTranscription.languageCodes` (transcription hints only; off unless probed).
//!
//! Each knob also has a compile-time default (`RTH_BUILD_GEMINI_<KNOB>`), which becomes part of
//! the artifact's identity, because a deployed box passes no environment to the agent.
//!
//! Provider VAD: the server's `voiceActivity` messages (ACTIVITY_START / ACTIVITY_END) are
//! reported as signals `voice_activity_start` / `voice_activity_end`, so the host can act on
//! the provider's own speech detection (it flushes a finished reply's tail on it).
//!
//! Input utterances (council/54 lane C finding): Gemini documents `inputTranscription.finished`
//! but does not send it in practice, so an utterance that waited for it absorbed every part of a
//! session. An utterance now also ends at a provider turn boundary: the provider's own
//! ACTIVITY_START (the user starts speaking again), or, in a session that has reported no voice
//! activity, a model turn's end (`turnComplete` / `interrupted`). The next part opens a new
//! utterance whose first part says `boundary: "provider_turn"`. Parts stay unassociated: a
//! boundary is not a link to any response. With voice activity, a barge-in's own speech is not
//! split by the `interrupted` it causes; without it, a late tail after a model turn's end gets
//! its own utterance. Such a boundary is DISPLAY segmentation only (Astra A-R6): the segment
//! after it may begin mid-utterance, so the fold marks its speech turn `boundary:
//! provider_turn` and restore never selects it, even if the provider finishes it.
//!
//! Turn attribution: the server runs one model turn at a time, in the order turns were sent,
//! so output belongs to the oldest open turn. A new text while a turn is open makes the
//! server interrupt it (`interrupted`), which ends that response as cancelled.
//!
//! Voice: microphone PCM goes out as `realtimeInput.audio` (16 kHz s16le) and a pause as
//! `realtimeInput.audioStreamEnd`. The server's automatic activity detection decides when the
//! user finished and starts a model turn by itself, so output that arrives with no open turn
//! opens a provider turn (`Output::Opened`, id `<prefix><n>`). User speech while a turn plays
//! makes the server send `interrupted`. Both signals are reported as `Output::Signal`, apart
//! from the local terminal. Text and realtime audio are not ordered against each other by
//! the API; a session should use one of them at a time.
//!
//! Cancel is a local fence: the response ends `cancelled` at once and every later chunk the
//! server still sends for that turn is counted and dropped, never forwarded. The provider
//! has no per-turn cancel message for text turns, so its generation runs out to its own
//! `turnComplete` (logged with the drop counts and how long it took).
//!
//! Credentials: the key goes in the `x-goog-api-key` header, never the URL. Inside the
//! microVM, `GEMINI_API_KEY` holds only a microsandbox placeholder that the host's TLS proxy
//! swaps for the real key on the way to generativelanguage.googleapis.com. This module never
//! logs the header value.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use alex_protocol::ResponseStatus;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use crate::backend::{Cap, Capabilities, Command, Evidence, Flags, Heard, Output, Session};

pub const DEFAULT_URL: &str =
    "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";
pub const DEFAULT_MODEL: &str = "gemini-3.8-live";
/// Output PCM rate when the server's mime type does not say (`audio/pcm;rate=24000`).
pub const OUTPUT_RATE: u32 = 24_000;

const SETUP_TIMEOUT: Duration = Duration::from_secs(15);
/// An open turn with no server message for this long is failed and the socket replaced.
const TURN_STALL: Duration = Duration::from_secs(45);
/// Texts sent before the first setup completes wait at most this long.
const READY_WAIT: Duration = Duration::from_secs(20);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The versioned addressee + language policy (a soft policy; council/32).
pub const POLICY_PTBR_ADDRESSEE_V1: &str = "[rth-voice-policy ptbr-addressee-v1]
You are RTH, a voice assistant. You hear a room: the user may also be talking with other people there, or with someone on a phone call on speaker, and you may hear them while you are speaking.
Reply only when the user is talking to you: they call you by name (RTH), ask you something directly, or continue an exchange they are clearly having with you. When the speech belongs to a conversation with someone else, or you are not sure it is meant for you, stay silent: produce no audio at all, not even a short acknowledgement. Never answer a voice that is not the user's (for example the other side of a phone call) unless the user asks you to.
Speak Brazilian Portuguese (pt-BR) by default. Reply in the language the user speaks to you; when the user asks you to switch language, switch, and switch back when asked. Do not answer in Spanish unless the user speaks Spanish to you.
Be brief: one or two short sentences, unless the user asks for more.";

/// Automatic activity detection settings, by knob name.
pub fn vad_config(knob: &str) -> Option<Value> {
    match knob {
        "silence-v1" => Some(json!({ "automaticActivityDetection": { "disabled": false, "silenceDurationMs": 900 } })),
        "low-v1" => Some(json!({
            "automaticActivityDetection": {
                "disabled": false,
                "startOfSpeechSensitivity": "START_SENSITIVITY_LOW",
                "prefixPaddingMs": 300,
                "silenceDurationMs": 900,
            }
        })),
        _ => None,
    }
}

pub struct Config {
    pub url: String,
    pub model: String,
    /// Sent as `x-goog-api-key`. In the guest this is a placeholder; see the module docs.
    api_key: Option<String>,
    /// Extra trust anchors (PEM), e.g. the microsandbox interception CA.
    pub ca_file: Option<String>,
    pub system_instruction: Option<String>,
    pub resumption: bool,
    pub compression: bool,
    /// Prefix for provider-opened response ids; the runtime sets it to `<boot id>-v`.
    pub response_prefix: String,
    /// `server` | `silence-v1` | `low-v1` (see the module docs).
    pub vad: String,
    /// `ptbr-addressee-v1` | `none`.
    pub policy: String,
    /// Send `proactivity.proactiveAudio: true`.
    pub proactive: bool,
    /// `inputAudioTranscription.languageCodes` hints (empty: none).
    pub transcription_langs: Vec<String>,
    /// The named persona (persona.rs) for the slot when no extra text replaces it: default
    /// `rth-persona-v2`; `rth-persona-v1`; `none`.
    pub persona: &'static str,
}

impl Config {
    /// `RTH_GEMINI_URL`, `RTH_GEMINI_MODEL`, `GEMINI_API_KEY`, `RTH_CA_FILE`,
    /// `RTH_GEMINI_SYSTEM`, `RTH_GEMINI_PERSONA=none`, `RTH_GEMINI_RESUMPTION=0`,
    /// `RTH_GEMINI_COMPRESSION=0`.
    pub fn from_env() -> Result<Self> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let url = var("RTH_GEMINI_URL").unwrap_or_else(|| DEFAULT_URL.to_string());
        let api_key = var("GEMINI_API_KEY");
        if api_key.is_none() && url.starts_with("wss://generativelanguage.googleapis.com") {
            bail!("RTH_BACKEND=gemini needs GEMINI_API_KEY (in the guest: the microsandbox placeholder)");
        }
        Ok(Self {
            url,
            model: var("RTH_GEMINI_MODEL").unwrap_or_else(|| DEFAULT_MODEL.to_string()),
            api_key,
            ca_file: var("RTH_CA_FILE"),
            // A build may bake its own default instruction (`RTH_BUILD_GEMINI_SYSTEM` at compile
            // time): part of that artifact's identity, so its hash differs from other builds.
            system_instruction: var("RTH_GEMINI_SYSTEM").or_else(|| option_env!("RTH_BUILD_GEMINI_SYSTEM").map(str::to_string)),
            resumption: var("RTH_GEMINI_RESUMPTION").as_deref() != Some("0"),
            compression: var("RTH_GEMINI_COMPRESSION").as_deref() != Some("0"),
            response_prefix: "v".into(),
            vad: var("RTH_GEMINI_VAD").or_else(|| option_env!("RTH_BUILD_GEMINI_VAD").map(str::to_string)).unwrap_or_else(|| "server".into()),
            policy: var("RTH_GEMINI_POLICY").or_else(|| option_env!("RTH_BUILD_GEMINI_POLICY").map(str::to_string)).unwrap_or_else(|| "ptbr-addressee-v1".into()),
            proactive: var("RTH_GEMINI_PROACTIVE").or_else(|| option_env!("RTH_BUILD_GEMINI_PROACTIVE").map(str::to_string)).as_deref() == Some("1"),
            transcription_langs: var("RTH_GEMINI_TRANSCRIPTION_LANGS")
                .or_else(|| option_env!("RTH_BUILD_GEMINI_TRANSCRIPTION_LANGS").map(str::to_string))
                .map(|v| v.split(',').map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
                .unwrap_or_default(),
            persona: crate::persona::parse(var("RTH_GEMINI_PERSONA").or_else(|| option_env!("RTH_BUILD_GEMINI_PERSONA").map(str::to_string)).as_deref())
                .map_err(|e| anyhow::anyhow!("RTH_GEMINI_PERSONA: {e}"))?,
        })
    }

    /// The knobs as one line for the `gemini ready` log.
    pub fn knobs(&self) -> String {
        format!(
            "vad={} policy={} proactive={} transcription_langs={} system_extra={} persona={}",
            self.vad,
            self.policy,
            self.proactive,
            if self.transcription_langs.is_empty() { "-".into() } else { self.transcription_langs.join(",") },
            self.system_instruction.is_some(),
            crate::persona::persona_name(self.system_instruction.as_deref(), self.persona)
        )
    }

    #[cfg(test)]
    pub fn for_test(url: String) -> Self {
        Self {
            url,
            model: DEFAULT_MODEL.into(),
            api_key: Some("test-placeholder".into()),
            ca_file: None,
            system_instruction: None,
            resumption: true,
            compression: false,
            response_prefix: "v".into(),
            vad: "server".into(),
            policy: "ptbr-addressee-v1".into(),
            proactive: false,
            transcription_langs: Vec::new(),
            persona: crate::persona::DEFAULT_PERSONA,
        }
    }
}

/// The setup message: the whole model configuration, validated by `setupComplete`.
pub fn setup_message(cfg: &Config, resume_handle: Option<&str>) -> Value {
    let mut setup = json!({
        "model": format!("models/{}", cfg.model),
        "generationConfig": { "responseModalities": ["AUDIO"] },
        "outputAudioTranscription": {},
        "inputAudioTranscription": {},
    });
    if !cfg.transcription_langs.is_empty() {
        setup["inputAudioTranscription"] = json!({ "languageCodes": cfg.transcription_langs });
    }
    if let Some(rt) = vad_config(&cfg.vad) {
        setup["realtimeInputConfig"] = rt;
    }
    if cfg.proactive {
        setup["proactivity"] = json!({ "proactiveAudio": true });
    }
    if cfg.resumption {
        setup["sessionResumption"] = match resume_handle {
            Some(h) => json!({ "handle": h }),
            None => json!({}),
        };
    }
    if cfg.compression {
        setup["contextWindowCompression"] = json!({ "slidingWindow": {} });
    }
    let policy = match cfg.policy.as_str() {
        "ptbr-addressee-v1" => Some(POLICY_PTBR_ADDRESSEE_V1),
        _ => None,
    };
    // The persona slot (persona.rs): the shared default unless RTH_GEMINI_SYSTEM replaces it.
    if let Some(text) = crate::persona::system_instruction(policy, cfg.system_instruction.as_deref(), cfg.persona) {
        setup["systemInstruction"] = json!({ "parts": [{ "text": text }] });
    }
    json!({ "setup": setup })
}

/// SHA-256 of the setup without the resumption handle: the configuration's identity.
pub fn setup_identity(cfg: &Config) -> String {
    use sha2::Digest;
    let v = setup_message(cfg, None);
    let digest = sha2::Sha256::digest(v.to_string().as_bytes());
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

pub fn text_turn(text: &str) -> Value {
    json!({ "clientContent": { "turns": [{ "role": "user", "parts": [{ "text": text }] }], "turnComplete": true } })
}

/// One chunk of microphone audio as realtime input. The rate rides in the mime type.
pub fn audio_input(pcm: &[u8], sample_rate: u32) -> Value {
    let data = base64::engine::general_purpose::STANDARD.encode(pcm);
    json!({ "realtimeInput": { "audio": { "data": data, "mimeType": format!("audio/pcm;rate={sample_rate}") } } })
}

/// The microphone paused or ended: lets the server's activity detection flush.
pub fn audio_stream_end() -> Value {
    json!({ "realtimeInput": { "audioStreamEnd": true } })
}

/// One server message, reduced to what the session acts on.
#[derive(Debug, Default, PartialEq)]
pub struct ServerMsg {
    pub setup_complete: bool,
    /// (sample rate, PCM bytes) per audio part, in order.
    pub audio: Vec<(u32, Vec<u8>)>,
    pub transcript: Option<String>,
    /// What the server heard the user say (`inputTranscription.text`).
    pub input_transcript: Option<String>,
    /// `inputTranscription.finished`, only when the server sent it.
    pub input_finished: Option<bool>,
    pub interrupted: bool,
    pub turn_complete: bool,
    pub generation_complete: bool,
    pub go_away: Option<String>,
    /// A new resumable handle.
    pub resume_handle: Option<String>,
    pub total_tokens: Option<u64>,
    /// `voiceActivity.type` (the provider VAD): ACTIVITY_START / ACTIVITY_END / other.
    pub voice_activity: Option<String>,
    /// Keys we do not act on, for one diagnostic log line.
    pub other: Vec<String>,
}

pub fn parse_server(bytes: &[u8]) -> Result<ServerMsg> {
    let v: Value = serde_json::from_slice(bytes).context("server message is not JSON")?;
    let obj = v.as_object().context("server message is not an object")?;
    let mut m = ServerMsg::default();
    for (key, val) in obj {
        match key.as_str() {
            "setupComplete" => m.setup_complete = true,
            "serverContent" => {
                if let Some(parts) = val.pointer("/modelTurn/parts").and_then(Value::as_array) {
                    for part in parts {
                        let Some(inline) = part.get("inlineData") else { continue };
                        let mime = inline.get("mimeType").and_then(Value::as_str).unwrap_or("");
                        if !mime.starts_with("audio/pcm") {
                            m.other.push(format!("inlineData {mime}"));
                            continue;
                        }
                        let data = inline.get("data").and_then(Value::as_str).unwrap_or("");
                        let pcm = base64::engine::general_purpose::STANDARD.decode(data).context("audio part is not base64")?;
                        m.audio.push((rate_of(mime), pcm));
                    }
                }
                m.transcript = val.pointer("/outputTranscription/text").and_then(Value::as_str).map(str::to_string);
                m.input_transcript = val.pointer("/inputTranscription/text").and_then(Value::as_str).map(str::to_string);
                m.input_finished = val.pointer("/inputTranscription/finished").and_then(Value::as_bool);
                m.interrupted = val.get("interrupted").and_then(Value::as_bool).unwrap_or(false);
                m.turn_complete = val.get("turnComplete").and_then(Value::as_bool).unwrap_or(false);
                m.generation_complete = val.get("generationComplete").and_then(Value::as_bool).unwrap_or(false);
            }
            "goAway" => m.go_away = Some(val.get("timeLeft").and_then(Value::as_str).unwrap_or("?").to_string()),
            "sessionResumptionUpdate" => {
                let resumable = val.get("resumable").and_then(Value::as_bool).unwrap_or(false);
                let handle = val.get("newHandle").and_then(Value::as_str).filter(|h| !h.is_empty());
                if resumable {
                    m.resume_handle = handle.map(str::to_string);
                }
            }
            "usageMetadata" => m.total_tokens = val.get("totalTokenCount").and_then(Value::as_u64),
            "voiceActivity" => {
                let ty = val.get("type").or_else(|| val.get("voiceActivityType")).and_then(Value::as_str).unwrap_or("TYPE_UNSPECIFIED");
                m.voice_activity = Some(ty.to_string());
            }
            other => m.other.push(other.to_string()),
        }
    }
    Ok(m)
}

fn rate_of(mime: &str) -> u32 {
    mime.split(';').find_map(|p| p.trim().strip_prefix("rate=")).and_then(|r| r.parse().ok()).unwrap_or(OUTPUT_RATE)
}

pub fn connect(cfg: Config) -> Session {
    let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(64);
    let (out_tx, out_rx) = mpsc::channel::<Output>(1024);
    tokio::spawn(run(cfg, cmd_rx, out_tx));
    Session {
        caps: Capabilities {
            name: "gemini-live@v1",
            cancel: true,
            audio_in: true,
            audio_out: true,
            opened_policy: "provider:gemini-auto-vad@v1",
            restore: crate::context::BackendKind::Gemini,
            flags: Flags {
                // No per-turn cancel or truncate (the module docs; council/24 #4); setup-only config.
                explicit_replies: Cap::No(Evidence::Documented),
                live_turn_options: Cap::No(Evidence::Documented),
                native_resumption: Cap::Yes(Evidence::Documented),
                dynamic_tools: Cap::No(Evidence::Documented),
                truncate: Cap::No(Evidence::Documented),
                ..Flags::UNKNOWN
            },
        },
        commands: cmd_tx,
        outputs: out_rx,
    }
}

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// One sent turn awaiting the server's end of it.
struct Turn {
    response_id: String,
    /// Set when the client cancelled: the response already ended; the server's tail is dropped.
    cancelled_at: Option<Instant>,
    dropped_audio: u64,
    dropped_text: u64,
}

/// Why a connected session ended.
enum End {
    /// The agent is shutting down (command channel closed).
    Shutdown,
    /// Replace the socket (GoAway honoured, stall, close or error); `detail` is logged.
    Reconnect(String),
}

struct State {
    cfg: Config,
    out: mpsc::Sender<Output>,
    /// Server output belongs to the front turn.
    turns: VecDeque<Turn>,
    /// Texts received before any session was ready: (request, response, text, received at).
    waiting: VecDeque<(String, String, String, Instant)>,
    resume_handle: Option<String>,
    generation: u64,
    /// After `interrupted`, a bare `turnComplete` may close the same interrupted turn.
    after_interrupt: bool,
    go_away: bool,
    /// Provider-opened turns so far (numbers their response ids).
    opened: u64,
    /// Microphone chunks that arrived with no live socket: dropped, never queued, since
    /// stale speech is worse than a gap. Logged once the next session is ready.
    audio_dropped_offline: u64,
    /// The open input utterance: (locally minted id, next part number).
    utterance: Option<(String, u64)>,
    utterances: u64,
    /// How the next utterance begins when its predecessor's `finished` was never observed:
    /// `local` (a safety bound or a new socket) or `provider_turn` (a provider turn boundary).
    next_boundary: Option<&'static str>,
    /// This session has reported provider voice activity (then only ACTIVITY_START splits).
    activity_seen: bool,
    /// Restored turns to send as history on the first provider session (boot restore).
    history: Option<Vec<crate::context::Turn>>,
    /// A provider session was ready before (so a later one without resumption lost context).
    had_session: bool,
}

/// An utterance with no provider `finished` after this many parts is split locally.
const MAX_UTTERANCE_PARTS: u64 = 256;
/// At most this many bytes of restored text are sent as history (latest turns kept).
const MAX_HISTORY_BYTES: usize = 16 * 1024;

/// What `history_message` sent and what it left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistorySent {
    pub turns: u64,
    pub bytes: u64,
    /// Turns left out by policy: cancelled or failed reply fragments and unfinished speech.
    pub omitted: u64,
    /// Older turns left out by the provider-history bound (`MAX_HISTORY_BYTES`), separate
    /// from the fold's own bound.
    pub truncated: u64,
}

/// The restored turns as one `clientContent` that only appends to the context:
/// `turnComplete: false` asks for no generation (the official Live reference: the server
/// waits for more input). Restore policy (brain:125): only settled turns go back, as plain
/// `user` / `model` text: typed and command inputs, speech whose provider transcription
/// finished, and replies that completed. Cancelled or failed reply fragments and unfinished
/// speech are omitted and counted, never relabelled; then the newest turns that fit in
/// `MAX_HISTORY_BYTES` are kept and the older ones counted as truncated.
pub fn history_message(turns: &[crate::context::Turn]) -> (Value, HistorySent) {
    let (kept, sent) = settled_history(turns);
    let kept: Vec<Value> = kept
        .iter()
        .map(|t| json!({ "role": if t.role == "model" { "model" } else { "user" }, "parts": [{ "text": t.text }] }))
        .collect();
    (json!({ "clientContent": { "turns": kept, "turnComplete": false } }), sent)
}

/// The restore policy of every text-history backend (above): the settled turns that fit in
/// `MAX_HISTORY_BYTES`, oldest first, and the counts of what was left out.
pub fn settled_history(turns: &[crate::context::Turn]) -> (Vec<&crate::context::Turn>, HistorySent) {
    let settled: Vec<_> = turns
        .iter()
        .filter(|t| match t.role.as_str() {
            "model" => t.status.as_deref() == Some("completed"),
            // Speech whose beginning is uncertain (Astra A-R6) is never restored, even when
            // the provider finished it: it may be only the tail of an utterance.
            _ => t.kind != "speech" || (t.finished == Some(true) && t.boundary.is_none()),
        })
        .collect();
    let omitted = (turns.len() - settled.len()) as u64;
    let mut kept = Vec::new();
    let mut bytes = 0usize;
    for t in settled.iter().rev() {
        if bytes + t.text.len() > MAX_HISTORY_BYTES {
            break;
        }
        bytes += t.text.len();
        kept.push(*t);
    }
    kept.reverse();
    let sent = HistorySent { turns: kept.len() as u64, bytes: bytes as u64, omitted, truncated: (settled.len() - kept.len()) as u64 };
    (kept, sent)
}

impl State {
    async fn emit(&self, out: Output) {
        let _ = self.out.send(out).await;
    }

    async fn log(&self, level: &'static str, msg: String) {
        self.emit(Output::Log { level, msg }).await;
    }

    async fn fail_open_turns(&mut self, why: &str) {
        while let Some(t) = self.turns.pop_front() {
            if t.cancelled_at.is_none() {
                self.emit(Output::Done { response_id: t.response_id.clone(), status: ResponseStatus::Failed }).await;
                self.log("error", format!("gemini response {} failed: {why}", t.response_id)).await;
            }
        }
    }

    async fn cancel(&mut self, response_id: &str) {
        if let Some(i) = self.waiting.iter().position(|(_, r, _, _)| r == response_id) {
            self.waiting.remove(i);
            self.emit(Output::Done { response_id: response_id.into(), status: ResponseStatus::Cancelled }).await;
            return;
        }
        let Some(turn) = self.turns.iter_mut().find(|t| t.response_id == response_id) else { return };
        if turn.cancelled_at.is_none() {
            turn.cancelled_at = Some(Instant::now());
            self.emit(Output::Done { response_id: response_id.into(), status: ResponseStatus::Cancelled }).await;
        }
    }

    /// Close the front turn with `status` (if it was still live) and log a cancelled tail.
    async fn close_front(&mut self, status: ResponseStatus, how: &str) {
        let Some(t) = self.turns.pop_front() else { return };
        match t.cancelled_at {
            None => self.emit(Output::Done { response_id: t.response_id.clone(), status }).await,
            Some(at) => {
                let msg = format!(
                    "gemini cancelled response {}: server {how} {} ms after cancel; dropped {} audio parts, {} transcript parts",
                    t.response_id,
                    at.elapsed().as_millis(),
                    t.dropped_audio,
                    t.dropped_text
                );
                self.log("info", msg).await;
            }
        }
    }

    /// A provider turn boundary ends the open input utterance (Gemini never sends `finished`
    /// for input transcription in practice, so without this every part of a session joined one
    /// utterance). The next part starts a new one, labelled `boundary: "provider_turn"`.
    fn end_utterance_at_turn(&mut self) {
        if self.utterance.take().is_some() {
            self.next_boundary = Some("provider_turn");
        }
    }

    async fn on_server(&mut self, m: ServerMsg) {
        // An envelope carrying both a voice-activity start and input text is read boundary
        // first: the text opens the new segment, whose beginning is uncertain and therefore
        // never restore-eligible (Astra A-R6); either order would be restore-safe.
        if m.voice_activity.as_deref() == Some("ACTIVITY_START") {
            self.activity_seen = true;
            self.end_utterance_at_turn();
        }
        let has_output = !m.audio.is_empty() || m.transcript.is_some();
        if has_output {
            self.after_interrupt = false;
        }
        if let Some(text) = m.input_transcript.filter(|t| !t.is_empty()) {
            // Boundaries come only from the provider's own `finished` flag (or a local split,
            // labelled). Gemini documents no ordering between input transcription and model
            // turns, so a part is never linked to a response: association stays unknown.
            let boundary = if self.utterance.is_none() { self.next_boundary.take() } else { None };
            let (id, seq) = match self.utterance.take() {
                Some((id, n)) => (id, n),
                None => {
                    self.utterances += 1;
                    (format!("{}u{}", self.cfg.response_prefix.trim_end_matches('v'), self.utterances), 0)
                }
            };
            let finished = m.input_finished;
            if finished != Some(true) {
                if seq + 1 >= MAX_UTTERANCE_PARTS {
                    self.next_boundary = Some("local");
                } else {
                    self.utterance = Some((id.clone(), seq + 1));
                }
            }
            let heard = Heard { utterance_id: Some(id), seq: Some(seq), finished, response_id: None, association: Some("unknown"), boundary };
            self.emit(Output::InputTranscript { text, heard }).await;
        }
        // Output with no open turn: the server started a turn on its own (its activity
        // detection ended the user's speech, or proactive audio). Open a response for it.
        if has_output && self.turns.is_empty() {
            self.opened += 1;
            let response_id = format!("{}{}", self.cfg.response_prefix, self.opened);
            self.emit(Output::Opened { response_id: response_id.clone(), utterance_id: None }).await;
            self.turns.push_back(Turn { response_id, cancelled_at: None, dropped_audio: 0, dropped_text: 0 });
        }
        match self.turns.front_mut() {
            Some(t) if t.cancelled_at.is_some() => {
                t.dropped_audio += m.audio.len() as u64;
                t.dropped_text += m.transcript.is_some() as u64;
            }
            Some(t) => {
                let rid = t.response_id.clone();
                for (sample_rate, pcm) in m.audio {
                    self.emit(Output::Audio { response_id: rid.clone(), sample_rate, pcm }).await;
                }
                if let Some(text) = m.transcript {
                    self.emit(Output::Delta { response_id: rid, text }).await;
                }
            }
            None => {}
        }
        // Usage can arrive with or after the turnComplete it describes, so it is logged as is.
        if let Some(ty) = m.voice_activity.as_deref() {
            let signal = match ty {
                "ACTIVITY_START" => Some("voice_activity_start"),
                "ACTIVITY_END" => Some("voice_activity_end"),
                _ => None,
            };
            match signal {
                Some(signal) => {
                    let rid = self.turns.front().map(|t| t.response_id.clone());
                    self.emit(Output::Signal { response_id: rid, signal }).await;
                }
                None => self.log("debug", format!("gemini voiceActivity of type {ty}")).await,
            }
        }
        if let Some(tokens) = m.total_tokens {
            self.log("info", format!("gemini usage gen={} total_tokens={tokens}", self.generation)).await;
        }
        // Without provider voice activity, a model turn's end is the only turn boundary there is.
        if (m.interrupted || m.turn_complete) && !self.activity_seen {
            self.end_utterance_at_turn();
        }
        if m.interrupted {
            let rid = self.turns.front().map(|t| t.response_id.clone());
            self.emit(Output::Signal { response_id: rid, signal: "interrupted" }).await;
            self.close_front(ResponseStatus::Cancelled, "interrupted").await;
            // A turnComplete in the same message already closed the interrupted turn, so a
            // later bare turnComplete belongs to the next turn and must not be swallowed.
            self.after_interrupt = !m.turn_complete;
        }
        if m.turn_complete {
            if self.after_interrupt && !has_output && !m.interrupted {
                self.after_interrupt = false;
                self.emit(Output::Signal { response_id: None, signal: "turn_complete" }).await;
            } else if !m.interrupted {
                let rid = self.turns.front().map(|t| t.response_id.clone());
                self.emit(Output::Signal { response_id: rid, signal: "turn_complete" }).await;
                self.close_front(ResponseStatus::Completed, "turnComplete").await;
            }
        }
        if let Some(h) = m.resume_handle {
            self.resume_handle = Some(h);
        }
        if let Some(left) = m.go_away {
            self.go_away = true;
            self.log("warn", format!("gemini goAway (timeLeft {left}); reconnecting when idle")).await;
        }
        if !m.other.is_empty() {
            self.log("debug", format!("gemini ignored {:?}", m.other)).await;
        }
    }
}

async fn run(cfg: Config, mut cmd_rx: mpsc::Receiver<Command>, out: mpsc::Sender<Output>) {
    // Trust roots are needed only for TLS; a plain ws:// endpoint (the loopback mock in
    // tests) never reads the system store. wss:// keeps full certificate verification.
    let connector = if cfg.url.starts_with("wss://") {
        let _ = rustls::crypto::ring::default_provider().install_default();
        match tls_connector(cfg.ca_file.as_deref()) {
            Ok(c) => Some(c),
            Err(e) => {
                let _ = out.send(Output::Error { detail: format!("gemini TLS roots: {e:#}") }).await;
                None
            }
        }
    } else {
        None
    };
    let mut st = State {
        cfg,
        out,
        turns: VecDeque::new(),
        waiting: VecDeque::new(),
        resume_handle: None,
        generation: 0,
        after_interrupt: false,
        go_away: false,
        opened: 0,
        audio_dropped_offline: 0,
        utterance: None,
        utterances: 0,
        next_boundary: None,
        activity_seen: false,
        history: None,
        had_session: false,
    };
    let mut backoff = Duration::from_millis(500);
    loop {
        st.generation += 1;
        let opened = Instant::now();
        let dial = Dial {
            url: st.cfg.url.clone(),
            api_key: st.cfg.api_key.clone(),
            setup: setup_message(&st.cfg, st.resume_handle.as_deref()),
        };
        let connected = tokio::select! {
            r = open(dial, connector.clone()) => r,
            // Commands keep flowing while we connect: texts wait, cancels apply.
            closed = drain_while_connecting(&mut st, &mut cmd_rx) => {
                if closed { return; }
                continue;
            }
        };
        let ws = match connected {
            Ok((ws, ws_ms, setup_ms)) => {
                backoff = Duration::from_millis(500);
                let resumed = st.cfg.resumption && st.resume_handle.is_some();
                if st.had_session && !resumed {
                    st.emit(Output::ContextLost { why: format!("provider session gen={} started without resumption", st.generation) }).await;
                }
                st.had_session = true;
                let msg = format!(
                    "gemini ready gen={} model={} ws_connect_ms={ws_ms:.1} setup_ms={setup_ms:.1} setup_to_ready_ms={:.1} resumed={resumed} {} setup_id={}",
                    st.generation,
                    st.cfg.model,
                    opened.elapsed().as_secs_f64() * 1000.0,
                    st.cfg.knobs(),
                    setup_identity(&st.cfg)
                );
                st.log("info", msg).await;
                if st.audio_dropped_offline > 0 {
                    let n = std::mem::take(&mut st.audio_dropped_offline);
                    st.log("warn", format!("gemini dropped {n} microphone chunks while no session was live")).await;
                }
                ws
            }
            Err(e) => {
                let why = format!("{e:#}");
                st.log("error", format!("gemini connect gen={} failed: {why}", st.generation)).await;
                // The provider no longer has the resumable session: retrying the same handle can
                // never succeed (council/32: rth-core looped on it). Start the next one fresh;
                // the ready path reports the lost context.
                if st.resume_handle.is_some() && why.contains("session not found or expired") {
                    st.resume_handle = None;
                    st.log("warn", "gemini resumption handle expired; the next session starts without it".into()).await;
                }
                fail_stale_waiting(&mut st).await;
                let wait = tokio::time::sleep(backoff);
                tokio::pin!(wait);
                loop {
                    tokio::select! {
                        _ = &mut wait => break,
                        cmd = cmd_rx.recv() => match cmd {
                            None => return,
                            Some(cmd) => queue_or_cancel(&mut st, cmd).await,
                        },
                    }
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
                continue;
            }
        };
        match session(&mut st, ws, &mut cmd_rx).await {
            End::Shutdown => return,
            End::Reconnect(why) => {
                st.log("warn", format!("gemini session gen={} ended: {why}", st.generation)).await;
                st.fail_open_turns(&why).await;
                st.after_interrupt = false;
                st.go_away = false;
                // A new socket cannot continue the old one's transcription.
                if st.utterance.take().is_some() {
                    st.next_boundary = Some("local");
                }
                st.activity_seen = false;
            }
        }
    }
}

/// Handle commands until the caller's connect finishes. Returns true when the agent is gone.
async fn drain_while_connecting(st: &mut State, cmd_rx: &mut mpsc::Receiver<Command>) -> bool {
    loop {
        match cmd_rx.recv().await {
            None => return true,
            Some(cmd) => queue_or_cancel(st, cmd).await,
        }
    }
}

async fn queue_or_cancel(st: &mut State, cmd: Command) {
    match cmd {
        Command::UserText { request_id, response_id, text, .. } => {
            st.emit(Output::Started { response_id: response_id.clone(), request_id: request_id.clone() }).await;
            st.waiting.push_back((request_id, response_id, text, Instant::now()));
        }
        Command::Restore { turns } => st.history = Some(turns),
        Command::Cancel { response_id } => st.cancel(&response_id).await,
        Command::Audio { .. } => st.audio_dropped_offline += 1,
        Command::AudioEnd { .. } => {}
        Command::Respond { response_id, .. } => refuse_respond(st, response_id).await,
    }
}

/// Gemini has no explicit replies (its activity detection opens every audio turn).
async fn refuse_respond(st: &mut State, response_id: String) {
    st.emit(Output::Done { response_id: response_id.clone(), status: ResponseStatus::Failed }).await;
    st.log("error", format!("gemini response {response_id} failed: this backend has no explicit replies")).await;
}

async fn fail_stale_waiting(st: &mut State) {
    while st.waiting.front().is_some_and(|(_, _, _, at)| at.elapsed() > READY_WAIT) {
        let (_, rid, _, _) = st.waiting.pop_front().unwrap();
        st.emit(Output::Done { response_id: rid.clone(), status: ResponseStatus::Failed }).await;
        st.log("error", format!("gemini response {rid} failed: no session within {} s", READY_WAIT.as_secs())).await;
    }
}

/// What one connection attempt needs, detached from the session state so commands can be
/// served while it runs.
struct Dial {
    url: String,
    api_key: Option<String>,
    setup: Value,
}

/// Connect and complete setup. Returns the socket, WebSocket connect ms and setup ms.
async fn open(dial: Dial, connector: Option<Connector>) -> Result<(Ws, f64, f64)> {
    let mut req = dial.url.as_str().into_client_request().context("bad RTH_GEMINI_URL")?;
    if let Some(key) = &dial.api_key {
        let mut value = HeaderValue::from_str(key).context("GEMINI_API_KEY is not a valid header value")?;
        value.set_sensitive(true);
        req.headers_mut().insert("x-goog-api-key", value);
    }
    let t0 = Instant::now();
    let (mut ws, _resp) = tokio_tungstenite::connect_async_tls_with_config(req, None, true, connector)
        .await
        .map_err(|e| anyhow::anyhow!("websocket connect: {e}"))?;
    let ws_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let t1 = Instant::now();
    ws.send(Message::text(dial.setup.to_string())).await.context("sending setup")?;
    let deadline = tokio::time::sleep(SETUP_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => bail!("no setupComplete within {} s", SETUP_TIMEOUT.as_secs()),
            msg = ws.next() => {
                let bytes = match msg {
                    None => bail!("closed before setupComplete"),
                    Some(Err(e)) => bail!("before setupComplete: {e}"),
                    Some(Ok(Message::Close(frame))) => bail!("closed before setupComplete: {}", close_reason(frame.as_ref())),
                    Some(Ok(m)) => match payload(m) { Some(b) => b, None => continue },
                };
                if parse_server(&bytes)?.setup_complete {
                    return Ok((ws, ws_ms, t1.elapsed().as_secs_f64() * 1000.0));
                }
            }
        }
    }
}

pub(crate) fn payload(m: Message) -> Option<Vec<u8>> {
    match m {
        Message::Text(t) => Some(t.as_str().as_bytes().to_vec()),
        Message::Binary(b) => Some(b.to_vec()),
        _ => None,
    }
}

pub(crate) fn close_reason(frame: Option<&tokio_tungstenite::tungstenite::protocol::CloseFrame>) -> String {
    match frame {
        Some(f) => format!("{} {}", u16::from(f.code), f.reason.chars().take(300).collect::<String>()),
        None => "no close frame".into(),
    }
}

/// Send pending restored history, if any (the first provider session of the process).
async fn send_history(st: &mut State, ws: &mut Ws) -> Result<(), String> {
    let Some(turns) = st.history.take() else { return Ok(()) };
    if turns.is_empty() {
        return Ok(());
    }
    let (msg, sent) = history_message(&turns);
    if let Err(e) = ws.send(Message::text(msg.to_string())).await {
        st.history = Some(turns);
        return Err(format!("history send failed: {e}"));
    }
    st.emit(Output::ContextInjected { turns: sent.turns, bytes: sent.bytes, omitted: sent.omitted, truncated: sent.truncated }).await;
    Ok(())
}

async fn session(st: &mut State, mut ws: Ws, cmd_rx: &mut mpsc::Receiver<Command>) -> End {
    // Boot restore: the restored turns go first, before any new input, as history only.
    if let Err(e) = send_history(st, &mut ws).await {
        return End::Reconnect(e);
    }
    // Texts that arrived while connecting go out first, in order.
    while let Some((_, rid, text, _)) = st.waiting.pop_front() {
        if let Err(e) = ws.send(Message::text(text_turn(&text).to_string())).await {
            st.emit(Output::Done { response_id: rid, status: ResponseStatus::Failed }).await;
            return End::Reconnect(format!("send failed: {e}"));
        }
        st.turns.push_back(Turn { response_id: rid, cancelled_at: None, dropped_audio: 0, dropped_text: 0 });
    }
    let mut last_progress = Instant::now();
    loop {
        if st.history.is_some()
            && st.turns.is_empty()
            && let Err(e) = send_history(st, &mut ws).await
        {
            return End::Reconnect(e);
        }
        if st.go_away && st.turns.is_empty() {
            let _ = ws.close(None).await;
            return End::Reconnect("goAway honoured while idle".into());
        }
        let stall = tokio::time::sleep_until((last_progress + TURN_STALL).into());
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                None => {
                    let _ = ws.close(None).await;
                    return End::Shutdown;
                }
                Some(Command::Restore { turns }) => {
                    // Arrived on a live session: send it now unless a turn is open (then it
                    // waits for the turn queue to drain, so history never cuts a reply).
                    st.history = Some(turns);
                    if st.turns.is_empty()
                        && let Err(e) = send_history(st, &mut ws).await
                    {
                        return End::Reconnect(e);
                    }
                }
                Some(Command::UserText { request_id, response_id, text, .. }) => {
                    st.emit(Output::Started { response_id: response_id.clone(), request_id }).await;
                    if let Err(e) = ws.send(Message::text(text_turn(&text).to_string())).await {
                        st.emit(Output::Done { response_id, status: ResponseStatus::Failed }).await;
                        return End::Reconnect(format!("send failed: {e}"));
                    }
                    if st.turns.is_empty() {
                        last_progress = Instant::now();
                    }
                    st.turns.push_back(Turn { response_id, cancelled_at: None, dropped_audio: 0, dropped_text: 0 });
                }
                Some(Command::Cancel { response_id }) => st.cancel(&response_id).await,
                Some(Command::Respond { response_id, .. }) => refuse_respond(st, response_id).await,
                Some(Command::Audio { sample_rate, pcm, .. }) => {
                    if let Err(e) = ws.send(Message::text(audio_input(&pcm, sample_rate).to_string())).await {
                        return End::Reconnect(format!("audio send failed: {e}"));
                    }
                }
                Some(Command::AudioEnd { stream_id }) => {
                    if let Err(e) = ws.send(Message::text(audio_stream_end().to_string())).await {
                        return End::Reconnect(format!("audioStreamEnd send failed: {e}"));
                    }
                    st.log("debug", format!("gemini audioStreamEnd sent for {stream_id}")).await;
                }
            },
            msg = ws.next() => {
                let bytes = match msg {
                    None => return End::Reconnect("socket closed".into()),
                    Some(Err(e)) => return End::Reconnect(format!("socket error: {e}")),
                    Some(Ok(Message::Close(frame))) => return End::Reconnect(format!("server closed: {}", close_reason(frame.as_ref()))),
                    Some(Ok(m)) => match payload(m) { Some(b) => b, None => continue },
                };
                last_progress = Instant::now();
                match parse_server(&bytes) {
                    Ok(m) => st.on_server(m).await,
                    Err(e) => st.log("warn", format!("gemini unreadable server message: {e:#}")).await,
                }
            }
            _ = stall, if !st.turns.is_empty() => {
                return End::Reconnect(format!("no server message for {} s with an open turn", TURN_STALL.as_secs()));
            }
        }
    }
}

/// System roots plus, when given, a PEM file of extra anchors (the sandbox's intercept CA).
pub(crate) fn tls_connector(ca_file: Option<&str>) -> Result<Connector> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if let Some(path) = ca_file {
        use rustls_pki_types::pem::PemObject;
        for cert in rustls_pki_types::CertificateDer::pem_file_iter(path).with_context(|| format!("reading {path}"))? {
            roots.add(cert.with_context(|| format!("parsing {path}"))?).with_context(|| format!("adding {path}"))?;
        }
    } else if added == 0 {
        bail!("no system trust anchors found and RTH_CA_FILE unset");
    }
    let config = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    Ok(Connector::Rustls(Arc::new(config)))
}

#[cfg(test)]
pub(crate) mod tests;
