//! Backend session port. A backend is a long-lived session with independent command and
//! event streams, the shape a full-duplex realtime model needs. The fake backend drives
//! the same port so the runtime is exercised before a paid model is attached.

use std::collections::HashMap;
use std::time::Duration;

use alex_protocol::ResponseStatus;

pub use crate::context::Turn;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[derive(Debug)]
pub enum Command {
    /// `context`: the conversation so far (the runtime's journal fold, this input included),
    /// for a backend whose model state is that transcript (the fake). Gemini keeps its own.
    UserText { request_id: String, response_id: String, text: String, context: Vec<Turn> },
    Cancel { response_id: String },
    /// Start an audio reply now (council/41 §7.2): the runtime's Decision admitted an
    /// utterance. Only a backend with `explicit_replies` acts on it; in manual turns it also
    /// commits the admitted input. Nothing in the runtime sends it yet (slice 1 runs mode A,
    /// where the provider opens its own replies), so it is exercised by the adapter tests only.
    #[allow(dead_code)]
    Respond { request_id: String, response_id: String, decision_id: String, utterance_id: Option<String> },
    /// Microphone PCM (mono s16le at `sample_rate`), already validated by the runtime.
    Audio { sample_rate: u32, pcm: Vec<u8> },
    /// The microphone stream ended or paused.
    AudioEnd { stream_id: String },
    /// Boot restore, sent once before any other command: the restored conversation turns.
    /// Model state only; a backend must not act on them (no reply, no effect).
    Restore { turns: Vec<Turn> },
}

/// What the backend adapter knows about one input-transcription part (see the protocol's
/// `InputTranscript`): the locally minted utterance, its part number, the provider's own
/// end flag, and a response link only with real identity evidence.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Heard {
    pub utterance_id: Option<String>,
    pub seq: Option<u64>,
    pub finished: Option<bool>,
    pub response_id: Option<String>,
    pub association: Option<&'static str>,
    pub boundary: Option<&'static str>,
}

#[derive(Debug, PartialEq)]
pub enum Output {
    Started { response_id: String, request_id: String },
    /// The provider began a turn nobody requested by id (its own voice activity detection
    /// heard the user, or proactive speech). The runtime records a Decision for it before
    /// any of its output, then publishes `ResponseStarted`.
    /// `utterance_id` only with identity evidence (never for Gemini or OpenAI Realtime: a
    /// conversation position is not one).
    Opened { response_id: String, utterance_id: Option<String> },
    /// The provider's transcription of the user's speech (a delta).
    InputTranscript { text: String, heard: Heard },
    /// Restored history was handed to the provider: `turns` text turns, `bytes` of text;
    /// `omitted` unsettled turns left out by policy, `truncated` older turns left out by the
    /// provider-history bound.
    ContextInjected { turns: u64, bytes: u64, omitted: u64, truncated: u64 },
    /// The provider's session was replaced without resumption: its context is gone.
    ContextLost { why: String },
    /// A provider turn signal as observed (`interrupted`, `turn_complete`); metadata, so it
    /// passes the runtime's terminal fence.
    Signal { response_id: Option<String>, signal: &'static str },
    /// Spoken-reply text (for a voice model, its output transcription).
    Delta { response_id: String, text: String },
    /// Raw mono s16le PCM at `sample_rate`, any length; the runtime chunks it for the wire.
    Audio { response_id: String, sample_rate: u32, pcm: Vec<u8> },
    Done { response_id: String, status: ResponseStatus },
    /// The detail behind the terminal that follows it (protocol `ResponseDiagnostic`): sent
    /// just BEFORE that response's `Done`, which the runtime journals first, then this, linked
    /// to it. After a terminal (a late provider outcome) it is metadata only. Never a terminal.
    Diagnostic {
        response_id: String,
        session_generation: u64,
        provider_status: Option<String>,
        provider_reason: Option<String>,
        /// `provider` | `local`.
        outcome_source: &'static str,
        local_reason: Option<String>,
    },
    /// Transport and model errors; the fake has none.
    #[allow(dead_code)]
    Error { detail: String },
    /// Session lifecycle the journal should keep (connect, setup timing, GoAway, resumption).
    Log { level: &'static str, msg: String },
}

pub struct Capabilities {
    pub name: &'static str,
    pub cancel: bool,
    pub audio_in: bool,
    pub audio_out: bool,
    /// The Decision policy recorded for a provider-opened response (`Output::Opened`).
    pub opened_policy: &'static str,
    /// What a boot restore can give this backend back.
    pub restore: crate::context::BackendKind,
    /// Declared, not yet gated on by the runtime (each adapter gates its own sends).
    #[allow(dead_code)]
    pub flags: Flags,
}

/// How a capability is known (council/41 §4): documented by the provider, implemented only in
/// a client (Vox), or probed by RTH against the real provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Evidence {
    Documented,
    Client,
    Probed,
}

/// One capability flag with its evidence. Undocumented is `Unknown`, never `No`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Cap {
    Yes(Evidence),
    No(Evidence),
    Unknown,
}

impl Cap {
    /// `yes:documented`, `no:client`, `unknown`, … for log lines and receipts.
    pub fn label(self) -> String {
        let grade = |e: Evidence| match e {
            Evidence::Documented => "documented",
            Evidence::Client => "client",
            Evidence::Probed => "probed",
        };
        match self {
            Cap::Yes(e) => format!("yes:{}", grade(e)),
            Cap::No(e) => format!("no:{}", grade(e)),
            Cap::Unknown => "unknown".into(),
        }
    }
}

/// Vox's wire flags (`vox:Wire.swift:64-100`) plus `truncate` and `truncate_returns_text`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flags {
    /// The client asks for each reply (`response.create`).
    pub explicit_replies: Cap,
    /// Speech detection keeps running while replies wait for the client (`create_response:false`).
    pub deferred_replies: Cap,
    /// Turn detection can change mid-session.
    pub live_turn_options: Cap,
    pub native_resumption: Cap,
    pub dynamic_tools: Cap,
    /// Buffered user audio can be dropped (`input_audio_buffer.clear`).
    pub clears_input: Cap,
    /// The provider deletes the unheard part of a cut reply from its context.
    pub truncate: Cap,
    /// The truncate ack carries the heard transcript.
    pub truncate_returns_text: Cap,
    /// RTH's own client policy, not a provider capability: close a session quiet this long
    /// (seconds). `None`: never (slice 1).
    pub quiet_close_s: Option<u64>,
}

impl Flags {
    /// One `name=label` list, for a ready log line.
    pub fn summary(&self) -> String {
        let quiet = self.quiet_close_s.map(|s| s.to_string()).unwrap_or_else(|| "never".into());
        format!(
            "explicit_replies={} deferred_replies={} live_turn_options={} native_resumption={} dynamic_tools={} clears_input={} truncate={} truncate_returns_text={} quiet_close={quiet}",
            self.explicit_replies.label(),
            self.deferred_replies.label(),
            self.live_turn_options.label(),
            self.native_resumption.label(),
            self.dynamic_tools.label(),
            self.clears_input.label(),
            self.truncate.label(),
            self.truncate_returns_text.label()
        )
    }

    pub const UNKNOWN: Flags = Flags {
        explicit_replies: Cap::Unknown,
        deferred_replies: Cap::Unknown,
        live_turn_options: Cap::Unknown,
        native_resumption: Cap::Unknown,
        dynamic_tools: Cap::Unknown,
        clears_input: Cap::Unknown,
        truncate: Cap::Unknown,
        truncate_returns_text: Cap::Unknown,
        quiet_close_s: None,
    };
}

pub struct Session {
    pub caps: Capabilities,
    pub commands: mpsc::Sender<Command>,
    pub outputs: mpsc::Receiver<Output>,
}

/// The fake's barge-in detector: input at or above this level (RMS, dBFS) ...
pub const BARGE_DBFS: f64 = -40.0;
/// ... for at least this long, consecutively, interrupts its speaking turn.
pub const BARGE_MS: u64 = 60;

/// RMS level of s16le PCM in dBFS (digital silence is -inf).
pub fn rms_dbfs(pcm: &[u8]) -> f64 {
    let n = pcm.len() / 2;
    if n == 0 {
        return f64::NEG_INFINITY;
    }
    let sum: f64 = pcm.as_chunks::<2>().0.iter().map(|b| (i16::from_le_bytes([b[0], b[1]]) as f64).powi(2)).sum();
    20.0 * ((sum / n as f64).sqrt() / 32768.0).log10()
}

/// Synthetic agent audio: 24 kHz mono s16le, 100 ms per chunk, a continuous 440 Hz tone.
pub const FAKE_RATE: u32 = 24_000;
pub const FAKE_CHUNK_SAMPLES: usize = 2_400;

/// Chunk `n` of the fake's tone (phase-continuous across chunks, so the PCM is a pure
/// function of the chunk index and its hash is deterministic).
pub fn tone_chunk(n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(FAKE_CHUNK_SAMPLES * 2);
    for i in 0..FAKE_CHUNK_SAMPLES as u64 {
        let t = (n * FAKE_CHUNK_SAMPLES as u64 + i) as f64 / FAKE_RATE as f64;
        let v = ((t * 440.0 * std::f64::consts::TAU).sin() * 8000.0) as i16;
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Deterministic stand-in (`fake@v2`). It streams a scripted reply word by word; a reply to
/// a text containing "aloud" also streams 2 s of tone at twice real time; "slowly" makes
/// both 250 ms per step. It remembers through the context it is given: "remember …" is
/// acknowledged and "what … remember …?" answers the latest fact in that context. It hears:
/// at the end of a mic stream with at least 100 ms of audio it opens its own turn (a locally
/// minted utterance it can link, since it produces both), transcribes it as
/// "[N ms of audio]" and answers with 1 s of tone. AUDIBLE mic audio (≥ `BARGE_MS` above
/// `BARGE_DBFS`) arriving while such a turn speaks interrupts it (`interrupted`, then a
/// cancelled terminal), like a provider VAD; silence from an open mic never does.
pub fn fake(chunk_delay: Duration, uptime: impl Fn() -> Duration + Send + 'static, prefix: String) -> Session {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Command>(64);
    let (out_tx, out_rx) = mpsc::channel::<Output>(1024);
    tokio::spawn(async move {
        let mut active: HashMap<String, JoinHandle<()>> = HashMap::new();
        let mut heard_samples: u64 = 0;
        let mut heard_rate: u32 = 16_000;
        let mut opened: u64 = 0;
        // The provider-opened turn now speaking, if any.
        let mut voice_turn: Option<String> = None;
        // Consecutive audible mic samples (the barge-in window).
        let mut audible_samples: u64 = 0;
        while let Some(cmd) = cmd_rx.recv().await {
            active.retain(|_, h| !h.is_finished());
            if voice_turn.as_ref().is_some_and(|r| !active.contains_key(r)) {
                voice_turn = None;
            }
            match cmd {
                Command::UserText { request_id, response_id, text, context } => {
                    // "…slowly…" streams at 250 ms a word, so a test can act mid-reply.
                    let lower = text.to_lowercase();
                    let delay = if lower.contains("slowly") { Duration::from_millis(250) } else { chunk_delay };
                    let audio_chunks = if lower.contains("aloud") { 20 } else { 0 };
                    let words = script(&text, uptime(), &context);
                    let out = out_tx.clone();
                    let id = response_id.clone();
                    let task = tokio::spawn(async move {
                        let _ = out.send(Output::Started { response_id: id.clone(), request_id }).await;
                        speak(&out, &id, words, audio_chunks, delay, if audio_chunks > 0 { Duration::from_millis(50).max(delay) } else { delay }).await;
                        let _ = out.send(Output::Done { response_id: id, status: ResponseStatus::Completed }).await;
                    });
                    active.insert(response_id, task);
                }
                Command::Cancel { response_id } => {
                    if let Some(task) = active.remove(&response_id) {
                        task.abort();
                        let _ = out_tx.send(Output::Done { response_id, status: ResponseStatus::Cancelled }).await;
                    }
                }
                Command::Audio { sample_rate, pcm } => {
                    // Barge-in, like a provider VAD: only AUDIBLE input (at least BARGE_MS of
                    // chunks above BARGE_DBFS, consecutively) interrupts its own speaking turn;
                    // an open mic's digital silence or low noise never does.
                    if rms_dbfs(&pcm) >= BARGE_DBFS {
                        audible_samples += (pcm.len() / 2) as u64;
                    } else {
                        audible_samples = 0;
                    }
                    let audible = audible_samples * 1000 >= BARGE_MS * sample_rate.max(1) as u64;
                    if audible
                        && let Some(rid) = voice_turn.take()
                        && let Some(task) = active.remove(&rid)
                    {
                        task.abort();
                        let _ = out_tx.send(Output::Signal { response_id: Some(rid.clone()), signal: "interrupted" }).await;
                        let _ = out_tx.send(Output::Done { response_id: rid, status: ResponseStatus::Cancelled }).await;
                    }
                    heard_rate = sample_rate;
                    heard_samples += (pcm.len() / 2) as u64;
                }
                Command::AudioEnd { .. } => {
                    let ms = heard_samples * 1000 / heard_rate.max(1) as u64;
                    heard_samples = 0;
                    if ms < 100 {
                        continue;
                    }
                    opened += 1;
                    let rid = format!("{prefix}-v{opened}");
                    let uid = format!("{prefix}-u{opened}");
                    let heard = Heard {
                        utterance_id: Some(uid.clone()),
                        seq: Some(0),
                        finished: Some(true),
                        response_id: Some(rid.clone()),
                        association: Some("provider"),
                        boundary: None,
                    };
                    let _ = out_tx.send(Output::InputTranscript { text: format!("[{ms} ms of audio]"), heard }).await;
                    let _ = out_tx.send(Output::Opened { response_id: rid.clone(), utterance_id: Some(uid) }).await;
                    let out = out_tx.clone();
                    let id = rid.clone();
                    let words: Vec<String> = format!("I heard {ms} ms of audio.").split_inclusive(' ').map(str::to_string).collect();
                    let task = tokio::spawn(async move {
                        speak(&out, &id, words, 10, chunk_delay, Duration::from_millis(50)).await;
                        let _ = out.send(Output::Done { response_id: id, status: ResponseStatus::Completed }).await;
                    });
                    active.insert(rid.clone(), task);
                    voice_turn = Some(rid);
                }
                // The fake's model state is the context handed in with each text.
                Command::Restore { .. } => {}
                // No explicit replies: refuse it with a terminal, so the id never dangles.
                Command::Respond { response_id, .. } => {
                    let _ = out_tx.send(Output::Done { response_id, status: ResponseStatus::Failed }).await;
                }
            }
        }
    });
    Session {
        caps: Capabilities {
            name: "fake@v2",
            cancel: true,
            audio_in: true,
            audio_out: true,
            opened_policy: "provider:fake-endpoint@v1",
            restore: crate::context::BackendKind::Fake,
            flags: Flags::UNKNOWN,
        },
        commands: cmd_tx,
        outputs: out_rx,
    }
}

/// Words at `word_delay`, then (or interleaved with) `chunks` of tone at `audio_delay`.
async fn speak(out: &mpsc::Sender<Output>, id: &str, words: Vec<String>, chunks: u64, word_delay: Duration, audio_delay: Duration) {
    let mut words = words.into_iter();
    let mut next_chunk = 0u64;
    let mut word = words.next();
    while word.is_some() || next_chunk < chunks {
        if let Some(w) = word.take() {
            tokio::time::sleep(word_delay).await;
            let _ = out.send(Output::Delta { response_id: id.to_string(), text: w }).await;
            word = words.next();
        }
        if next_chunk < chunks {
            if word.is_none() {
                tokio::time::sleep(audio_delay).await;
            }
            let _ = out.send(Output::Audio { response_id: id.to_string(), sample_rate: FAKE_RATE, pcm: tone_chunk(next_chunk) }).await;
            next_chunk += 1;
        }
    }
}

fn script(input: &str, uptime: Duration, context: &[Turn]) -> Vec<String> {
    let lower = input.trim().to_lowercase();
    // The context includes this input as its last turn; memory looks only before it.
    let earlier = context.split_last().map(|(_, rest)| rest).unwrap_or(&[]);
    let text = if lower.starts_with("hi") {
        format!(
            "hi! I'm alive inside the rth-core microVM, up {}s. Every event you see is in my journal. \
             Press Ctrl-X while I talk to interrupt me.",
            uptime.as_secs()
        )
    } else if lower.contains("remember") && lower.contains("what") && lower.contains('?') {
        match crate::context::remembered(earlier) {
            Some(fact) => format!("You asked me to remember: {fact}."),
            None => "You haven't asked me to remember anything in this context.".to_string(),
        }
    } else if lower.starts_with("remember") {
        "OK, I'll remember that.".to_string()
    } else {
        format!("I heard \"{}\". My real model isn't wired yet; I'm the fake backend.", input.trim())
    };
    text.split_inclusive(' ').map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(request: &str, response: &str) -> Command {
        Command::UserText { request_id: request.into(), response_id: response.into(), text: "hi".into(), context: vec![] }
    }

    #[tokio::test]
    async fn accepts_input_while_streaming_and_cancels_one_response() {
        let mut s = fake(Duration::from_millis(5), || Duration::ZERO, "t".into());
        s.commands.send(text("q1", "r1")).await.unwrap();
        assert_eq!(s.outputs.recv().await.unwrap(), Output::Started { response_id: "r1".into(), request_id: "q1".into() });
        // Second input lands mid-stream, then the first response is cancelled.
        s.commands.send(text("q2", "r2")).await.unwrap();
        s.commands.send(Command::Cancel { response_id: "r1".into() }).await.unwrap();

        let mut r1_done = None;
        let mut r2_done = None;
        while r1_done.is_none() || r2_done.is_none() {
            match s.outputs.recv().await.unwrap() {
                Output::Done { response_id, status } if response_id == "r1" => r1_done = Some(status),
                Output::Done { response_id, status } if response_id == "r2" => r2_done = Some(status),
                Output::Delta { response_id, .. } if r1_done.is_some() => assert_ne!(response_id, "r1", "delta after cancel"),
                _ => {}
            }
        }
        assert_eq!(r1_done, Some(ResponseStatus::Cancelled));
        assert_eq!(r2_done, Some(ResponseStatus::Completed));
    }

    fn mic(hz: f64, ms: usize) -> Command {
        let pcm: Vec<u8> = (0..16 * ms)
            .flat_map(|i| (if hz == 0.0 { 0i16 } else { ((i as f64 / 16_000.0 * hz * std::f64::consts::TAU).sin() * 8000.0) as i16 }).to_le_bytes())
            .collect();
        Command::Audio { sample_rate: 16_000, pcm }
    }

    /// An open mic's silence after the stream end never barges in; audible speech does.
    #[tokio::test]
    async fn only_audible_input_interrupts_the_fakes_spoken_turn() {
        for (hz, expect_interrupt) in [(0.0, false), (300.0, true)] {
            let mut s = fake(Duration::from_millis(5), || Duration::ZERO, "t".into());
            s.commands.send(mic(300.0, 300)).await.unwrap();
            s.commands.send(Command::AudioEnd { stream_id: "m1".into() }).await.unwrap();
            loop {
                if let Output::Opened { .. } = s.outputs.recv().await.unwrap() {
                    break;
                }
            }
            // 200 ms of the new stream, in 20 ms frames, while the turn speaks.
            for _ in 0..10 {
                s.commands.send(mic(hz, 20)).await.unwrap();
            }
            let (interrupted, status) = loop {
                match s.outputs.recv().await.unwrap() {
                    Output::Signal { signal: "interrupted", .. } => {
                        let Output::Done { status, .. } = s.outputs.recv().await.unwrap() else { panic!() };
                        break (true, status);
                    }
                    Output::Done { status, .. } => break (false, status),
                    _ => {}
                }
            };
            assert_eq!(interrupted, expect_interrupt, "tone {hz} Hz");
            assert_eq!(status, if expect_interrupt { ResponseStatus::Cancelled } else { ResponseStatus::Completed });
        }
        assert!(rms_dbfs(&[0, 0, 0, 0]).is_infinite());
    }
}
