//! The runtime over real loopback sockets with the fake backend and a temp journal.

use std::path::PathBuf;
use std::time::Duration;

use alex_protocol::io::read_frame;
use alex_protocol::{Envelope, Event, MonotonicClock, PROTOCOL_VERSION, ResponseStatus, Role, Source, Stamper};
#[allow(unused_imports)]
use alex_protocol::CommandStatus;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use super::*;

struct Rig {
    addr: std::net::SocketAddr,
    journal: PathBuf,
    producer: String,
}

async fn rig(name: &str) -> Rig {
    let started = Instant::now();
    rig_with(name, backend::fake(Duration::from_millis(5), move || started.elapsed(), format!("test{name}"))).await
}

async fn rig_with(name: &str, session: Session) -> Rig {
    let dir = std::env::temp_dir().join(format!("rth-agentd-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let journal_path = dir.join("journal.jsonl");
    let producer = format!("guest-test{name}");
    let opts = StartOpts { crash_after: None, command_crash: None, command_fault: None };
    let agent = start(journal_path.display().to_string(), instance::Boot::default(), session, producer.clone(), opts).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(agent, listener));
    Rig { addr, journal: journal_path, producer }
}

struct Client {
    reader: BufReader<OwnedReadHalf>,
    write: OwnedWriteHalf,
    buf: Vec<u8>,
    stamper: Stamper,
}

impl Client {
    async fn connect(rig: &Rig, name: &str) -> Self {
        let stream = TcpStream::connect(rig.addr).await.unwrap();
        let (read, write) = stream.into_split();
        let mut c = Client {
            reader: BufReader::new(read),
            write,
            buf: Vec::new(),
            stamper: Stamper::new(Source::Host, name, Box::new(MonotonicClock::start())),
        };
        assert!(matches!(c.recv().await.event, Event::Hello { .. }));
        c
    }

    async fn attach(rig: &Rig, name: &str, role: Role) -> (Self, Role) {
        let mut c = Self::connect(rig, name).await;
        c.send(Event::Attach { protocol: PROTOCOL_VERSION, attachment_id: name.into(), role }).await;
        loop {
            if let Event::Ready { attachment_id, role } = c.recv().await.event
                && attachment_id == name
            {
                return (c, role);
            }
        }
    }

    async fn send(&mut self, event: Event) -> Envelope {
        let env = self.stamper.stamp(event, None);
        self.raw(&env.to_line()).await;
        env
    }

    async fn raw(&mut self, line: &str) {
        self.write.write_all(line.as_bytes()).await.unwrap();
    }

    async fn recv(&mut self) -> Envelope {
        let line = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut self.reader, &mut self.buf))
            .await
            .expect("frame within 5 s")
            .expect("open connection");
        Envelope::parse_from(&line, Source::Guest).unwrap()
    }

    /// Frames up to and including the terminal of `response_id`, heartbeats dropped.
    async fn until_done(&mut self, response_id: &str) -> Vec<Envelope> {
        let mut seen = Vec::new();
        loop {
            let env = self.recv().await;
            let done = matches!(&env.event, Event::AgentDone { response_id: r, .. } if r == response_id);
            if !matches!(env.event, Event::Heartbeat { .. }) {
                seen.push(env);
            }
            if done {
                return seen;
            }
        }
    }
}

/// Journal records, read once the writer thread has caught up with `want` records matching.
async fn journal_records(path: &PathBuf, want: impl Fn(&[Envelope]) -> bool) -> Vec<Envelope> {
    let mut last_parse_err: Option<String> = None;
    for _ in 0..200 {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        match text.lines().map(serde_json::from_str::<Envelope>).collect::<Result<Vec<_>, _>>() {
            Ok(recs) => {
                last_parse_err = None;
                if want(&recs) {
                    return recs;
                }
            }
            // The writer thread appends concurrently; retry if we observed a mid-write partial line.
            Err(e) => last_parse_err = Some(e.to_string()),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if let Some(err) = last_parse_err {
        panic!("journal never parsed cleanly: {err}");
    }
    panic!("journal never reached the expected state");
}

#[tokio::test]
async fn every_output_names_its_decision_and_the_input_is_receipt_stamped() {
    let rig = rig("cause").await;
    let (mut c, role) = Client::attach(&rig, "ctl", Role::Controller).await;
    assert_eq!(role, Role::Controller);
    let input = c.send(Event::UserText { request_id: "q1".into(), text: "hi".into() }).await;

    let mut decision = None;
    let mut response = None;
    loop {
        let env = c.recv().await;
        match &env.event {
            Event::Decision { trigger_event, .. } if *trigger_event == input.id => {
                assert_eq!(env.cause.as_deref(), Some(input.id.as_str()), "decision points at its input");
                decision = Some(env.id.clone());
            }
            Event::ResponseStarted { response_id, .. } => response = Some(response_id.clone()),
            _ => {}
        }
        if response.is_some() {
            break;
        }
    }
    let (decision, response) = (decision.expect("decision before ResponseStarted"), response.unwrap());
    let outputs = c.until_done(&response).await;
    assert!(outputs.iter().any(|e| matches!(e.event, Event::AgentDelta { .. })));
    for env in outputs.iter().filter(|e| matches!(e.event, Event::AgentDelta { .. } | Event::AgentDone { .. })) {
        assert_eq!(env.cause.as_deref(), Some(decision.as_str()), "{} has no causal link", env.id);
    }

    let recs = journal_records(&rig.journal, |r| r.iter().any(|e| matches!(e.event, Event::AgentDone { .. }))).await;
    let started = recs.iter().find(|e| matches!(e.event, Event::ResponseStarted { .. })).unwrap();
    assert_eq!(started.cause.as_deref(), Some(decision.as_str()));
    let admitted = recs.iter().find(|e| e.id == input.id).expect("input journaled");
    let received = admitted.received.as_ref().expect("guest receive time on the admitted frame");
    assert_eq!(received.by, rig.producer);
    let decided = recs.iter().find(|e| e.id == decision).unwrap();
    assert!(received.t_ns <= decided.t_ns, "received {} after the decision {}", received.t_ns, decided.t_ns);
    let attach = recs.iter().find(|e| matches!(e.event, Event::Attach { .. })).unwrap();
    assert!(attach.received.is_some(), "the attach frame is admitted with a receipt too");
}

#[tokio::test]
async fn rejections_carry_the_frame_id_and_reach_only_the_sender() {
    let rig = rig("reject").await;
    let (mut ctl, _) = Client::attach(&rig, "ctl", Role::Controller).await;
    let (mut obs, role) = Client::attach(&rig, "obs", Role::Controller).await;
    assert_eq!(role, Role::Observer, "a second controller is demoted");

    // An observer's command: a valid frame, refused with its id.
    let cmd = obs.send(Event::UserText { request_id: "o1".into(), text: "let me in".into() }).await;
    // A wrong-version frame: parseable JSON, so its id is named.
    let mut stale = obs.stamper.stamp(Event::Cancel { response_id: "x".into() }, None);
    stale.v = 1;
    obs.raw(&stale.to_line()).await;
    // Garbage: no id to name.
    obs.raw("not json\n").await;

    let mut causes = Vec::new();
    while causes.len() < 3 {
        let env = obs.recv().await;
        if let Event::Rejected { .. } = env.event {
            causes.push(env.cause);
        }
    }
    assert_eq!(causes, vec![Some(cmd.id.clone()), Some(stale.id.clone()), None]);

    // The controller's stream carries none of them: run a turn and look at everything it saw.
    let input = ctl.send(Event::UserText { request_id: "q1".into(), text: "hi".into() }).await;
    let mut seen = Vec::new();
    let response = loop {
        let env = ctl.recv().await;
        let started = match &env.event {
            Event::ResponseStarted { response_id, request_id, .. } if *request_id == "q1" => Some(response_id.clone()),
            _ => None,
        };
        seen.push(env);
        if let Some(r) = started {
            break r;
        }
    };
    seen.extend(ctl.until_done(&response).await);
    assert!(seen.iter().all(|e| !matches!(e.event, Event::Rejected { .. })), "another connection's rejection leaked");
    assert!(seen.iter().any(|e| e.cause.as_deref() == Some(input.id.as_str())));
}

#[tokio::test]
async fn a_first_frame_that_is_not_attach_is_refused_with_its_id() {
    let rig = rig("first").await;
    let mut c = Client::connect(&rig, "early").await;
    let sent = c.send(Event::UserText { request_id: "q".into(), text: "too soon".into() }).await;
    let env = c.recv().await;
    assert!(matches!(&env.event, Event::Rejected { reason } if reason.starts_with("expected attach")));
    assert_eq!(env.cause.as_deref(), Some(sent.id.as_str()));
    let recs = journal_records(&rig.journal, |r| r.iter().any(|e| matches!(e.event, Event::Rejected { .. }))).await;
    assert!(recs.iter().any(|e| e.id == env.id), "the refusal is journaled");
}

#[tokio::test]
async fn cancel_terminal_keeps_the_causal_link() {
    let rig = rig("cancel").await;
    let (mut c, _) = Client::attach(&rig, "ctl", Role::Controller).await;
    c.send(Event::UserText { request_id: "q1".into(), text: "hi".into() }).await;
    let (decision, response) = loop {
        let env = c.recv().await;
        if let Event::ResponseStarted { response_id, .. } = &env.event {
            break (env.cause.clone().unwrap(), response_id.clone());
        }
    };
    c.send(Event::Cancel { response_id: response.clone() }).await;
    let tail = c.until_done(&response).await;
    let done = tail.last().unwrap();
    assert!(matches!(done.event, Event::AgentDone { status: ResponseStatus::Cancelled, .. }));
    assert_eq!(done.cause.as_deref(), Some(decision.as_str()));
}

/// A backend that answers every text with 20 000 PCM samples, completes, then leaks a delta.
fn scripted_audio() -> Session {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Command>(8);
    let (out_tx, out_rx) = mpsc::channel::<Output>(64);
    tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            if let Command::UserText { request_id, response_id, .. } = cmd {
                let pcm: Vec<u8> = (0..40_000u32).map(|i| i as u8).collect();
                let id = response_id.clone();
                let _ = out_tx.send(Output::Started { response_id: id.clone(), request_id }).await;
                let _ = out_tx.send(Output::Audio { response_id: id.clone(), sample_rate: 24_000, pcm }).await;
                let _ = out_tx.send(Output::Done { response_id: id.clone(), status: ResponseStatus::Completed }).await;
                let _ = out_tx.send(Output::Delta { response_id: id.clone(), text: "late".into() }).await;
                let _ = out_tx.send(Output::Audio { response_id: id, sample_rate: 24_000, pcm: vec![0; 4] }).await;
            }
        }
    });
    let caps = backend::Capabilities {
        name: "scripted@test",
        cancel: false,
        audio_in: false,
        audio_out: true,
        opened_policy: "provider:scripted@test",
        restore: context::BackendKind::Fake,
        flags: backend::Flags::UNKNOWN,
    };
    Session { caps, commands: cmd_tx, outputs: out_rx }
}

#[tokio::test]
async fn audio_is_chunked_in_order_and_nothing_passes_a_terminal() {
    let rig = rig_with("audio", scripted_audio()).await;
    let (mut c, _) = Client::attach(&rig, "ctl", Role::Controller).await;
    c.send(Event::UserText { request_id: "q1".into(), text: "speak".into() }).await;
    let (decision, response) = loop {
        let env = c.recv().await;
        if let Event::ResponseStarted { response_id, .. } = &env.event {
            break (env.cause.clone().unwrap(), response_id.clone());
        }
    };
    let mut chunks = Vec::new();
    for env in c.until_done(&response).await {
        if let Event::AgentAudio { chunk, sample_offset, sample_rate, format, data, .. } = &env.event {
            assert_eq!((*sample_rate, format.as_str()), (24_000, "s16le"));
            assert_eq!(env.cause.as_deref(), Some(decision.as_str()));
            assert!(env.to_line().len() < alex_protocol::MAX_FRAME);
            let bytes = base64::engine::general_purpose::STANDARD.decode(data).unwrap();
            chunks.push((*chunk, *sample_offset, bytes.len()));
        }
    }
    let cap = alex_protocol::MAX_AUDIO_CHUNK_BYTES;
    assert_eq!(chunks, vec![(0, 0, cap), (1, (cap / 2) as u64, cap), (2, cap as u64, 40_000 - 2 * cap)]);
    // The leaked delta and audio never reach the wire; a warning names the leak instead.
    loop {
        let env = c.recv().await;
        match &env.event {
            Event::AgentDelta { .. } | Event::AgentAudio { .. } => panic!("output after terminal: {:?}", env.event),
            Event::Log { level, msg } if level == "warn" && msg.contains("after its terminal") => break,
            _ => {}
        }
    }
}

#[test]
fn frame_id_is_taken_only_from_short_string_ids() {
    assert_eq!(frame_id(r#"{"id":"host-a:3","v":9}"#).as_deref(), Some("host-a:3"));
    assert_eq!(frame_id(r#"{"id":7}"#), None);
    assert_eq!(frame_id("garbage"), None);
    assert_eq!(frame_id(&format!(r#"{{"id":"{}"}}"#, "x".repeat(300))), None);
}

/// Microphone → agent → Gemini (mock) → audio back → host speech owner, and a provider
/// `interrupted` clears the host queue locally. The journal keeps microphone metadata only.
#[tokio::test]
async fn voice_path_mic_to_realtime_input_and_provider_interrupt_flushes_locally() {
    use alex_voice::mic::{MicChunker, Tally};
    use alex_voice::owner::{ClearReason, SpeechOwner};
    use alex_voice::queue::PlayQueue;
    use serde_json::json;

    let (url, mut conns) = gemini::tests::mock().await;
    let rig = rig_with("voice", gemini::connect(gemini::Config::for_test(url))).await;
    let (mut c, _) = Client::attach(&rig, "ctl", Role::Controller).await;
    let (mut peer, _, _) = gemini::tests::accept_setup(&mut conns).await;
    loop {
        if let Event::Log { msg, .. } = c.recv().await.event
            && msg.starts_with("gemini ready")
        {
            break;
        }
    }

    // Host: 300 ms of a tone, chunked at 40 ms, sent as user_audio.
    let tone = alex_voice::vad::tone(300.0, -12.0, 300, 16_000);
    let mut mic = MicChunker::new("mic-1", 40);
    let mut tally = Tally::default();
    let mut sent_ids = Vec::new();
    for e in mic.push(&tone) {
        tally.sent(&e);
        sent_ids.push(c.send(e).await.id);
    }
    let (last, end) = mic.finish(&tally);
    if let Some(e) = last {
        tally.sent(&e);
        sent_ids.push(c.send(e).await.id);
    }
    let end_id = c.send(end).await.id;

    // Gemini sees exactly that PCM as realtimeInput, then the stream end.
    let mut heard = Vec::new();
    loop {
        let m = gemini::tests::recv_json(&mut peer).await;
        if m == json!({"realtimeInput": {"audioStreamEnd": true}}) {
            break;
        }
        assert_eq!(m["realtimeInput"]["audio"]["mimeType"], "audio/pcm;rate=16000");
        heard.extend(base64::engine::general_purpose::STANDARD.decode(m["realtimeInput"]["audio"]["data"].as_str().unwrap()).unwrap());
    }
    assert_eq!(heard, alex_voice::le_from_samples(&tone));

    // The agent's ingress summary matches what the host sent, byte for byte.
    let ingress = loop {
        let env = c.recv().await;
        if let Event::AudioIngress { .. } = env.event {
            break env;
        }
    };
    assert_eq!(ingress.cause.as_deref(), Some(end_id.as_str()));
    let Event::AudioIngress { chunks, samples, gaps, sha256, .. } = &ingress.event else { unreachable!() };
    assert_eq!((*chunks, *samples, *gaps, sha256.as_str()), (tally.chunks, tone.len() as u64, 0, tally.sha256().as_str()));

    // The server answers on its own: a provider-opened turn, caused by a Decision on the mic.
    gemini::tests::send(&mut peer, json!({"serverContent": {"inputTranscription": {"text": "hello"}}})).await;
    for _ in 0..10 {
        gemini::tests::send(&mut peer, gemini::tests::audio(&vec![0x10; 9600])).await; // 200 ms each
    }
    let mut owner = SpeechOwner::new(Arc::new(PlayQueue::with_seconds(48_000, 30.0)));
    let (mut decision, mut response, mut audio_chunks) = (None, None, 0);
    while audio_chunks < 10 {
        let env = c.recv().await;
        match &env.event {
            Event::Decision { policy, trigger_event, .. } => {
                assert_eq!(policy, "provider:gemini-auto-vad@v1");
                assert_eq!(trigger_event, sent_ids.last().unwrap(), "the trigger is the last mic frame admitted");
                assert_eq!(env.cause.as_ref(), sent_ids.last());
                decision = Some(env.id.clone());
            }
            Event::ResponseStarted { response_id, request_id, .. } => {
                assert_eq!(request_id, "mic-1");
                assert_eq!(env.cause, decision, "Decision precedes the provider-opened response");
                response = Some(response_id.clone());
            }
            Event::AgentAudio { .. } => {
                assert_eq!(env.cause, decision, "no uncaused output");
                owner.on_envelope(&env);
                audio_chunks += 1;
            }
            Event::InputTranscript { text, .. } => assert_eq!(text, "hello"),
            _ => {}
        }
    }
    let response = response.unwrap();
    let mut device = vec![0i16; 4800];
    owner.queue().pull(&mut device); // 100 ms rendered
    assert!(owner.queue().stats().queued > 48_000, "seconds of speech queued ahead of the device");

    // Barge-in on the provider side: `interrupted` → local flush, no provider cancel needed.
    gemini::tests::send(&mut peer, json!({"serverContent": {"interrupted": true}})).await;
    let cleared = loop {
        let env = c.recv().await;
        let t = Instant::now();
        if let Event::ProviderSignal { signal, .. } = &env.event {
            assert_eq!(signal, "interrupted");
            let cleared = owner.on_envelope(&env).expect("interrupt clears the queue");
            eprintln!("provider interrupted → local queue clear: {:.1} µs (queue held {:.1} µs)", t.elapsed().as_secs_f64() * 1e6, cleared.flushed.took_ns as f64 / 1e3);
            break cleared;
        }
    };
    assert_eq!(cleared.reason, ClearReason::ProviderInterrupted);
    assert_eq!(owner.queue().stats().queued, 0);
    assert_eq!(owner.queue().pull(&mut device), 0, "silence right after the clear");
    let done = c.until_done(&response).await;
    assert!(matches!(done.last().unwrap().event, Event::AgentDone { status: ResponseStatus::Cancelled, .. }));
    for e in owner.poll() {
        c.send(e).await;
    }

    // Journal: mic frames are metadata (empty data, digest), and the playback record landed.
    let recs = journal_records(&rig.journal, |r| r.iter().any(|e| matches!(e.event, Event::Playback { .. }))).await;
    let mic_recs: Vec<&Envelope> = recs.iter().filter(|e| matches!(e.event, Event::UserAudio { .. })).collect();
    assert_eq!(mic_recs.len(), sent_ids.len());
    for e in &mic_recs {
        let Event::UserAudio { data, digest, .. } = &e.event else { unreachable!() };
        assert!(data.is_empty(), "raw microphone audio must not be journaled");
        let d = digest.as_ref().expect("digest in place of the bytes");
        assert_eq!(d.sha256.len(), 64);
        assert!(e.received.is_some());
    }
    let raw = std::fs::read_to_string(&rig.journal).unwrap();
    let first_chunk_b64 = base64::engine::general_purpose::STANDARD.encode(&alex_voice::le_from_samples(&tone)[..1280]);
    assert!(!raw.contains(&first_chunk_b64), "no PCM payload anywhere in the journal");
    let pb = recs.iter().find(|e| matches!(e.event, Event::Playback { .. })).unwrap();
    let Event::Playback { phase, reason, dropped_samples, .. } = &pb.event else { unreachable!() };
    assert_eq!((*phase, reason.as_deref()), (alex_protocol::PlaybackPhase::Cleared, Some("provider_interrupted")));
    assert!(*dropped_samples > 0);
}

#[tokio::test]
async fn malformed_mic_frames_are_refused_with_their_id_and_never_reach_the_backend() {
    let rig = rig("badmic").await;
    let (mut c, _) = Client::attach(&rig, "ctl", Role::Controller).await;
    let bad = |format: &str, data: &str| Event::UserAudio {
        stream_id: "m".into(),
        chunk: 0,
        sample_offset: 0,
        sample_rate: 16_000,
        format: format.into(),
        data: data.into(),
        digest: None,
    };
    let a = c.send(bad("f32le", "AAAA")).await.id;
    let b = c.send(bad("s16le", "not base64!")).await.id;
    let ok = c.send(bad("s16le", "AAA=")).await.id; // two bytes: one valid sample
    let big = c.send(bad("s16le", &"A".repeat((alex_protocol::MAX_AUDIO_CHUNK_BYTES + 2).div_ceil(3) * 4))).await.id;
    let mut refused = Vec::new();
    while refused.len() < 3 {
        if let Event::Rejected { .. } = c.recv().await.event {
            refused.push(());
        }
    }
    let recs = journal_records(&rig.journal, |r| r.iter().filter(|e| matches!(e.event, Event::Rejected { .. })).count() >= 3).await;
    let causes: Vec<_> = recs.iter().filter(|e| matches!(e.event, Event::Rejected { .. })).filter_map(|e| e.cause.clone()).collect();
    assert!(causes.contains(&a) && causes.contains(&b) && causes.contains(&big), "{causes:?}");
    assert!(!causes.contains(&ok), "two bytes is one valid sample");
}

// ── durable command admission (council/28, brain:61/80/83) ──

const SESSION: &str = "sess-test";

/// An agent over `dir` (reused across "boots") with an instance session and a command log.
async fn command_rig(dir: &std::path::Path, boot_name: &str, crash: Option<CrashPoint>) -> Rig {
    command_rig_with(dir, boot_name, crash, None).await
}

async fn command_rig_with(dir: &std::path::Path, boot_name: &str, crash: Option<CrashPoint>, fault: Option<commands::WriteFault>) -> Rig {
    let started = Instant::now();
    let session = backend::fake(Duration::from_millis(5), move || started.elapsed(), boot_name.to_string());
    state_rig(dir, boot_name, session, StartOpts { crash_after: None, command_crash: crash, command_fault: fault }).await
}

/// A managed-like agent on a state dir (journal, commands, context, media, fixed identity),
/// booted through the real `start`, as one process lifetime named `boot_name`.
async fn state_rig(dir: &std::path::Path, boot_name: &str, session: Session, opts: StartOpts) -> Rig {
    std::fs::create_dir_all(dir).unwrap();
    let journal_path = dir.join("journal.jsonl");
    let producer = format!("guest-{boot_name}");
    let identity = instance::Boot {
        instance: Some(alex_protocol::deploy::InstanceIdentity {
            instance_id: "inst-test".into(),
            session_id: SESSION.into(),
            state_schema: 1,
            journal_bytes_at_boot: 0,
            context: alex_protocol::deploy::CONTEXT_NONE.into(),
            context_restore: None,
        }),
        ..Default::default()
    };
    // `RTH_CONTEXT` / `RTH_MEDIA` are unset in tests: both live next to the journal.
    let agent = start(journal_path.display().to_string(), identity, session, producer.clone(), opts).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(agent, listener));
    Rig { addr, journal: journal_path, producer }
}

fn command_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rth-agentd-cmd-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn submit(id: &str, generation: u64, text: &str) -> Event {
    Event::CommandSubmitted { command_id: id.into(), session_id: SESSION.into(), expected_generation: generation, text: text.into() }
}

impl Client {
    /// The next frame that is not a heartbeat or log line.
    async fn next(&mut self) -> Envelope {
        loop {
            let env = self.recv().await;
            if !matches!(env.event, Event::Heartbeat { .. } | Event::Log { .. }) {
                return env;
            }
        }
    }

    /// Hello's command generation, from a fresh connection.
    async fn generation(rig: &Rig) -> Option<u64> {
        let stream = TcpStream::connect(rig.addr).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut buf = Vec::new();
        let line = read_frame(&mut reader, &mut buf).await.unwrap();
        let Event::Hello { command_generation, .. } = Envelope::parse_from(&line, Source::Guest).unwrap().event else { panic!() };
        command_generation
    }
}

fn decisions_for(recs: &[Envelope], submitted_ids: &[&str]) -> usize {
    recs.iter().filter(|e| matches!(&e.event, Event::Decision { trigger_event, .. } if submitted_ids.contains(&trigger_event.as_str()))).count()
}

#[tokio::test]
async fn a_command_is_fsynced_before_its_ack_and_effects_and_a_retry_never_decides_twice() {
    let dir = command_dir("basic");
    let rig = command_rig(&dir, "b1", None).await;
    assert_eq!(Client::generation(&rig).await, Some(0));
    let (mut obs, _) = Client::attach(&rig, "obs", Role::Observer).await;
    let (mut c, role) = Client::attach(&rig, "host", Role::Controller).await;
    assert_eq!(role, Role::Controller);
    let sub = c.send(submit("c1", 0, "hi")).await;

    // Ack first, and the admission record is already on disk when it arrives.
    let ack = c.next().await;
    let Event::CommandAdmitted { ref command_id, generation: 1, status: CommandStatus::Admitted, duplicate: false, .. } = ack.event else { panic!("{:?}", ack.event) };
    assert_eq!((command_id.as_str(), ack.cause.as_deref()), ("c1", Some(sub.id.as_str())));
    assert_eq!(CommandLog::count_on_disk(&dir.join("commands.jsonl")), 1);
    // Then exactly one Decision, triggered by the submission and caused by the admission.
    let decision = c.next().await;
    let Event::Decision { ref trigger_event, .. } = decision.event else { panic!("{:?}", decision.event) };
    assert_eq!((trigger_event.as_str(), decision.cause.as_deref()), (sub.id.as_str(), Some(ack.id.as_str())));
    let started = c.next().await;
    let Event::ResponseStarted { response_id, request_id, .. } = started.event else { panic!() };
    assert_eq!(request_id, "c1");
    c.until_done(&response_id).await;

    // The identical frame again (a retry after a lost ack): the recorded result, no decision.
    let retry = c.send(submit("c1", 0, "hi")).await;
    let dup = c.next().await;
    let Event::CommandAdmitted { generation: 1, duplicate: true, status, response_id: Some(r), decision_id: Some(_), result_text, .. } = dup.event else {
        panic!("{:?}", dup.event)
    };
    assert_eq!(dup.cause.as_deref(), Some(retry.id.as_str()));
    // The result record is written right after the terminal; the retry sees dispatched or completed.
    assert!(matches!(status, CommandStatus::Completed | CommandStatus::Dispatched), "{status:?}");
    assert_eq!(r, response_id);
    if status == CommandStatus::Completed {
        assert!(result_text.unwrap().starts_with("hi! I'm alive"));
    }

    // Same id, other payload; stale generation; stale session: refused to the sender only.
    let reused = c.send(submit("c1", 0, "hello")).await;
    let stale_gen = c.send(submit("c2", 0, "hi")).await;
    let stale_session = c.send(Event::CommandSubmitted { command_id: "c3".into(), session_id: "sess-old".into(), expected_generation: 1, text: "hi".into() }).await;
    for (sent, needle) in [(&reused, "different payload"), (&stale_gen, "stale generation"), (&stale_session, "stale session")] {
        let env = c.next().await;
        let Event::Rejected { reason } = &env.event else { panic!("{:?}", env.event) };
        assert!(reason.contains(needle), "{reason}");
        assert_eq!(env.cause.as_deref(), Some(sent.id.as_str()));
    }
    // A fresh command at the current generation goes through.
    c.send(submit("c2", 1, "again")).await;
    let Event::CommandAdmitted { generation: 2, duplicate: false, .. } = c.next().await.event else { panic!() };

    // The observer saw the admissions and the duplicate, never the refusals.
    let mut seen = Vec::new();
    while seen.len() < 3 {
        let env = obs.next().await;
        match env.event {
            Event::CommandAdmitted { command_id, duplicate, .. } => seen.push((command_id, duplicate)),
            Event::Rejected { .. } => panic!("observer saw a refusal"),
            _ => {}
        }
    }
    assert_eq!(seen, vec![("c1".to_string(), false), ("c1".to_string(), true), ("c2".to_string(), false)]);
    let recs = journal_records(&rig.journal, |r| decisions_for(r, &[&sub.id, &retry.id, &reused.id]) >= 1).await;
    assert_eq!(decisions_for(&recs, &[&sub.id, &retry.id, &reused.id, &stale_gen.id, &stale_session.id]), 1);
    assert_eq!(CommandLog::count_on_disk(&dir.join("commands.jsonl")), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_lost_ack_then_reconnect_and_retry_returns_the_recorded_result() {
    let dir = command_dir("lostack");
    let rig = command_rig(&dir, "b1", None).await;
    let (mut c, _) = Client::attach(&rig, "host", Role::Controller).await;
    c.send(submit("c1", 0, "hi")).await;
    // The host dies before reading anything.
    drop(c);
    let recs = journal_records(&rig.journal, |r| r.iter().any(|e| matches!(e.event, Event::AgentDone { .. }))).await;
    let response = recs.iter().find_map(|e| match &e.event { Event::ResponseStarted { response_id, request_id, .. } if request_id == "c1" => Some(response_id.clone()), _ => None }).unwrap();
    // Let the result record land, then reconnect and retry.
    for _ in 0..100 {
        if std::fs::read_to_string(dir.join("commands.jsonl")).unwrap().contains(r#""status":"completed""#) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(Client::generation(&rig).await, Some(1));
    let (mut c, role) = Client::attach(&rig, "host-2", Role::Controller).await;
    assert_eq!(role, Role::Controller, "the dead host's controller slot was released");
    c.send(submit("c1", 0, "hi")).await;
    let Event::CommandAdmitted { duplicate: true, status: CommandStatus::Completed, response_id: Some(r), result_text: Some(t), .. } = c.next().await.event else { panic!() };
    assert_eq!(r, response);
    assert!(t.starts_with("hi! I'm alive"));
    let recs = journal_records(&rig.journal, |_| true).await;
    assert_eq!(recs.iter().filter(|e| matches!(e.event, Event::Decision { .. })).count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Both crash windows: the first boot "dies" right after the durable step (in a real process,
/// `RTH_AGENTD_CRASH_AFTER` exits 86 there); a second boot over the same state recovers the
/// command as interrupted, never re-runs it, and a retry gets the recorded state.
async fn crash_window(name: &str, at: CrashPoint) -> (Option<String>, Option<String>, String, usize) {
    let dir = command_dir(name);
    let rig = command_rig(&dir, "b1", Some(at)).await;
    let (mut c, _) = Client::attach(&rig, "host", Role::Controller).await;
    let sub = c.send(submit("c1", 0, "hi")).await;
    // The first boot never acknowledges in window 1; in window 2 the ack and Decision went out.
    let mut acked = false;
    let wait_ms = if at == CrashPoint::Dispatched { 2000 } else { 300 };
    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
    while let Ok(res) = tokio::time::timeout_at(deadline, read_frame(&mut c.reader, &mut c.buf)).await {
        let Ok(line) = res else { break };
        let env = Envelope::parse_from(&line, Source::Guest).unwrap();
        acked |= matches!(env.event, Event::CommandAdmitted { .. });
        assert!(!matches!(env.event, Event::ResponseStarted { .. }), "the effect never reached the backend");
    }
    assert_eq!(acked, at == CrashPoint::Dispatched);
    drop(c);

    let rig2 = command_rig(&dir, "b2", None).await;
    assert_eq!(Client::generation(&rig2).await, Some(1));
    let (mut c, _) = Client::attach(&rig2, "host", Role::Controller).await;
    let retry = c.send(submit("c1", 0, "hi")).await;
    let env = c.next().await;
    let Event::CommandAdmitted { generation: 1, duplicate: true, status: CommandStatus::Interrupted, decision_id, response_id, result_text: None, detail: Some(detail), .. } = env.event else {
        panic!("{:?}", env.event)
    };
    // Nothing was re-run: no response on the second boot, and one Decision at most overall.
    let mut quiet = true;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
    while let Ok(line) = tokio::time::timeout_at(deadline, read_frame(&mut c.reader, &mut c.buf)).await {
        quiet &= !matches!(Envelope::parse_from(&line.unwrap(), Source::Guest).unwrap().event, Event::ResponseStarted { .. } | Event::Decision { .. });
    }
    assert!(quiet);
    let recs = journal_records(&rig2.journal, |_| true).await;
    let decisions = decisions_for(&recs, &[&sub.id, &retry.id]);
    let _ = std::fs::remove_dir_all(&dir);
    (decision_id, response_id, detail, decisions)
}

#[tokio::test]
async fn crash_after_admission_before_dispatch_is_recovered_interrupted_without_effect() {
    let (decision, response, detail, decisions) = crash_window("w1", CrashPoint::Admitted).await;
    assert_eq!((decision, response, decisions), (None, None, 0));
    assert!(detail.contains("no effect was started"), "{detail}");
}

#[tokio::test]
async fn crash_after_dispatch_before_result_keeps_identity_and_reports_unknown_effect() {
    let (decision, response, detail, decisions) = crash_window("w2", CrashPoint::Dispatched).await;
    assert!(decision.is_some() && response.is_some());
    assert_eq!(decisions, 1, "the one Decision of the first boot, none on retry");
    assert!(detail.contains("may have started"), "{detail}");
}

#[tokio::test]
async fn an_agent_without_an_instance_session_refuses_commands() {
    let rig = rig("nocmd").await;
    let (mut c, _) = Client::attach(&rig, "host", Role::Controller).await;
    let sub = c.send(submit("c1", 0, "hi")).await;
    let env = c.next().await;
    let Event::Rejected { reason } = env.event else { panic!() };
    assert!(reason.contains("no instance session") && env.cause.as_deref() == Some(sub.id.as_str()));
}

#[tokio::test]
async fn a_failed_admission_write_fails_closed_until_restart_recovery() {
    let dir = command_dir("poison");
    let rig = command_rig_with(&dir, "b1", None, Some(commands::WriteFault::SyncError)).await;
    let (mut c, _) = Client::attach(&rig, "host", Role::Controller).await;
    for (id, generation) in [("c1", 0), ("c1", 0), ("c2", 0)] {
        let sent = c.send(submit(id, generation, "hi")).await;
        let env = c.next().await;
        let env = if matches!(env.event, Event::JournalFault { .. }) { c.next().await } else { env };
        let Event::Rejected { reason } = &env.event else { panic!("{:?}", env.event) };
        assert!(reason.contains(commands::DURABILITY_UNKNOWN) && !reason.contains("not admitted"), "{reason}");
        assert_eq!(env.cause.as_deref(), Some(sent.id.as_str()));
    }
    let recs = journal_records(&rig.journal, |_| true).await;
    assert_eq!(recs.iter().filter(|e| matches!(e.event, Event::Decision { .. })).count(), 0);
    drop(c);
    // Restart: the fully written record is the one valid admission, recovered as interrupted.
    let rig2 = command_rig(&dir, "b2", None).await;
    let (mut c, _) = Client::attach(&rig2, "host", Role::Controller).await;
    c.send(submit("c1", 0, "hi")).await;
    let Event::CommandAdmitted { duplicate: true, status: CommandStatus::Interrupted, decision_id: None, .. } = c.next().await.event else { panic!() };
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_controller_lease_belongs_to_the_connection_not_the_label() {
    let rig = rig("lease").await;
    let (mut a, role_a) = Client::attach(&rig, "X", Role::Controller).await;
    assert_eq!(role_a, Role::Controller);
    // B reuses the label while A is alive: Observer, and its Ready reaches only B.
    let (b, role_b) = Client::attach(&rig, "X", Role::Controller).await;
    assert_eq!(role_b, Role::Observer);
    drop(b);
    tokio::time::sleep(Duration::from_millis(50)).await;
    // B's disconnect must not release A's lease.
    let (mut c, role_c) = Client::attach(&rig, "C", Role::Controller).await;
    assert_eq!(role_c, Role::Observer, "C must not become a second controller");
    let refused = c.send(Event::UserText { request_id: "c-q".into(), text: "hi".into() }).await;
    loop {
        let env = c.recv().await;
        if let Event::Rejected { reason } = &env.event {
            assert!(reason.contains("observer") && env.cause.as_deref() == Some(refused.id.as_str()));
            break;
        }
        assert!(!matches!(env.event, Event::Ready { .. }), "no other attachment's Ready leaks to C");
    }
    // Only A can submit.
    a.send(Event::UserText { request_id: "a-q".into(), text: "hi".into() }).await;
    loop {
        if let Event::ResponseStarted { request_id, .. } = a.recv().await.event {
            assert_eq!(request_id, "a-q");
            break;
        }
    }
    // The owner leaving frees the lease for the next attach.
    drop(a);
    drop(c);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (_d, role_d) = Client::attach(&rig, "D", Role::Controller).await;
    assert_eq!(role_d, Role::Controller);
}

// ── media sidecars and context restore (council/30) ──

fn fresh_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rth-agentd-state-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fake_session(boot: &str) -> Session {
    let started = Instant::now();
    backend::fake(Duration::from_millis(2), move || started.elapsed(), boot.to_string())
}

fn opts(crash_after: Option<&str>) -> StartOpts {
    StartOpts { crash_after: crash_after.map(str::to_string), command_crash: None, command_fault: None }
}

/// One process lifetime: its own runtime on its own thread, dropped at the end (every task
/// of that agent stops, as on a restart). Returns what `f` returned.
fn lifetime<T: Send + 'static>(f: impl FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>> + Send + 'static) -> T {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let out = rt.block_on(f());
        rt.shutdown_timeout(Duration::from_secs(2));
        out
    })
    .join()
    .unwrap()
}

/// Ask one text and return the reply text and the Hello's instance identity.
async fn ask(rig: &Rig, text: &str) -> (String, Option<alex_protocol::deploy::InstanceIdentity>) {
    let stream = TcpStream::connect(rig.addr).await.unwrap();
    let (read, write) = stream.into_split();
    let mut c = Client { reader: BufReader::new(read), write, buf: Vec::new(), stamper: Stamper::new(Source::Host, "ask", Box::new(MonotonicClock::start())) };
    let Event::Hello { instance, .. } = c.recv().await.event else { panic!("no hello") };
    c.send(Event::Attach { protocol: PROTOCOL_VERSION, attachment_id: "ask".into(), role: Role::Controller }).await;
    let q = c.send(Event::UserText { request_id: "q".into(), text: text.into() }).await;
    let response = loop {
        if let Event::ResponseStarted { response_id, request_id, .. } = c.recv().await.event
            && request_id == "q"
        {
            break response_id;
        }
    };
    let reply: String = c
        .until_done(&response)
        .await
        .iter()
        .filter_map(|e| match &e.event {
            Event::AgentDelta { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect();
    let _ = q;
    // The terminal reached the wire; wait until the writer thread also wrote it, as a test of
    // a restart must not race the previous lifetime's queued writes.
    journal_records(&rig.journal, |r| r.iter().any(|e| matches!(&e.event, Event::AgentDone { response_id, .. } if *response_id == response))).await;
    (reply, instance)
}

/// Wait (bounded) until the snapshot's fold holds a model turn containing `text`.
async fn snapshot_has(dir: &std::path::Path, text: &str) -> context::Snapshot {
    for _ in 0..300 {
        if let Ok(b) = std::fs::read(dir.join("context.json"))
            && let Ok(s) = serde_json::from_slice::<context::Snapshot>(&b)
            && s.fold.turns.iter().any(|t| t.text.contains(text))
        {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no snapshot with {text:?}");
}

#[test]
fn a_fact_said_before_a_restart_is_recalled_after_it_and_nothing_is_replayed() {
    let dir = fresh_dir("recall");
    let d = dir.clone();
    let first = lifetime(move || {
        Box::pin(async move {
            let rig = state_rig(&d, "boot1", fake_session("boot1"), opts(None)).await;
            let (reply, inst) = ask(&rig, "remember that the code word is heron").await;
            assert_eq!(reply, "OK, I'll remember that.");
            let inst = inst.unwrap();
            assert_eq!(inst.context, "not_restored", "a fresh state dir has no snapshot");
            snapshot_has(&d, "OK, I'll remember that.").await;
            inst.context_restore.unwrap()
        })
    });
    assert_eq!(first.detail.split(';').next(), Some("no snapshot"));
    let journal_before = std::fs::read(dir.join("journal.jsonl")).unwrap();

    let d = dir.clone();
    let (reply, inst) = lifetime(move || {
        Box::pin(async move {
            let rig = state_rig(&d, "boot2", fake_session("boot2"), opts(None)).await;
            ask(&rig, "what did I ask you to remember?").await
        })
    });
    assert_eq!(reply, "You asked me to remember: the code word is heron.");
    let inst = inst.unwrap();
    let r = inst.context_restore.unwrap();
    assert_eq!((inst.context.as_str(), r.status.as_str(), r.method.as_str()), ("restored", "restored", "backend_state"));
    assert_eq!(r.turns, 2);
    // History is append-only across the restart, and the old input was not re-executed.
    let journal_after = std::fs::read(dir.join("journal.jsonl")).unwrap();
    assert_eq!(&journal_after[..journal_before.len()], &journal_before[..]);
    let recs: Vec<Envelope> = String::from_utf8(journal_after).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let decisions = recs.iter().filter(|e| matches!(e.event, Event::Decision { .. })).count();
    assert_eq!(decisions, 2, "one decision per input ever sent; the restart replayed nothing");

    // Control: without the snapshot the same question finds nothing, and says not_restored.
    std::fs::remove_file(dir.join("context.json")).unwrap();
    let d = dir.clone();
    let (reply, inst) = lifetime(move || Box::pin(async move { ask(&state_rig(&d, "boot3", fake_session("boot3"), opts(None)).await, "what did I ask you to remember?").await }));
    assert_eq!(reply, "You haven't asked me to remember anything in this context.");
    assert_eq!(inst.unwrap().context, "not_restored");
}

#[test]
fn stale_corrupt_and_mismatching_snapshots_are_never_restored() {
    let dir = fresh_dir("stale");
    let d = dir.clone();
    lifetime(move || {
        Box::pin(async move {
            let rig = state_rig(&d, "s1", fake_session("s1"), opts(None)).await;
            ask(&rig, "remember that it rains").await;
            snapshot_has(&d, "OK, I'll remember that.").await;
        })
    });
    let good = std::fs::read(dir.join("context.json")).unwrap();
    let journal = std::fs::read(dir.join("journal.jsonl")).unwrap();
    let boot = |name: &'static str, dir: PathBuf| {
        lifetime(move || Box::pin(async move { ask(&state_rig(&dir, name, fake_session(name), opts(None)).await, "what did I ask you to remember?").await }))
    };
    // 1. Corrupt snapshot: refused and set aside.
    std::fs::write(dir.join("context.json"), b"{not json").unwrap();
    let (reply, inst) = boot("s2", dir.clone());
    let r = inst.unwrap().context_restore.unwrap();
    assert_eq!(r.status, "not_restored");
    assert!(r.detail.contains("corrupt"), "{}", r.detail);
    assert!(reply.contains("haven't"));
    assert!(std::fs::read_dir(&dir).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains("rejected")));
    // 2. Stale: the journal is shorter than the watermark (a swapped volume).
    std::fs::write(dir.join("context.json"), &good).unwrap();
    std::fs::write(dir.join("journal.jsonl"), &journal[..journal.len() / 2]).unwrap();
    let (_, inst) = boot("s3", dir.clone());
    let r = inst.unwrap().context_restore.unwrap();
    assert_eq!(r.status, "not_restored");
    assert!(r.detail.contains("stale") || r.detail.contains("no longer hash"), "{}", r.detail);
    // 3. Same length, different bytes in the prefix.
    let mut tampered = journal.clone();
    let i = tampered.windows(11).position(|w| w == b"agentd boot").unwrap();
    tampered[i] = b'A';
    std::fs::write(dir.join("journal.jsonl"), &tampered).unwrap();
    std::fs::write(dir.join("context.json"), &good).unwrap();
    let (_, inst) = boot("s4", dir.clone());
    let r = inst.unwrap().context_restore.unwrap();
    assert_eq!(r.status, "not_restored");
    assert!(r.detail.contains("no longer hash"), "{}", r.detail);
    // 4. Another session's snapshot (incompatible).
    let mut other: serde_json::Value = serde_json::from_slice(&good).unwrap();
    other["session_id"] = "sess-other".into();
    std::fs::write(dir.join("context.json"), serde_json::to_vec(&other).unwrap()).unwrap();
    let (_, inst) = boot("s5", dir.clone());
    assert!(inst.unwrap().context_restore.unwrap().detail.contains("incompatible"));
}

#[test]
fn a_crash_after_the_commit_before_the_snapshot_restores_the_older_snapshot_plus_the_tail() {
    let dir = fresh_dir("barrier-crash");
    let d = dir.clone();
    lifetime(move || {
        Box::pin(async move {
            let rig = state_rig(&d, "c1", fake_session("c1"), opts(None)).await;
            ask(&rig, "remember that the door is blue").await;
            snapshot_has(&d, "OK, I'll remember that.").await;
        })
    });
    let older = std::fs::read(dir.join("context.json")).unwrap();
    // The next lifetime freezes right after each barrier commit: it never writes a snapshot.
    let d = dir.clone();
    lifetime(move || {
        Box::pin(async move {
            let rig = state_rig(&d, "c2", fake_session("c2"), opts(Some("context_barrier_committed"))).await;
            let (reply, _) = ask(&rig, "remember that the door is green").await;
            assert_eq!(reply, "OK, I'll remember that.");
        })
    });
    assert_eq!(std::fs::read(dir.join("context.json")).unwrap(), older, "no snapshot after the crash point");
    let d = dir.clone();
    let (reply, inst) = lifetime(move || Box::pin(async move { ask(&state_rig(&d, "c3", fake_session("c3"), opts(None)).await, "what did I ask you to remember?").await }));
    let r = inst.unwrap().context_restore.unwrap();
    assert_eq!(r.status, "restored");
    assert!(r.tail_records > 0, "the newer turns came from the tail rule");
    assert_eq!(reply, "You asked me to remember: the door is green.");
}

/// Agent audio leaves the journal: the wire keeps base64, the journal copy is empty, and a
/// durable `media_stored` (blob + directory fsynced first) covers every chunk.
#[tokio::test]
async fn agent_audio_goes_to_durable_sidecars_and_the_journal_keeps_only_references() {
    let dir = fresh_dir("sidecar");
    let rig = state_rig(&dir, "m1", fake_session("m1"), opts(None)).await;
    let (mut c, _) = Client::attach(&rig, "ctl", Role::Controller).await;
    c.send(Event::UserText { request_id: "q1".into(), text: "say it aloud".into() }).await;
    let response = loop {
        if let Event::ResponseStarted { response_id, .. } = c.recv().await.event {
            break response_id;
        }
    };
    let wire = c.until_done(&response).await;
    let wire_pcm: Vec<u8> = wire
        .iter()
        .filter_map(|e| match &e.event {
            Event::AgentAudio { data, .. } => Some(base64::engine::general_purpose::STANDARD.decode(data).unwrap()),
            _ => None,
        })
        .flatten()
        .collect();
    let expected: Vec<u8> = (0..20).flat_map(backend::tone_chunk).collect();
    assert_eq!(wire_pcm, expected, "the speaker still gets the PCM on the wire");
    let recs = journal_records(&rig.journal, |r| {
        let stored: u64 = r.iter().filter_map(|e| match &e.event { Event::MediaStored { sample_start, sample_end, .. } => Some(sample_end - sample_start), _ => None }).sum();
        stored == 20 * backend::FAKE_CHUNK_SAMPLES as u64
    })
    .await;
    let journaled: Vec<_> = recs.iter().filter(|e| matches!(e.event, Event::AgentAudio { .. })).collect();
    assert_eq!(journaled.len(), 20);
    assert!(journaled.iter().all(|e| matches!(&e.event, Event::AgentAudio { data, .. } if data.is_empty())), "no PCM in the journal");
    for e in &recs {
        if let Event::MediaStored { ref_format, sha256, bytes, path, clock, first_event, .. } = &e.event {
            assert_eq!(ref_format, alex_protocol::MEDIA_REF_FORMAT);
            assert_eq!(media::verify(&dir.join(path), sha256, *bytes), media::Resolution::Ok);
            assert_eq!(clock, &rig.producer);
            assert_eq!(e.cause.as_ref(), Some(first_event));
        }
    }
    let resolved: Vec<u8> = media::resolve(&recs, &dir)
        .into_iter()
        .flat_map(|(_, pcm)| match pcm {
            media::ChunkPcm::Stored(b) => b,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(resolved, expected, "byte-exact from the sidecars");
    assert!(media::orphans(&dir.join("media"), &recs).is_empty());
}

/// Crash between the durable blob and its reference: no reference exists, the chunks read
/// as not durable, the orphan blob is tolerated, and a restart carries on.
#[test]
fn a_crash_between_blob_and_reference_leaves_an_orphan_never_a_dangling_reference() {
    let dir = fresh_dir("blob-crash");
    let d = dir.clone();
    lifetime(move || {
        Box::pin(async move {
            let rig = state_rig(&d, "b1", fake_session("b1"), opts(Some("media_blob_written"))).await;
            ask(&rig, "aloud please").await;
            // The writer froze after its first durable blob (a crash there).
            for _ in 0..300 {
                if std::fs::read_dir(d.join("media")).unwrap().count() > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
    });
    let recs: Vec<Envelope> = std::fs::read_to_string(dir.join("journal.jsonl")).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(!recs.iter().any(|e| matches!(e.event, Event::MediaStored { .. })), "no reference without the end of the write");
    let orphans = media::orphans(&dir.join("media"), &recs);
    assert_eq!(orphans.len(), 1, "{orphans:?}");
    assert!(media::resolve(&recs, &dir).iter().all(|(_, p)| *p == media::ChunkPcm::NotDurable));
    // The next boot tolerates the orphan and stores new audio normally.
    let d = dir.clone();
    lifetime(move || {
        Box::pin(async move {
            let rig = state_rig(&d, "b2", fake_session("b2"), opts(None)).await;
            ask(&rig, "aloud again").await;
            journal_records(&rig.journal, |r| r.iter().any(|e| matches!(&e.event, Event::MediaStored { .. }))).await;
        })
    });
    let recs: Vec<Envelope> = std::fs::read_to_string(dir.join("journal.jsonl")).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(media::resolve(&recs, &dir).iter().any(|(_, p)| matches!(p, media::ChunkPcm::Stored(_))));
}

#[tokio::test]
async fn missing_truncated_and_wrong_hash_blobs_resolve_as_damaged_and_old_inline_records_still_read() {
    let dir = fresh_dir("damage");
    let rig = state_rig(&dir, "d1", fake_session("d1"), opts(None)).await;
    ask(&rig, "aloud").await;
    let recs = journal_records(&rig.journal, |r| {
        r.iter().filter_map(|e| match &e.event { Event::MediaStored { sample_end, .. } => Some(*sample_end), _ => None }).max() == Some(20 * backend::FAKE_CHUNK_SAMPLES as u64)
    })
    .await;
    let refs: Vec<(String, u64)> = recs.iter().filter_map(|e| match &e.event { Event::MediaStored { sha256, bytes, .. } => Some((sha256.clone(), *bytes)), _ => None }).collect();
    assert!(refs.len() >= 3, "{refs:?}");
    let media_dir = dir.join("media");
    std::fs::remove_file(media_dir.join(&refs[0].0)).unwrap();
    std::fs::write(media_dir.join(&refs[1].0), b"short").unwrap();
    let mut bad = std::fs::read(media_dir.join(&refs[2].0)).unwrap();
    bad[0] ^= 0xff;
    std::fs::write(media_dir.join(&refs[2].0), &bad).unwrap();
    let kinds: Vec<String> = media::resolve(&recs, &dir)
        .into_iter()
        .map(|(_, p)| match p {
            media::ChunkPcm::Damaged(media::Resolution::Missing) => "missing".into(),
            media::ChunkPcm::Damaged(media::Resolution::WrongLength { .. }) => "truncated".into(),
            media::ChunkPcm::Damaged(media::Resolution::WrongHash { .. }) => "wrong_hash".into(),
            media::ChunkPcm::Stored(_) => "ok".into(),
            other => format!("{other:?}"),
        })
        .collect();
    for k in ["missing", "truncated", "wrong_hash"] {
        assert!(kinds.iter().any(|x| x == k), "{k} not reported: {kinds:?}");
    }
    // An older record with inline base64 still reads as itself.
    let old = r#"{"v":2,"id":"guest-old:7","producer":"guest-old","seq":7,"t_ns":1,"source":"guest","kind":"agent_audio","response_id":"r-old","chunk":0,"sample_offset":0,"sample_rate":24000,"format":"s16le","data":"AQIDBA=="}"#;
    let env: Envelope = serde_json::from_str(old).unwrap();
    assert_eq!(media::resolve(&[env], &dir)[0].1, media::ChunkPcm::Inline(vec![1, 2, 3, 4]));
}

/// Microphone PCM is stored too; the fake hears it, opens its own turn and links the
/// utterance it minted (it produces both, so the link is evidence, not arrival order).
#[tokio::test]
async fn mic_audio_is_stored_and_the_fake_links_its_own_utterance() {
    let dir = fresh_dir("mic");
    let rig = state_rig(&dir, "u1", fake_session("u1"), opts(None)).await;
    let (mut c, _) = Client::attach(&rig, "ctl", Role::Controller).await;
    let pcm: Vec<u8> = (0..12_800u32).map(|i| (i * 7) as u8).collect(); // 400 ms at 16 kHz
    for (i, chunk) in pcm.chunks(1280).enumerate() {
        let data = base64::engine::general_purpose::STANDARD.encode(chunk);
        c.send(Event::UserAudio { stream_id: "mic-1".into(), chunk: i as u64, sample_offset: i as u64 * 640, sample_rate: 16_000, format: "s16le".into(), data, digest: None }).await;
    }
    c.send(Event::UserAudioEnd { stream_id: "mic-1".into(), chunks: 10, samples: 6400, dropped_chunks: 0 }).await;
    let (mut transcript, mut decision, mut started) = (None, None, None);
    while started.is_none() {
        let env = c.recv().await;
        match env.event {
            Event::InputTranscript { utterance_id, association, response_id, is_final, .. } => transcript = Some((utterance_id, association, response_id, is_final)),
            Event::Decision { utterance_id, policy, .. } => decision = Some((utterance_id, policy)),
            Event::ResponseStarted { response_id, utterance_id, .. } => started = Some((response_id, utterance_id)),
            _ => {}
        }
    }
    let (uid, assoc, rid, fin) = transcript.unwrap();
    let (duid, policy) = decision.unwrap();
    let (srid, suid) = started.unwrap();
    assert_eq!(policy, "provider:fake-endpoint@v1");
    assert_eq!((assoc.as_deref(), fin), (Some("provider"), Some(true)));
    assert_eq!((rid.as_ref(), uid.as_ref(), uid.as_ref()), (Some(&srid), duid.as_ref(), suid.as_ref()));
    let recs = journal_records(&rig.journal, |r| r.iter().any(|e| matches!(&e.event, Event::MediaStored { media, .. } if media == "user_audio"))).await;
    let mic: Vec<u8> = media::resolve(&recs, &dir)
        .into_iter()
        .filter(|((k, _), _)| k.starts_with("user_audio"))
        .flat_map(|(_, p)| match p {
            media::ChunkPcm::Stored(b) => b,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(mic, pcm, "the microphone stream is replayable byte for byte");
}

/// A fake-written lineage restored into Gemini: Hello says not_restored until the history
/// went out on the first provider session, then partial (text_history), never restored.
#[test]
fn gemini_restore_is_partial_only_after_the_history_was_sent() {
    let dir = fresh_dir("gemini-restore");
    let d = dir.clone();
    lifetime(move || {
        Box::pin(async move {
            let rig = state_rig(&d, "g1", fake_session("g1"), opts(None)).await;
            ask(&rig, "remember that the code word is heron").await;
            snapshot_has(&d, "OK, I'll remember that.").await;
        })
    });
    let d = dir.clone();
    lifetime(move || {
        Box::pin(async move {
            let (url, mut conns) = gemini::tests::mock().await;
            let mut cfg = gemini::Config::for_test(url);
            cfg.response_prefix = "g2-v".into();
            let rig = state_rig(&d, "g2", gemini::connect(cfg), opts(None)).await;
            let (mut c, _) = Client::attach(&rig, "ctl", Role::Controller).await;
            let (mut peer, _, _) = gemini::tests::accept_setup(&mut conns).await;
            let history = gemini::tests::recv_json(&mut peer).await;
            assert_eq!(history["clientContent"]["turnComplete"], serde_json::json!(false));
            assert_eq!(history["clientContent"]["turns"][0]["parts"][0]["text"], serde_json::json!("remember that the code word is heron"));
            let report = loop {
                if let Event::ContextRestore { status, method, detail, .. } = c.recv().await.event {
                    break (status, method, detail);
                }
            };
            assert_eq!((report.0.as_str(), report.1.as_str()), ("partial", "text_history"), "{}", report.2);
            let stream = TcpStream::connect(rig.addr).await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut buf = Vec::new();
            let hello = Envelope::parse_from(&read_frame(&mut reader, &mut buf).await.unwrap(), Source::Guest).unwrap();
            let Event::Hello { instance: Some(i), .. } = hello.event else { panic!() };
            assert_eq!(i.context, "partial");
        })
    });
}

/// OpenAI Realtime (mock, zero spend): the microphone reaches the provider resampled to
/// 24 kHz, a provider-opened reply is caused by a Decision under the OpenAI policy, and the
/// provider's barge-in (`response.done` cancelled, `turn_detected`) clears the host queue,
/// ends the response cancelled, and is followed by its `ResponseDiagnostic`, linked to that
/// AgentDone envelope and to the Decision (council/41 §7.2, Astra brain:227).
#[tokio::test]
async fn openai_voice_path_barge_in_and_the_linked_diagnostic() {
    use openai_realtime::tests as oai;
    use alex_voice::mic::{MicChunker, Tally};
    use alex_voice::owner::{ClearReason, SpeechOwner};
    use alex_voice::queue::PlayQueue;
    use serde_json::json;

    let (url, mut conns) = oai::mock().await;
    let rig = rig_with("oai-voice", openai_realtime::connect(openai_realtime::Config::for_test(url))).await;
    let (mut c, _) = Client::attach(&rig, "ctl", Role::Controller).await;
    let (mut peer, _, _) = oai::accept_setup(&mut conns).await;
    loop {
        if let Event::Log { msg, .. } = c.recv().await.event
            && msg.starts_with("openai-realtime ready")
        {
            assert!(msg.contains("vad=semantic_vad") && msg.contains("voice=marin") && msg.contains("persona=rth-persona-v2"), "{msg}");
            break;
        }
    }

    // 300 ms of a 16 kHz tone, in 40 ms chunks, then the stream end.
    let tone = alex_voice::vad::tone(300.0, -12.0, 300, 16_000);
    let mut mic = MicChunker::new("mic-1", 40);
    let mut tally = Tally::default();
    let mut sent_ids = Vec::new();
    for e in mic.push(&tone) {
        tally.sent(&e);
        sent_ids.push(c.send(e).await.id);
    }
    let (last, end) = mic.finish(&tally);
    if let Some(e) = last {
        tally.sent(&e);
        sent_ids.push(c.send(e).await.id);
    }
    c.send(end).await;
    // The provider hears it at 24 kHz: ceil((N - 1) · 3 / 2) samples for N input samples.
    let want = ((tone.len() as u64 - 1) * 3).div_ceil(2);
    let mut heard = 0u64;
    while heard < want {
        let m = oai::recv_json(&mut peer).await;
        assert_eq!(m["type"], "input_audio_buffer.append");
        heard += (base64::engine::general_purpose::STANDARD.decode(m["audio"].as_str().unwrap()).unwrap().len() / 2) as u64;
    }
    assert_eq!(heard, want);

    // The provider ends the turn and opens its reply.
    oai::send(&mut peer, json!({"type": "input_audio_buffer.committed", "item_id": "item_u1"})).await;
    oai::reply(&mut peer, "resp_1", Some("item_u1")).await;
    oai::send(&mut peer, json!({"type": "conversation.item.input_audio_transcription.completed", "item_id": "item_u1", "transcript": "olá"})).await;
    for _ in 0..10 {
        oai::send(&mut peer, oai::audio_delta("resp_1", &vec![0x10; 9600])).await; // 200 ms each
    }
    let mut owner = SpeechOwner::new(Arc::new(PlayQueue::with_seconds(48_000, 30.0)));
    let (mut decision, mut response, mut audio_chunks) = (None, None, 0);
    while audio_chunks < 10 {
        let env = c.recv().await;
        match &env.event {
            Event::Decision { policy, trigger_event, .. } => {
                assert_eq!(policy, "provider:openai-realtime-vad@v1");
                assert_eq!(trigger_event, sent_ids.last().unwrap());
                decision = Some(env.id.clone());
            }
            Event::ResponseStarted { response_id, request_id, utterance_id } => {
                assert_eq!(request_id, "mic-1");
                assert_eq!(env.cause, decision);
                assert_eq!(*utterance_id, None, "a position is not an answers-to identity (Astra A-R2)");
                response = Some(response_id.clone());
            }
            Event::AgentAudio { sample_rate, .. } => {
                assert_eq!((*sample_rate, &env.cause), (24_000, &decision), "no uncaused output");
                owner.on_envelope(&env);
                audio_chunks += 1;
            }
            Event::InputTranscript { text, is_final, association, utterance_id, response_id, .. } => {
                assert_eq!((text.as_str(), *is_final, association.as_deref()), ("olá", Some(true), Some("unknown")));
                assert_eq!((utterance_id.as_deref(), response_id.as_deref()), (Some("u1"), None), "the transcript names no reply");
            }
            _ => {}
        }
    }
    let response = response.unwrap();
    assert!(owner.queue().stats().queued > 48_000);

    // Barge-in on the provider: `interrupted` clears locally, then the cancelled terminal.
    oai::send(&mut peer, json!({"type": "input_audio_buffer.speech_started", "item_id": "item_u2"})).await;
    oai::send(&mut peer, oai::done("resp_1", "cancelled", Some("turn_detected"))).await;
    let mut cleared = None;
    let mut done_id = None;
    let mut diagnostic = None;
    while diagnostic.is_none() {
        let env = c.recv().await;
        match &env.event {
            Event::ProviderSignal { signal, .. } if signal == "interrupted" => cleared = owner.on_envelope(&env),
            Event::AgentDone { response_id, status } => {
                assert_eq!((response_id, *status), (&response, ResponseStatus::Cancelled));
                done_id = Some(env.id.clone());
            }
            Event::ResponseDiagnostic { .. } => diagnostic = Some(env),
            _ => {}
        }
    }
    assert_eq!(cleared.expect("interrupted clears the queue").reason, ClearReason::ProviderInterrupted);
    assert_eq!(owner.queue().stats().queued, 0);
    let diagnostic = diagnostic.unwrap();
    assert_eq!(diagnostic.cause, decision, "caused by the Decision envelope");
    let Event::ResponseDiagnostic { response_id, session_generation, terminal_event_id, provider_status, provider_reason, terminal_status_mapped, outcome_source, local_reason } =
        &diagnostic.event
    else {
        unreachable!()
    };
    assert_eq!(Some(terminal_event_id), done_id.as_ref(), "linked to the exact AgentDone");
    assert_eq!((response_id, *session_generation), (&response, 1));
    assert_eq!((provider_status.as_deref(), provider_reason.as_deref()), (Some("cancelled"), Some("turn_detected")));
    assert_eq!((*terminal_status_mapped, outcome_source.as_str(), local_reason), (ResponseStatus::Cancelled, "provider", &None));

    // Journal: the diagnostic follows its terminal and both resolve to journaled records.
    let recs = journal_records(&rig.journal, |r| r.iter().any(|e| matches!(e.event, Event::ResponseDiagnostic { .. }))).await;
    let at = |id: &str| recs.iter().position(|e| e.id == id).unwrap();
    assert!(at(done_id.as_ref().unwrap()) < at(&diagnostic.id));
    assert!(recs.iter().any(|e| Some(&e.id) == decision.as_ref() && matches!(e.event, Event::Decision { .. })));
    // The DSH identity consumer (plugins/dsh-session/src/voice.mjs:5–24) pairs a transcript
    // with a reply only by `association: "provider"` + `response_id`, or by an utterance id
    // shared with a Decision or `response_started`. The journal offers it neither.
    for e in &recs {
        match &e.event {
            Event::InputTranscript { association, response_id, .. } => assert!(association.as_deref() != Some("provider") && response_id.is_none(), "{e:?}"),
            Event::Decision { utterance_id, .. } | Event::ResponseStarted { utterance_id, .. } => assert!(utterance_id.is_none(), "{e:?}"),
            _ => {}
        }
    }
}

#[test]
fn openai_restore_is_partial_only_after_the_items_were_sent() {
    let dir = fresh_dir("openai-restore");
    let d = dir.clone();
    lifetime(move || {
        Box::pin(async move {
            let rig = state_rig(&d, "o1", fake_session("o1"), opts(None)).await;
            ask(&rig, "remember that the code word is heron").await;
            snapshot_has(&d, "OK, I'll remember that.").await;
        })
    });
    let d = dir.clone();
    lifetime(move || {
        Box::pin(async move {
            let (url, mut conns) = openai_realtime::tests::mock().await;
            let mut cfg = openai_realtime::Config::for_test(url);
            cfg.response_prefix = "o2-v".into();
            let rig = state_rig(&d, "o2", openai_realtime::connect(cfg), opts(None)).await;
            let (mut c, _) = Client::attach(&rig, "ctl", Role::Controller).await;
            let (mut peer, _, _) = openai_realtime::tests::accept_setup(&mut conns).await;
            let first = openai_realtime::tests::recv_json(&mut peer).await;
            assert_eq!(first["item"]["content"][0], serde_json::json!({"type": "input_text", "text": "remember that the code word is heron"}));
            let second = openai_realtime::tests::recv_json(&mut peer).await;
            assert_eq!(second["item"]["role"], "assistant");
            let report = loop {
                if let Event::ContextRestore { status, method, detail, .. } = c.recv().await.event {
                    break (status, method, detail);
                }
            };
            assert_eq!((report.0.as_str(), report.1.as_str()), ("partial", "text_history"), "{}", report.2);
            assert!(report.2.contains("as conversation.item.create text items on the first provider session"), "{}", report.2);
        })
    });
}

/// Astra A-R1/A-R5 at runtime: a durable command sent through the OpenAI codec whose request
/// the provider never echoes ends with exactly one `AgentDone{failed}` (no `ResponseStarted`:
/// it was never associated), its `ResponseDiagnostic` (`local`, `unassociated`) linked to that
/// terminal, a command log settled as `failed` (a retry of the identical frame reports it), and
/// a provider-session reset.
#[tokio::test]
async fn an_unassociated_openai_command_settles_failed_once() {
    let dir = command_dir("openai-unassociated");
    let (url, mut conns) = openai_realtime::tests::mock().await;
    let mut cfg = openai_realtime::Config::for_test(url);
    cfg.response_prefix = "o1-v".into();
    let rig = state_rig(&dir, "o1", openai_realtime::connect(cfg), opts(None)).await;
    let (mut c, _) = Client::attach(&rig, "host", Role::Controller).await;
    let (mut peer, _, _) = openai_realtime::tests::accept_setup(&mut conns).await;
    c.send(submit("c1", 0, "olá")).await;
    assert_eq!(openai_realtime::tests::recv_json(&mut peer).await["type"], "conversation.item.create");
    assert_eq!(openai_realtime::tests::recv_json(&mut peer).await["type"], "response.create");
    // No echo: the request fails locally after the association bound.
    let mut seen = Vec::new();
    let done = loop {
        let env = c.recv().await;
        if let Event::AgentDone { status, .. } = &env.event {
            assert_eq!(*status, ResponseStatus::Failed);
            break env;
        }
        seen.push(env);
    };
    assert!(!seen.iter().any(|e| matches!(e.event, Event::ResponseStarted { .. })), "never associated, never started");
    let Event::AgentDone { response_id, .. } = &done.event else { unreachable!() };
    let diagnostic = loop {
        let env = c.recv().await;
        if let Event::ResponseDiagnostic { .. } = env.event {
            break env;
        }
    };
    let Event::ResponseDiagnostic { response_id: rid, terminal_event_id, outcome_source, local_reason, .. } = &diagnostic.event else { unreachable!() };
    assert_eq!((rid, terminal_event_id, outcome_source.as_str(), local_reason.as_deref()), (response_id, &done.id, "local", Some("unassociated")));
    assert_eq!(diagnostic.cause, done.cause, "both caused by the command's Decision");
    // The session is reset, and the command is settled as failed.
    let _next_session = openai_realtime::tests::accept_setup(&mut conns).await;
    let mut status = None;
    for _ in 0..50 {
        c.send(submit("c1", 0, "olá")).await;
        let dup = loop {
            let env = c.recv().await;
            if matches!(env.event, Event::CommandAdmitted { .. }) {
                break env;
            }
        };
        let Event::CommandAdmitted { duplicate: true, status: s, .. } = dup.event else { panic!("{:?}", dup.event) };
        if s.is_terminal() {
            status = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status, Some(CommandStatus::Failed));
    let recs = journal_records(&rig.journal, |r| r.iter().any(|e| matches!(e.event, Event::ResponseDiagnostic { .. }))).await;
    assert_eq!(recs.iter().filter(|e| matches!(&e.event, Event::AgentDone { response_id: r, .. } if r == response_id)).count(), 1, "exactly one terminal");
}
