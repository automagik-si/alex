//! rth-agentd: the agent that lives inside the rth-core microVM.
//!
//! It outlives any host attachment. One backend session lives as long as the agent; host
//! attachments come and go. Every journaled event is admitted through one stamper and one
//! journal writer, so the file order is the canonical order.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use base64::Engine;
use alex_protocol::io::read_frame;
use alex_protocol::{
    AGENT_PORT, AudioDigest, Clock, CommandStatus, Envelope, Event, ResponseStatus, MAX_AUDIO_CHUNK_BYTES, MonotonicClock, PROTOCOL_VERSION, Received, Role,
    Source, Stamper, producer_name, utc_ms,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, broadcast, mpsc};

use crate::{alex_llm, backend, commands, context, gemini, instance, journal, media, openai_realtime};

use backend::{Command, Output, Session};
use commands::{Admission, CommandLog, CrashPoint};
use journal::Journal;

/// One bus message. `to` names the connection that alone may see it (a rejection belongs to
/// the frame's sender); `None` fans out to every attachment.
struct Outbound {
    to: Option<u64>,
    env: Envelope,
}

struct Agent {
    /// Stamping, journal admission and bus publication happen under this one lock, so seq
    /// order is file order and every connection's wire order.
    stamper: Mutex<Stamper>,
    /// A copy of the stamper's clock, read without the lock when a frame arrives.
    clock: MonotonicClock,
    producer: String,
    journal: Journal,
    journal_path: String,
    boot_id: String,
    utc_ms_at_origin: u64,
    started: Instant,
    attachments: AtomicU64,
    next_conn: AtomicU64,
    next_id: AtomicU64,
    context_rev: AtomicU64,
    /// Outbound events fan out to every attachment; a lagging one is told what it missed.
    bus: broadcast::Sender<Arc<Outbound>>,
    /// The controller lease: the server-generated connection id that owns it, plus the
    /// attachment label it gave (metadata only). Released only when that exact connection
    /// ends, never by another connection reusing the label (Astra brain:88).
    controller: Mutex<Option<(u64, String)>>,
    backend: mpsc::Sender<Command>,
    /// response id → id of the Decision envelope that chose it: the `cause` of every output.
    causes: std::sync::Mutex<HashMap<String, String>>,
    /// Checked deployment and instance identity of this boot (see `instance`).
    identity: instance::Boot,
    /// The backend session's name, reported in Hello.
    backend_name: String,
    /// The Decision policy of a provider-opened response (the backend's `opened_policy`).
    opened_policy: &'static str,
    /// What the backend's restore kind gives back, and how (`caps.restore`).
    restore: context::BackendKind,
    /// Open microphone streams, by stream id.
    ingress: std::sync::Mutex<HashMap<String, Ingress>>,
    /// The latest admitted microphone frame: (envelope id, stream id). A provider-opened turn
    /// names it as its trigger: the input the provider's activity detection acted on.
    last_audio: std::sync::Mutex<Option<(String, String)>>,
    /// The durable command log; `None` without an instance session (then commands are refused).
    commands: Option<Arc<std::sync::Mutex<CommandLog>>>,
    /// Serializes admissions, so generation order is admission order is wire order.
    admission: Mutex<()>,
    /// Mirror of the log's generation, read by Hello without touching the log's lock (which a
    /// blocking fsync may hold).
    command_gen: AtomicU64,
    /// response id → (command id, reply text so far) for responses that answer a command.
    command_of: std::sync::Mutex<HashMap<String, (String, String)>>,
    /// PCM waiting to become a durable segment, per stream.
    segmenter: std::sync::Mutex<media::Segmenter>,
    /// Segments to the blob writer thread; `None` when the store could not be opened.
    media_tx: Option<mpsc::Sender<media::Segment>>,
    /// This boot's model-context decision, updated when the backend reports more.
    context: std::sync::Mutex<alex_protocol::deploy::ContextReport>,
    /// Ask the snapshot writer for a new snapshot (coalesced); `None` without an instance.
    snapshot_tx: Option<mpsc::Sender<()>>,
    /// `RTH_AGENTD_CRASH_AFTER` fault injection for the media and context windows (tests set
    /// it directly; there the agent freezes at the point instead of exiting).
    crash_after: Option<String>,
}

/// One microphone stream as received: continuity and a running hash of its PCM.
struct Ingress {
    opened: u64,
    next_chunk: u64,
    next_sample: u64,
    chunks: u64,
    samples: u64,
    bytes: u64,
    gaps: u64,
    sha: Sha256,
}

impl Ingress {
    /// At most this many streams are tracked; the oldest is forgotten first.
    const MAX_STREAMS: usize = 16;
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Agent {
    fn new(
        journal: Journal,
        journal_path: String,
        producer: String,
        backend: mpsc::Sender<Command>,
        identity: instance::Boot,
        backend_name: String,
        opened_policy: &'static str,
    ) -> Self {
        let clock = MonotonicClock::start();
        let (bus, _) = broadcast::channel(1024);
        Agent {
            stamper: Mutex::new(Stamper::new(Source::Guest, producer.clone(), Box::new(clock))),
            clock,
            boot_id: producer.trim_start_matches("guest-").to_string(),
            producer,
            journal,
            journal_path,
            utc_ms_at_origin: utc_ms(),
            started: Instant::now(),
            attachments: AtomicU64::new(0),
            next_conn: AtomicU64::new(1),
            next_id: AtomicU64::new(1),
            context_rev: AtomicU64::new(0),
            bus,
            controller: Mutex::new(None),
            backend,
            causes: std::sync::Mutex::new(HashMap::new()),
            identity,
            backend_name,
            opened_policy,
            restore: context::BackendKind::Fake,
            ingress: std::sync::Mutex::new(HashMap::new()),
            last_audio: std::sync::Mutex::new(None),
            commands: None,
            admission: Mutex::new(()),
            command_gen: AtomicU64::new(0),
            command_of: std::sync::Mutex::new(HashMap::new()),
            segmenter: std::sync::Mutex::new(media::Segmenter::default()),
            media_tx: None,
            context: std::sync::Mutex::new(alex_protocol::deploy::ContextReport {
                status: alex_protocol::deploy::CONTEXT_NONE.into(),
                method: "none".into(),
                snapshot: None,
                watermark: None,
                lineage_since: None,
                turns: 0,
                tail_records: 0,
                truncated_turns: 0,
                detail: "no restore was attempted".into(),
            }),
            snapshot_tx: None,
            crash_after: std::env::var("RTH_AGENTD_CRASH_AFTER").ok().filter(|v| !v.is_empty()),
        }
    }

    /// Fault injection: true (tests: freeze here) or exit 86 at `point`.
    fn crash_point(&self, point: &str) -> bool {
        if self.crash_after.as_deref() == Some(point) {
            if cfg!(test) {
                return true;
            }
            eprintln!("rth-agentd: RTH_AGENTD_CRASH_AFTER={point}: exiting after the durable step");
            std::process::exit(86);
        }
        false
    }

    /// Hello's instance identity with the live context status.
    fn instance_now(&self) -> Option<alex_protocol::deploy::InstanceIdentity> {
        self.identity.instance.clone().map(|mut i| {
            let report = self.context.lock().unwrap().clone();
            i.context = report.status.clone();
            i.context_restore = Some(report);
            i
        })
    }

    /// Stamp one agent-audio chunk once; journal a copy without the PCM (its bytes go to a
    /// media segment) and publish the full frame to the speaker.
    async fn emit_audio(&self, event: Event, cause: Option<String>) -> Envelope {
        let mut stamper = self.stamper.lock().await;
        let env = stamper.stamp(event, cause);
        let mut journaled = env.clone();
        if let Event::AgentAudio { data, .. } = &mut journaled.event {
            data.clear();
        }
        if let Err(fault) = self.journal.append(&journaled) {
            let _ = self.bus.send(Arc::new(Outbound { to: None, env: stamper.ephemeral(Event::JournalFault { detail: fault }) }));
        }
        let _ = self.bus.send(Arc::new(Outbound { to: None, env: env.clone() }));
        env
    }

    /// Hand a finished segment to the blob writer; a full or missing writer is a fault and
    /// the segment gets no reference (its chunks read as not durable).
    async fn store_segment(&self, seg: media::Segment) {
        let what = format!("{} chunks {}..={} of {}", seg.media, seg.chunk_first, seg.chunk_last, seg.response_id.as_deref().or(seg.stream_id.as_deref()).unwrap_or(""));
        let refused = match &self.media_tx {
            Some(tx) => tx.try_send(seg).err().map(|e| format!("media queue: {e}")),
            None => Some("no media store".into()),
        };
        if let Some(why) = refused {
            let env = self.stamper.lock().await.ephemeral(Event::JournalFault { detail: format!("media not stored ({why}): {what}") });
            self.publish_ephemeral(env);
        }
    }

    fn request_snapshot(&self) {
        if let Some(tx) = &self.snapshot_tx {
            let _ = tx.try_send(());
        }
    }

    fn command_generation(&self) -> Option<u64> {
        self.commands.as_ref().map(|_| self.command_gen.load(Ordering::SeqCst))
    }

    fn set_commands(&mut self, log: CommandLog) {
        self.command_gen.store(log.generation(), Ordering::SeqCst);
        self.commands = Some(Arc::new(std::sync::Mutex::new(log)));
    }

    /// Stamp, journal and publish to every attachment.
    async fn emit(&self, event: Event, cause: Option<String>) -> Envelope {
        self.emit_to(None, event, cause).await
    }

    /// Stamp, journal and publish, to one connection only when `to` is set. A journal failure
    /// is published as a fault, not hidden.
    async fn emit_to(&self, to: Option<u64>, event: Event, cause: Option<String>) -> Envelope {
        let mut stamper = self.stamper.lock().await;
        let env = self.record_locked(&mut stamper, event, cause);
        let _ = self.bus.send(Arc::new(Outbound { to, env: env.clone() }));
        env
    }

    /// Stamp and journal without publishing: the caller delivers it itself.
    async fn record(&self, event: Event, cause: Option<String>) -> Envelope {
        let mut stamper = self.stamper.lock().await;
        self.record_locked(&mut stamper, event, cause)
    }

    fn record_locked(&self, stamper: &mut Stamper, event: Event, cause: Option<String>) -> Envelope {
        let env = stamper.stamp(event, cause);
        if let Err(fault) = self.journal.append(&env) {
            let _ = self.bus.send(Arc::new(Outbound { to: None, env: stamper.ephemeral(Event::JournalFault { detail: fault }) }));
        }
        env
    }

    /// Record an event that arrived from the host, keeping its original identity and adding
    /// when this agent read it (`recv_ns`, this producer's clock).
    async fn admit(&self, env: &mut Envelope, recv_ns: u64) {
        env.received = Some(Received { by: self.producer.clone(), t_ns: recv_ns });
        let stamper = self.stamper.lock().await;
        if let Err(fault) = self.journal.append(env) {
            let _ = self.bus.send(Arc::new(Outbound { to: None, env: stamper.ephemeral(Event::JournalFault { detail: fault }) }));
        }
    }

    fn publish_ephemeral(&self, env: Envelope) {
        let _ = self.bus.send(Arc::new(Outbound { to: None, env }));
    }

    fn new_id(&self, prefix: &str) -> String {
        format!("{}-{prefix}{}", self.boot_id, self.next_id.fetch_add(1, Ordering::SeqCst))
    }

    fn cause_of(&self, response_id: &str) -> Option<String> {
        self.causes.lock().unwrap().get(response_id).cloned()
    }
}

pub async fn run() -> Result<()> {
    let journal_path = std::env::var("ALEX_JOURNAL")
        .or_else(|_| std::env::var("RTH_JOURNAL"))
        .unwrap_or_else(|_| "/rth/journal.jsonl".to_string());
    // The publisher reads this mark from the executable; keep it linked.
    std::hint::black_box(&instance::MARK);
    // Identity and downgrade checks come first: a refused boot must not even repair the
    // journal's tail, because that state may belong to a newer agent.
    let journal_len = std::fs::metadata(&journal_path).map(|m| m.len()).unwrap_or(0);
    let identity = match instance::check(&instance::Launch::from_env(), journal_len) {
        Ok(identity) => identity,
        Err(refusal) => {
            eprintln!("rth-agentd refused to start: {refusal}");
            std::process::exit(3);
        }
    };
    let started = Instant::now();
    let producer = producer_name("guest");
    let session = select_backend(started, &producer)?;
    let opts = StartOpts {
        crash_after: std::env::var("ALEX_AGENTD_CRASH_AFTER")
            .or_else(|_| std::env::var("RTH_AGENTD_CRASH_AFTER"))
            .ok()
            .filter(|v| !v.is_empty()),
        command_crash: CrashPoint::from_env(),
        #[cfg(test)]
        command_fault: None,
    };
    let agent = start(journal_path, identity, session, producer, opts).await?;

    // `ALEX_AGENT_BIND` (or legacy `RTH_AGENT_BIND`, e.g. 127.0.0.1:7801) is for a host-native
    // test agent; the guest default is every interface on the protocol port.
    let bind = std::env::var("ALEX_AGENT_BIND")
        .or_else(|_| std::env::var("RTH_AGENT_BIND"))
        .ok()
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| format!("0.0.0.0:{AGENT_PORT}"));
    // A literal address: no resolver call on the boot path.
    let bind: std::net::SocketAddr = bind.parse().map_err(|e| anyhow::anyhow!("ALEX_AGENT_BIND {bind:?}: {e}"))?;
    let listener = TcpListener::bind(bind).await?;
    serve(agent, listener).await
}

/// Fault injection and test hooks for `start`.
struct StartOpts {
    crash_after: Option<String>,
    command_crash: Option<CrashPoint>,
    #[cfg(test)]
    command_fault: Option<commands::WriteFault>,
}

/// Everything from the snapshot read to the spawned tasks, in boot order: context load,
/// journal open (one hashing pass, torn-tail cut), the restore decision, the backend's
/// `Restore` (model state only, before any other command), command-log recovery, the media
/// store, boot records and the lineage's first snapshot. The caller binds the listener only
/// after this returns, so no work is admitted before the context is restored.
async fn start(journal_path: String, mut identity: instance::Boot, session: Session, producer: String, #[allow(unused_mut)] mut opts: StartOpts) -> Result<Arc<Agent>> {
    // Context restore reads the snapshot first, so the journal's one hashing pass can check
    // the snapshot's prefix and keep the tail after it.
    let context_path = context::default_path(std::path::Path::new(&journal_path));
    let loaded = context::load(&context_path, identity.instance.as_ref());
    let prefix_at = match &loaded {
        context::Loaded::Candidate(s) => Some(s.watermark.journal_bytes),
        _ => None,
    };
    let rejected = matches!(loaded, context::Loaded::Unusable(_));
    let (fault_tx, fault_rx) = mpsc::unbounded_channel::<String>();
    let (journal, recovery) = Journal::open(std::path::Path::new(&journal_path), fault_tx, prefix_at)?;
    if let Some(inst) = identity.instance.as_mut() {
        // Everything before this offset was retained; a torn tail never was committed.
        inst.journal_bytes_at_boot = recovery.len;
    }

    let backend_name = session.caps.name.to_string();
    let kind = session.caps.restore;
    let mut decided = context::decide(loaded, &recovery, kind);
    if identity.instance.is_none() {
        decided = context::Decided {
            fold: context::Fold::starting_at(recovery.len),
            report: alex_protocol::deploy::ContextReport {
                status: alex_protocol::deploy::CONTEXT_NONE.into(),
                method: "none".into(),
                snapshot: None,
                watermark: None,
                lineage_since: None,
                turns: 0,
                tail_records: 0,
                truncated_turns: 0,
                detail: "no instance session: context is neither snapshotted nor restored".into(),
            },
        };
    }
    let aside = if decided.report.status == alex_protocol::deploy::CONTEXT_NONE && (rejected || decided.report.detail.starts_with("stale") || decided.report.detail.contains("no longer hash")) && identity.instance.is_some() {
        context::set_aside(&context_path)
    } else {
        None
    };
    // Model state only, before any other command can reach the backend.
    let turns: Vec<context::Turn> = decided.fold.turns.iter().cloned().collect();
    let _ = session.commands.send(Command::Restore { turns }).await;
    journal.set_fold(decided.fold);
    let boot_id = producer.trim_start_matches("guest-").to_string();
    // The command log is opened, and every unfinished command marked interrupted (durably),
    // before the listener exists: nothing can be admitted against an unrecovered log.
    let commands = match identity.instance.as_ref() {
        Some(inst) => {
            let path = CommandLog::default_path(std::path::Path::new(&journal_path));
            let (mut log, rec) = CommandLog::open(&path, &inst.session_id, &boot_id)?;
            log.crash_after = opts.command_crash;
            #[cfg(test)]
            {
                log.fault = opts.command_fault.take();
            }
            Some((log, rec))
        }
        None => None,
    };
    let snapshot_target = identity.instance.as_ref().map(|i| (i.instance_id.clone(), i.session_id.clone()));
    let mut agent = Agent::new(journal, journal_path.clone(), producer, session.commands.clone(), identity, backend_name, session.caps.opened_policy);
    *agent.context.lock().unwrap() = decided.report;
    agent.restore = kind;
    agent.crash_after = opts.crash_after.clone();
    let media_rx = match media::Store::open(&media::default_dir(std::path::Path::new(&journal_path))) {
        Ok(store) => {
            let freeze = cfg!(test) && agent.crash_after.as_deref() == Some("media_blob_written");
            let (tx, rx) = media::spawn_writer(store, freeze);
            agent.media_tx = Some(tx);
            Some(rx)
        }
        Err(e) => {
            eprintln!("rth-agentd: media store unavailable ({e}); audio is not made durable");
            None
        }
    };
    let snapshot_rx = snapshot_target.map(|target| {
        let (tx, rx) = mpsc::channel(1);
        agent.snapshot_tx = Some(tx);
        (target, rx)
    });
    let recovered = commands.map(|(log, rec)| {
        agent.set_commands(log);
        rec
    });
    let agent = Arc::new(agent);
    boot(&agent, &session, recovery.truncated_bytes).await;
    log_command_recovery(&agent, recovered).await;
    log_context(&agent, aside).await;
    if let Some(rx) = media_rx {
        tokio::spawn(media_results(agent.clone(), rx));
    }
    if let Some((target, rx)) = snapshot_rx {
        tokio::spawn(snapshots(agent.clone(), context_path, target, rx));
        // The lineage's first snapshot, so a restart before any turn is still restorable.
        agent.request_snapshot();
    }
    spawn_tasks(&agent, session, fault_rx);
    Ok(agent)
}

/// `RTH_BACKEND` picks the session: `fake`, `gemini` or `openai-realtime`. Unset, it is this
/// build's default (`RTH_DEFAULT_BACKEND` at compile time, else `fake`). Anything else refuses
/// to start rather than silently running a different model; `grok-voice` is named but not
/// wired yet (council/41 slice 1 builds the OpenAI dialect only).
fn select_backend(started: Instant, producer: &str) -> Result<Session> {
    let chosen = std::env::var("ALEX_BACKEND")
        .or_else(|_| std::env::var("RTH_BACKEND"))
        .ok()
        .filter(|v| !v.is_empty());
    let chosen = chosen.unwrap_or_else(|| option_env!("ALEX_DEFAULT_BACKEND").or(option_env!("RTH_DEFAULT_BACKEND")).unwrap_or("fake").to_string());
    match chosen.as_str() {
        "fake" => Ok(backend::fake(Duration::from_millis(30), move || started.elapsed(), producer.trim_start_matches("guest-").to_string())),
        "gemini" => {
            let mut cfg = gemini::Config::from_env()?;
            // Provider-opened responses get ids as unique as the runtime's own `<boot>-r<n>`.
            cfg.response_prefix = format!("{}-v", producer.trim_start_matches("guest-"));
            Ok(gemini::connect(cfg))
        }
        "openai-realtime" => {
            let mut cfg = openai_realtime::Config::from_env(openai_realtime::Dialect::OpenAI)?;
            cfg.response_prefix = format!("{}-v", producer.trim_start_matches("guest-"));
            Ok(openai_realtime::connect(cfg))
        }
        "alex-llm" | "openai-chat" | "alex" => {
            let cfg = alex_llm::AlexLlmConfig::from_env()?;
            alex_llm::connect(cfg)
        }
        "grok-voice" => bail!("RTH_BACKEND=grok-voice is not wired yet: the Grok dialect is a stub in openai_realtime.rs (council/41 §7.0 slice 1 TODO)"),
        other => bail!("unknown ALEX_BACKEND {other:?} (expected fake, alex-llm, gemini or openai-realtime)"),
    }
}

async fn boot(agent: &Agent, session: &Session, truncated_bytes: u64) {
    let caps = &session.caps;
    let msg = format!(
        "agentd boot {} · backend {} (cancel={} audio_in={} audio_out={})",
        agent.boot_id, caps.name, caps.cancel, caps.audio_in, caps.audio_out
    );
    agent.emit(Event::Log { level: "info".into(), msg }, None).await;
    let id = &agent.identity;
    let msg = match (&id.deployment, &id.instance) {
        (Some(d), Some(i)) => format!(
            "agentd deployment {} artifact {} manifest {} · instance {} session {} state_schema {} · history retained ({} journal bytes), model context {}{}",
            d.deployment_id, d.artifact_id, d.manifest_sha256, i.instance_id, i.session_id, i.state_schema, i.journal_bytes_at_boot, agent.context.lock().unwrap().status, build_tag()
        ),
        (None, Some(i)) => format!(
            "agentd unmanaged launch · instance {} session {} state_schema {} · history retained, model context {}{}",
            i.instance_id, i.session_id, i.state_schema, agent.context.lock().unwrap().status, build_tag()
        ),
        _ => format!("agentd unmanaged launch, no instance state · model context not restored{}", build_tag()),
    };
    agent.emit(Event::Log { level: "info".into(), msg }, None).await;
    for note in &id.notes {
        agent.emit(Event::Log { level: "info".into(), msg: note.clone() }, None).await;
    }
    if truncated_bytes > 0 {
        let msg = format!("journal recovery cut a torn final record ({truncated_bytes} bytes)");
        agent.emit(Event::Log { level: "warn".into(), msg }, None).await;
    }
}

async fn log_command_recovery(agent: &Agent, recovered: Option<commands::Recovered>) {
    let msg = match (&agent.commands, recovered) {
        (Some(log), Some(rec)) => {
            let log = log.lock().unwrap();
            let mut msg = format!(
                "command log {} · {} commands, generation {}, session {}",
                log.path().display(),
                rec.commands,
                log.generation(),
                log.session_id()
            );
            if rec.truncated_bytes > 0 {
                msg += &format!(" · cut a torn final record ({} bytes)", rec.truncated_bytes);
            }
            for (id, last) in &rec.interrupted {
                msg += &format!(" · {id} was {last:?} without a result: marked interrupted, not re-run");
            }
            msg
        }
        _ => "no instance session: command admission unavailable (commands are refused)".to_string(),
    };
    agent.emit(Event::Log { level: "info".into(), msg }, None).await;
}

fn context_event(r: &alex_protocol::deploy::ContextReport) -> Event {
    Event::ContextRestore {
        status: r.status.clone(),
        method: r.method.clone(),
        snapshot: r.snapshot.clone(),
        watermark: r.watermark,
        lineage_since: r.lineage_since,
        turns: r.turns,
        tail_records: r.tail_records,
        truncated_turns: r.truncated_turns,
        detail: r.detail.clone(),
    }
}

/// The boot's context decision, journaled (and a set-aside snapshot, if one was rejected).
async fn log_context(agent: &Agent, aside: Option<std::path::PathBuf>) {
    if let Some(p) = aside {
        let msg = format!("context snapshot rejected and kept aside at {}", p.display());
        agent.emit(Event::Log { level: "warn".into(), msg }, None).await;
    }
    let report = agent.context.lock().unwrap().clone();
    agent.emit(context_event(&report), None).await;
}

/// Durable segments become `media_stored` references; failures become faults, never refs.
async fn media_results(agent: Arc<Agent>, mut rx: mpsc::UnboundedReceiver<media::Stored>) {
    while let Some(r) = rx.recv().await {
        match r {
            media::Stored::Durable { seg, sha256, bytes, path } => {
                let event = media::Stored::event(&seg, &sha256, bytes, &path, &agent.producer);
                agent.emit(event, Some(seg.first_event.clone())).await;
            }
            media::Stored::Failed { seg_key, chunks, why } => {
                let detail = format!("media not stored: {seg_key} chunks {}..={}: {why}", chunks.0, chunks.1);
                agent.emit(Event::JournalFault { detail }, None).await;
            }
        }
    }
}

/// The snapshot writer: one at a time, in request order. Each snapshot is a fold copy plus
/// the journal barrier queued with it; only a committed barrier reply becomes a watermark.
/// After a failed commit no snapshot is written again by this process (fail closed).
async fn snapshots(agent: Arc<Agent>, path: std::path::PathBuf, target: (String, String), mut rx: mpsc::Receiver<()>) {
    while rx.recv().await.is_some() {
        let committed = match agent.journal.snapshot_request() {
            Ok((fold, barrier)) => barrier.await.map_err(|_| "journal writer gone".to_string()).and_then(|r| r).map(|c| (fold, c)),
            Err(e) => Err(e),
        };
        let (fold, c) = match committed {
            Ok(x) => x,
            Err(e) => {
                let env = agent.stamper.lock().await.ephemeral(Event::JournalFault { detail: format!("context snapshots stopped: {e}") });
                agent.publish_ephemeral(env);
                return;
            }
        };
        // Crash window: the prefix is committed, the snapshot not yet written.
        if agent.crash_point("context_barrier_committed") {
            return;
        }
        let snap = context::Snapshot {
            snapshot_format: context::SNAPSHOT_FORMAT.into(),
            instance_id: target.0.clone(),
            session_id: target.1.clone(),
            watermark: context::Watermark { journal_bytes: c.offset, prefix_sha256: c.prefix_sha256 },
            fold,
            written_utc_ms: utc_ms(),
            written_by: agent.producer.clone(),
        };
        let p = path.clone();
        let written = tokio::task::spawn_blocking(move || context::write(&p, &snap)).await;
        if let Ok(Err(e)) | Err(e) = written.map_err(std::io::Error::other) {
            let env = agent.stamper.lock().await.ephemeral(Event::JournalFault { detail: format!("context snapshot write failed: {e}") });
            agent.publish_ephemeral(env);
        }
    }
}

/// A compile-time label (`RTH_BUILD_TAG`) so two otherwise identical builds are distinct
/// artifacts; empty when unset.
fn build_tag() -> String {
    option_env!("RTH_BUILD_TAG").map(|t| format!(" · build {t}")).unwrap_or_default()
}

fn spawn_tasks(agent: &Arc<Agent>, session: Session, mut fault_rx: mpsc::UnboundedReceiver<String>) {
    // Write faults come back from the journal thread and are published to every attachment.
    let fault_agent = agent.clone();
    tokio::spawn(async move {
        while let Some(detail) = fault_rx.recv().await {
            let env = fault_agent.stamper.lock().await.ephemeral(Event::JournalFault { detail });
            fault_agent.publish_ephemeral(env);
        }
    });
    tokio::spawn(pump_backend(agent.clone(), session.outputs));
    tokio::spawn(heartbeat(agent.clone()));
}

async fn serve(agent: Arc<Agent>, listener: TcpListener) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let agent = agent.clone();
        tokio::spawn(async move {
            if let Err(e) = attachment(agent, stream).await {
                eprintln!("attachment ended: {e}");
            }
        });
    }
}

/// Responses whose terminal was published. Output for them is dropped, never forwarded: the
/// runtime's own fence behind every backend's. Bounded, oldest forgotten first.
struct Ended {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl Ended {
    const CAP: usize = 4096;

    fn insert(&mut self, id: String) {
        if self.set.insert(id.clone()) {
            self.order.push_back(id);
            if self.order.len() > Self::CAP
                && let Some(old) = self.order.pop_front()
            {
                self.set.remove(&old);
            }
        }
    }
}

/// Per-response audio position: next chunk number and next sample index.
#[derive(Default)]
struct AudioPos {
    chunk: u64,
    samples: u64,
}

/// A backend diagnostic waiting for (or linked to) its response's terminal.
struct Diag {
    session_generation: u64,
    provider_status: Option<String>,
    provider_reason: Option<String>,
    outcome_source: &'static str,
    local_reason: Option<String>,
}

/// Bound on diagnostics held for a terminal that has not arrived.
const MAX_PENDING_DIAGNOSTICS: usize = 1024;

/// The companion `ResponseDiagnostic` of a terminal (council/41, Astra brain:227).
fn diagnostic_event(response_id: &str, d: Diag, terminal_event_id: String, status: ResponseStatus) -> Event {
    Event::ResponseDiagnostic {
        response_id: response_id.to_string(),
        session_generation: d.session_generation,
        terminal_event_id,
        provider_status: d.provider_status,
        provider_reason: d.provider_reason,
        terminal_status_mapped: status,
        outcome_source: d.outcome_source.into(),
        local_reason: d.local_reason,
    }
}

async fn pump_backend(agent: Arc<Agent>, mut outputs: mpsc::Receiver<Output>) {
    let mut ended = Ended { order: VecDeque::new(), set: HashSet::new() };
    let mut audio: HashMap<String, AudioPos> = HashMap::new();
    let mut late: HashMap<String, u64> = HashMap::new();
    // Diagnostics sent ahead of their terminal, and each ended response's terminal (AgentDone
    // envelope id, status, cause), so a diagnostic links to it even after the cause is dropped.
    let mut diagnostics: HashMap<String, Diag> = HashMap::new();
    let mut terminals: HashMap<String, (String, ResponseStatus, Option<String>)> = HashMap::new();
    while let Some(out) = outputs.recv().await {
        let rid = match &out {
            Output::Started { response_id, .. }
            | Output::Opened { response_id, .. }
            | Output::Delta { response_id, .. }
            | Output::Audio { response_id, .. }
            | Output::Done { response_id, .. } => Some(response_id.clone()),
            // Metadata, not output: a signal for an ended turn is exactly what it reports.
            Output::Signal { .. }
            | Output::InputTranscript { .. }
            | Output::ContextInjected { .. }
            | Output::ContextLost { .. }
            | Output::Diagnostic { .. }
            | Output::Error { .. }
            | Output::Log { .. } => None,
        };
        if let Some(rid) = rid.as_ref().filter(|r| ended.set.contains(*r)) {
            let n = late.entry(rid.clone()).or_default();
            *n += 1;
            if *n == 1 {
                let msg = format!("dropped output for {rid} after its terminal (backend fence leak)");
                agent.emit(Event::Log { level: "warn".into(), msg }, agent.cause_of(rid)).await;
            }
            continue;
        }
        let cause = rid.as_deref().and_then(|r| agent.cause_of(r));
        match out {
            Output::Started { response_id, request_id } => {
                agent.emit(Event::ResponseStarted { response_id, request_id, utterance_id: None }, cause).await;
            }
            Output::Opened { response_id, utterance_id } => {
                let (trigger, stream) = agent.last_audio.lock().unwrap().clone().unzip();
                let decision = record_decision(&agent, trigger, agent.opened_policy, Duration::ZERO, utterance_id.clone()).await;
                // Linked before ResponseStarted, so no output of this turn is uncaused.
                agent.causes.lock().unwrap().insert(response_id.clone(), decision.id.clone());
                let request_id = stream.unwrap_or_else(|| "provider".into());
                agent.emit(Event::ResponseStarted { response_id, request_id, utterance_id }, Some(decision.id)).await;
            }
            Output::InputTranscript { text, heard } => {
                let last = agent.last_audio.lock().unwrap().as_ref().map(|(id, _)| id.clone());
                let event = Event::InputTranscript {
                    text,
                    utterance_id: heard.utterance_id,
                    utterance_seq: heard.seq,
                    is_final: heard.finished,
                    response_id: heard.response_id,
                    association: heard.association.map(str::to_string),
                    boundary: heard.boundary.map(str::to_string),
                };
                agent.emit(event, last).await;
            }
            Output::ContextInjected { turns, bytes, omitted, truncated } => {
                let report = {
                    let mut r = agent.context.lock().unwrap();
                    if r.method == "text_history" {
                        r.status = alex_protocol::deploy::CONTEXT_PARTIAL.into();
                        r.detail = format!(
                            "{}; sent {turns} turns ({bytes} bytes) as {} on the first provider session (omitted by policy: {omitted} cancelled/failed reply fragments or unfinished speech; truncated by the 16 KiB provider-history bound: {truncated} older turns); the provider does not acknowledge it, and audio and provider-side state are not restorable",
                            r.detail.split("; pending:").next().unwrap_or_default(),
                            agent.restore.history_wire()
                        );
                    }
                    r.clone()
                };
                agent.emit(context_event(&report), None).await;
            }
            Output::ContextLost { why } => {
                let report = {
                    let mut r = agent.context.lock().unwrap();
                    r.status = alex_protocol::deploy::CONTEXT_NONE.into();
                    r.detail = format!("{why}: the provider's context is gone (history is retained)");
                    r.clone()
                };
                agent.emit(context_event(&report), None).await;
            }
            Output::Signal { response_id, signal } => {
                let cause = response_id.as_deref().and_then(|r| agent.cause_of(r));
                agent.emit(Event::ProviderSignal { response_id, signal: signal.into() }, cause).await;
            }
            Output::Delta { response_id, text } => {
                if let Some((_, acc)) = agent.command_of.lock().unwrap().get_mut(&response_id)
                    && acc.len() < commands::MAX_RESULT_TEXT
                {
                    acc.push_str(&text);
                }
                agent.emit(Event::AgentDelta { response_id, text }, cause).await;
            }
            Output::Audio { response_id, sample_rate, pcm } => {
                let pos = audio.entry(response_id.clone()).or_default();
                for chunk in pcm.chunks(MAX_AUDIO_CHUNK_BYTES) {
                    let event = Event::AgentAudio {
                        response_id: response_id.clone(),
                        chunk: pos.chunk,
                        sample_offset: pos.samples,
                        sample_rate,
                        format: "s16le".into(),
                        data: base64::engine::general_purpose::STANDARD.encode(chunk),
                    };
                    let (n, offset) = (pos.chunk, pos.samples);
                    pos.chunk += 1;
                    pos.samples += (chunk.len() / 2) as u64;
                    let env = agent.emit_audio(event, cause.clone()).await;
                    let cut = agent.segmenter.lock().unwrap().push(media::Chunk {
                        media: "agent_audio",
                        stream: &response_id,
                        sample_rate,
                        chunk: n,
                        sample_offset: offset,
                        event: &env.id,
                        t_ns: env.t_ns,
                        pcm: chunk,
                    });
                    for seg in cut {
                        agent.store_segment(seg).await;
                    }
                }
            }
            Output::Done { response_id, status } => {
                let last = agent.segmenter.lock().unwrap().finish("agent_audio", &response_id);
                if let Some(seg) = last {
                    agent.store_segment(seg).await;
                }
                let done = agent.emit(Event::AgentDone { response_id: response_id.clone(), status }, cause.clone()).await;
                if let Some(d) = diagnostics.remove(&response_id) {
                    agent.emit(diagnostic_event(&response_id, d, done.id.clone(), status), cause.clone()).await;
                }
                agent.request_snapshot();
                agent.causes.lock().unwrap().remove(&response_id);
                record_command_result(&agent, &response_id, status);
                audio.remove(&response_id);
                terminals.insert(response_id.clone(), (done.id, status, cause));
                ended.insert(response_id);
                late.retain(|r, _| ended.set.contains(r));
                terminals.retain(|r, _| ended.set.contains(r));
            }
            Output::Diagnostic { response_id, session_generation, provider_status, provider_reason, outcome_source, local_reason } => {
                let d = Diag { session_generation, provider_status, provider_reason, outcome_source, local_reason };
                match terminals.get(&response_id) {
                    // After its terminal: metadata only, linked to the terminal already journaled.
                    Some((done_id, status, cause)) => {
                        let (done_id, status, cause) = (done_id.clone(), *status, cause.clone());
                        agent.emit(diagnostic_event(&response_id, d, done_id, status), cause).await;
                    }
                    None if diagnostics.len() < MAX_PENDING_DIAGNOSTICS => {
                        diagnostics.insert(response_id, d);
                    }
                    None => {
                        let msg = format!("dropped a diagnostic for {response_id}: {MAX_PENDING_DIAGNOSTICS} already wait for their terminals");
                        agent.emit(Event::Log { level: "warn".into(), msg }, None).await;
                    }
                }
            }
            Output::Error { detail } => {
                agent.emit(Event::Log { level: "error".into(), msg: detail }, None).await;
            }
            Output::Log { level, msg } => {
                agent.emit(Event::Log { level: level.into(), msg }, None).await;
            }
        }
    }
}

/// The response answered a command: record its result durably (off the pump's path).
fn record_command_result(agent: &Arc<Agent>, response_id: &str, status: ResponseStatus) {
    let Some((command_id, text)) = agent.command_of.lock().unwrap().remove(response_id) else { return };
    let Some(log) = agent.commands.clone() else { return };
    let status = match status {
        ResponseStatus::Completed => CommandStatus::Completed,
        ResponseStatus::Cancelled => CommandStatus::Cancelled,
        ResponseStatus::Failed => CommandStatus::Failed,
    };
    let agent = agent.clone();
    tokio::spawn(async move {
        let id = command_id.clone();
        let r = tokio::task::spawn_blocking(move || log.lock().unwrap().finished(&id, status, Some(text), None)).await;
        if let Ok(Err(e)) | Err(e) = r.map_err(std::io::Error::other) {
            let env = agent.stamper.lock().await.ephemeral(Event::JournalFault { detail: format!("command log: result of {command_id}: {e}") });
            agent.publish_ephemeral(env);
        }
    });
}

async fn heartbeat(agent: Arc<Agent>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        let event = Event::Heartbeat {
            uptime_ms: agent.started.elapsed().as_millis() as u64,
            attachments: agent.attachments.load(Ordering::SeqCst),
        };
        let env = agent.stamper.lock().await.ephemeral(event);
        agent.publish_ephemeral(env);
    }
}

/// The `id` of a frame that failed validation, if it parses as JSON and carries a short
/// string id. A rejection names it as `cause`, so the sender can match the refusal.
fn frame_id(line: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let id = value.get("id")?.as_str()?;
    (id.len() <= 256).then(|| id.to_string())
}

async fn attachment(agent: Arc<Agent>, stream: TcpStream) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let conn = agent.next_conn.fetch_add(1, Ordering::SeqCst);
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut buf = Vec::new();
    let mut outbound = agent.bus.subscribe();

    let hello = agent.stamper.lock().await.ephemeral(Event::Hello {
        protocol: PROTOCOL_VERSION,
        agent: "alex-agentd".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        boot_id: agent.boot_id.clone(),
        utc_ms_at_origin: agent.utc_ms_at_origin,
        journal: agent.journal_path.clone(),
        backend: Some(agent.backend_name.clone()),
        deployment: agent.identity.deployment.clone(),
        instance: agent.instance_now(),
        command_generation: agent.command_generation(),
    });
    write.write_all(hello.to_line().as_bytes()).await?;

    // The host must declare itself before anything else.
    let first = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut reader, &mut buf)).await;
    let recv_ns = agent.clock.now_ns();
    let attach = match first {
        Ok(Ok(line)) => Envelope::parse_from(&line, Source::Host).map_err(|e| (e.to_string(), frame_id(&line))),
        Ok(Err(e)) => Err((e.to_string(), None)),
        Err(_) => Err(("no attach within 5 s".to_string(), None)),
    };
    let (attachment_id, role) = match attach {
        Ok(mut env @ Envelope { event: Event::Attach { protocol: PROTOCOL_VERSION, .. }, .. }) => {
            agent.admit(&mut env, recv_ns).await;
            let Event::Attach { attachment_id, role, .. } = env.event else { unreachable!() };
            let mut controller = agent.controller.lock().await;
            let role = match (role, controller.as_ref()) {
                (Role::Controller, None) => {
                    *controller = Some((conn, attachment_id.clone()));
                    Role::Controller
                }
                // A second controller is admitted read-only rather than sharing authority.
                _ => Role::Observer,
            };
            (attachment_id, role)
        }
        Ok(other) => return reject(&agent, &mut write, format!("expected attach, got {}", other.id), Some(other.id)).await,
        Err((reason, cause)) => return reject(&agent, &mut write, reason, cause).await,
    };
    agent.attachments.fetch_add(1, Ordering::SeqCst);
    // Ready goes to the requesting connection alone (through the bus it already subscribed
    // to), so two attachments with the same label can never take each other's grant.
    agent.emit_to(Some(conn), Event::Ready { attachment_id: attachment_id.clone(), role }, None).await;

    let result = loop {
        tokio::select! {
            frame = read_frame(&mut reader, &mut buf) => {
                let recv_ns = agent.clock.now_ns();
                let line = match frame {
                    Ok(line) => line,
                    Err(e) => break Err(anyhow::anyhow!("{e}")),
                };
                let mut env = match Envelope::parse_from(&line, Source::Host) {
                    Ok(env) => env,
                    Err(e) => {
                        agent.emit_to(Some(conn), Event::Rejected { reason: format!("{e}") }, frame_id(&line)).await;
                        continue;
                    }
                };
                if role != Role::Controller {
                    let reason = format!("{attachment_id} is an observer");
                    agent.emit_to(Some(conn), Event::Rejected { reason }, Some(env.id)).await;
                    continue;
                }
                // Microphone bytes are taken out before the frame is journaled.
                let pcm = match take_mic_pcm(&mut env) {
                    Ok(pcm) => pcm,
                    Err(reason) => {
                        agent.emit_to(Some(conn), Event::Rejected { reason }, Some(env.id)).await;
                        continue;
                    }
                };
                agent.admit(&mut env, recv_ns).await;
                handle_input(&agent, conn, &attachment_id, env, pcm).await;
            }
            out = outbound.recv() => match out {
                Ok(out) => {
                    if out.to.is_some_and(|to| to != conn) {
                        continue;
                    }
                    if let Err(e) = write.write_all(out.env.to_line().as_bytes()).await {
                        break Err(e.into());
                    }
                }
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    let gap = agent.stamper.lock().await.ephemeral(Event::Log {
                        level: "warn".into(),
                        msg: format!("attachment {attachment_id} lagged; {missed} events skipped (journal has them)"),
                    });
                    let _ = write.write_all(gap.to_line().as_bytes()).await;
                }
                Err(broadcast::error::RecvError::Closed) => break Ok(()),
            },
        }
    };

    agent.attachments.fetch_sub(1, Ordering::SeqCst);
    let mut controller = agent.controller.lock().await;
    if controller.as_ref().is_some_and(|(owner, _)| *owner == conn) {
        *controller = None;
    }
    result
}

/// Refuse a connection before it attached: journaled, written to it alone, then closed.
async fn reject(
    agent: &Agent,
    write: &mut tokio::net::tcp::OwnedWriteHalf,
    reason: String,
    cause: Option<String>,
) -> Result<()> {
    let env = agent.record(Event::Rejected { reason: reason.clone() }, cause).await;
    let _ = write.write_all(env.to_line().as_bytes()).await;
    anyhow::bail!(reason)
}

/// For a `UserAudio` frame: validate it, take its PCM out and leave in its place the digest
/// the journal keeps (`data` emptied, `digest` = length and SHA-256). Other frames: `None`.
/// The admitted copy keeps its id, seq and receive stamp, so it still parses as the frame
/// the host sent, minus the bytes. Durable media sidecars are a later slice.
fn take_mic_pcm(env: &mut Envelope) -> Result<Option<Vec<u8>>, String> {
    let Event::UserAudio { stream_id, sample_rate, format, data, digest, .. } = &mut env.event else { return Ok(None) };
    if format != "s16le" {
        return Err(format!("user_audio: unsupported format {format:?} (expected s16le)"));
    }
    if !(8_000..=48_000).contains(sample_rate) {
        return Err(format!("user_audio: sample rate {sample_rate} out of range"));
    }
    if stream_id.is_empty() || stream_id.len() > 128 {
        return Err("user_audio: stream_id must be 1..=128 chars".into());
    }
    let pcm = base64::engine::general_purpose::STANDARD.decode(data.as_bytes()).map_err(|e| format!("user_audio: bad base64: {e}"))?;
    if pcm.len() % 2 != 0 || pcm.len() > MAX_AUDIO_CHUNK_BYTES {
        return Err(format!("user_audio: {} bytes (must be even and at most {MAX_AUDIO_CHUNK_BYTES})", pcm.len()));
    }
    data.clear();
    *digest = Some(AudioDigest { bytes: pcm.len() as u64, sha256: hex(&Sha256::digest(&pcm)) });
    Ok(Some(pcm))
}

/// One Decision record. `trigger` is the input envelope it answers (its `cause`).
async fn record_decision(agent: &Agent, trigger: Option<String>, policy: &str, latency: Duration, utterance_id: Option<String>) -> Envelope {
    let context_rev = agent.context_rev.fetch_add(1, Ordering::SeqCst) + 1;
    let episode_id = agent.controller.lock().await.as_ref().map(|(_, label)| label.clone()).unwrap_or_default();
    agent
        .emit(
            Event::Decision {
                decision_id: agent.new_id("d"),
                episode_id,
                trigger_event: trigger.clone().unwrap_or_default(),
                context_rev,
                candidate_schema: "respond|wait@v1".into(),
                candidates: vec!["respond".into(), "wait".into()],
                selected: "respond".into(),
                policy: policy.into(),
                latency_ns: latency.as_nanos() as u64,
                training_eligibility: "unknown".into(),
                utterance_id,
            },
            trigger,
        )
        .await
}

async fn handle_input(agent: &Arc<Agent>, conn: u64, attachment_id: &str, env: Envelope, pcm: Option<Vec<u8>>) {
    match env.event {
        Event::CommandSubmitted { command_id, session_id, expected_generation, text } => {
            submit_command(agent, conn, attachment_id, env.id, command_id, session_id, expected_generation, text).await;
        }
        Event::UserText { request_id, text } => {
            let decided = Instant::now();
            let context_rev = agent.context_rev.fetch_add(1, Ordering::SeqCst) + 1;
            // v0 policy is deterministic: any user text gets a response. Logged so the
            // wait/respond/delegate dataset exists before a learned policy does.
            let response_id = agent.new_id("r");
            let decision = agent
                .emit(
                    Event::Decision {
                        decision_id: agent.new_id("d"),
                        episode_id: attachment_id.to_string(),
                        trigger_event: env.id.clone(),
                        context_rev,
                        candidate_schema: "respond|wait@v1".into(),
                        candidates: vec!["respond".into(), "wait".into()],
                        selected: "respond".into(),
                        policy: "rule:always-respond@v0".into(),
                        latency_ns: decided.elapsed().as_nanos() as u64,
                        training_eligibility: "unknown".into(),
                        utterance_id: None,
                    },
                    Some(env.id),
                )
                .await;
            // Linked before the backend can answer, so no output is ever uncaused.
            agent.causes.lock().unwrap().insert(response_id.clone(), decision.id);
            let context = agent.journal.turns();
            let _ = agent.backend.send(Command::UserText { request_id, response_id, text, context }).await;
        }
        Event::Cancel { response_id } => {
            let _ = agent.backend.send(Command::Cancel { response_id }).await;
        }
        Event::UserAudio { stream_id, chunk, sample_offset, sample_rate, .. } => {
            let Some(pcm) = pcm else { return };
            {
                let mut streams = agent.ingress.lock().unwrap();
                if !streams.contains_key(&stream_id) && streams.len() >= Ingress::MAX_STREAMS
                    && let Some(oldest) = streams.iter().min_by_key(|(_, t)| t.opened).map(|(k, _)| k.clone())
                {
                    streams.remove(&oldest);
                }
                let opened = agent.next_id.fetch_add(1, Ordering::SeqCst);
                let t = streams.entry(stream_id.clone()).or_insert_with(|| Ingress {
                    opened,
                    next_chunk: 0,
                    next_sample: 0,
                    chunks: 0,
                    samples: 0,
                    bytes: 0,
                    gaps: 0,
                    sha: Sha256::new(),
                });
                if chunk != t.next_chunk || sample_offset != t.next_sample {
                    t.gaps += 1;
                }
                t.next_chunk = chunk + 1;
                t.next_sample = sample_offset + (pcm.len() / 2) as u64;
                t.chunks += 1;
                t.samples += (pcm.len() / 2) as u64;
                t.bytes += pcm.len() as u64;
                t.sha.update(&pcm);
            }
            let t_ns = env.received.as_ref().map(|r| r.t_ns).unwrap_or(env.t_ns);
            let cut = agent.segmenter.lock().unwrap().push(media::Chunk {
                media: "user_audio",
                stream: &stream_id,
                sample_rate,
                chunk,
                sample_offset,
                event: &env.id,
                t_ns,
                pcm: &pcm,
            });
            for seg in cut {
                agent.store_segment(seg).await;
            }
            *agent.last_audio.lock().unwrap() = Some((env.id, stream_id.clone()));
            let _ = agent.backend.send(Command::Audio { sample_rate, pcm }).await;
        }
        Event::UserAudioEnd { stream_id, .. } => {
            let last = agent.segmenter.lock().unwrap().finish("user_audio", &stream_id);
            if let Some(seg) = last {
                agent.store_segment(seg).await;
            }
            let track = agent.ingress.lock().unwrap().remove(&stream_id);
            let (chunks, samples, bytes, gaps, sha256) = match track {
                Some(t) => (t.chunks, t.samples, t.bytes, t.gaps, hex(&t.sha.finalize())),
                None => (0, 0, 0, 0, hex(&Sha256::digest([]))),
            };
            let summary = Event::AudioIngress { stream_id: stream_id.clone(), chunks, samples, bytes, gaps, sha256 };
            agent.emit(summary, Some(env.id)).await;
            let _ = agent.backend.send(Command::AudioEnd { stream_id }).await;
        }
        // Playback reports are journaled on admission; nothing else acts on them yet.
        _ => {}
    }
}

/// Durable admission, then (only for a new admission) the Decision, the durable dispatch
/// record and the backend command. A duplicate is answered from the record and starts
/// nothing; a refusal goes to the sender alone.
#[allow(clippy::too_many_arguments)]
async fn submit_command(
    agent: &Arc<Agent>,
    conn: u64,
    attachment_id: &str,
    submitted: String,
    command_id: String,
    session_id: String,
    expected_generation: u64,
    text: String,
) {
    let Some(log) = agent.commands.clone() else {
        let reason = format!("command {command_id}: this agent has no instance session; command admission is unavailable");
        agent.emit_to(Some(conn), Event::Rejected { reason }, Some(submitted)).await;
        return;
    };
    let _turn = agent.admission.lock().await;
    let (l, cid, sid, t, sub) = (log.clone(), command_id.clone(), session_id.clone(), text.clone(), submitted.clone());
    let admitted = tokio::task::spawn_blocking(move || l.lock().unwrap().admit(&cid, &sid, expected_generation, &t, &sub)).await;
    let entry = match admitted {
        Ok(Ok(Admission::Admitted(entry))) => {
            agent.command_gen.store(entry.generation, Ordering::SeqCst);
            entry
        }
        Ok(Ok(Admission::Duplicate(e))) => {
            let event = Event::CommandAdmitted {
                command_id: e.command_id,
                generation: e.generation,
                status: e.status,
                duplicate: true,
                decision_id: e.decision_id,
                response_id: e.response_id,
                result_text: e.result_text,
                detail: e.detail,
            };
            agent.emit(event, Some(submitted)).await;
            return;
        }
        Ok(Ok(Admission::Refused(reason))) => {
            let reason = format!("command {command_id}: {reason}");
            agent.emit_to(Some(conn), Event::Rejected { reason }, Some(submitted)).await;
            return;
        }
        Ok(Err(e)) => return command_log_fault(agent, conn, &command_id, submitted, e.to_string()).await,
        Err(e) => return command_log_fault(agent, conn, &command_id, submitted, e.to_string()).await,
    };
    // Crash window 1: durable, but not acknowledged and not dispatched.
    if log.lock().unwrap().crash_point(CrashPoint::Admitted) {
        return;
    }
    let ack = Event::CommandAdmitted {
        command_id: command_id.clone(),
        generation: entry.generation,
        status: CommandStatus::Admitted,
        duplicate: false,
        decision_id: None,
        response_id: None,
        result_text: None,
        detail: None,
    };
    let ack = agent.emit(ack, Some(submitted.clone())).await;

    let decided = Instant::now();
    let context_rev = agent.context_rev.fetch_add(1, Ordering::SeqCst) + 1;
    let response_id = agent.new_id("r");
    let decision_id = agent.new_id("d");
    let decision = agent
        .emit(
            Event::Decision {
                decision_id: decision_id.clone(),
                episode_id: attachment_id.to_string(),
                trigger_event: submitted,
                context_rev,
                candidate_schema: "respond|wait@v1".into(),
                candidates: vec!["respond".into(), "wait".into()],
                selected: "respond".into(),
                policy: "rule:always-respond@v0".into(),
                latency_ns: decided.elapsed().as_nanos() as u64,
                training_eligibility: "unknown".into(),
                utterance_id: None,
            },
            Some(ack.id),
        )
        .await;
    let (l, cid, did, denv, rid) = (log.clone(), command_id.clone(), decision_id, decision.id.clone(), response_id.clone());
    let dispatched = tokio::task::spawn_blocking(move || l.lock().unwrap().dispatched(&cid, &did, &denv, &rid)).await;
    if let Some(e) = match dispatched {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(e) => Some(e.to_string()),
    } {
        // The dispatch record may or may not be on disk, and the log is now poisoned: the
        // effect is never started. A restart's recovery marks the command interrupted.
        let detail = format!("dispatch durability unknown, nothing was started: {e}");
        let env = agent.stamper.lock().await.ephemeral(Event::JournalFault { detail: format!("command log: {command_id}: {detail}") });
        agent.publish_ephemeral(env);
        return;
    }
    // Crash window 2: dispatched durably, no result recorded yet.
    if log.lock().unwrap().crash_point(CrashPoint::Dispatched) {
        return;
    }
    // Linked before the backend can answer, so no output is ever uncaused.
    agent.causes.lock().unwrap().insert(response_id.clone(), decision.id);
    agent.command_of.lock().unwrap().insert(response_id.clone(), (command_id.clone(), String::new()));
    let context = agent.journal.turns();
    let _ = agent.backend.send(Command::UserText { request_id: command_id, response_id, text, context }).await;
}

/// The admission write failed: whether it landed is unknown, the log is poisoned, and the
/// submitter is told exactly that (never "not admitted").
async fn command_log_fault(agent: &Agent, conn: u64, command_id: &str, submitted: String, e: String) {
    let reason = if e.contains(commands::DURABILITY_UNKNOWN) {
        format!("command {command_id}: {e}")
    } else {
        format!("command {command_id}: {}: {e}", commands::DURABILITY_UNKNOWN)
    };
    let env = agent.stamper.lock().await.ephemeral(Event::JournalFault { detail: reason.clone() });
    agent.publish_ephemeral(env);
    agent.emit_to(Some(conn), Event::Rejected { reason }, Some(submitted)).await;
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
