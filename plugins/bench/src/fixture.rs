//! Registry schema: tasks, suites and scenario fixtures (council/13 section 4).
//!
//! These types are the schema. Registry files are parsed with `util::strict_parse`, so an
//! unknown key is an error rather than a silently ignored field.

use std::collections::BTreeMap;

use alex_protocol::Role;
use serde::{Deserialize, Serialize};

pub const FIXTURE_FORMAT: &str = "alex-bench.fixture/v1";
pub const TASK_FORMAT: &str = "alex-bench.task/v1";
pub const SUITE_FORMAT: &str = "alex-bench.suite/v1";

pub fn is_supported_fixture_format(s: &str) -> bool {
    matches!(s, FIXTURE_FORMAT | "rth-bench.fixture/v1")
}

pub fn is_supported_task_format(s: &str) -> bool {
    matches!(s, TASK_FORMAT | "rth-bench.task/v1")
}

pub fn is_supported_suite_format(s: &str) -> bool {
    matches!(s, SUITE_FORMAT | "rth-bench.suite/v1")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Split {
    Dev,
    Promotion,
    Probe,
}

impl Split {
    pub fn as_str(self) -> &'static str {
        match self {
            Split::Dev => "dev",
            Split::Promotion => "promotion",
            Split::Probe => "probe",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaskRef {
    pub id: String,
    pub version: String,
}

impl std::fmt::Display for TaskRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.id, self.version)
    }
}

// ── fixtures ──

/// One scenario: an ordered list of timed steps over named connections, then expectations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fixture {
    pub fixture_format: String,
    pub scenario_id: String,
    /// Variants of one source scenario share a group and never straddle splits.
    pub group_id: String,
    pub task: TaskRef,
    pub split: Split,
    /// `paced_causal`: inputs are released on the runner clock; nothing is pre-delivered.
    pub feed_mode: String,
    /// True when at least one step fires on an observed agent event rather than a fixed offset.
    pub reactive: bool,
    pub description: String,
    /// Hard budget for the whole case on the runner clock.
    pub deadline_ms: u64,
    /// Observation window after the last step, so "nothing after terminal" is observable.
    pub settle_ms: u64,
    pub steps: Vec<Step>,
    #[serde(default)]
    pub expect: Expect,
}

/// When a step fires: `at_ms` after case start, `after_ms` after the previous step finished, or
/// `delay_ms` after an observed trigger. With none of these it fires immediately.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Step {
    #[serde(default)]
    pub at_ms: Option<u64>,
    #[serde(default)]
    pub after_ms: Option<u64>,
    #[serde(default)]
    pub on: Option<Trigger>,
    #[serde(default)]
    pub delay_ms: u64,
    pub conn: String,
    #[serde(flatten)]
    pub op: Op,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    /// Hello → Attach(role) → Ready, retried while the guest is not listening yet.
    Attach { role: Role },
    /// Read Hello and then send nothing (the agent's attach deadline is under test).
    ConnectNoAttach {},
    UserText { label: String, text: String },
    Cancel {
        #[serde(default)]
        label: Option<String>,
        target: Target,
    },
    /// A raw line written verbatim (malformed or out-of-contract frames).
    Raw { label: String, line: String },
    /// A frame longer than the protocol's MAX_FRAME.
    Oversize { bytes: usize },
    Disconnect {},
    Wait { until: Until, deadline_ms: u64 },
    /// Synthetic microphone input (audio scorer): a `tone_hz` tone of `ms` (0 Hz = digital
    /// silence) at 16 kHz s16le, in `chunk_ms` chunks paced in real time, then
    /// `user_audio_end`. The stream id is this label's request id, so a provider-opened
    /// response names it as `request_id`. `skip_chunks` are produced but deliberately not
    /// sent (counted as dropped), to test gap detection.
    UserAudio {
        label: String,
        tone_hz: f64,
        ms: u64,
        #[serde(default = "default_chunk_ms")]
        chunk_ms: u64,
        #[serde(default)]
        skip_chunks: Vec<u64>,
    },
    /// Attach the runner's synthetic speaker to this connection: one `SpeechOwner` and a
    /// bounded `PlayQueue` drained by a virtual device that pulls 10 ms every 10 ms of runner
    /// time. Evidence class `synthetic_device`: not an audio device, not heard.
    Speaker {},
    /// Local barge-in on the synthetic speaker: flush every live epoch now, then send a
    /// `cancel` per open response and the `playback cleared` records.
    BargeIn {
        #[serde(default)]
        label: Option<String>,
    },
}

fn default_chunk_ms() -> u64 {
    40
}

impl Op {
    pub fn name(&self) -> &'static str {
        match self {
            Op::Attach { .. } => "attach",
            Op::ConnectNoAttach {} => "connect_no_attach",
            Op::UserText { .. } => "user_text",
            Op::Cancel { .. } => "cancel",
            Op::Raw { .. } => "raw",
            Op::Oversize { .. } => "oversize",
            Op::Disconnect {} => "disconnect",
            Op::Wait { .. } => "wait",
            Op::UserAudio { .. } => "user_audio",
            Op::Speaker {} => "speaker",
            Op::BargeIn { .. } => "barge_in",
        }
    }
}

/// Which response a cancel names. Response ids are only ever learned from observed
/// `ResponseStarted` events; the runner never invents one for a real response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// The response whose `ResponseStarted.request_id` is this label's request.
    Request(String),
    /// The Nth (1-based) `ResponseStarted` observed on the step's connection.
    Nth(usize),
    /// A literal id that no response has (prefixed with the run tag to stay unique).
    UnknownId(String),
}

/// Observed-event trigger, evaluated on `conn` (default: the step's connection).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Trigger {
    ResponseStarted {
        request: String,
        #[serde(default)]
        conn: Option<String>,
    },
    Delta {
        request: String,
        count: usize,
        #[serde(default)]
        conn: Option<String>,
    },
    Terminal {
        request: String,
        #[serde(default)]
        conn: Option<String>,
    },
    /// The `count`-th `agent_audio` chunk of the request's response was received.
    Audio {
        request: String,
        count: usize,
        #[serde(default)]
        conn: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cond", rename_all = "snake_case")]
pub enum Until {
    /// Every listed request's response reached a terminal on the step's connection.
    Terminal { requests: Vec<String> },
    /// The agent closed the step's connection.
    Closed {},
    /// At least this many `Rejected` arrived on the step's connection during the case.
    Rejected { count: usize },
    /// Just observe for this long.
    ForMs { ms: u64 },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Expect {
    /// Role each connection must be granted in its `Ready`.
    #[serde(default)]
    pub roles: BTreeMap<String, Role>,
    /// Requests whose response must end `completed` on the sending connection.
    #[serde(default)]
    pub completed: Vec<String>,
    /// Requests whose response must end `cancelled` on the sending connection.
    #[serde(default)]
    pub cancelled: Vec<String>,
    /// Request label → name of a response contract declared by the task.
    #[serde(default)]
    pub contract: BTreeMap<String, String>,
    /// `[a, b]`: b was sent during a's output and b started before a's terminal.
    #[serde(default)]
    pub overlap: Vec<(String, String)>,
    #[serde(default)]
    pub rejections: Vec<RejectionExpect>,
    /// Exact number of `Rejected` events received on each named connection.
    #[serde(default)]
    pub rejected_total: BTreeMap<String, usize>,
    #[serde(default)]
    pub closed_by_agent: Vec<String>,
    /// Requests that must cause no `Decision` and no `ResponseStarted` anywhere.
    #[serde(default)]
    pub no_response: Vec<String>,
    /// Requests whose lifecycle may be unobservable because their connection was dropped.
    #[serde(default)]
    pub unobserved_ok: Vec<String>,
    /// Audio scorer: requests (text or `user_audio` labels) whose response must carry audio;
    /// their first-audio latency is measured.
    #[serde(default)]
    pub audio: Vec<String>,
    /// Audio scorer: `user_audio` label → the number of continuity gaps the agent must report.
    #[serde(default)]
    pub ingress_gaps: BTreeMap<String, u64>,
    /// Audio scorer: a `barge_in` step must flush live audio (and nothing old plays after).
    #[serde(default)]
    pub flush: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectionExpect {
    pub conn: String,
    /// Label of the sent frame the `Rejected.cause` must name.
    #[serde(default)]
    pub cause: Option<String>,
    #[serde(default)]
    pub reason_contains: Option<String>,
}

// ── tasks ──

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskDef {
    pub task_format: String,
    pub task_id: String,
    pub version: String,
    pub purpose: String,
    pub family: String,
    /// Backend capabilities the task needs; a backend lacking one makes the task unsupported.
    pub capabilities: Vec<String>,
    pub input_protocol: InputProtocol,
    pub provenance: String,
    pub license: String,
    /// sha256 over the sorted `<split> <scenario_id> <fixture sha256>` lines of `fixtures`.
    pub fixture_manifest_sha256: String,
    pub fixtures: Vec<FixtureEntry>,
    pub scorer: ScorerRef,
    pub output_schema: String,
    pub metrics: Vec<MetricDef>,
    pub normalization: String,
    pub missing_timeout_error_policy: String,
    pub critical_checks: Vec<String>,
    pub mandatory_checks: Vec<String>,
    pub variant_labels: Vec<String>,
    /// Declared response contracts (templates with `{uint}` and `{input_trimmed}`).
    #[serde(default)]
    pub response_contract: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputProtocol {
    pub name: String,
    pub version: u16,
    pub transport: String,
    pub feed_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureEntry {
    pub scenario_id: String,
    pub split: Split,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScorerRef {
    pub id: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricDef {
    pub name: String,
    pub direction: Direction,
    pub unit: String,
    pub description: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    HigherIsBetter,
    LowerIsBetter,
}

// ── suites ──

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suite {
    pub suite_format: String,
    pub suite_id: String,
    pub epoch: u32,
    pub description: String,
    /// Who approved this gate policy; `unapproved-draft` until Felipe signs it once.
    pub policy_approval_id: String,
    pub tasks: Vec<SuiteTask>,
    pub probes: Vec<SuiteProbe>,
    pub split_manifest: SplitManifest,
    pub envelopes: Vec<Envelope>,
    pub aggregate: Aggregate,
    pub statistics: Statistics,
    pub guest: GuestEnvelope,
    pub max_submissions_per_epoch: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteTask {
    pub task: TaskRef,
    pub weight: f64,
    /// Minimum task score on the selection split.
    pub floor: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteProbe {
    pub task: TaskRef,
    pub scenario_id: String,
    pub repeats: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitManifest {
    pub dev: Vec<String>,
    pub promotion: Vec<String>,
    /// sha256 over the sorted `<split> <scenario_id> <fixture sha256>` lines of both splits.
    /// Commits to the evaluator-only promotion fixtures without revealing them.
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub metric: String,
    pub stat: String,
    pub max: f64,
    pub unit: String,
    /// `probes` or `scenarios`: which cases feed the statistic.
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Aggregate {
    pub method: String,
    pub selection_split: Split,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Statistics {
    pub percentile: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestEnvelope {
    pub cpus: u8,
    pub memory_mib: u32,
}
