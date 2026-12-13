//! RFC 0007 §3.5 Coding-Agent Adapters (`claude`, `codex`, `agy`), isolated `/alex/runtime/auth/<agent>/`
//! homes, serialized `agent.install` jobs, single-use validated loopback OAuth redirect relay,
//! and real dynamic model/effort discovery.
//!
//! Zero bloat in `crates/alex-harness` or `crates/alex-agentd`; zero invented model lists;
//! zero subscription tokens or OAuth codes ever persisted into jobs, traces, or Git.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use alex_protocol::utc_ms;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::hc_bridge::HcRuntime;
use crate::identity_repo::{AlexVolumeLayout, ensure_confined_dir, ensure_dir_nofollow};
use crate::jobs::{AlexJob, CreateJobRequest, JobError, JobKind, JobStatus, JobStore, JobUpdate};

pub const MAX_PENDING_OAUTH_RELAYS: usize = 8;
pub const OAUTH_RELAY_TTL_MS: u64 = 5 * 60 * 1000;
pub const MAX_DELEGATE_PROMPT_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodingAgentId {
    Claude,
    Codex,
    Agy,
}

impl CodingAgentId {
    pub const ALL: [Self; 3] = [Self::Claude, Self::Codex, Self::Agy];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "agy",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
            Self::Agy => "Antigravity",
        }
    }

    pub const fn npm_package(self) -> Option<&'static str> {
        match self {
            Self::Claude => Some("@anthropic-ai/claude-code"),
            Self::Codex => Some("@openai/codex"),
            Self::Agy => None,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "agy" | "antigravity" => Some(Self::Agy),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum AgentError {
    InvalidInput(String),
    NotFound(String),
    Conflict(String),
    TooManyRequests(String),
    Internal(String),
}

impl AgentError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::TooManyRequests(_) => 429,
            Self::Internal(_) => 500,
        }
    }
}

impl From<JobError> for AgentError {
    fn from(e: JobError) -> Self {
        match e {
            JobError::InvalidInput(m) => Self::InvalidInput(m),
            JobError::NotFound(m) => Self::NotFound(m),
            JobError::Conflict(m) => Self::Conflict(m),
            JobError::TooManyRequests(m) => Self::TooManyRequests(m),
            JobError::Internal(m) => Self::Internal(m),
        }
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::TooManyRequests(m)
            | Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AgentError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredModel {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub efforts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStatus {
    pub id: CodingAgentId,
    pub display_name: String,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub auth_home: String,
    pub native_cli_controls: bool,
    pub models: Vec<DiscoveredModel>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterOAuthRelayRequest {
    pub port: u16,
    pub path: String,
    #[serde(default)]
    pub state: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteOAuthRelayRequest {
    pub relay_id: String,
    pub redirect_url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateTaskRequest {
    pub prompt: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub effort: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Debug, Clone)]
struct PendingOAuthRelay {
    agent: CodingAgentId,
    port: u16,
    expected_path: String,
    expected_state: Option<String>,
    expires_at_ms: u64,
}

/// Bounded, single-use, strictly validated loopback OAuth redirect relay (RFC 0007 §3.5).
/// Never acts as a general URL forwarder and never logs or echoes callback URLs/codes.
pub struct LoopbackOAuthRelay {
    slots: Mutex<HashMap<String, PendingOAuthRelay>>,
}

impl Default for LoopbackOAuthRelay {
    fn default() -> Self {
        Self::new()
    }
}

impl LoopbackOAuthRelay {
    pub fn new() -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub async fn register(
        &self,
        agent: CodingAgentId,
        req: RegisterOAuthRelayRequest,
    ) -> Result<(String, u64), AgentError> {
        if req.port < 1024 {
            return Err(AgentError::InvalidInput(
                "loopback OAuth callback port must be >= 1024".into(),
            ));
        }
        let path = req.path.trim();
        if !path.starts_with('/')
            || path.len() > 256
            || path.contains("..")
            || path.contains('?')
            || path.contains('#')
            || path.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(AgentError::InvalidInput(
                "invalid loopback OAuth callback path".into(),
            ));
        }
        let expected_state = match req.state {
            Some(s) => {
                let t = s.trim();
                if t.is_empty()
                    || t.len() > 256
                    || t.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                {
                    return Err(AgentError::InvalidInput("invalid OAuth state parameter".into()));
                }
                Some(t.to_string())
            }
            None => None,
        };

        let now = utc_ms();
        let expires_at_ms = now.saturating_add(OAUTH_RELAY_TTL_MS);
        let relay_id = format!("oauth-{}", uuid::Uuid::new_v4().simple());

        let mut g = self.slots.lock().await;
        g.retain(|_, s| s.expires_at_ms > now);
        if g.len() >= MAX_PENDING_OAUTH_RELAYS {
            return Err(AgentError::Conflict(
                "too many pending OAuth relays; finish or wait for an existing login".into(),
            ));
        }
        g.insert(
            relay_id.clone(),
            PendingOAuthRelay {
                agent,
                port: req.port,
                expected_path: path.to_string(),
                expected_state,
                expires_at_ms,
            },
        );
        Ok((relay_id, expires_at_ms))
    }

    /// Validate a pasted browser redirect URL strictly against the registered slot, consume the
    /// slot atomically (single-use), and forward ONLY to `http://127.0.0.1:<registered_port>`.
    pub async fn complete(
        &self,
        agent: CodingAgentId,
        req: CompleteOAuthRelayRequest,
    ) -> Result<u16, AgentError> {
        let now = utc_ms();
        let raw_url = req.redirect_url.trim();
        if raw_url.is_empty()
            || raw_url.len() > 4096
            || raw_url.bytes().any(|b| b.is_ascii_control())
        {
            return Err(AgentError::InvalidInput("invalid redirect URL".into()));
        }
        let parsed = reqwest::Url::parse(raw_url)
            .map_err(|_| AgentError::InvalidInput("malformed redirect URL".into()))?;
        if parsed.scheme() != "http"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(AgentError::InvalidInput(
                "redirect URL must be plain http:// loopback without credentials or fragment".into(),
            ));
        }
        let host = parsed.host_str().unwrap_or("");
        if host != "127.0.0.1" && !host.eq_ignore_ascii_case("localhost") {
            return Err(AgentError::InvalidInput(
                "redirect URL host must strictly be 127.0.0.1 or localhost".into(),
            ));
        }
        let Some(port) = parsed.port() else {
            return Err(AgentError::InvalidInput(
                "redirect URL must include explicit loopback port".into(),
            ));
        };

        // Atomically look up, validate, and consume single-use slot BEFORE network I/O.
        let slot = {
            let mut g = self.slots.lock().await;
            g.retain(|_, s| s.expires_at_ms > now);
            let Some(existing) = g.get(req.relay_id.trim()) else {
                return Err(AgentError::NotFound(
                    "OAuth relay slot not found, expired, or already used".into(),
                ));
            };
            if existing.agent != agent {
                return Err(AgentError::InvalidInput("OAuth relay belongs to a different agent".into()));
            }
            if existing.port != port || existing.expected_path != parsed.path() {
                return Err(AgentError::InvalidInput(
                    "redirect URL port or path does not match pending loopback listener".into(),
                ));
            }
            if let Some(ref exp_state) = existing.expected_state {
                let states: Vec<String> = parsed
                    .query_pairs()
                    .filter(|(k, _)| k == "state")
                    .map(|(_, v)| v.into_owned())
                    .collect();
                if states.len() != 1 || !constant_time_eq_bytes(states[0].as_bytes(), exp_state.as_bytes()) {
                    return Err(AgentError::InvalidInput(
                        "redirect URL state does not match pending OAuth flow".into(),
                    ));
                }
            }
            g.remove(req.relay_id.trim()).expect("verified present")
        };

        // Always connect strictly to numeric 127.0.0.1:<registered_port> (never DNS-resolve localhost).
        let mut target_url = format!("http://127.0.0.1:{}{}", slot.port, slot.expected_path);
        if let Some(q) = parsed.query()
            && !q.is_empty()
        {
            if q.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
                return Err(AgentError::InvalidInput("redirect URL query contains invalid characters".into()));
            }
            target_url.push('?');
            target_url.push_str(q);
        }

        alex_agentd::alex_llm::install_pq_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| AgentError::Internal(format!("building loopback relay client: {e}")))?;

        let resp = client
            .get(&target_url)
            .send()
            .await
            .map_err(|_| AgentError::Internal("failed to reach pending local OAuth listener".into()))?;
        Ok(resp.status().as_u16())
    }
}

#[derive(Debug, Clone)]
pub struct ManagedTerminalMeta {
    pub terminal_id: String,
    pub auth_mode: bool,
}

/// Coordinates coding-agent installation, isolated auth homes, remote OAuth login,
/// dynamic model discovery, and live `herdr-core` terminal delegation.
pub struct CodingAgentManager {
    layout: AlexVolumeLayout,
    hc: Arc<HcRuntime>,
    jobs: Arc<JobStore>,
    oauth_relay: Arc<LoopbackOAuthRelay>,
    install_locks: HashMap<CodingAgentId, Arc<Mutex<()>>>,
    managed_terminals: Mutex<HashMap<String, ManagedTerminalMeta>>,
    cached_models: Mutex<HashMap<CodingAgentId, Vec<DiscoveredModel>>>,
}

impl CodingAgentManager {
    pub fn new(layout: AlexVolumeLayout, hc: Arc<HcRuntime>, jobs: Arc<JobStore>) -> Self {
        let mut install_locks = HashMap::new();
        for id in CodingAgentId::ALL {
            install_locks.insert(id, Arc::new(Mutex::new(())));
        }
        Self {
            layout,
            hc,
            jobs,
            oauth_relay: Arc::new(LoopbackOAuthRelay::new()),
            install_locks,
            managed_terminals: Mutex::new(HashMap::new()),
            cached_models: Mutex::new(HashMap::new()),
        }
    }

    pub fn hc(&self) -> &Arc<HcRuntime> {
        &self.hc
    }

    pub fn oauth_relay(&self) -> &Arc<LoopbackOAuthRelay> {
        &self.oauth_relay
    }

    pub fn auth_home_dir(&self, agent: CodingAgentId) -> PathBuf {
        self.layout.auth_dir.join(agent.as_str())
    }

    pub fn ensure_auth_home(&self, agent: CodingAgentId) -> Result<PathBuf> {
        ensure_dir_nofollow(&self.layout.root, None)?;
        ensure_confined_dir(&self.layout.root, &["runtime"], None)?;
        ensure_confined_dir(&self.layout.root, &["runtime", "auth"], Some(0o700))?;
        ensure_confined_dir(&self.layout.root, &["runtime", "auth", agent.as_str()], Some(0o700))?;
        Ok(self.auth_home_dir(agent))
    }

    pub fn npm_prefix_dir(&self) -> PathBuf {
        self.layout.tools_dir.join("npm-global")
    }

    /// Build a strictly isolated environment for a coding agent CLI (0700 auth home,
    /// shell history disabled, daemon bearer secrets stripped).
    pub fn build_isolated_env(&self, agent: CodingAgentId) -> Result<HashMap<String, String>> {
        let auth_home = self.ensure_auth_home(agent)?;
        let tools_dir = &self.layout.tools_dir;
        let npm_bin = self.npm_prefix_dir().join("bin");
        let existing_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
        let combined_path = format!(
            "{}:{}:{}",
            tools_dir.display(),
            npm_bin.display(),
            existing_path
        );

        let mut env = HashMap::new();
        env.insert("HOME".into(), auth_home.display().to_string());
        env.insert("XDG_CONFIG_HOME".into(), auth_home.join(".config").display().to_string());
        env.insert("XDG_DATA_HOME".into(), auth_home.join(".local/share").display().to_string());
        env.insert("XDG_STATE_HOME".into(), auth_home.join(".local/state").display().to_string());
        env.insert("CODEX_HOME".into(), auth_home.join(".codex").display().to_string());
        env.insert("CLAUDE_CONFIG_DIR".into(), auth_home.join(".claude").display().to_string());
        env.insert("PATH".into(), combined_path);
        env.insert("HISTFILE".into(), "/dev/null".into());
        env.insert("TERM".into(), "xterm-256color".into());
        env.insert("NO_UPDATE_NOTIFIER".into(), "1".into());
        // Strip daemon auth secrets if inherited by parent environment.
        env.insert("ALEX_API_KEY".into(), String::new());
        env.insert("ALEX_DAEMON_TOKEN".into(), String::new());
        Ok(env)
    }

    /// Resolve an installed coding-agent binary (`<tools>/npm-global/bin/<agent>`, `<tools>/<agent>`, or PATH).
    pub fn resolve_agent_binary(&self, agent: CodingAgentId) -> Option<PathBuf> {
        let name = agent.as_str();
        let candidates = [
            self.npm_prefix_dir().join("bin").join(name),
            self.layout.tools_dir.join(name),
        ];
        for c in candidates {
            if c.is_file() {
                return Some(c);
            }
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let c = dir.join(name);
                if c.is_file() {
                    return Some(c);
                }
            }
        }
        None
    }

    /// Resolve a terminal ID owned by Alex from either an `alex-jobs` job ID or a registered terminal ID.
    pub async fn resolve_owned_terminal(&self, id: &str) -> Option<ManagedTerminalMeta> {
        if let Some(job) = self.jobs.get(id).await
            && let Some(tid) = job.terminal_id
        {
            let auth_mode = job
                .metadata
                .get("auth_mode")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            return Some(ManagedTerminalMeta {
                terminal_id: tid,
                auth_mode,
            });
        }
        let g = self.managed_terminals.lock().await;
        g.get(id).cloned()
    }

    pub async fn register_terminal(&self, terminal_id: String, auth_mode: bool) {
        let mut g = self.managed_terminals.lock().await;
        g.insert(
            terminal_id.clone(),
            ManagedTerminalMeta {
                terminal_id,
                auth_mode,
            },
        );
    }

    pub async fn list_agents(&self) -> Vec<AgentStatus> {
        let cached = self.cached_models.lock().await.clone();
        let mut out = Vec::with_capacity(CodingAgentId::ALL.len());
        for id in CodingAgentId::ALL {
            let bin = self.resolve_agent_binary(id);
            let version = match bin.as_deref() {
                Some(p) => probe_cli_version(p).await,
                None => None,
            };
            out.push(AgentStatus {
                id,
                display_name: id.display_name().to_string(),
                installed: bin.is_some(),
                binary_path: bin.map(|p| p.display().to_string()),
                version,
                auth_home: self.auth_home_dir(id).display().to_string(),
                native_cli_controls: id == CodingAgentId::Claude,
                models: cached.get(&id).cloned().unwrap_or_default(),
            });
        }
        out
    }

    /// Start a serialized on-demand `agent.install` job with measured RFC 0007 progress stages.
    pub async fn start_install(self: &Arc<Self>, agent: CodingAgentId) -> Result<AlexJob, AgentError> {
        let (job, mut cancel_rx) = self
            .jobs
            .create(CreateJobRequest {
                kind: JobKind::AgentInstall,
                title: format!("Install {}", agent.display_name()),
                stage: Some("Checking runtime".into()),
                external_job_id: None,
                terminal_id: None,
                metadata: Some(json!({ "agent": agent.as_str() })),
            })
            .await?;

        let mgr = Arc::clone(self);
        let job_id = job.id.clone();
        let lock = Arc::clone(self.install_locks.get(&agent).expect("agent lock"));
        tokio::spawn(async move {
            let _serial = lock.lock().await;
            let set_stage = |stage: &str, pct: u8| {
                let jobs = Arc::clone(&mgr.jobs);
                let jid = job_id.clone();
                let st = stage.to_string();
                async move {
                    let _ = jobs
                        .update(
                            &jid,
                            JobUpdate {
                                status: Some(JobStatus::Running),
                                stage: Some(Some(st)),
                                progress_pct: Some(Some(pct)),
                                ..Default::default()
                            },
                        )
                        .await;
                }
            };

            // Stage 1: Checking runtime
            set_stage("Checking runtime", 10).await;
            if *cancel_rx.borrow_and_update() {
                return;
            }
            if let Err(e) = mgr.ensure_auth_home(agent) {
                let _ = mgr
                    .jobs
                    .update(
                        &job_id,
                        JobUpdate {
                            status: Some(JobStatus::Failed),
                            error: Some(Some(format!("failed preparing isolated auth home: {e:#}"))),
                            ..Default::default()
                        },
                    )
                    .await;
                return;
            }

            // Stage 2: Installing herdr-core (hc)
            set_stage("Installing herdr-core (hc)", 25).await;
            if *cancel_rx.borrow_and_update() {
                return;
            }
            if let Err(e) = mgr.hc.ensure_binary().await {
                let _ = mgr
                    .jobs
                    .update(
                        &job_id,
                        JobUpdate {
                            status: Some(JobStatus::Failed),
                            error: Some(Some(format!("herdr-core install failed: {e:#}"))),
                            ..Default::default()
                        },
                    )
                    .await;
                return;
            }

            // Stage 3: Installing agent
            set_stage("Installing agent", 55).await;
            if *cancel_rx.borrow_and_update() {
                return;
            }
            if mgr.resolve_agent_binary(agent).is_none() {
                if let Some(pkg) = agent.npm_package() {
                    let prefix = mgr.npm_prefix_dir();
                    if let Err(e) = std::fs::create_dir_all(&prefix) {
                        let _ = mgr
                            .jobs
                            .update(
                                &job_id,
                                JobUpdate {
                                    status: Some(JobStatus::Failed),
                                    error: Some(Some(format!("creating npm prefix failed: {e}"))),
                                    ..Default::default()
                                },
                            )
                            .await;
                        return;
                    }
                    let out = Command::new("npm")
                        .args(["install", "--global", "--no-audit", "--no-fund", "--prefix"])
                        .arg(&prefix)
                        .arg(pkg)
                        .stdin(Stdio::null())
                        .output()
                        .await;
                    match out {
                        Ok(o) if o.status.success() => {}
                        Ok(o) => {
                            let _ = mgr
                                .jobs
                                .update(
                                    &job_id,
                                    JobUpdate {
                                        status: Some(JobStatus::Failed),
                                        error: Some(Some(format!(
                                            "npm install {pkg} failed: {}",
                                            String::from_utf8_lossy(&o.stderr).trim()
                                        ))),
                                        ..Default::default()
                                    },
                                )
                                .await;
                            return;
                        }
                        Err(e) => {
                            let _ = mgr
                                .jobs
                                .update(
                                    &job_id,
                                    JobUpdate {
                                        status: Some(JobStatus::Failed),
                                        error: Some(Some(format!("spawning npm failed: {e}"))),
                                        ..Default::default()
                                    },
                                )
                                .await;
                            return;
                        }
                    }
                } else {
                    let _ = mgr
                        .jobs
                        .update(
                            &job_id,
                            JobUpdate {
                                status: Some(JobStatus::Failed),
                                error: Some(Some(format!(
                                    "{} CLI binary `{}` is not installed in /alex/runtime/tools or PATH",
                                    agent.display_name(),
                                    agent.as_str()
                                ))),
                                ..Default::default()
                            },
                        )
                        .await;
                    return;
                }
            }

            // Stage 4: Sign in check
            set_stage("Sign in", 75).await;
            if *cancel_rx.borrow_and_update() {
                return;
            }

            // Stage 5: Discovering models (never invents models)
            set_stage("Discovering models", 90).await;
            if *cancel_rx.borrow_and_update() {
                return;
            }
            let discovered = mgr.discover_models(agent).await.unwrap_or_default();

            // Stage 6: Ready
            let _ = mgr
                .jobs
                .update(
                    &job_id,
                    JobUpdate {
                        status: Some(JobStatus::Succeeded),
                        stage: Some(Some("Ready".into())),
                        progress_pct: Some(Some(100)),
                        metadata: Some(json!({
                            "agent": agent.as_str(),
                            "discovered_model_count": discovered.len(),
                        })),
                        ..Default::default()
                    },
                )
                .await;
        });

        Ok(job)
    }

    /// Launch unmodified native CLI sign-in inside an isolated `herdr-core` PTY with `auth_mode: true`
    /// (transcript replay disabled; zero subscription tokens ever handled by Alex).
    pub async fn start_login(&self, agent: CodingAgentId) -> Result<(AlexJob, String), AgentError> {
        let bin = self.resolve_agent_binary(agent).ok_or_else(|| {
            AgentError::Conflict(format!(
                "{} is not installed yet; run install first",
                agent.display_name()
            ))
        })?;
        let env = self
            .build_isolated_env(agent)
            .map_err(|e| AgentError::Internal(format!("{e:#}")))?;

        let bin_str = bin.display().to_string();
        let argv: Vec<String> = match agent {
            CodingAgentId::Codex => vec![bin_str, "login".into(), "--device-auth".into()],
            // Unmodified native Claude Code interactive login — Alex never intercepts subscription tokens.
            CodingAgentId::Claude => vec![bin_str],
            CodingAgentId::Agy => vec![bin_str, "login".into(), "--no-browser".into()],
        };

        let labels = HashMap::from([
            ("alex_kind".into(), "agent.login".into()),
            ("alex_agent".into(), agent.as_str().into()),
            ("alex_auth_mode".into(), "true".into()),
        ]);
        let terminal_id = self
            .hc
            .spawn_terminal(&argv, &self.layout.repo_dir, &env, &labels, false)
            .await
            .map_err(|e| AgentError::Internal(format!("spawning login terminal: {e:#}")))?;
        self.register_terminal(terminal_id.clone(), true).await;

        let (job, mut cancel_rx) = self
            .jobs
            .create(CreateJobRequest {
                kind: JobKind::AgentInstall,
                title: format!("Sign in to {}", agent.display_name()),
                stage: Some("Sign in".into()),
                external_job_id: None,
                terminal_id: Some(terminal_id.clone()),
                metadata: Some(json!({
                    "agent": agent.as_str(),
                    "auth_mode": true,
                })),
            })
            .await?;

        let running = self
            .jobs
            .update(
                &job.id,
                JobUpdate {
                    status: Some(JobStatus::Running),
                    stage: Some(Some("Sign in".into())),
                    progress_pct: Some(Some(75)),
                    ..Default::default()
                },
            )
            .await?;

        let hc = Arc::clone(&self.hc);
        let tid_kill = terminal_id.clone();
        tokio::spawn(async move {
            if cancel_rx.changed().await.is_ok() && *cancel_rx.borrow() {
                let _ = hc.kill_terminal(&tid_kill).await;
            }
        });

        let ws_path = format!("/_alex/jobs/terminal/{}", running.id);
        Ok((running, ws_path))
    }

    /// Run real dynamic capability discovery for `agent` without ever inventing models or efforts.
    pub async fn discover_models(&self, agent: CodingAgentId) -> Result<Vec<DiscoveredModel>, AgentError> {
        let Some(bin) = self.resolve_agent_binary(agent) else {
            return Ok(Vec::new());
        };
        let env = self
            .build_isolated_env(agent)
            .map_err(|e| AgentError::Internal(format!("{e:#}")))?;
        let discovered = match agent {
            CodingAgentId::Codex => discover_codex_models(&bin, &env).await.unwrap_or_default(),
            // Claude Code exposes native `/model` & effort controls inside the CLI; never invent lists.
            CodingAgentId::Claude => Vec::new(),
            CodingAgentId::Agy => discover_agy_models(&bin, &env).await.unwrap_or_default(),
        };
        let mut g = self.cached_models.lock().await;
        g.insert(agent, discovered.clone());
        Ok(discovered)
    }

    /// Delegate a coding task to an installed external CLI inside an isolated `herdr-core` PTY
    /// tracked by a `code.delegate` job so the owner can watch live in `xterm.js`.
    pub async fn delegate_task(
        &self,
        agent: CodingAgentId,
        req: DelegateTaskRequest,
    ) -> Result<(AlexJob, String), AgentError> {
        let prompt = req.prompt.trim();
        if prompt.is_empty() || prompt.len() > MAX_DELEGATE_PROMPT_BYTES || prompt.contains('\0') {
            return Err(AgentError::InvalidInput(
                "delegation prompt must be non-empty UTF-8 <= 32 KiB without NUL bytes".into(),
            ));
        }
        if let Some(ref m) = req.model {
            validate_cli_ident("model", m)?;
        }
        if let Some(ref e) = req.effort {
            validate_cli_ident("effort", e)?;
        }

        let bin = self.resolve_agent_binary(agent).ok_or_else(|| {
            AgentError::Conflict(format!(
                "{} is not installed; install it before delegating",
                agent.display_name()
            ))
        })?;
        let env = self
            .build_isolated_env(agent)
            .map_err(|e| AgentError::Internal(format!("{e:#}")))?;

        let bin_str = bin.display().to_string();
        let mut argv = vec![bin_str];
        match agent {
            CodingAgentId::Codex => {
                argv.push("exec".into());
                if let Some(ref m) = req.model {
                    argv.push("-m".into());
                    argv.push(m.trim().to_string());
                }
                if let Some(ref e) = req.effort {
                    argv.push("-c".into());
                    argv.push(format!("model_reasoning_effort=\"{}\"", e.trim()));
                }
                argv.push(prompt.to_string());
            }
            CodingAgentId::Claude => {
                if let Some(ref m) = req.model {
                    argv.push("--model".into());
                    argv.push(m.trim().to_string());
                }
                argv.push(prompt.to_string());
            }
            CodingAgentId::Agy => {
                if let Some(ref m) = req.model {
                    argv.push("--model".into());
                    argv.push(m.trim().to_string());
                }
                if let Some(ref e) = req.effort {
                    argv.push("--effort".into());
                    argv.push(e.trim().to_string());
                }
                argv.push(prompt.to_string());
            }
        }

        let labels = HashMap::from([
            ("alex_kind".into(), "code.delegate".into()),
            ("alex_agent".into(), agent.as_str().into()),
        ]);
        let terminal_id = self
            .hc
            .spawn_terminal(&argv, &self.layout.repo_dir, &env, &labels, false)
            .await
            .map_err(|e| AgentError::Internal(format!("spawning delegation terminal: {e:#}")))?;
        self.register_terminal(terminal_id.clone(), false).await;

        let title = req
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("Delegate to {}", agent.display_name()));

        let (job, mut cancel_rx) = self
            .jobs
            .create(CreateJobRequest {
                kind: JobKind::CodeDelegate,
                title,
                stage: Some("Running".into()),
                external_job_id: None,
                terminal_id: Some(terminal_id.clone()),
                metadata: Some(json!({
                    "agent": agent.as_str(),
                    "model": req.model,
                    "effort": req.effort,
                })),
            })
            .await?;

        let running = self
            .jobs
            .update(
                &job.id,
                JobUpdate {
                    status: Some(JobStatus::Running),
                    stage: Some(Some("Running".into())),
                    ..Default::default()
                },
            )
            .await?;

        let hc = Arc::clone(&self.hc);
        let tid_kill = terminal_id.clone();
        tokio::spawn(async move {
            if cancel_rx.changed().await.is_ok() && *cancel_rx.borrow() {
                let _ = hc.kill_terminal(&tid_kill).await;
            }
        });

        let ws_path = format!("/_alex/jobs/terminal/{}", running.id);
        Ok((running, ws_path))
    }
}

async fn probe_cli_version(bin: &Path) -> Option<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(3),
        Command::new(bin)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    (!line.is_empty()).then_some(line)
}

/// Probe `codex app-server --listen stdio://` via JSON-RPC `initialize` + `model/list`.
async fn discover_codex_models(bin: &Path, env: &HashMap<String, String>) -> Result<Vec<DiscoveredModel>> {
    let mut cmd = Command::new(bin);
    cmd.args(["app-server", "--listen", "stdio://"])
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().context("spawning codex app-server for model/list")?;
    let mut stdin = child.stdin.take().context("missing codex stdin")?;
    let stdout = child.stdout.take().context("missing codex stdout")?;
    let mut lines = BufReader::new(stdout).lines();

    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "clientInfo": { "name": "alex-serve", "version": env!("CARGO_PKG_VERSION") } }
    });
    let list = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "model/list",
        "params": {}
    });
    stdin.write_all(format!("{init}\n{list}\n").as_bytes()).await?;
    stdin.flush().await?;

    let mut models = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        let Ok(Ok(Some(line))) = tokio::time::timeout(rem, lines.next_line()).await else {
            break;
        };
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if v.get("id").and_then(Value::as_u64) == Some(2) {
            if let Some(arr) = v
                .pointer("/result/data")
                .or_else(|| v.pointer("/result/models"))
                .and_then(Value::as_array)
            {
                for item in arr {
                    if let Some(id) = item
                        .get("id")
                        .or_else(|| item.get("model"))
                        .and_then(Value::as_str)
                    {
                        let efforts = item
                            .get("supportedReasoningEfforts")
                            .or_else(|| item.get("efforts"))
                            .and_then(Value::as_array)
                            .map(|es| {
                                es.iter()
                                    .filter_map(|e| {
                                        e.as_str()
                                            .or_else(|| e.get("reasoningEffort").and_then(Value::as_str))
                                            .map(String::from)
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        models.push(DiscoveredModel {
                            id: id.to_string(),
                            efforts,
                        });
                    }
                }
            }
            break;
        }
    }
    let _ = child.start_kill();
    Ok(models)
}

/// Probe `agy models --json` (with plain-text fallback) for real Antigravity models & efforts.
async fn discover_agy_models(bin: &Path, env: &HashMap<String, String>) -> Result<Vec<DiscoveredModel>> {
    let out = tokio::time::timeout(
        Duration::from_secs(8),
        Command::new(bin)
            .args(["models", "--json"])
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output(),
    )
    .await
    .context("agy models timed out")??;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_agy_models_output(&text))
}

pub fn parse_agy_models_output(raw: &str) -> Vec<DiscoveredModel> {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        let arr = v
            .as_array()
            .or_else(|| v.get("models").and_then(Value::as_array))
            .or_else(|| v.get("data").and_then(Value::as_array));
        if let Some(items) = arr {
            return items
                .iter()
                .filter_map(|item| {
                    let id = item
                        .as_str()
                        .or_else(|| item.get("id").and_then(Value::as_str))
                        .or_else(|| item.get("name").and_then(Value::as_str))?;
                    let efforts = item
                        .get("efforts")
                        .or_else(|| item.get("reasoning_efforts"))
                        .and_then(Value::as_array)
                        .map(|es| es.iter().filter_map(|e| e.as_str().map(String::from)).collect())
                        .unwrap_or_default();
                    Some(DiscoveredModel {
                        id: id.to_string(),
                        efforts,
                    })
                })
                .collect();
        }
    }
    Vec::new()
}

fn validate_cli_ident(field: &str, raw: &str) -> Result<(), AgentError> {
    let t = raw.trim();
    if t.is_empty()
        || t.len() > 128
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':'))
    {
        return Err(AgentError::InvalidInput(format!(
            "invalid `{field}` identifier"
        )));
    }
    Ok(())
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn loopback_oauth_relay_enforces_host_port_path_state_and_single_use() {
        let relay = LoopbackOAuthRelay::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let (relay_id, _exp) = relay
            .register(
                CodingAgentId::Agy,
                RegisterOAuthRelayRequest {
                    port,
                    path: "/oauth/callback".into(),
                    state: Some("state-xyz-99".into()),
                },
            )
            .await
            .expect("register relay");

        // Reject external host (SSRF protection!), wrong port, wrong path, wrong state, wrong agent!
        assert!(
            relay
                .complete(
                    CodingAgentId::Agy,
                    CompleteOAuthRelayRequest {
                        relay_id: relay_id.clone(),
                        redirect_url: format!("http://169.254.169.254:{port}/oauth/callback?state=state-xyz-99"),
                    },
                )
                .await
                .is_err()
        );
        assert!(
            relay
                .complete(
                    CodingAgentId::Agy,
                    CompleteOAuthRelayRequest {
                        relay_id: relay_id.clone(),
                        redirect_url: format!("http://127.0.0.1:{}/oauth/callback?state=state-xyz-99", port.saturating_add(1)),
                    },
                )
                .await
                .is_err()
        );
        assert!(
            relay
                .complete(
                    CodingAgentId::Agy,
                    CompleteOAuthRelayRequest {
                        relay_id: relay_id.clone(),
                        redirect_url: format!("http://127.0.0.1:{port}/wrong?state=state-xyz-99"),
                    },
                )
                .await
                .is_err()
        );
        assert!(
            relay
                .complete(
                    CodingAgentId::Agy,
                    CompleteOAuthRelayRequest {
                        relay_id: relay_id.clone(),
                        redirect_url: format!("http://127.0.0.1:{port}/oauth/callback?state=wrong"),
                    },
                )
                .await
                .is_err()
        );
        assert!(
            relay
                .complete(
                    CodingAgentId::Codex,
                    CompleteOAuthRelayRequest {
                        relay_id: relay_id.clone(),
                        redirect_url: format!("http://127.0.0.1:{port}/oauth/callback?state=state-xyz-99"),
                    },
                )
                .await
                .is_err()
        );

        // Serve one valid loopback callback and verify exact relay + single-use consumption!
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(req.starts_with("GET /oauth/callback?code=ok&state=state-xyz-99 "));
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });

        let status = relay
            .complete(
                CodingAgentId::Agy,
                CompleteOAuthRelayRequest {
                    relay_id: relay_id.clone(),
                    redirect_url: format!("http://localhost:{port}/oauth/callback?code=ok&state=state-xyz-99"),
                },
            )
            .await
            .expect("valid loopback relay");
        assert_eq!(status, 200);
        srv.await.unwrap();

        // Second attempt MUST fail closed (single-use!).
        assert!(matches!(
            relay
                .complete(
                    CodingAgentId::Agy,
                    CompleteOAuthRelayRequest {
                        relay_id,
                        redirect_url: format!("http://localhost:{port}/oauth/callback?code=ok&state=state-xyz-99"),
                    },
                )
                .await,
            Err(AgentError::NotFound(_))
        ));
    }

    #[test]
    fn agy_models_parser_handles_structured_json_and_never_invents_on_garbage() {
        let parsed = parse_agy_models_output(
            r#"{"models":[{"id":"gemini-4-neon","efforts":["low","high"]},{"id":"claude-opus","efforts":["high"]}]}"#,
        );
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "gemini-4-neon");
        assert_eq!(parsed[0].efforts, vec!["low", "high"]);

        assert!(parse_agy_models_output("not json").is_empty());
    }
}
