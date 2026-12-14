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
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex, watch};

use crate::hc_bridge::{HcRuntime, TerminalExitStatus};
use crate::identity_repo::{AlexVolumeLayout, ensure_confined_dir, ensure_dir_nofollow};
use crate::jobs::{AlexJob, CreateJobRequest, JobError, JobKind, JobStatus, JobStore, JobUpdate};

pub const MAX_PENDING_OAUTH_RELAYS: usize = 8;
pub const OAUTH_RELAY_TTL_MS: u64 = 5 * 60 * 1000;
pub const MAX_DELEGATE_PROMPT_BYTES: usize = 32 * 1024;
const NPM_INSTALL_TIMEOUT_SECS: u64 = 300;
const TERMINAL_POLL_INTERVAL_MS: u64 = 300;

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
    pub signed_in: bool,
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
    pub state: String,
    #[serde(default)]
    pub job_id: Option<String>,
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
    login_terminal_id: String,
    port: u16,
    expected_path: String,
    expected_state: String,
    expires_at_ms: u64,
}

/// Bounded, single-use, strictly validated loopback OAuth redirect relay (RFC 0007 §3.5).
/// Never acts as a general URL forwarder, never uses proxy env vars, and never logs or echoes
/// callback URLs/codes.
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
        login_terminal_id: String,
        req: RegisterOAuthRelayRequest,
        forbidden_ports: &[u16],
    ) -> Result<(String, u64), AgentError> {
        if login_terminal_id.trim().is_empty() {
            return Err(AgentError::Conflict(
                "no active sign-in terminal for this agent".into(),
            ));
        }
        if req.port < 1024 {
            return Err(AgentError::InvalidInput(
                "loopback OAuth callback port must be >= 1024".into(),
            ));
        }
        if forbidden_ports.contains(&req.port) {
            return Err(AgentError::InvalidInput(
                "loopback OAuth callback port cannot target Alex daemon port".into(),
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
        let state = req.state.trim();
        if state.is_empty()
            || state.len() > 256
            || state.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(AgentError::InvalidInput(
                "mandatory OAuth state parameter must be non-empty ASCII without whitespace".into(),
            ));
        }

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
                login_terminal_id,
                port: req.port,
                expected_path: path.to_string(),
                expected_state: state.to_string(),
                expires_at_ms,
            },
        );
        Ok((relay_id, expires_at_ms))
    }

    /// Immediately invalidate every pending OAuth relay bound to `login_terminal_id` when that
    /// sign-in terminal exits or is cancelled.
    pub async fn invalidate_for_login(&self, login_terminal_id: &str) {
        let mut g = self.slots.lock().await;
        g.retain(|_, s| s.login_terminal_id != login_terminal_id);
    }

    pub async fn peek_login_terminal(&self, relay_id: &str) -> Option<String> {
        let now = utc_ms();
        let mut g = self.slots.lock().await;
        g.retain(|_, s| s.expires_at_ms > now);
        g.get(relay_id.trim()).map(|s| s.login_terminal_id.clone())
    }

    /// Validate a pasted browser redirect URL strictly against the registered slot, consume the
    /// slot atomically (single-use), and forward ONLY to `http://127.0.0.1:<registered_port>`
    /// with `.no_proxy()`.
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
                return Err(AgentError::InvalidInput(
                    "OAuth relay belongs to a different agent".into(),
                ));
            }
            if existing.port != port || existing.expected_path != parsed.path() {
                return Err(AgentError::InvalidInput(
                    "redirect URL port or path does not match pending loopback listener".into(),
                ));
            }
            let states: Vec<String> = parsed
                .query_pairs()
                .filter(|(k, _)| k == "state")
                .map(|(_, v)| v.into_owned())
                .collect();
            if states.len() != 1
                || !constant_time_eq_bytes(states[0].as_bytes(), existing.expected_state.as_bytes())
            {
                return Err(AgentError::InvalidInput(
                    "redirect URL state does not match pending OAuth flow".into(),
                ));
            }
            g.remove(req.relay_id.trim()).expect("verified present")
        };

        // Always connect strictly to numeric 127.0.0.1:<registered_port> with proxy disabled.
        let mut target_url = format!("http://127.0.0.1:{}{}", slot.port, slot.expected_path);
        if let Some(q) = parsed.query()
            && !q.is_empty()
        {
            if q.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
                return Err(AgentError::InvalidInput(
                    "redirect URL query contains invalid characters".into(),
                ));
            }
            target_url.push('?');
            target_url.push_str(q);
        }

        alex_agentd::alex_llm::install_pq_provider();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| AgentError::Internal("failed to build loopback relay client".into()))?;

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
    pub agent: Option<CodingAgentId>,
    pub auth_mode: bool,
    pub observe_only: bool,
    pub job_id: Option<String>,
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

    /// Probe the isolated CLI's real auth-status command (never assumes directory/config existence
    /// means signed in). Runs with `.env_clear()`, `kill_on_drop(true)`, and a strict 3s timeout.
    pub async fn probe_isolated_auth_status(&self, agent: CodingAgentId) -> bool {
        let Some(bin) = self.resolve_agent_binary(agent) else {
            return false;
        };
        let Ok(env) = self.build_isolated_env(agent) else {
            return false;
        };
        let args: &[&str] = match agent {
            CodingAgentId::Codex => &["login", "status"],
            CodingAgentId::Claude => &["auth", "status"],
            CodingAgentId::Agy => &["usage"],
        };
        let Ok(child) = Command::new(&bin)
            .args(args)
            .env_clear()
            .envs(&env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        else {
            return false;
        };
        let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output()).await else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .to_ascii_lowercase();
        if combined.contains("not logged in")
            || combined.contains("\"loggedin\":false")
            || combined.contains("\"loggedin\": false")
            || combined.contains("unauthenticated")
        {
            return false;
        }
        true
    }

    /// Build a strictly allowlisted isolated environment for a coding agent CLI (0700 auth home,
    /// shell history disabled, zero inherited host/daemon API keys or secrets).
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
        env.insert("XDG_CACHE_HOME".into(), auth_home.join(".cache").display().to_string());
        env.insert("CODEX_HOME".into(), auth_home.join(".codex").display().to_string());
        env.insert("CLAUDE_CONFIG_DIR".into(), auth_home.join(".claude").display().to_string());
        env.insert("PATH".into(), combined_path);
        env.insert("HISTFILE".into(), "/dev/null".into());
        env.insert("TERM".into(), "xterm-256color".into());
        env.insert("LANG".into(), "C.UTF-8".into());
        env.insert("NO_UPDATE_NOTIFIER".into(), "1".into());
        if let Ok(user) = std::env::var("USER")
            && !user.is_empty()
        {
            env.insert("USER".into(), user);
        }
        if let Ok(logname) = std::env::var("LOGNAME")
            && !logname.is_empty()
        {
            env.insert("LOGNAME".into(), logname);
        }
        Ok(env)
    }

    fn build_clean_npm_env(&self) -> HashMap<String, String> {
        let mut env = HashMap::new();
        env.insert(
            "PATH".into(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
        );
        let cache = self.layout.tools_dir.join(".npm-cache");
        env.insert("HOME".into(), self.layout.tools_dir.display().to_string());
        env.insert("npm_config_cache".into(), cache.display().to_string());
        env.insert("NO_UPDATE_NOTIFIER".into(), "1".into());
        env.insert("LANG".into(), "C.UTF-8".into());
        env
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

    /// Resolve a terminal ID owned by Alex from either an `alex-jobs` job ID or a registered
    /// terminal ID. `managed_terminals` is the SOLE authoritative allowlist and immutable source
    /// of `auth_mode` (user-created `POST /_alex/jobs` metadata can NEVER spoof or downgrade it).
    pub async fn resolve_owned_terminal(&self, id: &str) -> Option<ManagedTerminalMeta> {
        let candidate_tid = if let Some(job) = self.jobs.get(id).await {
            job.terminal_id?
        } else {
            id.to_string()
        };
        let g = self.managed_terminals.lock().await;
        g.get(&candidate_tid).cloned()
    }

    pub async fn register_terminal(
        &self,
        terminal_id: String,
        agent: Option<CodingAgentId>,
        auth_mode: bool,
        job_id: Option<String>,
    ) {
        self.register_terminal_with_policy(terminal_id, agent, auth_mode, false, job_id)
            .await;
    }

    pub async fn register_terminal_with_policy(
        &self,
        terminal_id: String,
        agent: Option<CodingAgentId>,
        auth_mode: bool,
        observe_only: bool,
        job_id: Option<String>,
    ) {
        let mut g = self.managed_terminals.lock().await;
        g.insert(
            terminal_id.clone(),
            ManagedTerminalMeta {
                terminal_id,
                agent,
                auth_mode,
                observe_only,
                job_id,
            },
        );
    }

    pub async fn unregister_terminal(&self, terminal_id: &str) {
        let mut g = self.managed_terminals.lock().await;
        g.remove(terminal_id);
    }

    pub async fn has_active_auth_session(&self, agent: CodingAgentId) -> bool {
        let g = self.managed_terminals.lock().await;
        g.values().any(|m| m.auth_mode && m.agent == Some(agent))
    }

    pub async fn is_auth_terminal(&self, terminal_id: &str) -> bool {
        let g = self.managed_terminals.lock().await;
        g.get(terminal_id).is_some_and(|m| m.auth_mode)
    }

    pub async fn is_protected_terminal(&self, terminal_id: &str) -> bool {
        let g = self.managed_terminals.lock().await;
        g.get(terminal_id)
            .is_some_and(|m| m.auth_mode || m.observe_only)
    }

    /// Register a single-use loopback OAuth relay strictly bound to one active `auth_mode` login
    /// session for `agent`.
    pub async fn register_oauth_relay(
        &self,
        agent: CodingAgentId,
        req: RegisterOAuthRelayRequest,
        forbidden_ports: &[u16],
    ) -> Result<(String, u64), AgentError> {
        let login_tid = {
            let g = self.managed_terminals.lock().await;
            let active: Vec<&ManagedTerminalMeta> = g
                .values()
                .filter(|m| m.auth_mode && m.agent == Some(agent))
                .collect();
            if let Some(ref want_job) = req.job_id {
                let want = want_job.trim();
                active
                    .into_iter()
                    .find(|m| m.job_id.as_deref() == Some(want) || m.terminal_id == want)
                    .map(|m| m.terminal_id.clone())
                    .ok_or_else(|| {
                        AgentError::Conflict("specified sign-in session is not active for this agent".into())
                    })?
            } else if active.len() == 1 {
                active[0].terminal_id.clone()
            } else if active.is_empty() {
                return Err(AgentError::Conflict(
                    "no active sign-in session for this agent".into(),
                ));
            } else {
                return Err(AgentError::Conflict(
                    "multiple active sign-in sessions; specify job_id to bind OAuth relay".into(),
                ));
            }
        };
        self.oauth_relay
            .register(agent, login_tid, req, forbidden_ports)
            .await
    }

    /// Complete a registered loopback OAuth relay ONLY while its bound sign-in terminal is still
    /// registered AND confirmed live (`TerminalExitStatus::Running`) by `herdr-core`. Fails closed
    /// on exit or runtime uncertainty.
    pub async fn complete_oauth_relay(
        &self,
        agent: CodingAgentId,
        req: CompleteOAuthRelayRequest,
    ) -> Result<u16, AgentError> {
        let Some(bound_tid) = self.oauth_relay.peek_login_terminal(&req.relay_id).await else {
            return Err(AgentError::NotFound(
                "OAuth relay slot not found, expired, or already used".into(),
            ));
        };
        let still_registered = {
            let g = self.managed_terminals.lock().await;
            g.get(&bound_tid)
                .is_some_and(|m| m.auth_mode && m.agent == Some(agent))
        };
        if !still_registered {
            self.oauth_relay.invalidate_for_login(&bound_tid).await;
            return Err(AgentError::Conflict(
                "bound sign-in session is no longer active; start a new sign-in".into(),
            ));
        }
        // Probe live herdr-core terminal state before forwarding the OAuth callback code.
        let is_live = match self.hc.connect_if_running().await {
            Ok(Some(mut client)) => {
                let st = client.terminal_status(&bound_tid).await;
                client.close().await;
                matches!(st, Ok(TerminalExitStatus::Running))
            }
            _ => false,
        };
        if !is_live {
            self.oauth_relay.invalidate_for_login(&bound_tid).await;
            return Err(AgentError::Conflict(
                "bound sign-in terminal has exited or is unreachable; start a new sign-in".into(),
            ));
        }
        self.oauth_relay.complete(agent, req).await
    }

    /// On daemon startup, find any live terminals on the isolated `herdr-core` server labeled with
    /// `alex_job_id` whose job is no longer active (e.g. reconciled to `Interrupted` on boot) and
    /// terminate + remove them. Only counts confirmed cleanups and spawns a bounded background
    /// retry task for any orphaned terminals whose kill/remove failed on the first pass.
    pub async fn reconcile_orphaned_terminals_on_boot(self: &Arc<Self>) -> usize {
        let Ok(terminals) = self.hc.list_terminals_if_running().await else {
            return 0;
        };
        let mut cleaned = 0usize;
        let mut retry_ids = Vec::new();
        for term in terminals {
            let Some(tid) = term.get("address").and_then(Value::as_str) else {
                continue;
            };
            let labels = term.get("labels").and_then(Value::as_object);
            let Some(job_id) = labels
                .and_then(|l| l.get("alex_job_id"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let is_live = term.get("finished_ms").is_none_or(Value::is_null)
                && term.get("state").and_then(Value::as_str).unwrap_or("live") == "live";
            let job_terminal = self
                .jobs
                .get(job_id)
                .await
                .is_none_or(|j| j.status.is_terminal());
            if job_terminal {
                let killed_ok = if is_live {
                    self.hc.kill_terminal(tid).await.is_ok()
                } else {
                    true
                };
                let removed_ok = self.hc.remove_terminal(tid).await.is_ok();
                if killed_ok && removed_ok {
                    cleaned += 1;
                } else {
                    retry_ids.push(tid.to_string());
                }
            }
        }
        if !retry_ids.is_empty() {
            let mgr = Arc::clone(self);
            tokio::spawn(async move {
                for tid in retry_ids {
                    rollback_spawned_terminal(Arc::clone(&mgr), tid).await;
                }
            });
        }
        cleaned
    }

    pub async fn list_agents(&self) -> Vec<AgentStatus> {
        let cached = self.cached_models.lock().await.clone();
        let mut out = Vec::with_capacity(CodingAgentId::ALL.len());
        for id in CodingAgentId::ALL {
            let bin = self.resolve_agent_binary(id);
            let version = match bin.as_deref() {
                Some(p) => {
                    let clean_env = self.build_isolated_env(id).ok();
                    probe_cli_version(p, clean_env.as_ref()).await
                }
                None => None,
            };
            let signed_in = if bin.is_some() {
                self.probe_isolated_auth_status(id).await
            } else {
                false
            };
            out.push(AgentStatus {
                id,
                display_name: id.display_name().to_string(),
                installed: bin.is_some(),
                signed_in,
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
            let hc_res = tokio::select! {
                res = mgr.hc.ensure_binary() => res,
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        return;
                    }
                    mgr.hc.ensure_binary().await
                }
            };
            if *cancel_rx.borrow_and_update() {
                return;
            }
            if let Err(e) = hc_res {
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
                    if let Err(e) = ensure_confined_dir(&mgr.layout.root, &["runtime", "tools", "npm-global"], None) {
                        let _ = mgr
                            .jobs
                            .update(
                                &job_id,
                                JobUpdate {
                                    status: Some(JobStatus::Failed),
                                    error: Some(Some(format!("creating npm prefix failed: {e:#}"))),
                                    ..Default::default()
                                },
                            )
                            .await;
                        return;
                    }
                    let npm_env = mgr.build_clean_npm_env();
                    let mut npm_cmd = Command::new("npm");
                    npm_cmd
                        .args(["install", "--global", "--no-audit", "--no-fund", "--prefix"])
                        .arg(&prefix)
                        .arg(pkg)
                        .env_clear()
                        .envs(npm_env)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .kill_on_drop(true);
                    // Put npm in its own session/process group so cancellation kills npm AND all
                    // lifecycle child scripts together.
                    #[cfg(unix)]
                    unsafe {
                        npm_cmd.pre_exec(|| {
                            if libc::setsid() < 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            Ok(())
                        });
                    }
                    let spawn_res = npm_cmd.spawn();
                    let mut child = match spawn_res {
                        Ok(c) => c,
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
                    };

                    let wait_outcome = tokio::select! {
                        st = tokio::time::timeout(Duration::from_secs(NPM_INSTALL_TIMEOUT_SECS), child.wait()) => {
                            match st {
                                Ok(Ok(status)) => Ok(status),
                                Ok(Err(e)) => Err(format!("waiting on npm install failed: {e}")),
                                Err(_) => {
                                    kill_child_process_group(&mut child).await;
                                    Err(format!("npm install {pkg} timed out after {NPM_INSTALL_TIMEOUT_SECS}s"))
                                }
                            }
                        }
                        _ = cancel_rx.changed() => {
                            kill_child_process_group(&mut child).await;
                            return;
                        }
                    };

                    match wait_outcome {
                        Ok(st) if st.success() => {}
                        Ok(st) => {
                            let code = st.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into());
                            let _ = mgr
                                .jobs
                                .update(
                                    &job_id,
                                    JobUpdate {
                                        status: Some(JobStatus::Failed),
                                        error: Some(Some(format!("npm install {pkg} failed (exit {code})"))),
                                        ..Default::default()
                                    },
                                )
                                .await;
                            return;
                        }
                        Err(msg) => {
                            let _ = mgr
                                .jobs
                                .update(
                                    &job_id,
                                    JobUpdate {
                                        status: Some(JobStatus::Failed),
                                        error: Some(Some(msg)),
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
                                    "{} CLI binary `{}` is not installed in /alex/runtime/tools or PATH; install the native CLI binary first",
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

            // Stage 4: Sign in check via real isolated CLI auth status
            let signed_in = mgr.probe_isolated_auth_status(agent).await;
            set_stage(if signed_in { "Sign in verified" } else { "Sign in required" }, 75).await;
            if *cancel_rx.borrow_and_update() {
                return;
            }

            // Stage 5: Discovering models (never invents models; bounds diagnostic metadata)
            set_stage("Discovering models", 90).await;
            if *cancel_rx.borrow_and_update() {
                return;
            }
            let (discovered_count, discovery_error) = match mgr.discover_models(agent).await {
                Ok(ms) => (ms.len(), None),
                Err(e) => (0, Some(bound_diagnostic(&e.to_string(), 256))),
            };

            // Stage 6: Ready (or Sign in required when no isolated auth exists yet)
            let final_stage = if !signed_in {
                "Sign in required"
            } else if discovery_error.is_some() {
                "Installed (model discovery unavailable)"
            } else {
                "Ready"
            };
            let final_res = mgr
                .jobs
                .update(
                    &job_id,
                    JobUpdate {
                        status: Some(JobStatus::Succeeded),
                        stage: Some(Some(final_stage.into())),
                        progress_pct: Some(Some(100)),
                        metadata: Some(json!({
                            "agent": agent.as_str(),
                            "signed_in": signed_in,
                            "needs_sign_in": !signed_in,
                            "discovered_model_count": discovered_count,
                            "discovery_error": discovery_error,
                        })),
                        ..Default::default()
                    },
                )
                .await;
            if final_res.is_err() {
                let _ = mgr
                    .jobs
                    .update(
                        &job_id,
                        JobUpdate {
                            status: Some(JobStatus::Failed),
                            stage: Some(Some("Metadata update failed".into())),
                            error: Some(Some("failed recording final install metadata".into())),
                            ..Default::default()
                        },
                    )
                    .await;
            }
        });

        Ok(job)
    }

    /// Launch unmodified native CLI sign-in inside an isolated `herdr-core` PTY with `auth_mode: true`
    /// (transcript replay disabled; zero subscription tokens ever handled by Alex).
    /// Admits the `AlexJob` BEFORE spawning the PTY so rejected requests never leak a live terminal.
    pub async fn start_login(self: &Arc<Self>, agent: CodingAgentId) -> Result<(AlexJob, String), AgentError> {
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

        // Admit job FIRST so 400/429 failures never spawn an orphaned PTY.
        let (job, cancel_rx) = self
            .jobs
            .create(CreateJobRequest {
                kind: JobKind::AgentInstall,
                title: format!("Sign in to {}", agent.display_name()),
                stage: Some("Starting sign-in terminal".into()),
                external_job_id: None,
                terminal_id: None,
                metadata: Some(json!({
                    "agent": agent.as_str(),
                    "auth_mode": true,
                })),
            })
            .await?;

        let labels = HashMap::from([
            ("alex_kind".into(), "agent.login".into()),
            ("alex_agent".into(), agent.as_str().into()),
            ("alex_auth_mode".into(), "true".into()),
            ("alex_job_id".into(), job.id.clone()),
        ]);
        let terminal_id = match self
            .hc
            .spawn_terminal(&argv, &self.layout.repo_dir, &env, &labels, false)
            .await
        {
            Ok(tid) => tid,
            Err(e) => {
                let msg = format!("spawning login terminal failed: {e:#}");
                let _ = self
                    .jobs
                    .update(
                        &job.id,
                        JobUpdate {
                            status: Some(JobStatus::Failed),
                            error: Some(Some(msg.clone())),
                            ..Default::default()
                        },
                    )
                    .await;
                return Err(AgentError::Internal(msg));
            }
        };

        self.register_terminal(terminal_id.clone(), Some(agent), true, Some(job.id.clone()))
            .await;

        let running = match self
            .jobs
            .update(
                &job.id,
                JobUpdate {
                    status: Some(JobStatus::Running),
                    stage: Some(Some("Sign in".into())),
                    progress_pct: Some(Some(75)),
                    terminal_id: Some(Some(terminal_id.clone())),
                    ..Default::default()
                },
            )
            .await
        {
            Ok(j) => j,
            Err(e) => {
                rollback_spawned_terminal(Arc::clone(self), terminal_id).await;
                return Err(e.into());
            }
        };

        spawn_terminal_job_watcher(Arc::clone(self), running.id.clone(), terminal_id, cancel_rx);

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
            CodingAgentId::Codex => discover_codex_models(&bin, &env)
                .await
                .map_err(|e| AgentError::Internal(format!("codex model discovery failed: {e:#}")))?,
            // Claude Code exposes native `/model` & effort controls inside the CLI; never invent lists.
            CodingAgentId::Claude => Vec::new(),
            CodingAgentId::Agy => discover_agy_models(&bin, &env)
                .await
                .map_err(|e| AgentError::Internal(format!("agy model discovery failed: {e:#}")))?,
        };
        let mut g = self.cached_models.lock().await;
        g.insert(agent, discovered.clone());
        Ok(discovered)
    }

    /// Delegate a coding task to an installed external CLI inside an isolated `herdr-core` PTY
    /// tracked by a `code.delegate` job so the owner can watch live in `xterm.js`.
    /// Admits the job BEFORE spawning the PTY and passes `--` before positional prompts.
    pub async fn delegate_task(
        self: &Arc<Self>,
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

        let argv = build_delegation_argv(agent, &bin, prompt, req.model.as_deref(), req.effort.as_deref());

        let title = req
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("Delegate to {}", agent.display_name()));

        // Admit job FIRST so invalid title / 429 limit / persistence errors never spawn an orphaned PTY.
        let (job, cancel_rx) = self
            .jobs
            .create(CreateJobRequest {
                kind: JobKind::CodeDelegate,
                title,
                stage: Some("Starting terminal".into()),
                external_job_id: None,
                terminal_id: None,
                metadata: Some(json!({
                    "agent": agent.as_str(),
                    "model": req.model,
                    "effort": req.effort,
                })),
            })
            .await?;

        let labels = HashMap::from([
            ("alex_kind".into(), "code.delegate".into()),
            ("alex_agent".into(), agent.as_str().into()),
            ("alex_job_id".into(), job.id.clone()),
        ]);
        let terminal_id = match self
            .hc
            .spawn_terminal(&argv, &self.layout.repo_dir, &env, &labels, false)
            .await
        {
            Ok(tid) => tid,
            Err(e) => {
                let msg = format!("spawning delegation terminal failed: {e:#}");
                let _ = self
                    .jobs
                    .update(
                        &job.id,
                        JobUpdate {
                            status: Some(JobStatus::Failed),
                            error: Some(Some(msg.clone())),
                            ..Default::default()
                        },
                    )
                    .await;
                return Err(AgentError::Internal(msg));
            }
        };

        self.register_terminal(terminal_id.clone(), Some(agent), false, Some(job.id.clone()))
            .await;

        let running = match self
            .jobs
            .update(
                &job.id,
                JobUpdate {
                    status: Some(JobStatus::Running),
                    stage: Some(Some("Running".into())),
                    terminal_id: Some(Some(terminal_id.clone())),
                    ..Default::default()
                },
            )
            .await
        {
            Ok(j) => j,
            Err(e) => {
                rollback_spawned_terminal(Arc::clone(self), terminal_id).await;
                return Err(e.into());
            }
        };

        spawn_terminal_job_watcher(Arc::clone(self), running.id.clone(), terminal_id, cancel_rx);

        let ws_path = format!("/_alex/jobs/terminal/{}", running.id);
        Ok((running, ws_path))
    }
}

/// Build safe argv for a coding-agent delegation with `--` option terminator before `prompt`.
pub fn build_delegation_argv(
    agent: CodingAgentId,
    bin: &Path,
    prompt: &str,
    model: Option<&str>,
    effort: Option<&str>,
) -> Vec<String> {
    let mut argv = vec![bin.display().to_string()];
    match agent {
        CodingAgentId::Codex => {
            argv.push("exec".into());
            if let Some(m) = model {
                argv.push("-m".into());
                argv.push(m.trim().to_string());
            }
            if let Some(e) = effort {
                argv.push("-c".into());
                argv.push(format!("model_reasoning_effort=\"{}\"", e.trim()));
            }
            argv.push("--".into());
            argv.push(prompt.to_string());
        }
        CodingAgentId::Claude => {
            if let Some(m) = model {
                argv.push("--model".into());
                argv.push(m.trim().to_string());
            }
            if let Some(e) = effort {
                argv.push("--effort".into());
                argv.push(e.trim().to_string());
            }
            argv.push("--".into());
            argv.push(prompt.to_string());
        }
        CodingAgentId::Agy => {
            if let Some(m) = model {
                argv.push("--model".into());
                argv.push(m.trim().to_string());
            }
            if let Some(e) = effort {
                argv.push("--effort".into());
                argv.push(e.trim().to_string());
            }
            argv.push("--".into());
            argv.push(prompt.to_string());
        }
    }
    argv
}

async fn kill_child_process_group(child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id()
        && let Ok(pgid) = i32::try_from(pid)
        && pgid > 0
    {
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
}

fn bound_diagnostic(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect();
    cleaned.trim().to_string()
}

/// Confirm terminal exit AND removal (retrying kill/remove on cancellation) before releasing
/// `managed_terminals` ownership and invalidating any pending OAuth relays bound to this terminal.
/// Returns `true` iff the terminal is confirmed `Missing` or `Finished` + successfully removed.
async fn confirm_cancel_and_cleanup(mgr: &CodingAgentManager, terminal_id: &str) -> bool {
    mgr.oauth_relay.invalidate_for_login(terminal_id).await;
    for attempt in 0..5u32 {
        let _ = mgr.hc.kill_terminal(terminal_id).await;
        if let Ok(mut c) = mgr.hc.connect_framed().await {
            let st = c.terminal_status(terminal_id).await;
            c.close().await;
            match st {
                Ok(TerminalExitStatus::Missing) => {
                    mgr.unregister_terminal(terminal_id).await;
                    return true;
                }
                Ok(TerminalExitStatus::Finished { .. }) => {
                    if mgr.hc.remove_terminal(terminal_id).await.is_ok() {
                        mgr.unregister_terminal(terminal_id).await;
                        return true;
                    }
                }
                _ => {}
            }
        }
        if attempt < 4 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    false
}

/// Confirmed startup/cancellation/boot rollback: tries immediate cleanup first and, if exit or
/// removal cannot yet be confirmed, keeps retrying in the background with capped exponential
/// backoff until `TerminalExitStatus::Missing` or `Finished` + `remove_terminal` succeeds.
async fn rollback_spawned_terminal(mgr: Arc<CodingAgentManager>, terminal_id: String) {
    if !confirm_cancel_and_cleanup(&mgr, &terminal_id).await {
        tokio::spawn(async move {
            let mut backoff_ms: u64 = 500;
            loop {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                if confirm_cancel_and_cleanup(&mgr, &terminal_id).await {
                    break;
                }
                backoff_ms = backoff_ms.saturating_mul(2).min(10_000);
            }
        });
    }
}

/// Monitor a live `herdr-core` terminal independently of WebSocket inspector connections so both
/// user cancellations AND normal/error process exits reconcile cleanly into `JobStore`,
/// invalidate bound OAuth relays, and unregister `managed_terminals` only once exit is confirmed.
fn spawn_terminal_job_watcher(
    mgr: Arc<CodingAgentManager>,
    job_id: String,
    terminal_id: String,
    mut cancel_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut client = mgr.hc.connect_framed().await.ok();
        let mut consecutive_errors: u32 = 0;

        loop {
            if *cancel_rx.borrow_and_update() {
                if let Some(c) = client.take() {
                    c.close().await;
                }
                rollback_spawned_terminal(Arc::clone(&mgr), terminal_id).await;
                break;
            }

            let poll_delay = if consecutive_errors == 0 {
                Duration::from_millis(TERMINAL_POLL_INTERVAL_MS)
            } else {
                Duration::from_millis((TERMINAL_POLL_INTERVAL_MS * consecutive_errors.min(10) as u64).min(3000))
            };

            tokio::select! {
                changed = cancel_rx.changed() => {
                    if changed.is_ok() && *cancel_rx.borrow() {
                        if let Some(c) = client.take() {
                            c.close().await;
                        }
                        rollback_spawned_terminal(Arc::clone(&mgr), terminal_id).await;
                        break;
                    }
                }
                _ = tokio::time::sleep(poll_delay) => {
                    if client.is_none() {
                        client = mgr.hc.connect_framed().await.ok();
                    }
                    let status_res = match client.as_mut() {
                        Some(c) => c.terminal_status(&terminal_id).await,
                        None => Err(anyhow::anyhow!("failed to connect to herdr-core")),
                    };
                    match status_res {
                        Ok(TerminalExitStatus::Running) => {
                            consecutive_errors = 0;
                        }
                        Ok(TerminalExitStatus::Finished { exit_code }) => {
                            if let Some(c) = client.take() {
                                c.close().await;
                            }
                            mgr.oauth_relay.invalidate_for_login(&terminal_id).await;
                            mgr.unregister_terminal(&terminal_id).await;
                            let _ = mgr.hc.remove_terminal(&terminal_id).await;
                            let (status, stage, pct, err) = match exit_code {
                                Some(0) => (JobStatus::Succeeded, Some("Done".into()), Some(Some(100)), Some(None)),
                                Some(code) => (
                                    JobStatus::Failed,
                                    Some("Exited".into()),
                                    None,
                                    Some(Some(format!("terminal process exited with code {code}"))),
                                ),
                                None => (
                                    JobStatus::Failed,
                                    Some("Exited".into()),
                                    None,
                                    Some(Some("terminal process exited without exit code".into())),
                                ),
                            };
                            let _ = mgr
                                .jobs
                                .update(
                                    &job_id,
                                    JobUpdate {
                                        status: Some(status),
                                        stage: Some(stage),
                                        progress_pct: pct,
                                        error: err,
                                        ..Default::default()
                                    },
                                )
                                .await;
                            break;
                        }
                        Ok(TerminalExitStatus::Missing) => {
                            if let Some(c) = client.take() {
                                c.close().await;
                            }
                            mgr.oauth_relay.invalidate_for_login(&terminal_id).await;
                            mgr.unregister_terminal(&terminal_id).await;
                            let _ = mgr
                                .jobs
                                .update(
                                    &job_id,
                                    JobUpdate {
                                        status: Some(JobStatus::Failed),
                                        stage: Some(Some("Exited".into())),
                                        error: Some(Some("terminal exited or was removed".into())),
                                        ..Default::default()
                                    },
                                )
                                .await;
                            break;
                        }
                        Err(_) => {
                            // Drop stale framed connection and keep watching with bounded backoff;
                            // retain terminal ownership until exit is confirmed or runtime is gone.
                            if let Some(c) = client.take() {
                                c.close().await;
                            }
                            consecutive_errors = consecutive_errors.saturating_add(1);
                            if !mgr.hc.socket_path().exists() && consecutive_errors >= 10 {
                                mgr.oauth_relay.invalidate_for_login(&terminal_id).await;
                                mgr.unregister_terminal(&terminal_id).await;
                                let _ = mgr
                                    .jobs
                                    .update(
                                        &job_id,
                                        JobUpdate {
                                            status: Some(JobStatus::Failed),
                                            stage: Some(Some("Disconnected".into())),
                                            error: Some(Some("terminal runtime stopped unexpectedly".into())),
                                            ..Default::default()
                                        },
                                    )
                                    .await;
                                break;
                            }
                        }
                    }
                }
            }
        }
    });
}

async fn probe_cli_version(bin: &Path, isolated_env: Option<&HashMap<String, String>>) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(env) = isolated_env {
        cmd.envs(env);
    } else {
        cmd.env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
        );
    }
    let child = cmd.spawn().ok()?;
    let out = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output())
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
        .env_clear()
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
    let mut got_response = false;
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
            got_response = true;
            if let Some(err) = v.get("error") {
                let _ = child.start_kill();
                let msg = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("model/list returned error");
                bail!("codex app-server model/list error: {msg}");
            }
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
    if !got_response {
        bail!("codex app-server did not return model/list response before timeout");
    }
    Ok(models)
}

/// Probe `agy models` (plain-text TSV `<id>\t<label>` or JSON) for real Antigravity models.
async fn discover_agy_models(bin: &Path, env: &HashMap<String, String>) -> Result<Vec<DiscoveredModel>> {
    let child = Command::new(bin)
        .arg("models")
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("spawning agy models")?;
    let out = tokio::time::timeout(Duration::from_secs(12), child.wait_with_output())
        .await
        .context("agy models timed out")??;
    if !out.status.success() {
        let code = out.status.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into());
        bail!("agy models exited with status {code}");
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
                    validate_cli_ident("model", id).ok()?;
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

    // Plain-text format emitted by `agy models`:
    //   Fetching available models...
    //   <model-id>\t<Display Name>
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_id, _label)) = trimmed.split_once('\t') else {
            continue;
        };
        let id = raw_id.trim();
        if validate_cli_ident("model", id).is_ok() {
            out.push(DiscoveredModel {
                id: id.to_string(),
                efforts: Vec::new(),
            });
        }
    }
    out
}

pub fn validate_cli_ident(field: &str, raw: &str) -> Result<(), AgentError> {
    let t = raw.trim();
    if t.is_empty()
        || t.len() > 128
        || t.starts_with('-')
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
    async fn loopback_oauth_relay_enforces_host_port_path_state_forbidden_ports_and_single_use() {
        let relay = LoopbackOAuthRelay::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // Reject empty state and Alex's own daemon port.
        assert!(
            relay
                .register(
                    CodingAgentId::Agy,
                    "t-login-1".into(),
                    RegisterOAuthRelayRequest {
                        port,
                        path: "/oauth/callback".into(),
                        state: "   ".into(),
                        job_id: None,
                    },
                    &[],
                )
                .await
                .is_err()
        );
        assert!(
            relay
                .register(
                    CodingAgentId::Agy,
                    "t-login-1".into(),
                    RegisterOAuthRelayRequest {
                        port,
                        path: "/oauth/callback".into(),
                        state: "state-xyz-99".into(),
                        job_id: None,
                    },
                    &[port],
                )
                .await
                .is_err()
        );

        let (relay_id, _exp) = relay
            .register(
                CodingAgentId::Agy,
                "t-login-1".into(),
                RegisterOAuthRelayRequest {
                    port,
                    path: "/oauth/callback".into(),
                    state: "state-xyz-99".into(),
                    job_id: None,
                },
                &[7700],
            )
            .await
            .expect("register relay");

        // Reject external host (SSRF protection), wrong port, wrong path, wrong state, wrong agent.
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
                        redirect_url: format!(
                            "http://127.0.0.1:{}/oauth/callback?state=state-xyz-99",
                            port.saturating_add(1)
                        ),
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

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            req
        });

        let status = relay
            .complete(
                CodingAgentId::Agy,
                CompleteOAuthRelayRequest {
                    relay_id: relay_id.clone(),
                    redirect_url: format!("http://localhost:{port}/oauth/callback?code=abc123&state=state-xyz-99"),
                },
            )
            .await
            .expect("valid loopback relay");
        assert_eq!(status, 200);
        let req_line = srv.await.unwrap();
        assert!(req_line.starts_with("GET /oauth/callback?code=abc123&state=state-xyz-99 HTTP/1.1"));

        // Single-use: second attempt MUST fail closed!
        assert!(
            relay
                .complete(
                    CodingAgentId::Agy,
                    CompleteOAuthRelayRequest {
                        relay_id,
                        redirect_url: format!("http://127.0.0.1:{port}/oauth/callback?code=abc123&state=state-xyz-99"),
                    },
                )
                .await
                .is_err()
        );
    }

    #[test]
    fn cli_ident_and_delegation_argv_prevent_flag_injection() {
        assert!(validate_cli_ident("model", "gpt-6.2-astra").is_ok());
        assert!(validate_cli_ident("model", "-m").is_err());
        assert!(validate_cli_ident("model", "--dangerously-skip-permissions").is_err());
        assert!(validate_cli_ident("effort", "-x").is_err());

        let argv = build_delegation_argv(
            CodingAgentId::Claude,
            Path::new("/usr/bin/claude"),
            "--dangerously-skip-permissions",
            Some("claude-sonnet-5-5"),
            Some("high"),
        );
        assert_eq!(
            argv,
            vec![
                "/usr/bin/claude",
                "--model",
                "claude-sonnet-5-5",
                "--effort",
                "high",
                "--",
                "--dangerously-skip-permissions"
            ]
        );
    }

    #[test]
    fn parse_agy_models_handles_plain_text_tsv_and_json() {
        let tsv = "Fetching available models...\ngemini-4-neon-high\tGemini 4 Neon (High)\nclaude-opus-5-5-high\tClaude Opus 5.5 (High)\n";
        let parsed = parse_agy_models_output(tsv);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "gemini-4-neon-high");
        assert_eq!(parsed[1].id, "claude-opus-5-5-high");

        let json_raw = r#"{"models":[{"id":"gemini-4-hydrogen-high","efforts":["low","high"]}]}"#;
        let parsed_json = parse_agy_models_output(json_raw);
        assert_eq!(parsed_json.len(), 1);
        assert_eq!(parsed_json[0].id, "gemini-4-hydrogen-high");
        assert_eq!(parsed_json[0].efforts, vec!["low", "high"]);
    }

    #[tokio::test]
    async fn resolve_owned_terminal_refuses_unregistered_and_prevents_auth_mode_downgrade() {
        let tmp = std::env::temp_dir().join(format!("alex-auth-guard-{}", uuid::Uuid::new_v4()));
        let layout = AlexVolumeLayout::new(tmp.clone());
        layout.ensure_dirs().unwrap();
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let hc = Arc::new(HcRuntime::new(layout.clone()));
        let mgr = Arc::new(CodingAgentManager::new(layout, hc, Arc::clone(&jobs)));

        // Register a real auth_mode=true login terminal.
        mgr.register_terminal("t-login-1".into(), Some(CodingAgentId::Codex), true, None)
            .await;

        // Spoofed job pointing at `t-login-1` with `auth_mode: false` MUST STILL resolve auth_mode=true!
        let (spoofed_job, _) = jobs
            .create(CreateJobRequest {
                kind: JobKind::CodeDelegate,
                title: "spoof".into(),
                stage: None,
                external_job_id: None,
                terminal_id: Some("t-login-1".into()),
                metadata: Some(json!({ "auth_mode": false })),
            })
            .await
            .unwrap();
        let resolved = mgr
            .resolve_owned_terminal(&spoofed_job.id)
            .await
            .expect("registered terminal resolves");
        assert_eq!(resolved.terminal_id, "t-login-1");
        assert!(resolved.auth_mode, "auth_mode MUST come from managed_terminals, never job.metadata");

        // Job pointing at an unregistered terminal MUST NOT resolve at all!
        let (unreg_job, _) = jobs
            .create(CreateJobRequest {
                kind: JobKind::CodeDelegate,
                title: "unreg".into(),
                stage: None,
                external_job_id: None,
                terminal_id: Some("t-unregistered".into()),
                metadata: None,
            })
            .await
            .unwrap();
        assert!(mgr.resolve_owned_terminal(&unreg_job.id).await.is_none());
        assert!(mgr.resolve_owned_terminal("t-unregistered").await.is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn terminal_job_watcher_reconciles_exit_to_succeeded_and_unregisters() {
        let tmp = std::env::temp_dir().join(format!("alex-watch-exit-{}", uuid::Uuid::new_v4()));
        let layout = AlexVolumeLayout::new(tmp.clone());
        layout.ensure_dirs().unwrap();
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let hc = Arc::new(HcRuntime::new(layout.clone()));
        if hc.resolve_bin_no_download().await.is_none() {
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        }
        let mgr = Arc::new(CodingAgentManager::new(layout, Arc::clone(&hc), Arc::clone(&jobs)));

        let (job, cancel_rx) = jobs
            .create(CreateJobRequest {
                kind: JobKind::CodeDelegate,
                title: "quick exit".into(),
                stage: Some("Running".into()),
                external_job_id: None,
                terminal_id: None,
                metadata: None,
            })
            .await
            .unwrap();
        let tid = hc
            .spawn_terminal(
                &["/bin/sh".into(), "-c".into(), "echo DONE_OK && exit 0".into()],
                &tmp,
                &HashMap::new(),
                &HashMap::new(),
                false,
            )
            .await
            .unwrap();
        mgr.register_terminal(tid.clone(), None, false, Some(job.id.clone()))
            .await;
        jobs.update(
            &job.id,
            JobUpdate {
                status: Some(JobStatus::Running),
                terminal_id: Some(Some(tid.clone())),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        spawn_terminal_job_watcher(Arc::clone(&mgr), job.id.clone(), tid.clone(), cancel_rx);

        let mut reconciled = false;
        for _ in 0..30 {
            if let Some(j) = jobs.get(&job.id).await
                && j.status == JobStatus::Succeeded
            {
                reconciled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(reconciled, "watcher must transition exited terminal job to Succeeded");
        assert!(
            mgr.resolve_owned_terminal(&tid).await.is_none(),
            "finished terminal must be unregistered from managed_terminals"
        );

        let _ = hc.stop_server().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
