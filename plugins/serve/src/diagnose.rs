//! RFC 0008 §6: Autonomous Self-Diagnose Workflow (`JobKind::DiagnoseIncident`),
//! host-owned `/alex/runtime/diagnose_policy.json`, durable atomic incident ledger
//! (`/alex/runtime/incidents/ledger.json`), read-only `hc` worker sandbox with zero
//! inherited GitHub/host credentials, `claude`/`codex`/`agy` -> `alex-code` cascade,
//! strict Gate 1 -> Gate 2 -> Gate 3 publication ordering, and single-use payload-bound
//! Owner approval tokens.
//!
//! Zero bloat in `crates/`; zero new external Cargo dependencies.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

use alex_protocol::utc_ms;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, watch};

use crate::coding_agents::{CodingAgentId, CodingAgentManager};
use crate::flight_recorder::{CallerRole, IncidentSnapshot, SessionScope, SpanProvenance};
use crate::hc_bridge::TerminalExitStatus;
use crate::identity_repo::{
    AlexVolumeLayout, ensure_confined_dir, read_confined_regular_optional, write_confined_atomic,
};
use crate::jobs::{AlexJob, CreateJobRequest, JobError, JobKind, JobStatus, JobStore, JobUpdate};

pub const DIAGNOSE_POLICY_SCHEMA_V1: &str = "alex.diagnose_policy.v1";
pub const DIAGNOSE_REPORT_SCHEMA_V1: &str = "alex.diagnose_report.v1";
pub const INCIDENTS_LEDGER_SCHEMA_V1: &str = "alex.incidents_ledger.v1";
pub const DEFAULT_HARNESS_REPO: &str = "automagik-si/alex";
pub const MAX_DIAGNOSE_QUEUE: usize = 4;
pub const MAX_DIAGNOSE_REPORT_BYTES: usize = 64 * 1024;
pub const MAX_PROPOSED_DIFF_BYTES: usize = 16 * 1024;
const MAX_PENDING_APPROVALS: usize = 64;
const MAX_PUBLISHED_FINGERPRINTS: usize = 512;
pub const APPROVAL_TOKEN_TTL_MS: u64 = 15 * 60 * 1000;
pub const CIRCUIT_BREAKER_THRESHOLD: u32 = 3;
pub const CIRCUIT_BREAKER_COOLDOWN_MS: u64 = 30 * 60 * 1000;
pub const INCIDENT_LOCAL_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const INCIDENT_PURGE_INTERVAL_MS: u64 = 6 * 60 * 60 * 1000;
const MAX_JOB_METADATA_SERIALIZED_BYTES: usize = 7 * 1024;
const MAX_META_SUSPECTED_LOCATIONS: usize = 8;
const MAX_META_LOCATION_FIELD_BYTES: usize = 160;
const MAX_META_TITLE_BYTES: usize = 200;
pub const DIAGNOSE_LABEL: &str = "alex-self-diagnose";
const DIAGNOSE_GITHUB_TOKEN_ENV: &str = "ALEX_DIAGNOSE_GITHUB_TOKEN";

/// Typed error for `/_alex/diagnose*` and `/_alex/jobs/:id/approve` HTTP handlers.
#[derive(Debug, Clone)]
pub enum DiagnoseError {
    InvalidInput(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    Gone(String),
    TooManyRequests(String),
    Internal(String),
    /// GitHub create/comment was already confirmed, then durable `JobStore::update(Succeeded)`
    /// failed before committing in-memory metadata. Carries the confirmed issue details directly
    /// so Auto-mode recovery NEVER falls back to `publish_failed` / `local_only: true`!
    ConfirmedPublishPersistFailed {
        issue_number: u64,
        issue_url: String,
        detail: String,
    },
}

impl DiagnoseError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::Gone(_) => 410,
            Self::TooManyRequests(_) => 429,
            Self::Internal(_) | Self::ConfirmedPublishPersistFailed { .. } => 500,
        }
    }
}

impl From<JobError> for DiagnoseError {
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

impl fmt::Display for DiagnoseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m)
            | Self::Forbidden(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::Gone(m)
            | Self::TooManyRequests(m)
            | Self::Internal(m)
            | Self::ConfirmedPublishPersistFailed { detail: m, .. } => f.write_str(m),
        }
    }
}

impl std::error::Error for DiagnoseError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnoseMode {
    Off,
    Confirm,
    Auto,
}

impl DiagnoseMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Confirm => "confirm",
            Self::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiagnoseEngine {
    #[serde(rename = "claude")]
    Claude,
    #[serde(rename = "codex")]
    Codex,
    #[serde(rename = "agy")]
    Agy,
    #[serde(rename = "alex-code")]
    AlexCode,
}

impl DiagnoseEngine {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::AlexCode => "alex-code",
        }
    }

    pub const fn is_external_frontier(self) -> bool {
        matches!(self, Self::Claude | Self::Codex | Self::Agy)
    }

    pub const fn coding_agent_id(self) -> Option<CodingAgentId> {
        match self {
            Self::Claude => Some(CodingAgentId::Claude),
            Self::Codex => Some(CodingAgentId::Codex),
            Self::Agy => Some(CodingAgentId::Agy),
            Self::AlexCode => None,
        }
    }
}

/// Host-owned diagnostic policy persisted strictly outside `/alex/repo` at
/// `/alex/runtime/diagnose_policy.json` (`0600`) per RFC 0008 §6.2 & §9.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DiagnosePolicy {
    #[serde(default = "default_policy_schema")]
    pub schema: String,
    #[serde(default = "default_mode")]
    pub mode: DiagnoseMode,
    #[serde(default = "default_true")]
    pub proactive_fault_notice: bool,
    #[serde(default)]
    pub auto_trigger_workflow: bool,
    #[serde(default)]
    pub allow_external_provider_analysis: bool,
    #[serde(default)]
    pub browser_audio_telemetry_opt_in: bool,
    #[serde(default = "default_engine_preference")]
    pub engine_preference: Vec<DiagnoseEngine>,
    #[serde(default = "default_harness_repo")]
    pub pinned_harness_repo: String,
    #[serde(default)]
    pub pinned_agent_repo: Option<String>,
    #[serde(default)]
    pub include_proposed_diff_public: bool,
    #[serde(default = "default_true")]
    pub include_proposed_diff_private: bool,
    #[serde(default = "default_max_diagnose_runs_per_day")]
    pub max_diagnose_runs_per_day: u32,
    #[serde(default = "default_max_issues_per_day")]
    pub max_issues_per_day: u32,
    #[serde(default = "default_dedup_comment_cooldown_s")]
    pub dedup_comment_cooldown_s: u64,
    #[serde(default = "default_max_wall_s")]
    pub max_wall_s: u64,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
}

fn default_policy_schema() -> String {
    DIAGNOSE_POLICY_SCHEMA_V1.to_string()
}
fn default_mode() -> DiagnoseMode {
    DiagnoseMode::Confirm
}
fn default_true() -> bool {
    true
}
fn default_engine_preference() -> Vec<DiagnoseEngine> {
    vec![
        DiagnoseEngine::Claude,
        DiagnoseEngine::Codex,
        DiagnoseEngine::Agy,
        DiagnoseEngine::AlexCode,
    ]
}
fn default_harness_repo() -> String {
    DEFAULT_HARNESS_REPO.to_string()
}
fn default_max_diagnose_runs_per_day() -> u32 {
    6
}
fn default_max_issues_per_day() -> u32 {
    3
}
fn default_dedup_comment_cooldown_s() -> u64 {
    3600
}
fn default_max_wall_s() -> u64 {
    120
}
fn default_max_tokens() -> u32 {
    32_000
}

impl Default for DiagnosePolicy {
    fn default() -> Self {
        Self {
            schema: default_policy_schema(),
            mode: default_mode(),
            proactive_fault_notice: true,
            auto_trigger_workflow: false,
            allow_external_provider_analysis: false,
            browser_audio_telemetry_opt_in: false,
            engine_preference: default_engine_preference(),
            pinned_harness_repo: default_harness_repo(),
            pinned_agent_repo: None,
            include_proposed_diff_public: false,
            include_proposed_diff_private: true,
            max_diagnose_runs_per_day: default_max_diagnose_runs_per_day(),
            max_issues_per_day: default_max_issues_per_day(),
            dedup_comment_cooldown_s: default_dedup_comment_cooldown_s(),
            max_wall_s: default_max_wall_s(),
            max_tokens: default_max_tokens(),
        }
    }
}

impl DiagnosePolicy {
    /// Trim whitespace on repository slugs before validation & persistence so padded slugs
    /// can never bloat serialized metadata or mismatch canonical `owner/repo` keys.
    pub fn normalize(&mut self) {
        self.pinned_harness_repo = self.pinned_harness_repo.trim().to_string();
        if let Some(ref mut agent_repo) = self.pinned_agent_repo {
            *agent_repo = agent_repo.trim().to_string();
        }
    }

    pub fn validate(&self) -> Result<(), DiagnoseError> {
        if self.schema != DIAGNOSE_POLICY_SCHEMA_V1 {
            return Err(DiagnoseError::InvalidInput(format!(
                "invalid diagnose policy schema `{}` (expected `{DIAGNOSE_POLICY_SCHEMA_V1}`)",
                self.schema
            )));
        }
        if self.engine_preference.is_empty() || self.engine_preference.len() > 8 {
            return Err(DiagnoseError::InvalidInput(
                "engine_preference must contain 1..=8 entries".into(),
            ));
        }
        validate_github_repo_slug("pinned_harness_repo", &self.pinned_harness_repo)?;
        if let Some(ref agent_repo) = self.pinned_agent_repo {
            validate_github_repo_slug("pinned_agent_repo", agent_repo)?;
        }
        if self.max_diagnose_runs_per_day > 64 {
            return Err(DiagnoseError::InvalidInput(
                "max_diagnose_runs_per_day must be <= 64".into(),
            ));
        }
        if self.max_issues_per_day > 32 {
            return Err(DiagnoseError::InvalidInput(
                "max_issues_per_day must be <= 32".into(),
            ));
        }
        if !(60..=86_400).contains(&self.dedup_comment_cooldown_s) {
            return Err(DiagnoseError::InvalidInput(
                "dedup_comment_cooldown_s must be in 60..=86400".into(),
            ));
        }
        if !(15..=300).contains(&self.max_wall_s) {
            return Err(DiagnoseError::InvalidInput(
                "max_wall_s must be in 15..=300".into(),
            ));
        }
        if !(1024..=128_000).contains(&self.max_tokens) {
            return Err(DiagnoseError::InvalidInput(
                "max_tokens must be in 1024..=128000".into(),
            ));
        }
        Ok(())
    }
}

pub fn validate_github_repo_slug(field: &str, slug: &str) -> Result<(), DiagnoseError> {
    if slug.len() > 200 || slug != slug.trim() {
        return Err(DiagnoseError::InvalidInput(format!(
            "{field} must be a trimmed `owner/repo` slug without surrounding whitespace"
        )));
    }
    let Some((owner, repo)) = slug.split_once('/') else {
        return Err(DiagnoseError::InvalidInput(format!(
            "{field} must be formatted as `owner/repo`"
        )));
    };
    if owner.is_empty()
        || repo.is_empty()
        || repo.contains('/')
        || owner.len() > 64
        || repo.len() > 100
        || owner == "."
        || owner == ".."
        || repo == "."
        || repo == ".."
        || owner.contains("..")
        || repo.contains("..")
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DiagnoseError::InvalidInput(format!(
            "invalid GitHub repository slug for {field}"
        )));
    }
    Ok(())
}

/// Untrusted scope suggestion produced by a diagnostic worker (`alex.diagnose_report.v1`).
/// Host code maps this strictly against host-owned policy; worker output can NEVER specify a repo URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestedScope {
    Harness,
    AgentRepo,
    InfraOrNetwork,
    Ambiguous,
}

impl SuggestedScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Harness => "harness",
            Self::AgentRepo => "agent_repo",
            Self::InfraOrNetwork => "infra_or_network",
            Self::Ambiguous => "ambiguous",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SuspectedLocation {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub reason: String,
}

/// Untrusted structured report emitted by the read-only worker (`alex.diagnose_report.v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnoseReportV1 {
    pub schema: String,
    pub suggested_scope: SuggestedScope,
    pub confidence: f64,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub suspected_locations: Vec<SuspectedLocation>,
    #[serde(default)]
    pub repro_steps: Vec<String>,
    pub recommended_fix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_diff: Option<String>,
}

impl DiagnoseReportV1 {
    /// Parse untrusted worker output from EITHER a raw `alex.diagnose_report.v1` JSON file
    /// OR an `alex --output-json` headless wrapper whose `final_answer` / `final_text` /
    /// `output_text` contains the JSON object.
    pub fn parse_worker_output(raw_bytes: &[u8]) -> Result<Self, String> {
        if raw_bytes.len() > MAX_DIAGNOSE_REPORT_BYTES * 2 {
            return Err(format!(
                "diagnose worker output exceeds {} byte limit",
                MAX_DIAGNOSE_REPORT_BYTES * 2
            ));
        }
        if let Ok(direct) = Self::parse_untrusted(raw_bytes) {
            return Ok(direct);
        }
        if let Ok(wrapper) = serde_json::from_slice::<Value>(raw_bytes)
            && let Some(final_text) = wrapper
                .get("final_answer")
                .or_else(|| wrapper.get("final_text"))
                .or_else(|| wrapper.get("output_text"))
                .and_then(Value::as_str)
        {
            let candidate = extract_json_object_slice(final_text);
            return Self::parse_untrusted(candidate.as_bytes());
        }
        Self::parse_untrusted(raw_bytes)
    }

    pub fn parse_untrusted(raw_bytes: &[u8]) -> Result<Self, String> {
        if raw_bytes.len() > MAX_DIAGNOSE_REPORT_BYTES {
            return Err(format!(
                "diagnose report exceeds {MAX_DIAGNOSE_REPORT_BYTES} byte limit"
            ));
        }
        let mut parsed: Self = serde_json::from_slice(raw_bytes)
            .map_err(|e| format!("invalid alex.diagnose_report.v1 JSON: {e}"))?;
        if parsed.schema != DIAGNOSE_REPORT_SCHEMA_V1 {
            return Err(format!(
                "unexpected diagnose report schema `{}`",
                parsed.schema
            ));
        }
        if !parsed.confidence.is_finite() || !(0.0..=1.0).contains(&parsed.confidence) {
            return Err("diagnose report confidence must be finite in 0.0..=1.0".into());
        }
        parsed.title = clean_single_line(&parsed.title, 160);
        if parsed.title.is_empty() {
            return Err("diagnose report title must be non-empty".into());
        }
        parsed.summary = clean_multiline(&parsed.summary, 4096);
        if parsed.summary.is_empty() {
            return Err("diagnose report summary must be non-empty".into());
        }
        parsed.recommended_fix = clean_multiline(&parsed.recommended_fix, 4096);
        parsed.suspected_locations.truncate(12);
        for loc in &mut parsed.suspected_locations {
            loc.file = clean_single_line(&loc.file, 256);
            loc.reason = clean_single_line(&loc.reason, 320);
        }
        parsed.repro_steps.truncate(10);
        for step in &mut parsed.repro_steps {
            *step = clean_single_line(step, 320);
        }
        if let Some(ref diff) = parsed.proposed_diff {
            if diff.len() > MAX_PROPOSED_DIFF_BYTES {
                return Err(format!(
                    "diagnose report proposed_diff exceeds {MAX_PROPOSED_DIFF_BYTES} byte limit"
                ));
            }
        }
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetRepoClass {
    Harness,
    AgentRepo,
}

impl TargetRepoClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Harness => "harness",
            Self::AgentRepo => "agent_repo",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoVisibility {
    Public,
    Private,
    Unknown,
}

impl RepoVisibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExistingIssue {
    pub number: u64,
    pub html_url: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedIssueRef {
    pub number: u64,
    pub html_url: String,
    pub commented: bool,
}

/// Pluggable host-only GitHub API transport for Gate 2 visibility verification & Gate 3
/// idempotent dedup/publication. Never exposed to diagnostic worker subprocesses.
pub trait GitHubIssueTransport: Send + Sync {
    fn get_repo_visibility<'a>(
        &'a self,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<RepoVisibility, String>> + Send + 'a>>;

    fn find_open_issue_by_fingerprint<'a>(
        &'a self,
        repo: &'a str,
        fingerprint: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ExistingIssue>, String>> + Send + 'a>>;

    fn create_issue<'a>(
        &'a self,
        repo: &'a str,
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>>;

    fn comment_issue<'a>(
        &'a self,
        repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>>;
}

/// Production GitHub REST API v3 transport using dedicated host-only `ALEX_DIAGNOSE_GITHUB_TOKEN`.
pub struct LiveGitHubIssueTransport {
    api_base: String,
    token_override: Option<String>,
}

impl Default for LiveGitHubIssueTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveGitHubIssueTransport {
    pub fn new() -> Self {
        Self {
            api_base: std::env::var("ALEX_DIAGNOSE_GITHUB_API_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://api.github.com".to_string()),
            token_override: None,
        }
    }

    pub fn with_base_and_token(api_base: String, token: Option<String>) -> Self {
        Self {
            api_base,
            token_override: token,
        }
    }

    fn resolve_token(&self) -> Option<String> {
        if let Some(ref t) = self.token_override {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        std::env::var(DIAGNOSE_GITHUB_TOKEN_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn build_client() -> Result<reqwest::Client, String> {
        alex_agentd::alex_llm::install_pq_provider();
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .user_agent("alex-serve-self-diagnose/1")
            .build()
            .map_err(|e| format!("building github client failed: {e}"))
    }
}

impl GitHubIssueTransport for LiveGitHubIssueTransport {
    fn get_repo_visibility<'a>(
        &'a self,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<RepoVisibility, String>> + Send + 'a>> {
        Box::pin(async move {
            validate_github_repo_slug("repo", repo).map_err(|e| e.to_string())?;
            let client = Self::build_client()?;
            let url = format!("{}/repos/{repo}", self.api_base.trim_end_matches('/'));
            let mut req = client
                .get(&url)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(tok) = self.resolve_token() {
                req = req.bearer_auth(tok);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(_) => return Ok(RepoVisibility::Unknown),
            };
            if !resp.status().is_success() {
                return Ok(RepoVisibility::Unknown);
            }
            let Ok(v) = resp.json::<Value>().await else {
                return Ok(RepoVisibility::Unknown);
            };
            if let Some(is_priv) = v.get("private").and_then(Value::as_bool) {
                return Ok(if is_priv {
                    RepoVisibility::Private
                } else {
                    RepoVisibility::Public
                });
            }
            match v.get("visibility").and_then(Value::as_str) {
                Some("private") => Ok(RepoVisibility::Private),
                Some("public") => Ok(RepoVisibility::Public),
                _ => Ok(RepoVisibility::Unknown),
            }
        })
    }

    fn find_open_issue_by_fingerprint<'a>(
        &'a self,
        repo: &'a str,
        fingerprint: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ExistingIssue>, String>> + Send + 'a>> {
        Box::pin(async move {
            validate_github_repo_slug("repo", repo).map_err(|e| e.to_string())?;
            let client = Self::build_client()?;
            let marker = fingerprint_marker(fingerprint);
            const MAX_PAGES: u32 = 50;
            let mut reached_end = false;
            for page in 1..=MAX_PAGES {
                let url = format!(
                    "{}/repos/{repo}/issues?state=open&labels={DIAGNOSE_LABEL}&per_page=100&page={page}",
                    self.api_base.trim_end_matches('/')
                );
                let mut req = client
                    .get(&url)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28");
                if let Some(tok) = self.resolve_token() {
                    req = req.bearer_auth(tok);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| format!("github dedup lookup transport error: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!(
                        "github dedup lookup failed: HTTP {}",
                        resp.status().as_u16()
                    ));
                }
                let has_next_link = resp
                    .headers()
                    .get("link")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|h| h.contains("rel=\"next\""));
                let items: Vec<Value> = resp
                    .json()
                    .await
                    .map_err(|e| format!("parsing github issues list: {e}"))?;
                let count = items.len();
                for item in items {
                    if item.get("pull_request").is_some() {
                        continue;
                    }
                    let body = item.get("body").and_then(Value::as_str).unwrap_or("");
                    if body.contains(&marker) {
                        let number = item.get("number").and_then(Value::as_u64).unwrap_or(0);
                        let html_url = item
                            .get("html_url")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if number > 0 && !html_url.is_empty() {
                            return Ok(Some(ExistingIssue {
                                number,
                                html_url,
                                state: "open".into(),
                            }));
                        }
                    }
                }
                if !has_next_link && count < 100 {
                    reached_end = true;
                    break;
                }
            }
            if !reached_end {
                return Err(format!(
                    "github dedup lookup incomplete: exceeded {MAX_PAGES}-page cap with more open issues remaining"
                ));
            }
            Ok(None)
        })
    }

    fn create_issue<'a>(
        &'a self,
        repo: &'a str,
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
        Box::pin(async move {
            validate_github_repo_slug("repo", repo).map_err(|e| e.to_string())?;
            let Some(tok) = self.resolve_token() else {
                return Err(format!(
                    "missing host-only `{DIAGNOSE_GITHUB_TOKEN_ENV}` for issue publication"
                ));
            };
            let client = Self::build_client()?;
            let url = format!("{}/repos/{repo}/issues", self.api_base.trim_end_matches('/'));
            let resp = client
                .post(&url)
                .bearer_auth(tok)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .json(&json!({
                    "title": title,
                    "body": body,
                    "labels": labels,
                }))
                .send()
                .await
                .map_err(|e| format!("github create_issue transport error: {e}"))?;
            let status = resp.status();
            if !status.is_success() {
                return Err(format!("github create_issue failed: HTTP {}", status.as_u16()));
            }
            let v: Value = resp
                .json()
                .await
                .map_err(|e| format!("parsing github create_issue response: {e}"))?;
            let number = v
                .get("number")
                .and_then(Value::as_u64)
                .ok_or_else(|| "github create_issue response missing number".to_string())?;
            let html_url = v
                .get("html_url")
                .and_then(Value::as_str)
                .ok_or_else(|| "github create_issue response missing html_url".to_string())?
                .to_string();
            Ok(PublishedIssueRef {
                number,
                html_url,
                commented: false,
            })
        })
    }

    fn comment_issue<'a>(
        &'a self,
        repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
        Box::pin(async move {
            validate_github_repo_slug("repo", repo).map_err(|e| e.to_string())?;
            let Some(tok) = self.resolve_token() else {
                return Err(format!(
                    "missing host-only `{DIAGNOSE_GITHUB_TOKEN_ENV}` for issue comment"
                ));
            };
            let client = Self::build_client()?;
            let url = format!(
                "{}/repos/{repo}/issues/{issue_number}/comments",
                self.api_base.trim_end_matches('/')
            );
            let resp = client
                .post(&url)
                .bearer_auth(tok)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .json(&json!({ "body": body }))
                .send()
                .await
                .map_err(|e| format!("github comment_issue transport error: {e}"))?;
            let status = resp.status();
            if !status.is_success() {
                return Err(format!("github comment_issue failed: HTTP {}", status.as_u16()));
            }
            let v: Value = resp
                .json()
                .await
                .map_err(|e| format!("parsing github comment_issue response: {e}"))?;
            let html_url = v
                .get("html_url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Ok(PublishedIssueRef {
                number: issue_number,
                html_url,
                commented: true,
            })
        })
    }
}

/// Execution context passed to the read-only diagnostic worker runner.
#[derive(Debug, Clone)]
pub struct DiagnoseWorkerInvocation {
    pub job_id: String,
    pub incident: IncidentSnapshot,
    pub engine: DiagnoseEngine,
    pub scratch_dir: PathBuf,
    pub snapshot_path: PathBuf,
    pub report_out_path: PathBuf,
    pub max_wall_s: u64,
    pub max_tokens: u32,
}

#[derive(Debug, Clone)]
pub enum WorkerRunOutcome {
    Report {
        report: DiagnoseReportV1,
        terminal_id: Option<String>,
    },
    TimedOut {
        terminal_id: Option<String>,
    },
    Cancelled {
        terminal_id: Option<String>,
    },
    Failed {
        reason: String,
        terminal_id: Option<String>,
    },
}

/// Pluggable read-only diagnostic worker runner (production `hc` PTY runner + deterministic test runner).
pub trait DiagnoseWorkerRunner: Send + Sync {
    fn select_available_frontier_agents<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Vec<CodingAgentId>> + Send + 'a>>;

    fn run_worker<'a>(
        &'a self,
        invocation: DiagnoseWorkerInvocation,
        cancel_rx: watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = WorkerRunOutcome> + Send + 'a>>;
}

/// Production read-only `hc` PTY runner supporting `claude`, `codex`, `agy`, and native `alex-code`
/// under the identical read-only sandbox (zero inherited host/GH creds, server-enforced `observe_only: true`).
pub struct HcDiagnoseWorkerRunner {
    layout: AlexVolumeLayout,
    coding_agents: Arc<CodingAgentManager>,
    jobs: Arc<JobStore>,
    inspect_root: PathBuf,
}

impl HcDiagnoseWorkerRunner {
    pub fn new(
        layout: AlexVolumeLayout,
        coding_agents: Arc<CodingAgentManager>,
        jobs: Arc<JobStore>,
        inspect_root: PathBuf,
    ) -> Self {
        Self {
            layout,
            coding_agents,
            jobs,
            inspect_root,
        }
    }
}

/// Construct a strictly isolated environment for read-only diagnostic workers.
/// NEVER inherits host environment variables, `GH_TOKEN`, `GITHUB_TOKEN`,
/// `ALEX_DIAGNOSE_GITHUB_TOKEN`, `ALEX_DAEMON_TOKEN`, or host API keys.
pub fn build_sandboxed_diagnose_env(
    engine: DiagnoseEngine,
    auth_home: Option<&Path>,
    scratch_dir: &Path,
    snapshot_path: &Path,
    report_out_path: &Path,
    max_tokens: u32,
) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    env.insert("TERM".into(), "xterm-256color".into());
    env.insert("LANG".into(), "C.UTF-8".into());
    env.insert("LC_ALL".into(), "C.UTF-8".into());
    env.insert("TMPDIR".into(), scratch_dir.display().to_string());
    env.insert("ALEX_DIAGNOSE_READ_ONLY".into(), "1".into());
    env.insert("ALEX_DIAGNOSE_ENGINE".into(), engine.as_str().into());
    env.insert(
        "ALEX_DIAGNOSE_SNAPSHOT".into(),
        snapshot_path.display().to_string(),
    );
    env.insert(
        "ALEX_DIAGNOSE_REPORT_OUT".into(),
        report_out_path.display().to_string(),
    );
    env.insert("ALEX_DIAGNOSE_MAX_TOKENS".into(), max_tokens.to_string());
    // `alex` CLI reads `ALEX_MAX_TOKENS` directly (`crates/alex-harness/src/main.rs`).
    env.insert("ALEX_MAX_TOKENS".into(), max_tokens.to_string());
    if let Some(home) = auth_home {
        let h = home.display().to_string();
        env.insert("HOME".into(), h.clone());
        env.insert("XDG_CONFIG_HOME".into(), home.join(".config").display().to_string());
        env.insert("XDG_DATA_HOME".into(), home.join(".local/share").display().to_string());
        env.insert("XDG_CACHE_HOME".into(), home.join(".cache").display().to_string());
        match engine {
            DiagnoseEngine::Codex => {
                env.insert("CODEX_HOME".into(), home.join(".codex").display().to_string());
            }
            DiagnoseEngine::Claude => {
                env.insert(
                    "CLAUDE_CONFIG_DIR".into(),
                    home.join(".claude").display().to_string(),
                );
            }
            DiagnoseEngine::Agy | DiagnoseEngine::AlexCode => {}
        }
    } else {
        env.insert("HOME".into(), scratch_dir.display().to_string());
    }
    env
}

/// Build strictly read-only CLI arguments for a diagnostic worker engine.
/// For `DiagnoseEngine::AlexCode`, writes the prompt + embedded allowlisted snapshot to
/// `prompt_file_path` so `--no-tools --prompt-file ... --output-json ...` operates strictly
/// read-only without needing filesystem tools.
pub fn build_read_only_diagnose_argv(
    engine: DiagnoseEngine,
    bin: &Path,
    snapshot_path: &Path,
    report_out_path: &Path,
) -> Vec<String> {
    let prompt_file_path = report_out_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("prompt.txt");
    let snapshot_inline = std::fs::read_to_string(snapshot_path).unwrap_or_else(|_| "{}".into());
    let prompt = format!(
        "Analyze this allowlisted incident snapshot JSON strictly read-only.\n\
         Respond with ONLY a valid `alex.diagnose_report.v1` JSON object (and if file output is available, write it to `{}`) with keys: \
         schema, suggested_scope (harness|agent_repo|infra_or_network|ambiguous), confidence (0..1), \
         title, summary, suspected_locations, repro_steps, recommended_fix, optional proposed_diff (<=16KiB). \
         Do not run git write/push or network commands.\n\n\
         Snapshot file: `{}`\n\
         Snapshot JSON:\n{}\n",
        report_out_path.display(),
        snapshot_path.display(),
        snapshot_inline
    );
    let _ = std::fs::write(&prompt_file_path, &prompt);
    let bin_str = bin.display().to_string();
    match engine {
        DiagnoseEngine::Claude => vec![
            bin_str,
            "--print".into(),
            "--permission-mode".into(),
            "plan".into(),
            "--allowedTools".into(),
            "Read,Grep,Glob".into(),
            "--".into(),
            prompt,
        ],
        DiagnoseEngine::Codex => vec![
            bin_str,
            "exec".into(),
            "--sandbox".into(),
            "read-only".into(),
            "--output-last-message".into(),
            report_out_path.display().to_string(),
            "--".into(),
            prompt,
        ],
        DiagnoseEngine::Agy => vec![
            bin_str,
            "--read-only".into(),
            "--".into(),
            prompt,
        ],
        DiagnoseEngine::AlexCode => vec![
            bin_str,
            "--no-tools".into(),
            "--prompt-file".into(),
            prompt_file_path.display().to_string(),
            "--output-json".into(),
            report_out_path.display().to_string(),
        ],
    }
}

fn resolve_alex_code_binary(layout: &AlexVolumeLayout) -> Option<PathBuf> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    for name in ["alex-code", "alex"] {
        let local = layout.tools_dir.join(name);
        if local.is_file() {
            return Some(local);
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let c = dir.join(name);
                if c.is_file() {
                    return Some(c);
                }
            }
        }
        if let Some(ref dir) = exe_dir {
            let sibling = dir.join(name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    None
}

/// Read a worker report file safely with `O_NOFOLLOW`, regular-file verification, and a strict
/// upper byte cap (`max_bytes`) so a malicious symlink or huge output cannot OOM the host.
fn read_bounded_no_follow(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "worker report path is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("worker report exceeds {max_bytes} byte cap"),
        ));
    }
    Ok(buf)
}

/// Strip ANSI CSI/OSC escape sequences from PTY stdout output before parsing worker JSON.
fn strip_ansi_escapes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == 0x1b {
            i += 1;
            if i >= raw.len() {
                break;
            }
            match raw[i] {
                b'[' => {
                    // CSI: ESC [ ... final byte 0x40..=0x7E
                    i += 1;
                    while i < raw.len() && !(0x40..=0x7e).contains(&raw[i]) {
                        i += 1;
                    }
                    if i < raw.len() {
                        i += 1;
                    }
                }
                b']' => {
                    // OSC: ESC ] ... BEL (0x07) or ST (ESC \)
                    i += 1;
                    while i < raw.len() {
                        if raw[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if raw[i] == 0x1b && i + 1 < raw.len() && raw[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    i += 1;
                }
            }
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

impl DiagnoseWorkerRunner for HcDiagnoseWorkerRunner {
    fn select_available_frontier_agents<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Vec<CodingAgentId>> + Send + 'a>> {
        Box::pin(async move {
            let mut out = Vec::new();
            for status in self.coding_agents.list_agents().await {
                if status.installed && status.signed_in {
                    out.push(status.id);
                }
            }
            out
        })
    }

    fn run_worker<'a>(
        &'a self,
        invocation: DiagnoseWorkerInvocation,
        mut cancel_rx: watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = WorkerRunOutcome> + Send + 'a>> {
        Box::pin(async move {
            let (bin_path, auth_home, agent_opt) = match invocation.engine.coding_agent_id() {
                Some(agent) => {
                    let Some(bin) = self.coding_agents.resolve_agent_binary(agent) else {
                        return WorkerRunOutcome::Failed {
                            reason: format!("selected engine `{}` binary not found", agent.as_str()),
                            terminal_id: None,
                        };
                    };
                    let home = self.layout.auth_dir.join(agent.as_str());
                    (bin, Some(home), Some(agent))
                }
                None => {
                    let Some(bin) = resolve_alex_code_binary(&self.layout) else {
                        return WorkerRunOutcome::Failed {
                            reason: "fallback engine `alex-code` binary not found in /alex/runtime/tools or PATH".into(),
                            terminal_id: None,
                        };
                    };
                    (bin, None, None)
                }
            };

            let env = build_sandboxed_diagnose_env(
                invocation.engine,
                auth_home.as_deref(),
                &invocation.scratch_dir,
                &invocation.snapshot_path,
                &invocation.report_out_path,
                invocation.max_tokens,
            );
            let argv = build_read_only_diagnose_argv(
                invocation.engine,
                &bin_path,
                &invocation.snapshot_path,
                &invocation.report_out_path,
            );
            let labels = HashMap::from([
                ("alex_kind".into(), "diagnose.incident".into()),
                ("alex_engine".into(), invocation.engine.as_str().into()),
                ("alex_observe_only".into(), "true".into()),
                ("alex_job_id".into(), invocation.job_id.clone()),
            ]);

            let terminal_id = match self
                .coding_agents
                .hc()
                .spawn_terminal(&argv, &self.inspect_root, &env, &labels, false)
                .await
            {
                Ok(tid) => tid,
                Err(e) => {
                    return WorkerRunOutcome::Failed {
                        reason: format!("spawning read-only diagnose terminal failed: {e:#}"),
                        terminal_id: None,
                    };
                }
            };

            // Server-enforced `observe_only: true`: clients can watch live in xterm.js,
            // NEVER take_over or inject keystrokes.
            self.coding_agents
                .register_terminal_with_policy(
                    terminal_id.clone(),
                    agent_opt,
                    false,
                    true,
                    Some(invocation.job_id.clone()),
                )
                .await;

            let _ = self
                .jobs
                .update(
                    &invocation.job_id,
                    JobUpdate {
                        status: Some(JobStatus::Running),
                        stage: Some(Some(format!("Analyzing ({})", invocation.engine.as_str()))),
                        terminal_id: Some(Some(terminal_id.clone())),
                        ..Default::default()
                    },
                )
                .await;

            let deadline = tokio::time::Instant::now() + Duration::from_secs(invocation.max_wall_s);
            let outcome = loop {
                if *cancel_rx.borrow_and_update() {
                    let _ = self.coding_agents.hc().kill_terminal(&terminal_id).await;
                    let _ = self.coding_agents.hc().remove_terminal(&terminal_id).await;
                    self.coding_agents.unregister_terminal(&terminal_id).await;
                    break WorkerRunOutcome::Cancelled {
                        terminal_id: Some(terminal_id),
                    };
                }
                if tokio::time::Instant::now() >= deadline {
                    let _ = self.coding_agents.hc().kill_terminal(&terminal_id).await;
                    let _ = self.coding_agents.hc().remove_terminal(&terminal_id).await;
                    self.coding_agents.unregister_terminal(&terminal_id).await;
                    break WorkerRunOutcome::TimedOut {
                        terminal_id: Some(terminal_id),
                    };
                }
                if let Ok(mut client) = self.coding_agents.hc().connect_framed().await {
                    let st = client.terminal_status(&terminal_id).await;
                    match st {
                        Ok(TerminalExitStatus::Finished { exit_code }) => {
                            let max_read = MAX_DIAGNOSE_REPORT_BYTES * 2;
                            // Capture bounded report bytes BEFORE removing the terminal so
                            // read-only workers (`claude`/`agy`) that emit JSON to stdout/PTY
                            // without writing `report.json` can fall back cleanly.
                            let file_res = if exit_code == Some(0) {
                                Some(read_bounded_no_follow(&invocation.report_out_path, max_read))
                            } else {
                                None
                            };
                            let pty_fallback = match &file_res {
                                Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                                    client
                                        .read_terminal_output_bounded(&terminal_id, max_read)
                                        .await
                                        .ok()
                                        .map(|raw| strip_ansi_escapes(&raw))
                                }
                                _ => None,
                            };
                            client.close().await;
                            let _ = self.coding_agents.hc().remove_terminal(&terminal_id).await;
                            self.coding_agents.unregister_terminal(&terminal_id).await;
                            if exit_code != Some(0) {
                                break WorkerRunOutcome::Failed {
                                    reason: format!(
                                        "diagnose worker `{}` exited with status {:?}",
                                        invocation.engine.as_str(),
                                        exit_code
                                    ),
                                    terminal_id: Some(terminal_id),
                                };
                            }
                            let bytes_res = match file_res.unwrap() {
                                Ok(bytes) => Ok(bytes),
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    if let Some(pty_bytes) = pty_fallback
                                        && !pty_bytes.is_empty()
                                    {
                                        Ok(pty_bytes)
                                    } else {
                                        Err(format!("reading worker report.json failed: {e}"))
                                    }
                                }
                                Err(e) => Err(format!("reading worker report.json failed: {e}")),
                            };
                            match bytes_res {
                                Ok(bytes) => match DiagnoseReportV1::parse_worker_output(&bytes) {
                                    Ok(report) => {
                                        break WorkerRunOutcome::Report {
                                            report,
                                            terminal_id: Some(terminal_id),
                                        };
                                    }
                                    Err(err) => {
                                        break WorkerRunOutcome::Failed {
                                            reason: err,
                                            terminal_id: Some(terminal_id),
                                        };
                                    }
                                },
                                Err(reason) => {
                                    break WorkerRunOutcome::Failed {
                                        reason,
                                        terminal_id: Some(terminal_id),
                                    };
                                }
                            }
                        }
                        Ok(TerminalExitStatus::Missing) => {
                            client.close().await;
                            self.coding_agents.unregister_terminal(&terminal_id).await;
                            break WorkerRunOutcome::Failed {
                                reason: "diagnose terminal disappeared before writing report".into(),
                                terminal_id: Some(terminal_id),
                            };
                        }
                        Ok(TerminalExitStatus::Running) | Err(_) => {
                            client.close().await;
                        }
                    }
                }
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let step = remaining.min(Duration::from_millis(250));
                tokio::select! {
                    _ = tokio::time::sleep(step) => {}
                    _ = cancel_rx.changed() => {}
                }
            };
            outcome
        })
    }
}

/// Select the diagnostic engine strictly honoring `allow_external_provider_analysis` (RFC 0008 §6.1).
pub fn select_diagnose_engine(
    policy: &DiagnosePolicy,
    available_frontier: &[CodingAgentId],
) -> DiagnoseEngine {
    for &candidate in &policy.engine_preference {
        match candidate.coding_agent_id() {
            Some(agent) => {
                if policy.allow_external_provider_analysis && available_frontier.contains(&agent) {
                    return candidate;
                }
            }
            None => return DiagnoseEngine::AlexCode,
        }
    }
    DiagnoseEngine::AlexCode
}

/// Resolve the target GitHub repo strictly from host-owned policy (never from untrusted worker strings).
pub fn resolve_target_repo(
    policy: &DiagnosePolicy,
    scope: SuggestedScope,
) -> Option<(String, TargetRepoClass)> {
    match scope {
        SuggestedScope::Harness => Some((policy.pinned_harness_repo.clone(), TargetRepoClass::Harness)),
        SuggestedScope::AgentRepo => policy
            .pinned_agent_repo
            .as_ref()
            .map(|r| (r.clone(), TargetRepoClass::AgentRepo)),
        SuggestedScope::Ambiguous | SuggestedScope::InfraOrNetwork => policy
            .pinned_agent_repo
            .as_ref()
            .map(|r| (r.clone(), TargetRepoClass::AgentRepo)),
    }
}

pub fn fingerprint_marker(fingerprint: &str) -> String {
    format!("<!-- alex-fingerprint: {fingerprint} -->")
}

/// Render an allowlisted GitHub issue (title, body, included_diff) strictly from host-computed
/// incident fields and validated untrusted report fields (RFC 0008 §6.2).
pub fn render_allowlisted_issue(
    incident: &IncidentSnapshot,
    report: &DiagnoseReportV1,
    visibility: RepoVisibility,
    policy: &DiagnosePolicy,
) -> (String, String, bool) {
    render_allowlisted_issue_with_footer(incident, report, visibility, policy, true)
}

fn render_allowlisted_issue_with_footer(
    incident: &IncidentSnapshot,
    report: &DiagnoseReportV1,
    visibility: RepoVisibility,
    policy: &DiagnosePolicy,
    sanitized_for_publication: bool,
) -> (String, String, bool) {
    let include_diff = report.proposed_diff.is_some()
        && match visibility {
            RepoVisibility::Private => policy.include_proposed_diff_private,
            RepoVisibility::Public => policy.include_proposed_diff_public,
            RepoVisibility::Unknown => false,
        };
    let title = format!("[self-diagnose] {}", report.title);
    let mut body = String::new();
    body.push_str(&fingerprint_marker(&incident.fault_fingerprint));
    body.push_str("\n\n");
    body.push_str("## Incident Summary\n");
    body.push_str(&format!("- **Incident ID:** `{}`\n", incident.incident_id));
    body.push_str(&format!("- **Subsystem:** `{}`\n", incident.subsystem));
    body.push_str(&format!("- **Primary Code:** `{}`\n", incident.primary_code));
    if let Some(st) = incident.http_status {
        body.push_str(&format!("- **HTTP Status:** `{st}`\n"));
    }
    if let Some(ref route) = incident.model_route {
        body.push_str(&format!("- **Model Route:** `{route}`\n"));
    }
    body.push_str(&format!(
        "- **Metrics:** `{}`\n",
        incident.metrics_summary
    ));
    body.push_str(&format!(
        "- **Suggested Scope:** `{}` (confidence {:.2})\n\n",
        report.suggested_scope.as_str(),
        report.confidence
    ));

    body.push_str("## Diagnosis\n");
    body.push_str(&report.summary);
    body.push_str("\n\n");

    if !report.suspected_locations.is_empty() {
        body.push_str("## Suspected Locations\n");
        for loc in &report.suspected_locations {
            match loc.line {
                Some(line) => body.push_str(&format!("- `{}:{line}` — {}\n", loc.file, loc.reason)),
                None => body.push_str(&format!("- `{}` — {}\n", loc.file, loc.reason)),
            }
        }
        body.push('\n');
    }

    if !report.repro_steps.is_empty() {
        body.push_str("## Reproduction\n");
        for (idx, step) in report.repro_steps.iter().enumerate() {
            body.push_str(&format!("{}. {}\n", idx + 1, step));
        }
        body.push('\n');
    }

    if !report.recommended_fix.is_empty() {
        body.push_str("## Recommended Fix\n");
        body.push_str(&report.recommended_fix);
        body.push_str("\n\n");
    }

    if include_diff
        && let Some(ref diff) = report.proposed_diff
        && !diff.trim().is_empty()
    {
        body.push_str("## Proposed Diff\n```diff\n");
        body.push_str(diff.trim_end());
        body.push_str("\n```\n\n");
    }

    if sanitized_for_publication {
        body.push_str("---\n_Generated by Alex Proprioception (RFC 0008). Automated sanitization passed prior to publication._\n");
    } else {
        body.push_str("---\n_Generated by Alex Proprioception (RFC 0008). Local diagnostic report (saved before external sanitization gate)._\n");
    }
    (title, body, include_diff)
}

/// Automated sanitization blocklist scan over the final rendered issue title + body (RFC 0008 §6.2).
/// Returns `Ok(())` only if ZERO secret, PII, IP, local-path, or private-identifier hits occur.
pub fn scan_sanitized_issue_payload(title: &str, body: &str) -> Result<(), Vec<String>> {
    let combined = format!("{title}\n{body}");
    let lower = combined.to_ascii_lowercase();
    let mut hits: Vec<String> = Vec::new();

    // 1. Secret prefixes, JWTs, URL credentials, & PEM blocks (token-boundary aware)
    let secret_prefixes = [
        ("github_token", "ghp_", 8usize),
        ("github_oauth", "gho_", 8),
        ("github_pat", "github_pat_", 8),
        ("github_user_token", "ghu_", 8),
        ("github_server_token", "ghs_", 8),
        ("openai_or_provider_key", "sk-", 12),
        ("slack_token", "xoxb-", 8),
        ("slack_token", "xoxp-", 8),
        ("aws_access_key", "akia", 12),
        ("google_api_key", "aiza", 16),
    ];
    for (tag, pat, min_tail) in secret_prefixes {
        if contains_prefixed_secret(&combined, pat, min_tail) {
            hits.push(tag.to_string());
        }
    }
    if contains_jwt_like(&combined) {
        hits.push("jwt_token".to_string());
    }
    if contains_url_credentials(&combined) {
        hits.push("url_credentials".to_string());
    }
    if lower.contains("-----begin ") && lower.contains("private key-----") {
        hits.push("pem_private_key".to_string());
    }
    if contains_auth_header_bearer(&combined) {
        hits.push("bearer_token".to_string());
    }
    if contains_auth_header_basic(&combined) {
        hits.push("basic_auth".to_string());
    }
    for pat in [
        "api_key=",
        "password=",
        "client_secret=",
        "access_token=",
        "token=",
        "secret=",
        "authorization:",
        "x-api-key:",
        "cookie:",
    ] {
        if lower.contains(pat) {
            hits.push("inline_secret_kv".to_string());
            break;
        }
    }

    // 2. Local filesystem absolute paths & file URIs
    let local_paths = [
        "/home/",
        "/users/",
        "/var/lib/",
        "/var/tmp/",
        "/private/var/",
        "/etc/",
        "/root/",
        "/alex/runtime/",
        "file:///",
        "c:\\users\\",
        "c:\\windows\\",
    ];
    for pat in local_paths {
        if lower.contains(pat) {
            hits.push("local_filesystem_path".to_string());
            break;
        }
    }

    // 3. Private/internal hostnames
    let private_hosts = [".internal", ".local", ".corp", ".lan", "localhost:"];
    for pat in private_hosts {
        if lower.contains(pat) {
            hits.push("private_hostname".to_string());
            break;
        }
    }

    // 4. Email addresses (PII)
    if contains_email_like(&combined) {
        hits.push("pii_email".to_string());
    }

    // 5. IPv4 addresses (excluding version prefixes like `v1.2.3.4`) & general IPv6 literals
    if contains_ipv4_literal(&combined) || contains_ipv6_literal(&combined) {
        hits.push("ip_address".to_string());
    }

    // 6. Tax/ID patterns (SSN `NNN-NN-NNNN` or CPF `NNN.NNN.NNN-NN`)
    if contains_national_id_pattern(&combined) {
        hits.push("pii_national_id".to_string());
    }

    hits.sort();
    hits.dedup();
    if hits.is_empty() {
        Ok(())
    } else {
        Err(hits)
    }
}

fn contains_prefixed_secret(text: &str, prefix_lower: &str, min_tail: usize) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(prefix_lower) {
        let pos = start + rel;
        let boundary_ok = pos == 0
            || !bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_';
        let after = &text[pos + prefix_lower.len()..];
        let tail_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            .count();
        if boundary_ok && tail_len >= min_tail {
            return true;
        }
        start = pos + prefix_lower.len();
    }
    false
}

fn contains_auth_header_bearer(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut start = 0usize;
    while let Some(pos) = lower[start..].find("bearer ") {
        let after = &text[start + pos + 7..];
        let tok: String = after
            .chars()
            .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '`' | ')'))
            .collect();
        if tok.len() >= 12 && tok.bytes().all(|b| b.is_ascii_graphic()) {
            return true;
        }
        start += pos + 7;
    }
    false
}

fn contains_auth_header_basic(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut start = 0usize;
    while let Some(pos) = lower[start..].find("basic ") {
        let after = &text[start + pos + 6..];
        let tok: String = after
            .chars()
            .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '`' | ')'))
            .collect();
        if tok.len() >= 12
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
        {
            return true;
        }
        start += pos + 6;
    }
    false
}

fn contains_email_like(text: &str) -> bool {
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '(' | ')' | ',' | ';')) {
        if let Some((local, domain)) = token.split_once('@')
            && !local.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
            && domain.contains('.')
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            && domain
                .rsplit('.')
                .next()
                .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        {
            return true;
        }
    }
    false
}

fn contains_jwt_like(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = text[start..].find("eyJ") {
        let pos = start + rel;
        let boundary_ok =
            pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_';
        if boundary_ok {
            let tok: &str = &text[pos..]
                .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.' | '='))
                .next()
                .unwrap_or("");
            let parts: Vec<&str> = tok.split('.').collect();
            if parts.len() == 3
                && parts[0].starts_with("eyJ")
                && parts[0].len() >= 6
                && parts[1].len() >= 6
                && parts[2].len() >= 6
            {
                return true;
            }
        }
        start = pos + 3;
    }
    false
}

fn contains_url_credentials(text: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = text[start..].find("://") {
        let scheme_end = start + rel;
        let has_scheme = scheme_end > 0
            && text.as_bytes()[scheme_end - 1].is_ascii_alphanumeric();
        let after = &text[scheme_end + 3..];
        let authority = after
            .split(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '`' | ')' | '>'))
            .next()
            .unwrap_or("");
        if has_scheme
            && let Some((userinfo, host)) = authority.split_once('@')
            && !host.is_empty()
            && let Some((user, pass)) = userinfo.split_once(':')
            && !user.is_empty()
            && !pass.is_empty()
        {
            return true;
        }
        start = scheme_end + 3;
    }
    false
}

fn is_valid_ipv6_candidate(raw: &str) -> bool {
    let trimmed = raw
        .trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | '"' | '\'' | '`' | ',' | ';' | '<' | '>'));
    // Strip optional RFC 6874 zone ID (`fe80::1%eth0`)
    let no_zone = trimmed.split('%').next().unwrap_or(trimmed);
    // Reject bare `::` separator (require at least one hex digit) and require >= 2 colons
    if no_zone.matches(':').count() < 2 || !no_zone.bytes().any(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    no_zone.parse::<std::net::Ipv6Addr>().is_ok()
}

fn contains_ipv6_literal(text: &str) -> bool {
    // 1. Check bracketed literals like `http://[2001:db8::1]:8080/path`
    let mut scan = text;
    while let Some(open) = scan.find('[') {
        let rest = &scan[open + 1..];
        if let Some(close) = rest.find(']') {
            if is_valid_ipv6_candidate(&rest[..close]) {
                return true;
            }
            scan = &rest[close + 1..];
        } else {
            break;
        }
    }
    // 2. Check standalone whitespace/punctuation-delimited tokens
    for tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | '"' | '\'' | '`' | ',' | ';' | '<' | '>' | '[' | ']')
    }) {
        if is_valid_ipv6_candidate(tok) {
            return true;
        }
    }
    false
}

fn contains_ipv4_literal(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            if start > 0 && (bytes[start - 1].is_ascii_alphabetic() || bytes[start - 1] == b'.') {
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                continue;
            }
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let cand = &text[start..i];
            let parts: Vec<&str> = cand.split('.').collect();
            if parts.len() == 4
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
                && (i == bytes.len() || !bytes[i].is_ascii_alphanumeric())
            {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn contains_national_id_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    // SSN: NNN-NN-NNNN
    if bytes.len() >= 11 {
        for i in 0..=bytes.len() - 11 {
            let s = &bytes[i..i + 11];
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            let next_ok = i + 11 == bytes.len() || !bytes[i + 11].is_ascii_digit();
            if prev_ok
                && next_ok
                && s[0..3].iter().all(u8::is_ascii_digit)
                && s[3] == b'-'
                && s[4..6].iter().all(u8::is_ascii_digit)
                && s[6] == b'-'
                && s[7..11].iter().all(u8::is_ascii_digit)
            {
                return true;
            }
        }
    }
    // CPF: NNN.NNN.NNN-NN
    if bytes.len() >= 14 {
        for i in 0..=bytes.len() - 14 {
            let s = &bytes[i..i + 14];
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            let next_ok = i + 14 == bytes.len() || !bytes[i + 14].is_ascii_digit();
            if prev_ok
                && next_ok
                && s[0..3].iter().all(u8::is_ascii_digit)
                && s[3] == b'.'
                && s[4..7].iter().all(u8::is_ascii_digit)
                && s[7] == b'.'
                && s[8..11].iter().all(u8::is_ascii_digit)
                && s[11] == b'-'
                && s[12..14].iter().all(u8::is_ascii_digit)
            {
                return true;
            }
        }
    }
    false
}

/// Compute payload-binding SHA-256 hash for RFC 0008 §6.2 Gate 1 single-use approval tokens:
/// `sha256(target_repo || "\0" || operation || "\0" || issue_number || "\0" || sanitized_payload || "\0" || expires_at_ms)`
pub fn compute_approval_payload_hash(
    target_repo: &str,
    operation: &str,
    issue_number: Option<u64>,
    sanitized_payload: &str,
    expires_at_ms: u64,
) -> String {
    let mut h = Sha256::new();
    h.update(target_repo.as_bytes());
    h.update(b"\0");
    h.update(operation.as_bytes());
    h.update(b"\0");
    if let Some(n) = issue_number {
        h.update(n.to_string().as_bytes());
    }
    h.update(b"\0");
    h.update(sanitized_payload.as_bytes());
    h.update(b"\0");
    h.update(expires_at_ms.to_string().as_bytes());
    format!("{:x}", h.finalize())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveDiagnoseSlot {
    job_id: String,
    incident_id: String,
    principal_id: String,
    session_id: String,
    started_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedIssueRecord {
    pub repo: String,
    pub issue_number: u64,
    pub issue_url: String,
    pub last_comment_ms: u64,
    pub occurrences: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingApprovalRecord {
    job_id: String,
    incident_id: String,
    fault_fingerprint: String,
    owner_principal_id: String,
    token_sha256: String,
    payload_sha256: String,
    target_repo: String,
    target_repo_class: TargetRepoClass,
    operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issue_number: Option<u64>,
    sanitized_title: String,
    sanitized_body: String,
    has_proposed_diff: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_report_rel: Option<String>,
    report: DiagnoseReportV1,
    incident: IncidentSnapshot,
    expires_at_ms: u64,
    consumed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IncidentsLedger {
    schema: String,
    diagnose_day_utc: String,
    diagnose_runs_today: u32,
    issues_day_utc: String,
    issues_opened_today: u32,
    consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    circuit_open_until_ms: Option<u64>,
    #[serde(default)]
    active_by_fingerprint: HashMap<String, ActiveDiagnoseSlot>,
    #[serde(default)]
    published_by_fingerprint: HashMap<String, PublishedIssueRecord>,
    #[serde(default)]
    pending_approvals: HashMap<String, PendingApprovalRecord>,
}

impl Default for IncidentsLedger {
    fn default() -> Self {
        let today = utc_day_string(utc_ms());
        Self {
            schema: INCIDENTS_LEDGER_SCHEMA_V1.to_string(),
            diagnose_day_utc: today.clone(),
            diagnose_runs_today: 0,
            issues_day_utc: today,
            issues_opened_today: 0,
            consecutive_failures: 0,
            circuit_open_until_ms: None,
            active_by_fingerprint: HashMap::new(),
            published_by_fingerprint: HashMap::new(),
            pending_approvals: HashMap::new(),
        }
    }
}

impl IncidentsLedger {
    /// Advance UTC day buckets monotonically forward ONLY (YYYY-MM-DD lexicographic order).
    /// A stale timestamp from an earlier UTC day can NEVER roll counters backwards!
    fn roll_day_buckets(&mut self, now_ms: u64) {
        let today = utc_day_string(now_ms);
        if self.diagnose_day_utc.is_empty() || today > self.diagnose_day_utc {
            self.diagnose_day_utc = today.clone();
            self.diagnose_runs_today = 0;
        }
        if self.issues_day_utc.is_empty() || today > self.issues_day_utc {
            self.issues_day_utc = today;
            self.issues_opened_today = 0;
        }
    }

    /// Prune already-consumed approval records and enforce strict size caps on
    /// `pending_approvals` and `published_by_fingerprint` so `ledger.json` stays bounded.
    /// NEVER discards unconsumed (`!rec.consumed`) approvals even when expired, so the
    /// expiry sweep (`finalize_expired_approvals`) can always finalize their `JobStore`
    /// records and release their `active_by_fingerprint` slots cleanly!
    fn prune_and_bound(&mut self, now_ms: u64, prune_all_consumed: bool) -> bool {
        let mut changed = false;
        let before_approvals = self.pending_approvals.len();
        self.pending_approvals.retain(|_, rec| {
            if rec.consumed && (prune_all_consumed || now_ms > rec.expires_at_ms) {
                return false;
            }
            true
        });
        if self.pending_approvals.len() != before_approvals {
            changed = true;
        }
        if self.pending_approvals.len() > MAX_PENDING_APPROVALS {
            let mut consumed_order: Vec<(String, u64)> = self
                .pending_approvals
                .iter()
                .filter(|(_, v)| v.consumed)
                .map(|(k, v)| (k.clone(), v.expires_at_ms))
                .collect();
            consumed_order.sort_by_key(|(_, ts)| *ts);
            let excess = self.pending_approvals.len() - MAX_PENDING_APPROVALS;
            for (k, _) in consumed_order.into_iter().take(excess) {
                self.pending_approvals.remove(&k);
                changed = true;
            }
        }
        if self.published_by_fingerprint.len() > MAX_PUBLISHED_FINGERPRINTS {
            let mut order: Vec<(String, u64)> = self
                .published_by_fingerprint
                .iter()
                .map(|(k, v)| (k.clone(), v.last_comment_ms))
                .collect();
            order.sort_by_key(|(_, ts)| *ts);
            let excess = self.published_by_fingerprint.len() - MAX_PUBLISHED_FINGERPRINTS;
            for (k, _) in order.into_iter().take(excess) {
                self.published_by_fingerprint.remove(&k);
            }
            changed = true;
        }
        changed
    }
}

/// Request to trigger an autonomous diagnostic workflow (`diagnose.incident`).
#[derive(Debug, Clone)]
pub struct DiagnoseTriggerRequest {
    pub incident: IncidentSnapshot,
    pub provenance: SpanProvenance,
    pub scope: SessionScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DiagnoseTriggerOutcome {
    Started {
        job_id: String,
        incident_id: String,
        fault_fingerprint: String,
        engine: DiagnoseEngine,
    },
    DedupedActive {
        existing_job_id: String,
        fault_fingerprint: String,
    },
    SuppressedRecursive {
        reason: String,
    },
    CircuitBreakerOpen {
        open_until_ms: u64,
    },
    QueueFull {
        active_count: usize,
        max_queue: usize,
    },
    DailyBudgetExhausted {
        runs_today: u32,
        max_per_day: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalPreview {
    pub job_id: String,
    pub incident_id: String,
    pub fault_fingerprint: String,
    pub approval_token: String,
    pub payload_sha256: String,
    pub target_repo: String,
    pub target_repo_class: TargetRepoClass,
    pub operation: String,
    pub sanitized_title: String,
    pub sanitized_body: String,
    pub has_proposed_diff: bool,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveJobRequest {
    pub approval_token: String,
    #[serde(default)]
    pub payload_sha256: Option<String>,
    #[serde(default)]
    pub target_repo: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalPublishResult {
    pub job: AlexJob,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<RepoVisibility>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_url: Option<String>,
    pub local_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_report_path: Option<String>,
}

struct LiveApprovalSecret {
    owner_principal_id: String,
    raw_token: String,
    expires_at_ms: u64,
}

/// Host-owned coordinator for RFC 0008 §6 diagnostic workflows, policy, durable ledger,
/// read-only sandbox execution, and strict Gate 1 -> Gate 2 -> Gate 3 GitHub publication.
pub struct DiagnoseManager {
    layout: AlexVolumeLayout,
    jobs: Arc<JobStore>,
    worker_runner: Arc<dyn DiagnoseWorkerRunner>,
    github: Arc<dyn GitHubIssueTransport>,
    policy: Mutex<DiagnosePolicy>,
    ledger: Mutex<IncidentsLedger>,
    /// Live worker job IDs whose `run_diagnose_job` task has not finished teardown yet.
    running_workers: Mutex<HashSet<String>>,
    /// In-memory Owner-only cleartext single-use approval tokens (never written to disk).
    live_tokens: Mutex<HashMap<String, LiveApprovalSecret>>,
    /// Serializes Gate 3 GitHub dedup/write + quota updates.
    publish_lock: Mutex<()>,
    /// Timestamp of the last 7-day local incident directory purge (periodic cleanup on long-running daemons).
    last_incident_purge_ms: AtomicU64,
    /// Optional clock override for deterministic tests.
    now_override_ms: Mutex<Option<u64>>,
    /// Test-only post-GitHub-write barrier to verify `cancel()` between remote write completion
    /// and durable `jobs.update(Succeeded)` still returns `409 Conflict`.
    #[cfg(test)]
    post_github_write_barrier: Mutex<Option<(watch::Sender<bool>, watch::Receiver<bool>)>>,
    /// Test-only barrier between `ConfirmedPublishPersistFailed` and the Auto recovery retry,
    /// proving `committing_jobs` stays held across the recovery window so `cancel()` returns 409!
    #[cfg(test)]
    post_persist_error_barrier: Mutex<Option<(watch::Sender<bool>, watch::Receiver<bool>)>>,
}

impl DiagnoseManager {
    pub fn open(
        layout: AlexVolumeLayout,
        jobs: Arc<JobStore>,
        worker_runner: Arc<dyn DiagnoseWorkerRunner>,
        github: Arc<dyn GitHubIssueTransport>,
    ) -> Result<Arc<Self>> {
        layout.ensure_dirs()?;
        let policy = load_policy_or_default(&layout)?;
        let mut ledger = load_ledger_or_default(&layout)?;
        let now = utc_ms();
        let mut ledger_dirty = false;
        // Reconcile orphaned `active_by_fingerprint` slots and stale/non-live approvals on startup
        // (after a restart, `JobStore::open_and_reconcile` has already failed interrupted jobs and
        // `live_tokens` is empty).
        let live_job_ids = jobs.try_live_job_ids().unwrap_or_default();
        let before_active = ledger.active_by_fingerprint.len();
        ledger
            .active_by_fingerprint
            .retain(|_, slot| live_job_ids.contains(&slot.job_id));
        if ledger.active_by_fingerprint.len() != before_active {
            ledger_dirty = true;
        }
        let before_pending = ledger.pending_approvals.len();
        ledger
            .pending_approvals
            .retain(|jid, _| live_job_ids.contains(jid));
        if ledger.pending_approvals.len() != before_pending {
            ledger_dirty = true;
        }
        if ledger.prune_and_bound(now, true) {
            ledger_dirty = true;
        }
        if ledger_dirty {
            let _ = persist_ledger(&layout, &ledger);
        }
        let _ = purge_expired_incident_dirs(&layout, now, &HashSet::new());
        Ok(Arc::new(Self {
            layout,
            jobs,
            worker_runner,
            github,
            policy: Mutex::new(policy),
            ledger: Mutex::new(ledger),
            running_workers: Mutex::new(HashSet::new()),
            live_tokens: Mutex::new(HashMap::new()),
            publish_lock: Mutex::new(()),
            last_incident_purge_ms: AtomicU64::new(now),
            now_override_ms: Mutex::new(None),
            #[cfg(test)]
            post_github_write_barrier: Mutex::new(None),
            #[cfg(test)]
            post_persist_error_barrier: Mutex::new(None),
        }))
    }

    #[cfg(test)]
    pub async fn set_test_clock_ms(&self, ts_ms: Option<u64>) {
        *self.now_override_ms.lock().await = ts_ms;
    }

    #[cfg(test)]
    pub async fn set_post_persist_error_barrier(
        &self,
        barrier: Option<(watch::Sender<bool>, watch::Receiver<bool>)>,
    ) {
        *self.post_persist_error_barrier.lock().await = barrier;
    }

    #[cfg(test)]
    async fn hit_post_persist_error_barrier(&self) {
        let pair = self.post_persist_error_barrier.lock().await.take();
        if let Some((entered_tx, mut release_rx)) = pair {
            let _ = entered_tx.send(true);
            while !*release_rx.borrow_and_update() {
                if release_rx.changed().await.is_err() {
                    break;
                }
            }
        }
    }

    #[cfg(test)]
    pub async fn set_post_github_write_barrier(
        &self,
        barrier: Option<(watch::Sender<bool>, watch::Receiver<bool>)>,
    ) {
        *self.post_github_write_barrier.lock().await = barrier;
    }

    #[cfg(test)]
    async fn hit_post_github_write_barrier(&self) {
        let pair = self.post_github_write_barrier.lock().await.take();
        if let Some((entered_tx, mut release_rx)) = pair {
            let _ = entered_tx.send(true);
            while !*release_rx.borrow_and_update() {
                if release_rx.changed().await.is_err() {
                    break;
                }
            }
        }
    }

    async fn now_ms(&self) -> u64 {
        if let Some(ts) = *self.now_override_ms.lock().await {
            return ts;
        }
        utc_ms()
    }

    pub async fn get_policy(&self) -> DiagnosePolicy {
        self.policy.lock().await.clone()
    }

    /// Spawn a lightweight background task that periodically sweeps expired approvals and runs
    /// the 7-day local incident directory retention sweep even when idle.
    pub fn spawn_periodic_cleanup(
        self: &Arc<Self>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_periodic_cleanup_with_interval(
            shutdown_rx,
            Duration::from_millis(INCIDENT_PURGE_INTERVAL_MS),
        )
    }

    fn spawn_periodic_cleanup_with_interval(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(interval) => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        let now = mgr.now_ms().await;
                        mgr.run_incident_purge_if_due(now).await;
                    }
                }
            }
        })
    }

    async fn sweep_and_finalize_expired_approvals(&self, now: u64) {
        let expired_candidates: Vec<(String, String)> = {
            let ledger = self.ledger.lock().await;
            ledger
                .pending_approvals
                .iter()
                .filter(|(_, rec)| !rec.consumed && now > rec.expires_at_ms)
                .map(|(jid, rec)| (jid.clone(), rec.fault_fingerprint.clone()))
                .collect()
        };
        if expired_candidates.is_empty() {
            return;
        }
        let finalized_expired = self.finalize_expired_approvals(&expired_candidates).await;
        if finalized_expired.is_empty() {
            return;
        }
        let mut ledger = self.ledger.lock().await;
        let mut dirty = false;
        for (jid, fp) in &finalized_expired {
            if let Some(rec) = ledger.pending_approvals.get_mut(jid)
                && !rec.consumed
            {
                rec.consumed = true;
                dirty = true;
            }
            if remove_active_slot_for_job(&mut ledger, jid, fp) {
                dirty = true;
            }
            self.live_tokens.lock().await.remove(jid);
        }
        if dirty {
            ledger.prune_and_bound(now, false);
            let _ = persist_ledger(&self.layout, &ledger);
        }
    }

    async fn run_incident_purge_if_due(&self, now: u64) {
        let last_purge = self.last_incident_purge_ms.load(AtomicOrdering::Relaxed);
        if now.saturating_sub(last_purge) >= INCIDENT_PURGE_INTERVAL_MS
            && self
                .last_incident_purge_ms
                .compare_exchange(
                    last_purge,
                    now,
                    AtomicOrdering::AcqRel,
                    AtomicOrdering::Relaxed,
                )
                .is_ok()
        {
            // Finalize expired approvals FIRST so stale active slots are released before
            // computing protected incident directories (RFC 0008 M2).
            self.sweep_and_finalize_expired_approvals(now).await;
            let protected: HashSet<String> = {
                let ledger = self.ledger.lock().await;
                ledger
                    .active_by_fingerprint
                    .values()
                    .map(|s| incident_run_dir_name(&s.incident_id, &s.job_id))
                    .collect()
            };
            let _ = purge_expired_incident_dirs(&self.layout, now, &protected);
        }
    }

    pub async fn update_policy(
        &self,
        scope: &SessionScope,
        mut next: DiagnosePolicy,
    ) -> Result<DiagnosePolicy, DiagnoseError> {
        if scope.role != CallerRole::Owner {
            return Err(DiagnoseError::Forbidden(
                "updating diagnose policy requires Owner role".into(),
            ));
        }
        next.normalize();
        next.validate()?;
        let bytes = serde_json::to_vec_pretty(&next)
            .map_err(|e| DiagnoseError::Internal(format!("serializing diagnose policy: {e}")))?;
        write_confined_atomic(&self.layout.root, "runtime/diagnose_policy.json", &bytes, 0o600)
            .map_err(|e| DiagnoseError::Internal(format!("persisting diagnose policy: {e:#}")))?;
        let mut g = self.policy.lock().await;
        *g = next.clone();
        Ok(next)
    }

    /// Trigger a `diagnose.incident` workflow job subject to strict provenance exclusion,
    /// single-flight fingerprint dedup, circuit breaker, bounded queue (`<= 4`), and daily run cap.
    pub async fn trigger_diagnose(
        self: &Arc<Self>,
        req: DiagnoseTriggerRequest,
    ) -> Result<DiagnoseTriggerOutcome, DiagnoseError> {
        if !req.scope.is_privileged() {
            return Err(DiagnoseError::Forbidden(
                "diagnose workflow requires Owner or Operator scope".into(),
            ));
        }
        // RFC 0008 §2.5 & §4.2: DiagnoseWorkflow spans NEVER trigger automatic or nested diagnosis!
        if matches!(req.provenance, SpanProvenance::DiagnoseWorkflow { .. }) {
            return Ok(DiagnoseTriggerOutcome::SuppressedRecursive {
                reason: "DiagnoseWorkflow spans are strictly excluded from triggering diagnosis (max_depth=1)".into(),
            });
        }

        let now = self.now_ms().await;
        // Periodic 7-day local incident directory retention sweep for long-running daemons.
        self.run_incident_purge_if_due(now).await;
        let policy = self.get_policy().await;
        let available_frontier = self.worker_runner.select_available_frontier_agents().await;
        let selected_engine = select_diagnose_engine(&policy, &available_frontier);

        // Step 0a (BEFORE admission & `jobs.create`): sweep & finalize any expired `awaiting_approval`
        // jobs in `JobStore` FIRST so freed global job slots are immediately available at capacity,
        // and only mark approvals consumed in the ledger once `JobStore` finalization succeeds!
        let expired_candidates: Vec<(String, String)> = {
            let ledger = self.ledger.lock().await;
            ledger
                .pending_approvals
                .iter()
                .filter(|(_, rec)| !rec.consumed && now > rec.expires_at_ms)
                .map(|(jid, rec)| (jid.clone(), rec.fault_fingerprint.clone()))
                .collect()
        };
        let finalized_expired = self.finalize_expired_approvals(&expired_candidates).await;

        // Pre-inference atomic ledger admission check & reservation.
        let job_id: String;
        let cancel_rx: watch::Receiver<bool>;
        {
            let now = self.now_ms().await;
            let mut ledger = self.ledger.lock().await;
            ledger.roll_day_buckets(now);

            let mut ledger_dirty = false;
            for (jid, fp) in &finalized_expired {
                if let Some(rec) = ledger.pending_approvals.get_mut(jid)
                    && !rec.consumed
                {
                    rec.consumed = true;
                    ledger_dirty = true;
                }
                if remove_active_slot_for_job(&mut ledger, jid, fp) {
                    ledger_dirty = true;
                }
            }

            // 0b. Reconcile any active slot whose job is already terminal in JobStore AND whose
            //     worker task is NOT still tearing down (keeps single-flight intact through teardown!).
            //     Lock order EVERYWHERE: `ledger` FIRST, `running_workers` SECOND.
            let running_set = self.running_workers.lock().await.clone();
            let active_keys: Vec<(String, String)> = ledger
                .active_by_fingerprint
                .iter()
                .map(|(fp, slot)| (fp.clone(), slot.job_id.clone()))
                .collect();
            for (fp, jid) in active_keys {
                if running_set.contains(&jid) {
                    continue;
                }
                let still_live = match self.jobs.get(&jid).await {
                    Some(j) => !j.status.is_terminal(),
                    None => false,
                };
                if !still_live {
                    remove_active_slot_for_job(&mut ledger, &jid, &fp);
                    ledger_dirty = true;
                }
            }
            if ledger_dirty {
                let _ = persist_ledger(&self.layout, &ledger);
            }

            // 1. Single-flight active lock per host-computed fault_fingerprint.
            if let Some(existing) = ledger
                .active_by_fingerprint
                .get(&req.incident.fault_fingerprint)
            {
                return Ok(DiagnoseTriggerOutcome::DedupedActive {
                    existing_job_id: existing.job_id.clone(),
                    fault_fingerprint: req.incident.fault_fingerprint.clone(),
                });
            }

            // 2. Circuit breaker check (3 consecutive failures -> 30-min cooldown).
            if let Some(until) = ledger.circuit_open_until_ms {
                if now < until {
                    let _ = self.save_local_snapshot_only(&req.incident);
                    return Ok(DiagnoseTriggerOutcome::CircuitBreakerOpen {
                        open_until_ms: until,
                    });
                }
                ledger.circuit_open_until_ms = None;
                ledger.consecutive_failures = 0;
            }

            // 3. Bounded diagnostic queue (<= 4 active jobs).
            if ledger.active_by_fingerprint.len() >= MAX_DIAGNOSE_QUEUE {
                let _ = self.save_local_snapshot_only(&req.incident);
                return Ok(DiagnoseTriggerOutcome::QueueFull {
                    active_count: ledger.active_by_fingerprint.len(),
                    max_queue: MAX_DIAGNOSE_QUEUE,
                });
            }

            // 4. Separate daily diagnostic inference budget.
            if ledger.diagnose_runs_today >= policy.max_diagnose_runs_per_day {
                let _ = self.save_local_snapshot_only(&req.incident);
                return Ok(DiagnoseTriggerOutcome::DailyBudgetExhausted {
                    runs_today: ledger.diagnose_runs_today,
                    max_per_day: policy.max_diagnose_runs_per_day,
                });
            }

            // Admit AlexJob under ledger lock so concurrent duplicates AND `job.created` cancel
            // callbacks cannot observe partial state before `running_workers` registration!
            let title = format!(
                "Diagnose {} ({})",
                req.incident.subsystem, req.incident.primary_code
            );
            let (job, rx) = self
                .jobs
                .create(CreateJobRequest {
                    kind: JobKind::DiagnoseIncident,
                    title,
                    stage: Some("Snapshot".into()),
                    external_job_id: Some(req.incident.incident_id.clone()),
                    terminal_id: None,
                    metadata: Some(json!({
                        "incident_id": req.incident.incident_id,
                        "fault_fingerprint": req.incident.fault_fingerprint,
                        "engine": selected_engine.as_str(),
                        "mode": policy.mode.as_str(),
                        "observe_only": true,
                        "max_wall_s": policy.max_wall_s,
                    })),
                })
                .await?;

            job_id = job.id.clone();
            cancel_rx = rx;
            ledger.diagnose_runs_today = ledger.diagnose_runs_today.saturating_add(1);
            ledger.active_by_fingerprint.insert(
                req.incident.fault_fingerprint.clone(),
                ActiveDiagnoseSlot {
                    job_id: job_id.clone(),
                    incident_id: req.incident.incident_id.clone(),
                    principal_id: req.scope.principal_id.clone(),
                    session_id: req.scope.session_id.clone(),
                    started_at_ms: now,
                },
            );
            if let Err(e) = persist_ledger(&self.layout, &ledger) {
                remove_active_slot_for_job(&mut ledger, &job_id, &req.incident.fault_fingerprint);
                ledger.diagnose_runs_today = ledger.diagnose_runs_today.saturating_sub(1);
                let _ = self.jobs.cancel(&job_id).await;
                return Err(DiagnoseError::Internal(format!(
                    "persisting incidents ledger failed: {e:#}"
                )));
            }
            self.running_workers.lock().await.insert(job_id.clone());
        }

        // Spawn asynchronous diagnostic workflow task.
        let mgr = Arc::clone(self);
        let incident = req.incident.clone();
        let owner_principal_id = req.scope.principal_id.clone();
        let jid_spawn = job_id.clone();
        tokio::spawn(async move {
            mgr.run_diagnose_job(
                jid_spawn,
                incident,
                owner_principal_id,
                selected_engine,
                policy,
                cancel_rx,
            )
            .await;
        });

        Ok(DiagnoseTriggerOutcome::Started {
            job_id,
            incident_id: req.incident.incident_id,
            fault_fingerprint: req.incident.fault_fingerprint,
            engine: selected_engine,
        })
    }

    async fn run_diagnose_job(
        self: Arc<Self>,
        job_id: String,
        incident: IncidentSnapshot,
        owner_principal_id: String,
        engine: DiagnoseEngine,
        policy: DiagnosePolicy,
        cancel_rx: watch::Receiver<bool>,
    ) {
        // Prepare isolated ephemeral scratch directory + allowlisted snapshot.json.
        // Key every run directory by BOTH `incident_id` AND unique durable `job_id` so restarting
        // the daemon (resetting in-memory incident sequence numbers) can NEVER collide with or
        // overwrite an earlier incident's persisted `snapshot.json` / `report.md`!
        let run_dir_name = incident_run_dir_name(&incident.incident_id, &job_id);
        let inc_rel = format!("runtime/incidents/{run_dir_name}");
        if let Err(e) = ensure_confined_dir(&self.layout.root, &["runtime", "incidents", &run_dir_name], Some(0o700)) {
            eprintln!("alex-serve diagnose: creating incident dir failed for {job_id}: {e:#}");
            self.record_worker_failure(&job_id, &incident.fault_fingerprint, "creating incident directory failed").await;
            return;
        }
        let snap_bytes = serde_json::to_vec_pretty(&incident).unwrap_or_else(|_| b"{}".to_vec());
        if let Err(e) = write_confined_atomic(
            &self.layout.root,
            &format!("{inc_rel}/snapshot.json"),
            &snap_bytes,
            0o600,
        ) {
            eprintln!("alex-serve diagnose: writing snapshot.json failed for {job_id}: {e:#}");
            self.record_worker_failure(&job_id, &incident.fault_fingerprint, "writing incident snapshot failed").await;
            return;
        }
        let scratch_dir = self.layout.incidents_dir.join(&run_dir_name).join("scratch");
        if let Err(e) = ensure_confined_dir(
            &self.layout.root,
            &["runtime", "incidents", &run_dir_name, "scratch"],
            Some(0o700),
        ) {
            eprintln!("alex-serve diagnose: creating scratch dir failed for {job_id}: {e:#}");
            self.record_worker_failure(&job_id, &incident.fault_fingerprint, "creating ephemeral scratch directory failed").await;
            return;
        }
        let snapshot_path = self.layout.incidents_dir.join(&run_dir_name).join("snapshot.json");
        let report_out_path = scratch_dir.join("report.json");

        let _ = self
            .jobs
            .update(
                &job_id,
                JobUpdate {
                    status: Some(JobStatus::Running),
                    stage: Some(Some(format!("Analyzing ({})", engine.as_str()))),
                    progress_pct: Some(Some(25)),
                    ..Default::default()
                },
            )
            .await;

        let invocation = DiagnoseWorkerInvocation {
            job_id: job_id.clone(),
            incident: incident.clone(),
            engine,
            scratch_dir: scratch_dir.clone(),
            snapshot_path,
            report_out_path,
            max_wall_s: policy.max_wall_s,
            max_tokens: policy.max_tokens,
        };

        let cancel_rx_check = cancel_rx.clone();
        let run_outcome = self.worker_runner.run_worker(invocation, cancel_rx).await;

        // Clean up ephemeral scratch dir BEFORE releasing worker ownership so no replacement job
        // can race with scratch directory teardown!
        let _ = std::fs::remove_dir_all(&scratch_dir);

        // If cancellation arrived right as the worker finished, treat as Cancelled so single-flight
        // and job status stay consistent.
        let run_outcome = if *cancel_rx_check.borrow()
            && matches!(run_outcome, WorkerRunOutcome::Report { .. })
        {
            WorkerRunOutcome::Cancelled { terminal_id: None }
        } else {
            run_outcome
        };

        let report = match run_outcome {
            WorkerRunOutcome::Report { report, .. } => {
                // Release `running_workers` under `ledger` lock AFTER scratch cleanup, and only
                // reset `consecutive_failures` when no open 30-min circuit breaker deadline is active!
                let now = self.now_ms().await;
                let mut ledger = self.ledger.lock().await;
                self.running_workers.lock().await.remove(&job_id);
                let breaker_active = ledger
                    .circuit_open_until_ms
                    .is_some_and(|until| now < until);
                if !breaker_active {
                    ledger.consecutive_failures = 0;
                    ledger.circuit_open_until_ms = None;
                    let _ = persist_ledger(&self.layout, &ledger);
                }
                report
            }
            WorkerRunOutcome::Cancelled { .. } => {
                {
                    let mut ledger = self.ledger.lock().await;
                    self.running_workers.lock().await.remove(&job_id);
                    if remove_active_slot_for_job(&mut ledger, &job_id, &incident.fault_fingerprint) {
                        let _ = persist_ledger(&self.layout, &ledger);
                    }
                }
                let _ = self
                    .jobs
                    .update(
                        &job_id,
                        JobUpdate {
                            status: Some(JobStatus::Cancelled),
                            stage: Some(Some("Cancelled".into())),
                            metadata: Some(self.merge_job_metadata(&job_id, json!({
                                "outcome": "cancelled",
                                "engine": engine.as_str(),
                            })).await),
                            ..Default::default()
                        },
                    )
                    .await;
                return;
            }
            WorkerRunOutcome::TimedOut { .. } => {
                self.record_worker_timeout(&job_id, &incident.fault_fingerprint, engine, policy.max_wall_s)
                    .await;
                return;
            }
            WorkerRunOutcome::Failed { reason, .. } => {
                self.record_worker_failure(&job_id, &incident.fault_fingerprint, &reason)
                    .await;
                return;
            }
        };

        // Always persist local diagnostic report copy (`0600`) under `/alex/runtime/incidents/<id>/report.md`.
        // Emit strictly the volume-relative path (`runtime/incidents/<id>/report.md`) in job metadata
        // and HTTP responses so host filesystem paths are NEVER disclosed!
        let local_report_rel = format!("{inc_rel}/report.md");
        let (local_title, local_body, _) = render_allowlisted_issue_with_footer(
            &incident,
            &report,
            RepoVisibility::Private,
            &policy,
            false,
        );
        let local_md = format!("# {local_title}\n\n{local_body}");
        if let Err(e) = write_confined_atomic(
            &self.layout.root,
            &local_report_rel,
            local_md.as_bytes(),
            0o600,
        ) {
            eprintln!("alex-serve diagnose: persisting local report.md failed for {job_id}: {e:#}");
            self.record_worker_failure(
                &job_id,
                &incident.fault_fingerprint,
                "persisting local report.md failed",
            )
            .await;
            return;
        }

        let _ = self
            .jobs
            .update(
                &job_id,
                JobUpdate {
                    stage: Some(Some("Sanitization".into())),
                    progress_pct: Some(Some(65)),
                    ..Default::default()
                },
            )
            .await;

        // GATE 1 — Mode & Approval Gate (STRICTLY FIRST — ZERO GitHub calls before passing!).
        let bounded_locs = bounded_suspected_locations_for_metadata(&report.suspected_locations);
        let bounded_title = bounded_title_for_metadata(&report.title);
        match policy.mode {
            DiagnoseMode::Off => {
                self.release_active_slot(&job_id, &incident.fault_fingerprint).await;
                let meta = self
                    .merge_job_metadata(
                        &job_id,
                        json!({
                            "outcome": "completed",
                            "engine": engine.as_str(),
                            "mode": "off",
                            "local_only": true,
                            "local_report_path": local_report_rel,
                            "suggested_scope": report.suggested_scope.as_str(),
                            "title": bounded_title,
                            "suspected_locations": bounded_locs,
                        }),
                    )
                    .await;
                if let Err(e) = self
                    .jobs
                    .update(
                        &job_id,
                        JobUpdate {
                            status: Some(JobStatus::Succeeded),
                            stage: Some(Some("Completed (local only)".into())),
                            progress_pct: Some(Some(100)),
                            metadata: Some(meta),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    eprintln!("alex-serve diagnose: final Off job update failed for {job_id}: {e}");
                    let _ = self
                        .jobs
                        .update(
                            &job_id,
                            JobUpdate {
                                status: Some(JobStatus::Succeeded),
                                stage: Some(Some("Completed (local only)".into())),
                                progress_pct: Some(Some(100)),
                                metadata: Some(json!({
                                    "outcome": "completed",
                                    "engine": engine.as_str(),
                                    "mode": "off",
                                    "local_only": true,
                                    "local_report_path": local_report_rel,
                                })),
                                ..Default::default()
                            },
                        )
                        .await;
                }
                return;
            }
            DiagnoseMode::Confirm => {
                // Local repo routing + local sanitization ONLY (ZERO GitHub API calls!).
                let Some((target_repo, repo_class)) =
                    resolve_target_repo(&policy, report.suggested_scope)
                else {
                    self.release_active_slot(&job_id, &incident.fault_fingerprint).await;
                    let meta = self
                        .merge_job_metadata(
                            &job_id,
                            json!({
                                "outcome": "completed",
                                "engine": engine.as_str(),
                                "mode": "confirm",
                                "local_only": true,
                                "local_fallback_reason": "no_pinned_agent_repo",
                                "local_report_path": local_report_rel,
                                "suggested_scope": report.suggested_scope.as_str(),
                                "title": bounded_title,
                                "suspected_locations": bounded_locs,
                            }),
                        )
                        .await;
                    if let Err(e) = self
                        .jobs
                        .update(
                            &job_id,
                            JobUpdate {
                                status: Some(JobStatus::Succeeded),
                                stage: Some(Some("Completed (local only)".into())),
                                progress_pct: Some(Some(100)),
                                metadata: Some(meta),
                                ..Default::default()
                            },
                        )
                        .await
                    {
                        eprintln!("alex-serve diagnose: local-only Confirm update failed for {job_id}: {e}");
                        let _ = self
                            .jobs
                            .update(
                                &job_id,
                                JobUpdate {
                                    status: Some(JobStatus::Succeeded),
                                    stage: Some(Some("Completed (local only)".into())),
                                    progress_pct: Some(Some(100)),
                                    metadata: Some(json!({
                                        "outcome": "completed",
                                        "engine": engine.as_str(),
                                        "mode": "confirm",
                                        "local_only": true,
                                        "local_fallback_reason": "no_pinned_agent_repo",
                                        "local_report_path": local_report_rel,
                                    })),
                                    ..Default::default()
                                },
                            )
                            .await;
                    }
                    return;
                };

                let assumed_vis = match repo_class {
                    TargetRepoClass::Harness => RepoVisibility::Public,
                    TargetRepoClass::AgentRepo => RepoVisibility::Private,
                };
                let (sanitized_title, sanitized_body, has_proposed_diff) =
                    render_allowlisted_issue(&incident, &report, assumed_vis, &policy);
                if let Err(hits) = scan_sanitized_issue_payload(&sanitized_title, &sanitized_body) {
                    self.release_active_slot(&job_id, &incident.fault_fingerprint).await;
                    let _ = self
                        .jobs
                        .update(
                            &job_id,
                            JobUpdate {
                                status: Some(JobStatus::Failed),
                                stage: Some(Some("Privacy blocked".into())),
                                progress_pct: Some(Some(100)),
                                error: Some(Some(format!(
                                    "sanitization gate blocked GitHub publication: {}",
                                    hits.join(", ")
                                ))),
                                metadata: Some(self.merge_job_metadata(&job_id, json!({
                                    "outcome": "privacy_blocked",
                                    "engine": engine.as_str(),
                                    "sanitization_passed": false,
                                    "sanitization_hits": hits,
                                    "local_only": true,
                                    "local_report_path": local_report_rel,
                                })).await),
                                ..Default::default()
                            },
                        )
                        .await;
                    return;
                }

                // If job was cancelled while we finished local report rendering, abort cleanly.
                if *cancel_rx_check.borrow() {
                    self.release_active_slot(&job_id, &incident.fault_fingerprint).await;
                    return;
                }

                // Mint single-use Owner approval token bound to exact payload hash + 15-min TTL.
                let now = self.now_ms().await;
                let expires_at_ms = now.saturating_add(APPROVAL_TOKEN_TTL_MS);
                let raw_token = format!(
                    "{}{}",
                    uuid::Uuid::new_v4().simple(),
                    uuid::Uuid::new_v4().simple()
                );
                let token_sha256 = sha256_hex(raw_token.as_bytes());
                let sanitized_payload = format!("{sanitized_title}\n\n{sanitized_body}");
                let payload_sha256 = compute_approval_payload_hash(
                    &target_repo,
                    "publish",
                    None,
                    &sanitized_payload,
                    expires_at_ms,
                );

                {
                    let mut ledger = self.ledger.lock().await;
                    ledger.prune_and_bound(now, false);
                    ledger.pending_approvals.insert(
                        job_id.clone(),
                        PendingApprovalRecord {
                            job_id: job_id.clone(),
                            incident_id: incident.incident_id.clone(),
                            fault_fingerprint: incident.fault_fingerprint.clone(),
                            owner_principal_id: owner_principal_id.clone(),
                            token_sha256,
                            payload_sha256: payload_sha256.clone(),
                            target_repo: target_repo.clone(),
                            target_repo_class: repo_class,
                            operation: "publish".into(),
                            issue_number: None,
                            sanitized_title: sanitized_title.clone(),
                            sanitized_body: sanitized_body.clone(),
                            has_proposed_diff,
                            local_report_rel: Some(local_report_rel.clone()),
                            report: report.clone(),
                            incident: incident.clone(),
                            expires_at_ms,
                            consumed: false,
                        },
                    );
                    let _ = persist_ledger(&self.layout, &ledger);
                }
                {
                    let mut secrets = self.live_tokens.lock().await;
                    secrets.insert(
                        job_id.clone(),
                        LiveApprovalSecret {
                            owner_principal_id,
                            raw_token,
                            expires_at_ms,
                        },
                    );
                }

                let bounded_sanitized_title = bounded_title_for_metadata(&sanitized_title);
                let awaiting_meta = self
                    .merge_job_metadata(
                        &job_id,
                        json!({
                            "outcome": "awaiting_approval",
                            "engine": engine.as_str(),
                            "mode": "confirm",
                            "sanitization_passed": true,
                            "target_repo": target_repo,
                            "target_repo_class": repo_class.as_str(),
                            "payload_sha256": payload_sha256,
                            "approval_expires_at_ms": expires_at_ms,
                            "title": bounded_sanitized_title,
                            "has_proposed_diff": has_proposed_diff,
                            "suspected_locations": bounded_locs,
                            "local_report_path": local_report_rel,
                        }),
                    )
                    .await;
                if let Err(e) = self
                    .jobs
                    .update(
                        &job_id,
                        JobUpdate {
                            status: Some(JobStatus::Running),
                            stage: Some(Some("Awaiting approval".into())),
                            progress_pct: Some(Some(85)),
                            metadata: Some(awaiting_meta),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    // Never leave a job stranded in `Running` if transitioning to `Awaiting approval` fails!
                    eprintln!("alex-serve diagnose: awaiting_approval update failed for {job_id}: {e}");
                    self.live_tokens.lock().await.remove(&job_id);
                    {
                        let mut ledger = self.ledger.lock().await;
                        ledger.pending_approvals.remove(&job_id);
                        remove_active_slot_for_job(&mut ledger, &job_id, &incident.fault_fingerprint);
                        let _ = persist_ledger(&self.layout, &ledger);
                    }
                    let _ = self
                        .jobs
                        .update(
                            &job_id,
                            JobUpdate {
                                status: Some(JobStatus::Failed),
                                stage: Some(Some("Failed".into())),
                                progress_pct: Some(Some(100)),
                                error: Some(Some("diagnose worker execution failed".into())),
                                metadata: Some(json!({
                                    "outcome": "failed",
                                    "engine": engine.as_str(),
                                    "local_only": true,
                                    "local_report_path": local_report_rel,
                                })),
                                ..Default::default()
                            },
                        )
                        .await;
                }
                return;
            }
            DiagnoseMode::Auto => {
                // Owner opted into `auto`: proceed directly to Gate 2 -> Gate 3, ensuring any
                // unexpected transition error never leaves the job stranded in `Running`!
                if let Err(e) = self
                    .execute_gates_2_and_3(
                        &job_id,
                        &incident,
                        &report,
                        engine,
                        &policy,
                        &local_report_rel,
                        None,
                    )
                    .await
                {
                    eprintln!("alex-serve diagnose: Auto-mode Gate 2/3 transition error for {job_id}: {e}");
                    self.release_active_slot(&job_id, &incident.fault_fingerprint).await;
                    // Never overwrite an already-confirmed GitHub publication with `local_only: true`!
                    // Prefer confirmed issue details carried directly in `ConfirmedPublishPersistFailed`
                    // because `JobStore::update` persists JSONL BEFORE mutating in-memory metadata.
                    // Keep `committing_jobs` held across the recovery `jobs.update(Succeeded)` so
                    // no concurrent `cancel()` can slip in and mark a published issue `Cancelled`!
                    let (confirmed_issue, confirmed_url) = match &e {
                        DiagnoseError::ConfirmedPublishPersistFailed {
                            issue_number,
                            issue_url,
                            ..
                        } => (
                            Some(*issue_number),
                            Some(truncate_utf8_bytes_clean(issue_url, 512)),
                        ),
                        _ => {
                            let existing_meta = self.jobs.get(&job_id).await.map(|j| j.metadata);
                            (
                                existing_meta
                                    .as_ref()
                                    .and_then(|m| m.get("issue_number").and_then(Value::as_u64)),
                                existing_meta
                                    .as_ref()
                                    .and_then(|m| m.get("issue_url").and_then(Value::as_str))
                                    .map(|s| truncate_utf8_bytes_clean(s, 512)),
                            )
                        }
                    };
                    if let Some(num) = confirmed_issue {
                        #[cfg(test)]
                        self.hit_post_persist_error_barrier().await;
                        let _ = self
                            .jobs
                            .update(
                                &job_id,
                                JobUpdate {
                                    status: Some(JobStatus::Succeeded),
                                    stage: Some(Some(format!("Published #{num} (local state warning)"))),
                                    progress_pct: Some(Some(100)),
                                    metadata: Some(json!({
                                        "outcome": "completed",
                                        "engine": engine.as_str(),
                                        "local_only": false,
                                        "issue_number": num,
                                        "issue_url": confirmed_url,
                                        "local_report_path": truncate_utf8_bytes_clean(&local_report_rel, 256),
                                        "ledger_persist_warning": true,
                                    })),
                                    ..Default::default()
                                },
                            )
                            .await;
                        self.jobs.end_publish_commit(&job_id).await;
                    } else {
                        self.jobs.end_publish_commit(&job_id).await;
                        let _ = self
                            .jobs
                            .update(
                                &job_id,
                                JobUpdate {
                                    status: Some(JobStatus::Failed),
                                    stage: Some(Some("Publish failed".into())),
                                    progress_pct: Some(Some(100)),
                                    error: Some(Some(
                                        public_publish_error_summary(&e.to_string()).to_string(),
                                    )),
                                    metadata: Some(json!({
                                        "outcome": "publish_failed",
                                        "engine": engine.as_str(),
                                        "local_only": true,
                                        "local_report_path": truncate_utf8_bytes_clean(&local_report_rel, 256),
                                    })),
                                    ..Default::default()
                                },
                            )
                            .await;
                    }
                }
            }
        }
    }

    /// Owner-only preview endpoint for `GET /_alex/jobs/:id/approval` returning the single-use
    /// approval token and exact payload hash so Operators/EndUsers can never read or use it.
    pub async fn get_owner_approval_preview(
        &self,
        scope: &SessionScope,
        job_id: &str,
    ) -> Result<ApprovalPreview, DiagnoseError> {
        if scope.role != CallerRole::Owner {
            return Err(DiagnoseError::Forbidden(
                "approval token access requires Owner role".into(),
            ));
        }
        let now = self.now_ms().await;
        let rec = {
            let ledger = self.ledger.lock().await;
            ledger
                .pending_approvals
                .get(job_id)
                .cloned()
                .ok_or_else(|| DiagnoseError::NotFound(format!("no pending approval for job `{job_id}`")))?
        };
        if rec.owner_principal_id != scope.principal_id {
            return Err(DiagnoseError::Forbidden(
                "approval belongs to a different Owner principal".into(),
            ));
        }
        if rec.consumed {
            return Err(DiagnoseError::Conflict("approval token already consumed".into()));
        }
        if now > rec.expires_at_ms {
            return Err(DiagnoseError::Gone("approval token expired".into()));
        }
        let raw_token = {
            let secrets = self.live_tokens.lock().await;
            secrets
                .get(job_id)
                .filter(|s| s.owner_principal_id == scope.principal_id && now <= s.expires_at_ms)
                .map(|s| s.raw_token.clone())
                .ok_or_else(|| {
                    DiagnoseError::Gone(
                        "approval token no longer available in memory (daemon restarted or expired)".into(),
                    )
                })?
        };
        Ok(ApprovalPreview {
            job_id: rec.job_id,
            incident_id: rec.incident_id,
            fault_fingerprint: rec.fault_fingerprint,
            approval_token: raw_token,
            payload_sha256: rec.payload_sha256,
            target_repo: rec.target_repo,
            target_repo_class: rec.target_repo_class,
            operation: rec.operation,
            sanitized_title: rec.sanitized_title,
            sanitized_body: rec.sanitized_body,
            has_proposed_diff: rec.has_proposed_diff,
            expires_at_ms: rec.expires_at_ms,
        })
    }

    /// Owner-only `POST /_alex/jobs/:id/approve` verifying the single-use payload-bound token
    /// atomically under the durable ledger lock BEFORE executing Gate 2 -> Gate 3.
    pub async fn approve_pending_job(
        &self,
        scope: &SessionScope,
        job_id: &str,
        req: ApproveJobRequest,
    ) -> Result<ApprovalPublishResult, DiagnoseError> {
        if scope.role != CallerRole::Owner {
            return Err(DiagnoseError::Forbidden(
                "approving GitHub issue publication requires Owner role".into(),
            ));
        }
        let now = self.now_ms().await;

        // Atomically validate token, payload integrity, expiry, and single-use consumption BEFORE any GH call!
        let approved = {
            let mut ledger = self.ledger.lock().await;
            let Some(rec) = ledger.pending_approvals.get_mut(job_id) else {
                return Err(DiagnoseError::NotFound(format!(
                    "no pending approval found for job `{job_id}`"
                )));
            };
            if rec.owner_principal_id != scope.principal_id {
                return Err(DiagnoseError::Forbidden(
                    "approval belongs to a different Owner principal".into(),
                ));
            }
            if rec.consumed {
                return Err(DiagnoseError::Conflict(
                    "approval token has already been used (replay rejected)".into(),
                ));
            }
            if now > rec.expires_at_ms {
                let fp = rec.fault_fingerprint.clone();
                drop(ledger);
                // Share the sweep's retryable finalization helper: only mark `consumed` and drop
                // the active slot once `JobStore` transitions to `Failed` (or is already terminal),
                // so a transient JSONL failure never strands a `Running` job at global capacity!
                let finalized = self
                    .finalize_expired_approvals(&[(job_id.to_string(), fp)])
                    .await;
                if !finalized.is_empty() {
                    let mut ledger = self.ledger.lock().await;
                    for (jid, f) in &finalized {
                        if let Some(r) = ledger.pending_approvals.get_mut(jid) {
                            r.consumed = true;
                        }
                        remove_active_slot_for_job(&mut ledger, jid, f);
                    }
                    let _ = persist_ledger(&self.layout, &ledger);
                }
                return Err(DiagnoseError::Gone("approval token expired".into()));
            }
            if self.is_job_cancelled(job_id).await {
                return Err(DiagnoseError::Conflict(
                    "diagnostic job has already been cancelled".into(),
                ));
            }

            // Recompute payload hash over stored fields to detect any on-disk tampering.
            let sanitized_payload = format!("{}\n\n{}", rec.sanitized_title, rec.sanitized_body);
            let recomputed = compute_approval_payload_hash(
                &rec.target_repo,
                &rec.operation,
                rec.issue_number,
                &sanitized_payload,
                rec.expires_at_ms,
            );
            if !constant_time_eq_bytes(recomputed.as_bytes(), rec.payload_sha256.as_bytes()) {
                return Err(DiagnoseError::Forbidden(
                    "approval payload hash integrity check failed (tampering detected)".into(),
                ));
            }
            if let Some(ref caller_hash) = req.payload_sha256
                && !constant_time_eq_bytes(
                    caller_hash.trim().as_bytes(),
                    rec.payload_sha256.as_bytes(),
                )
            {
                return Err(DiagnoseError::Forbidden(
                    "supplied payload_sha256 does not match approved payload".into(),
                ));
            }
            if let Some(ref caller_repo) = req.target_repo
                && caller_repo.trim() != rec.target_repo
            {
                return Err(DiagnoseError::Forbidden(
                    "supplied target_repo does not match approved repository".into(),
                ));
            }

            let supplied_token_sha = sha256_hex(req.approval_token.trim().as_bytes());
            if !constant_time_eq_bytes(supplied_token_sha.as_bytes(), rec.token_sha256.as_bytes()) {
                return Err(DiagnoseError::Forbidden("invalid approval token".into()));
            }

            // Consume atomically BEFORE releasing ledger lock or making any network calls!
            // Roll back `consumed` in memory if durable persistence fails so neither the approval
            // nor expiry recovery is stranded!
            rec.consumed = true;
            let snapshot_rec = rec.clone();
            if let Err(e) = persist_ledger(&self.layout, &ledger) {
                if let Some(r) = ledger.pending_approvals.get_mut(job_id) {
                    r.consumed = false;
                }
                return Err(DiagnoseError::Internal(format!(
                    "persisting consumed approval state: {e:#}"
                )));
            }
            snapshot_rec
        };
        self.live_tokens.lock().await.remove(job_id);

        let policy = self.get_policy().await;
        let local_report_rel = approved.local_report_rel.clone().unwrap_or_else(|| {
            let run_dir = incident_run_dir_name(&approved.incident.incident_id, job_id);
            format!("runtime/incidents/{run_dir}/report.md")
        });

        let engine = self
            .jobs
            .get(job_id)
            .await
            .and_then(|j| {
                j.metadata
                    .get("engine")
                    .and_then(Value::as_str)
                    .and_then(|s| match s {
                        "claude" => Some(DiagnoseEngine::Claude),
                        "codex" => Some(DiagnoseEngine::Codex),
                        "agy" => Some(DiagnoseEngine::Agy),
                        _ => Some(DiagnoseEngine::AlexCode),
                    })
            })
            .unwrap_or(DiagnoseEngine::AlexCode);

        let pinned_approval = (
            approved.target_repo.clone(),
            approved.target_repo_class,
            approved.sanitized_title.clone(),
            approved.sanitized_body.clone(),
        );
        let res = self
            .execute_gates_2_and_3(
                job_id,
                &approved.incident,
                &approved.report,
                engine,
                &policy,
                &local_report_rel,
                Some(pinned_approval),
            )
            .await;
        match res {
            Ok(ok) => Ok(ok),
            Err(DiagnoseError::ConfirmedPublishPersistFailed {
                issue_number,
                issue_url,
                detail,
            }) => {
                // Keep `committing_jobs` held through our bounded recovery persist attempt so
                // `cancel()` cannot race and mark a confirmed manual publication `Cancelled`!
                let safe_url = truncate_utf8_bytes_clean(&issue_url, 512);
                let retry_res = self
                    .jobs
                    .update(
                        job_id,
                        JobUpdate {
                            status: Some(JobStatus::Succeeded),
                            stage: Some(Some(format!(
                                "Published #{issue_number} (local state warning)"
                            ))),
                            progress_pct: Some(Some(100)),
                            metadata: Some(json!({
                                "outcome": "completed",
                                "engine": engine.as_str(),
                                "local_only": false,
                                "issue_number": issue_number,
                                "issue_url": safe_url,
                                "local_report_path": truncate_utf8_bytes_clean(&local_report_rel, 256),
                                "ledger_persist_warning": true,
                            })),
                            ..Default::default()
                        },
                    )
                    .await;
                self.jobs.end_publish_commit(job_id).await;
                match retry_res {
                    Ok(job) => Ok(ApprovalPublishResult {
                        job,
                        outcome: "completed".into(),
                        target_repo: Some(approved.target_repo),
                        visibility: None,
                        issue_number: Some(issue_number),
                        issue_url: Some(issue_url),
                        local_only: false,
                        local_report_path: Some(local_report_rel),
                    }),
                    Err(_) => Err(DiagnoseError::ConfirmedPublishPersistFailed {
                        issue_number,
                        issue_url,
                        detail,
                    }),
                }
            }
            Err(other) => Err(other),
        }
    }

    /// Execute Gate 2 (Repo Routing, Live Visibility Check, Allowlisted Sanitization) followed by
    /// Gate 3 (Atomic Read-Only Dedup + Issue/Comment Publication).
    #[allow(clippy::too_many_arguments)]
    async fn execute_gates_2_and_3(
        &self,
        job_id: &str,
        incident: &IncidentSnapshot,
        report: &DiagnoseReportV1,
        engine: DiagnoseEngine,
        policy: &DiagnosePolicy,
        local_report_rel: &str,
        pinned_approval: Option<(String, TargetRepoClass, String, String)>,
    ) -> Result<ApprovalPublishResult, DiagnoseError> {
        let _publish_guard = self.publish_lock.lock().await;

        // Re-check cancellation right after acquiring `publish_lock` so a job cancelled while
        // queued behind another publication NEVER proceeds to GitHub reads or writes!
        if self.is_job_cancelled(job_id).await {
            return self
                .finish_cancelled_before_publish(job_id, &incident.fault_fingerprint, local_report_rel)
                .await;
        }

        // GATE 2.1 — Host repo routing (or exact approved target if coming from Gate 1 `confirm`).
        let Some((target_repo, repo_class)) = (match &pinned_approval {
            Some((approved_repo, approved_class, _, _)) => {
                // Fail closed if policy changed away from the approved repo between preview & click.
                let current = resolve_target_repo(policy, report.suggested_scope);
                if current.as_ref().is_none_or(|(r, c)| r != approved_repo || c != approved_class) {
                    self.release_active_slot(job_id, &incident.fault_fingerprint).await;
                    let job = self
                        .finish_local_only(
                            job_id,
                            engine,
                            local_report_rel,
                            Some(approved_repo),
                            None,
                            "policy_target_changed_since_approval",
                        )
                        .await?;
                    return Ok(ApprovalPublishResult {
                        job,
                        outcome: "completed".into(),
                        target_repo: Some(approved_repo.clone()),
                        visibility: None,
                        issue_number: None,
                        issue_url: None,
                        local_only: true,
                        local_report_path: Some(local_report_rel.to_string()),
                    });
                }
                Some((approved_repo.clone(), *approved_class))
            }
            None => resolve_target_repo(policy, report.suggested_scope),
        }) else {
            self.release_active_slot(job_id, &incident.fault_fingerprint).await;
            let job = self
                .finish_local_only(
                    job_id,
                    engine,
                    local_report_rel,
                    None,
                    None,
                    "no_pinned_agent_repo",
                )
                .await?;
            return Ok(ApprovalPublishResult {
                job,
                outcome: "completed".into(),
                target_repo: None,
                visibility: None,
                issue_number: None,
                issue_url: None,
                local_only: true,
                local_report_path: Some(local_report_rel.to_string()),
            });
        };

        // GATE 2.2 — Live GitHub repository visibility verification before EVERY write!
        let vis = self
            .github
            .get_repo_visibility(&target_repo)
            .await
            .unwrap_or(RepoVisibility::Unknown);

        if repo_class == TargetRepoClass::AgentRepo && vis != RepoVisibility::Private {
            self.release_active_slot(job_id, &incident.fault_fingerprint).await;
            let job = self
                .finish_local_only(
                    job_id,
                    engine,
                    local_report_rel,
                    Some(&target_repo),
                    Some(vis),
                    "agent_repo_not_verified_private",
                )
                .await?;
            return Ok(ApprovalPublishResult {
                job,
                outcome: "completed".into(),
                target_repo: Some(target_repo),
                visibility: Some(vis),
                issue_number: None,
                issue_url: None,
                local_only: true,
                local_report_path: Some(local_report_rel.to_string()),
            });
        }
        if vis == RepoVisibility::Unknown {
            self.release_active_slot(job_id, &incident.fault_fingerprint).await;
            let job = self
                .finish_local_only(
                    job_id,
                    engine,
                    local_report_rel,
                    Some(&target_repo),
                    Some(vis),
                    "repo_visibility_unknown",
                )
                .await?;
            return Ok(ApprovalPublishResult {
                job,
                outcome: "completed".into(),
                target_repo: Some(target_repo),
                visibility: Some(vis),
                issue_number: None,
                issue_url: None,
                local_only: true,
                local_report_path: Some(local_report_rel.to_string()),
            });
        }

        // GATE 2.3 — Allowlisted rendering (verified visibility!) + sanitization blocklist scan.
        let (title, body, has_diff) = match pinned_approval {
            Some((_, _, approved_title, approved_body)) => {
                // Re-render under verified visibility & current policy; fail closed (`Conflict`)
                // whenever content drifts from what the Owner approved, EXCEPT strict public-repo
                // diff narrowing (when removing `## Proposed Diff` under `include_proposed_diff_public=false`
                // accounts for the entire difference).
                let (rendered_title, rendered_body, rendered_diff) =
                    render_allowlisted_issue(incident, report, vis, policy);
                if rendered_title == approved_title && rendered_body == approved_body {
                    (approved_title, approved_body, rendered_diff)
                } else if vis == RepoVisibility::Public
                    && !policy.include_proposed_diff_public
                    && !rendered_diff
                {
                    let mut with_diff_policy = policy.clone();
                    with_diff_policy.include_proposed_diff_public = true;
                    let (alt_title, alt_body, _) =
                        render_allowlisted_issue(incident, report, vis, &with_diff_policy);
                    if alt_title == approved_title && alt_body == approved_body {
                        (rendered_title, rendered_body, false)
                    } else {
                        self.release_active_slot(job_id, &incident.fault_fingerprint).await;
                        let _ = self
                            .finish_local_only(
                                job_id,
                                engine,
                                local_report_rel,
                                Some(&target_repo),
                                Some(vis),
                                "approval_content_drifted",
                            )
                            .await;
                        return Err(DiagnoseError::Conflict(
                            "approved issue content drifted under current policy/visibility; kept local-only".into(),
                        ));
                    }
                } else {
                    self.release_active_slot(job_id, &incident.fault_fingerprint).await;
                    let _ = self
                        .finish_local_only(
                            job_id,
                            engine,
                            local_report_rel,
                            Some(&target_repo),
                            Some(vis),
                            "approval_content_drifted",
                        )
                        .await;
                    return Err(DiagnoseError::Conflict(
                        "approved issue content drifted under current policy/visibility; kept local-only".into(),
                    ));
                }
            }
            None => render_allowlisted_issue(incident, report, vis, policy),
        };
        if let Err(hits) = scan_sanitized_issue_payload(&title, &body) {
            self.release_active_slot(job_id, &incident.fault_fingerprint).await;
            let meta = self
                .merge_job_metadata(
                    job_id,
                    json!({
                        "outcome": "privacy_blocked",
                        "engine": engine.as_str(),
                        "target_repo": target_repo,
                        "visibility": vis.as_str(),
                        "sanitization_passed": false,
                        "sanitization_hits": hits,
                        "local_only": true,
                        "local_report_path": local_report_rel,
                    }),
                )
                .await;
            let job = self
                .jobs
                .update(
                    job_id,
                    JobUpdate {
                        status: Some(JobStatus::Failed),
                        stage: Some(Some("Privacy blocked".into())),
                        progress_pct: Some(Some(100)),
                        error: Some(Some(format!(
                            "sanitization gate blocked GitHub publication: {}",
                            hits.join(", ")
                        ))),
                        metadata: Some(meta),
                        ..Default::default()
                    },
                )
                .await?;
            return Ok(ApprovalPublishResult {
                job,
                outcome: "privacy_blocked".into(),
                target_repo: Some(target_repo),
                visibility: Some(vis),
                issue_number: None,
                issue_url: None,
                local_only: true,
                local_report_path: Some(local_report_rel.to_string()),
            });
        }

        let _ = self
            .jobs
            .update(
                job_id,
                JobUpdate {
                    stage: Some(Some("Filing issue".into())),
                    progress_pct: Some(Some(92)),
                    ..Default::default()
                },
            )
            .await;

        // GATE 3 — Atomic idempotent dedup & publication under host ledger.
        let existing_res = self
            .github
            .find_open_issue_by_fingerprint(&target_repo, &incident.fault_fingerprint)
            .await;
        let existing = match existing_res {
            Ok(opt) => opt,
            Err(e) => {
                return self
                    .finish_publish_failed(job_id, &incident.fault_fingerprint, &target_repo, vis, local_report_rel, &e)
                    .await;
            }
        };

        if let Some(open_issue) = existing {
            let comment_now = self.now_ms().await;
            let cooldown_ms = policy.dedup_comment_cooldown_s.saturating_mul(1000);
            let pub_key = published_record_key(&target_repo, &incident.fault_fingerprint, open_issue.number);
            let within_cooldown = {
                let ledger = self.ledger.lock().await;
                ledger
                    .published_by_fingerprint
                    .get(&pub_key)
                    .is_some_and(|rec| comment_now.saturating_sub(rec.last_comment_ms) < cooldown_ms)
            };

            let (issue_url, occurrences) = if within_cooldown {
                let mut ledger = self.ledger.lock().await;
                let occ = ledger
                    .published_by_fingerprint
                    .entry(pub_key.clone())
                    .and_modify(|r| r.occurrences = r.occurrences.saturating_add(1))
                    .or_insert(PublishedIssueRecord {
                        repo: target_repo.clone(),
                        issue_number: open_issue.number,
                        issue_url: open_issue.html_url.clone(),
                        last_comment_ms: comment_now,
                        occurrences: 1,
                    })
                    .occurrences;
                ledger.prune_and_bound(comment_now, false);
                remove_active_slot_for_job(&mut ledger, job_id, &incident.fault_fingerprint);
                let _ = persist_ledger(&self.layout, &ledger);
                (open_issue.html_url.clone(), occ)
            } else {
                let comment_body = format!(
                    "{}\n\nNew occurrence recorded (`{}`): `{}` (`{}`).",
                    fingerprint_marker(&incident.fault_fingerprint),
                    incident.incident_id,
                    incident.primary_code,
                    incident.metrics_summary
                );
                if let Err(hits) = scan_sanitized_issue_payload("occurrence", &comment_body) {
                    return self
                        .finish_publish_failed(
                            job_id,
                            &incident.fault_fingerprint,
                            &target_repo,
                            vis,
                            local_report_rel,
                            &format!("occurrence comment failed sanitization: {}", hits.join(", ")),
                        )
                        .await;
                }
                // Atomically claim the non-cancellable commit phase under `JobStore`'s mutex so
                // `cancel(job_id)` and `comment_issue(...)` can NEVER both succeed!
                if !self.jobs.begin_publish_commit(job_id).await.unwrap_or(false) {
                    return self
                        .finish_cancelled_before_publish(
                            job_id,
                            &incident.fault_fingerprint,
                            local_report_rel,
                        )
                        .await;
                }
                let commented = match self
                    .github
                    .comment_issue(&target_repo, open_issue.number, &comment_body)
                    .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        self.jobs.end_publish_commit(job_id).await;
                        return self
                            .finish_publish_failed(
                                job_id,
                                &incident.fault_fingerprint,
                                &target_repo,
                                vis,
                                local_report_rel,
                                &e,
                            )
                            .await;
                    }
                };
                // Keep `committing_jobs` held until `jobs.update(JobStatus::Succeeded)` commits
                // durably (`JobStore::update` clears `committing_jobs` atomically on terminal state)!
                #[cfg(test)]
                self.hit_post_github_write_barrier().await;
                let commented_now = self.now_ms().await;
                let mut ledger = self.ledger.lock().await;
                let occ = ledger
                    .published_by_fingerprint
                    .entry(pub_key)
                    .and_modify(|r| {
                        r.repo = target_repo.clone();
                        r.issue_number = open_issue.number;
                        r.issue_url = open_issue.html_url.clone();
                        r.last_comment_ms = commented_now;
                        r.occurrences = r.occurrences.saturating_add(1);
                    })
                    .or_insert(PublishedIssueRecord {
                        repo: target_repo.clone(),
                        issue_number: open_issue.number,
                        issue_url: open_issue.html_url.clone(),
                        last_comment_ms: commented_now,
                        occurrences: 2,
                    })
                    .occurrences;
                ledger.prune_and_bound(commented_now, false);
                remove_active_slot_for_job(&mut ledger, job_id, &incident.fault_fingerprint);
                let _ = persist_ledger(&self.layout, &ledger);
                let url = if commented.html_url.is_empty() {
                    open_issue.html_url.clone()
                } else {
                    commented.html_url
                };
                (url, occ)
            };

            let meta = self
                .merge_job_metadata(
                    job_id,
                    json!({
                        "outcome": "completed",
                        "engine": engine.as_str(),
                        "target_repo": target_repo,
                        "target_repo_class": repo_class.as_str(),
                        "visibility": vis.as_str(),
                        "sanitization_passed": true,
                        "issue_number": open_issue.number,
                        "issue_url": issue_url,
                        "occurrences": occurrences,
                        "deduped_comment": !within_cooldown,
                        "deduped_cooldown": within_cooldown,
                        "has_proposed_diff": has_diff,
                        "local_only": false,
                        "local_report_path": local_report_rel,
                    }),
                )
                .await;
            let job = match self
                .jobs
                .update(
                    job_id,
                    JobUpdate {
                        status: Some(JobStatus::Succeeded),
                        stage: Some(Some(format!("Updated #{}", open_issue.number))),
                        progress_pct: Some(Some(100)),
                        metadata: Some(meta),
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(j) => j,
                Err(e) => {
                    // Intentionally keep `committing_jobs` held so caller's recovery `jobs.update(Succeeded)`
                    // completes atomically without racing a concurrent `cancel()`!
                    return Err(DiagnoseError::ConfirmedPublishPersistFailed {
                        issue_number: open_issue.number,
                        issue_url,
                        detail: e.to_string(),
                    });
                }
            };
            return Ok(ApprovalPublishResult {
                job,
                outcome: "completed".into(),
                target_repo: Some(target_repo),
                visibility: Some(vis),
                issue_number: Some(open_issue.number),
                issue_url: Some(issue_url),
                local_only: false,
                local_report_path: Some(local_report_rel.to_string()),
            });
        }

        // No open issue: atomically claim non-cancellable commit phase under `JobStore`'s mutex
        // FIRST so `cancel(job_id)` and quota reservation / `create_issue(...)` can NEVER race!
        if !self.jobs.begin_publish_commit(job_id).await.unwrap_or(false) {
            return self
                .finish_cancelled_before_publish(
                    job_id,
                    &incident.fault_fingerprint,
                    local_report_rel,
                )
                .await;
        }
        let reserved_day: String;
        {
            let mut ledger = self.ledger.lock().await;
            let reserve_now = self.now_ms().await;
            ledger.roll_day_buckets(reserve_now);
            if ledger.issues_opened_today >= policy.max_issues_per_day {
                remove_active_slot_for_job(&mut ledger, job_id, &incident.fault_fingerprint);
                let _ = persist_ledger(&self.layout, &ledger);
                drop(ledger);
                self.jobs.end_publish_commit(job_id).await;
                let job = self
                    .finish_local_only(
                        job_id,
                        engine,
                        local_report_rel,
                        Some(&target_repo),
                        Some(vis),
                        "daily_issue_quota_exhausted",
                    )
                    .await?;
                return Ok(ApprovalPublishResult {
                    job,
                    outcome: "completed".into(),
                    target_repo: Some(target_repo),
                    visibility: Some(vis),
                    issue_number: None,
                    issue_url: None,
                    local_only: true,
                    local_report_path: Some(local_report_rel.to_string()),
                });
            }
            reserved_day = ledger.issues_day_utc.clone();
            ledger.issues_opened_today = ledger.issues_opened_today.saturating_add(1);
            if let Err(e) = persist_ledger(&self.layout, &ledger) {
                ledger.issues_opened_today = ledger.issues_opened_today.saturating_sub(1);
                drop(ledger);
                self.jobs.end_publish_commit(job_id).await;
                return self
                    .finish_publish_failed(
                        job_id,
                        &incident.fault_fingerprint,
                        &target_repo,
                        vis,
                        local_report_rel,
                        &format!("failed to durably reserve daily issue quota before POST: {e:#}"),
                    )
                    .await;
            }
        }

        let labels = vec![DIAGNOSE_LABEL.to_string()];
        let created = match self.github.create_issue(&target_repo, &title, &body, &labels).await {
            Ok(c) => c,
            Err(e) => {
                // Only roll back the reserved quota slot on definite pre-flight errors (zero HTTP sent)
                // within the same UTC day. On any transport/timeout/HTTP failure where GitHub may have
                // created the issue, keep the durable quota reservation intact across retries/restarts!
                let preflight_no_http = e.starts_with("missing host-only")
                    || e.starts_with("invalid GitHub repository slug");
                if preflight_no_http {
                    let mut ledger = self.ledger.lock().await;
                    if ledger.issues_day_utc == reserved_day {
                        ledger.issues_opened_today = ledger.issues_opened_today.saturating_sub(1);
                        let _ = persist_ledger(&self.layout, &ledger);
                    }
                }
                self.jobs.end_publish_commit(job_id).await;
                return self
                    .finish_publish_failed(
                        job_id,
                        &incident.fault_fingerprint,
                        &target_repo,
                        vis,
                        local_report_rel,
                        &e,
                    )
                    .await;
            }
        };
        // Keep `committing_jobs` held through `jobs.update(JobStatus::Succeeded)` so no late
        // `cancel()` can slip in between `create_issue` returning and durable job completion!
        #[cfg(test)]
        self.hit_post_github_write_barrier().await;
        let mut ledger_persist_warn = false;
        {
            let mut ledger = self.ledger.lock().await;
            let commit_now = self.now_ms().await;
            ledger.roll_day_buckets(commit_now);
            let pub_key = published_record_key(&target_repo, &incident.fault_fingerprint, created.number);
            ledger.published_by_fingerprint.insert(
                pub_key,
                PublishedIssueRecord {
                    repo: target_repo.clone(),
                    issue_number: created.number,
                    issue_url: created.html_url.clone(),
                    last_comment_ms: commit_now,
                    occurrences: 1,
                },
            );
            ledger.prune_and_bound(commit_now, false);
            remove_active_slot_for_job(&mut ledger, job_id, &incident.fault_fingerprint);
            if let Err(e) = persist_ledger(&self.layout, &ledger) {
                // GitHub ALREADY confirmed issue creation (`created.number` & `created.html_url`):
                // NEVER report `local_only: true` or discard the confirmed issue URL!
                eprintln!(
                    "alex-serve diagnose: issue #{} created for {job_id} but committing ledger failed: {e:#}",
                    created.number
                );
                ledger_persist_warn = true;
            }
        }

        let meta = self
            .merge_job_metadata(
                job_id,
                json!({
                    "outcome": "completed",
                    "engine": engine.as_str(),
                    "target_repo": target_repo,
                    "target_repo_class": repo_class.as_str(),
                    "visibility": vis.as_str(),
                    "sanitization_passed": true,
                    "issue_number": created.number,
                    "issue_url": created.html_url,
                    "occurrences": 1,
                    "has_proposed_diff": has_diff,
                    "local_only": false,
                    "local_report_path": local_report_rel,
                    "ledger_persist_warning": ledger_persist_warn,
                }),
            )
            .await;
        let stage_label = if ledger_persist_warn {
            format!("Filed #{} (ledger warn)", created.number)
        } else {
            format!("Filed #{}", created.number)
        };
        let job = match self
            .jobs
            .update(
                job_id,
                JobUpdate {
                    status: Some(JobStatus::Succeeded),
                    stage: Some(Some(stage_label)),
                    progress_pct: Some(Some(100)),
                    metadata: Some(meta),
                    ..Default::default()
                },
            )
            .await
        {
            Ok(j) => j,
            Err(e) => {
                // Intentionally keep `committing_jobs` held so caller's recovery `jobs.update(Succeeded)`
                // completes atomically without racing a concurrent `cancel()`!
                return Err(DiagnoseError::ConfirmedPublishPersistFailed {
                    issue_number: created.number,
                    issue_url: created.html_url,
                    detail: e.to_string(),
                });
            }
        };

        Ok(ApprovalPublishResult {
            job,
            outcome: "completed".into(),
            target_repo: Some(target_repo),
            visibility: Some(vis),
            issue_number: Some(created.number),
            issue_url: Some(created.html_url),
            local_only: false,
            local_report_path: Some(local_report_rel.to_string()),
        })
    }

    async fn finish_local_only(
        &self,
        job_id: &str,
        engine: DiagnoseEngine,
        local_report_rel: &str,
        target_repo: Option<&str>,
        visibility: Option<RepoVisibility>,
        reason: &str,
    ) -> Result<AlexJob, DiagnoseError> {
        let meta = self
            .merge_job_metadata(
                job_id,
                json!({
                    "outcome": "completed",
                    "engine": engine.as_str(),
                    "target_repo": target_repo,
                    "visibility": visibility.map(|v| v.as_str()),
                    "local_only": true,
                    "local_fallback_reason": reason,
                    "local_report_path": local_report_rel,
                }),
            )
            .await;
        self.jobs
            .update(
                job_id,
                JobUpdate {
                    status: Some(JobStatus::Succeeded),
                    stage: Some(Some("Completed (local only)".into())),
                    progress_pct: Some(Some(100)),
                    metadata: Some(meta),
                    ..Default::default()
                },
            )
            .await
            .map_err(Into::into)
    }

    async fn is_job_cancelled(&self, job_id: &str) -> bool {
        matches!(
            self.jobs.get(job_id).await,
            None | Some(AlexJob {
                status: JobStatus::Cancelled,
                ..
            })
        )
    }

    async fn finish_cancelled_before_publish(
        &self,
        job_id: &str,
        fingerprint: &str,
        local_report_rel: &str,
    ) -> Result<ApprovalPublishResult, DiagnoseError> {
        self.release_active_slot(job_id, fingerprint).await;
        let job = self
            .jobs
            .get(job_id)
            .await
            .ok_or_else(|| DiagnoseError::NotFound(format!("job `{job_id}` not found")))?;
        Ok(ApprovalPublishResult {
            job,
            outcome: "cancelled".into(),
            target_repo: None,
            visibility: None,
            issue_number: None,
            issue_url: None,
            local_only: true,
            local_report_path: Some(local_report_rel.to_string()),
        })
    }

    async fn finish_publish_failed(
        &self,
        job_id: &str,
        fingerprint: &str,
        target_repo: &str,
        visibility: RepoVisibility,
        local_report_rel: &str,
        err_msg: &str,
    ) -> Result<ApprovalPublishResult, DiagnoseError> {
        self.release_active_slot(job_id, fingerprint).await;
        eprintln!("alex-serve diagnose: publish failed for {job_id}: {err_msg}");
        let safe_err = public_publish_error_summary(err_msg).to_string();
        let meta = self
            .merge_job_metadata(
                job_id,
                json!({
                    "outcome": "publish_failed",
                    "target_repo": target_repo,
                    "visibility": visibility.as_str(),
                    "local_only": true,
                    "local_report_path": local_report_rel,
                }),
            )
            .await;
        let job = self
            .jobs
            .update(
                job_id,
                JobUpdate {
                    status: Some(JobStatus::Failed),
                    stage: Some(Some("Publish failed".into())),
                    progress_pct: Some(Some(100)),
                    error: Some(Some(safe_err)),
                    metadata: Some(meta),
                    ..Default::default()
                },
            )
            .await?;
        Ok(ApprovalPublishResult {
            job,
            outcome: "publish_failed".into(),
            target_repo: Some(target_repo.to_string()),
            visibility: Some(visibility),
            issue_number: None,
            issue_url: None,
            local_only: true,
            local_report_path: Some(local_report_rel.to_string()),
        })
    }

    async fn record_worker_timeout(
        &self,
        job_id: &str,
        fingerprint: &str,
        engine: DiagnoseEngine,
        max_wall_s: u64,
    ) {
        let now = self.now_ms().await;
        {
            let mut ledger = self.ledger.lock().await;
            self.running_workers.lock().await.remove(job_id);
            remove_active_slot_for_job(&mut ledger, job_id, fingerprint);
            ledger.consecutive_failures = ledger.consecutive_failures.saturating_add(1);
            if ledger.consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD {
                ledger.circuit_open_until_ms = Some(now.saturating_add(CIRCUIT_BREAKER_COOLDOWN_MS));
            }
            let _ = persist_ledger(&self.layout, &ledger);
        }
        let meta = self
            .merge_job_metadata(
                job_id,
                json!({
                    "outcome": "timed_out",
                    "engine": engine.as_str(),
                }),
            )
            .await;
        let _ = self
            .jobs
            .update(
                job_id,
                JobUpdate {
                    status: Some(JobStatus::Failed),
                    stage: Some(Some("Timed out".into())),
                    error: Some(Some(format!(
                        "diagnose worker `{}` exceeded {max_wall_s}s wall-clock cap",
                        engine.as_str()
                    ))),
                    metadata: Some(meta),
                    ..Default::default()
                },
            )
            .await;
    }

    async fn record_worker_failure(&self, job_id: &str, fingerprint: &str, reason: &str) {
        let now = self.now_ms().await;
        {
            let mut ledger = self.ledger.lock().await;
            self.running_workers.lock().await.remove(job_id);
            remove_active_slot_for_job(&mut ledger, job_id, fingerprint);
            ledger.consecutive_failures = ledger.consecutive_failures.saturating_add(1);
            if ledger.consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD {
                ledger.circuit_open_until_ms = Some(now.saturating_add(CIRCUIT_BREAKER_COOLDOWN_MS));
            }
            let _ = persist_ledger(&self.layout, &ledger);
        }
        let meta = self
            .merge_job_metadata(
                job_id,
                json!({
                    "outcome": "failed",
                }),
            )
            .await;
        eprintln!("alex-serve diagnose: worker failed for {job_id}: {reason}");
        let safe_reason = public_worker_error_summary(reason).to_string();
        let _ = self
            .jobs
            .update(
                job_id,
                JobUpdate {
                    status: Some(JobStatus::Failed),
                    stage: Some(Some("Failed".into())),
                    error: Some(Some(safe_reason)),
                    metadata: Some(meta),
                    ..Default::default()
                },
            )
            .await;
    }

    async fn release_active_slot(&self, job_id: &str, fingerprint: &str) {
        let mut ledger = self.ledger.lock().await;
        if remove_active_slot_for_job(&mut ledger, job_id, fingerprint) {
            let _ = persist_ledger(&self.layout, &ledger);
        }
    }

    /// Transition expired `awaiting_approval` jobs to `Failed` in `JobStore` BEFORE new admission
    /// so freed global job slots are immediately available at capacity (`MAX_ACTIVE_JOBS`), and
    /// return ONLY those pairs whose `JobStore` finalization succeeded (or were already terminal /
    /// absent), keeping any transient failure retryable on the next trigger!
    async fn finalize_expired_approvals(
        &self,
        expired: &[(String, String)],
    ) -> Vec<(String, String)> {
        let mut finalized = Vec::with_capacity(expired.len());
        for (jid, fp) in expired {
            self.live_tokens.lock().await.remove(jid);
            let meta = self
                .merge_job_metadata(jid, json!({ "outcome": "approval_expired" }))
                .await;
            match self
                .jobs
                .update(
                    jid,
                    JobUpdate {
                        status: Some(JobStatus::Failed),
                        stage: Some(Some("Approval expired".into())),
                        error: Some(Some(
                            "single-use approval token expired (15-min TTL)".into(),
                        )),
                        metadata: Some(meta),
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(_) | Err(JobError::NotFound(_)) | Err(JobError::Conflict(_)) => {
                    finalized.push((jid.clone(), fp.clone()));
                }
                Err(_) => {
                    // Transient persistence error: keep unconsumed so next trigger retries!
                }
            }
        }
        finalized
    }

    /// Release pending approval & active slot when a diagnostic job is cancelled via
    /// `POST /_alex/jobs/:id/cancel`. Checks `running_workers` strictly UNDER the `ledger` lock
    /// (consistent `ledger -> running_workers` lock order) so a `job.created` cancel event can
    /// NEVER observe a stale "not running" state while a worker is being registered or tearing down!
    pub async fn on_job_cancelled(&self, job_id: &str) {
        self.live_tokens.lock().await.remove(job_id);
        let mut ledger = self.ledger.lock().await;
        let worker_still_running = self.running_workers.lock().await.contains(job_id);
        let mut changed = false;
        if let Some(rec) = ledger.pending_approvals.get_mut(job_id)
            && !rec.consumed
        {
            rec.consumed = true;
            changed = true;
        }
        if !worker_still_running {
            ledger.active_by_fingerprint.retain(|_, slot| {
                let keep = slot.job_id != job_id;
                if !keep {
                    changed = true;
                }
                keep
            });
        }
        if changed {
            let _ = persist_ledger(&self.layout, &ledger);
        }
    }

    fn save_local_snapshot_only(&self, incident: &IncidentSnapshot) -> Result<()> {
        let safe_id = sanitize_incident_dir_name(&incident.incident_id);
        let uniq = &uuid::Uuid::new_v4().simple().to_string()[..12];
        let snap_dir = format!("{safe_id}-snap-{uniq}");
        ensure_confined_dir(&self.layout.root, &["runtime", "incidents", &snap_dir], Some(0o700))?;
        let snap_bytes = serde_json::to_vec_pretty(incident)?;
        write_confined_atomic(
            &self.layout.root,
            &format!("runtime/incidents/{snap_dir}/snapshot.json"),
            &snap_bytes,
            0o600,
        )
    }

    async fn merge_job_metadata(&self, job_id: &str, patch: Value) -> Value {
        let mut base = self
            .jobs
            .get(job_id)
            .await
            .map(|j| j.metadata)
            .unwrap_or_else(|| json!({}));
        if let (Some(dst), Some(src)) = (base.as_object_mut(), patch.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
            // Enforce strict serialized metadata budget well below `JobStore`'s 8 KiB cap.
            if serde_json::to_vec(&Value::Object(dst.clone()))
                .map(|b| b.len())
                .unwrap_or(usize::MAX)
                > MAX_JOB_METADATA_SERIALIZED_BYTES
            {
                dst.remove("suspected_locations");
            }
            if serde_json::to_vec(&Value::Object(dst.clone()))
                .map(|b| b.len())
                .unwrap_or(usize::MAX)
                > MAX_JOB_METADATA_SERIALIZED_BYTES
            {
                dst.remove("title");
                dst.remove("sanitization_hits");
            }
            // Hard final fallback: retain strictly bounded core operational keys with explicit
            // per-field string caps AND re-verify final serialized size <= 7 KiB!
            if serde_json::to_vec(&Value::Object(dst.clone()))
                .map(|b| b.len())
                .unwrap_or(usize::MAX)
                > MAX_JOB_METADATA_SERIALIZED_BYTES
            {
                let mut minimal = serde_json::Map::new();
                for (key, max_str_bytes) in [
                    ("outcome", 64usize),
                    ("engine", 64),
                    ("mode", 32),
                    ("local_only", 32),
                    ("local_fallback_reason", 256),
                    ("local_report_path", 256),
                    ("issue_number", 32),
                    ("issue_url", 512),
                    ("target_repo", 128),
                    ("visibility", 32),
                    ("ledger_persist_warning", 256),
                ] {
                    if let Some(v) = dst.get(key) {
                        let bounded = match v {
                            Value::String(s) => Value::String(truncate_utf8_bytes_clean(s, max_str_bytes)),
                            Value::Bool(_) | Value::Number(_) | Value::Null => v.clone(),
                            _ => continue,
                        };
                        minimal.insert(key.to_string(), bounded);
                    }
                }
                if serde_json::to_vec(&Value::Object(minimal.clone()))
                    .map(|b| b.len())
                    .unwrap_or(usize::MAX)
                    > MAX_JOB_METADATA_SERIALIZED_BYTES
                {
                    minimal.retain(|k, _| matches!(k.as_str(), "outcome" | "engine" | "local_only" | "issue_number"));
                }
                *dst = minimal;
            }
        }
        base
    }
}

fn published_record_key(repo: &str, fingerprint: &str, issue_number: u64) -> String {
    format!("{repo}\u{1f}{fingerprint}\u{1f}{issue_number}")
}

fn truncate_utf8_bytes_clean(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn bounded_title_for_metadata(title: &str) -> String {
    truncate_utf8_bytes_clean(title.trim(), MAX_META_TITLE_BYTES)
}

fn bounded_suspected_locations_for_metadata(locs: &[SuspectedLocation]) -> Value {
    let items: Vec<Value> = locs
        .iter()
        .take(MAX_META_SUSPECTED_LOCATIONS)
        .map(|loc| {
            json!({
                "file": truncate_utf8_bytes_clean(&loc.file, MAX_META_LOCATION_FIELD_BYTES),
                "line": loc.line,
                "reason": truncate_utf8_bytes_clean(&loc.reason, MAX_META_LOCATION_FIELD_BYTES),
            })
        })
        .collect();
    Value::Array(items)
}

fn remove_active_slot_for_job(
    ledger: &mut IncidentsLedger,
    job_id: &str,
    fingerprint: &str,
) -> bool {
    if ledger
        .active_by_fingerprint
        .get(fingerprint)
        .is_some_and(|slot| slot.job_id == job_id)
    {
        ledger.active_by_fingerprint.remove(fingerprint);
        true
    } else {
        false
    }
}

fn extract_json_object_slice(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(start) = trimmed.find('{')
        && let Some(end) = trimmed.rfind('}')
        && end >= start
    {
        return &trimmed[start..=end];
    }
    trimmed
}

fn load_policy_or_default(layout: &AlexVolumeLayout) -> Result<DiagnosePolicy> {
    let Some(bytes) = read_confined_regular_optional(&layout.root, "runtime/diagnose_policy.json")?
    else {
        return Ok(DiagnosePolicy::default());
    };
    let mut parsed: DiagnosePolicy = serde_json::from_slice(&bytes)
        .context("parsing /alex/runtime/diagnose_policy.json")?;
    parsed.normalize();
    parsed
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid /alex/runtime/diagnose_policy.json: {e}"))?;
    Ok(parsed)
}

fn load_ledger_or_default(layout: &AlexVolumeLayout) -> Result<IncidentsLedger> {
    let Some(bytes) = read_confined_regular_optional(&layout.root, "runtime/incidents/ledger.json")?
    else {
        return Ok(IncidentsLedger::default());
    };
    let mut parsed: IncidentsLedger = serde_json::from_slice(&bytes)
        .context("parsing /alex/runtime/incidents/ledger.json")?;
    if parsed.schema != INCIDENTS_LEDGER_SCHEMA_V1 {
        bail!("invalid incidents ledger schema `{}`", parsed.schema);
    }
    // Migrate legacy fingerprint-only `published_by_fingerprint` keys cleanly to composite
    // `(repo, fingerprint, issue_number)` keys on load!
    let legacy_keys: Vec<String> = parsed
        .published_by_fingerprint
        .keys()
        .filter(|k| !k.contains('\u{1f}'))
        .cloned()
        .collect();
    for old_fp in legacy_keys {
        if let Some(rec) = parsed.published_by_fingerprint.remove(&old_fp) {
            let new_key = published_record_key(&rec.repo, &old_fp, rec.issue_number);
            parsed.published_by_fingerprint.entry(new_key).or_insert(rec);
        }
    }
    Ok(parsed)
}

fn persist_ledger(layout: &AlexVolumeLayout, ledger: &IncidentsLedger) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(ledger)?;
    write_confined_atomic(
        &layout.root,
        "runtime/incidents/ledger.json",
        &bytes,
        0o600,
    )
}

fn purge_expired_incident_dirs(
    layout: &AlexVolumeLayout,
    now_ms: u64,
    protected_dir_names: &HashSet<String>,
) -> Result<()> {
    let Ok(rd) = std::fs::read_dir(&layout.incidents_dir) else {
        return Ok(());
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if let Some(name) = entry.file_name().to_str()
            && protected_dir_names.contains(name)
        {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) else {
            continue;
        };
        let mtime_ms = dur.as_millis() as u64;
        if now_ms.saturating_sub(mtime_ms) > INCIDENT_LOCAL_TTL_MS {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
    Ok(())
}

fn sanitize_incident_dir_name(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(36)
        .collect();
    if clean.is_empty() {
        format!("inc-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
    } else {
        clean
    }
}

/// Build a globally unique, durable per-run incident directory name keyed by both `incident_id`
/// and `job_id` so restarting the daemon (which resets in-memory incident sequences) can never
/// overwrite or race an earlier run's persisted `snapshot.json` / `report.md`.
fn incident_run_dir_name(incident_id: &str, job_id: &str) -> String {
    let safe_inc = sanitize_incident_dir_name(incident_id);
    let safe_job: String = job_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(40)
        .collect();
    if safe_job.is_empty() {
        format!("{safe_inc}-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
    } else {
        format!("{safe_inc}-{safe_job}")
    }
}

fn clean_single_line(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Map raw internal worker errors strictly to a closed allowlist of public summaries for
/// `AlexJob.error` and `jobs.jsonl` so host filesystem paths, internal URLs, and raw parser
/// snippets can NEVER leak into serialized job state (full detail stays in host logs only).
fn public_worker_error_summary(raw: &str) -> &'static str {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("incident directory") || lower.contains("incident dir") {
        "creating incident directory failed"
    } else if lower.contains("snapshot") {
        "writing incident snapshot failed"
    } else if lower.contains("scratch") {
        "creating ephemeral scratch directory failed"
    } else if lower.contains("report.md") {
        "persisting local report.md failed"
    } else if lower.contains("invalid alex.diagnose_report.v1")
        || lower.contains("unexpected diagnose report schema")
        || lower.contains("diagnose report")
        || lower.contains("report.json")
        || lower.contains("worker output")
    {
        "diagnose worker produced an invalid report"
    } else if lower.contains("exceeded") || lower.contains("timed out") {
        "diagnose worker exceeded wall-clock limit"
    } else {
        "diagnose worker failed"
    }
}

/// Map raw internal GitHub/publish errors strictly to a closed allowlist of public summaries for
/// `AlexJob.error` and `jobs.jsonl` so configured endpoint URLs, hosts, and filesystem paths can
/// NEVER leak into serialized job state (full detail stays in host logs only).
fn public_publish_error_summary(raw: &str) -> &'static str {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("missing host-only") {
        "github publication token not configured"
    } else if lower.contains("invalid github repository slug") {
        "invalid github repository target"
    } else if lower.contains("sanitization") {
        "github occurrence comment blocked by sanitization gate"
    } else if lower.contains("incomplete") || lower.contains("pagination") {
        "github dedup lookup incomplete"
    } else if lower.contains("dedup") {
        "github dedup lookup failed"
    } else if lower.contains("comment_issue") || lower.contains("comment") {
        "github issue comment failed"
    } else if lower.contains("quota") || lower.contains("ledger") {
        "persisting incident ledger failed"
    } else if lower.contains("create_issue") || lower.contains("http ") || lower.contains("transport") {
        "github issue publication transport failed"
    } else {
        "github issue publication failed"
    }
}

fn clean_multiline(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn utc_day_string(ts_ms: u64) -> String {
    let days = ((ts_ms / 1000) as i64).div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{yr:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn mk_temp_layout(tag: &str) -> AlexVolumeLayout {
        let dir = std::env::temp_dir().join(format!(
            "alex-diagnose-test-{tag}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let layout = AlexVolumeLayout::new(dir);
        layout.ensure_dirs().expect("ensure layout dirs");
        layout
    }

    fn mk_incident(id: &str, fp: &str, principal: &str, session: &str) -> IncidentSnapshot {
        IncidentSnapshot {
            incident_id: id.into(),
            fault_fingerprint: fp.into(),
            seq: 1,
            ts_ms: 1_770_000_000_000,
            principal_id: principal.into(),
            session_id: session.into(),
            turn_id: Some("vt_1".into()),
            subsystem: "voice".into(),
            primary_code: "tts_http_error".into(),
            http_status: Some(503),
            model_route: Some("voice-tts".into()),
            metrics_summary: "tts_http=503 rtf=1.42".into(),
            late_fault: false,
        }
    }

    fn mk_clean_report(scope: SuggestedScope, diff: Option<&str>) -> DiagnoseReportV1 {
        DiagnoseReportV1 {
            schema: DIAGNOSE_REPORT_SCHEMA_V1.into(),
            suggested_scope: scope,
            confidence: 0.91,
            title: "TTS upstream returned HTTP 503 under burst load".into(),
            summary: "Synthesizer returned 503 with elevated RTF during streaming voice turn.".into(),
            suspected_locations: vec![SuspectedLocation {
                file: "plugins/serve/src/live_voice.rs".into(),
                line: Some(412),
                reason: "TTS request lacked bounded backoff on HTTP 503".into(),
            }],
            repro_steps: vec![
                "Open /v1/live session".into(),
                "Trigger back-to-back voice turns".into(),
            ],
            recommended_fix: "Retry idempotent TTS synthesis once on transient 503 within turn deadline.".into(),
            proposed_diff: diff.map(String::from),
        }
    }

    fn owner_scope() -> SessionScope {
        SessionScope {
            role: CallerRole::Owner,
            principal_id: "owner:primary".into(),
            session_id: "sess:main".into(),
        }
    }

    fn operator_scope() -> SessionScope {
        SessionScope {
            role: CallerRole::Operator {
                allowed_sessions: vec!["sess:main".into()],
            },
            principal_id: "op:1".into(),
            session_id: "sess:main".into(),
        }
    }

    struct MockWorker {
        frontier: Vec<CodingAgentId>,
        calls: AtomicUsize,
        engines_used: Mutex<Vec<DiagnoseEngine>>,
        gate: Option<watch::Receiver<bool>>,
        outcome_fn: Box<dyn Fn(usize) -> WorkerRunOutcome + Send + Sync>,
    }

    impl MockWorker {
        fn succeeding(frontier: Vec<CodingAgentId>, report: DiagnoseReportV1) -> Arc<Self> {
            Arc::new(Self {
                frontier,
                calls: AtomicUsize::new(0),
                engines_used: Mutex::new(Vec::new()),
                gate: None,
                outcome_fn: Box::new(move |_| WorkerRunOutcome::Report {
                    report: report.clone(),
                    terminal_id: Some("term-mock".into()),
                }),
            })
        }

        fn gated(frontier: Vec<CodingAgentId>, report: DiagnoseReportV1, gate: watch::Receiver<bool>) -> Arc<Self> {
            Arc::new(Self {
                frontier,
                calls: AtomicUsize::new(0),
                engines_used: Mutex::new(Vec::new()),
                gate: Some(gate),
                outcome_fn: Box::new(move |_| WorkerRunOutcome::Report {
                    report: report.clone(),
                    terminal_id: Some("term-mock".into()),
                }),
            })
        }

        fn failing(frontier: Vec<CodingAgentId>, reason: &'static str) -> Arc<Self> {
            Arc::new(Self {
                frontier,
                calls: AtomicUsize::new(0),
                engines_used: Mutex::new(Vec::new()),
                gate: None,
                outcome_fn: Box::new(move |_| WorkerRunOutcome::Failed {
                    reason: reason.into(),
                    terminal_id: Some("term-mock".into()),
                }),
            })
        }
    }

    impl DiagnoseWorkerRunner for MockWorker {
        fn select_available_frontier_agents<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Vec<CodingAgentId>> + Send + 'a>> {
            Box::pin(async move { self.frontier.clone() })
        }

        fn run_worker<'a>(
            &'a self,
            invocation: DiagnoseWorkerInvocation,
            _cancel_rx: watch::Receiver<bool>,
        ) -> Pin<Box<dyn Future<Output = WorkerRunOutcome> + Send + 'a>> {
            Box::pin(async move {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                self.engines_used.lock().await.push(invocation.engine);
                if let Some(ref g) = self.gate {
                    let mut rx = g.clone();
                    while !*rx.borrow_and_update() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
                (self.outcome_fn)(idx)
            })
        }
    }

    struct MockGitHub {
        vis_map: Mutex<HashMap<String, RepoVisibility>>,
        existing_by_fp: Mutex<HashMap<String, ExistingIssue>>,
        vis_calls: AtomicUsize,
        search_calls: AtomicUsize,
        create_calls: AtomicUsize,
        comment_calls: AtomicUsize,
        created_bodies: Mutex<Vec<(String, String, String)>>,
    }

    impl MockGitHub {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                vis_map: Mutex::new(HashMap::new()),
                existing_by_fp: Mutex::new(HashMap::new()),
                vis_calls: AtomicUsize::new(0),
                search_calls: AtomicUsize::new(0),
                create_calls: AtomicUsize::new(0),
                comment_calls: AtomicUsize::new(0),
                created_bodies: Mutex::new(Vec::new()),
            })
        }

        fn total_calls(&self) -> usize {
            self.vis_calls.load(Ordering::SeqCst)
                + self.search_calls.load(Ordering::SeqCst)
                + self.create_calls.load(Ordering::SeqCst)
                + self.comment_calls.load(Ordering::SeqCst)
        }
    }

    impl GitHubIssueTransport for MockGitHub {
        fn get_repo_visibility<'a>(
            &'a self,
            repo: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<RepoVisibility, String>> + Send + 'a>> {
            Box::pin(async move {
                self.vis_calls.fetch_add(1, Ordering::SeqCst);
                let g = self.vis_map.lock().await;
                Ok(g.get(repo).copied().unwrap_or(RepoVisibility::Unknown))
            })
        }

        fn find_open_issue_by_fingerprint<'a>(
            &'a self,
            _repo: &'a str,
            fingerprint: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<ExistingIssue>, String>> + Send + 'a>> {
            Box::pin(async move {
                self.search_calls.fetch_add(1, Ordering::SeqCst);
                let g = self.existing_by_fp.lock().await;
                Ok(g.get(fingerprint).cloned())
            })
        }

        fn create_issue<'a>(
            &'a self,
            repo: &'a str,
            title: &'a str,
            body: &'a str,
            _labels: &'a [String],
        ) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
            Box::pin(async move {
                let n = self.create_calls.fetch_add(1, Ordering::SeqCst) as u64 + 100;
                self.created_bodies
                    .lock()
                    .await
                    .push((repo.to_string(), title.to_string(), body.to_string()));
                Ok(PublishedIssueRef {
                    number: n,
                    html_url: format!("https://github.com/{repo}/issues/{n}"),
                    commented: false,
                })
            })
        }

        fn comment_issue<'a>(
            &'a self,
            repo: &'a str,
            issue_number: u64,
            _body: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
            Box::pin(async move {
                self.comment_calls.fetch_add(1, Ordering::SeqCst);
                Ok(PublishedIssueRef {
                    number: issue_number,
                    html_url: format!("https://github.com/{repo}/issues/{issue_number}#comment-1"),
                    commented: true,
                })
            })
        }
    }

    async fn wait_for_job_stage_or_terminal(jobs: &JobStore, job_id: &str, want_outcome: &str) -> AlexJob {
        for _ in 0..200 {
            if let Some(j) = jobs.get(job_id).await {
                if j.metadata.get("outcome").and_then(Value::as_str) == Some(want_outcome)
                    || j.status.is_terminal()
                {
                    return j;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for job {job_id} to reach outcome `{want_outcome}`");
    }

    // Release-blocking test #1: Recursive-fault suppression (`DiagnoseWorkflow` spans never re-trigger).
    #[tokio::test]
    async fn recursive_fault_suppression_blocks_diagnose_workflow_provenance() {
        let layout = mk_temp_layout("recursive");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        let out = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-rec-1", "fp-rec-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::DiagnoseWorkflow { depth: 1 },
                scope: owner_scope(),
            })
            .await
            .unwrap();

        assert!(matches!(out, DiagnoseTriggerOutcome::SuppressedRecursive { .. }));
        assert_eq!(worker.calls.load(Ordering::SeqCst), 0);
        assert_eq!(gh.total_calls(), 0);
        assert!(jobs.list(Some(JobKind::DiagnoseIncident), None).await.is_empty());
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // Release-blocking test #2: Daily budget exhaustion & 3-consecutive-failure circuit breaker.
    #[tokio::test]
    async fn daily_budget_and_circuit_breaker_exhaustion() {
        let layout = mk_temp_layout("budget-cb");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::failing(vec![], "simulated worker crash");
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        // Part A: 3 consecutive failures trip the 30-min circuit breaker.
        let t0: u64 = 1_770_000_000_000;
        mgr.set_test_clock_ms(Some(t0)).await;
        for i in 1..=3 {
            let res = mgr
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: mk_incident(&format!("inc-cb-{i}"), &format!("fp-cb-{i}"), "owner:primary", "sess:main"),
                    provenance: SpanProvenance::UserTurn,
                    scope: owner_scope(),
                })
                .await
                .unwrap();
            let DiagnoseTriggerOutcome::Started { job_id, .. } = res else {
                panic!("expected Started on failure {i}");
            };
            let j = wait_for_job_stage_or_terminal(&jobs, &job_id, "failed").await;
            assert_eq!(j.status, JobStatus::Failed);
        }
        let tripped = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-cb-4", "fp-cb-4", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(matches!(tripped, DiagnoseTriggerOutcome::CircuitBreakerOpen { .. }));
        assert_eq!(worker.calls.load(Ordering::SeqCst), 3, "open circuit breaker must run 0 workers");

        // Advance clock past 30-min cooldown AND set max_diagnose_runs_per_day = 4 so 4th runs, 5th hits daily budget!
        let mut pol = mgr.get_policy().await;
        pol.max_diagnose_runs_per_day = 4;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();
        mgr.set_test_clock_ms(Some(t0 + CIRCUIT_BREAKER_COOLDOWN_MS + 1000)).await;

        let recovered = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-cb-5", "fp-cb-5", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        let DiagnoseTriggerOutcome::Started { job_id, .. } = recovered else {
            panic!("expected Started after circuit cooldown");
        };
        let _ = wait_for_job_stage_or_terminal(&jobs, &job_id, "failed").await;

        let exhausted = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-cb-6", "fp-cb-6", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(matches!(
            exhausted,
            DiagnoseTriggerOutcome::DailyBudgetExhausted { runs_today: 4, max_per_day: 4 }
        ));
        assert_eq!(worker.calls.load(Ordering::SeqCst), 4);
        assert_eq!(gh.total_calls(), 0);
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // Release-blocking test #3: Concurrent duplicate fingerprint collapse & bounded queue (<= 4).
    #[tokio::test]
    async fn concurrent_duplicate_fingerprint_collapse_and_bounded_queue() {
        let layout = mk_temp_layout("dedup-queue");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let (gate_tx, gate_rx) = watch::channel(false);
        let worker = MockWorker::gated(vec![], mk_clean_report(SuggestedScope::Harness, None), gate_rx);
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Off;
        pol.max_diagnose_runs_per_day = 10;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        // 1. Two triggers for the SAME fingerprint collapse to 1 active job.
        let r1 = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-dup-1", "fp-same", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: first_id, .. } = r1 else {
            panic!("expected Started");
        };
        let r2 = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-dup-2", "fp-same", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        match r2 {
            DiagnoseTriggerOutcome::DedupedActive { existing_job_id, .. } => {
                assert_eq!(existing_job_id, first_id);
            }
            other => panic!("expected DedupedActive, got {other:?}"),
        }

        // 2. Fill remaining 3 queue slots (total 4), then 5th distinct fingerprint hits QueueFull!
        for i in 2..=4 {
            let res = mgr
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: mk_incident(&format!("inc-q-{i}"), &format!("fp-q-{i}"), "owner:primary", "sess:main"),
                    provenance: SpanProvenance::UserTurn,
                    scope: owner_scope(),
                })
                .await
                .unwrap();
            assert!(matches!(res, DiagnoseTriggerOutcome::Started { .. }));
        }
        let r5 = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-q-5", "fp-q-5", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(matches!(
            r5,
            DiagnoseTriggerOutcome::QueueFull { active_count: 4, max_queue: 4 }
        ));

        let _ = gate_tx.send(true);
        let _ = wait_for_job_stage_or_terminal(&jobs, &first_id, "completed").await;
        // Wait briefly for the other 3 spawned worker tasks to complete cleanly.
        for _ in 0..50 {
            if worker.calls.load(Ordering::SeqCst) == 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(worker.calls.load(Ordering::SeqCst), 4);
        assert_eq!(gh.total_calls(), 0);
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // Release-blocking test #4: `off` and `confirm` modes prove strictly ZERO GitHub API calls before approval.
    #[tokio::test]
    async fn confirm_and_off_modes_make_zero_github_calls_before_approval() {
        let layout = mk_temp_layout("zero-gh");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        // A) `off` mode: saves local report, ZERO GitHub reads or writes.
        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Off;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();
        let res_off = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-off-1", "fp-off-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: off_jid, .. } = res_off else {
            panic!("expected Started");
        };
        let off_job = wait_for_job_stage_or_terminal(&jobs, &off_jid, "completed").await;
        assert_eq!(off_job.status, JobStatus::Succeeded);
        assert_eq!(off_job.metadata["local_only"], json!(true));
        let off_rel = off_job.metadata["local_report_path"].as_str().unwrap();
        assert!(layout.root.join(off_rel).is_file(), "expected local report at {off_rel}");
        assert_eq!(gh.total_calls(), 0, "off mode MUST make 0 GitHub calls");

        // B) `confirm` mode (default): enters awaiting_approval with ZERO GitHub calls!
        let mut pol2 = mgr.get_policy().await;
        pol2.mode = DiagnoseMode::Confirm;
        mgr.update_policy(&owner_scope(), pol2).await.unwrap();
        let res_cf = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-cf-1", "fp-cf-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: cf_jid, .. } = res_cf else {
            panic!("expected Started");
        };
        let cf_job = wait_for_job_stage_or_terminal(&jobs, &cf_jid, "awaiting_approval").await;
        assert_eq!(cf_job.status, JobStatus::Running);
        assert_eq!(cf_job.metadata["outcome"], json!("awaiting_approval"));
        assert_eq!(gh.total_calls(), 0, "confirm mode MUST make 0 GitHub calls before Owner approval");

        // Operator cannot read approval token or approve or edit policy!
        assert_eq!(
            mgr.get_owner_approval_preview(&operator_scope(), &cf_jid)
                .await
                .unwrap_err()
                .http_status(),
            403
        );
        assert_eq!(
            mgr.update_policy(&operator_scope(), DiagnosePolicy::default())
                .await
                .unwrap_err()
                .http_status(),
            403
        );
        assert_eq!(gh.total_calls(), 0);
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // Release-blocking test #5: Approval token replay, payload-tamper, wrong-token, and expiry rejection.
    #[tokio::test]
    async fn approval_token_replay_tamper_and_expiry_rejection() {
        let layout = mk_temp_layout("approval-sec");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
        let gh = MockGitHub::new();
        gh.vis_map
            .lock()
            .await
            .insert(DEFAULT_HARNESS_REPO.into(), RepoVisibility::Public);
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        let t0: u64 = 1_770_000_000_000;
        mgr.set_test_clock_ms(Some(t0)).await;

        let DiagnoseTriggerOutcome::Started { job_id, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-ap-1", "fp-ap-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let _ = wait_for_job_stage_or_terminal(&jobs, &job_id, "awaiting_approval").await;
        let preview = mgr
            .get_owner_approval_preview(&owner_scope(), &job_id)
            .await
            .unwrap();
        assert_eq!(gh.total_calls(), 0);

        // 1. Tampered payload_sha256 rejected (403, 0 GH calls).
        let err_tamper = mgr
            .approve_pending_job(
                &owner_scope(),
                &job_id,
                ApproveJobRequest {
                    approval_token: preview.approval_token.clone(),
                    payload_sha256: Some("0000deadbeef".into()),
                    target_repo: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err_tamper.http_status(), 403);
        assert_eq!(gh.total_calls(), 0);

        // 2. Tampered target_repo rejected (403, 0 GH calls).
        let err_repo = mgr
            .approve_pending_job(
                &owner_scope(),
                &job_id,
                ApproveJobRequest {
                    approval_token: preview.approval_token.clone(),
                    payload_sha256: Some(preview.payload_sha256.clone()),
                    target_repo: Some("evil/other-repo".into()),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err_repo.http_status(), 403);
        assert_eq!(gh.total_calls(), 0);

        // 3. Operator cannot approve even with the valid token (403, 0 GH calls).
        let err_op = mgr
            .approve_pending_job(
                &operator_scope(),
                &job_id,
                ApproveJobRequest {
                    approval_token: preview.approval_token.clone(),
                    payload_sha256: Some(preview.payload_sha256.clone()),
                    target_repo: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err_op.http_status(), 403);
        assert_eq!(gh.total_calls(), 0);

        // 4. Valid Owner approval succeeds once -> files issue -> replay rejected with 409 Conflict!
        let published = mgr
            .approve_pending_job(
                &owner_scope(),
                &job_id,
                ApproveJobRequest {
                    approval_token: preview.approval_token.clone(),
                    payload_sha256: Some(preview.payload_sha256.clone()),
                    target_repo: Some(preview.target_repo.clone()),
                },
            )
            .await
            .unwrap();
        assert!(!published.local_only);
        assert_eq!(published.issue_number, Some(100));
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 1);

        let replay = mgr
            .approve_pending_job(
                &owner_scope(),
                &job_id,
                ApproveJobRequest {
                    approval_token: preview.approval_token.clone(),
                    payload_sha256: Some(preview.payload_sha256.clone()),
                    target_repo: Some(preview.target_repo.clone()),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(replay.http_status(), 409, "replaying approval token must return 409 Conflict");
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 1, "replay must make 0 extra GH writes");

        // 5. Expiry (> 15 min) rejected with 410 Gone and job transitions to `approval_expired`.
        let DiagnoseTriggerOutcome::Started { job_id: job2, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-ap-2", "fp-ap-2", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let _ = wait_for_job_stage_or_terminal(&jobs, &job2, "awaiting_approval").await;
        let p2 = mgr.get_owner_approval_preview(&owner_scope(), &job2).await.unwrap();
        mgr.set_test_clock_ms(Some(t0 + APPROVAL_TOKEN_TTL_MS + 1000)).await;
        let exp = mgr
            .approve_pending_job(
                &owner_scope(),
                &job2,
                ApproveJobRequest {
                    approval_token: p2.approval_token,
                    payload_sha256: Some(p2.payload_sha256),
                    target_repo: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(exp.http_status(), 410);
        let j2 = jobs.get(&job2).await.unwrap();
        assert_eq!(j2.status, JobStatus::Failed);
        assert_eq!(j2.metadata["outcome"], json!("approval_expired"));
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 1);

        // 6. On-disk ledger tamper detection (mutating sanitized_body without updating payload_sha256 -> 403!).
        let DiagnoseTriggerOutcome::Started { job_id: job3, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-ap-3", "fp-ap-3", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let _ = wait_for_job_stage_or_terminal(&jobs, &job3, "awaiting_approval").await;
        let p3 = mgr.get_owner_approval_preview(&owner_scope(), &job3).await.unwrap();
        {
            let mut ledger = mgr.ledger.lock().await;
            ledger
                .pending_approvals
                .get_mut(&job3)
                .unwrap()
                .sanitized_body
                .push_str("\nTAMPERED_INJECTION");
        }
        let tampered = mgr
            .approve_pending_job(
                &owner_scope(),
                &job3,
                ApproveJobRequest {
                    approval_token: p3.approval_token,
                    payload_sha256: Some(p3.payload_sha256),
                    target_repo: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(tampered.http_status(), 403, "on-disk payload tamper must be rejected");
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // Release-blocking test #6: Unknown or non-private visibility falls back to local-only (0 GH writes),
    // plus public-repo proposed_diff omission & Gate 3 fingerprint dedup comment.
    #[tokio::test]
    async fn unknown_and_non_private_visibility_fall_back_to_local_only() {
        let layout = mk_temp_layout("visibility");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let report_agent = mk_clean_report(
            SuggestedScope::AgentRepo,
            Some("--- a/src/policy.rs\n+++ b/src/policy.rs\n@@ -1 +1 @@\n-old\n+new\n"),
        );
        let worker = MockWorker::succeeding(vec![], report_agent);
        let gh = MockGitHub::new();
        // Configure agent repo as PUBLIC (violates private requirement!) -> MUST abort GH write!
        gh.vis_map
            .lock()
            .await
            .insert("acme-org/agent-config".into(), RepoVisibility::Public);
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Auto;
        pol.pinned_agent_repo = Some("acme-org/agent-config".into());
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let DiagnoseTriggerOutcome::Started { job_id: j1, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-vis-1", "fp-vis-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let done1 = wait_for_job_stage_or_terminal(&jobs, &j1, "completed").await;
        assert_eq!(done1.metadata["local_only"], json!(true));
        assert_eq!(done1.metadata["local_fallback_reason"], json!("agent_repo_not_verified_private"));
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 0);

        // Now mark agent repo Unknown (unreachable) -> still local-only, 0 GH writes!
        gh.vis_map
            .lock()
            .await
            .insert("acme-org/agent-config".into(), RepoVisibility::Unknown);
        let DiagnoseTriggerOutcome::Started { job_id: j2, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-vis-2", "fp-vis-2", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let done2 = wait_for_job_stage_or_terminal(&jobs, &j2, "completed").await;
        assert_eq!(done2.metadata["local_only"], json!(true));
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 0);

        // Verify harness public repo drops proposed_diff by default (`include_proposed_diff_public=false`).
        let harness_report = mk_clean_report(
            SuggestedScope::Harness,
            Some("--- a/src/lib.rs\n+++ b/src/lib.rs\n-x\n+y\n"),
        );
        let (_, pub_body, pub_has_diff) = render_allowlisted_issue(
            &mk_incident("inc-vis-3", "fp-vis-3", "owner:primary", "sess:main"),
            &harness_report,
            RepoVisibility::Public,
            &DiagnosePolicy::default(),
        );
        assert!(!pub_has_diff);
        assert!(!pub_body.contains("Proposed Diff"));
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // Release-blocking test #7: Provider-disclosure opt-in gating (`allow_external_provider_analysis`)
    // & zero inherited GitHub/host credentials in sandboxed worker env.
    #[tokio::test]
    async fn provider_disclosure_opt_in_gating_and_sandbox_env_isolation() {
        let layout = mk_temp_layout("provider-optin");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        // Both Claude & Codex are installed and signed in!
        let worker = MockWorker::succeeding(
            vec![CodingAgentId::Claude, CodingAgentId::Codex],
            mk_clean_report(SuggestedScope::Harness, None),
        );
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        // Default policy has allow_external_provider_analysis == false -> MUST select AlexCode!
        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Off;
        assert!(!pol.allow_external_provider_analysis);
        mgr.update_policy(&owner_scope(), pol.clone()).await.unwrap();

        let DiagnoseTriggerOutcome::Started { engine, job_id, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-prov-1", "fp-prov-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        assert_eq!(engine, DiagnoseEngine::AlexCode, "external frontier engine MUST NOT run without opt-in");
        let _ = wait_for_job_stage_or_terminal(&jobs, &job_id, "completed").await;

        // Owner explicitly opts in -> now Claude is selected per engine_preference!
        pol.allow_external_provider_analysis = true;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();
        let DiagnoseTriggerOutcome::Started { engine: e2, job_id: j2, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-prov-2", "fp-prov-2", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        assert_eq!(e2, DiagnoseEngine::Claude);
        let _ = wait_for_job_stage_or_terminal(&jobs, &j2, "completed").await;

        // Verify sandboxed worker env never contains GitHub or host tokens.
        let env = build_sandboxed_diagnose_env(
            DiagnoseEngine::AlexCode,
            None,
            Path::new("/tmp/scratch"),
            Path::new("/tmp/scratch/snapshot.json"),
            Path::new("/tmp/scratch/report.json"),
            32_000,
        );
        for forbidden in [
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "ALEX_DIAGNOSE_GITHUB_TOKEN",
            "ALEX_DAEMON_TOKEN",
            "ALEX_API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
        ] {
            assert!(!env.contains_key(forbidden), "sandbox env leaked {forbidden}");
        }
        assert_eq!(env.get("ALEX_DIAGNOSE_READ_ONLY").map(String::as_str), Some("1"));
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // Release-blocking test #8: Automated sanitization blocks secrets/PII/IPs/paths (`privacy_blocked`, 0 GH writes).
    #[tokio::test]
    async fn sanitization_gate_blocks_secrets_pii_ips_and_local_paths() {
        let layout = mk_temp_layout("sanitize");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let mut dirty_report = mk_clean_report(SuggestedScope::Harness, None);
        dirty_report.summary = "Found leak ghp_1234567890abcdef1234 and user alice@example.com at /home/alice/key.pem via 10.20.30.40".into();

        let worker = MockWorker::succeeding(vec![], dirty_report);
        let gh = MockGitHub::new();
        gh.vis_map
            .lock()
            .await
            .insert(DEFAULT_HARNESS_REPO.into(), RepoVisibility::Public);
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Auto;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let DiagnoseTriggerOutcome::Started { job_id, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-san-1", "fp-san-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let done = wait_for_job_stage_or_terminal(&jobs, &job_id, "privacy_blocked").await;
        assert_eq!(done.status, JobStatus::Failed);
        assert_eq!(done.metadata["outcome"], json!("privacy_blocked"));
        assert_eq!(done.metadata["sanitization_passed"], json!(false));
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 0, "privacy_blocked MUST make 0 GH writes");

        // Benign technical prose (disk-io, task-runner, v1.2.3.4) passes cleanly.
        assert!(
            scan_sanitized_issue_payload(
                "[self-diagnose] disk-io stall in task-runner v1.2.3.4",
                "Observed elevated p95 latency on voice-tts route during streaming turn."
            )
            .is_ok()
        );
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // Release-blocking test #9a: `alex-code` fallback when no frontier coding agents are installed/signed in.
    #[tokio::test]
    async fn alex_code_fallback_when_no_frontier_agents_available() {
        let layout = mk_temp_layout("alex-code-fallback");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        // Even with allow_external_provider_analysis = true, empty frontier list falls back to alex-code!
        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Off;
        pol.allow_external_provider_analysis = true;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let DiagnoseTriggerOutcome::Started { engine, job_id, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-fb-1", "fp-fb-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        assert_eq!(engine, DiagnoseEngine::AlexCode);
        let done = wait_for_job_stage_or_terminal(&jobs, &job_id, "completed").await;
        assert_eq!(done.status, JobStatus::Succeeded);
        assert_eq!(done.metadata["engine"], json!("alex-code"));
        assert_eq!(*worker.engines_used.lock().await, vec![DiagnoseEngine::AlexCode]);
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // Extra Gate 3 invariant test: open issue fingerprint dedup comment + cooldown + daily issue quota.
    #[tokio::test]
    async fn gate3_dedup_occurrence_comment_cooldown_and_daily_issue_quota() {
        let layout = mk_temp_layout("gate3-dedup");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
        let gh = MockGitHub::new();
        gh.vis_map
            .lock()
            .await
            .insert(DEFAULT_HARNESS_REPO.into(), RepoVisibility::Public);
        gh.existing_by_fp.lock().await.insert(
            "fp-existing".into(),
            ExistingIssue {
                number: 42,
                html_url: "https://github.com/automagik-si/alex/issues/42".into(),
                state: "open".into(),
            },
        );
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Auto;
        pol.max_issues_per_day = 1;
        pol.dedup_comment_cooldown_s = 3600;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let t0: u64 = 1_770_000_000_000;
        mgr.set_test_clock_ms(Some(t0)).await;

        // 1. Existing open issue -> posts 1 occurrence comment (0 new issues created).
        let DiagnoseTriggerOutcome::Started { job_id: j1, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-g3-1", "fp-existing", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let d1 = wait_for_job_stage_or_terminal(&jobs, &j1, "completed").await;
        assert_eq!(d1.metadata["issue_number"], json!(42));
        assert_eq!(d1.metadata["deduped_comment"], json!(true));
        assert_eq!(gh.comment_calls.load(Ordering::SeqCst), 1);
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 0);

        // 2. Second occurrence within 1h cooldown -> skips duplicate comment!
        mgr.set_test_clock_ms(Some(t0 + 60_000)).await;
        let DiagnoseTriggerOutcome::Started { job_id: j2, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-g3-2", "fp-existing", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let d2 = wait_for_job_stage_or_terminal(&jobs, &j2, "completed").await;
        assert_eq!(d2.metadata["deduped_cooldown"], json!(true));
        assert_eq!(gh.comment_calls.load(Ordering::SeqCst), 1);

        // 3. New fingerprint consumes daily issue quota (1/1); second new fingerprint falls back locally!
        let DiagnoseTriggerOutcome::Started { job_id: j3, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-g3-3", "fp-new-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let d3 = wait_for_job_stage_or_terminal(&jobs, &j3, "completed").await;
        assert_eq!(d3.metadata["local_only"], json!(false));
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 1);

        let DiagnoseTriggerOutcome::Started { job_id: j4, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-g3-4", "fp-new-2", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let d4 = wait_for_job_stage_or_terminal(&jobs, &j4, "completed").await;
        assert_eq!(d4.metadata["local_only"], json!(true));
        assert_eq!(d4.metadata["local_fallback_reason"], json!("daily_issue_quota_exhausted"));
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // R2 Regression #1: Cancel A while tearing down retains single-flight slot AND never steals B's slot.
    #[tokio::test]
    async fn r2_cancel_retains_slot_through_teardown_and_releases_by_job_id() {
        let layout = mk_temp_layout("r2-cancel-sf");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let (gate_tx, gate_rx) = watch::channel(false);
        let worker = Arc::new(MockWorker {
            frontier: vec![],
            calls: AtomicUsize::new(0),
            engines_used: Mutex::new(Vec::new()),
            gate: Some(gate_rx),
            outcome_fn: Box::new(|idx| {
                if idx == 0 {
                    WorkerRunOutcome::Cancelled { terminal_id: None }
                } else {
                    WorkerRunOutcome::Report {
                        report: mk_clean_report(SuggestedScope::Harness, None),
                        terminal_id: None,
                    }
                }
            }),
        });
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();
        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Off;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let DiagnoseTriggerOutcome::Started { job_id: job_a, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-a", "fp-sf", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started A");
        };
        let _ = jobs.cancel(&job_a).await.unwrap();
        mgr.on_job_cancelled(&job_a).await;

        // While worker A is STILL tearing down (gate not released), B for same fingerprint MUST dedup!
        let during_teardown = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-b", "fp-sf", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(
            matches!(during_teardown, DiagnoseTriggerOutcome::DedupedActive { existing_job_id, .. } if existing_job_id == job_a),
            "single-flight slot must hold until cancelled worker finishes teardown"
        );

        // Now finish A's teardown -> slot releases cleanly -> B starts!
        let _ = gate_tx.send(true);
        let _ = wait_for_job_stage_or_terminal(&jobs, &job_a, "cancelled").await;
        for _ in 0..50 {
            if !mgr.running_workers.lock().await.contains(&job_a) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let after_teardown = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-b2", "fp-sf", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(matches!(after_teardown, DiagnoseTriggerOutcome::Started { .. }));
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // R2 Regression #2: Unattended expired approvals auto-expire and free queue slots without approval POST.
    #[tokio::test]
    async fn r2_expired_approvals_auto_release_queue_slots_without_post() {
        let layout = mk_temp_layout("r2-exp-queue");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();

        let mut pol = mgr.get_policy().await;
        pol.max_diagnose_runs_per_day = 10;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let t0: u64 = 1_770_000_000_000;
        mgr.set_test_clock_ms(Some(t0)).await;

        let mut first_four = Vec::new();
        for i in 1..=4 {
            let DiagnoseTriggerOutcome::Started { job_id, .. } = mgr
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: mk_incident(&format!("inc-eq-{i}"), &format!("fp-eq-{i}"), "owner:primary", "sess:main"),
                    provenance: SpanProvenance::UserTurn,
                    scope: owner_scope(),
                })
                .await
                .unwrap()
            else {
                panic!("expected Started {i}");
            };
            let _ = wait_for_job_stage_or_terminal(&jobs, &job_id, "awaiting_approval").await;
            first_four.push(job_id);
        }

        // Before TTL expires -> 5th returns QueueFull.
        let full = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-eq-5", "fp-eq-5", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(matches!(full, DiagnoseTriggerOutcome::QueueFull { .. }));

        // Advance past 15-min TTL -> 5th MUST sweep expired approvals, mark them approval_expired, and Start!
        mgr.set_test_clock_ms(Some(t0 + APPROVAL_TOKEN_TTL_MS + 1000)).await;
        let started5 = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-eq-5", "fp-eq-5", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(matches!(started5, DiagnoseTriggerOutcome::Started { .. }));
        for old_id in first_four {
            let old_j = jobs.get(&old_id).await.unwrap();
            assert_eq!(old_j.status, JobStatus::Failed);
            assert_eq!(old_j.metadata["outcome"], json!("approval_expired"));
        }
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // R2 Regression #3: Late in-flight success MUST preserve an already-open 30-min circuit breaker.
    #[tokio::test]
    async fn r2_late_success_preserves_open_circuit_breaker() {
        let layout = mk_temp_layout("r2-cb-late");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let (gate_tx, gate_rx) = watch::channel(false);
        let worker = Arc::new(MockWorker {
            frontier: vec![],
            calls: AtomicUsize::new(0),
            engines_used: Mutex::new(Vec::new()),
            gate: None,
            outcome_fn: Box::new(|_| WorkerRunOutcome::Failed {
                reason: "boom".into(),
                terminal_id: None,
            }),
        });
        // Custom runner: first call waits on gate and succeeds; calls 1..=3 fail immediately!
        struct LateSuccessRunner {
            calls: AtomicUsize,
            gate: watch::Receiver<bool>,
        }
        impl DiagnoseWorkerRunner for LateSuccessRunner {
            fn select_available_frontier_agents<'a>(&'a self) -> Pin<Box<dyn Future<Output = Vec<CodingAgentId>> + Send + 'a>> {
                Box::pin(async { vec![] })
            }
            fn run_worker<'a>(&'a self, _inv: DiagnoseWorkerInvocation, _c: watch::Receiver<bool>) -> Pin<Box<dyn Future<Output = WorkerRunOutcome> + Send + 'a>> {
                Box::pin(async move {
                    let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                    if idx == 0 {
                        let mut rx = self.gate.clone();
                        while !*rx.borrow_and_update() {
                            if rx.changed().await.is_err() {
                                break;
                            }
                        }
                        WorkerRunOutcome::Report {
                            report: mk_clean_report(SuggestedScope::Harness, None),
                            terminal_id: None,
                        }
                    } else {
                        WorkerRunOutcome::Failed {
                            reason: "fail".into(),
                            terminal_id: None,
                        }
                    }
                })
            }
        }
        let _ = worker;
        let runner = Arc::new(LateSuccessRunner { calls: AtomicUsize::new(0), gate: gate_rx });
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), runner, gh).unwrap();
        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Off;
        pol.max_diagnose_runs_per_day = 10;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let t0: u64 = 1_770_000_000_000;
        mgr.set_test_clock_ms(Some(t0)).await;

        let DiagnoseTriggerOutcome::Started { job_id: slow_ok, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-slow", "fp-slow", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected slow_ok");
        };
        for i in 1..=3 {
            let DiagnoseTriggerOutcome::Started { job_id, .. } = mgr
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: mk_incident(&format!("inc-f{i}"), &format!("fp-f{i}"), "owner:primary", "sess:main"),
                    provenance: SpanProvenance::UserTurn,
                    scope: owner_scope(),
                })
                .await
                .unwrap()
            else {
                panic!("expected fail job {i}");
            };
            let _ = wait_for_job_stage_or_terminal(&jobs, &job_id, "failed").await;
        }
        // Breaker is now open; release slow_ok so it succeeds AFTER the breaker tripped!
        let _ = gate_tx.send(true);
        let _ = wait_for_job_stage_or_terminal(&jobs, &slow_ok, "completed").await;

        // Breaker MUST STILL be open!
        let after = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-after", "fp-after", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(
            matches!(after, DiagnoseTriggerOutcome::CircuitBreakerOpen { .. }),
            "late in-flight success must NOT clear an active circuit breaker: {after:?}"
        );
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // R2 Regression #4 & #5: Uncertain create_issue failure preserves durable daily quota across restarts,
    // AND failed local report.md write fails the job cleanly (never returns local success).
    #[tokio::test]
    async fn r2_uncertain_create_preserves_quota_across_restart_and_report_write_failure_fails_job() {
        let layout = mk_temp_layout("r2-quota-report");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));

        struct LostResponseGitHub {
            create_calls: AtomicUsize,
        }
        impl GitHubIssueTransport for LostResponseGitHub {
            fn get_repo_visibility<'a>(&'a self, _repo: &'a str) -> Pin<Box<dyn Future<Output = Result<RepoVisibility, String>> + Send + 'a>> {
                Box::pin(async { Ok(RepoVisibility::Public) })
            }
            fn find_open_issue_by_fingerprint<'a>(&'a self, _repo: &'a str, _fp: &'a str) -> Pin<Box<dyn Future<Output = Result<Option<ExistingIssue>, String>> + Send + 'a>> {
                Box::pin(async { Ok(None) })
            }
            fn create_issue<'a>(&'a self, _repo: &'a str, _title: &'a str, _body: &'a str, _labels: &'a [String]) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
                Box::pin(async move {
                    self.create_calls.fetch_add(1, Ordering::SeqCst);
                    Err("github create_issue transport error: connection reset after POST".into())
                })
            }
            fn comment_issue<'a>(&'a self, _repo: &'a str, _n: u64, _body: &'a str) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
                Box::pin(async { Err("unused".into()) })
            }
        }

        let gh = Arc::new(LostResponseGitHub { create_calls: AtomicUsize::new(0) });
        let mgr1 = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();
        let mut pol = mgr1.get_policy().await;
        pol.mode = DiagnoseMode::Auto;
        pol.max_issues_per_day = 1;
        mgr1.update_policy(&owner_scope(), pol).await.unwrap();

        let DiagnoseTriggerOutcome::Started { job_id: j1, .. } = mgr1
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-lost-1", "fp-lost-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started 1");
        };
        let d1 = wait_for_job_stage_or_terminal(&jobs, &j1, "publish_failed").await;
        assert_eq!(d1.metadata["outcome"], json!("publish_failed"));
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 1);

        // Simulate daemon restart -> durable ledger MUST still hold quota=1/1, preventing a 2nd POST!
        let mgr2 = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker.clone(), gh.clone()).unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: j2, .. } = mgr2
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-lost-2", "fp-lost-2", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started 2");
        };
        let d2 = wait_for_job_stage_or_terminal(&jobs, &j2, "completed").await;
        assert_eq!(d2.metadata["local_fallback_reason"], json!("daily_issue_quota_exhausted"));
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 1, "restart must NOT allow a 2nd POST past daily quota");

        // Now use a worker hook that places a blocker directory at `<run_dir>/report.md` right
        // before returning its report so atomic `report.md` write FAILS -> job MUST fail cleanly
        // instead of reporting local success!
        struct BadReportWorker;
        impl DiagnoseWorkerRunner for BadReportWorker {
            fn select_available_frontier_agents<'a>(
                &'a self,
            ) -> Pin<Box<dyn Future<Output = Vec<CodingAgentId>> + Send + 'a>> {
                Box::pin(async { vec![] })
            }
            fn run_worker<'a>(
                &'a self,
                inv: DiagnoseWorkerInvocation,
                _cancel_rx: watch::Receiver<bool>,
            ) -> Pin<Box<dyn Future<Output = WorkerRunOutcome> + Send + 'a>> {
                Box::pin(async move {
                    let inc_dir = inv.snapshot_path.parent().unwrap();
                    std::fs::create_dir_all(inc_dir.join("report.md")).unwrap();
                    WorkerRunOutcome::Report {
                        report: mk_clean_report(SuggestedScope::Harness, None),
                        terminal_id: None,
                    }
                })
            }
        }
        let mgr3 = DiagnoseManager::open(layout.clone(), jobs.clone(), Arc::new(BadReportWorker), gh.clone()).unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: j3, .. } = mgr3
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-badwrite", "fp-badwrite", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started 3");
        };
        let d3 = wait_for_job_stage_or_terminal(&jobs, &j3, "failed").await;
        assert_eq!(d3.status, JobStatus::Failed, "failed report.md write must fail job");
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // R2 Regression #6: Native `alex-code` CLI flags (`--no-tools --prompt-file --output-json` + `ALEX_MAX_TOKENS`)
    // and headless `--output-json` wrapper parsing.
    #[test]
    fn r2_alex_code_cli_flags_env_and_output_json_wrapper_parsing() {
        let tmp = std::env::temp_dir().join(format!("alex-cli-fb-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let snap = tmp.join("snapshot.json");
        let out_json = tmp.join("report.json");
        std::fs::write(&snap, r#"{"incident_id":"inc-cli-1","primary_code":"tts_http_error"}"#).unwrap();

        let env = build_sandboxed_diagnose_env(
            DiagnoseEngine::AlexCode,
            None,
            &tmp,
            &snap,
            &out_json,
            24_000,
        );
        assert_eq!(env.get("ALEX_MAX_TOKENS").map(String::as_str), Some("24000"));

        let argv = build_read_only_diagnose_argv(
            DiagnoseEngine::AlexCode,
            Path::new("/usr/local/bin/alex"),
            &snap,
            &out_json,
        );
        assert!(argv.contains(&"--no-tools".to_string()));
        assert!(argv.contains(&"--prompt-file".to_string()));
        assert!(argv.contains(&"--output-json".to_string()));
        let prompt_idx = argv.iter().position(|a| a == "--prompt-file").unwrap() + 1;
        let prompt_contents = std::fs::read_to_string(&argv[prompt_idx]).unwrap();
        assert!(prompt_contents.contains("inc-cli-1"), "prompt file must embed snapshot JSON for --no-tools");

        // Parse an `alex --output-json` headless wrapper containing fenced alex.diagnose_report.v1 JSON
        // in the real `final_answer` field (plus backwards-compat `final_text`).
        let inner_report = serde_json::to_string(&mk_clean_report(SuggestedScope::Harness, None)).unwrap();
        let real_cli_wrapper = json!({
            "run_id": "run-headless-01",
            "model": "alex-fast",
            "final_answer": format!("```json\n{inner_report}\n```"),
            "visual_qc_passed": true,
        });
        let parsed =
            DiagnoseReportV1::parse_worker_output(&serde_json::to_vec(&real_cli_wrapper).unwrap())
                .unwrap();
        assert_eq!(parsed.schema, DIAGNOSE_REPORT_SCHEMA_V1);
        assert_eq!(parsed.suggested_scope, SuggestedScope::Harness);

        let legacy_wrapper = json!({
            "status": "completed",
            "final_text": format!("```json\n{inner_report}\n```"),
        });
        let parsed2 =
            DiagnoseReportV1::parse_worker_output(&serde_json::to_vec(&legacy_wrapper).unwrap())
                .unwrap();
        assert_eq!(parsed2.schema, DIAGNOSE_REPORT_SCHEMA_V1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // R3 Regression: (a) monotonic UTC day bucket prevents stale timestamp rollback,
    // (b) global MAX_ACTIVE_JOBS=64 capacity freed by pre-admission expired-approval sweep,
    // (c) job.created cancel race cannot let a duplicate start before worker teardown,
    // (d) runtime PRIVACY_CLEAN relative local_report_path, and
    // (e) GitHub dedup finds page 11 AND fails closed on >50 truncated pages.
    #[tokio::test]
    async fn r3_expired_sweep_at_global_cap_relative_path_and_utc_monotonic_quota() {
        let layout = mk_temp_layout("r3-cap-utc");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker, gh).unwrap();

        let t0 = 1_734_220_799_000u64; // 2024-12-14T23:59:59Z
        mgr.set_test_clock_ms(Some(t0)).await;

        let mut p = mgr.get_policy().await;
        p.mode = DiagnoseMode::Confirm;
        p.max_diagnose_runs_per_day = 20;
        mgr.update_policy(&owner_scope(), p).await.unwrap();

        // Fill 4 awaiting_approval diagnostic jobs + 60 other active jobs = 64 global cap.
        let mut expired_ids = Vec::new();
        for i in 0..4 {
            let DiagnoseTriggerOutcome::Started { job_id, .. } = mgr
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: mk_incident(
                        &format!("inc-cap-{i}"),
                        &format!("fp-cap-{i}"),
                        "owner:primary",
                        "sess:main",
                    ),
                    provenance: SpanProvenance::UserTurn,
                    scope: owner_scope(),
                })
                .await
                .unwrap()
            else {
                panic!("expected Started");
            };
            let job = wait_for_job_stage_or_terminal(&jobs, &job_id, "awaiting_approval").await;
            let rel_path = job
                .metadata
                .get("local_report_path")
                .and_then(Value::as_str)
                .unwrap_or("");
            assert!(
                rel_path.starts_with("runtime/incidents/") && !rel_path.starts_with('/'),
                "local_report_path must be volume-relative, got `{rel_path}`"
            );
            expired_ids.push(job_id);
        }
        for i in 0..60 {
            let _ = jobs
                .create(CreateJobRequest {
                    kind: JobKind::CodeDelegate,
                    title: format!("bg-{i}"),
                    stage: None,
                    external_job_id: None,
                    terminal_id: None,
                    metadata: None,
                })
                .await
                .unwrap();
        }

        // Advance past 15-min approval TTL (and across UTC midnight!).
        mgr.set_test_clock_ms(Some(t0 + APPROVAL_TOKEN_TTL_MS + 5_000)).await;

        // Trigger a new diagnostic job at global cap 64 -> pre-admission sweep MUST finalize the
        // 4 expired approvals FIRST so jobs.create succeeds!
        let DiagnoseTriggerOutcome::Started { job_id: j5, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-cap-5", "fp-cap-5", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started after pre-admission TTL sweep freed global job slots");
        };
        let _ = wait_for_job_stage_or_terminal(&jobs, &j5, "awaiting_approval").await;
        for old_id in &expired_ids {
            assert_eq!(jobs.get(old_id).await.unwrap().status, JobStatus::Failed);
        }

        // Verify IncidentsLedger::roll_day_buckets is strictly forward-monotonic.
        let mut ledger = IncidentsLedger::default();
        ledger.diagnose_day_utc.clear();
        ledger.issues_day_utc.clear();
        ledger.roll_day_buckets(1_734_220_805_000); // 2024-12-15
        ledger.issues_opened_today = 1;
        ledger.roll_day_buckets(1_734_220_799_000); // stale 2024-12-14 timestamp
        assert_eq!(ledger.issues_opened_today, 1, "stale pre-midnight timestamp must NEVER reset quota");
        assert_eq!(ledger.issues_day_utc, "2024-12-15");

        let _ = std::fs::remove_dir_all(&layout.root);
    }

    #[tokio::test]
    async fn r3_job_created_cancel_race_preserves_single_flight_until_worker_teardown() {
        let layout = mk_temp_layout("r3-cancel-race");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let (gate_tx, gate_rx) = watch::channel(false);
        let worker = MockWorker::gated(
            vec![],
            mk_clean_report(SuggestedScope::Harness, None),
            gate_rx,
        );
        let gh = MockGitHub::new();
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker, gh).unwrap();

        // Spawn a listener that calls `on_job_cancelled` immediately on `job.created`!
        let mut ev_rx = jobs.subscribe();
        let mgr_c = Arc::clone(&mgr);
        let jobs_c = Arc::clone(&jobs);
        let cancel_hook = tokio::spawn(async move {
            if let Ok(ev) = ev_rx.recv().await
                && ev.event == "job.created"
            {
                let _ = jobs_c.cancel(&ev.job.id).await;
                mgr_c.on_job_cancelled(&ev.job.id).await;
            }
        });

        let DiagnoseTriggerOutcome::Started { job_id: j1, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-race-1", "fp-race-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let _ = cancel_hook.await;

        // While worker A is STILL gated, a second trigger for the same fingerprint MUST be deduped!
        let second = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-race-2", "fp-race-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(
            matches!(second, DiagnoseTriggerOutcome::DedupedActive { ref existing_job_id, .. } if existing_job_id == &j1),
            "expected DedupedActive while cancelled worker A is still tearing down, got {second:?}"
        );

        let _ = gate_tx.send(true);
        let _ = wait_for_job_stage_or_terminal(&jobs, &j1, "cancelled").await;
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    #[tokio::test]
    async fn r3_github_dedup_finds_page_11_and_fails_closed_when_truncated() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let fp = "fp-page11-dedup";
        let marker = fingerprint_marker(fp);

        // Server 1: returns 10 empty pages with Link: rel="next", then finds marker on page 11!
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener1.local_addr().unwrap();
        let marker_c = marker.clone();
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_count_c = Arc::clone(&req_count);
        let srv1 = tokio::spawn(async move {
            for _ in 0..15 {
                let Ok((mut s, _)) = listener1.accept().await else { break };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                req_count_c.fetch_add(1, Ordering::SeqCst);
                let first = req.lines().next().unwrap_or("");
                let query = first
                    .split_whitespace()
                    .nth(1)
                    .and_then(|u| u.split_once('?').map(|(_, q)| q))
                    .unwrap_or("");
                let page: u32 = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("page="))
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(1);
                let (link_hdr, body) = if page < 11 {
                    (
                        format!(
                            "Link: <http://{addr1}/repos/automagik-si/alex/issues?page={}>; rel=\"next\"\r\n",
                            page + 1
                        ),
                        "[]".to_string(),
                    )
                } else {
                    (
                        String::new(),
                        json!([{
                            "number": 911,
                            "html_url": "https://github.com/automagik-si/alex/issues/911",
                            "body": format!("Existing\n{marker_c}"),
                        }])
                        .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{link_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                if page >= 11 {
                    break;
                }
            }
        });

        let client1 = LiveGitHubIssueTransport::with_base_and_token(format!("http://{addr1}"), None);
        let found = client1
            .find_open_issue_by_fingerprint("automagik-si/alex", fp)
            .await
            .unwrap();
        assert_eq!(found.as_ref().map(|i| i.number), Some(911));
        assert_eq!(req_count.load(Ordering::SeqCst), 11, "must traverse exactly 11 pages");
        srv1.abort();

        // Server 2: always returns Link: rel="next" with no match -> MUST fail closed (Err), never Ok(None)!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            for _ in 0..60 {
                let Ok((mut s, _)) = listener2.accept().await else { break };
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let body = "[]";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nLink: <http://{addr2}/repos/automagik-si/alex/issues?page=99>; rel=\"next\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let client2 = LiveGitHubIssueTransport::with_base_and_token(format!("http://{addr2}"), None);
        let err = client2
            .find_open_issue_by_fingerprint("automagik-si/alex", fp)
            .await
            .unwrap_err();
        assert!(
            err.contains("incomplete"),
            "truncated dedup pagination must fail closed, got `{err}`"
        );
        srv2.abort();
    }

    // R4 Regression: (1) Auto job cancelled during dedup lookup NEVER creates a GitHub issue,
    // (2) failed incident directory creation NEVER leaks host volume root in serialized AlexJob.error.
    #[tokio::test]
    async fn r4_cancelled_auto_job_never_publishes_and_job_error_redacts_host_paths() {
        let layout = mk_temp_layout("r4-cancel-and-error-privacy");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));

        let (entered_dedup_tx, mut entered_dedup_rx) = watch::channel(false);
        let (resume_dedup_tx, resume_dedup_rx) = watch::channel(false);
        struct GatedDedupGitHub {
            entered: watch::Sender<bool>,
            resume: watch::Receiver<bool>,
            create_calls: AtomicUsize,
        }
        impl GitHubIssueTransport for GatedDedupGitHub {
            fn get_repo_visibility<'a>(&'a self, _repo: &'a str) -> Pin<Box<dyn Future<Output = Result<RepoVisibility, String>> + Send + 'a>> {
                Box::pin(async { Ok(RepoVisibility::Public) })
            }
            fn find_open_issue_by_fingerprint<'a>(&'a self, _repo: &'a str, _fp: &'a str) -> Pin<Box<dyn Future<Output = Result<Option<ExistingIssue>, String>> + Send + 'a>> {
                Box::pin(async move {
                    let _ = self.entered.send(true);
                    let mut rx = self.resume.clone();
                    while !*rx.borrow_and_update() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                    Ok(None)
                })
            }
            fn create_issue<'a>(&'a self, _repo: &'a str, _title: &'a str, _body: &'a str, _labels: &'a [String]) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
                Box::pin(async move {
                    self.create_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(PublishedIssueRef { number: 777, html_url: "https://github.com/automagik-si/alex/issues/777".into(), commented: false })
                })
            }
            fn comment_issue<'a>(&'a self, _repo: &'a str, _n: u64, _body: &'a str) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
                Box::pin(async { Err("unused".into()) })
            }
        }

        let gh = Arc::new(GatedDedupGitHub {
            entered: entered_dedup_tx,
            resume: resume_dedup_rx,
            create_calls: AtomicUsize::new(0),
        });
        let mgr = DiagnoseManager::open(layout.clone(), Arc::clone(&jobs), worker, gh.clone()).unwrap();
        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Auto;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let DiagnoseTriggerOutcome::Started { job_id: j_cancel, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-r4-cancel", "fp-r4-cancel", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };

        // Wait until Gate 3 dedup lookup is in progress, then cancel the job & resume lookup!
        while !*entered_dedup_rx.borrow_and_update() {
            entered_dedup_rx.changed().await.unwrap();
        }
        let _ = jobs.cancel(&j_cancel).await;
        mgr.on_job_cancelled(&j_cancel).await;
        let _ = resume_dedup_tx.send(true);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            gh.create_calls.load(Ordering::SeqCst),
            0,
            "cancelled Auto job MUST NEVER create a GitHub issue after dedup completes"
        );

        // Now trigger a worker failure containing `layout.root` in its raw error string ->
        // serialized `AlexJob` and persisted `jobs.jsonl` MUST NOT contain `layout.root`!
        struct LeakingWorker(String);
        impl DiagnoseWorkerRunner for LeakingWorker {
            fn select_available_frontier_agents<'a>(
                &'a self,
            ) -> Pin<Box<dyn Future<Output = Vec<CodingAgentId>> + Send + 'a>> {
                Box::pin(async { vec![] })
            }
            fn run_worker<'a>(
                &'a self,
                _inv: DiagnoseWorkerInvocation,
                _cancel_rx: watch::Receiver<bool>,
            ) -> Pin<Box<dyn Future<Output = WorkerRunOutcome> + Send + 'a>> {
                let msg = self.0.clone();
                Box::pin(async move {
                    WorkerRunOutcome::Failed {
                        reason: msg,
                        terminal_id: None,
                    }
                })
            }
        }
        let leaking_worker = Arc::new(LeakingWorker(format!(
            "spawning failed under {}/secret-subdir/report.json",
            layout.root.display()
        )));
        let mgr_err = DiagnoseManager::open(layout.clone(), jobs.clone(), leaking_worker, gh.clone()).unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: j_err, .. } = mgr_err
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-r4-err", "fp-r4-err", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let failed_job = wait_for_job_stage_or_terminal(&jobs, &j_err, "failed").await;
        assert_eq!(failed_job.status, JobStatus::Failed);
        let serialized = serde_json::to_string(&failed_job).unwrap();
        let root_str = layout.root.display().to_string();
        assert!(
            !serialized.contains(&root_str),
            "serialized AlexJob must NEVER disclose host volume root `{root_str}`: {serialized}"
        );
        // Also assert persisted jobs.jsonl is non-empty, has zero host root, AND closed public
        // summaries strip embedded `path=/...` and `http://...` transport URLs!
        let jsonl = std::fs::read_to_string(layout.jobs_dir.join("jobs.jsonl"))
            .expect("jobs.jsonl must exist and be readable");
        assert!(!jsonl.trim().is_empty(), "jobs.jsonl must be non-empty");
        assert!(
            !jsonl.contains(&root_str),
            "persisted jobs.jsonl must NEVER disclose host volume root `{root_str}`"
        );
        let pub_w = public_worker_error_summary("invalid JSON at path=/tmp/r4-fixture/report.json");
        assert!(!pub_w.contains("/tmp") && !pub_w.contains("r4-fixture"));
        let pub_p = public_publish_error_summary(
            "github create_issue transport error: error sending request for url (http://127.0.0.1:38203/internal-r4-fixture/api/v3/repos/automagik-si/alex/issues)",
        );
        assert!(!pub_p.contains("http://") && !pub_p.contains("127.0.0.1") && !pub_p.contains("internal-r4-fixture"));
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    #[tokio::test]
    async fn r6_hardening_codex_argv_safe_read_scanner_drift_restart_ledger_cooldown_and_local_footer() {
        let layout = mk_temp_layout("r6-hardening");
        let snap_path = layout.root.join("snap.json");
        let report_path = layout.root.join("report.json");
        std::fs::write(&snap_path, b"{}").unwrap();

        // 1. Codex argv passes `--output-last-message <report_out_path>` BEFORE `--`.
        let codex_argv = build_read_only_diagnose_argv(
            DiagnoseEngine::Codex,
            Path::new("/usr/bin/codex"),
            &snap_path,
            &report_path,
        );
        let olm_idx = codex_argv
            .iter()
            .position(|a| a == "--output-last-message")
            .expect("codex argv must include --output-last-message");
        assert_eq!(codex_argv[olm_idx + 1], report_path.display().to_string());
        let dashdash = codex_argv.iter().position(|a| a == "--").unwrap();
        assert!(olm_idx + 1 < dashdash);

        // 2. read_bounded_no_follow rejects symlinks (O_NOFOLLOW) and oversized files, and
        //    strip_ansi_escapes cleans PTY CSI/OSC sequences before JSON parse.
        let real_file = layout.root.join("real.json");
        std::fs::write(&real_file, b"{\"ok\":true}").unwrap();
        assert_eq!(read_bounded_no_follow(&real_file, 1024).unwrap(), b"{\"ok\":true}");
        assert!(read_bounded_no_follow(&real_file, 4).is_err(), "oversized file must fail closed");
        #[cfg(unix)]
        {
            let link_path = layout.root.join("link.json");
            std::os::unix::fs::symlink(&real_file, &link_path).unwrap();
            assert!(
                read_bounded_no_follow(&link_path, 1024).is_err(),
                "symlink must be rejected via O_NOFOLLOW"
            );
        }
        let ansi = b"\x1b[32m\x1b]0;title\x07{\"schema\":\"alex.diagnose_report.v1\"}\x1b[0m";
        assert_eq!(
            strip_ansi_escapes(ansi),
            b"{\"schema\":\"alex.diagnose_report.v1\"}"
        );

        // 3. Sanitization scanner catches JWT, URL credentials, inline kvs/headers, general IPv6,
        //    `/private/var/`, and `file:///`. Assemble synthetic JWT/URL-cred fixtures dynamically
        //    so static secret scanners never flag test source files.
        let synthetic_jwt = format!(
            "header {}",
            ["eyJ0eXAiOiJKV1QifQ", "eyJzdWIiOiJ0ZXN0In0", "syntheticSigSegment0001"].join(".")
        );
        let synthetic_url_creds = format!(
            "failed connecting to {}://{}:{}@api.example.com/v1",
            "https", "demo_user", "demo_pass_value"
        );
        for (label, sample, expected_tag) in [
            ("jwt", synthetic_jwt.as_str(), "jwt_token"),
            ("url_creds", synthetic_url_creds.as_str(), "url_credentials"),
            ("token_kv", "query token=abc1234567890", "inline_secret_kv"),
            ("secret_kv", "body secret=xyz987654321", "inline_secret_kv"),
            ("auth_hdr", "Authorization: CustomScheme xyz", "inline_secret_kv"),
            ("x_api_key", "X-API-Key: key123456", "inline_secret_kv"),
            ("cookie_hdr", "Cookie: sid=deadbeef", "inline_secret_kv"),
            ("ipv6_bare", "peer 2001:db8:85a3::8a2e:370:7334 timed out", "ip_address"),
            ("ipv6_bracket", "url http://[2001:db8::1]:8080/health failed", "ip_address"),
            ("private_var", "temp file /private/var/folders/xx/foo.tmp", "local_filesystem_path"),
            ("file_uri", "loaded file:///opt/app/config.json", "local_filesystem_path"),
        ] {
            let err = scan_sanitized_issue_payload("Safe title", sample)
                .expect_err(&format!("scanner must block {label}"));
            assert!(
                err.iter().any(|t| t == expected_tag),
                "{label} expected `{expected_tag}`, got {err:?}"
            );
        }
        // Rust `::` paths and clean timestamps must NOT false-positive on IPv6 scanner.
        assert!(
            scan_sanitized_issue_payload(
                "Safe title",
                "Location `plugins/serve/src/diagnose.rs` (`crate::diagnose::tests`) at 12:34:56."
            )
            .is_ok()
        );

        // 4. Local report.md MUST NOT claim "Automated sanitization passed prior to publication."
        //    and Approval-time policy drift MUST fail closed with 409 Conflict!
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(
            vec![],
            mk_clean_report(SuggestedScope::Harness, Some("--- a/f.rs\n+++ b/f.rs\n@@ -1 +1 @@\n-a\n+b\n")),
        );
        let gh = MockGitHub::new();
        gh.vis_map
            .lock()
            .await
            .insert(DEFAULT_HARNESS_REPO.into(), RepoVisibility::Public);
        let mgr = DiagnoseManager::open(layout.clone(), jobs.clone(), worker.clone(), gh.clone()).unwrap();
        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Confirm;
        pol.include_proposed_diff_public = false;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let DiagnoseTriggerOutcome::Started { job_id, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-r6-drift", "fp-r6-drift", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let drift_job = wait_for_job_stage_or_terminal(&jobs, &job_id, "awaiting_approval").await;
        let drift_rel = drift_job.metadata["local_report_path"].as_str().unwrap();
        let local_md = std::fs::read_to_string(layout.root.join(drift_rel)).unwrap();
        assert!(
            !local_md.contains("Automated sanitization passed prior to publication."),
            "local unsanitized report.md must not claim automated sanitization passed: {local_md}"
        );

        let preview = mgr.get_owner_approval_preview(&owner_scope(), &job_id).await.unwrap();
        assert!(!preview.has_proposed_diff);

        // Flip policy to include_proposed_diff_public=true AFTER preview -> content expands ->
        // MUST fail closed with 409 Conflict and 0 GitHub create/comment calls!
        let mut pol_drift = mgr.get_policy().await;
        pol_drift.include_proposed_diff_public = true;
        mgr.update_policy(&owner_scope(), pol_drift).await.unwrap();

        let drift_err = mgr
            .approve_pending_job(
                &owner_scope(),
                &job_id,
                ApproveJobRequest {
                    approval_token: preview.approval_token.clone(),
                    payload_sha256: Some(preview.payload_sha256.clone()),
                    target_repo: Some(preview.target_repo.clone()),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(drift_err.http_status(), 409, "approval content drift must fail closed with 409 Conflict");
        assert_eq!(gh.create_calls.load(Ordering::SeqCst), 0);

        // 5. Repo-scoped cooldown: an existing published_by_fingerprint entry for Repo A must NOT
        //    suppress commenting on an open issue in Repo B, and commenting updates repo/issue_number!
        {
            let mut ledger = mgr.ledger.lock().await;
            let now = utc_ms();
            let other_key = published_record_key("other-org/other-repo", "fp-r6-cd", 7);
            ledger.published_by_fingerprint.insert(
                other_key,
                PublishedIssueRecord {
                    repo: "other-org/other-repo".into(),
                    issue_number: 7,
                    issue_url: "https://github.com/other-org/other-repo/issues/7".into(),
                    last_comment_ms: now,
                    occurrences: 1,
                },
            );
            persist_ledger(&layout, &ledger).unwrap();
        }
        gh.existing_by_fp.lock().await.insert(
            "fp-r6-cd".into(),
            ExistingIssue {
                number: 42,
                html_url: "https://github.com/automagik-si/alex/issues/42".into(),
                state: "open".into(),
            },
        );
        let mut pol_auto = mgr.get_policy().await;
        pol_auto.mode = DiagnoseMode::Auto;
        pol_auto.dedup_comment_cooldown_s = 3600;
        mgr.update_policy(&owner_scope(), pol_auto).await.unwrap();

        let DiagnoseTriggerOutcome::Started { job_id: j_cd, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-r6-cd", "fp-r6-cd", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let cd_job = wait_for_job_stage_or_terminal(&jobs, &j_cd, "succeeded").await;
        assert_eq!(cd_job.status, JobStatus::Succeeded);
        assert_eq!(
            gh.comment_calls.load(Ordering::SeqCst),
            1,
            "different repo must NOT hit cooldown from other-org/other-repo"
        );
        {
            let ledger = mgr.ledger.lock().await;
            let key_main = published_record_key(DEFAULT_HARNESS_REPO, "fp-r6-cd", 42);
            let rec = ledger.published_by_fingerprint.get(&key_main).unwrap();
            assert_eq!(rec.repo, DEFAULT_HARNESS_REPO);
            assert_eq!(rec.issue_number, 42);
        }

        // 6. Restart reconciliation & ledger bounds: seed orphaned active slot, expired/consumed
        //    approvals, and > MAX_PUBLISHED_FINGERPRINTS entries -> `DiagnoseManager::open` cleans all!
        {
            let mut ledger = mgr.ledger.lock().await;
            ledger.active_by_fingerprint.insert(
                "fp-orphaned".into(),
                ActiveDiagnoseSlot {
                    job_id: "job-dead-after-restart".into(),
                    incident_id: "inc-dead".into(),
                    principal_id: "owner:primary".into(),
                    session_id: "sess:main".into(),
                    started_at_ms: 1,
                },
            );
            for i in 0..(MAX_PUBLISHED_FINGERPRINTS + 25) {
                ledger.published_by_fingerprint.insert(
                    format!("fp-bound-{i}"),
                    PublishedIssueRecord {
                        repo: DEFAULT_HARNESS_REPO.into(),
                        issue_number: i as u64,
                        issue_url: format!("https://github.com/automagik-si/alex/issues/{i}"),
                        last_comment_ms: 1000 + i as u64,
                        occurrences: 1,
                    },
                );
            }
            persist_ledger(&layout, &ledger).unwrap();
        }
        let mgr_reopened =
            DiagnoseManager::open(layout.clone(), jobs.clone(), worker, gh).unwrap();
        {
            let ledger = mgr_reopened.ledger.lock().await;
            assert!(
                !ledger.active_by_fingerprint.contains_key("fp-orphaned"),
                "DiagnoseManager::open must reconcile orphaned active_by_fingerprint slots"
            );
            assert!(
                ledger.published_by_fingerprint.len() <= MAX_PUBLISHED_FINGERPRINTS,
                "published_by_fingerprint must stay capped at MAX_PUBLISHED_FINGERPRINTS"
            );
        }
        let _ = std::fs::remove_dir_all(&layout.root);
    }

    // R8 Deterministic Regression Suite covering all 5 HIGH + 3 MEDIUM Reviewer #2 catches:
    // H1: atomic cancel vs create_issue & comment_issue commit lock;
    // H2: prune_and_bound never discards unfinalized expired approvals;
    // H3: approve_pending_job rolls back rec.consumed on persist_ledger failure;
    // H4: >11 KiB suspected_locations report stays under 8 KiB job metadata cap;
    // H5: restart incident_id seq reset never collides/overwrites earlier incident dirs;
    // M1: (repo, fp, issue) cooldown preserves Repo A across A -> B -> A switches;
    // M2: periodic 7-day incident dir cleanup runs without daemon restart;
    // M3: post-create ledger persistence failure preserves confirmed issue URL & local_only=false.
    #[tokio::test]
    async fn r8_atomic_cancel_commit_prune_rollback_metadata_cap_restart_dirs_cooldown_purge_and_ledger_warn() {
        use std::sync::atomic::AtomicBool;

        struct BarrierGitHub {
            existing_issue: Mutex<Option<ExistingIssue>>,
            entered_write_tx: watch::Sender<bool>,
            resume_write_rx: Mutex<watch::Receiver<bool>>,
            chmod_on_create: Option<PathBuf>,
            create_calls: AtomicUsize,
            comment_calls: AtomicUsize,
        }

        impl GitHubIssueTransport for BarrierGitHub {
            fn get_repo_visibility<'a>(
                &'a self,
                _repo: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<RepoVisibility, String>> + Send + 'a>> {
                Box::pin(async move { Ok(RepoVisibility::Public) })
            }
            fn find_open_issue_by_fingerprint<'a>(
                &'a self,
                _repo: &'a str,
                _fingerprint: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<ExistingIssue>, String>> + Send + 'a>> {
                Box::pin(async move { Ok(self.existing_issue.lock().await.clone()) })
            }
            fn create_issue<'a>(
                &'a self,
                repo: &'a str,
                _title: &'a str,
                _body: &'a str,
                _labels: &'a [String],
            ) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
                Box::pin(async move {
                    let n = self.create_calls.fetch_add(1, Ordering::SeqCst) as u64 + 700;
                    let _ = self.entered_write_tx.send(true);
                    let mut rx = self.resume_write_rx.lock().await.clone();
                    while !*rx.borrow_and_update() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                    #[cfg(unix)]
                    if let Some(ref p) = self.chmod_on_create {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o500));
                    }
                    Ok(PublishedIssueRef {
                        number: n,
                        html_url: format!("https://github.com/{repo}/issues/{n}"),
                        commented: false,
                    })
                })
            }
            fn comment_issue<'a>(
                &'a self,
                repo: &'a str,
                issue_number: u64,
                _body: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<PublishedIssueRef, String>> + Send + 'a>> {
                Box::pin(async move {
                    self.comment_calls.fetch_add(1, Ordering::SeqCst);
                    let _ = self.entered_write_tx.send(true);
                    let mut rx = self.resume_write_rx.lock().await.clone();
                    while !*rx.borrow_and_update() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                    Ok(PublishedIssueRef {
                        number: issue_number,
                        html_url: format!("https://github.com/{repo}/issues/{issue_number}#comment-9"),
                        commented: true,
                    })
                })
            }
        }

        // --- H1a & H1b: Atomic cancel vs create_issue AND comment_issue ---
        for test_comment in [false, true] {
            let layout = mk_temp_layout(if test_comment { "r8-h1-comment" } else { "r8-h1-create" });
            let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
            let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
            let (ew_tx, mut ew_rx) = watch::channel(false);
            let (rw_tx, rw_rx) = watch::channel(false);
            let gh = Arc::new(BarrierGitHub {
                existing_issue: Mutex::new(test_comment.then(|| ExistingIssue {
                    number: 55,
                    html_url: "https://github.com/automagik-si/alex/issues/55".into(),
                    state: "open".into(),
                })),
                entered_write_tx: ew_tx,
                resume_write_rx: Mutex::new(rw_rx),
                chmod_on_create: None,
                create_calls: AtomicUsize::new(0),
                comment_calls: AtomicUsize::new(0),
            });
            let mgr = DiagnoseManager::open(layout.clone(), jobs.clone(), worker, gh.clone()).unwrap();
            let mut pol = mgr.get_policy().await;
            pol.mode = DiagnoseMode::Auto;
            mgr.update_policy(&owner_scope(), pol).await.unwrap();

            let DiagnoseTriggerOutcome::Started { job_id, .. } = mgr
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: mk_incident("inc-h1", "fp-h1", "owner:primary", "sess:main"),
                    provenance: SpanProvenance::UserTurn,
                    scope: owner_scope(),
                })
                .await
                .unwrap()
            else {
                panic!("expected Started");
            };
            while !*ew_rx.borrow_and_update() {
                ew_rx.changed().await.unwrap();
            }
            // Job is now inside active GitHub create/comment commit phase -> cancel MUST fail with 409 Conflict!
            let cancel_err = jobs.cancel(&job_id).await.unwrap_err();
            assert_eq!(
                cancel_err.http_status(),
                409,
                "cancel during active GitHub commit (comment={test_comment}) MUST return 409 Conflict"
            );
            let _ = rw_tx.send(true);
            let settled = wait_for_job_stage_or_terminal(&jobs, &job_id, "completed").await;
            assert_eq!(settled.status, JobStatus::Succeeded);
            let _ = std::fs::remove_dir_all(&layout.root);
        }

        // --- H2, H3, H4, H5, M1, M2 ---
        let layout = mk_temp_layout("r8-core");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        // Build a valid ~12 KiB report with 60 large suspected_locations (>11 KiB alone!) -> H4
        let mut huge_report = mk_clean_report(SuggestedScope::Harness, None);
        huge_report.suspected_locations = (0..60)
            .map(|i| SuspectedLocation {
                file: format!("plugins/serve/src/module_{i:02}/deeply_nested_component_handler_path.rs"),
                line: Some(100 + i),
                reason: format!("Detailed diagnostic correlation reason #{i:02} with plenty of context text to push raw location metadata well beyond eight kilobytes."),
            })
            .collect();
        let raw_locs_len = serde_json::to_vec(&huge_report.suspected_locations).unwrap().len();
        assert!(raw_locs_len > 9000, "fixture must exceed 8 KiB raw metadata cap ({raw_locs_len}B)");
        let worker = MockWorker::succeeding(vec![], huge_report);
        let gh = MockGitHub::new();
        gh.vis_map.lock().await.insert(DEFAULT_HARNESS_REPO.into(), RepoVisibility::Public);
        gh.vis_map.lock().await.insert("acme/other-repo".into(), RepoVisibility::Private);
        let mgr = DiagnoseManager::open(layout.clone(), jobs.clone(), worker.clone(), gh.clone()).unwrap();
        let base_t = utc_ms();
        mgr.set_test_clock_ms(Some(base_t)).await;

        // H4 (Off mode) + H5 (first run with incident_id="inc-restart-1")
        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Off;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: j_h4_off, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-restart-1", "fp-h4-1", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let off_done = wait_for_job_stage_or_terminal(&jobs, &j_h4_off, "completed").await;
        assert_eq!(off_done.status, JobStatus::Succeeded, "H4: Off mode must succeed with huge report");
        let rep1_path = off_done.metadata["local_report_path"].as_str().unwrap().to_string();
        assert!(layout.root.join(&rep1_path).is_file());

        // H5: Second run with IDENTICAL incident_id="inc-restart-1" MUST use distinct directory!
        let DiagnoseTriggerOutcome::Started { job_id: j_h5_2, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-restart-1", "fp-h5-2", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let off_done2 = wait_for_job_stage_or_terminal(&jobs, &j_h5_2, "completed").await;
        assert_eq!(off_done2.status, JobStatus::Succeeded);
        let rep2_path = off_done2.metadata["local_report_path"].as_str().unwrap().to_string();
        assert_ne!(rep1_path, rep2_path, "H5: repeated incident_id must never overwrite prior incident dir");
        assert!(layout.root.join(&rep1_path).is_file());
        assert!(layout.root.join(&rep2_path).is_file());

        // H4 (Confirm mode) + H2 (prune_and_bound never strands unfinalized expired approval)
        let mut pol_cf = mgr.get_policy().await;
        pol_cf.mode = DiagnoseMode::Confirm;
        mgr.update_policy(&owner_scope(), pol_cf).await.unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: j_a, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-h2-a", "fp-h2-a", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started A");
        };
        let ja_wait = wait_for_job_stage_or_terminal(&jobs, &j_a, "awaiting_approval").await;
        assert_eq!(ja_wait.metadata["outcome"], json!("awaiting_approval"), "H4: Confirm must reach awaiting_approval");
        assert!(serde_json::to_vec(&ja_wait.metadata).unwrap().len() <= MAX_JOB_METADATA_SERIALIZED_BYTES);

        // Advance clock past Job A's TTL, then invoke `prune_and_bound` directly (simulating another
        // worker inserting a new pending approval BEFORE expiry sweep runs!) -> Job A's unconsumed
        // approval MUST NOT be pruned!
        let past_ttl = base_t + APPROVAL_TOKEN_TTL_MS + 5_000;
        mgr.set_test_clock_ms(Some(past_ttl)).await;
        {
            let mut ledger = mgr.ledger.lock().await;
            ledger.prune_and_bound(past_ttl, false);
            assert!(
                ledger.pending_approvals.contains_key(&j_a),
                "H2: prune_and_bound must NEVER drop unconsumed expired approval before sweep finalizes job"
            );
        }
        // Now trigger Job B -> expiry sweep cleanly finalizes Job A and releases its active slot!
        let DiagnoseTriggerOutcome::Started { job_id: j_b, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-h2-b", "fp-h2-b", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started B");
        };
        let ja_final = jobs.get(&j_a).await.unwrap();
        assert_eq!(ja_final.status, JobStatus::Failed, "H2: expired Job A must be finalized to Failed");
        assert_eq!(ja_final.metadata["outcome"], json!("approval_expired"));
        assert!(!mgr.ledger.lock().await.active_by_fingerprint.contains_key("fp-h2-a"));

        // H3: approve_pending_job rolls back `rec.consumed` when `persist_ledger` fails -> retry succeeds!
        wait_for_job_stage_or_terminal(&jobs, &j_b, "awaiting_approval").await;
        let prev_b = mgr.get_owner_approval_preview(&owner_scope(), &j_b).await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&layout.incidents_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let err = mgr
                .approve_pending_job(
                    &owner_scope(),
                    &j_b,
                    ApproveJobRequest {
                        approval_token: prev_b.approval_token.clone(),
                        payload_sha256: Some(prev_b.payload_sha256.clone()),
                        target_repo: Some(prev_b.target_repo.clone()),
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err.http_status(), 500);
            assert!(
                !mgr.ledger.lock().await.pending_approvals.get(&j_b).unwrap().consumed,
                "H3: failed persist_ledger MUST roll back rec.consumed to false"
            );
            std::fs::set_permissions(&layout.incidents_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let retry_ok = mgr
                .approve_pending_job(
                    &owner_scope(),
                    &j_b,
                    ApproveJobRequest {
                        approval_token: prev_b.approval_token.clone(),
                        payload_sha256: Some(prev_b.payload_sha256.clone()),
                        target_repo: Some(prev_b.target_repo.clone()),
                    },
                )
                .await
                .unwrap();
            assert!(!retry_ok.local_only && retry_ok.issue_number.is_some(), "H3: retry after rollback must succeed");
        }

        // M1: Real A -> B -> A publish sequence + legacy key migration preserves Repo A cooldown & counts!
        {
            // Seed a legacy fingerprint-only key on disk and verify `load_ledger_or_default` migrates it!
            let mut ledger = mgr.ledger.lock().await;
            ledger.published_by_fingerprint.insert(
                "fp-legacy-mig".into(),
                PublishedIssueRecord {
                    repo: DEFAULT_HARNESS_REPO.into(),
                    issue_number: 88,
                    issue_url: "https://github.com/automagik-si/alex/issues/88".into(),
                    last_comment_ms: past_ttl,
                    occurrences: 2,
                },
            );
            persist_ledger(&layout, &ledger).unwrap();
        }
        let migrated = load_ledger_or_default(&layout).unwrap();
        let mig_key = published_record_key(DEFAULT_HARNESS_REPO, "fp-legacy-mig", 88);
        assert!(
            migrated.published_by_fingerprint.contains_key(&mig_key)
                && !migrated.published_by_fingerprint.contains_key("fp-legacy-mig"),
            "legacy fingerprint-only key must migrate to composite (repo, fp, issue) key on load"
        );
        // Real A -> B -> A Auto-mode publish sequence (same fingerprint across Repo A, Repo B, then Repo A):
        let gh_aba = MockGitHub::new();
        gh_aba.vis_map.lock().await.insert(DEFAULT_HARNESS_REPO.into(), RepoVisibility::Public);
        gh_aba.vis_map.lock().await.insert("acme/other-repo".into(), RepoVisibility::Private);
        gh_aba.existing_by_fp.lock().await.insert(
            "fp-aba".into(),
            ExistingIssue {
                number: 10,
                html_url: "https://github.com/automagik-si/alex/issues/10".into(),
                state: "open".into(),
            },
        );
        let mgr_aba = DiagnoseManager::open(layout.clone(), jobs.clone(), worker.clone(), gh_aba.clone()).unwrap();
        mgr_aba.set_test_clock_ms(Some(past_ttl)).await;
        let mut pol_aba = mgr_aba.get_policy().await;
        pol_aba.mode = DiagnoseMode::Auto;
        pol_aba.max_diagnose_runs_per_day = 16;
        pol_aba.dedup_comment_cooldown_s = 3600;
        pol_aba.pinned_harness_repo = DEFAULT_HARNESS_REPO.into();
        mgr_aba.update_policy(&owner_scope(), pol_aba.clone()).await.unwrap();
        // Publish 1 (Repo A) -> posts 1 comment
        let DiagnoseTriggerOutcome::Started { job_id: j_a1, .. } = mgr_aba
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-aba-1", "fp-aba", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else { panic!("expected A1"); };
        wait_for_job_stage_or_terminal(&jobs, &j_a1, "completed").await;
        assert_eq!(gh_aba.comment_calls.load(Ordering::SeqCst), 1);
        // Switch to Repo B -> posts 1 comment on Repo B (issue #20)
        gh_aba.existing_by_fp.lock().await.insert(
            "fp-aba".into(),
            ExistingIssue {
                number: 20,
                html_url: "https://github.com/acme/other-repo/issues/20".into(),
                state: "open".into(),
            },
        );
        pol_aba.pinned_harness_repo = "acme/other-repo".into();
        mgr_aba.update_policy(&owner_scope(), pol_aba.clone()).await.unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: j_b1, .. } = mgr_aba
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-aba-2", "fp-aba", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else { panic!("expected B1"); };
        wait_for_job_stage_or_terminal(&jobs, &j_b1, "completed").await;
        assert_eq!(gh_aba.comment_calls.load(Ordering::SeqCst), 2);
        // Switch back to Repo A (issue #10) within cooldown -> MUST hit Repo A cooldown (0 extra comments)!
        gh_aba.existing_by_fp.lock().await.insert(
            "fp-aba".into(),
            ExistingIssue {
                number: 10,
                html_url: "https://github.com/automagik-si/alex/issues/10".into(),
                state: "open".into(),
            },
        );
        pol_aba.pinned_harness_repo = DEFAULT_HARNESS_REPO.into();
        mgr_aba.update_policy(&owner_scope(), pol_aba).await.unwrap();
        let DiagnoseTriggerOutcome::Started { job_id: j_a2, .. } = mgr_aba
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-aba-3", "fp-aba", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else { panic!("expected A2"); };
        let a2_done = wait_for_job_stage_or_terminal(&jobs, &j_a2, "completed").await;
        assert_eq!(a2_done.metadata["deduped_cooldown"], json!(true));
        assert_eq!(gh_aba.comment_calls.load(Ordering::SeqCst), 2, "M1: returning A->B->A must preserve Repo A cooldown");
        // Verify save_local_snapshot_only writes distinct dirs for repeated incident_id!
        mgr_aba.save_local_snapshot_only(&mk_incident("inc-snap-dup", "fp-sd", "owner:primary", "sess:main")).unwrap();
        mgr_aba.save_local_snapshot_only(&mk_incident("inc-snap-dup", "fp-sd", "owner:primary", "sess:main")).unwrap();
        let snap_dirs = std::fs::read_dir(&layout.incidents_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("inc-snap-dup-snap-"))
            .count();
        assert_eq!(snap_dirs, 2, "H3: snapshot-only persistence must use unique suffix per call");

        // M2: Periodic 7-day incident cleanup on long-running daemon without restart!
        let aged_dir = layout.incidents_dir.join("inc-aged-m2");
        std::fs::create_dir_all(&aged_dir).unwrap();
        std::fs::write(aged_dir.join("report.md"), b"old").unwrap();
        let future_8d = past_ttl + INCIDENT_LOCAL_TTL_MS + INCIDENT_PURGE_INTERVAL_MS + 60_000;
        mgr.set_test_clock_ms(Some(future_8d)).await;
        let _ = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-m2-trigger", "fp-m2-trig", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap();
        assert!(!aged_dir.exists(), "M2: aged incident dir must be purged periodically without restart");
        let _ = std::fs::remove_dir_all(&layout.root);

        // M3: Post-create ledger persist failure preserves confirmed issue URL & `local_only: false`!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let layout_m3 = mk_temp_layout("r8-m3-ledger-warn");
            let jobs_m3 = JobStore::open_and_reconcile_in_layout(&layout_m3).unwrap();
            let worker_m3 = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
            let (ew_tx, _ew_rx) = watch::channel(false);
            let (_rw_tx, rw_rx) = watch::channel(true);
            let _ = AtomicBool::new(false);
            let gh_m3 = Arc::new(BarrierGitHub {
                existing_issue: Mutex::new(None),
                entered_write_tx: ew_tx,
                resume_write_rx: Mutex::new(rw_rx),
                chmod_on_create: Some(layout_m3.incidents_dir.clone()),
                create_calls: AtomicUsize::new(0),
                comment_calls: AtomicUsize::new(0),
            });
            let mgr_m3 = DiagnoseManager::open(layout_m3.clone(), jobs_m3.clone(), worker_m3, gh_m3).unwrap();
            let mut pol_m3 = mgr_m3.get_policy().await;
            pol_m3.mode = DiagnoseMode::Auto;
            mgr_m3.update_policy(&owner_scope(), pol_m3).await.unwrap();

            let DiagnoseTriggerOutcome::Started { job_id: j_m3, .. } = mgr_m3
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: mk_incident("inc-m3", "fp-m3", "owner:primary", "sess:main"),
                    provenance: SpanProvenance::UserTurn,
                    scope: owner_scope(),
                })
                .await
                .unwrap()
            else {
                panic!("expected Started M3");
            };
            let settled_m3 = wait_for_job_stage_or_terminal(&jobs_m3, &j_m3, "completed").await;
            let _ = std::fs::set_permissions(&layout_m3.incidents_dir, std::fs::Permissions::from_mode(0o700));
            assert_eq!(settled_m3.status, JobStatus::Succeeded);
            assert_eq!(settled_m3.metadata["local_only"], json!(false), "M3: confirmed GH issue must NEVER report local_only=true");
            assert_eq!(settled_m3.metadata["issue_number"], json!(700));
            assert_eq!(settled_m3.metadata["issue_url"], json!("https://github.com/automagik-si/alex/issues/700"));
            assert_eq!(settled_m3.metadata["ledger_persist_warning"], json!(true));
            let _ = std::fs::remove_dir_all(&layout_m3.root);
        }
    }

    #[tokio::test]
    async fn r10_post_response_cancel_idle_periodic_cleanup_and_bounded_minimal_metadata() {
        // 1. H1 Post-response cancel test: cancel AFTER GitHub create/comment returns but BEFORE
        //    durable `jobs.update(Succeeded)` MUST still return 409 Conflict AND job settles Succeeded!
        for test_comment in [false, true] {
            let layout = mk_temp_layout(if test_comment { "r10-h1-comment" } else { "r10-h1-create" });
            let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
            let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
            let gh = MockGitHub::new();
            gh.vis_map.lock().await.insert(DEFAULT_HARNESS_REPO.into(), RepoVisibility::Public);
            if test_comment {
                gh.existing_by_fp.lock().await.insert(
                    "fp-r10-h1".into(),
                    ExistingIssue {
                        number: 808,
                        html_url: "https://github.com/automagik-si/alex/issues/808".into(),
                        state: "open".into(),
                    },
                );
            }
            let mgr = DiagnoseManager::open(layout.clone(), jobs.clone(), worker, gh).unwrap();
            let mut pol = mgr.get_policy().await;
            pol.mode = DiagnoseMode::Auto;
            mgr.update_policy(&owner_scope(), pol).await.unwrap();

            let (post_entered_tx, mut post_entered_rx) = watch::channel(false);
            let (post_release_tx, post_release_rx) = watch::channel(false);
            mgr.set_post_github_write_barrier(Some((post_entered_tx, post_release_rx)))
                .await;

            let DiagnoseTriggerOutcome::Started { job_id, .. } = mgr
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: mk_incident("inc-r10-h1", "fp-r10-h1", "owner:primary", "sess:main"),
                    provenance: SpanProvenance::UserTurn,
                    scope: owner_scope(),
                })
                .await
                .unwrap()
            else {
                panic!("expected Started");
            };

            while !*post_entered_rx.borrow_and_update() {
                post_entered_rx.changed().await.unwrap();
            }
            // GitHub create/comment has ALREADY returned, durable `jobs.update(Succeeded)` has NOT run yet!
            let err = jobs.cancel(&job_id).await.unwrap_err();
            assert_eq!(
                err.http_status(),
                409,
                "post-response cancel (comment={test_comment}) MUST return 409 Conflict"
            );
            let _ = post_release_tx.send(true);
            let settled = wait_for_job_stage_or_terminal(&jobs, &job_id, "completed").await;
            assert_eq!(settled.status, JobStatus::Succeeded);
            let _ = std::fs::remove_dir_all(&layout.root);
        }

        // 2. M2 Idle periodic cleanup + expired approval sweep + clean shutdown WITHOUT calling trigger_diagnose!
        let layout = mk_temp_layout("r10-m2-idle");
        let jobs = JobStore::open_and_reconcile_in_layout(&layout).unwrap();
        let worker = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
        let gh = MockGitHub::new();
        gh.vis_map.lock().await.insert(DEFAULT_HARNESS_REPO.into(), RepoVisibility::Public);
        let mgr = DiagnoseManager::open(layout.clone(), jobs.clone(), worker, gh).unwrap();
        let t0 = utc_ms();
        mgr.set_test_clock_ms(Some(t0)).await;
        let mut pol = mgr.get_policy().await;
        pol.mode = DiagnoseMode::Confirm;
        mgr.update_policy(&owner_scope(), pol).await.unwrap();

        let DiagnoseTriggerOutcome::Started { job_id: j_exp, .. } = mgr
            .trigger_diagnose(DiagnoseTriggerRequest {
                incident: mk_incident("inc-r10-exp", "fp-r10-exp", "owner:primary", "sess:main"),
                provenance: SpanProvenance::UserTurn,
                scope: owner_scope(),
            })
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        let awaiting = wait_for_job_stage_or_terminal(&jobs, &j_exp, "awaiting_approval").await;
        assert_eq!(awaiting.status, JobStatus::Running);
        let expired_dir = layout.incidents_dir.join(incident_run_dir_name("inc-r10-exp", &j_exp));
        assert!(expired_dir.exists());

        // Advance test clock 8 days past approval expiry & retention window; start idle periodic task
        // WITHOUT calling `trigger_diagnose` again!
        mgr.set_test_clock_ms(Some(t0 + (8 * 86_400_000) + INCIDENT_PURGE_INTERVAL_MS + 60_000))
            .await;
        let (shut_tx, shut_rx) = watch::channel(false);
        let cleanup_task = mgr.spawn_periodic_cleanup_with_interval(shut_rx, Duration::from_millis(20));

        // Poll up to 2s for idle cleanup to finalize expired approval AND purge the 8-day-old dir!
        let mut purged = false;
        for _ in 0..80 {
            let j = jobs.get(&j_exp).await.unwrap();
            if j.status == JobStatus::Failed && !expired_dir.exists() {
                purged = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(purged, "idle periodic cleanup must finalize expired approval AND purge old incident dir");
        let _ = shut_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), cleanup_task)
            .await
            .expect("periodic cleanup task must exit promptly on shutdown")
            .unwrap();

        // 3. H4 Oversized `issue_url` (> 8 KiB) inside `merge_job_metadata` minimal fallback MUST be
        //    capped to <= 512 bytes and final serialized metadata MUST stay <= 7 KiB!
        let (job_h4, _) = jobs
            .create(crate::jobs::CreateJobRequest {
                kind: JobKind::DiagnoseIncident,
                title: "H4 test".into(),
                stage: Some("Filing".into()),
                external_job_id: None,
                terminal_id: None,
                metadata: Some(json!({ "blob": "x".repeat(4000) })),
            })
            .await
            .unwrap();
        let huge_url = format!("https://github.com/automagik-si/alex/issues/{}", "9".repeat(9000));
        let merged = mgr
            .merge_job_metadata(
                &job_h4.id,
                json!({
                    "outcome": "completed",
                    "engine": "codex",
                    "local_only": false,
                    "issue_number": 999,
                    "issue_url": huge_url,
                }),
            )
            .await;
        let bytes = serde_json::to_vec(&merged).unwrap();
        assert!(
            bytes.len() <= MAX_JOB_METADATA_SERIALIZED_BYTES,
            "minimal fallback metadata must be <= 7 KiB, got {}",
            bytes.len()
        );
        assert!(
            merged["issue_url"].as_str().unwrap().len() <= 512,
            "issue_url in minimal fallback must be capped <= 512 bytes"
        );
        let _ = std::fs::remove_dir_all(&layout.root);

        // 4. R11 H4 Regression: Transient `JobStore::update(Succeeded)` JSONL persist failure right
        //    after GitHub `create_issue` AND `comment_issue` confirm publication MUST preserve
        //    `status == Succeeded`, `local_only == false`, `issue_number`, and `issue_url`!
        for test_comment in [false, true] {
            let layout_t = mk_temp_layout(if test_comment { "r11-h4-comment" } else { "r11-h4-create" });
            let jobs_t = JobStore::open_and_reconcile_in_layout(&layout_t).unwrap();
            let worker_t = MockWorker::succeeding(vec![], mk_clean_report(SuggestedScope::Harness, None));
            let gh_t = MockGitHub::new();
            gh_t.vis_map.lock().await.insert(DEFAULT_HARNESS_REPO.into(), RepoVisibility::Public);
            if test_comment {
                gh_t.existing_by_fp.lock().await.insert(
                    "fp-r11-h4".into(),
                    ExistingIssue {
                        number: 911,
                        html_url: "https://github.com/automagik-si/alex/issues/911".into(),
                        state: "open".into(),
                    },
                );
            }
            let mgr_t = DiagnoseManager::open(layout_t.clone(), jobs_t.clone(), worker_t, gh_t).unwrap();
            let mut pol_t = mgr_t.get_policy().await;
            pol_t.mode = DiagnoseMode::Auto;
            mgr_t.update_policy(&owner_scope(), pol_t).await.unwrap();
            jobs_t.inject_next_succeeded_update_failure().await;

            // R12: pause right between the first persist error and the recovery retry, inject a
            // concurrent `cancel()` and assert 409 Conflict while `committing_jobs` stays held!
            let (err_entered_tx, mut err_entered_rx) = watch::channel(false);
            let (err_release_tx, err_release_rx) = watch::channel(false);
            mgr_t
                .set_post_persist_error_barrier(Some((err_entered_tx, err_release_rx)))
                .await;

            let DiagnoseTriggerOutcome::Started { job_id: j_t, .. } = mgr_t
                .trigger_diagnose(DiagnoseTriggerRequest {
                    incident: mk_incident("inc-r11-h4", "fp-r11-h4", "owner:primary", "sess:main"),
                    provenance: SpanProvenance::UserTurn,
                    scope: owner_scope(),
                })
                .await
                .unwrap()
            else {
                panic!("expected Started");
            };

            tokio::time::timeout(Duration::from_secs(3), async {
                while !*err_entered_rx.borrow_and_update() {
                    err_entered_rx.changed().await.unwrap();
                }
            })
            .await
            .expect("must hit post-persist-error recovery barrier");

            let cancel_err = jobs_t
                .cancel(&j_t)
                .await
                .expect_err("cancel between ConfirmedPublishPersistFailed and recovery retry MUST fail 409");
            assert!(
                matches!(cancel_err, crate::jobs::JobError::Conflict(_)),
                "expected JobError::Conflict (409), got {cancel_err:?}"
            );
            let _ = err_release_tx.send(true);

            let settled_t = wait_for_job_stage_or_terminal(&jobs_t, &j_t, "completed").await;
            assert_eq!(
                settled_t.status,
                JobStatus::Succeeded,
                "transient persist error after confirmed GH publish (comment={test_comment}) must still settle Succeeded"
            );
            assert_eq!(settled_t.metadata["local_only"], json!(false));
            assert_eq!(settled_t.metadata["ledger_persist_warning"], json!(true));
            if test_comment {
                assert_eq!(settled_t.metadata["issue_number"], json!(911));
                assert!(
                    settled_t.metadata["issue_url"]
                        .as_str()
                        .is_some_and(|u| u.starts_with("https://github.com/automagik-si/alex/issues/911"))
                );
            } else {
                assert!(settled_t.metadata["issue_number"].as_u64().is_some());
                assert!(
                    settled_t.metadata["issue_url"]
                        .as_str()
                        .is_some_and(|u| u.starts_with("https://github.com/"))
                );
            }
            let _ = std::fs::remove_dir_all(&layout_t.root);
        }
    }
}
