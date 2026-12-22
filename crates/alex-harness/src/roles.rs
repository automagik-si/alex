//! Multi-role Mixture-of-Models (MoM) routing policy for `alex-harness`.
//!
//! Resolves independent `{route, base_url, api_key_env, model, effort}` assignments for the
//! three cognitive roles (`orchestrator`, `worker`, `verifier`) from:
//!   1. Explicit CLI flags (`--model`/`--thinking`, `--worker-model`/`--worker-effort`/`--worker-base-url`,
//!      `--verifier-model`/`--verifier-effort`/`--verifier-base-url`)
//!   2. Optional `--roles-file <PATH>` JSON policy
//!   3. Legacy single-endpoint defaults (100% unchanged when no role flags or roles file are set)
//!
//! Guarantees:
//! - Always builds role clients via `AlexLlmConfig::with_thinking(effort)` so `SamplingProfile`
//!   (temperature, top_p, top_k, `reasoning_effort`, and `chat_template_kwargs.reasoning_effort`)
//!   is never stale.
//! - Explicit worker policies disable silent fallback to the parent model/endpoint (never
//!   silently changing billed tier or corrupting mixed-role attribution).
//! - Optional `allowed_worker_tuples` fail-closed validates per-task `model`/`effort` overrides
//!   before spawning any worker.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, ThinkingLevel, WORKER_DEFAULT_MAX_TOKENS,
    WORKER_HARD_CONTEXT_WINDOW, resolve_worker_model, validate_fast_mode_for_model,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Hard cap on `--roles-file` size (1 MiB) to prevent memory exhaustion on hostile/accidental inputs.
pub const MAX_ROLES_FILE_BYTES: u64 = 1024 * 1024;

/// Trusted endpoint profile declared in `--roles-file` under `"routes"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteProfile {
    pub base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_vision: Option<bool>,
}

/// Role assignment entry in `--roles-file` for `orchestrator`, `worker`, or `verifier`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleAssignment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
}

/// Approved worker tuple rule in `--roles-file` (`allowed_worker_tuples`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerTupleRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
}

/// Top-level JSON structure accepted by `--roles-file <PATH>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolesFile {
    #[serde(default)]
    pub routes: BTreeMap<String, RouteProfile>,
    #[serde(default)]
    pub orchestrator: Option<RoleAssignment>,
    #[serde(default)]
    pub worker: Option<RoleAssignment>,
    #[serde(default)]
    pub verifier: Option<RoleAssignment>,
    #[serde(default)]
    pub allowed_worker_tuples: Vec<WorkerTupleRule>,
    #[serde(default)]
    pub strict_verifier_gate: Option<bool>,
}

/// CLI role override inputs collected from `alex run` / `alex tui`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleCliOverrides {
    pub orchestrator_model_explicit: bool,
    pub orchestrator_effort_explicit: bool,
    pub orchestrator_base_url_explicit: bool,
    pub orchestrator_model: String,
    pub orchestrator_effort: ThinkingLevel,
    pub orchestrator_base_url: String,
    pub orchestrator_api_key_env: Option<String>,
    pub fast: bool,
    pub worker_model: Option<String>,
    pub worker_effort: Option<ThinkingLevel>,
    pub worker_base_url: Option<String>,
    pub worker_max_tokens: Option<u32>,
    pub worker_context_window: Option<u32>,
    pub verifier_model: Option<String>,
    pub verifier_effort: Option<ThinkingLevel>,
    pub verifier_base_url: Option<String>,
}

impl Default for RoleCliOverrides {
    fn default() -> Self {
        Self {
            orchestrator_model_explicit: false,
            orchestrator_effort_explicit: false,
            orchestrator_base_url_explicit: false,
            orchestrator_model: String::new(),
            orchestrator_effort: ThinkingLevel::High,
            orchestrator_base_url: String::new(),
            orchestrator_api_key_env: None,
            fast: false,
            worker_model: None,
            worker_effort: None,
            worker_base_url: None,
            worker_max_tokens: None,
            worker_context_window: None,
            verifier_model: None,
            verifier_effort: None,
            verifier_base_url: None,
        }
    }
}

/// Concrete resolved endpoint + model + effort target for a role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRoleTarget {
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    pub model: String,
    pub effort: ThinkingLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_vision: Option<bool>,
}

/// Resolved approved worker tuple for per-task override validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedWorkerTuple {
    pub route: Option<String>,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub model: String,
    pub effort: Option<ThinkingLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
}

/// Resolved multi-role policy shared identically by `RunConfig`, `LoopOpts`, and `TuiSessionOptions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolePolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestrator: Option<ResolvedRoleTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<ResolvedRoleTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier: Option<ResolvedRoleTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_worker_tuples: Vec<ResolvedWorkerTuple>,
    /// True whenever an explicit worker role was configured via CLI or `--roles-file`.
    /// Disables silent fallback to the parent orchestrator model/endpoint.
    #[serde(default)]
    pub worker_explicit: bool,
    /// True whenever an explicit verifier role was configured (or `strict_verifier_gate: true`).
    /// Requires explicit `Approve` on the final candidate digest; `Unverified` or low headroom
    /// terminates as `status = "unverified"` rather than silently passing.
    #[serde(default)]
    pub strict_verifier_gate: bool,
    /// Explicit CLI `--worker-max-tokens` override preserved across same-route tuple matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_worker_max_tokens: Option<u32>,
    /// Explicit CLI `--worker-context-window` override preserved across same-route tuple matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_worker_context_window: Option<u32>,
}

impl RolesFile {
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let file = std::fs::File::open(path)
            .with_context(|| format!("opening roles file {}", path.display()))?;
        let mut raw = String::new();
        let mut limited = file.take(MAX_ROLES_FILE_BYTES + 1);
        limited
            .read_to_string(&mut raw)
            .with_context(|| format!("reading roles file {}", path.display()))?;
        if (raw.len() as u64) > MAX_ROLES_FILE_BYTES {
            bail!(
                "roles file {} exceeds maximum allowed size of {} bytes",
                path.display(),
                MAX_ROLES_FILE_BYTES
            );
        }
        Self::parse_json(&raw).with_context(|| format!("parsing roles file {}", path.display()))
    }

    pub fn parse_json(raw: &str) -> Result<Self> {
        let parsed: Self = serde_json::from_str(raw)?;
        for (name, route) in &parsed.routes {
            if name.trim().is_empty() {
                bail!("roles file contains empty route name");
            }
            validate_base_url(&route.base_url)
                .with_context(|| format!("invalid base_url on route `{name}`"))?;
            if let Some(env_name) = &route.api_key_env {
                validate_env_var_name(env_name)
                    .with_context(|| format!("invalid api_key_env on route `{name}`"))?;
            }
        }
        Ok(parsed)
    }
}

pub fn validate_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("base_url must not be empty");
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("base_url must not contain whitespace or control characters");
    }
    if trimmed.contains('#') || trimmed.contains('?') {
        bail!("base_url must not contain query or fragment components");
    }
    if trimmed.contains('\\') {
        // HTTP clients read it as `/`, so the host would depend on who parses the URL.
        bail!("base_url must not contain a backslash");
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| anyhow::anyhow!("base_url must start with http:// or https://"))?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        bail!("base_url is missing host");
    }
    if authority.contains('@') {
        bail!("base_url must not contain embedded userinfo credentials");
    }
    let host_only = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("base_url has unclosed IPv6 literal"))?;
        &authority[1..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host_only.is_empty() {
        bail!("base_url is missing host");
    }
    if url_origin(trimmed).is_none_or(|(_, _, port)| port == 0) {
        bail!("base_url has an invalid port");
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Canonical `(scheme, host, port)` origin tuple for cross-origin credential isolation.
fn url_origin(base_url: &str) -> Option<(String, String, u16)> {
    let trimmed = base_url.trim();
    let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r, 80u16)
    } else {
        return None;
    };
    let authority = rest.split('/').next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let h = &authority[..=end];
        let tail = &authority[end + 1..];
        let p = if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>().ok()?
        } else if tail.is_empty() {
            default_port
        } else {
            return None;
        };
        (h.to_ascii_lowercase(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        (h.to_ascii_lowercase(), ps.parse::<u16>().ok()?)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    Some((scheme.to_string(), host, port))
}

fn same_origin(a: &str, b: &str) -> bool {
    match (url_origin(a), url_origin(b)) {
        (Some(oa), Some(ob)) => oa == ob,
        _ => false,
    }
}

/// Strictly resolve an explicitly configured role `api_key_env` variable with ZERO fallback to
/// ambient global keys or `~/.alex/credentials.json` (prevents silent cross-provider key leakage).
fn resolve_explicit_env_key(env_name: &str) -> Result<String> {
    let clean = validate_env_var_name(env_name)?;
    match std::env::var(&clean) {
        Ok(val) if !val.trim().is_empty() => Ok(val.trim().to_string()),
        Ok(_) => bail!("explicit role api_key_env `{clean}` is set but empty"),
        Err(_) => bail!("explicit role api_key_env `{clean}` is not set in environment"),
    }
}

fn validate_env_var_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        bail!("api_key_env must not be empty");
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        bail!(
            "api_key_env `{trimmed}` must be an environment variable identifier (not a raw secret)"
        );
    }
    Ok(trimmed.to_string())
}

fn canonical_alex_tier(model: &str) -> Option<&str> {
    let m = model.trim();
    let leaf = m.rsplit('/').next().unwrap_or(m);
    if leaf.eq_ignore_ascii_case("alex-free") {
        Some("alex-free")
    } else if leaf.eq_ignore_ascii_case("alex-eco") {
        Some("alex-eco")
    } else if leaf.eq_ignore_ascii_case("alex")
        || leaf.to_ascii_lowercase().starts_with("alex-")
    {
        Some("alex-paid")
    } else {
        None
    }
}

/// Enforce that restricted orchestrator tiers (`alex-free`, `alex-eco`) cannot escalate to
/// higher/paid `alex*` tiers (including `alex`, `alex-fast`, `alex-swarm`, `alex-swift`, etc.).
fn exceeds_tier_ceiling(orch_model: &str, target_model: &str) -> bool {
    match (canonical_alex_tier(orch_model), canonical_alex_tier(target_model)) {
        (Some("alex-free"), Some("alex-eco" | "alex-paid")) => true,
        (Some("alex-eco"), Some("alex-paid")) => true,
        _ => false,
    }
}

fn validate_budget_bounds(
    label: &str,
    max_tokens: Option<u32>,
    context_window: Option<u32>,
) -> Result<()> {
    if let Some(mt) = max_tokens
        && !(1_024..=131_072).contains(&mt)
    {
        bail!("{label} max_tokens must be in 1024..=131072 (got {mt})");
    }
    if let Some(cw) = context_window
        && !(8_192..=262_144).contains(&cw)
    {
        bail!("{label} context_window must be in 8192..=262144 (got {cw})");
    }
    if let (Some(mt), Some(cw)) = (max_tokens, context_window)
        && cw < mt.saturating_add(4_096)
    {
        bail!(
            "{label} context_window ({cw}) is too small for max_tokens ({mt}); need at least {}",
            mt.saturating_add(4_096)
        );
    }
    Ok(())
}

fn resolve_route_fields(
    role_name: &str,
    assignment: Option<&RoleAssignment>,
    routes: &BTreeMap<String, RouteProfile>,
    fallback_base_url: &str,
    fallback_api_key_env: Option<&str>,
) -> Result<(
    Option<String>,
    String,
    Option<String>,
    Option<u32>,
    Option<u32>,
    Option<bool>,
)> {
    let mut route_name: Option<String> = None;
    let mut base_url = validate_base_url(fallback_base_url)?;
    let mut api_key_env = fallback_api_key_env.map(str::to_string);
    let mut max_tokens = None;
    let mut context_window = None;
    let mut supports_vision = None;

    if let Some(a) = assignment {
        if let Some(rname) = a.route.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let prof = routes.get(rname).ok_or_else(|| {
                anyhow::anyhow!("role `{role_name}` references unknown route `{rname}`")
            })?;
            route_name = Some(rname.to_string());
            let new_url = validate_base_url(&prof.base_url)?;
            // Do not carry fallback credentials across an origin change.
            api_key_env = if prof.api_key_env.is_some() {
                prof.api_key_env.clone()
            } else if same_origin(&new_url, &base_url) {
                api_key_env
            } else {
                None
            };
            base_url = new_url;
            validate_budget_bounds(
                &format!("route `{rname}`"),
                prof.max_tokens,
                prof.context_window,
            )?;
            max_tokens = prof.max_tokens;
            context_window = prof.context_window;
            supports_vision = prof.supports_vision;
        }
        if let Some(bu) = a.base_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let new_url = validate_base_url(bu)?;
            if !same_origin(&new_url, &base_url) {
                api_key_env = None;
            }
            // Explicit base_url override invalidates the named route and its route-scoped limits.
            route_name = None;
            max_tokens = None;
            context_window = None;
            supports_vision = None;
            base_url = new_url;
        }
        if let Some(ev) = a.api_key_env.as_deref() {
            api_key_env = Some(validate_env_var_name(ev)?);
        }
        if let Some(mt) = a.max_tokens {
            max_tokens = Some(mt);
        }
        if let Some(cw) = a.context_window {
            context_window = Some(cw);
        }
        validate_budget_bounds(&format!("role `{role_name}`"), max_tokens, context_window)?;
    }
    Ok((
        route_name,
        base_url,
        api_key_env,
        max_tokens,
        context_window,
        supports_vision,
    ))
}

impl RolePolicy {
    /// Resolve unified role policy from optional `--roles-file` and explicit CLI overrides.
    /// Precedence: Explicit CLI > `--roles-file` > legacy defaults.
    pub fn resolve(file: Option<&RolesFile>, cli: &RoleCliOverrides) -> Result<Self> {
        let empty = RolesFile::default();
        let rf = file.unwrap_or(&empty);
        for (rname, prof) in &rf.routes {
            validate_budget_bounds(
                &format!("route `{rname}`"),
                prof.max_tokens,
                prof.context_window,
            )?;
        }

        // 1. Orchestrator target (CLI overrides file; file overrides env/default).
        let (mut orch_route, mut orch_base, mut orch_key_env, mut orch_mt, mut orch_cw, mut orch_vis) =
            resolve_route_fields(
                "orchestrator",
                rf.orchestrator.as_ref(),
                &rf.routes,
                &cli.orchestrator_base_url,
                cli.orchestrator_api_key_env.as_deref(),
            )?;
        if cli.orchestrator_base_url_explicit {
            let new_url = validate_base_url(&cli.orchestrator_base_url)?;
            if !same_origin(&new_url, &orch_base) {
                orch_key_env = None;
            }
            orch_route = None;
            orch_mt = None;
            orch_cw = None;
            orch_vis = None;
            orch_base = new_url;
        }
        if let Some(ev) = cli.orchestrator_api_key_env.as_deref() {
            orch_key_env = Some(validate_env_var_name(ev)?);
        }
        let orch_model = if cli.orchestrator_model_explicit {
            cli.orchestrator_model.trim().to_string()
        } else if let Some(m) = rf
            .orchestrator
            .as_ref()
            .and_then(|o| o.model.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            m.to_string()
        } else {
            cli.orchestrator_model.trim().to_string()
        };
        let orch_effort = if cli.orchestrator_effort_explicit {
            cli.orchestrator_effort
        } else if let Some(eff) = rf
            .orchestrator
            .as_ref()
            .and_then(|o| o.effort.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            ThinkingLevel::parse(eff)
                .with_context(|| format!("invalid orchestrator effort `{eff}` in roles file"))?
        } else {
            cli.orchestrator_effort
        };
        validate_fast_mode_for_model(&orch_model, cli.fast)?;

        let orchestrator = Some(ResolvedRoleTarget {
            role: "orchestrator".into(),
            route: orch_route,
            base_url: orch_base.clone(),
            api_key_env: orch_key_env,
            model: orch_model.clone(),
            effort: orch_effort,
            max_tokens: orch_mt,
            context_window: orch_cw,
            supports_vision: orch_vis,
        });

        // 2. Worker target (explicit if set via CLI, roles file worker, or allowed_worker_tuples).
        let has_worker_target = rf.worker.is_some()
            || cli.worker_model.is_some()
            || cli.worker_effort.is_some()
            || cli.worker_base_url.is_some()
            || cli.worker_max_tokens.is_some()
            || cli.worker_context_window.is_some();
        let worker_explicit = rf.worker.is_some()
            || cli.worker_model.is_some()
            || cli.worker_effort.is_some()
            || cli.worker_base_url.is_some()
            || !rf.allowed_worker_tuples.is_empty();
        let worker = if has_worker_target {
            let (mut w_route, mut w_base, mut w_key_env, mut w_mt, mut w_cw, mut w_vis) = resolve_route_fields(
                "worker",
                rf.worker.as_ref(),
                &rf.routes,
                &orch_base,
                orchestrator.as_ref().and_then(|o| o.api_key_env.as_deref()),
            )?;
            if let Some(bu) = cli.worker_base_url.as_deref() {
                let new_url = validate_base_url(bu).context("invalid --worker-base-url")?;
                if !same_origin(&new_url, &w_base) {
                    w_key_env = None;
                }
                w_route = None;
                w_mt = None;
                w_cw = None;
                w_vis = None;
                w_base = new_url;
            }
            if let Some(mt) = cli.worker_max_tokens {
                if !(1_024..=131_072).contains(&mt) {
                    bail!("--worker-max-tokens must be in 1024..=131072 (got {mt})");
                }
                w_mt = Some(mt);
            }
            if let Some(cw) = cli.worker_context_window {
                if !(8_192..=262_144).contains(&cw) {
                    bail!("--worker-context-window must be in 8192..=262144 (got {cw})");
                }
                w_cw = Some(cw);
            }
            if let (Some(mt), Some(cw)) = (w_mt, w_cw)
                && cw < mt.saturating_add(4_096)
            {
                bail!(
                    "worker context_window ({cw}) is too small for worker max_tokens ({mt}); need at least {}",
                    mt.saturating_add(4_096)
                );
            }
            let w_model = if let Some(m) = cli
                .worker_model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                m.to_string()
            } else if let Some(m) = rf
                .worker
                .as_ref()
                .and_then(|w| w.model.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                m.to_string()
            } else {
                resolve_worker_model(&orch_model)
            };
            let w_effort = if let Some(e) = cli.worker_effort {
                e
            } else if let Some(eff) = rf
                .worker
                .as_ref()
                .and_then(|w| w.effort.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                ThinkingLevel::parse(eff)
                    .with_context(|| format!("invalid worker effort `{eff}` in roles file"))?
            } else {
                orch_effort
            };
            if exceeds_tier_ceiling(&orch_model, &w_model) {
                bail!(
                    "worker model `{w_model}` cannot exceed orchestrator tier `{orch_model}` ceiling"
                );
            }
            validate_fast_mode_for_model(&w_model, cli.fast)?;
            Some(ResolvedRoleTarget {
                role: "worker".into(),
                route: w_route,
                base_url: w_base,
                api_key_env: w_key_env,
                model: w_model,
                effort: w_effort,
                max_tokens: w_mt,
                context_window: w_cw,
                supports_vision: w_vis,
            })
        } else {
            None
        };

        // 3. Verifier target (explicit if set via CLI or roles file).
        let verifier_explicit = rf.verifier.is_some()
            || cli.verifier_model.is_some()
            || cli.verifier_effort.is_some()
            || cli.verifier_base_url.is_some();
        let verifier = if verifier_explicit {
            let (mut v_route, mut v_base, mut v_key_env, mut v_mt, mut v_cw, mut v_vis) = resolve_route_fields(
                "verifier",
                rf.verifier.as_ref(),
                &rf.routes,
                &orch_base,
                orchestrator.as_ref().and_then(|o| o.api_key_env.as_deref()),
            )?;
            if let Some(bu) = cli.verifier_base_url.as_deref() {
                let new_url = validate_base_url(bu).context("invalid --verifier-base-url")?;
                if !same_origin(&new_url, &v_base) {
                    v_key_env = None;
                }
                v_route = None;
                v_mt = None;
                v_cw = None;
                v_vis = None;
                v_base = new_url;
            }
            if v_vis == Some(false) {
                bail!("verifier route explicitly declares supports_vision=false");
            }
            let v_model = if let Some(m) = cli
                .verifier_model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                m.to_string()
            } else if let Some(m) = rf
                .verifier
                .as_ref()
                .and_then(|v| v.model.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                m.to_string()
            } else {
                orch_model.clone()
            };
            let v_effort = if let Some(e) = cli.verifier_effort {
                e
            } else if let Some(eff) = rf
                .verifier
                .as_ref()
                .and_then(|v| v.effort.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                ThinkingLevel::parse(eff)
                    .with_context(|| format!("invalid verifier effort `{eff}` in roles file"))?
            } else {
                ThinkingLevel::Low
            };
            if exceeds_tier_ceiling(&orch_model, &v_model) {
                bail!(
                    "verifier model `{v_model}` cannot exceed orchestrator tier `{orch_model}` ceiling"
                );
            }
            validate_fast_mode_for_model(&v_model, cli.fast)?;
            Some(ResolvedRoleTarget {
                role: "verifier".into(),
                route: v_route,
                base_url: v_base,
                api_key_env: v_key_env,
                model: v_model,
                effort: v_effort,
                max_tokens: v_mt,
                context_window: v_cw,
                supports_vision: v_vis,
            })
        } else {
            None
        };

        // 4. Approved worker tuples for per-task override validation.
        let mut allowed_worker_tuples = Vec::with_capacity(rf.allowed_worker_tuples.len());
        for rule in &rf.allowed_worker_tuples {
            let model = rule.model.trim();
            if model.is_empty() {
                bail!("allowed_worker_tuples entry has empty model");
            }
            if exceeds_tier_ceiling(&orch_model, model) {
                bail!(
                    "allowed_worker_tuples model `{model}` exceeds orchestrator tier `{orch_model}` ceiling"
                );
            }
            validate_fast_mode_for_model(model, cli.fast)?;
            let (route, base_url, api_key_env, max_tokens, context_window) = if let Some(rname) =
                rule.route.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                let prof = rf.routes.get(rname).ok_or_else(|| {
                    anyhow::anyhow!(
                        "allowed_worker_tuples entry for `{model}` references unknown route `{rname}`"
                    )
                })?;
                validate_budget_bounds(
                    &format!("route `{rname}`"),
                    prof.max_tokens,
                    prof.context_window,
                )?;
                (
                    Some(rname.to_string()),
                    Some(validate_base_url(&prof.base_url)?),
                    prof.api_key_env.clone(),
                    prof.max_tokens,
                    prof.context_window,
                )
            } else {
                (None, None, None, None, None)
            };
            let effort = rule
                .effort
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ThinkingLevel::parse)
                .transpose()
                .with_context(|| format!("invalid effort in allowed_worker_tuples for `{model}`"))?;
            allowed_worker_tuples.push(ResolvedWorkerTuple {
                route,
                base_url,
                api_key_env,
                model: model.to_string(),
                effort,
                max_tokens,
                context_window,
            });
        }

        let strict_verifier_gate = rf.strict_verifier_gate.unwrap_or(verifier_explicit);

        Ok(Self {
            orchestrator,
            worker,
            verifier,
            allowed_worker_tuples,
            worker_explicit,
            strict_verifier_gate,
            cli_worker_max_tokens: cli.worker_max_tokens,
            cli_worker_context_window: cli.worker_context_window,
        })
    }

    /// Apply resolved orchestrator role target onto an `AlexLlmConfig` (using `with_thinking` so
    /// sampling profile stays consistent, clearing cross-origin keys, and failing closed on
    /// explicit `api_key_env`).
    pub fn apply_to_orchestrator_config(&self, mut cfg: AlexLlmConfig) -> Result<AlexLlmConfig> {
        if let Some(orch) = &self.orchestrator {
            let origin_changed = !same_origin(&cfg.base_url, &orch.base_url);
            cfg.base_url = orch.base_url.clone();
            cfg.model = orch.model.clone();
            cfg = cfg.with_thinking(orch.effort);
            if let Some(mt) = orch.max_tokens {
                cfg.max_tokens = mt;
            }
            if let Some(cw) = orch.context_window {
                cfg.context_window = cw;
            }
            if let Some(env_name) = orch.api_key_env.as_deref() {
                cfg.api_key = Some(resolve_explicit_env_key(env_name)?);
            } else if origin_changed {
                cfg.api_key = None;
            }
        }
        Ok(cfg)
    }

    /// Validate and resolve the exact worker target for a task/workflow call BEFORE spawning.
    /// Precedence: per-task override > configured worker default > legacy `resolve_worker_model`.
    pub fn resolve_worker_for_task(
        &self,
        parent_cfg: &AlexLlmConfig,
        req_model: Option<&str>,
        req_effort: Option<ThinkingLevel>,
    ) -> Result<ResolvedRoleTarget> {
        let req_model_clean = req_model.map(str::trim).filter(|s| !s.is_empty());

        let (
            mut route,
            mut base_url,
            mut api_key_env,
            default_model,
            default_effort,
            mut max_tokens,
            mut context_window,
        ) = if let Some(w) = &self.worker {
            (
                w.route.clone(),
                w.base_url.clone(),
                w.api_key_env.clone(),
                w.model.clone(),
                w.effort,
                w.max_tokens,
                w.context_window,
            )
        } else {
            (
                None,
                parent_cfg.base_url.clone(),
                None,
                resolve_worker_model(&parent_cfg.model),
                parent_cfg.thinking,
                None,
                None,
            )
        };

        let model = req_model_clean.map(str::to_string).unwrap_or(default_model);
        let effort = req_effort.unwrap_or(default_effort);

        if exceeds_tier_ceiling(&parent_cfg.model, &model) {
            bail!(
                "task worker model `{model}` cannot exceed parent tier `{}` ceiling",
                parent_cfg.model
            );
        }

        if !self.allowed_worker_tuples.is_empty() {
            let matched = self.allowed_worker_tuples.iter().find(|t| {
                t.model == model && t.effort.is_none_or(|allowed_eff| allowed_eff == effort)
            });
            let Some(tuple) = matched else {
                bail!(
                    "worker tuple (model=`{model}`, effort=`{}`) is not in allowed_worker_tuples",
                    effort.as_str()
                );
            };
            if let Some(tr) = &tuple.route {
                let switched_route = route.as_deref() != Some(tr.as_str());
                route = Some(tr.clone());
                if switched_route {
                    // Switching to another named route replaces route-scoped limits cleanly
                    // (preserving explicit CLI overrides above route defaults).
                    max_tokens = self.cli_worker_max_tokens.or(tuple.max_tokens);
                    context_window = self.cli_worker_context_window.or(tuple.context_window);
                } else {
                    // Same-route tuple match: never overwrite explicit CLI or roles-file [worker] limits.
                    if max_tokens.is_none() && tuple.max_tokens.is_some() {
                        max_tokens = tuple.max_tokens;
                    }
                    if context_window.is_none() && tuple.context_window.is_some() {
                        context_window = tuple.context_window;
                    }
                }
            }
            if let Some(tb) = &tuple.base_url {
                if !same_origin(tb, &base_url) && tuple.api_key_env.is_none() {
                    api_key_env = None;
                }
                base_url = tb.clone();
            }
            if let Some(tk) = &tuple.api_key_env {
                api_key_env = Some(tk.clone());
            }
        } else if self.worker_explicit
            && let Some(w) = &self.worker
        {
            if let Some(explicit_req) = req_model_clean
                && explicit_req != w.model
            {
                bail!(
                    "task requested unapproved worker model `{explicit_req}` (configured worker policy pins `{}`; add allowed_worker_tuples in --roles-file to permit overrides)",
                    w.model
                );
            }
            if let Some(explicit_eff) = req_effort
                && explicit_eff != w.effort
            {
                bail!(
                    "task requested unapproved worker effort `{}` (configured worker policy pins `{}`; add allowed_worker_tuples in --roles-file to permit overrides)",
                    explicit_eff.as_str(),
                    w.effort.as_str()
                );
            }
        }

        Ok(ResolvedRoleTarget {
            role: "worker".into(),
            route,
            base_url,
            api_key_env,
            model,
            effort,
            max_tokens,
            context_window,
            supports_vision: None,
        })
    }

    /// Build a worker `AlexLlmClient` from a resolved worker target, using `with_thinking` so
    /// `SamplingProfile` is always fresh, enforcing worker 65,536 context / 16,384 output caps,
    /// isolating credentials across origins, and failing closed on unset explicit `api_key_env`.
    pub fn build_worker_client(
        &self,
        parent_cfg: &AlexLlmConfig,
        target: &ResolvedRoleTarget,
    ) -> Result<AlexLlmClient> {
        let mut wcfg = parent_cfg.clone();
        let origin_changed = !same_origin(&parent_cfg.base_url, &target.base_url);
        wcfg.base_url = target.base_url.clone();
        wcfg.model = target.model.clone();
        wcfg = wcfg.with_thinking(target.effort);
        if let Some(env_name) = target.api_key_env.as_deref() {
            wcfg.api_key = Some(resolve_explicit_env_key(env_name)?);
        } else if origin_changed {
            wcfg.api_key = None;
        }
        validate_budget_bounds("worker", target.max_tokens, target.context_window)?;
        if target.context_window.is_none() && parent_cfg.context_window < 8_192 {
            bail!(
                "parent context_window ({}) is below minimum worker context window (8192)",
                parent_cfg.context_window
            );
        }
        if let Some(explicit_mt) = target.max_tokens {
            if let Some(explicit_cw) = target.context_window {
                wcfg.context_window = explicit_cw;
                wcfg.max_tokens = explicit_mt;
            } else {
                // Inferred context window: expand for large explicit output budgets ONLY within
                // the parent's actual context ceiling; if parent is smaller, clamp max_tokens instead
                // of inflating context_window past parent capacity.
                let parent_cap = parent_cfg.context_window;
                let inferred_cw = if explicit_mt > WORKER_DEFAULT_MAX_TOKENS {
                    WORKER_HARD_CONTEXT_WINDOW
                        .saturating_add(explicit_mt)
                        .min(parent_cap)
                } else {
                    WORKER_HARD_CONTEXT_WINDOW.min(parent_cap)
                };
                wcfg.context_window = inferred_cw;
                wcfg.max_tokens = explicit_mt.min(inferred_cw.saturating_sub(4_096).max(1_024));
            }
        } else {
            wcfg.context_window = match target.context_window {
                Some(explicit_cw) => explicit_cw,
                None => WORKER_HARD_CONTEXT_WINDOW.min(parent_cfg.context_window),
            };
            wcfg.max_tokens = parent_cfg
                .max_tokens
                .min(WORKER_DEFAULT_MAX_TOKENS)
                .min(wcfg.context_window.saturating_sub(4_096).max(1_024));
        }
        AlexLlmClient::new(wcfg)
    }

    /// Build the Visual Verifier client and effort level. When no explicit verifier role is
    /// configured, returns the parent client at `ThinkingLevel::Low` (unchanged legacy mode).
    pub fn build_verifier_client(
        &self,
        parent_client: &AlexLlmClient,
    ) -> Result<(AlexLlmClient, ThinkingLevel, String, Option<String>)> {
        let Some(v) = &self.verifier else {
            return Ok((
                parent_client.clone(),
                ThinkingLevel::Low,
                parent_client.config.model.clone(),
                None,
            ));
        };
        let mut vcfg = parent_client.config.clone();
        let origin_changed = !same_origin(&parent_client.config.base_url, &v.base_url);
        vcfg.base_url = v.base_url.clone();
        vcfg.model = v.model.clone();
        vcfg = vcfg.with_thinking(v.effort);
        if let Some(env_name) = v.api_key_env.as_deref() {
            vcfg.api_key = Some(resolve_explicit_env_key(env_name)?);
        } else if origin_changed {
            vcfg.api_key = None;
        }
        if let Some(mt) = v.max_tokens {
            vcfg.max_tokens = mt;
        }
        if let Some(cw) = v.context_window {
            vcfg.context_window = cw;
        }
        let client = AlexLlmClient::new(vcfg)?;
        Ok((client, v.effort, v.model.clone(), v.route.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::alex_llm::{ChatMessage, build_request_body};

    #[test]
    fn roles_file_precedence_sampling_profile_and_worker_tuple_validation() {
        let raw = r#"{
            "routes": {
                "orch-pool": { "base_url": "http://127.0.0.1:8400/v1", "context_window": 262144 },
                "worker-pool": { "base_url": "http://127.0.0.1:8401/v1" },
                "verifier-pool": { "base_url": "http://127.0.0.1:8402/v1", "supports_vision": true }
            },
            "orchestrator": { "route": "orch-pool", "model": "Qwen/Qwen4-35B-A3B-FP8", "effort": "xhigh" },
            "worker": { "route": "worker-pool", "model": "worker-fast-fp8", "effort": "xhigh" },
            "verifier": { "route": "verifier-pool", "model": "vision-critic", "effort": "high" },
            "allowed_worker_tuples": [
                { "route": "worker-pool", "model": "worker-fast-fp8", "effort": "xhigh" },
                { "route": "worker-pool", "model": "worker-fast-fp8", "effort": "high" }
            ]
        }"#;
        let rf = RolesFile::parse_json(raw).unwrap();
        let cli = RoleCliOverrides {
            orchestrator_model: "alex".into(),
            orchestrator_effort: ThinkingLevel::High,
            orchestrator_base_url: "https://api.automagik.si/v1".into(),
            ..RoleCliOverrides::default()
        };
        let policy = RolePolicy::resolve(Some(&rf), &cli).unwrap();
        assert!(policy.worker_explicit);
        assert!(policy.strict_verifier_gate);
        assert_eq!(policy.orchestrator.as_ref().unwrap().model, "Qwen/Qwen4-35B-A3B-FP8");
        assert_eq!(policy.orchestrator.as_ref().unwrap().effort, ThinkingLevel::XHigh);
        assert_eq!(policy.worker.as_ref().unwrap().base_url, "http://127.0.0.1:8401/v1");
        assert_eq!(policy.verifier.as_ref().unwrap().effort, ThinkingLevel::High);

        let parent_cfg = policy
            .apply_to_orchestrator_config(AlexLlmConfig::new(
                "https://api.automagik.si/v1",
                "alex",
                ThinkingLevel::High,
            ))
            .unwrap();
        let w_target = policy
            .resolve_worker_for_task(&parent_cfg, None, None)
            .unwrap();
        let w_client = policy.build_worker_client(&parent_cfg, &w_target).unwrap();
        assert_eq!(w_client.config.base_url, "http://127.0.0.1:8401/v1");
        assert_eq!(w_client.config.model, "worker-fast-fp8");
        assert_eq!(w_client.config.thinking, ThinkingLevel::XHigh);
        assert_eq!(w_client.config.context_window, WORKER_HARD_CONTEXT_WINDOW);
        assert_eq!(w_client.config.max_tokens, WORKER_DEFAULT_MAX_TOKENS);

        // Verify BOTH wire xhigh fields (`reasoning_effort` + `chat_template_kwargs.reasoning_effort`)!
        let body = build_request_body(&w_client.config, &[ChatMessage::user_text("hi")], &[], true);
        assert_eq!(body["reasoning_effort"], "xhigh");
        assert_eq!(body["chat_template_kwargs"]["reasoning_effort"], "xhigh");
        assert_eq!(body["chat_template_kwargs"]["enable_thinking"], true);

        // Unapproved worker model or effort fails closed before spawn.
        assert!(policy.resolve_worker_for_task(&parent_cfg, Some("unapproved-model"), None).is_err());
        assert!(policy.resolve_worker_for_task(&parent_cfg, Some("worker-fast-fp8"), Some(ThinkingLevel::Off)).is_err());
        assert!(policy.resolve_worker_for_task(&parent_cfg, Some("worker-fast-fp8"), Some(ThinkingLevel::High)).is_ok());

        // Unknown route fails closed.
        let bad_route = r#"{"worker":{"route":"missing","model":"x"}}"#;
        assert!(RolePolicy::resolve(Some(&RolesFile::parse_json(bad_route).unwrap()), &cli).is_err());
    }

    #[test]
    fn cli_overrides_roles_file_and_preserves_free_tier_ceiling() {
        let rf = RolesFile::parse_json(
            r#"{"worker":{"base_url":"http://127.0.0.1:8401/v1","model":"file-worker","effort":"low"}}"#,
        )
        .unwrap();
        let cli = RoleCliOverrides {
            orchestrator_model_explicit: true,
            orchestrator_model: "Qwen/Qwen4-35B-A3B-FP8".into(),
            orchestrator_effort: ThinkingLevel::High,
            orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
            worker_model: Some("cli-worker".into()),
            worker_effort: Some(ThinkingLevel::XHigh),
            ..RoleCliOverrides::default()
        };
        let policy = RolePolicy::resolve(Some(&rf), &cli).unwrap();
        assert_eq!(policy.worker.as_ref().unwrap().model, "cli-worker");
        assert_eq!(policy.worker.as_ref().unwrap().effort, ThinkingLevel::XHigh);

        // Free tier ceiling blocks paid primary worker override.
        let free_cli = RoleCliOverrides {
            orchestrator_model_explicit: true,
            orchestrator_model: "alex-free".into(),
            orchestrator_effort: ThinkingLevel::High,
            orchestrator_base_url: "https://api.automagik.si/v1".into(),
            worker_model: Some("alex".into()),
            ..RoleCliOverrides::default()
        };
        assert!(RolePolicy::resolve(None, &free_cli).is_err());

        // Free/eco tier ceiling also blocks `alex-swarm` / `alex-swift`, and `--fast` blocks restricted workers.
        let free_swarm = RoleCliOverrides {
            orchestrator_model_explicit: true,
            orchestrator_model: "alex-free".into(),
            orchestrator_effort: ThinkingLevel::High,
            orchestrator_base_url: "https://api.automagik.si/v1".into(),
            worker_model: Some("alex-swarm".into()),
            ..RoleCliOverrides::default()
        };
        assert!(RolePolicy::resolve(None, &free_swarm).is_err());

        let eco_swift = RoleCliOverrides {
            orchestrator_model_explicit: true,
            orchestrator_model: "alex-eco".into(),
            orchestrator_effort: ThinkingLevel::High,
            orchestrator_base_url: "https://api.automagik.si/v1".into(),
            worker_model: Some("alex-swift".into()),
            ..RoleCliOverrides::default()
        };
        assert!(RolePolicy::resolve(None, &eco_swift).is_err());

        let fast_with_free_worker = RoleCliOverrides {
            orchestrator_model_explicit: true,
            orchestrator_model: "alex".into(),
            orchestrator_effort: ThinkingLevel::High,
            orchestrator_base_url: "https://api.automagik.si/v1".into(),
            fast: true,
            worker_model: Some("alex-free".into()),
            ..RoleCliOverrides::default()
        };
        assert!(RolePolicy::resolve(None, &fast_with_free_worker).is_err());
    }

    #[test]
    fn cross_origin_key_isolation_fail_closed_env_and_tuple_limits() {
        // 1. Cross-origin worker & verifier clear parent bearer key (zero secret leakage!).
        let cli = RoleCliOverrides {
            orchestrator_model_explicit: true,
            orchestrator_model: "orch-model".into(),
            orchestrator_effort: ThinkingLevel::High,
            orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
            orchestrator_api_key_env: Some("PARENT_ONLY_KEY".into()),
            worker_model: Some("worker-model".into()),
            worker_effort: Some(ThinkingLevel::Low),
            worker_base_url: Some("http://127.0.0.1:8401/v1".into()),
            verifier_model: Some("verifier-model".into()),
            verifier_effort: Some(ThinkingLevel::High),
            verifier_base_url: Some("http://127.0.0.1:8402/v1".into()),
            ..RoleCliOverrides::default()
        };
        let policy = RolePolicy::resolve(None, &cli).unwrap();
        assert_eq!(policy.worker.as_ref().unwrap().api_key_env, None);
        assert_eq!(policy.verifier.as_ref().unwrap().api_key_env, None);

        let mut parent_cfg = AlexLlmConfig::new("http://127.0.0.1:8400/v1", "orch-model", ThinkingLevel::High);
        parent_cfg.api_key = Some("sk-parent-secret".into());
        let w_target = policy.resolve_worker_for_task(&parent_cfg, None, None).unwrap();
        let w_client = policy.build_worker_client(&parent_cfg, &w_target).unwrap();
        assert_eq!(w_client.config.api_key, None, "cross-origin worker must NEVER inherit parent bearer key");

        let parent_client = AlexLlmClient::new(parent_cfg.clone()).unwrap();
        let (v_client, _, _, _) = policy.build_verifier_client(&parent_client).unwrap();
        assert_eq!(v_client.config.api_key, None, "cross-origin verifier must NEVER inherit parent bearer key");

        // 2. Explicit worker policy without tuples pins BOTH model AND effort.
        assert!(
            policy
                .resolve_worker_for_task(&parent_cfg, None, Some(ThinkingLevel::XHigh))
                .is_err(),
            "explicit worker without tuples must reject unapproved effort override"
        );

        // 3. Explicit missing api_key_env fails closed (never falls back to ambient keys).
        let rf_missing_env = RolesFile::parse_json(
            r#"{
              "routes": {
                "w": { "base_url": "http://127.0.0.1:8401/v1", "api_key_env": "ALEX_TEST_DEFINITELY_UNSET_KEY_95A" }
              },
              "worker": { "route": "w", "model": "worker-m", "effort": "high" }
            }"#,
        )
        .unwrap();
        let pol_missing = RolePolicy::resolve(
            Some(&rf_missing_env),
            &RoleCliOverrides {
                orchestrator_model: "orch".into(),
                orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
                ..RoleCliOverrides::default()
            },
        )
        .unwrap();
        let wt = pol_missing.resolve_worker_for_task(&parent_cfg, None, None).unwrap();
        assert!(
            pol_missing.build_worker_client(&parent_cfg, &wt).is_err(),
            "unset explicit api_key_env must fail closed"
        );

        // 4. Tuple-only policy sets worker_explicit=true and propagates route max_tokens/context_window,
        //    and RoleAssignment with route + base_url clears stale route label.
        let rf_tuples = RolesFile::parse_json(
            r#"{
              "routes": {
                "fast-small": { "base_url": "http://127.0.0.1:8409/v1", "max_tokens": 4096, "context_window": 32768 }
              },
              "orchestrator": { "route": "fast-small", "base_url": "http://127.0.0.1:8400/v1", "model": "orch" },
              "allowed_worker_tuples": [
                { "route": "fast-small", "model": "swift-w", "effort": "high" }
              ]
            }"#,
        )
        .unwrap();
        let pol_tuples = RolePolicy::resolve(
            Some(&rf_tuples),
            &RoleCliOverrides {
                orchestrator_model: "orch".into(),
                orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
                ..RoleCliOverrides::default()
            },
        )
        .unwrap();
        assert!(pol_tuples.worker_explicit, "allowed_worker_tuples alone must disable silent parent fallback");
        assert_eq!(pol_tuples.orchestrator.as_ref().unwrap().route, None, "base_url override must clear route label");
        let resolved_t = pol_tuples
            .resolve_worker_for_task(&parent_cfg, Some("swift-w"), Some(ThinkingLevel::High))
            .unwrap();
        assert_eq!(resolved_t.max_tokens, Some(4096));
        assert_eq!(resolved_t.context_window, Some(32768));

        // 5. Strict URL validation rejects whitespace, control chars, userinfo@, ?, and # without echoing secrets.
        for bad in [
            "http://user:supersecretpass@127.0.0.1:8400/v1",
            "http://127.0.0.1:8400/v1?foo=bar",
            "http://127.0.0.1:8400/v1#frag",
            "http://127.0.0.1:8400/v1 bad",
            "http://127.0.0.1:8400/v1\nX-Inject: 1",
            "http://127.0.0.1:0/v1",
            "http://127.0.0.1:70000/v1",
            "http://[::1]:0/v1",
            "http://127.0.0.1\\user:supersecretpass/v1",
        ] {
            let err = validate_base_url(bad).unwrap_err().to_string();
            assert!(!err.contains("supersecretpass"), "rejected URL must not echo embedded credentials: {err}");
        }

        // Blank role-level api_key_env must fail closed instead of silently inheriting credentials.
        let blank_env_rf = RolesFile::parse_json(
            r#"{"worker":{"base_url":"http://127.0.0.1:8400/v1","model":"w","api_key_env":"   "}}"#,
        )
        .unwrap();
        assert!(
            RolePolicy::resolve(
                Some(&blank_env_rf),
                &RoleCliOverrides {
                    orchestrator_model: "orch".into(),
                    orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
                    ..RoleCliOverrides::default()
                },
            )
            .is_err(),
            "blank role api_key_env must fail closed"
        );

        // 6. RolesFile::load_from_path rejects files > 1 MiB.
        let oversized = std::env::temp_dir().join(format!("alex-oversized-roles-{}.json", std::process::id()));
        let blob = " ".repeat((MAX_ROLES_FILE_BYTES as usize) + 64);
        std::fs::write(&oversized, blob).unwrap();
        let err = RolesFile::load_from_path(&oversized).unwrap_err().to_string();
        let _ = std::fs::remove_file(&oversized);
        assert!(err.contains("exceeds maximum allowed size"), "unexpected error: {err}");
    }

    #[test]
    fn worker_max_tokens_override_expands_output_and_headroom_without_breaking_legacy_default() {
        let mut parent_cfg =
            AlexLlmConfig::new("http://127.0.0.1:8400/v1", "Qwen/Qwen4-35B-A3B-FP8", ThinkingLevel::XHigh);
        parent_cfg.context_window = 262_144;
        parent_cfg.max_tokens = 49_152;

        // 1. Default policy (no worker_max_tokens): keeps legacy 16,384 output / 65,536 window.
        let pol_default = RolePolicy::default();
        let wt_default = pol_default.resolve_worker_for_task(&parent_cfg, None, None).unwrap();
        let wc_default = pol_default.build_worker_client(&parent_cfg, &wt_default).unwrap();
        assert_eq!(wc_default.config.max_tokens, WORKER_DEFAULT_MAX_TOKENS);
        assert_eq!(wc_default.config.context_window, WORKER_HARD_CONTEXT_WINDOW);

        // 2. Explicit --worker-max-tokens 32768 honors 32K and auto-expands worker window to 98,304
        //    on a 262K parent, without marking worker_explicit (model/endpoint not pinned).
        let pol_32k = RolePolicy::resolve(
            None,
            &RoleCliOverrides {
                orchestrator_model: "Qwen/Qwen4-35B-A3B-FP8".into(),
                orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
                orchestrator_effort: ThinkingLevel::XHigh,
                worker_max_tokens: Some(32_768),
                ..RoleCliOverrides::default()
            },
        )
        .unwrap();
        assert!(!pol_32k.worker_explicit, "worker_max_tokens alone must not force worker_explicit");
        let wt_32k = pol_32k.resolve_worker_for_task(&parent_cfg, None, None).unwrap();
        let wc_32k = pol_32k.build_worker_client(&parent_cfg, &wt_32k).unwrap();
        assert_eq!(wc_32k.config.max_tokens, 32_768);
        assert_eq!(wc_32k.config.context_window, WORKER_HARD_CONTEXT_WINDOW + 32_768);

        // 3. Explicit --worker-max-tokens 49152 + --worker-context-window 131072 honors both.
        let pol_49k = RolePolicy::resolve(
            None,
            &RoleCliOverrides {
                orchestrator_model: "Qwen/Qwen4-35B-A3B-FP8".into(),
                orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
                orchestrator_effort: ThinkingLevel::XHigh,
                worker_max_tokens: Some(49_152),
                worker_context_window: Some(131_072),
                ..RoleCliOverrides::default()
            },
        )
        .unwrap();
        let wt_49k = pol_49k.resolve_worker_for_task(&parent_cfg, None, None).unwrap();
        let wc_49k = pol_49k.build_worker_client(&parent_cfg, &wt_49k).unwrap();
        assert_eq!(wc_49k.config.max_tokens, 49_152);
        assert_eq!(wc_49k.config.context_window, 131_072);

        // 4. Incompatible explicit (max_tokens, context_window) MUST fail closed — never inflate!
        for (mt, cw) in [(32_768, 8_192), (49_152, 32_768), (131_072, 131_072)] {
            assert!(
                RolePolicy::resolve(
                    None,
                    &RoleCliOverrides {
                        orchestrator_model: "Qwen/Qwen4-35B-A3B-FP8".into(),
                        orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
                        worker_max_tokens: Some(mt),
                        worker_context_window: Some(cw),
                        ..RoleCliOverrides::default()
                    },
                )
                .is_err(),
                "explicit worker max_tokens={mt} with context_window={cw} must fail closed"
            );
        }

        // 5. Inferred context_window NEVER exceeds parent_cfg.context_window; max_tokens clamps instead.
        let mut small_parent = parent_cfg.clone();
        small_parent.context_window = 32_768;
        let wc_small = pol_32k.build_worker_client(&small_parent, &wt_32k).unwrap();
        assert_eq!(wc_small.config.context_window, 32_768);
        assert_eq!(wc_small.config.max_tokens, 32_768 - 4_096);

        // 6. Explicit CLI --worker-max-tokens preserves precedence over same-route allowed_worker_tuples.
        let rf_same = RolesFile::parse_json(
            r#"{
              "routes": {
                "w": { "base_url": "http://127.0.0.1:8401/v1", "max_tokens": 12000, "context_window": 131072 }
              },
              "worker": { "route": "w", "model": "swift-w", "effort": "high" },
              "allowed_worker_tuples": [
                { "route": "w", "model": "swift-w", "effort": "high" }
              ]
            }"#,
        )
        .unwrap();
        let pol_cli_wins = RolePolicy::resolve(
            Some(&rf_same),
            &RoleCliOverrides {
                orchestrator_model: "orch".into(),
                orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
                worker_max_tokens: Some(32_768),
                ..RoleCliOverrides::default()
            },
        )
        .unwrap();
        let wt_cli = pol_cli_wins
            .resolve_worker_for_task(&parent_cfg, Some("swift-w"), Some(ThinkingLevel::High))
            .unwrap();
        assert_eq!(wt_cli.max_tokens, Some(32_768), "CLI --worker-max-tokens must beat tuple route default");

        // 7. Parent window < 8192 fails closed instead of silently inflating past parent capacity.
        let mut tiny_parent = parent_cfg.clone();
        tiny_parent.context_window = 7_168;
        assert!(
            pol_default.build_worker_client(&tiny_parent, &wt_default).is_err(),
            "parent context_window=7168 must fail closed instead of inflating to 8192"
        );

        // 8. Named routes with out-of-range context_window (4096 or 524288) fail closed.
        for bad_cw in [4_096u32, 524_288u32] {
            let rf_bad = RolesFile::parse_json(&format!(
                r#"{{"routes":{{"r":{{"base_url":"http://127.0.0.1:8401/v1","max_tokens":1024,"context_window":{bad_cw}}}}},"worker":{{"route":"r","model":"w"}}}}"#
            ))
            .unwrap();
            assert!(
                RolePolicy::resolve(
                    Some(&rf_bad),
                    &RoleCliOverrides {
                        orchestrator_model: "orch".into(),
                        orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
                        ..RoleCliOverrides::default()
                    },
                )
                .is_err(),
                "named route with context_window={bad_cw} must fail closed"
            );
        }

        // 9. Same-route tuple match preserves explicit roles-file [worker].max_tokens!
        let rf_file_worker = RolesFile::parse_json(
            r#"{
              "routes": {
                "w": { "base_url": "http://127.0.0.1:8401/v1", "max_tokens": 12000, "context_window": 131072 }
              },
              "worker": { "route": "w", "model": "swift-w", "effort": "high", "max_tokens": 32768 },
              "allowed_worker_tuples": [
                { "route": "w", "model": "swift-w", "effort": "high" }
              ]
            }"#,
        )
        .unwrap();
        let pol_file_wins = RolePolicy::resolve(
            Some(&rf_file_worker),
            &RoleCliOverrides {
                orchestrator_model: "orch".into(),
                orchestrator_base_url: "http://127.0.0.1:8400/v1".into(),
                ..RoleCliOverrides::default()
            },
        )
        .unwrap();
        let wt_file = pol_file_wins
            .resolve_worker_for_task(&parent_cfg, Some("swift-w"), Some(ThinkingLevel::High))
            .unwrap();
        assert_eq!(
            wt_file.max_tokens,
            Some(32_768),
            "roles-file [worker].max_tokens must survive same-route tuple matching"
        );
    }
}
