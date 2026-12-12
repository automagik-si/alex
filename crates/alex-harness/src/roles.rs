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
use std::path::Path;

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, ThinkingLevel, WORKER_DEFAULT_MAX_TOKENS,
    WORKER_HARD_CONTEXT_WINDOW, resolve_api_key, resolve_worker_model,
    validate_fast_mode_for_model,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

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
}

impl RolesFile {
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading roles file {}", path.display()))?;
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

fn validate_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("base_url must not be empty");
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| anyhow::anyhow!("base_url `{trimmed}` must start with http:// or https://"))?;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() {
        bail!("base_url `{trimmed}` is missing host");
    }
    Ok(trimmed.trim_end_matches('/').to_string())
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

fn is_restricted_tier(model: &str) -> bool {
    let m = model.trim().to_ascii_lowercase();
    matches!(m.as_str(), "alex-free" | "alex-eco")
        || m.ends_with("/alex-free")
        || m.ends_with("/alex-eco")
}

fn is_paid_primary_tier(model: &str) -> bool {
    let m = model.trim().to_ascii_lowercase();
    m == "alex" || m.ends_with("/alex") || m == "alex-fast" || m.ends_with("/alex-fast")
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
            base_url = validate_base_url(&prof.base_url)?;
            api_key_env = prof.api_key_env.clone();
            max_tokens = prof.max_tokens;
            context_window = prof.context_window;
            supports_vision = prof.supports_vision;
        }
        if let Some(bu) = a.base_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            base_url = validate_base_url(bu)?;
        }
        if let Some(ev) = a
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            api_key_env = Some(validate_env_var_name(ev)?);
        }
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

        // 1. Orchestrator target (CLI overrides file; file overrides env/default).
        let (mut orch_route, mut orch_base, orch_key_env, orch_mt, orch_cw, orch_vis) =
            resolve_route_fields(
                "orchestrator",
                rf.orchestrator.as_ref(),
                &rf.routes,
                &cli.orchestrator_base_url,
                cli.orchestrator_api_key_env.as_deref(),
            )?;
        if cli.orchestrator_base_url_explicit {
            orch_route = None;
            orch_base = validate_base_url(&cli.orchestrator_base_url)?;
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
            api_key_env: cli
                .orchestrator_api_key_env
                .clone()
                .or(orch_key_env),
            model: orch_model.clone(),
            effort: orch_effort,
            max_tokens: orch_mt,
            context_window: orch_cw,
            supports_vision: orch_vis,
        });

        // 2. Worker target (explicit if set via CLI or roles file).
        let worker_explicit = rf.worker.is_some()
            || cli.worker_model.is_some()
            || cli.worker_effort.is_some()
            || cli.worker_base_url.is_some();
        let worker = if worker_explicit {
            let (mut w_route, mut w_base, w_key_env, w_mt, w_cw, w_vis) = resolve_route_fields(
                "worker",
                rf.worker.as_ref(),
                &rf.routes,
                &orch_base,
                orchestrator.as_ref().and_then(|o| o.api_key_env.as_deref()),
            )?;
            if let Some(bu) = cli.worker_base_url.as_deref() {
                w_route = None;
                w_base = validate_base_url(bu).context("invalid --worker-base-url")?;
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
            if is_restricted_tier(&orch_model) && is_paid_primary_tier(&w_model) {
                bail!(
                    "worker model `{w_model}` cannot exceed orchestrator tier `{orch_model}` ceiling"
                );
            }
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
            let (mut v_route, mut v_base, v_key_env, v_mt, v_cw, v_vis) = resolve_route_fields(
                "verifier",
                rf.verifier.as_ref(),
                &rf.routes,
                &orch_base,
                orchestrator.as_ref().and_then(|o| o.api_key_env.as_deref()),
            )?;
            if let Some(bu) = cli.verifier_base_url.as_deref() {
                v_route = None;
                v_base = validate_base_url(bu).context("invalid --verifier-base-url")?;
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
            if is_restricted_tier(&orch_model) && is_paid_primary_tier(&v_model) {
                bail!(
                    "verifier model `{v_model}` cannot exceed orchestrator tier `{orch_model}` ceiling"
                );
            }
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
            if is_restricted_tier(&orch_model) && is_paid_primary_tier(model) {
                bail!(
                    "allowed_worker_tuples model `{model}` exceeds orchestrator tier `{orch_model}` ceiling"
                );
            }
            let (route, base_url, api_key_env) = if let Some(rname) =
                rule.route.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                let prof = rf.routes.get(rname).ok_or_else(|| {
                    anyhow::anyhow!(
                        "allowed_worker_tuples entry for `{model}` references unknown route `{rname}`"
                    )
                })?;
                (
                    Some(rname.to_string()),
                    Some(validate_base_url(&prof.base_url)?),
                    prof.api_key_env.clone(),
                )
            } else {
                (None, None, None)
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
        })
    }

    /// Apply resolved orchestrator role target onto an `AlexLlmConfig` (using `with_thinking` so
    /// sampling profile stays consistent).
    pub fn apply_to_orchestrator_config(&self, mut cfg: AlexLlmConfig) -> AlexLlmConfig {
        if let Some(orch) = &self.orchestrator {
            cfg.base_url = orch.base_url.clone();
            cfg.model = orch.model.clone();
            cfg = cfg.with_thinking(orch.effort);
            if let Some(mt) = orch.max_tokens {
                cfg.max_tokens = mt;
            }
            if let Some(cw) = orch.context_window {
                cfg.context_window = cw;
            }
            if orch.api_key_env.is_some() {
                cfg.api_key = resolve_api_key(None, orch.api_key_env.as_deref());
            }
        }
        cfg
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

        let (mut route, mut base_url, mut api_key_env, default_model, default_effort, max_tokens, context_window) =
            if let Some(w) = &self.worker {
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

        if is_restricted_tier(&parent_cfg.model) && is_paid_primary_tier(&model) {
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
                route = Some(tr.clone());
            }
            if let Some(tb) = &tuple.base_url {
                base_url = tb.clone();
            }
            if let Some(tk) = &tuple.api_key_env {
                api_key_env = Some(tk.clone());
            }
        } else if self.worker_explicit
            && let Some(w) = &self.worker
            && let Some(explicit_req) = req_model_clean
            && explicit_req != w.model
        {
            bail!(
                "task requested unapproved worker model `{explicit_req}` (configured worker policy pins `{}`; add allowed_worker_tuples in --roles-file to permit overrides)",
                w.model
            );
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
    /// `SamplingProfile` is always fresh and enforcing worker 65,536 context / 16,384 output caps.
    pub fn build_worker_client(
        &self,
        parent_cfg: &AlexLlmConfig,
        target: &ResolvedRoleTarget,
    ) -> Result<AlexLlmClient> {
        let mut wcfg = parent_cfg.clone();
        wcfg.base_url = target.base_url.clone();
        wcfg.model = target.model.clone();
        wcfg = wcfg.with_thinking(target.effort);
        if let Some(env_name) = target.api_key_env.as_deref() {
            wcfg.api_key = resolve_api_key(None, Some(env_name));
        }
        let target_cw = target.context_window.unwrap_or(WORKER_HARD_CONTEXT_WINDOW);
        wcfg.context_window = target_cw.min(WORKER_HARD_CONTEXT_WINDOW);
        let target_mt = target.max_tokens.unwrap_or(parent_cfg.max_tokens);
        wcfg.max_tokens = target_mt.min(WORKER_DEFAULT_MAX_TOKENS);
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
        vcfg.base_url = v.base_url.clone();
        vcfg.model = v.model.clone();
        vcfg = vcfg.with_thinking(v.effort);
        if let Some(env_name) = v.api_key_env.as_deref() {
            vcfg.api_key = resolve_api_key(None, Some(env_name));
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

        let parent_cfg = policy.apply_to_orchestrator_config(AlexLlmConfig::new(
            "https://api.automagik.si/v1",
            "alex",
            ThinkingLevel::High,
        ));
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
    }
}
