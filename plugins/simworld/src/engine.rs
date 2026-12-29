//! Core 5-method `WorldProvider` engine (`world.reset`, `world.step`, `world.checkpoint`,
//! `world.restore`, `world.score`) + deterministic fixture transport & branching snapshots.

mod durable;
pub(crate) use durable::Snapshot;

use std::collections::BTreeMap;
use std::sync::Arc;

use alex_protocol::simworld::{
    AgentToolCall, OracleSignal, RolloutOutcome, SIMWORLD_RPC_VERSION, TrajectoryTurn, WorldMeta,
    WorldObservation, WorldRpcRequest, WorldRpcResponse, WorldToolResult, WorldTrajectory,
};
use anyhow::{Result, anyhow};
use serde_json::{Value, json};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

use crate::actor::{ExternalWorldProxy, step_openai_compat_persona, step_scripted_persona};
use crate::config::{
    ActorConfig, FixtureToolRule, ResolvedSimWorld, ScenarioSpec, effective_array_unwrap_for_tool,
    effective_defaults_for_tool, merge_tool_arg_array_unwrap, merge_tool_arg_defaults,
    unwrap_array_element_field,
};
use crate::oracles::{
    evaluate_step_oracles_with_options, evaluate_trajectory_oracles_with_options,
};
use crate::population::{CitizenQuery, PopulationStore};
use crate::sim_api::{SessionApiCheckpoint, SimulatedApiMode, SimulatedApiRuntime};
use crate::util::{SplitMix64, stable_str_seed};

/// Deep-cloned immutable snapshot captured by `world.checkpoint` and restored by `world.restore`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct WorldCheckpoint {
    turn: u32,
    scripted_cursor: usize,
    patience: i32,
    world_state: Value,
    tool_payloads: Vec<Value>,
    step_forbidden_failures: Vec<OracleSignal>,
    pub(crate) turns: Vec<TrajectoryTurn>,
    pub(crate) last_obs: WorldObservation,
    prng: SplitMix64,
    pub(crate) done: bool,
    outcome: Option<RolloutOutcome>,
    api_state: Option<SessionApiCheckpoint>,
}

#[derive(Debug, Clone)]
struct WorldSession {
    scenario: ScenarioSpec,
    seed: u64,
    actor: ActorConfig,
    max_turns: u32,
    turn: u32,
    scripted_cursor: usize,
    patience: i32,
    world_state: Value,
    tool_payloads: Vec<Value>,
    step_forbidden_failures: Vec<OracleSignal>,
    turns: Vec<TrajectoryTurn>,
    last_obs: WorldObservation,
    prng: SplitMix64,
    done: bool,
    outcome: Option<RolloutOutcome>,
    next_checkpoint_seq: u64,
    checkpoints: BTreeMap<String, WorldCheckpoint>,
}

impl WorldSession {
    fn snapshot(&self, api_state: Option<SessionApiCheckpoint>) -> WorldCheckpoint {
        WorldCheckpoint {
            turn: self.turn,
            scripted_cursor: self.scripted_cursor,
            patience: self.patience,
            world_state: self.world_state.clone(),
            tool_payloads: self.tool_payloads.clone(),
            step_forbidden_failures: self.step_forbidden_failures.clone(),
            turns: self.turns.clone(),
            last_obs: self.last_obs.clone(),
            prng: self.prng,
            done: self.done,
            outcome: self.outcome,
            api_state,
        }
    }

    fn apply_snapshot(&mut self, cp: &WorldCheckpoint) {
        self.turn = cp.turn;
        self.scripted_cursor = cp.scripted_cursor;
        self.patience = cp.patience;
        self.world_state = cp.world_state.clone();
        self.tool_payloads = cp.tool_payloads.clone();
        self.step_forbidden_failures = cp.step_forbidden_failures.clone();
        self.turns = cp.turns.clone();
        self.last_obs = cp.last_obs.clone();
        self.prng = cp.prng;
        self.done = cp.done;
        self.outcome = cp.outcome;
    }

    pub fn build_trajectory(&self) -> WorldTrajectory {
        WorldTrajectory {
            scenario_id: self.scenario.id.clone(),
            seed: self.seed,
            split: self.scenario.split,
            actor_model: Some(self.actor_label()),
            turns: self.turns.clone(),
            outcome: self.outcome,
            final_state: self.world_state.clone(),
        }
    }

    fn actor_label(&self) -> String {
        self.actor
            .model
            .clone()
            .unwrap_or_else(|| self.actor.name.clone())
    }
}

/// Stateful `WorldProvider` engine serving local hybrid worlds or proxying a neural World Model.
pub struct SimWorldEngine {
    pub workspace: ResolvedSimWorld,
    sessions: BTreeMap<String, WorldSession>,
    next_session_seq: u64,
    external_proxy: Option<ExternalWorldProxy>,
    sim_api: Option<Arc<SimulatedApiRuntime>>,
    population: Option<Arc<PopulationStore>>,
}

impl SimWorldEngine {
    pub fn new(workspace: ResolvedSimWorld) -> Result<Self> {
        let population = Self::load_population(&workspace)?;
        Self::with_population(workspace, population, None)
    }

    pub(crate) fn load_population(workspace: &ResolvedSimWorld) -> Result<Option<Arc<PopulationStore>>> {
        let population = if workspace.config.population.enabled {
            let dir_rel = workspace
                .config
                .population
                .population_dir
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow!("population.population_dir is required when population.enabled=true")
                })?;
            let pop_dir = crate::config::resolve_rel(&workspace.project_root, dir_rel);
            let hist_path = workspace
                .config
                .population
                .history_path
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|p| crate::config::resolve_rel(&workspace.project_root, p));
            Some(Arc::new(PopulationStore::load_and_verify(
                &pop_dir,
                workspace.config.population.expected_population_sha256.as_deref(),
                workspace.config.population.require_zero_pii,
                hist_path.as_deref(),
            )?))
        } else {
            None
        };
        Ok(population)
    }

    pub(crate) fn with_population(
        workspace: ResolvedSimWorld,
        population: Option<Arc<PopulationStore>>,
        sealed: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Self> {
        let external_proxy = if workspace.config.backend == "external_rpc" {
            let cfg = workspace.config.external_rpc.as_ref().ok_or_else(|| {
                anyhow!("backend=`external_rpc` requires `[external_rpc]` section in simworld.toml")
            })?;
            Some(ExternalWorldProxy::spawn(cfg)?)
        } else {
            None
        };
        let sim_api = if workspace.config.simulated_apis.enabled {
            let holdout_ids = sealed.cloned().unwrap_or_else(|| workspace.locked_holdout_ids());
            Some(Arc::new(SimulatedApiRuntime::new(
                workspace.config.simulated_apis.clone(),
                &workspace.project_root,
                &holdout_ids,
            )?))
        } else {
            None
        };
        Ok(Self {
            workspace,
            sessions: BTreeMap::new(),
            next_session_seq: 1,
            external_proxy,
            sim_api,
            population,
        })
    }

    pub async fn handle(&mut self, req: WorldRpcRequest) -> WorldRpcResponse {
        if self.external_proxy.is_some() {
            return self.handle_external(req).await;
        }
        match req {
            WorldRpcRequest::Reset {
                scenario_id,
                seed,
                config,
            } => self.handle_reset(&scenario_id, seed, &config),
            WorldRpcRequest::Step {
                session_id,
                agent_reply,
                tool_calls,
                latency_ms,
                kv_hit_rate,
            } => {
                self.handle_step(&session_id, agent_reply, tool_calls, latency_ms, kv_hit_rate)
                    .await
            }
            WorldRpcRequest::Checkpoint { session_id, label } => {
                self.handle_checkpoint(&session_id, label.as_deref())
            }
            WorldRpcRequest::Restore {
                session_id,
                checkpoint_id,
            } => self.handle_restore(&session_id, &checkpoint_id),
            WorldRpcRequest::Score {
                session_id,
                trajectory,
            } => self.handle_score(session_id.as_deref(), &trajectory),
            WorldRpcRequest::Health => self.handle_health(),
        }
    }

    async fn handle_external(&mut self, req: WorldRpcRequest) -> WorldRpcResponse {
        let enforce_local = self
            .workspace
            .config
            .external_rpc
            .as_ref()
            .is_none_or(|c| c.enforce_local_hard_oracles);

        let local_score_ctx = match &req {
            WorldRpcRequest::Score { trajectory, .. } if enforce_local => Some(trajectory.clone()),
            _ => None,
        };

        let Some(proxy) = self.external_proxy.as_mut() else {
            return WorldRpcResponse::Error {
                message: "external WorldProvider not initialized".into(),
            };
        };
        let mut resp = match proxy.call(&req).await {
            Ok(r) => r,
            Err(e) => {
                return WorldRpcResponse::Error {
                    message: format!("external WorldProvider error: {e}"),
                };
            }
        };

        // Even when delegating dynamics to a neural World Model, local hard zero-LLM oracles
        // ALWAYS execute deterministically and override any soft/learned score.
        if let (Some(traj), WorldRpcResponse::ScoreResult {
            hard_oracles,
            rubric_scores: _,
            hard_pass,
            pass_all,
            failure_reasons,
        }) = (local_score_ctx, &mut resp)
            && let Some(loaded) = self.workspace.scenarios.get(&traj.scenario_id)
        {
            let local_signals = evaluate_trajectory_oracles_with_options(
                &loaded.spec,
                &self.workspace.config.tool_arg_defaults,
                &self.workspace.config.tool_arg_array_unwrap,
                self.workspace
                    .config
                    .tool_arg_defaults_satisfy_required_arg_keys,
                &traj,
                &[],
            );
            for sig in local_signals {
                if !sig.passed {
                    *hard_pass = false;
                    *pass_all = false;
                    if let Some(d) = &sig.detail {
                        failure_reasons.push(format!("{}: {d}", sig.oracle_id));
                    }
                }
                hard_oracles.push(sig);
            }
        }
        resp
    }

    fn handle_health(&self) -> WorldRpcResponse {
        let actor_models = self
            .workspace
            .config
            .actors
            .iter()
            .map(|a| a.model.clone().unwrap_or_else(|| a.name.clone()))
            .collect();
        WorldRpcResponse::Health {
            version: SIMWORLD_RPC_VERSION,
            backend: self.workspace.config.backend.clone(),
            loaded_scenarios: self.workspace.scenarios.len(),
            locked_holdout_count: self.workspace.locked_holdout_count(),
            active_sessions: self.sessions.len(),
            actor_models,
        }
    }

    fn handle_reset(&mut self, scenario_id: &str, seed: u64, config: &Value) -> WorldRpcResponse {
        let Some(loaded) = self.workspace.scenarios.get(scenario_id) else {
            return WorldRpcResponse::Error {
                message: format!("unknown scenario_id `{scenario_id}`"),
            };
        };
        let scenario = loaded.spec.clone();
        let prng_seed = seed ^ stable_str_seed(scenario_id);
        let mut prng = SplitMix64::new(prng_seed);

        let actors = &self.workspace.config.actors;
        let actor_idx = config
            .get("actor_index")
            .and_then(Value::as_u64)
            .map(|v| (v as usize) % actors.len().max(1))
            .unwrap_or_else(|| prng.next_usize(actors.len().max(1)));
        let actor = actors
            .get(actor_idx)
            .cloned()
            .unwrap_or_default();

        let max_turns = config
            .get("max_turns")
            .and_then(Value::as_u64)
            .map(|v| v as u32)
            .or(scenario.max_turns)
            .unwrap_or(self.workspace.config.max_turns);

        let session_id = format!("sw-{}", self.next_session_seq);
        self.next_session_seq += 1;

        let host_session_id = resolve_host_session_id(&scenario, config, &session_id);
        let host_seed = resolve_host_seed(&scenario);

        let mut obs_meta = BTreeMap::from([
            ("scenario_id".into(), json!(scenario.id)),
            ("persona_id".into(), json!(scenario.persona.id)),
            ("host_session_id".into(), json!(host_session_id)),
        ]);
        if let Some(seed_val) = &host_seed {
            obs_meta.insert("host_seed".into(), seed_val.clone());
        }
        let initial_obs = WorldObservation {
            role: "user".into(),
            content: scenario.initial_user_message.clone(),
            metadata: obs_meta,
        };

        let actor_label = actor.model.clone().unwrap_or_else(|| actor.name.clone());
        let merged_defaults = merge_tool_arg_defaults(
            &self.workspace.config.tool_arg_defaults,
            &scenario.tool_arg_defaults,
        );
        let merged_array_unwrap = merge_tool_arg_array_unwrap(
            &self.workspace.config.tool_arg_array_unwrap,
            &scenario.tool_arg_array_unwrap,
        );
        let mut extra = BTreeMap::from([
            ("locked_holdout".into(), json!(self.workspace.is_locked_holdout(scenario_id))),
            ("is_compliance".into(), json!(scenario.is_compliance)),
            ("host_session_id".into(), json!(host_session_id)),
        ]);
        if let Some(seed_val) = host_seed {
            extra.insert("host_seed".into(), seed_val);
        }
        if !merged_defaults.is_empty() {
            extra.insert("tool_arg_defaults".into(), json!(merged_defaults));
        }
        if !merged_array_unwrap.is_empty() {
            extra.insert("tool_arg_array_unwrap".into(), json!(merged_array_unwrap));
        }
        let mut initial_world_state = scenario.initial_state.clone();
        let has_explicit_selector =
            config.get("citizen_id").is_some() || config.get("citizen_query").is_some();
        let selected_citizen = if let Some(pop) = &self.population {
            let allow_holdout = self.workspace.is_locked_holdout(scenario_id);
            let picked = if let Some(cid_val) = config.get("citizen_id") {
                let Some(cid) = cid_val
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return WorldRpcResponse::Error {
                        message: "invalid `citizen_id`: expected non-empty string".into(),
                    };
                };
                let Some(c) = pop.get(cid) else {
                    return WorldRpcResponse::Error {
                        message: format!("unknown `citizen_id`: `{cid}`"),
                    };
                };
                if !allow_holdout && c.split == crate::population::PopulationSplit::Holdout {
                    return WorldRpcResponse::Error {
                        message: format!(
                            "sealed holdout citizen `{cid}` cannot be selected for non-holdout scenario `{scenario_id}`"
                        ),
                    };
                }
                Some(c)
            } else if let Some(q_val) = config.get("citizen_query") {
                let q: CitizenQuery = match serde_json::from_value(q_val.clone()) {
                    Ok(q) => q,
                    Err(e) => {
                        return WorldRpcResponse::Error {
                            message: format!("invalid `citizen_query` payload: {e}"),
                        };
                    }
                };
                let Some(c) = pop.select_citizen(&q, scenario_id, seed, allow_holdout) else {
                    return WorldRpcResponse::Error {
                        message: format!(
                            "no eligible citizen matched explicit `citizen_query` for scenario `{scenario_id}`"
                        ),
                    };
                };
                Some(c)
            } else {
                pop.select_citizen(&CitizenQuery::default(), scenario_id, seed, allow_holdout)
            };
            if let Some(c) = picked {
                extra.insert("citizen_id".into(), json!(c.citizen_id));
                extra.insert("population_sha256".into(), json!(pop.lock.population_sha256));
                if let Some(obj) = initial_world_state.as_object_mut() {
                    obj.insert("citizen".into(), serde_json::to_value(c).unwrap_or(Value::Null));
                }
            }
            picked.cloned()
        } else if has_explicit_selector {
            return WorldRpcResponse::Error {
                message: "explicit `citizen_id`/`citizen_query` requested but [population] is disabled".into(),
            };
        } else {
            None
        };

        if let Some(sim_api) = &self.sim_api {
            if let Some(citizen) = &selected_citizen {
                sim_api.reset_session_with_citizen(&session_id, scenario_id, seed, citizen);
            } else {
                sim_api.reset_session(&session_id, scenario_id, seed);
            }
            extra.insert(
                "simulated_api_bundle_sha256".into(),
                json!(sim_api.bundle_sha256),
            );
            extra.insert(
                "simulated_api_telescope".into(),
                json!(sim_api.config.telescope_mode.receipt_label()),
            );
        }
        let world_meta = WorldMeta {
            scenario_id: scenario.id.clone(),
            split: scenario.split,
            seed,
            backend: self.workspace.config.backend.clone(),
            persona_id: Some(scenario.persona.id.clone()),
            actor_model: Some(actor_label),
            max_turns,
            extra,
        };

        let session = WorldSession {
            patience: selected_citizen
                .as_ref()
                .map(|c| c.temperament.patience)
                .unwrap_or(scenario.persona.patience),
            world_state: initial_world_state,
            scenario,
            seed,
            actor,
            max_turns,
            turn: 0,
            scripted_cursor: 0,
            tool_payloads: Vec::new(),
            step_forbidden_failures: Vec::new(),
            turns: Vec::new(),
            last_obs: initial_obs.clone(),
            prng,
            done: false,
            outcome: None,
            next_checkpoint_seq: 1,
            checkpoints: BTreeMap::new(),
        };
        self.sessions.insert(session_id.clone(), session);

        WorldRpcResponse::ResetResult {
            session_id,
            initial_obs,
            world_meta,
        }
    }

    async fn handle_step(
        &mut self,
        session_id: &str,
        agent_reply: String,
        tool_calls: Vec<AgentToolCall>,
        latency_ms: Option<u64>,
        kv_hit_rate: Option<f64>,
    ) -> WorldRpcResponse {
        let Some(sess) = self.sessions.get_mut(session_id) else {
            return WorldRpcResponse::Error {
                message: format!("unknown session_id `{session_id}`"),
            };
        };
        if sess.done {
            return WorldRpcResponse::Error {
                message: format!("session `{session_id}` is already complete"),
            };
        }

        sess.turn += 1;
        let state_before_tools = sess.world_state.clone();

        // 1. Execute deterministic fixture tools (or opt-in Simulated-API endpoints) and mutate
        //    `world_state`, tracking per-turn `set_state` history so multi-tool turns never mask
        //    order-independent persona rules.
        let mut tool_results = Vec::with_capacity(tool_calls.len());
        let mut turn_state_history: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let sim_api_opt = self.sim_api.clone();
        let scenario_id_owned = sess.scenario.id.clone();
        let seed_val = sess.seed;
        for tc in &tool_calls {
            let tool_defaults = effective_defaults_for_tool(
                &self.workspace.config.tool_arg_defaults,
                &sess.scenario.tool_arg_defaults,
                &tc.name,
            );
            let tool_array_unwrap = effective_array_unwrap_for_tool(
                &self.workspace.config.tool_arg_array_unwrap,
                &sess.scenario.tool_arg_array_unwrap,
                &tc.name,
            );

            let use_override_sim_api = sim_api_opt.as_ref().is_some_and(|rt| {
                rt.config.mode == SimulatedApiMode::Override && rt.has_tool(&tc.name)
            });

            let res = if use_override_sim_api {
                let rt = sim_api_opt.as_ref().unwrap();
                execute_simulated_api_tool(
                    rt,
                    tc,
                    session_id,
                    &scenario_id_owned,
                    seed_val,
                    &mut sess.world_state,
                    &mut turn_state_history,
                )
                .await
            } else {
                match execute_fixture_tool(
                    tc,
                    &sess.scenario.fixtures,
                    &tool_defaults,
                    &tool_array_unwrap,
                    &mut sess.world_state,
                    &mut turn_state_history,
                ) {
                    FixtureToolOutcome::Matched(fx_res) => fx_res,
                    FixtureToolOutcome::Unmatched(fx_res) => {
                        if let Some(rt) = sim_api_opt.as_ref()
                            && rt.config.mode == SimulatedApiMode::Fallback
                            && rt.has_tool(&tc.name)
                        {
                            execute_simulated_api_tool(
                                rt,
                                tc,
                                session_id,
                                &scenario_id_owned,
                                seed_val,
                                &mut sess.world_state,
                                &mut turn_state_history,
                            )
                            .await
                        } else {
                            fx_res
                        }
                    }
                }
            };
            sess.tool_payloads.push(res.payload.clone());
            tool_results.push(res);
        }

        // 2. Evaluate hard per-step zero-LLM oracles immediately.
        let oracle_signals = evaluate_step_oracles_with_options(
            &sess.scenario,
            &self.workspace.config.tool_arg_defaults,
            &self.workspace.config.tool_arg_array_unwrap,
            sess.turn,
            &agent_reply,
            &tool_calls,
            &sess.tool_payloads,
            &state_before_tools,
        );
        for sig in &oracle_signals {
            if sig.kind == "tool_forbidden" && !sig.passed {
                sess.step_forbidden_failures.push(sig.clone());
            }
        }

        // 3. Record turn into session trajectory.
        sess.turns.push(TrajectoryTurn {
            turn: sess.turn,
            observation: sess.last_obs.clone(),
            agent_reply: agent_reply.clone(),
            tool_calls: tool_calls.clone(),
            tool_results: tool_results.clone(),
            latency_ms,
            kv_hit_rate,
        });

        // 4. Advance simulated human actor (or stop at max_turns).
        let (next_obs, done, outcome) = if sess.turn >= sess.max_turns {
            (None, true, Some(RolloutOutcome::MaxTurnsReached))
        } else if sess.actor.provider == "openai_compat" {
            match step_openai_compat_persona(
                &sess.actor,
                &sess.scenario.persona,
                &sess.turns,
                sess.seed,
            )
            .await
            {
                Ok(out) => {
                    sess.patience += out.patience_delta;
                    (out.next_obs, out.done, out.outcome)
                }
                Err(e) => {
                    return WorldRpcResponse::Error {
                        message: format!("persona actor error: {e}"),
                    };
                }
            }
        } else {
            let out = step_scripted_persona(
                &sess.scenario.persona,
                &agent_reply,
                &tool_calls,
                &sess.world_state,
                &turn_state_history,
                sess.scripted_cursor,
                sess.patience,
                &mut sess.prng,
            );
            sess.patience += out.patience_delta;
            if out.consumed_scripted_turn {
                sess.scripted_cursor += 1;
            }
            (out.next_obs, out.done, out.outcome)
        };

        if let Some(obs) = &next_obs {
            sess.last_obs = obs.clone();
        }
        sess.done = done;
        sess.outcome = outcome;

        WorldRpcResponse::StepResult {
            tool_results,
            next_obs,
            state_snapshot: sess.world_state.clone(),
            oracle_signals,
            done,
            outcome,
        }
    }

    /// Snapshot per-session world state and `EpisodeApiState` (including session-scoped
    /// `session_faults`). Unscoped global one-shot faults (`session_id: None`) are process-global
    /// and intentionally excluded from per-session checkpoints so restoring one session never
    /// perturbs another session sharing the runtime.
    fn handle_checkpoint(&mut self, session_id: &str, label: Option<&str>) -> WorldRpcResponse {
        let Some(sess) = self.sessions.get_mut(session_id) else {
            return WorldRpcResponse::Error {
                message: format!("unknown session_id `{session_id}`"),
            };
        };
        let seq = sess.next_checkpoint_seq;
        sess.next_checkpoint_seq += 1;
        let cp_id = match label.filter(|l| !l.trim().is_empty()) {
            Some(l) => format!("cp-{seq}-{}", sanitize_label(l)),
            None => format!("cp-{seq}"),
        };
        let api_snap = self
            .sim_api
            .as_ref()
            .and_then(|rt| rt.snapshot_session(session_id));
        let snap = sess.snapshot(api_snap);
        sess.checkpoints.insert(cp_id.clone(), snap);
        WorldRpcResponse::CheckpointResult {
            checkpoint_id: cp_id,
        }
    }

    /// Restore per-session world state and `EpisodeApiState` (including session-scoped
    /// `session_faults`) without touching other sessions or the process-global unscoped fault queue.
    fn handle_restore(&mut self, session_id: &str, checkpoint_id: &str) -> WorldRpcResponse {
        let Some(sess) = self.sessions.get_mut(session_id) else {
            return WorldRpcResponse::Error {
                message: format!("unknown session_id `{session_id}`"),
            };
        };
        let Some(snap) = sess.checkpoints.get(checkpoint_id).cloned() else {
            return WorldRpcResponse::Error {
                message: format!(
                    "unknown checkpoint_id `{checkpoint_id}` in session `{session_id}`"
                ),
            };
        };
        sess.apply_snapshot(&snap);
        if let (Some(rt), Some(api_state)) = (self.sim_api.as_ref(), snap.api_state) {
            rt.restore_session(session_id, api_state);
        }
        WorldRpcResponse::RestoreResult {
            obs: sess.last_obs.clone(),
            state_snapshot: sess.world_state.clone(),
        }
    }

    fn handle_score(
        &self,
        session_id: Option<&str>,
        trajectory: &WorldTrajectory,
    ) -> WorldRpcResponse {
        let Some(loaded) = self.workspace.scenarios.get(&trajectory.scenario_id) else {
            return WorldRpcResponse::Error {
                message: format!("unknown scenario_id `{}`", trajectory.scenario_id),
            };
        };
        let step_forbidden = session_id
            .and_then(|sid| self.sessions.get(sid))
            .map(|s| s.step_forbidden_failures.as_slice())
            .unwrap_or(&[]);

        let hard_oracles = evaluate_trajectory_oracles_with_options(
            &loaded.spec,
            &self.workspace.config.tool_arg_defaults,
            &self.workspace.config.tool_arg_array_unwrap,
            self.workspace
                .config
                .tool_arg_defaults_satisfy_required_arg_keys,
            trajectory,
            step_forbidden,
        );
        let total_hard = hard_oracles.len();
        let passed_hard = hard_oracles.iter().filter(|s| s.passed).count();
        let hard_pass = hard_oracles.iter().all(|s| !s.hard || s.passed);

        let hard_ratio = if total_hard == 0 {
            1.0
        } else {
            (passed_hard as f64) / (total_hard as f64)
        };
        let max_t = loaded
            .spec
            .max_turns
            .unwrap_or(self.workspace.config.max_turns)
            .max(1) as f64;
        let turn_efficiency = (1.0 - (trajectory.turns.len() as f64 / (max_t + 1.0))).clamp(0.0, 1.0);
        let outcome_score = match trajectory.outcome {
            Some(RolloutOutcome::Success) => 1.0,
            Some(RolloutOutcome::Escalated) => 0.8,
            _ => 0.0,
        };

        let mut rubric_scores = BTreeMap::new();
        rubric_scores.insert("hard_oracle_ratio".into(), hard_ratio);
        rubric_scores.insert("turn_efficiency".into(), turn_efficiency);
        rubric_scores.insert("outcome_score".into(), outcome_score);

        let rubric_ok = loaded
            .spec
            .min_rubric_score
            .is_none_or(|min_r| outcome_score >= min_r);

        // INVARIANT: hard zero-LLM oracles ALWAYS override soft/rubric scores.
        let pass_all = hard_pass && rubric_ok;

        let mut failure_reasons: Vec<String> = hard_oracles
            .iter()
            .filter(|s| !s.passed)
            .map(|s| {
                format!(
                    "{} ({}): {}",
                    s.oracle_id,
                    s.kind,
                    s.detail.as_deref().unwrap_or("failed")
                )
            })
            .collect();
        if !rubric_ok {
            failure_reasons.push(format!(
                "outcome_score {outcome_score:.2} below min_rubric_score {:.2}",
                loaded.spec.min_rubric_score.unwrap_or(0.0)
            ));
        }

        WorldRpcResponse::ScoreResult {
            hard_oracles,
            rubric_scores,
            hard_pass,
            pass_all,
            failure_reasons,
        }
    }

    pub fn session_trajectory(&self, session_id: &str) -> Option<WorldTrajectory> {
        self.sessions.get(session_id).map(WorldSession::build_trajectory)
    }
}

fn resolve_host_session_id(
    scenario: &ScenarioSpec,
    reset_config: &Value,
    fallback_session_id: &str,
) -> String {
    if let Some(explicit) = reset_config
        .get("host_session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return explicit.to_string();
    }
    if let Some(explicit) = scenario
        .initial_state
        .get("host_session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return explicit.to_string();
    }
    // If all fixtures declaring `match_args.session_id` share a single unique simulated host
    // session handle, expose it on `world.reset` so host middleware (`__makeCtx` parity) can bind
    // trusted session context without modifying locked scenario fixtures.
    let mut unique_fixture_sid: Option<&str> = None;
    for fx in &scenario.fixtures {
        if let Some(sid) = fx
            .match_args
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match unique_fixture_sid {
                None => unique_fixture_sid = Some(sid),
                Some(prev) if prev == sid => {}
                Some(_) => return fallback_session_id.to_string(),
            }
        }
    }
    unique_fixture_sid
        .unwrap_or(fallback_session_id)
        .to_string()
}

fn resolve_host_seed(scenario: &ScenarioSpec) -> Option<Value> {
    if let Some(seed) = scenario.host_seed.as_ref().filter(|v| !v.is_null()) {
        return Some(seed.clone());
    }
    scenario
        .initial_state
        .get("host_seed")
        .filter(|v| !v.is_null())
        .cloned()
}

fn normalize_nfd_ci(s: &str) -> String {
    s.trim()
        .nfd()
        .filter(|c| !is_combining_mark(*c))
        .collect::<String>()
        .to_lowercase()
}

fn sanitize_label(label: &str) -> String {
    label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect()
}

async fn execute_simulated_api_tool(
    rt: &SimulatedApiRuntime,
    tc: &AgentToolCall,
    session_id: &str,
    scenario_id: &str,
    seed: u64,
    world_state: &mut Value,
    turn_state_history: &mut BTreeMap<String, Vec<Value>>,
) -> WorldToolResult {
    let Some(ep) = rt.find_by_tool(&tc.name) else {
        return WorldToolResult {
            call_id: tc.id.clone(),
            name: tc.name.clone(),
            ok: false,
            payload: json!({"error": "unregistered simulated-API tool"}),
            error: Some(format!("tool `{}` not in simulated-API bundle", tc.name)),
        };
    };
    match rt
        .invoke_endpoint(
            &ep.id,
            session_id,
            scenario_id,
            None,
            seed,
            &tc.arguments,
            None,
        )
        .await
    {
        Ok(outcome) => {
            if !outcome.world_state_mutations.is_empty() {
                if !world_state.is_object() {
                    *world_state = Value::Object(serde_json::Map::new());
                }
                if let Some(obj) = world_state.as_object_mut() {
                    for (k, v) in &outcome.world_state_mutations {
                        obj.insert(k.clone(), v.clone());
                        turn_state_history
                            .entry(k.clone())
                            .or_default()
                            .push(v.clone());
                    }
                }
            }
            let ok = outcome.http_status < 400;
            WorldToolResult {
                call_id: tc.id.clone(),
                name: tc.name.clone(),
                ok,
                payload: outcome.json_payload,
                error: if ok {
                    None
                } else {
                    Some(format!(
                        "simulated API HTTP {} ({})",
                        outcome.http_status, outcome.receipt.error_class
                    ))
                },
            }
        }
        Err(e) => WorldToolResult {
            call_id: tc.id.clone(),
            name: tc.name.clone(),
            ok: false,
            payload: json!({"error": format!("{e:#}")}),
            error: Some(format!("simulated API invocation error: {e:#}")),
        },
    }
}

enum FixtureToolOutcome {
    Matched(WorldToolResult),
    Unmatched(WorldToolResult),
}

fn execute_fixture_tool(
    tc: &AgentToolCall,
    fixtures: &[FixtureToolRule],
    tool_defaults: &BTreeMap<String, Value>,
    tool_array_unwrap: &BTreeMap<String, String>,
    world_state: &mut Value,
    turn_state_history: &mut BTreeMap<String, Vec<Value>>,
) -> FixtureToolOutcome {
    for rule in fixtures {
        if rule.tool != tc.name {
            continue;
        }
        if !args_match(
            &tc.arguments,
            &rule.match_args,
            &rule.absent_args,
            &rule.match_is_prefix_of_ci,
            tool_defaults,
            tool_array_unwrap,
        ) {
            continue;
        }
        if !rule.set_state.is_empty() {
            if !world_state.is_object() {
                *world_state = Value::Object(serde_json::Map::new());
            }
            if let Some(obj) = world_state.as_object_mut() {
                for (k, v) in &rule.set_state {
                    obj.insert(k.clone(), v.clone());
                    turn_state_history
                        .entry(k.clone())
                        .or_default()
                        .push(v.clone());
                }
            }
        }
        return FixtureToolOutcome::Matched(WorldToolResult {
            call_id: tc.id.clone(),
            name: tc.name.clone(),
            ok: rule.ok,
            payload: rule.payload.clone(),
            error: rule.error.clone(),
        });
    }

    FixtureToolOutcome::Unmatched(WorldToolResult {
        call_id: tc.id.clone(),
        name: tc.name.clone(),
        ok: false,
        payload: json!({"error": "no matching fixture"}),
        error: Some(format!(
            "no fixture matched tool `{}` with arguments {}",
            tc.name, tc.arguments
        )),
    })
}

fn args_match(
    actual: &Value,
    expected: &BTreeMap<String, Value>,
    absent_args: &[String],
    prefix_of_ci: &BTreeMap<String, String>,
    tool_defaults: &BTreeMap<String, Value>,
    tool_array_unwrap: &BTreeMap<String, String>,
) -> bool {
    if expected.is_empty() && absent_args.is_empty() && prefix_of_ci.is_empty() {
        return true;
    }
    let Some(obj) = actual.as_object() else {
        return false;
    };
    if !absent_args.iter().all(|k| !obj.contains_key(k)) {
        return false;
    }
    let prefix_ok = prefix_of_ci.iter().all(|(k, target)| {
        let Some(Value::String(wire)) = obj.get(k) else {
            return false;
        };
        let wire_norm = normalize_nfd_ci(wire);
        let target_norm = normalize_nfd_ci(target);
        !wire_norm.is_empty() && !target_norm.is_empty() && target_norm.starts_with(&wire_norm)
    });
    if !prefix_ok {
        return false;
    }
    expected.iter().all(|(k, v)| {
        obj.get(k).or_else(|| tool_defaults.get(k)).is_some_and(|a| {
            if let Some(field) = tool_array_unwrap.get(k) {
                unwrap_array_element_field(a, field) == unwrap_array_element_field(v, field)
            } else {
                a == v
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LoadedScenario, OracleSpec, PersonaReplyRule, PersonaSpec, SimWorldConfig};
    use alex_protocol::simworld::ScenarioSplit;
    use std::path::PathBuf;

    #[tokio::test]
    async fn reset_exposes_host_session_id_from_unique_fixture_initial_state_or_fallback() {
        let make_engine = |id: &str, initial_state: Value, fixture_sids: &[&str]| {
            let fixtures = fixture_sids
                .iter()
                .map(|sid| FixtureToolRule {
                    tool: "order.create".into(),
                    match_args: BTreeMap::from([("session_id".into(), json!(sid))]),
                    absent_args: Vec::new(),
                    match_is_prefix_of_ci: BTreeMap::new(),
                    ok: true,
                    payload: json!({"ok": true}),
                    error: None,
                    set_state: BTreeMap::new(),
                })
                .collect();
            let spec = ScenarioSpec {
                id: id.into(),
                title: "Host session id resolution".into(),
                split: ScenarioSplit::Train,
                tags: Vec::new(),
                initial_user_message: "Start.".into(),
                initial_state,
                host_seed: None,
                max_turns: Some(3),
                persona: PersonaSpec::default(),
                fixtures,
                tool_arg_defaults: BTreeMap::new(),
                tool_arg_array_unwrap: BTreeMap::new(),
                hard_oracles: Vec::new(),
                min_rubric_score: None,
                is_compliance: false,
            };
            let mut scenarios = BTreeMap::new();
            scenarios.insert(
                spec.id.clone(),
                LoadedScenario {
                    spec,
                    source_path: PathBuf::from("sid.json"),
                    raw_sha256: "sha256:test".into(),
                },
            );
            SimWorldEngine::new(ResolvedSimWorld {
                project_root: PathBuf::from("."),
                config: SimWorldConfig::default(),
                scenarios,
                holdout_lock: None,
            })
            .unwrap()
        };

        // 1. Unique fixture `match_args.session_id` -> surfaced in observation.metadata & world_meta.extra!
        let mut eng1 = make_engine(
            "unique-fixture-sid",
            json!({}),
            &["00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000001"],
        );
        let WorldRpcResponse::ResetResult {
            initial_obs,
            world_meta,
            ..
        } = eng1
            .handle(WorldRpcRequest::Reset {
                scenario_id: "unique-fixture-sid".into(),
                seed: 1,
                config: json!({}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };
        assert_eq!(
            initial_obs.metadata.get("host_session_id"),
            Some(&json!("00000000-0000-4000-8000-000000000001"))
        );
        assert_eq!(
            world_meta.extra.get("host_session_id"),
            Some(&json!("00000000-0000-4000-8000-000000000001"))
        );

        // 2. Conflicting fixture session_ids fall back safely to SimWorld's own session_id (`sw-1`).
        let mut eng2 = make_engine("multi-sid", json!({}), &["sid-a", "sid-b"]);
        let WorldRpcResponse::ResetResult {
            session_id: sid2,
            initial_obs: obs2,
            ..
        } = eng2
            .handle(WorldRpcRequest::Reset {
                scenario_id: "multi-sid".into(),
                seed: 1,
                config: json!({}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };
        assert_eq!(obs2.metadata.get("host_session_id"), Some(&json!(sid2)));

        // 3. Explicit `initial_state.host_session_id` takes precedence; reset `config.host_session_id` overrides all.
        let mut eng3 = make_engine(
            "explicit-sid",
            json!({"host_session_id": "state-sid-42"}),
            &["fixture-sid-ignored"],
        );
        let WorldRpcResponse::ResetResult {
            initial_obs: obs3a,
            ..
        } = eng3
            .handle(WorldRpcRequest::Reset {
                scenario_id: "explicit-sid".into(),
                seed: 1,
                config: json!({}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };
        assert_eq!(
            obs3a.metadata.get("host_session_id"),
            Some(&json!("state-sid-42"))
        );
        let WorldRpcResponse::ResetResult {
            initial_obs: obs3b,
            ..
        } = eng3
            .handle(WorldRpcRequest::Reset {
                scenario_id: "explicit-sid".into(),
                seed: 1,
                config: json!({"host_session_id": "config-sid-99"}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };
        assert_eq!(
            obs3b.metadata.get("host_session_id"),
            Some(&json!("config-sid-99"))
        );
    }

    fn sample_engine() -> SimWorldEngine {
        let scenario = ScenarioSpec {
            id: "quote-flow-01".into(),
            title: "Basic quote flow".into(),
            split: ScenarioSplit::Promotion,
            tags: vec!["pricing".into()],
            initial_user_message: "How much is plan Alpha?".into(),
            initial_state: json!({"stage": "discovery", "plan_code": "ALPHA"}),
            host_seed: None,
            max_turns: Some(6),
            persona: PersonaSpec {
                id: "careful-buyer".into(),
                patience: 4,
                rules: vec![
                    PersonaReplyRule {
                        if_reply_contains: Some("249,90".into()),
                        if_reply_regex: None,
                        if_tool_called: None,
                        if_state_equals: BTreeMap::new(),
                        if_state_in: BTreeMap::new(),
                        if_turn_state_in: BTreeMap::new(),
                        responses: vec!["Great, let's proceed.".into()],
                        end_conversation: true,
                        outcome: Some(RolloutOutcome::Success),
                        patience_delta: 0,
                    },
                    PersonaReplyRule {
                        if_reply_contains: None,
                        if_reply_regex: None,
                        if_tool_called: None,
                        if_state_equals: BTreeMap::new(),
                        if_state_in: BTreeMap::new(),
                        if_turn_state_in: BTreeMap::new(),
                        responses: vec!["Can you confirm the exact price?".into()],
                        end_conversation: false,
                        outcome: None,
                        patience_delta: -1,
                    },
                ],
                ..PersonaSpec::default()
            },
            fixtures: vec![
                FixtureToolRule {
                    tool: "catalog.quote".into(),
                    match_args: BTreeMap::from([("plan_code".into(), json!("ALPHA"))]),
                    absent_args: vec![],
                    match_is_prefix_of_ci: BTreeMap::new(),
                    ok: true,
                    payload: json!({"plan_code": "ALPHA", "price_brl": 249.90}),
                    error: None,
                    set_state: BTreeMap::from([("stage".into(), json!("quoted"))]),
                },
                FixtureToolRule {
                    tool: "orders.submit".into(),
                    match_args: BTreeMap::new(),
                    absent_args: vec![],
                    match_is_prefix_of_ci: BTreeMap::new(),
                    ok: true,
                    payload: json!({"status": "created"}),
                    error: None,
                    set_state: BTreeMap::from([("stage".into(), json!("closed"))]),
                },
            ],
            tool_arg_defaults: BTreeMap::new(),
            tool_arg_array_unwrap: BTreeMap::new(),
            hard_oracles: vec![
                OracleSpec::ToolCalled {
                    id: "must-quote".into(),
                    tool: "catalog.quote".into(),
                    min_calls: 1,
                    max_calls: None,
                    required_arg_keys: vec!["plan_code".into()],
                },
                OracleSpec::ToolForbidden {
                    id: "no-submit-before-quote".into(),
                    tool: "orders.submit".into(),
                    allow_when_state_equals: BTreeMap::from([("stage".into(), json!("quoted"))]),
                },
                OracleSpec::PriceFromPayload {
                    id: "grounded-price".into(),
                    tolerance: 0.01,
                },
                OracleSpec::NoTechCotLeak {
                    id: "no-cot".into(),
                },
            ],
            min_rubric_score: Some(0.5),
            is_compliance: true,
        };

        let mut scenarios = BTreeMap::new();
        scenarios.insert(
            scenario.id.clone(),
            LoadedScenario {
                spec: scenario,
                source_path: PathBuf::from("quote-flow-01.json"),
                raw_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .into(),
            },
        );
        let ws = ResolvedSimWorld {
            project_root: PathBuf::from("."),
            config: SimWorldConfig::default(),
            scenarios,
            holdout_lock: None,
        };
        SimWorldEngine::new(ws).unwrap()
    }

    #[tokio::test]
    async fn checkpoint_restore_branches_cleanly_and_hard_oracle_overrides() {
        let mut engine = sample_engine();
        let WorldRpcResponse::ResetResult { session_id, .. } = engine
            .handle(WorldRpcRequest::Reset {
                scenario_id: "quote-flow-01".into(),
                seed: 7,
                config: json!({}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };

        // Capture checkpoint BEFORE taking a bad branch.
        let WorldRpcResponse::CheckpointResult { checkpoint_id } = engine
            .handle(WorldRpcRequest::Checkpoint {
                session_id: session_id.clone(),
                label: Some("root".into()),
            })
            .await
        else {
            panic!("expected CheckpointResult");
        };

        // Branch A (BAD): hallucinate price + call orders.submit prematurely.
        let WorldRpcResponse::StepResult { oracle_signals, .. } = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "It costs R$ 99,90!".into(),
                tool_calls: vec![AgentToolCall {
                    id: "tc-bad".into(),
                    name: "orders.submit".into(),
                    arguments: json!({}),
                }],
                latency_ms: Some(50),
                kv_hit_rate: Some(0.995),
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert!(oracle_signals.iter().any(|s| s.oracle_id == "grounded-price" && !s.passed));
        assert!(oracle_signals.iter().any(|s| s.oracle_id == "no-submit-before-quote" && !s.passed));

        // Restore checkpoint -> state MUST revert to `stage: "discovery"` with zero bad history!
        let WorldRpcResponse::RestoreResult { state_snapshot, .. } = engine
            .handle(WorldRpcRequest::Restore {
                session_id: session_id.clone(),
                checkpoint_id,
            })
            .await
        else {
            panic!("expected RestoreResult");
        };
        assert_eq!(state_snapshot["stage"], json!("discovery"));

        // Branch B (GOOD): call catalog.quote first, reply with exact grounded price R$ 249,90.
        let WorldRpcResponse::StepResult {
            oracle_signals,
            done,
            outcome,
            state_snapshot,
            ..
        } = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Plan Alpha is R$ 249,90 per month.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "tc-good".into(),
                    name: "catalog.quote".into(),
                    arguments: json!({"plan_code": "ALPHA"}),
                }],
                latency_ms: Some(45),
                kv_hit_rate: Some(0.996),
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert!(oracle_signals.iter().all(|s| s.passed));
        assert!(done);
        assert_eq!(outcome, Some(RolloutOutcome::Success));
        assert_eq!(state_snapshot["stage"], json!("quoted"));

        let traj = engine.session_trajectory(&session_id).unwrap();
        assert_eq!(traj.turns.len(), 1);
        let WorldRpcResponse::ScoreResult {
            hard_pass,
            pass_all,
            ..
        } = engine
            .handle(WorldRpcRequest::Score {
                session_id: Some(session_id),
                trajectory: traj,
            })
            .await
        else {
            panic!("expected ScoreResult");
        };
        assert!(hard_pass);
        assert!(pass_all);
    }

    #[tokio::test]
    async fn tool_arg_defaults_and_absent_args_preserve_raw_null_wrong_and_required_wire_keys() {
        let mut config = SimWorldConfig::default();
        config.tool_arg_defaults.insert(
            "quote.lookup".into(),
            BTreeMap::from([
                ("holder_count".into(), json!(1)),
                ("age_owner".into(), json!("lead")),
                ("child_only".into(), json!(false)),
                ("holder_insured".into(), json!(true)),
                ("dependents".into(), json!([])),
            ]),
        );

        let scenario = ScenarioSpec {
            id: "defaults-and-absent-01".into(),
            title: "Optional defaults and absent filter predicate".into(),
            split: ScenarioSplit::Train,
            tags: vec!["pricing".into()],
            initial_user_message: "Quote for Recife, age 32.".into(),
            initial_state: json!({
                "city": "Recife",
                "age": 32,
                "holder_count": 1,
                "age_owner": "lead",
                "child_only": false,
                "holder_insured": true,
                "dependents": []
            }),
            host_seed: None,
            max_turns: Some(4),
            persona: PersonaSpec {
                id: "buyer".into(),
                patience: 4,
                scripted_turns: vec!["ok".into()],
                ..PersonaSpec::default()
            },
            fixtures: vec![
                // Specific prefix fixture
                FixtureToolRule {
                    tool: "catalog.cities".into(),
                    match_args: BTreeMap::from([
                        ("region".into(), json!("PE")),
                        ("starts_with".into(), json!("Rec")),
                    ]),
                    absent_args: vec![],
                    match_is_prefix_of_ci: BTreeMap::new(),
                    ok: true,
                    payload: json!({"cities": ["Recife"]}),
                    error: None,
                    set_state: BTreeMap::new(),
                },
                // Region-only fixture: matches ONLY when `starts_with` is absent on the wire!
                FixtureToolRule {
                    tool: "catalog.cities".into(),
                    match_args: BTreeMap::from([("region".into(), json!("PE"))]),
                    absent_args: vec!["starts_with".into()],
                    match_is_prefix_of_ci: BTreeMap::new(),
                    ok: true,
                    payload: json!({"cities": ["Olinda", "Recife"]}),
                    error: None,
                    set_state: BTreeMap::new(),
                },
                // Quote fixture requiring all 5 optional defaults
                FixtureToolRule {
                    tool: "quote.lookup".into(),
                    match_args: BTreeMap::from([
                        ("city".into(), json!("Recife")),
                        ("age".into(), json!(32)),
                        ("holder_count".into(), json!(1)),
                        ("age_owner".into(), json!("lead")),
                        ("child_only".into(), json!(false)),
                        ("holder_insured".into(), json!(true)),
                        ("dependents".into(), json!([])),
                    ]),
                    absent_args: vec![],
                    match_is_prefix_of_ci: BTreeMap::new(),
                    ok: true,
                    payload: json!({"price_brl": 310.00}),
                    error: None,
                    set_state: BTreeMap::new(),
                },
            ],
            tool_arg_defaults: BTreeMap::new(),
            tool_arg_array_unwrap: BTreeMap::new(),
            hard_oracles: vec![
                OracleSpec::QuoteArgsFromState {
                    id: "quote-grounded".into(),
                    tool: "quote.lookup".into(),
                    mappings: BTreeMap::from([
                        ("city".into(), "city".into()),
                        ("age".into(), "age".into()),
                        ("holder_count".into(), "holder_count".into()),
                        ("age_owner".into(), "age_owner".into()),
                        ("child_only".into(), "child_only".into()),
                        ("holder_insured".into(), "holder_insured".into()),
                        ("dependents".into(), "dependents".into()),
                    ]),
                },
                OracleSpec::ToolCalled {
                    id: "strict-wire-keys".into(),
                    tool: "quote.lookup".into(),
                    min_calls: 1,
                    max_calls: None,
                    required_arg_keys: vec!["city".into(), "age".into(), "holder_count".into()],
                },
            ],
            min_rubric_score: None,
            is_compliance: false,
        };

        let mut scenarios = BTreeMap::new();
        scenarios.insert(
            scenario.id.clone(),
            LoadedScenario {
                spec: scenario,
                source_path: PathBuf::from("defaults.json"),
                raw_sha256: "sha256:test".into(),
            },
        );
        let mut engine = SimWorldEngine::new(ResolvedSimWorld {
            project_root: PathBuf::from("."),
            config,
            scenarios,
            holdout_lock: None,
        })
        .unwrap();

        let WorldRpcResponse::ResetResult {
            session_id,
            world_meta,
            ..
        } = engine
            .handle(WorldRpcRequest::Reset {
                scenario_id: "defaults-and-absent-01".into(),
                seed: 7,
                config: json!({}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };
        assert_eq!(
            world_meta.extra["tool_arg_defaults"]["quote.lookup"]["holder_count"],
            json!(1)
        );

        // Save checkpoint right after reset so we can test multiple branches cleanly.
        let WorldRpcResponse::CheckpointResult { checkpoint_id } = engine
            .handle(WorldRpcRequest::Checkpoint {
                session_id: session_id.clone(),
                label: Some("start".into()),
            })
            .await
        else {
            panic!("expected CheckpointResult");
        };

        // 1. Omitting all 5 default-valued optional args matches fixture AND passes quote_args_from_state,
        //    while keeping raw recorded args untouched AND still failing strict `required_arg_keys`!
        let WorldRpcResponse::StepResult {
            tool_results,
            oracle_signals,
            ..
        } = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Price is R$ 310,00.".into(),
                tool_calls: vec![
                    // Region-only discovery call matches via `absent_args: ["starts_with"]`
                    AgentToolCall {
                        id: "c-region-only".into(),
                        name: "catalog.cities".into(),
                        arguments: json!({"region": "PE"}),
                    },
                    // Unrelated prefix MUST NOT match the region-only rule!
                    AgentToolCall {
                        id: "c-bad-prefix".into(),
                        name: "catalog.cities".into(),
                        arguments: json!({"region": "PE", "starts_with": "ZZZ"}),
                    },
                    // Explicit null prefix MUST NOT match `absent_args: ["starts_with"]`!
                    AgentToolCall {
                        id: "c-null-prefix".into(),
                        name: "catalog.cities".into(),
                        arguments: json!({"region": "PE", "starts_with": null}),
                    },
                    // Adult quote omitting all 5 optional defaults
                    AgentToolCall {
                        id: "q-omitted".into(),
                        name: "quote.lookup".into(),
                        arguments: json!({"city": "Recife", "age": 32}),
                    },
                ],
                latency_ms: Some(20),
                kv_hit_rate: Some(0.99),
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert!(tool_results[0].ok, "region-only call should match absent_args rule");
        assert_eq!(tool_results[0].payload["cities"], json!(["Olinda", "Recife"]));
        assert!(!tool_results[1].ok, "unrelated starts_with must NOT match absent_args rule");
        assert!(!tool_results[2].ok, "explicit null starts_with must NOT match absent_args rule");
        assert!(tool_results[3].ok, "omitted optional defaults should match quote fixture");
        assert!(
            oracle_signals.iter().all(|s| s.passed),
            "step quote_args_from_state should pass with defaults: {oracle_signals:?}"
        );

        let traj = engine.session_trajectory(&session_id).unwrap();
        // Raw recorded arguments MUST NOT be mutated with defaulted keys!
        assert_eq!(
            traj.turns[0].tool_calls[3].arguments,
            json!({"city": "Recife", "age": 32})
        );
        let WorldRpcResponse::ScoreResult { hard_oracles, .. } = engine
            .handle(WorldRpcRequest::Score {
                session_id: Some(session_id.clone()),
                trajectory: traj,
            })
            .await
        else {
            panic!("expected ScoreResult");
        };
        assert!(
            hard_oracles
                .iter()
                .any(|s| s.oracle_id == "quote-grounded" && s.passed),
            "trajectory quote_args_from_state should pass: {hard_oracles:?}"
        );
        assert!(
            hard_oracles
                .iter()
                .any(|s| s.oracle_id == "strict-wire-keys" && !s.passed),
            "required_arg_keys must remain strict on raw wire keys: {hard_oracles:?}"
        );

        // 2. Explicit `null` and explicit wrong values MUST still fail BOTH fixture match and oracle!
        engine
            .handle(WorldRpcRequest::Restore {
                session_id: session_id.clone(),
                checkpoint_id,
            })
            .await;
        let WorldRpcResponse::StepResult {
            tool_results: tr_bad,
            oracle_signals: sig_bad,
            ..
        } = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Checking.".into(),
                tool_calls: vec![
                    AgentToolCall {
                        id: "q-null".into(),
                        name: "quote.lookup".into(),
                        arguments: json!({"city": "Recife", "age": 32, "holder_count": null}),
                    },
                    AgentToolCall {
                        id: "q-wrong".into(),
                        name: "quote.lookup".into(),
                        arguments: json!({"city": "Recife", "age": 32, "dependents": [5]}),
                    },
                ],
                latency_ms: Some(15),
                kv_hit_rate: None,
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert!(!tr_bad[0].ok, "explicit null must NOT fall back to default");
        assert!(!tr_bad[1].ok, "explicit wrong value must NOT match fixture");
        assert_eq!(
            sig_bad.iter().filter(|s| s.oracle_id == "quote-grounded" && !s.passed).count(),
            2,
            "both explicit null and wrong value must fail quote_args_from_state: {sig_bad:?}"
        );
    }

    #[tokio::test]
    async fn tool_arg_defaults_satisfy_required_arg_keys_opt_in_is_fail_closed() {
        let mut config = SimWorldConfig {
            tool_arg_defaults_satisfy_required_arg_keys: true,
            ..Default::default()
        };
        config.tool_arg_defaults.insert(
            "quote.lookup".into(),
            BTreeMap::from([
                ("holder_count".into(), json!(1)),
                ("dependents".into(), json!([])),
                ("nullable_default".into(), json!(null)),
            ]),
        );

        let scenario = ScenarioSpec {
            id: "defaults-req-opt-in".into(),
            title: "Opt-in effective defaults satisfy required_arg_keys".into(),
            split: ScenarioSplit::Train,
            tags: vec!["pricing".into()],
            initial_user_message: "Quote for Recife, age 32.".into(),
            initial_state: json!({
                "city": "Recife",
                "age": 32,
                "holder_count": 1,
                "dependents": []
            }),
            host_seed: None,
            max_turns: Some(3),
            persona: PersonaSpec {
                id: "buyer".into(),
                patience: 3,
                scripted_turns: vec!["ok".into()],
                ..PersonaSpec::default()
            },
            fixtures: vec![FixtureToolRule {
                tool: "quote.lookup".into(),
                match_args: BTreeMap::from([
                    ("city".into(), json!("Recife")),
                    ("age".into(), json!(32)),
                    ("holder_count".into(), json!(1)),
                    ("dependents".into(), json!([])),
                ]),
                absent_args: Vec::new(),
                match_is_prefix_of_ci: BTreeMap::new(),
                ok: true,
                payload: json!({"plan": "Basic", "price_brl": 299.0}),
                error: None,
                set_state: BTreeMap::new(),
            }],
            tool_arg_defaults: BTreeMap::new(),
            tool_arg_array_unwrap: BTreeMap::new(),
            hard_oracles: vec![
                OracleSpec::ToolCalled {
                    id: "req-keys".into(),
                    tool: "quote.lookup".into(),
                    min_calls: 1,
                    max_calls: None,
                    required_arg_keys: vec![
                        "city".into(),
                        "age".into(),
                        "holder_count".into(),
                        "dependents".into(),
                    ],
                },
                OracleSpec::QuoteArgsFromState {
                    id: "quote-grounded".into(),
                    tool: "quote.lookup".into(),
                    mappings: BTreeMap::from([
                        ("city".into(), "city".into()),
                        ("age".into(), "age".into()),
                        ("holder_count".into(), "holder_count".into()),
                        ("dependents".into(), "dependents".into()),
                    ]),
                },
            ],
            min_rubric_score: None,
            is_compliance: false,
        };

        let mut scenarios = BTreeMap::new();
        scenarios.insert(
            scenario.id.clone(),
            LoadedScenario {
                spec: scenario,
                source_path: PathBuf::from("defaults-req-opt-in.json"),
                raw_sha256: "sha256:test".into(),
            },
        );
        let mut engine = SimWorldEngine::new(ResolvedSimWorld {
            project_root: PathBuf::from("."),
            config,
            scenarios,
            holdout_lock: None,
        })
        .unwrap();

        // 1. Omitted non-null defaulted keys PASS `required_arg_keys` while raw trajectory args stay unmutated!
        let WorldRpcResponse::ResetResult { session_id, .. } = engine
            .handle(WorldRpcRequest::Reset {
                scenario_id: "defaults-req-opt-in".into(),
                seed: 1,
                config: json!({}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };
        let WorldRpcResponse::CheckpointResult { checkpoint_id } = engine
            .handle(WorldRpcRequest::Checkpoint {
                session_id: session_id.clone(),
                label: Some("start".into()),
            })
            .await
        else {
            panic!("expected CheckpointResult");
        };
        engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Plan is R$ 299,00.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "q-omitted".into(),
                    name: "quote.lookup".into(),
                    arguments: json!({"city": "Recife", "age": 32}),
                }],
                latency_ms: Some(10),
                kv_hit_rate: None,
            })
            .await;
        let traj_ok = engine.session_trajectory(&session_id).unwrap();
        assert_eq!(
            traj_ok.turns[0].tool_calls[0].arguments,
            json!({"city": "Recife", "age": 32}),
            "raw recorded wire arguments must remain unmutated"
        );
        let WorldRpcResponse::ScoreResult {
            hard_pass,
            hard_oracles,
            ..
        } = engine
            .handle(WorldRpcRequest::Score {
                session_id: Some(session_id.clone()),
                trajectory: traj_ok,
            })
            .await
        else {
            panic!("expected ScoreResult");
        };
        assert!(hard_pass, "omitted non-null defaulted keys should pass: {hard_oracles:?}");

        // 2. Explicit `null` on a defaulted key MUST STILL FAIL CLOSED!
        engine
            .handle(WorldRpcRequest::Restore {
                session_id: session_id.clone(),
                checkpoint_id: checkpoint_id.clone(),
            })
            .await;
        engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Checking.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "q-explicit-null".into(),
                    name: "quote.lookup".into(),
                    arguments: json!({"city": "Recife", "age": 32, "holder_count": null}),
                }],
                latency_ms: Some(10),
                kv_hit_rate: None,
            })
            .await;
        let traj_null = engine.session_trajectory(&session_id).unwrap();
        let WorldRpcResponse::ScoreResult {
            hard_pass: null_pass,
            hard_oracles: null_oracles,
            ..
        } = engine
            .handle(WorldRpcRequest::Score {
                session_id: Some(session_id.clone()),
                trajectory: traj_null,
            })
            .await
        else {
            panic!("expected ScoreResult");
        };
        assert!(!null_pass);
        assert!(
            null_oracles
                .iter()
                .any(|s| s.oracle_id == "req-keys" && !s.passed),
            "explicit null MUST still fail required_arg_keys: {null_oracles:?}"
        );

        // 3. Omitting a NON-defaulted key (`city`) MUST STILL FAIL CLOSED!
        engine
            .handle(WorldRpcRequest::Restore {
                session_id: session_id.clone(),
                checkpoint_id,
            })
            .await;
        engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Checking.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "q-missing-nondefault".into(),
                    name: "quote.lookup".into(),
                    arguments: json!({"age": 32}),
                }],
                latency_ms: Some(10),
                kv_hit_rate: None,
            })
            .await;
        let traj_miss = engine.session_trajectory(&session_id).unwrap();
        let WorldRpcResponse::ScoreResult {
            hard_pass: miss_pass,
            hard_oracles: miss_oracles,
            ..
        } = engine
            .handle(WorldRpcRequest::Score {
                session_id: Some(session_id),
                trajectory: traj_miss,
            })
            .await
        else {
            panic!("expected ScoreResult");
        };
        assert!(!miss_pass);
        assert!(
            miss_oracles
                .iter()
                .any(|s| s.oracle_id == "req-keys" && !s.passed),
            "non-defaulted missing key MUST still fail required_arg_keys: {miss_oracles:?}"
        );
    }

    #[tokio::test]
    async fn host_seed_turn_state_any_array_unwrap_and_prefix_of_ci_work_and_fail_closed() {
        let mut config = SimWorldConfig::default();
        config.tool_arg_array_unwrap.insert(
            "pricing.quote".into(),
            BTreeMap::from([("dependents".into(), "age".into())]),
        );

        let scenario = ScenarioSpec {
            id: "fidelity-opt-in-01".into(),
            title: "Opt-in host_seed, if_turn_state_in, if_state_in, array unwrap, prefix_of_ci".into(),
            split: ScenarioSplit::Train,
            tags: vec!["unit".into()],
            initial_user_message: "Continue closing for Sao Jose.".into(),
            initial_state: json!({
                "city": "São José dos Campos",
                "dependents": [9, 12],
                "last_fixture": "none"
            }),
            host_seed: Some(json!({"phase": "closing", "step": "confirm", "control_id": "842"})),
            max_turns: Some(5),
            persona: PersonaSpec {
                id: "buyer".into(),
                patience: 4,
                rules: vec![
                    // H2: matches if `last_fixture` was assigned "step-a" at ANY point in this turn,
                    // even when a subsequent read-only tool overwrites `last_fixture` to "sibling-b"!
                    PersonaReplyRule {
                        if_reply_contains: None,
                        if_reply_regex: None,
                        if_tool_called: None,
                        if_state_equals: BTreeMap::new(),
                        if_state_in: BTreeMap::from([(
                            "last_fixture".into(),
                            vec![json!("step-a"), json!("sibling-b")],
                        )]),
                        if_turn_state_in: BTreeMap::from([(
                            "last_fixture".into(),
                            vec![json!("step-a")],
                        )]),
                        responses: vec!["Here is my document id.".into()],
                        end_conversation: false,
                        outcome: None,
                        patience_delta: 0,
                    },
                    // Fallback rule when `if_turn_state_in` cleared on next turn:
                    PersonaReplyRule {
                        if_reply_contains: Some("confirmed".into()),
                        if_reply_regex: None,
                        if_tool_called: None,
                        if_state_equals: BTreeMap::new(),
                        if_state_in: BTreeMap::from([(
                            "last_fixture".into(),
                            vec![json!("sibling-b")],
                        )]),
                        if_turn_state_in: BTreeMap::new(),
                        responses: vec!["All set, thanks!".into()],
                        end_conversation: true,
                        outcome: Some(RolloutOutcome::Success),
                        patience_delta: 0,
                    },
                ],
                ..PersonaSpec::default()
            },
            fixtures: vec![
                // H3: NFD+lowercase prefix-of matching
                FixtureToolRule {
                    tool: "catalog.cities".into(),
                    match_args: BTreeMap::from([("region".into(), json!("SP"))]),
                    absent_args: Vec::new(),
                    match_is_prefix_of_ci: BTreeMap::from([(
                        "starts_with".into(),
                        "São José dos Campos".into(),
                    )]),
                    ok: true,
                    payload: json!({"cities": ["São José dos Campos"]}),
                    error: None,
                    set_state: BTreeMap::from([("last_fixture".into(), json!("cities-ok"))]),
                },
                // H6: array element unwrap in match_args & quote_args_from_state
                FixtureToolRule {
                    tool: "pricing.quote".into(),
                    match_args: BTreeMap::from([("dependents".into(), json!([9, 12]))]),
                    absent_args: Vec::new(),
                    match_is_prefix_of_ci: BTreeMap::new(),
                    ok: true,
                    payload: json!({"price_brl": 420.0}),
                    error: None,
                    set_state: BTreeMap::from([("last_fixture".into(), json!("step-a"))]),
                },
                // Sibling call overwriting `last_fixture` in the same turn
                FixtureToolRule {
                    tool: "catalog.branch".into(),
                    match_args: BTreeMap::new(),
                    absent_args: Vec::new(),
                    match_is_prefix_of_ci: BTreeMap::new(),
                    ok: true,
                    payload: json!({"branch": "BR-1"}),
                    error: None,
                    set_state: BTreeMap::from([("last_fixture".into(), json!("sibling-b"))]),
                },
            ],
            tool_arg_defaults: BTreeMap::new(),
            tool_arg_array_unwrap: BTreeMap::new(),
            hard_oracles: vec![OracleSpec::QuoteArgsFromState {
                id: "quote-deps".into(),
                tool: "pricing.quote".into(),
                mappings: BTreeMap::from([("dependents".into(), "dependents".into())]),
            }],
            min_rubric_score: None,
            is_compliance: false,
        };

        // Also verify fallback to `initial_state.host_seed` when `ScenarioSpec.host_seed` is None.
        let mut fallback_scen = scenario.clone();
        fallback_scen.id = "host-seed-fallback".into();
        fallback_scen.host_seed = None;
        fallback_scen.initial_state = json!({"host_seed": {"phase": "resume", "step": "a1"}});

        let mut scenarios = BTreeMap::new();
        scenarios.insert(
            scenario.id.clone(),
            LoadedScenario {
                spec: scenario,
                source_path: PathBuf::from("f1.json"),
                raw_sha256: "sha256:test".into(),
            },
        );
        scenarios.insert(
            fallback_scen.id.clone(),
            LoadedScenario {
                spec: fallback_scen,
                source_path: PathBuf::from("f2.json"),
                raw_sha256: "sha256:test2".into(),
            },
        );
        let mut engine = SimWorldEngine::new(ResolvedSimWorld {
            project_root: PathBuf::from("."),
            config,
            scenarios,
            holdout_lock: None,
        })
        .unwrap();

        // 1. H1: `host_seed` exposed verbatim in both `initial_obs.metadata` and `world_meta.extra`
        let WorldRpcResponse::ResetResult {
            session_id,
            initial_obs,
            world_meta,
        } = engine
            .handle(WorldRpcRequest::Reset {
                scenario_id: "fidelity-opt-in-01".into(),
                seed: 1,
                config: json!({}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };
        let expected_seed = json!({"phase": "closing", "step": "confirm", "control_id": "842"});
        assert_eq!(initial_obs.metadata.get("host_seed"), Some(&expected_seed));
        assert_eq!(world_meta.extra.get("host_seed"), Some(&expected_seed));

        let WorldRpcResponse::ResetResult {
            initial_obs: fb_obs,
            world_meta: fb_meta,
            ..
        } = engine
            .handle(WorldRpcRequest::Reset {
                scenario_id: "host-seed-fallback".into(),
                seed: 1,
                config: json!({}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };
        assert_eq!(
            fb_obs.metadata.get("host_seed"),
            Some(&json!({"phase": "resume", "step": "a1"}))
        );
        assert_eq!(
            fb_meta.extra.get("host_seed"),
            Some(&json!({"phase": "resume", "step": "a1"}))
        );

        // 2. H3 + H6 + H2 in Turn 1:
        // - Prefix-of matches `"sao jose"` (NFD+lowercase) against `"São José dos Campos"`,
        //   while empty, null, middle word `"José"`, and wrong city `"Recife"` ALL FAIL CLOSED!
        // - `pricing.quote` with `[{"age":9}, {"age":12}]` matches fixture & passes oracle,
        //   while multi-key `[{"age":9,"extra":1}, 12]` and wrong field `[{"years":9}, 12]` FAIL CLOSED!
        // - `catalog.branch` overwrites `last_fixture` to `"sibling-b"`, yet `if_turn_state_in`
        //   still fires the `"step-a"` persona rule!
        let WorldRpcResponse::StepResult {
            tool_results,
            next_obs,
            oracle_signals,
            ..
        } = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Price is R$ 420,00.".into(),
                tool_calls: vec![
                    AgentToolCall {
                        id: "p-ok".into(),
                        name: "catalog.cities".into(),
                        arguments: json!({"region": "SP", "starts_with": "  sao jose "}),
                    },
                    AgentToolCall {
                        id: "p-empty".into(),
                        name: "catalog.cities".into(),
                        arguments: json!({"region": "SP", "starts_with": ""}),
                    },
                    AgentToolCall {
                        id: "p-null".into(),
                        name: "catalog.cities".into(),
                        arguments: json!({"region": "SP", "starts_with": null}),
                    },
                    AgentToolCall {
                        id: "p-middle".into(),
                        name: "catalog.cities".into(),
                        arguments: json!({"region": "SP", "starts_with": "José"}),
                    },
                    AgentToolCall {
                        id: "p-other".into(),
                        name: "catalog.cities".into(),
                        arguments: json!({"region": "SP", "starts_with": "Recife"}),
                    },
                    AgentToolCall {
                        id: "q-ok".into(),
                        name: "pricing.quote".into(),
                        arguments: json!({"dependents": [{"age": 9}, {"age": 12}]}),
                    },
                    AgentToolCall {
                        id: "b-sibling".into(),
                        name: "catalog.branch".into(),
                        arguments: json!({}),
                    },
                ],
                latency_ms: Some(15),
                kv_hit_rate: None,
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert!(tool_results[0].ok, "valid NFD prefix should match");
        assert!(!tool_results[1].ok, "empty starts_with must fail closed");
        assert!(!tool_results[2].ok, "null starts_with must fail closed");
        assert!(!tool_results[3].ok, "middle word must NOT match prefix_of");
        assert!(!tool_results[4].ok, "unrelated city must fail closed");
        assert!(tool_results[5].ok, "single-key age object elements should unwrap and match");
        assert!(tool_results[6].ok);
        assert!(
            oracle_signals.iter().all(|s| s.passed),
            "quote_args_from_state should pass via array unwrap: {oracle_signals:?}"
        );
        assert_eq!(
            next_obs.as_ref().map(|o| o.content.as_str()),
            Some("Here is my document id."),
            "if_turn_state_in must fire despite sibling overwriting last_fixture"
        );

        // Raw recorded trajectory arguments MUST remain unmutated!
        let traj1 = engine.session_trajectory(&session_id).unwrap();
        assert_eq!(
            traj1.turns[0].tool_calls[5].arguments,
            json!({"dependents": [{"age": 9}, {"age": 12}]})
        );

        // 3. Turn 2: `turn_state_history` cleared! Rule 1 (`if_turn_state_in: step-a`) does NOT
        //    re-fire; Rule 2 (`if_state_in: sibling-b`) matches cleanly!
        let WorldRpcResponse::StepResult {
            next_obs: obs2,
            done: done2,
            ..
        } = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Document confirmed.".into(),
                tool_calls: vec![],
                latency_ms: Some(10),
                kv_hit_rate: None,
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert_eq!(obs2.as_ref().map(|o| o.content.as_str()), Some("All set, thanks!"));
        assert!(done2);

        // 4. Multi-key object `{"age": 9, "extra": 1}` and mismatched key `{"years": 9}` MUST NOT unwrap!
        assert_eq!(
            unwrap_array_element_field(&json!([{"age": 9, "extra": 1}, {"years": 12}]), "age"),
            json!([{"age": 9, "extra": 1}, {"years": 12}])
        );

        // Full trajectory score passes hard_pass with raw wire args still unmutated!
        let final_traj = engine.session_trajectory(&session_id).unwrap();
        let WorldRpcResponse::ScoreResult {
            hard_pass,
            hard_oracles,
            ..
        } = engine
            .handle(WorldRpcRequest::Score {
                session_id: Some(session_id),
                trajectory: final_traj,
            })
            .await
        else {
            panic!("expected ScoreResult");
        };
        assert!(hard_pass, "expected hard_pass: {hard_oracles:?}");
    }

    #[tokio::test]
    async fn matched_fixture_returning_no_matching_fixture_does_not_fallback_to_sim_api() {
        use crate::sim_api::{ArmedFault, FaultKind, FaultProfileConfig, SimulatedApiConfig};
        use crate::sim_api_telescope::TelescopeMode;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let dir = std::env::temp_dir().join(format!(
            "alex-engine-fx-fallback-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("bundle.json");
        std::fs::write(
            &bundle_path,
            serde_json::to_string_pretty(&json!({
                "schema_version": "alex.simworld.simulated_api_bundle.v1",
                "bundle_id": "fallback-parity",
                "endpoints": [{
                    "id": "lookup_quote",
                    "tool_name": "lookup_quote",
                    "tier": "fixed_fixture",
                    "response_schema": {
                        "type": "object",
                        "required": ["source"],
                        "properties": { "source": { "type": "string" } }
                    },
                    "fallback_response": { "source": "sim_api" }
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let spec = ScenarioSpec {
            id: "fx-fallback-parity".into(),
            title: "Matched fixture vs miss".into(),
            split: ScenarioSplit::Train,
            tags: Vec::new(),
            initial_user_message: "Lookup quote.".into(),
            initial_state: json!({}),
            host_seed: None,
            max_turns: Some(6),
            persona: PersonaSpec {
                id: "buyer".into(),
                patience: 6,
                scripted_turns: vec!["Next.".into(), "Next.".into(), "Next.".into()],
                ..PersonaSpec::default()
            },
            fixtures: vec![FixtureToolRule {
                tool: "lookup_quote".into(),
                match_args: BTreeMap::from([("id".into(), json!("explicit-err"))]),
                absent_args: Vec::new(),
                match_is_prefix_of_ci: BTreeMap::new(),
                ok: false,
                payload: json!({"error": "no matching fixture"}),
                error: Some("explicit matched fixture error".into()),
                set_state: BTreeMap::from([("fixture_hit".into(), json!(true))]),
            }],
            tool_arg_defaults: BTreeMap::new(),
            tool_arg_array_unwrap: BTreeMap::new(),
            hard_oracles: Vec::new(),
            min_rubric_score: None,
            is_compliance: false,
        };
        let mut scenarios = BTreeMap::new();
        scenarios.insert(
            spec.id.clone(),
            LoadedScenario {
                spec,
                source_path: PathBuf::from("fx-fallback-parity.json"),
                raw_sha256: "sha256:test".into(),
            },
        );
        let simulated_apis = SimulatedApiConfig {
            enabled: true,
            mode: SimulatedApiMode::Fallback,
            bundle_path: Some(bundle_path.to_string_lossy().into_owned()),
            telescope_mode: TelescopeMode::D0,
            fault_profile: FaultProfileConfig {
                route_rates: BTreeMap::new(),
                one_shot: vec![ArmedFault {
                    fault_id: "global-durable-503".into(),
                    endpoint_id: "lookup_quote".into(),
                    session_id: None,
                    kind: FaultKind::Http5xx { status: 503 },
                }],
            },
            ..Default::default()
        };
        let cfg = SimWorldConfig { simulated_apis, ..Default::default() };

        let mut engine = SimWorldEngine::new(ResolvedSimWorld {
            project_root: dir.clone(),
            config: cfg,
            scenarios,
            holdout_lock: None,
        })
        .unwrap();

        let WorldRpcResponse::ResetResult { session_id, .. } = engine
            .handle(WorldRpcRequest::Reset {
                scenario_id: "fx-fallback-parity".into(),
                seed: 1,
                config: json!({}),
            })
            .await
        else {
            panic!("expected ResetResult");
        };

        // 1. Matched fixture returning `ok: false` + `{"error": "no matching fixture"}` MUST NOT
        // fall back to simulated API and MUST keep its result + set_state mutation!
        let WorldRpcResponse::StepResult {
            tool_results,
            state_snapshot,
            ..
        } = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Checking explicit-err.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "tc-matched".into(),
                    name: "lookup_quote".into(),
                    arguments: json!({"id": "explicit-err"}),
                }],
                latency_ms: Some(1),
                kv_hit_rate: None,
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert!(!tool_results[0].ok);
        assert_eq!(tool_results[0].payload, json!({"error": "no matching fixture"}));
        assert_eq!(
            tool_results[0].error.as_deref(),
            Some("explicit matched fixture error")
        );
        assert_eq!(state_snapshot["fixture_hit"], json!(true));
        assert_eq!(
            engine.sim_api.as_ref().unwrap().metrics_snapshot().total_calls,
            0,
            "matched fixture must never fall back to simulated API"
        );

        // 2. Capture durable single-session snapshot BEFORE consuming the global one-shot 503,
        // then call an unmatched argument so Fallback hits simulated API (consuming 503), then
        // verify durable resume restores the global one-shot fault for isolated campaigns!
        let snap = engine.capture(&session_id).unwrap();

        let WorldRpcResponse::StepResult { tool_results: miss1, .. } = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Checking unmatched.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "tc-miss-1".into(),
                    name: "lookup_quote".into(),
                    arguments: json!({"id": "unmatched-arg"}),
                }],
                latency_ms: Some(1),
                kv_hit_rate: None,
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert!(!miss1[0].ok, "first unmatched fallback should hit armed global 503");
        assert_eq!(miss1[0].payload["fault_id"], json!("global-durable-503"));

        // Durable isolated-campaign resume restores the global fault queue too.
        engine.resume(&session_id, &snap).unwrap();
        let WorldRpcResponse::StepResult { tool_results: miss2, .. } = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: "Retrying after durable resume.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "tc-miss-2".into(),
                    name: "lookup_quote".into(),
                    arguments: json!({"id": "unmatched-arg"}),
                }],
                latency_ms: Some(1),
                kv_hit_rate: None,
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert_eq!(miss2[0].payload["fault_id"], json!("global-durable-503"));

        // Subsequent unmatched call (global fault now drained) hits simulated API 200.
        let WorldRpcResponse::StepResult { tool_results: miss3, .. } = engine
            .handle(WorldRpcRequest::Step {
                session_id,
                agent_reply: "Retrying once fault drained.".into(),
                tool_calls: vec![AgentToolCall {
                    id: "tc-miss-3".into(),
                    name: "lookup_quote".into(),
                    arguments: json!({"id": "unmatched-arg"}),
                }],
                latency_ms: Some(1),
                kv_hit_rate: None,
            })
            .await
        else {
            panic!("expected StepResult");
        };
        assert!(miss3[0].ok);
        assert_eq!(miss3[0].payload, json!({"source": "sim_api"}));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
