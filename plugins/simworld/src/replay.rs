//! Offline shadow-replay runner, verified PII-free non-holdout trajectory exporter,
//! and Day-1 manual operator Living Box evolution CLI (`init-gen`, `promote`, `verify`).

pub(crate) mod campaign;
mod evidence;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Instant;

use alex_protocol::evolution::{
    BusinessMetricsRatchet, DoctorBundle, EVOLUTION_ACTIVE_SCHEMA_V1, EVOLUTION_GEN_SCHEMA_V1,
    EVOLUTION_TRANSITION_SCHEMA_V1, EvolutionActive, EvolutionGeneration, EvolutionTransition,
    FailureTaxonomyCode, GenerationArtifacts, HealthzReport, PromotedBy, ShadowProof,
    TransitionState, is_valid_gen_id, is_valid_sha256_ref,
};
use alex_protocol::simworld::campaign::{
    BackendReceipt, CampaignEvidence, ReplayArm, TurnEvidence,
};
use alex_protocol::simworld::{
    AgentToolCall, OracleSignal, RolloutOutcome, ScenarioSplit, WorldObservation, WorldRpcRequest,
    WorldRpcResponse, WorldTrajectory,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use uuid::Uuid;

use crate::config::{HoldoutLockfile, ResolvedSimWorld, load_scenarios_from_dir};
use crate::engine::SimWorldEngine;
use crate::oracles::detect_raw_pii;
use crate::util::{
    now_plus_secs_rfc3339, now_rfc3339, sha256_bytes_ref, sha256_file_ref, write_file_atomic,
};

pub const SHADOW_REPLAY_REPORT_SCHEMA_V2: &str = "alex.simworld.replay_report.v2";

/// One scripted candidate response turn (loaded from `--agent-script <JSON>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTurnAction {
    #[serde(default)]
    pub agent_reply: String,
    #[serde(default)]
    pub tool_calls: Vec<AgentToolCall>,
    #[serde(default)]
    pub backend_receipt: Option<BackendReceipt>,
}

/// Deterministic scripted agent fixture map: `scenario_id -> ordered turns`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentScriptFile {
    #[serde(default)]
    pub scenarios: BTreeMap<String, Vec<AgentTurnAction>>,
    #[serde(default)]
    pub default_reply: Option<String>,
}

/// Candidate driver used by `alex-simworld replay`.
#[derive(Debug, Clone)]
pub enum AgentDriver {
    Script(AgentScriptFile),
    Command(String),
}

/// Per-scenario rollout record saved in `ShadowReplayReport`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioEvalRecord {
    pub scenario_id: String,
    pub split: ScenarioSplit,
    pub is_compliance: bool,
    pub seed: u64,
    pub hard_pass: bool,
    pub pass_all: bool,
    pub outcome: Option<RolloutOutcome>,
    #[serde(default)]
    pub evidence: Vec<TurnEvidence>,
    pub hard_oracles: Vec<OracleSignal>,
    pub failure_reasons: Vec<String>,
    pub trajectory: WorldTrajectory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitSummary {
    pub total: usize,
    pub passed: usize,
    pub hard_passed: usize,
    pub pass_rate: f64,
}

/// Replay v2 keeps incomplete measurements out of the frozen evolution v1 contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayProof {
    pub simworld_pass: bool,
    #[serde(default)]
    pub behavioral_pass: bool,
    #[serde(default)]
    pub rankable: bool,
    pub promotion_split_delta: f64,
    pub compliance_regressions: u32,
    pub anchor_canary_drop_pp: f64,
    pub kv_hit_rate: Option<f64>,
    #[serde(default)]
    pub candidate: Option<CampaignEvidence>,
    #[serde(default)]
    pub baseline: Option<CampaignEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowReplayReport {
    pub schema: String,
    pub created_at: String,
    pub seed: u64,
    pub suite_scenarios: usize,
    pub candidate_results: Vec<ScenarioEvalRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub baseline_results: Vec<ScenarioEvalRecord>,
    pub splits: BTreeMap<String, SplitSummary>,
    pub shadow_proof: ReplayProof,
}

impl ShadowReplayReport {
    fn verified_proof(&self, key: &[u8; 32]) -> Result<ShadowProof> {
        ensure!(
            self.schema == SHADOW_REPLAY_REPORT_SCHEMA_V2,
            "replay v2 required for promotion"
        );
        let rows = &self.candidate_results;
        let base = &self.baseline_results;
        ensure!(
            self.suite_scenarios > 0 && rows.len() == self.suite_scenarios,
            "empty or incomplete replay suite"
        );
        ensure!(
            base.is_empty() == self.shadow_proof.baseline.is_none(),
            "baseline coverage does not match report"
        );
        let keys = |row: &ScenarioEvalRecord| (row.scenario_id.clone(), row.split, row.seed);
        let scenarios: HashSet<_> = rows.iter().map(|r| &r.scenario_id).collect();
        ensure!(
            scenarios.len() == rows.len()
                && rows.iter().all(|r| r.seed == self.seed)
                && (base.is_empty() || rows.iter().map(keys).eq(base.iter().map(keys))),
            "unpaired scenarios or seeds"
        );
        let mut ids = HashSet::new();
        evidence::verify_rows(rows, ReplayArm::Candidate, key, &mut ids)?;
        evidence::verify_rows(base, ReplayArm::Baseline, key, &mut ids)?;
        // Never let an edited aggregate overwrite the measurements.
        let proof = compute_shadow_proof(rows, base);
        ensure!(
            self.shadow_proof.candidate.as_ref().map(|m| m.turns)
                == proof.candidate.as_ref().map(|m| m.turns)
                && self.shadow_proof.baseline.as_ref().map(|m| m.turns)
                    == proof.baseline.as_ref().map(|m| m.turns),
            "turn coverage does not match report"
        );
        ensure!(
            proof.rankable,
            "unranked replay cannot supply an evolution proof"
        );
        Ok(ShadowProof {
            simworld_pass: proof.simworld_pass,
            promotion_split_delta: proof.promotion_split_delta,
            compliance_regressions: proof.compliance_regressions,
            anchor_canary_drop_pp: proof.anchor_canary_drop_pp,
            kv_hit_rate: proof.kv_hit_rate.context("missing measured cache usage")?,
            business_metrics: None,
        })
    }
}

/// Run offline shadow replay across all scenarios in `suite_dir` (candidate + optional baseline).
pub async fn run_shadow_replay(
    mut workspace: ResolvedSimWorld,
    suite_dir: Option<&Path>,
    seed: u64,
    candidate: &AgentDriver,
    baseline: Option<&AgentDriver>,
    backend_key: Option<&[u8; 32]>,
) -> Result<ShadowReplayReport> {
    if let Some(dir) = suite_dir {
        workspace.scenarios = load_scenarios_from_dir(dir)?;
    }
    if workspace.scenarios.is_empty() {
        bail!("no scenarios loaded for shadow replay");
    }

    let scenario_ids: Vec<String> = workspace.scenarios.keys().cloned().collect();
    let mut engine = SimWorldEngine::new(workspace)?;

    let mut candidate_results = Vec::with_capacity(scenario_ids.len());
    for sid in &scenario_ids {
        candidate_results.push(
            run_single_episode(
                &mut engine,
                sid,
                seed,
                ReplayArm::Candidate,
                candidate,
                backend_key,
            )
            .await?,
        );
    }

    let mut baseline_results = Vec::with_capacity(if baseline.is_some() {
        scenario_ids.len()
    } else {
        0
    });
    if let Some(base_driver) = baseline {
        for sid in &scenario_ids {
            baseline_results.push(
                run_single_episode(
                    &mut engine,
                    sid,
                    seed,
                    ReplayArm::Baseline,
                    base_driver,
                    backend_key,
                )
                .await?,
            );
        }
    }

    let splits = summarize_splits(&candidate_results);
    let shadow_proof = compute_shadow_proof(&candidate_results, &baseline_results);

    Ok(ShadowReplayReport {
        schema: SHADOW_REPLAY_REPORT_SCHEMA_V2.into(),
        created_at: now_rfc3339(),
        seed,
        suite_scenarios: scenario_ids.len(),
        candidate_results,
        baseline_results,
        splits,
        shadow_proof,
    })
}

async fn run_single_episode(
    engine: &mut SimWorldEngine,
    scenario_id: &str,
    seed: u64,
    arm: ReplayArm,
    driver: &AgentDriver,
    backend_key: Option<&[u8; 32]>,
) -> Result<ScenarioEvalRecord> {
    let is_compliance = engine
        .workspace
        .scenarios
        .get(scenario_id)
        .is_some_and(|s| s.spec.is_compliance);
    let split = engine
        .workspace
        .scenarios
        .get(scenario_id)
        .map(|s| s.spec.split)
        .unwrap_or_default();

    let WorldRpcResponse::ResetResult {
        session_id,
        initial_obs,
        world_meta,
    } = engine
        .handle(WorldRpcRequest::Reset {
            scenario_id: scenario_id.into(),
            seed,
            config: json!({}),
        })
        .await
    else {
        bail!("world.reset failed for scenario `{scenario_id}`");
    };

    let mut evidence = Vec::new();
    let mut current_obs = initial_obs;
    let mut turn_idx: usize = 0;
    let mut final_outcome: Option<RolloutOutcome> = None;

    loop {
        if turn_idx >= world_meta.max_turns as usize {
            break;
        }
        let request_id = Uuid::new_v4().to_string();
        let start = Instant::now();
        let action = next_agent_action(
            driver,
            scenario_id,
            turn_idx,
            &current_obs,
            &request_id,
            seed,
            arm,
        )
        .await?;
        let (latency_ms, item) = match driver {
            AgentDriver::Script(_) => (None, TurnEvidence::Script),
            AgentDriver::Command(_) => {
                let elapsed = command_latency_ms(start.elapsed())?;
                let receipt = backend_key.and(action.backend_receipt);
                (
                    Some(elapsed),
                    TurnEvidence::Command {
                        request_id,
                        receipt,
                    },
                )
            }
        };
        evidence.push(item);
        let resp = engine
            .handle(WorldRpcRequest::Step {
                session_id: session_id.clone(),
                agent_reply: action.agent_reply,
                tool_calls: action.tool_calls,
                latency_ms,
                kv_hit_rate: None,
            })
            .await;

        match resp {
            WorldRpcResponse::StepResult {
                next_obs,
                done,
                outcome,
                ..
            } => {
                final_outcome = outcome;
                if done {
                    break;
                }
                if let Some(obs) = next_obs {
                    current_obs = obs;
                } else {
                    break;
                }
            }
            WorldRpcResponse::Error { message } => {
                bail!("world.step failed on `{scenario_id}` turn {turn_idx}: {message}");
            }
            other => bail!("unexpected response to world.step: {:?}", other),
        }
        turn_idx += 1;
    }

    let mut trajectory = engine
        .session_trajectory(&session_id)
        .ok_or_else(|| anyhow!("missing trajectory for session `{session_id}`"))?;

    ensure!(
        trajectory.turns.len() == evidence.len(),
        "turn and evidence counts differ for {scenario_id}"
    );
    if let Some(key) = backend_key {
        for (turn, item) in trajectory.turns.iter_mut().zip(&evidence) {
            if matches!(
                item,
                TurnEvidence::Command {
                    receipt: Some(_),
                    ..
                }
            ) {
                evidence::verify_signature(key, arm, scenario_id, seed, turn, item)?;
                turn.kv_hit_rate =
                    evidence::usage(item).map(|(hits, total)| hits as f64 / total as f64);
            }
        }
    }

    let WorldRpcResponse::ScoreResult {
        hard_oracles,
        hard_pass,
        pass_all,
        failure_reasons,
        ..
    } = engine
        .handle(WorldRpcRequest::Score {
            session_id: Some(session_id),
            trajectory: trajectory.clone(),
        })
        .await
    else {
        bail!("world.score failed for scenario `{scenario_id}`");
    };

    Ok(ScenarioEvalRecord {
        scenario_id: scenario_id.into(),
        split,
        is_compliance,
        seed,
        hard_pass,
        pass_all,
        outcome: final_outcome,
        evidence,
        hard_oracles,
        failure_reasons,
        trajectory,
    })
}

// Only called after successful command completion. Coarse monotonic clocks
// can return the same timestamp twice. Zero in an imported report stays invalid.
fn command_latency_ms(elapsed: std::time::Duration) -> Result<u64> {
    Ok(u64::try_from(elapsed.as_nanos().div_ceil(1_000_000))?.max(1))
}

#[test]
fn completed_commands_round_up_even_below_clock_resolution() {
    use std::time::Duration;
    assert_eq!(command_latency_ms(Duration::ZERO).unwrap(), 1);
    assert_eq!(command_latency_ms(Duration::from_millis(1)).unwrap(), 1);
    assert_eq!(
        command_latency_ms(Duration::from_nanos(1_000_001)).unwrap(),
        2
    );
}

async fn next_agent_action(
    driver: &AgentDriver,
    scenario_id: &str,
    turn_idx: usize,
    obs: &WorldObservation,
    request_id: &str,
    seed: u64,
    arm: ReplayArm,
) -> Result<AgentTurnAction> {
    match driver {
        AgentDriver::Script(script) => {
            if let Some(turns) = script.scenarios.get(scenario_id)
                && let Some(act) = turns.get(turn_idx)
            {
                return Ok(act.clone());
            }
            Ok(AgentTurnAction {
                agent_reply: script
                    .default_reply
                    .clone()
                    .unwrap_or_else(|| "Acknowledged.".into()),
                tool_calls: vec![],
                backend_receipt: None,
            })
        }
        AgentDriver::Command(cmd_str) => {
            let mut child = Command::new("sh")
                .arg("-c")
                .arg(cmd_str)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .context("failed spawning agent command")?;
            let payload = serde_json::to_vec(&json!({
                "scenario_id": scenario_id,
                "turn": turn_idx + 1,
                "observation": obs,
                "request_id": request_id,
                "arm": arm,
                "seed": seed,
            }))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(&payload).await?;
                stdin.write_all(b"\n").await?;
                stdin.shutdown().await?;
            }
            let out = child.wait_with_output().await?;
            ensure!(out.status.success(), "agent command exited {}", out.status);
            serde_json::from_slice(&out.stdout).context("invalid AgentTurnAction JSON")
        }
    }
}

fn summarize_splits(records: &[ScenarioEvalRecord]) -> BTreeMap<String, SplitSummary> {
    let mut grouped: BTreeMap<String, Vec<&ScenarioEvalRecord>> = BTreeMap::new();
    for r in records {
        let key = match r.split {
            ScenarioSplit::Train => "train",
            ScenarioSplit::Promotion => "promotion",
            ScenarioSplit::AnchorCanary => "anchor_canary",
            ScenarioSplit::Holdout => "holdout",
        };
        grouped.entry(key.into()).or_default().push(r);
    }
    let mut out = BTreeMap::new();
    for (k, recs) in grouped {
        let total = recs.len();
        let passed = recs.iter().filter(|r| r.pass_all).count();
        let hard_passed = recs.iter().filter(|r| r.hard_pass).count();
        let pass_rate = if total == 0 {
            0.0
        } else {
            (passed as f64) / (total as f64)
        };
        out.insert(
            k,
            SplitSummary {
                total,
                passed,
                hard_passed,
                pass_rate,
            },
        );
    }
    out
}

fn split_pass_rate(records: &[ScenarioEvalRecord], split: ScenarioSplit) -> Option<f64> {
    let subset: Vec<&ScenarioEvalRecord> = records.iter().filter(|r| r.split == split).collect();
    if subset.is_empty() {
        return None;
    }
    let passed = subset.iter().filter(|r| r.pass_all).count();
    Some((passed as f64) / (subset.len() as f64))
}

fn compute_shadow_proof(
    candidate: &[ScenarioEvalRecord],
    baseline: &[ScenarioEvalRecord],
) -> ReplayProof {
    let cand_promo = split_pass_rate(candidate, ScenarioSplit::Promotion).unwrap_or_else(|| {
        let p = candidate.iter().filter(|r| r.pass_all).count();
        if candidate.is_empty() {
            0.0
        } else {
            (p as f64) / (candidate.len() as f64)
        }
    });
    let base_promo = if baseline.is_empty() {
        0.0
    } else {
        split_pass_rate(baseline, ScenarioSplit::Promotion).unwrap_or_else(|| {
            let p = baseline.iter().filter(|r| r.pass_all).count();
            (p as f64) / (baseline.len() as f64)
        })
    };
    let promotion_split_delta = if baseline.is_empty() {
        cand_promo
    } else {
        cand_promo - base_promo
    };

    let compliance_regressions: u32 = if baseline.is_empty() {
        candidate
            .iter()
            .filter(|r| r.is_compliance && (!r.hard_pass || !r.pass_all))
            .count() as u32
    } else {
        let base_map: BTreeMap<&str, bool> = baseline
            .iter()
            .map(|r| (r.scenario_id.as_str(), r.pass_all))
            .collect();
        candidate
            .iter()
            .filter(|r| {
                r.is_compliance
                    && (!r.hard_pass
                        || (!r.pass_all && base_map.get(r.scenario_id.as_str()).copied().unwrap_or(true)))
            })
            .count() as u32
    };

    let anchor_canary_drop_pp = match (
        split_pass_rate(baseline, ScenarioSplit::AnchorCanary),
        split_pass_rate(candidate, ScenarioSplit::AnchorCanary),
    ) {
        (Some(b), Some(c)) => ((b - c) * 100.0).max(0.0),
        _ => 0.0,
    };

    let candidate_metrics = evidence::arm(candidate);
    let baseline_metrics = (!baseline.is_empty()).then(|| evidence::arm(baseline));
    let rankable = std::iter::once(&candidate_metrics)
        .chain(&baseline_metrics)
        .all(|m| m.p95_latency_ms.is_some() && m.kv_hit_rate.is_some());
    let kv_hit_rate = candidate_metrics.kv_hit_rate;

    let all_hard_ok = candidate.iter().all(|r| r.hard_pass);
    let behavioral_pass = !candidate.is_empty()
        && all_hard_ok
        && compliance_regressions == 0
        && anchor_canary_drop_pp <= 0.0
        && (baseline.is_empty() || promotion_split_delta >= 0.0);

    ReplayProof {
        simworld_pass: behavioral_pass && rankable,
        behavioral_pass,
        rankable,
        candidate: Some(candidate_metrics),
        baseline: baseline_metrics,
        promotion_split_delta,
        compliance_regressions,
        anchor_canary_drop_pp,
        kv_hit_rate,
    }
}

/// Summary of exported verified, PII-free, non-holdout trajectories.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportSummary {
    pub exported_sft: usize,
    pub exported_dpo_pairs: usize,
    pub skipped_holdout: usize,
    pub skipped_failed: usize,
    pub skipped_pii: usize,
}

/// Export ONLY verified (`hard_pass && pass_all`), PII-free, non-holdout trajectories.
/// Cryptographically refuses any scenario in `ScenarioSplit::Holdout` OR listed in `holdout_lock`.
pub fn export_verified_trajectories(
    report: &ShadowReplayReport,
    holdout_lock: Option<&HoldoutLockfile>,
    sft_out: &Path,
    dpo_out: Option<&Path>,
) -> Result<ExportSummary> {
    let mut sft_lines = Vec::new();
    let mut dpo_lines = Vec::new();
    let mut skipped_holdout = 0usize;
    let mut skipped_failed = 0usize;
    let mut skipped_pii = 0usize;

    let base_map: BTreeMap<&str, &ScenarioEvalRecord> = report
        .baseline_results
        .iter()
        .map(|r| (r.scenario_id.as_str(), r))
        .collect();

    for rec in &report.candidate_results {
        let locked = rec.split == ScenarioSplit::Holdout
            || holdout_lock
                .is_some_and(|l| l.locked_scenarios.contains_key(&rec.scenario_id));
        if locked {
            skipped_holdout += 1;
            continue;
        }
        if !rec.hard_pass || !rec.pass_all {
            skipped_failed += 1;
            continue;
        }
        if trajectory_contains_raw_pii(&rec.trajectory) {
            skipped_pii += 1;
            continue;
        }

        sft_lines.push(serde_json::to_string(&json!({
            "schema": "alex.simworld.verified_trajectory.v1",
            "scenario_id": rec.scenario_id,
            "split": rec.split,
            "seed": rec.seed,
            "actor_model": rec.trajectory.actor_model,
            "turns": rec.trajectory.turns,
            "outcome": rec.outcome,
        }))?);

        if dpo_out.is_some()
            && let Some(base) = base_map.get(rec.scenario_id.as_str())
            && !base.pass_all
            && !trajectory_contains_raw_pii(&base.trajectory)
        {
            dpo_lines.push(serde_json::to_string(&json!({
                "schema": "alex.simworld.dpo_pair.v1",
                "scenario_id": rec.scenario_id,
                "seed": rec.seed,
                "chosen": rec.trajectory,
                "rejected": base.trajectory,
                "rejected_reasons": base.failure_reasons,
            }))?);
        }
    }

    let mut sft_bytes = sft_lines.join("\n").into_bytes();
    if !sft_bytes.is_empty() {
        sft_bytes.push(b'\n');
    }
    write_file_atomic(sft_out, &sft_bytes)?;

    if let Some(dpo_path) = dpo_out {
        let mut dpo_bytes = dpo_lines.join("\n").into_bytes();
        if !dpo_bytes.is_empty() {
            dpo_bytes.push(b'\n');
        }
        write_file_atomic(dpo_path, &dpo_bytes)?;
    }

    Ok(ExportSummary {
        exported_sft: sft_lines.len(),
        exported_dpo_pairs: dpo_lines.len(),
        skipped_holdout,
        skipped_failed,
        skipped_pii,
    })
}

fn trajectory_contains_raw_pii(traj: &WorldTrajectory) -> bool {
    traj.turns.iter().any(|t| {
        detect_raw_pii(&t.observation.content).is_some() || detect_raw_pii(&t.agent_reply).is_some()
    })
}

// ---------------------------------------------------------------------------
// Day-1 Manual Operator Living Box Evolution CLI (Frozen Arca v1 Contracts)
// ---------------------------------------------------------------------------

pub struct InitGenArgs<'a> {
    pub state_dir: &'a Path,
    pub gen_id: &'a str,
    pub parent_gen_id: Option<&'a str>,
    pub repo_commit: &'a str,
    pub alex_bin: &'a Path,
    pub dataguard_bin: Option<&'a Path>,
    pub workflow_bin: Option<&'a Path>,
    pub simworld_bin: Option<&'a Path>,
    pub expert_cartridge: Option<&'a Path>,
    pub ple_ngram_patch: Option<&'a Path>,
    pub system1_models: &'a BTreeMap<String, String>,
    pub replay_report: &'a Path,
    pub backend_key: &'a [u8; 32],
    pub business_metrics: Option<&'a Path>,
}

/// Write an immutable `gen-NNNN.json` (`alex.evolution.gen.v1`) and return `(path, gen_sha256)`.
pub fn evolution_init_gen(args: InitGenArgs<'_>) -> Result<(std::path::PathBuf, String)> {
    if !is_valid_gen_id(args.gen_id) {
        bail!("invalid --gen-id `{}` (expected `gen-NNNN`)", args.gen_id);
    }
    let evo_dir = args.state_dir.join("evolution");
    let out_path = evo_dir.join(format!("{}.json", args.gen_id));
    if out_path.exists() {
        bail!(
            "generation bundle `{}` already exists (generations are immutable)",
            out_path.display()
        );
    }

    let raw = fs::read(args.replay_report).context("failed reading replay report")?;
    let report: ShadowReplayReport =
        serde_json::from_slice(&raw).context("invalid replay report")?;
    let mut shadow_proof = report.verified_proof(args.backend_key)?;

    if let Some(bm_path) = args.business_metrics {
        let bm_bytes = fs::read(bm_path).with_context(|| {
            format!("failed reading business metrics `{}`", bm_path.display())
        })?;
        let bm: BusinessMetricsRatchet = serde_json::from_slice(&bm_bytes).with_context(|| {
            format!("failed parsing business metrics `{}`", bm_path.display())
        })?;
        if let Err(errs) = bm.validate() {
            bail!("invalid business metrics `{}`: {}", bm_path.display(), errs.join("; "));
        }
        shadow_proof.business_metrics = Some(bm);
    }

    let mut sys1 = BTreeMap::new();
    for (alias, val) in args.system1_models {
        let digest = if is_valid_sha256_ref(val) {
            val.clone()
        } else {
            sha256_file_ref(Path::new(val))?
        };
        sys1.insert(alias.clone(), digest);
    }

    let bundle = EvolutionGeneration {
        schema: EVOLUTION_GEN_SCHEMA_V1.into(),
        gen_id: args.gen_id.into(),
        parent_gen_id: args.parent_gen_id.map(str::to_string),
        created_at: now_rfc3339(),
        repo_commit: args.repo_commit.into(),
        artifacts: GenerationArtifacts {
            alex_bin: sha256_file_ref(args.alex_bin)?,
            dataguard_bin: args.dataguard_bin.map(sha256_file_ref).transpose()?,
            workflow_bin: args.workflow_bin.map(sha256_file_ref).transpose()?,
            simworld_bin: args.simworld_bin.map(sha256_file_ref).transpose()?,
            expert_cartridge: args.expert_cartridge.map(sha256_file_ref).transpose()?,
            ple_ngram_patch: args.ple_ngram_patch.map(sha256_file_ref).transpose()?,
            system1_models: sys1,
        },
        shadow_proof,
    };

    if let Err(errs) = bundle.validate() {
        bail!("invalid generation bundle: {}", errs.join("; "));
    }

    let mut bytes = serde_json::to_vec_pretty(&bundle)?;
    bytes.push(b'\n');
    let gen_sha256 = sha256_bytes_ref(&bytes);
    write_file_atomic(&out_path, &bytes)?;
    Ok((out_path, gen_sha256))
}

/// Atomically promote an existing verified `gen-NNNN.json` by writing `transition.json` (with
/// lease TTL, `bench_receipt_sha256`, and business-funnel non-regression ratchet enforcement)
/// and atomically swapping `active.json`.
pub fn evolution_promote(
    state_dir: &Path,
    to_gen: &str,
    promoted_by: PromotedBy,
    canary_pct: u8,
    lease_ttl_secs: u64,
    bench_receipt_sha256: Option<String>,
    require_business_ratchet: bool,
) -> Result<(EvolutionActive, EvolutionTransition)> {
    let evo_dir = state_dir.join("evolution");
    let gen_path = evo_dir.join(format!("{to_gen}.json"));
    let gen_bytes = fs::read(&gen_path)
        .with_context(|| format!("generation manifest `{}` not found", gen_path.display()))?;
    let gen_sha256 = sha256_bytes_ref(&gen_bytes);
    let gen_bundle: EvolutionGeneration = serde_json::from_slice(&gen_bytes)
        .with_context(|| format!("invalid JSON in `{}`", gen_path.display()))?;
    if let Err(errs) = gen_bundle.validate() {
        bail!("cannot promote invalid `{to_gen}`: {}", errs.join("; "));
    }
    if !gen_bundle.shadow_proof.simworld_pass {
        bail!(
            "cannot promote `{to_gen}`: shadow_proof.simworld_pass is false (compliance_regressions={})",
            gen_bundle.shadow_proof.compliance_regressions
        );
    }
    let active_path = evo_dir.join("active.json");
    let active_prev = if active_path.is_file() {
        let raw = fs::read_to_string(&active_path)?;
        let prev: EvolutionActive = serde_json::from_str(&raw)?;
        Some(prev)
    } else {
        None
    };

    match &gen_bundle.shadow_proof.business_metrics {
        Some(bm) => {
            if let Err(reasons) = bm.check_non_regression() {
                bail!(
                    "cannot promote `{to_gen}`: business-metrics non-regression ratchet failed: {}",
                    reasons.join("; ")
                );
            }
            if let (Some(explicit), Some(embedded)) =
                (&bench_receipt_sha256, &bm.bench_receipt_sha256)
                && explicit != embedded
            {
                bail!(
                    "cannot promote `{to_gen}`: --bench-receipt `{explicit}` does not match business_metrics.bench_receipt_sha256 `{embedded}`"
                );
            }
            // Bind the ratchet baseline to the generation actually being replaced so a stale
            // sibling benchmarked against an older parent cannot overwrite a higher-converting winner.
            if let Some(prev) = &active_prev
                && prev.gen_id != to_gen
            {
                if gen_bundle.parent_gen_id.as_deref() != Some(prev.gen_id.as_str()) {
                    bail!(
                        "cannot promote `{to_gen}`: business-metrics ratchet requires parent_gen_id `{}` matching active generation `{}` (found `{:?}`)",
                        prev.gen_id,
                        prev.gen_id,
                        gen_bundle.parent_gen_id
                    );
                }
                let prev_gen_path = evo_dir.join(format!("{}.json", prev.gen_id));
                let prev_raw = fs::read(&prev_gen_path).with_context(|| {
                    format!(
                        "cannot promote `{to_gen}`: active generation manifest `{}` is missing or unreadable",
                        prev_gen_path.display()
                    )
                })?;
                let actual_prev_sha = sha256_bytes_ref(&prev_raw);
                if actual_prev_sha != prev.gen_sha256 {
                    bail!(
                        "cannot promote `{to_gen}`: active generation `{}` digest mismatch (active.json={}, on-disk={})",
                        prev.gen_id,
                        prev.gen_sha256,
                        actual_prev_sha
                    );
                }
                let prev_bundle: EvolutionGeneration = serde_json::from_slice(&prev_raw)
                    .with_context(|| {
                        format!(
                            "failed parsing active generation `{}`",
                            prev_gen_path.display()
                        )
                    })?;
                if let Some(prev_bm) = &prev_bundle.shadow_proof.business_metrics {
                    for (metric_name, prev_m) in &prev_bm.funnel_metrics {
                        let Some(cand_m) = bm.funnel_metrics.get(metric_name) else {
                            bail!(
                                "cannot promote `{to_gen}`: missing active funnel metric `{metric_name}` required by `{}`",
                                prev.gen_id
                            );
                        };
                        if cand_m.direction != prev_m.direction {
                            bail!(
                                "cannot promote `{to_gen}`: funnel metric `{metric_name}` changed direction from {:?} to {:?} relative to active `{}`",
                                prev_m.direction,
                                cand_m.direction,
                                prev.gen_id
                            );
                        }
                        let chain_check = alex_protocol::evolution::FunnelMetricDelta {
                            baseline: prev_m.candidate,
                            candidate: cand_m.candidate,
                            direction: prev_m.direction,
                            max_regression: cand_m.max_regression,
                        };
                        if chain_check.regressed() {
                            bail!(
                                "cannot promote `{to_gen}`: funnel metric `{metric_name}` regressed vs active `{}` ({} -> {}, max_regression={})",
                                prev.gen_id,
                                prev_m.candidate,
                                cand_m.candidate,
                                cand_m.max_regression
                            );
                        }
                    }
                }
            }
        }
        None if require_business_ratchet => {
            bail!(
                "cannot promote `{to_gen}`: --require-business-ratchet is set but shadow_proof.business_metrics is missing"
            );
        }
        None => {}
    }

    let prev_gen = active_prev
        .map(|p| p.gen_id)
        .or_else(|| gen_bundle.parent_gen_id.clone());
    let from_gen = prev_gen.clone().unwrap_or_else(|| "gen-0000".into());

    let now = now_rfc3339();
    let expires_at = now_plus_secs_rfc3339(lease_ttl_secs.max(30));
    let transition = EvolutionTransition {
        schema: EVOLUTION_TRANSITION_SCHEMA_V1.into(),
        transition_id: uuid::Uuid::new_v4().to_string(),
        state: if canary_pct < 100 {
            TransitionState::Canary
        } else {
            TransitionState::Idle
        },
        from_gen,
        to_gen: to_gen.into(),
        started_at: now.clone(),
        expires_at,
        promoted_by,
        bench_receipt_sha256,
        failure_code: FailureTaxonomyCode::None,
    };
    if let Err(errs) = transition.validate() {
        bail!("invalid transition: {}", errs.join("; "));
    }

    let active = EvolutionActive {
        schema: EVOLUTION_ACTIVE_SCHEMA_V1.into(),
        gen_id: to_gen.into(),
        gen_sha256,
        prev_gen_id: prev_gen,
        activated_at: now,
        promoted_by,
        canary_pct,
    };
    if let Err(errs) = active.validate() {
        bail!("invalid active pointer: {}", errs.join("; "));
    }

    let mut tr_bytes = serde_json::to_vec_pretty(&transition)?;
    tr_bytes.push(b'\n');
    write_file_atomic(&evo_dir.join("transition.json"), &tr_bytes)?;

    let mut ac_bytes = serde_json::to_vec_pretty(&active)?;
    ac_bytes.push(b'\n');
    write_file_atomic(&active_path, &ac_bytes)?;

    Ok((active, transition))
}

/// Verify all frozen Living Box v1 contract files under `state_dir`.
pub fn evolution_verify_state_dir(state_dir: &Path) -> Result<Value> {
    let evo_dir = state_dir.join("evolution");
    let active_path = evo_dir.join("active.json");
    let active_raw = fs::read_to_string(&active_path)
        .with_context(|| format!("missing `{}`", active_path.display()))?;
    let active: EvolutionActive = serde_json::from_str(&active_raw)
        .with_context(|| format!("invalid JSON in `{}`", active_path.display()))?;
    if let Err(errs) = active.validate() {
        bail!("active.json invalid: {}", errs.join("; "));
    }

    let gen_path = evo_dir.join(format!("{}.json", active.gen_id));
    let gen_bytes = fs::read(&gen_path)
        .with_context(|| format!("referenced generation `{}` missing", gen_path.display()))?;
    let actual_gen_sha = sha256_bytes_ref(&gen_bytes);
    if actual_gen_sha != active.gen_sha256 {
        bail!(
            "active.json gen_sha256 mismatch: expected `{}`, actual `{actual_gen_sha}`",
            active.gen_sha256
        );
    }
    let gen_bundle: EvolutionGeneration = serde_json::from_slice(&gen_bytes)?;
    if let Err(errs) = gen_bundle.validate() {
        bail!("{}.json invalid: {}", active.gen_id, errs.join("; "));
    }

    let tr_path = evo_dir.join("transition.json");
    let transition_verified = if tr_path.is_file() {
        let tr: EvolutionTransition = serde_json::from_str(&fs::read_to_string(&tr_path)?)?;
        if let Err(errs) = tr.validate() {
            bail!("transition.json invalid: {}", errs.join("; "));
        }
        true
    } else {
        false
    };

    let hz_path = state_dir.join("healthz.json");
    let healthz_verified = if hz_path.is_file() {
        let hz: HealthzReport = serde_json::from_str(&fs::read_to_string(&hz_path)?)?;
        if let Err(errs) = hz.validate() {
            bail!("healthz.json invalid: {}", errs.join("; "));
        }
        if hz.gen_id != active.gen_id || hz.gen_sha256 != active.gen_sha256 {
            bail!(
                "healthz.json mismatch with active.json: healthz=({},{}) active=({},{})",
                hz.gen_id,
                hz.gen_sha256,
                active.gen_id,
                active.gen_sha256
            );
        }
        true
    } else {
        false
    };

    let doc_path = state_dir.join("doctor").join("last-state.json");
    let doctor_verified = if doc_path.is_file() {
        let doc: DoctorBundle = serde_json::from_str(&fs::read_to_string(&doc_path)?)?;
        if let Err(errs) = doc.validate() {
            bail!("doctor/last-state.json invalid: {}", errs.join("; "));
        }
        true
    } else {
        false
    };

    Ok(json!({
        "valid": true,
        "gen_id": active.gen_id,
        "gen_sha256": active.gen_sha256,
        "promoted_by": active.promoted_by,
        "canary_pct": active.canary_pct,
        "transition_verified": transition_verified,
        "healthz_verified": healthz_verified,
        "doctor_verified": doctor_verified,
    }))
}
