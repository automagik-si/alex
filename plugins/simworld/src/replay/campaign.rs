//! Bounded paired tournament. Only committed turns survive a restart. No live tools.
mod plan;
mod score;
mod session;

use super::*;
use crate::engine::Snapshot;
use crate::population::PopulationStore;
use alex_protocol::simworld::campaign::{ResolvedThesis, ThesisSpec};
use plan::{Pair, Plan};
use score::Episode;
use session::{Action, Alex};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

struct Run {
    plan: Plan,
    prompts: Vec<String>,
    ws: ResolvedSimWorld,
    pop: Arc<PopulationStore>,
    exe: PathBuf,
    root: PathBuf,
    digest: String,
    progress: std::sync::Mutex<fs::File>,
    sealed: std::collections::BTreeSet<String>,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    action: Action,
    elapsed_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct Cursor {
    digest: String,
    pair_id: String,
    thesis_id: String,
    episode_id: String,
    snapshot: Snapshot,
    request_id: String,
    pending: Option<Pending>,
}

fn new_id() -> String {
    Uuid::new_v4().to_string()
}

fn persist(path: &Path, cursor: &Cursor) -> Result<()> {
    write_file_atomic(path, &serde_json::to_vec(cursor)?)
}

impl Run {
    async fn episode(&self, pair: &Pair, index: usize) -> Result<Episode> {
        let thesis = &self.plan.theses[index];
        let case = &pair.case;
        let dir = self
            .root
            .join(pair.id.trim_start_matches("sha256:"))
            .join(index.to_string());
        let path = dir.join("state.json");
        let mut loaded = self.ws.scenarios[&case.scenario_id].clone();
        let persona = &mut loaded.spec.persona;
        persona.system_prompt.push_str(&format!(
            "\nUse this character card. Improvise without changing the facts.\n{}",
            pair.card
        ));
        let mut ws = ResolvedSimWorld {
            project_root: self.ws.project_root.clone(),
            config: self.ws.config.clone(),
            holdout_lock: self.ws.holdout_lock.clone(),
            scenarios: BTreeMap::from([(case.scenario_id.clone(), loaded)]),
        };
        if ws.config.simulated_apis.trace_log_path.is_some() {
            ws.config.simulated_apis.trace_log_path =
                Some(dir.join("api.jsonl").display().to_string());
        }
        let mut engine =
            SimWorldEngine::with_population(ws, Some(self.pop.clone()), Some(&self.sealed))?;
        let WorldRpcResponse::ResetResult {
            session_id,
            world_meta,
            ..
        } = engine
            .handle(WorldRpcRequest::Reset {
                scenario_id: case.scenario_id.clone(),
                seed: case.seed,
                config: json!({"citizen_id":case.citizen_id}),
            })
            .await
        else {
            bail!("campaign reset failed")
        };
        ensure!(
            world_meta.extra.get("citizen_id") == Some(&json!(case.citizen_id)),
            "wrong citizen at reset"
        );
        let mut cursor = if path.try_exists()? {
            let c: Cursor = serde_json::from_slice(&fs::read(&path)?)?;
            ensure!(
                c.digest == self.digest
                    && c.pair_id == pair.id
                    && c.thesis_id == thesis.thesis_id
                    && !(c.snapshot.world.done && c.pending.is_some()),
                "checkpoint identity mismatch"
            );
            engine.resume(&session_id, &c.snapshot)?;
            c
        } else {
            let c = Cursor {
                digest: self.digest.clone(),
                pair_id: pair.id.clone(),
                thesis_id: thesis.thesis_id.clone(),
                episode_id: new_id(),
                snapshot: engine.capture(&session_id)?,
                request_id: new_id(),
                pending: None,
            };
            persist(&path, &c)?;
            c
        };
        let mut alex = None;
        while !cursor.snapshot.world.done {
            if cursor.pending.is_none() {
                let start = Instant::now();
                let fresh = alex.is_none();
                if fresh {
                    alex = Some(
                        timeout(
                            Duration::from_secs(30),
                            Alex::start(self, index, &dir.join(new_id())),
                        )
                        .await??,
                    );
                }
                let action = timeout(
                    Duration::from_secs(120),
                    alex.as_mut().context("missing Alex thread")?.respond(
                        &cursor.snapshot.world,
                        fresh,
                        &cursor.request_id,
                    ),
                )
                .await??;
                let elapsed_ms = command_latency_ms(start.elapsed())?;
                cursor.pending = Some(Pending { action, elapsed_ms });
                persist(&path, &cursor)?;
            }
            let Pending { action, elapsed_ms } =
                cursor.pending.take().context("missing staged turn")?;
            let mut call_ids = HashSet::new();
            ensure!(
                action
                    .tool_calls
                    .iter()
                    .all(|call| self.plan.tools.contains_key(&call.name)
                        && !call.id.trim().is_empty()
                        && call_ids.insert(&call.id)
                        && call.arguments.is_object()),
                "undeclared simulated tool or malformed call"
            );
            let result = engine
                .handle(WorldRpcRequest::Step {
                    session_id: session_id.clone(),
                    agent_reply: action.agent_reply,
                    tool_calls: action.tool_calls,
                    latency_ms: Some(elapsed_ms),
                    kv_hit_rate: None,
                })
                .await;
            ensure!(
                matches!(result, WorldRpcResponse::StepResult { .. }),
                "world step failed, staged turn preserved"
            );
            cursor.snapshot = engine.capture(&session_id)?;
            cursor.request_id = new_id();
            persist(&path, &cursor)?;
        }
        if let Some(client) = alex {
            client.close().await?;
        }
        let trajectory = engine
            .session_trajectory(&session_id)
            .context("missing episode")?;
        let p95_latency_ms = crate::oracles::compute_p95_latency_ms(trajectory.turns.iter());
        ensure!(p95_latency_ms.is_some(), "incomplete runner timing");
        let WorldRpcResponse::ScoreResult {
            hard_oracles,
            rubric_scores,
            ..
        } = engine
            .handle(WorldRpcRequest::Score {
                session_id: Some(session_id),
                trajectory,
            })
            .await
        else {
            bail!("score failed")
        };
        ensure!(
            hard_oracles.len() == case.compliance_oracles.len() + case.objective_oracles.len(),
            "incomplete oracle coverage"
        );
        write_file_atomic(
            &dir.join("signals.json"),
            &serde_json::to_vec(&hard_oracles)?,
        )?;
        let check = |ids: &[String]| -> Result<bool> {
            let mut passed = true;
            for id in ids {
                passed &= hard_oracles
                    .iter()
                    .find(|s| &s.oracle_id == id)
                    .context("missing oracle signal")?
                    .passed;
            }
            Ok(passed)
        };
        Ok(Episode {
            citizen_id: case.citizen_id.clone(),
            pair_id: pair.id.clone(),
            thesis_id: thesis.thesis_id.clone(),
            episode_id: cursor.episode_id,
            turns: cursor.snapshot.world.turns.len(),
            compliance_pass: check(&case.compliance_oracles)?,
            objective_pass: check(&case.objective_oracles)?
                && engine.workspace.scenarios[&case.scenario_id]
                    .spec
                    .min_rubric_score
                    .is_none_or(|min| {
                        rubric_scores
                            .get("outcome_score")
                            .is_some_and(|value| *value >= min)
                    }),
            p95_latency_ms,
        })
    }

    async fn execute(self: Arc<Self>, pairs: Vec<Pair>, jobs: usize) -> Result<Vec<Episode>> {
        let mut tasks = tokio::task::JoinSet::new();
        let mut rows = Vec::new();
        for (offset, pair) in pairs.into_iter().enumerate() {
            if tasks.len() == jobs {
                let task = tasks.join_next().await.context("missing worker")?;
                rows.extend(task??);
            }
            let run = self.clone();
            tasks.spawn(async move {
                let mut group = Vec::new();
                let n = run.plan.theses.len();
                for i in 0..n {
                    let index = (offset + i) % n;
                    let row = run
                        .episode(&pair, index)
                        .await
                        .with_context(|| format!("pair {} thesis index {index}", pair.id))?;
                    // One byte per completed episode. A resume creates a fresh revision
                    // and re-emits restored episodes. No prompts or trajectories in this feed.
                    std::io::Write::write_all(
                        &mut *run
                            .progress
                            .lock()
                            .map_err(|_| anyhow!("progress lock failed"))?,
                        &[if row.compliance_pass { b'.' } else { b'!' }],
                    )?;
                    group.push(row);
                }
                Ok::<_, anyhow::Error>(group)
            });
        }
        while let Some(res) = tasks.join_next().await {
            rows.extend(res??);
        }
        rows.sort_by(|a, b| (&a.pair_id, &a.thesis_id).cmp(&(&b.pair_id, &b.thesis_id)));
        Ok(rows)
    }
}

fn lock(root: &Path, digest: &str) -> Result<fs::File> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            root.metadata()?.permissions().mode() & 0o077 == 0,
            "state directory must be private (0700)"
        );
    }
    let file = fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("lock"))?;
    file.try_lock().context("campaign already running")?;
    let path = root.join("fingerprint");
    if path.try_exists()? {
        ensure!(
            fs::read_to_string(path)? == digest,
            "campaign changed, use a new state directory"
        );
    } else {
        write_file_atomic(&path, digest.as_bytes())?;
    }
    Ok(file)
}

pub(crate) async fn run(args: &[String]) -> Result<()> {
    let mut options = BTreeMap::new();
    let mut it = args.iter().map(String::as_str);
    while let Some(key) = it.next() {
        let value = match key {
            "--cards-only" => "",
            "--dir" | "--plan" | "--state-dir" | "--alex-serve" | "--baseline" | "--jobs" => {
                it.next().context("missing campaign option value")?
            }
            _ => bail!("unknown campaign option"),
        };
        ensure!(
            options.insert(key, value).is_none(),
            "duplicate option {key}"
        );
    }
    let get = |key: &str| {
        options
            .get(key)
            .copied()
            .with_context(|| format!("{key} required"))
    };
    let ws = crate::load_ws(Some(Path::new(get("--dir")?)))?;
    let pop = SimWorldEngine::load_population(&ws)?.context("campaign requires population")?;
    let mut plan: Plan = serde_json::from_slice(&fs::read(get("--plan")?)?)?;
    let cards = options.contains_key("--cards-only");
    let pairs = plan::prepare(&ws, &pop, &mut plan, cards)?;
    let (prompts, pins) = plan::instructions(&ws, &plan)?;
    if cards {
        let cards: Vec<_> = pairs
            .iter()
            .map(|p| json!({"pair_id":p.id,"card":p.card}))
            .collect();
        println!("{}", serde_json::to_string(&cards)?);
        return Ok(());
    }
    let jobs = options
        .get("--jobs")
        .copied()
        .unwrap_or("1")
        .parse::<usize>()?;
    ensure!((1..=16).contains(&jobs), "jobs must be 1..16");
    let exe = Path::new(get("--alex-serve")?).canonicalize()?;
    let baseline = options.get("--baseline").copied();
    ensure!(
        baseline.is_none_or(|b| plan.theses.iter().any(|t| t.thesis_id == b)),
        "unknown baseline"
    );
    let digest = plan::fingerprint(&ws, &plan, &pairs, &pins, baseline, &exe)?;
    let root = std::path::absolute(get("--state-dir")?)?;
    let _lock = lock(&root, &digest)?;
    let revision = new_id();
    let progress = fs::File::create_new(root.join(format!("{revision}.progress")))?;
    let run = Arc::new(Run {
        progress: std::sync::Mutex::new(progress),
        plan,
        prompts,
        sealed: ws.locked_holdout_ids(),
        ws,
        pop,
        exe,
        root,
        digest,
    });
    let report_path = run.root.join("report.json");
    let pending = json!({"schema":"alex.simworld.tournament.v1","status":"incomplete",
        "campaign_sha256":run.digest,"rankable":false,"expected_pairs":pairs.len(),
        "expected_theses":pins.len(),"revision":revision,"rows":[]});
    write_file_atomic(&report_path, &serde_json::to_vec(&pending)?)?;
    let cohort = pairs.iter().map(|p| p.id.clone()).collect();
    let rows = run.clone().execute(pairs, jobs).await?;
    let table = score::scorecard(&run.plan, &pins, &rows, &cohort, baseline)?;
    let report = json!({"schema":"alex.simworld.tournament.v1","campaign_sha256":run.digest,
        "population_sha256":run.pop.lock.population_sha256,"expected_pairs":cohort.len(),
        "expected_theses":pins.len(),"rankable":false,"status":"diagnostic","kv_hit_rate":null,"baseline_thesis_id":baseline,
        "retain_top":run.plan.retain_top,"replace_bottom":run.plan.replace_bottom,
        "resolved_theses":pins,"episodes":rows,"rows":table});
    write_file_atomic(&report_path, &serde_json::to_vec(&report)?)?;
    println!("{report}");
    Ok(())
}
