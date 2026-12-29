//! `alex-ontology`: Standalone `plugins/ontology` CLI binary (`0 B` Core bloat).

use alex_ontology::{
    CanarySuite, ContinuityLockContext, GuardRuleKind, GuardRuleSource, GuardRuleSpec,
    GuardRuleStatus, HoldoutGuard, IngestOptions, MinerConfig, OntologyError, OntologySchema,
    RawEventSpine, RoleScope, RunSpinesInput, StewardAction, StewardMode, StewardStore,
    check_continuity, compile_targets, discover_candidates, evaluate_shadow,
    ingest_scrubbed_jsonl_line, load_coach_actions_jsonl, load_episodes_guarded,
    parse_guard_rule_ptbr, reproject_runs, run_canaries, validate_guard_rules_policy,
    write_verbatim_zst,
};
use serde::Deserialize;
use serde_json::json;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let wants_json = args.iter().any(|a| a == "--json");
    match run_cli(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = err.exit_code();
            if wants_json {
                let payload = json!({
                    "ok": false,
                    "error_code": err.code_name(),
                    "exit_code": code,
                    "message": err.to_string(),
                });
                eprintln!("{payload}");
            } else {
                eprintln!(
                    "alex-ontology error [{}] (exit {code}): {err}",
                    err.code_name()
                );
            }
            ExitCode::from(code)
        }
    }
}

fn run_cli(args: &[String]) -> Result<(), OntologyError> {
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_help();
            Ok(())
        }
        Some("-V") | Some("--version") => {
            println!("alex-ontology {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--alex-manifest") => {
            let manifest = json!({
                "name": "ontology",
                "binary": "alex-ontology",
                "version": env!("CARGO_PKG_VERSION"),
                "description": "Deterministic agent ontology engine: Layer-0 blake3 verbatim spine, epistemic provenance guards, auto-ontology shadow miner, Steward trust dial, PT-BR Guardião rules, and continuity gates (0 B Core bloat)",
                "subcommands": ["ontology"],
                "schema_abi": "ontology.v1",
                "capabilities": [
                    "validate",
                    "ingest",
                    "project",
                    "discover",
                    "mine",
                    "evaluate-shadow",
                    "steward",
                    "guard",
                    "check",
                    "canary",
                    "reproject"
                ],
                "schemas": [
                    "alex.spine.v1",
                    "alex.ontology.inbox.v1",
                    "alex.ontology.state.v1",
                    "alex.ontology.guard_rules.v1",
                    "alex.ontology.continuity_receipt.v1",
                    "simworld.ui/v1"
                ]
            });
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(())
        }
        Some("validate") => cmd_validate(&args[1..]),
        Some("ingest") => cmd_ingest(&args[1..]),
        Some("project") => cmd_project(&args[1..]),
        Some("discover") | Some("mine") => cmd_discover(&args[1..]),
        Some("evaluate-shadow") => cmd_evaluate_shadow(&args[1..]),
        Some("steward") => cmd_steward(&args[1..]),
        Some("guard") => cmd_guard(&args[1..]),
        Some("check") => cmd_check(&args[1..]),
        Some("canary") => cmd_canary(&args[1..]),
        Some("reproject") => cmd_reproject(&args[1..]),
        Some(other) => Err(OntologyError::Validation(format!(
            "unknown subcommand `{other}` (run `alex-ontology --help`)"
        ))),
    }
}

fn print_help() {
    println!(
        "alex-ontology {} — Deterministic Agent Ontology Engine & Continuity CLI\n\n\
         USAGE:\n  \
           alex-ontology --alex-manifest\n  \
           alex-ontology validate --schema <PATH> [--json]\n  \
           alex-ontology ingest --input <SCRUBBED.jsonl> --out-dir <EPISODES_DIR> [--agent <ID>] [--split train|dev|prod_scrubbed] [--now-unix <U64>] [--json]\n  \
           alex-ontology project --schema <PATH> --episodes <DIR_OR_ZST> --out-dir <OUT_DIR> [--agent <ID>] [--now-unix <U64>] [--json]\n  \
           alex-ontology discover --schema <PATH> --episodes <DIR_OR_JSONL> [--coach-log <JSONL>] [--holdout-paths <CSV>] [--state-dir <DIR>] [--out-cards <JSON>] [--now-unix <U64>] [--json]\n  \
           alex-ontology evaluate-shadow --schema <PATH> [--candidate-schema <PATH>] --baseline <DIR_OR_ZST> --candidate <DIR_OR_ZST> [--holdout-paths <CSV>] [--now-unix <U64>] [--json]\n  \
           alex-ontology steward (list | endorse | discuss | dismiss | apply | set-mode) --state-dir <DIR> [--card-id <ID>] [--note <TEXT>] [--reason <TEXT>] [--schema <PATH>] [--spines <DIR>] [--holdout-paths <CSV>] [--mode track|propose|auto] [--json]\n  \
           alex-ontology guard (list | parse-ptbr | add | import-csv | set-status) --state-dir <DIR> [--text <PTBR>] [--kind preserve|ground_from_tool|redact|policy_checks] [--term <TEXT>] [--label <TEXT>] [--role-scope any|assistant_only|user_only] [--source auto_suggested|natural_language_pt_br|manual|csv_batch] [--input <CSV_PATH>] [--id <RULE_ID>] [--status active|proposed|dismissed] [--commit] [--json]\n  \
           alex-ontology check --base <V1.toml> --candidate <V2.toml> [--spines <DIR>] [--holdout-paths <CSV>] [--harness-gen <GEN>] [--weights-semver <VER>] [--holdout-sha256 <SHA>] [--receipt-out <JSON>] [--json]\n  \
           alex-ontology canary [--suite all|c1|c2|c3] [--json]\n  \
           alex-ontology reproject --schema <PATH> --runs <DIR> --out <SCORECARDS.json> [--pinned-view <SEMVER>] [--agent <ID>] [--now-unix <U64>] [--json]",
        env!("CARGO_PKG_VERSION")
    );
}

fn require_arg(args: &[String], i: &mut usize, flag: &str) -> Result<String, OntologyError> {
    *i += 1;
    args.get(*i).cloned().ok_or_else(|| {
        OntologyError::Validation(format!("missing value for flag `{flag}`"))
    })
}

fn parse_csv_paths(raw: &str) -> Vec<PathBuf> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, OntologyError> {
    raw.parse::<u64>()
        .map_err(|e| OntologyError::Validation(format!("invalid integer for `{flag}`: {e}")))
}

fn cmd_validate(args: &[String]) -> Result<(), OntologyError> {
    let mut schema_path: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--schema" => schema_path = Some(PathBuf::from(require_arg(args, &mut i, "--schema")?)),
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown validate flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let path = schema_path
        .ok_or_else(|| OntologyError::Validation("`--schema <PATH>` is required".to_string()))?;
    let schema = OntologySchema::from_toml_file(&path)?;
    schema.validate()?;
    validate_guard_rules_policy(&schema.guard_rules)?;
    let ver = schema.parsed_version()?.to_ont_tag();

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "schema_path": path,
                "domain": schema.ontology.domain,
                "agent_id": schema.ontology.agent_id,
                "ontology_semver": ver,
                "entities": schema.entities.len(),
                "taxonomies": schema.taxonomies.len(),
                "metrics": schema.metrics_and_objectives.len(),
                "guard_rules": schema.guard_rules.len(),
            }))?
        );
    } else {
        println!(
            "valid ontology {} (domain={}, entities={}, taxonomies={}, guard_rules={})",
            ver,
            schema.ontology.domain,
            schema.entities.len(),
            schema.taxonomies.len(),
            schema.guard_rules.len()
        );
    }
    Ok(())
}

fn cmd_ingest(args: &[String]) -> Result<(), OntologyError> {
    let mut input: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut opts = IngestOptions::default();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => input = Some(PathBuf::from(require_arg(args, &mut i, "--input")?)),
            "--out-dir" => out_dir = Some(PathBuf::from(require_arg(args, &mut i, "--out-dir")?)),
            "--agent" => opts.agent_id = require_arg(args, &mut i, "--agent")?,
            "--split" => opts.split = require_arg(args, &mut i, "--split")?,
            "--now-unix" => opts.now_unix_s = parse_u64(&require_arg(args, &mut i, "--now-unix")?, "--now-unix")?,
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown ingest flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let input_path =
        input.ok_or_else(|| OntologyError::Validation("`--input <PATH>` is required".to_string()))?;
    let out = out_dir
        .ok_or_else(|| OntologyError::Validation("`--out-dir <DIR>` is required".to_string()))?;

    HoldoutGuard::assert_paths_clean(std::slice::from_ref(&input_path), &[])?;
    if opts.split.eq_ignore_ascii_case("holdout") {
        return Err(OntologyError::HoldoutAccessViolation(
            "refusing ingest with `--split holdout`".to_string(),
        ));
    }

    let file = File::open(&input_path)?;
    let reader = BufReader::new(file);
    let mut ingested = 0usize;
    let mut written_paths = Vec::new();

    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let spine = ingest_scrubbed_jsonl_line(&line, &opts)?;
        let zst_path = write_verbatim_zst(&out, &spine)?;
        written_paths.push(zst_path);
        ingested += 1;
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "ingested": ingested,
                "out_dir": out,
                "files": written_paths,
            }))?
        );
    } else {
        println!("ingested {ingested} episodes into {}", out.display());
    }
    Ok(())
}

fn cmd_project(args: &[String]) -> Result<(), OntologyError> {
    let mut schema_path: Option<PathBuf> = None;
    let mut episodes_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut agent_id: Option<String> = None;
    let mut now_unix_s = 0u64;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--schema" => schema_path = Some(PathBuf::from(require_arg(args, &mut i, "--schema")?)),
            "--episodes" => episodes_path = Some(PathBuf::from(require_arg(args, &mut i, "--episodes")?)),
            "--out-dir" => out_dir = Some(PathBuf::from(require_arg(args, &mut i, "--out-dir")?)),
            "--agent" => agent_id = Some(require_arg(args, &mut i, "--agent")?),
            "--now-unix" => now_unix_s = parse_u64(&require_arg(args, &mut i, "--now-unix")?, "--now-unix")?,
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown project flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let s_path = schema_path
        .ok_or_else(|| OntologyError::Validation("`--schema <PATH>` is required".to_string()))?;
    let e_path = episodes_path
        .ok_or_else(|| OntologyError::Validation("`--episodes <PATH>` is required".to_string()))?;
    let out = out_dir
        .ok_or_else(|| OntologyError::Validation("`--out-dir <DIR>` is required".to_string()))?;

    let schema = OntologySchema::from_toml_file(&s_path)?;
    let spines = load_episodes_guarded(
        &[e_path],
        &[],
        &IngestOptions {
            agent_id: agent_id
                .clone()
                .or_else(|| schema.ontology.agent_id.clone())
                .unwrap_or_else(|| "default".to_string()),
            split: "prod_scrubbed".to_string(),
            now_unix_s,
        },
    )?;

    let report = compile_targets(&spines, &schema, &out, agent_id.as_deref(), now_unix_s)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "projected {} episodes under {} -> {}",
            report.episodes_exported,
            report.ontology_semver,
            out.display()
        );
    }
    Ok(())
}

fn cmd_discover(args: &[String]) -> Result<(), OntologyError> {
    let mut schema_path: Option<PathBuf> = None;
    let mut episode_inputs: Vec<PathBuf> = Vec::new();
    let mut coach_log: Option<PathBuf> = None;
    let mut holdout_paths: Vec<PathBuf> = Vec::new();
    let mut state_dir: Option<PathBuf> = None;
    let mut out_cards: Option<PathBuf> = None;
    let mut now_unix_s = 0u64;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--schema" => schema_path = Some(PathBuf::from(require_arg(args, &mut i, "--schema")?)),
            "--episodes" => episode_inputs.push(PathBuf::from(require_arg(args, &mut i, "--episodes")?)),
            "--coach-log" => coach_log = Some(PathBuf::from(require_arg(args, &mut i, "--coach-log")?)),
            "--holdout-paths" => {
                holdout_paths.extend(parse_csv_paths(&require_arg(args, &mut i, "--holdout-paths")?));
            }
            "--state-dir" => state_dir = Some(PathBuf::from(require_arg(args, &mut i, "--state-dir")?)),
            "--out-cards" => out_cards = Some(PathBuf::from(require_arg(args, &mut i, "--out-cards")?)),
            "--now-unix" => now_unix_s = parse_u64(&require_arg(args, &mut i, "--now-unix")?, "--now-unix")?,
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown discover/mine flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let s_path = schema_path
        .ok_or_else(|| OntologyError::Validation("`--schema <PATH>` is required".to_string()))?;
    if episode_inputs.is_empty() {
        return Err(OntologyError::Validation(
            "`--episodes <DIR_OR_JSONL>` is required".to_string(),
        ));
    }

    let schema = OntologySchema::from_toml_file(&s_path)?;
    let ingest_opts = IngestOptions {
        agent_id: schema
            .ontology
            .agent_id
            .clone()
            .unwrap_or_else(|| "default".to_string()),
        split: "prod_scrubbed".to_string(),
        now_unix_s,
    };

    let spines = load_episodes_guarded(&episode_inputs, &holdout_paths, &ingest_opts)?;
    let coach_notes = match coach_log {
        Some(ref p) => {
            HoldoutGuard::assert_paths_clean(std::slice::from_ref(p), &holdout_paths)?;
            load_coach_actions_jsonl(p)?
        }
        None => Vec::new(),
    };

    let cfg = MinerConfig {
        now_unix_s,
        ..Default::default()
    };
    let report = discover_candidates(&schema, &spines, &coach_notes, &cfg)?;

    if let Some(dir) = state_dir {
        let store = StewardStore::new(dir);
        store.register_discovered_cards(&report.admitted_cards)?;
    }

    if let Some(out_path) = out_cards {
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, serde_json::to_vec_pretty(&report.admitted_cards)?)?;
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "scanned {} episodes: {} candidates evaluated, {} admitted",
            report.episodes_scanned,
            report.candidates_evaluated,
            report.admitted_cards.len()
        );
    }
    Ok(())
}

fn cmd_evaluate_shadow(args: &[String]) -> Result<(), OntologyError> {
    let mut base_schema_path: Option<PathBuf> = None;
    let mut cand_schema_path: Option<PathBuf> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut candidate_path: Option<PathBuf> = None;
    let mut holdout_paths: Vec<PathBuf> = Vec::new();
    let mut now_unix_s = 0u64;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--schema" => base_schema_path = Some(PathBuf::from(require_arg(args, &mut i, "--schema")?)),
            "--candidate-schema" => {
                cand_schema_path = Some(PathBuf::from(require_arg(args, &mut i, "--candidate-schema")?))
            }
            "--baseline" => baseline_path = Some(PathBuf::from(require_arg(args, &mut i, "--baseline")?)),
            "--candidate" => candidate_path = Some(PathBuf::from(require_arg(args, &mut i, "--candidate")?)),
            "--holdout-paths" => {
                holdout_paths.extend(parse_csv_paths(&require_arg(args, &mut i, "--holdout-paths")?));
            }
            "--now-unix" => now_unix_s = parse_u64(&require_arg(args, &mut i, "--now-unix")?, "--now-unix")?,
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown evaluate-shadow flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let s_path = base_schema_path
        .ok_or_else(|| OntologyError::Validation("`--schema <PATH>` is required".to_string()))?;
    let base_ep_path = baseline_path
        .ok_or_else(|| OntologyError::Validation("`--baseline <PATH>` is required".to_string()))?;
    let cand_ep_path = candidate_path
        .ok_or_else(|| OntologyError::Validation("`--candidate <PATH>` is required".to_string()))?;

    let base_schema = OntologySchema::from_toml_file(&s_path)?;
    let cand_schema = match cand_schema_path {
        Some(p) => OntologySchema::from_toml_file(&p)?,
        None => base_schema.clone(),
    };

    let ingest_opts = IngestOptions {
        agent_id: base_schema
            .ontology
            .agent_id
            .clone()
            .unwrap_or_else(|| "default".to_string()),
        split: "dev".to_string(),
        now_unix_s,
    };

    let base_spines = load_episodes_guarded(&[base_ep_path], &holdout_paths, &ingest_opts)?;
    let cand_spines = load_episodes_guarded(&[cand_ep_path], &holdout_paths, &ingest_opts)?;

    let report = evaluate_shadow(
        &base_schema,
        &cand_schema,
        &base_spines,
        &cand_spines,
        now_unix_s,
    )?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "shadow n_paired={} kappa={:.4} v0_regressions={} inner_ring_v0_pass={} admitted={}",
            report.n_paired,
            report.kappa,
            report.v0_regressions,
            report.inner_ring_v0_pass,
            report.admitted_for_promotion
        );
    }
    Ok(())
}

fn cmd_steward(args: &[String]) -> Result<(), OntologyError> {
    let sub = args.first().map(String::as_str).ok_or_else(|| {
        OntologyError::Validation(
            "expected steward subcommand: list|endorse|discuss|dismiss|apply|set-mode".to_string(),
        )
    })?;
    let mut state_dir: Option<PathBuf> = None;
    let mut card_id: Option<String> = None;
    let mut note: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut schema_path: Option<PathBuf> = None;
    let mut spines_path: Option<PathBuf> = None;
    let mut holdout_paths: Vec<PathBuf> = Vec::new();
    let mut mode_str: Option<String> = None;
    let mut ts_iso = "2026-12-09T00:00:00Z".to_string();
    let mut as_json = false;

    let mut apply_after_endorse = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(require_arg(args, &mut i, "--state-dir")?)),
            "--card-id" => card_id = Some(require_arg(args, &mut i, "--card-id")?),
            "--note" => note = Some(require_arg(args, &mut i, "--note")?),
            "--reason" => reason = Some(require_arg(args, &mut i, "--reason")?),
            "--schema" => schema_path = Some(PathBuf::from(require_arg(args, &mut i, "--schema")?)),
            "--spines" => spines_path = Some(PathBuf::from(require_arg(args, &mut i, "--spines")?)),
            "--holdout-paths" => {
                holdout_paths.extend(parse_csv_paths(&require_arg(args, &mut i, "--holdout-paths")?));
            }
            "--mode" => mode_str = Some(require_arg(args, &mut i, "--mode")?),
            "--ts" => ts_iso = require_arg(args, &mut i, "--ts")?,
            "--apply" => apply_after_endorse = true,
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown steward flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let dir = state_dir
        .ok_or_else(|| OntologyError::Validation("`--state-dir <DIR>` is required".to_string()))?;
    let store = StewardStore::new(dir);

    match sub {
        "list" => {
            let state = store.load_state()?;
            let inbox = store.load_inbox()?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "state": state,
                        "cards": inbox.cards,
                    }))?
                );
            } else {
                println!(
                    "steward_mode={} ontology_semver={} cards={}",
                    state.steward_mode.as_str(),
                    state.ontology_semver,
                    inbox.cards.len()
                );
            }
        }
        "set-mode" => {
            let m = mode_str
                .ok_or_else(|| OntologyError::Validation("`--mode <track|propose|auto>` is required".to_string()))?;
            let mode = StewardMode::parse(&m)?;
            let mut state = store.load_state()?;
            state.steward_mode = mode;
            store.save_state(&state)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&state)?);
            } else {
                println!("steward_mode updated to {}", mode.as_str());
            }
        }
        "endorse" => {
            let id = card_id
                .ok_or_else(|| OntologyError::Validation("`--card-id <ID>` is required".to_string()))?;
            let updated = store.endorse_card_with_note(&id, note.as_deref(), &ts_iso)?;
            if apply_after_endorse {
                let s_path = schema_path.ok_or_else(|| {
                    OntologyError::Validation("`--schema <PATH>` is required with `--apply`".to_string())
                })?;
                let spines = match spines_path {
                    Some(p) => load_episodes_guarded(&[p], &holdout_paths, &IngestOptions::default())?,
                    None => Vec::new(),
                };
                let res = store.graduate_and_apply_to_schema(
                    &id,
                    &s_path,
                    &spines,
                    &holdout_paths,
                    &ContinuityLockContext::default(),
                    &ts_iso,
                )?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!(
                        "endorsed & graduated card `{}`: {} -> {} (+{})",
                        res.card_id, res.previous_version, res.new_version, res.proposed_variant_id
                    );
                }
            } else if as_json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!("card `{}` -> {}", updated.card_id, updated.steward_state.as_str());
            }
        }
        "discuss" => {
            let id = card_id
                .ok_or_else(|| OntologyError::Validation("`--card-id <ID>` is required".to_string()))?;
            let txt = note
                .ok_or_else(|| OntologyError::Validation("`--note <TEXT>` is required".to_string()))?;
            let updated =
                store.apply_card_action(&id, StewardAction::Discuss { note: txt }, &ts_iso)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!("card `{}` -> {}", updated.card_id, updated.steward_state.as_str());
            }
        }
        "dismiss" => {
            let id = card_id
                .ok_or_else(|| OntologyError::Validation("`--card-id <ID>` is required".to_string()))?;
            let r = reason.unwrap_or_default();
            let updated =
                store.apply_card_action(&id, StewardAction::Dismiss { reason: r }, &ts_iso)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "card `{}` -> {} (rejections={})",
                    updated.card_id,
                    updated.steward_state.as_str(),
                    updated.rejections
                );
            }
        }
        "apply" => {
            let id = card_id
                .ok_or_else(|| OntologyError::Validation("`--card-id <ID>` is required".to_string()))?;
            let s_path = schema_path
                .ok_or_else(|| OntologyError::Validation("`--schema <PATH>` is required".to_string()))?;
            let spines = match spines_path {
                Some(p) => load_episodes_guarded(&[p], &holdout_paths, &IngestOptions::default())?,
                None => Vec::new(),
            };
            let res = store.graduate_and_apply_to_schema(
                &id,
                &s_path,
                &spines,
                &holdout_paths,
                &ContinuityLockContext::default(),
                &ts_iso,
            )?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "graduated card `{}`: {} -> {} (+{})",
                    res.card_id, res.previous_version, res.new_version, res.proposed_variant_id
                );
            }
        }
        other => {
            return Err(OntologyError::Validation(format!(
                "unknown steward subcommand `{other}`"
            )));
        }
    }
    Ok(())
}

fn parse_guard_source(raw: &str) -> Result<GuardRuleSource, OntologyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto_suggested" => Ok(GuardRuleSource::AutoSuggested),
        "natural_language_pt_br" => Ok(GuardRuleSource::NaturalLanguagePtBr),
        "manual" => Ok(GuardRuleSource::Manual),
        "csv_batch" => Ok(GuardRuleSource::CsvBatch),
        other => Err(OntologyError::Validation(format!(
            "invalid guard source `{other}`"
        ))),
    }
}

fn cmd_guard(args: &[String]) -> Result<(), OntologyError> {
    let sub = args.first().map(String::as_str).ok_or_else(|| {
        OntologyError::Validation(
            "expected guard subcommand: list|parse-ptbr|add|import-csv|set-status".to_string(),
        )
    })?;

    let mut state_dir: Option<PathBuf> = None;
    let mut text: Option<String> = None;
    let mut kind = GuardRuleKind::Preserve;
    let mut term: Option<String> = None;
    let mut label: Option<String> = None;
    let mut role_scope = RoleScope::Any;
    let mut source = GuardRuleSource::Manual;
    let mut input_path: Option<PathBuf> = None;
    let mut rule_id: Option<String> = None;
    let mut status = GuardRuleStatus::Active;
    let mut since = "1.0.0".to_string();
    let mut commit = false;
    let mut as_json = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => state_dir = Some(PathBuf::from(require_arg(args, &mut i, "--state-dir")?)),
            "--text" => text = Some(require_arg(args, &mut i, "--text")?),
            "--kind" => {
                let raw = require_arg(args, &mut i, "--kind")?;
                kind = GuardRuleKind::parse(&raw).ok_or_else(|| {
                    OntologyError::Validation(format!(
                        "invalid guard kind `{raw}`: expected preserve|ground_from_tool|redact|policy_checks"
                    ))
                })?;
            }
            "--term" | "--term-or-description" => {
                term = Some(require_arg(args, &mut i, "--term")?)
            }
            "--label" => label = Some(require_arg(args, &mut i, "--label")?),
            "--role-scope" => {
                let raw = require_arg(args, &mut i, "--role-scope")?;
                role_scope = RoleScope::parse(&raw).ok_or_else(|| {
                    OntologyError::Validation(format!(
                        "invalid role_scope `{raw}`: expected any|assistant_only|user_only"
                    ))
                })?;
            }
            "--source" => source = parse_guard_source(&require_arg(args, &mut i, "--source")?)?,
            "--input" => input_path = Some(PathBuf::from(require_arg(args, &mut i, "--input")?)),
            "--id" => rule_id = Some(require_arg(args, &mut i, "--id")?),
            "--status" => status = GuardRuleStatus::parse(&require_arg(args, &mut i, "--status")?)?,
            "--since" => since = require_arg(args, &mut i, "--since")?,
            "--commit" => commit = true,
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown guard flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let dir = state_dir
        .ok_or_else(|| OntologyError::Validation("`--state-dir <DIR>` is required".to_string()))?;
    let store = StewardStore::new(dir);

    match sub {
        "list" => {
            let gstore = store.load_guard_rules()?;
            let proposed_count = gstore
                .rules
                .iter()
                .filter(|r| r.status == GuardRuleStatus::Proposed)
                .count();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "proposed_count": proposed_count,
                        "rules": gstore.rules,
                    }))?
                );
            } else {
                println!(
                    "guard_rules={} proposed={}",
                    gstore.rules.len(),
                    proposed_count
                );
            }
        }
        "parse-ptbr" => {
            let raw_text = text
                .ok_or_else(|| OntologyError::Validation("`--text <PTBR>` is required".to_string()))?;
            let spec = parse_guard_rule_ptbr(&raw_text, &since)?;
            if commit {
                store.add_guard_rule(spec.clone(), status)?;
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "committed": commit,
                        "rule": spec,
                    }))?
                );
            } else {
                println!(
                    "parsed [{}] `{}` -> {}",
                    spec.kind.as_str(),
                    spec.term,
                    spec.human_label
                );
            }
        }
        "add" => {
            let raw_term = term
                .ok_or_else(|| OntologyError::Validation("`--term <TEXT>` is required".to_string()))?;
            let slug = raw_term
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect::<String>()
                .trim_matches('_')
                .chars()
                .take(40)
                .collect::<String>();
            let id = rule_id.unwrap_or_else(|| {
                let s = if slug.is_empty() { "custom" } else { slug.as_str() };
                format!("guard_{}_{s}", kind.as_str())
            });
            let human_label = label.unwrap_or_else(|| format!("{}: {}", kind.human_category(), raw_term));
            let spec = GuardRuleSpec {
                id,
                kind,
                term: raw_term.clone(),
                human_label,
                description: raw_term,
                source,
                role_scope,
                since: Some(since),
            };
            let updated_store = store.add_guard_rule(spec.clone(), status)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "rule": spec,
                        "total_rules": updated_store.rules.len(),
                    }))?
                );
            } else {
                println!("added guard rule `{}` ({})", spec.id, spec.kind.as_str());
            }
        }
        "import-csv" => {
            let csv_path = input_path
                .ok_or_else(|| OntologyError::Validation("`--input <CSV_PATH>` is required".to_string()))?;
            HoldoutGuard::assert_paths_clean(std::slice::from_ref(&csv_path), &[])?;
            let content = fs::read_to_string(&csv_path)?;
            let (added, updated_store) =
                store.import_guard_csv_to_store(&content, kind, &since, status)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "added": added,
                        "rules": updated_store.rules,
                    }))?
                );
            } else {
                println!(
                    "imported {added} guard rules (total {})",
                    updated_store.rules.len()
                );
            }
        }
        "set-status" => {
            let id = rule_id
                .ok_or_else(|| OntologyError::Validation("`--id <RULE_ID>` is required".to_string()))?;
            let updated = store.set_guard_rule_status(&id, status)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!("guard rule `{}` status -> {}", updated.id, updated.status.as_str());
            }
        }
        other => {
            return Err(OntologyError::Validation(format!(
                "unknown guard subcommand `{other}`"
            )));
        }
    }
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), OntologyError> {
    let mut base_path: Option<PathBuf> = None;
    let mut cand_path: Option<PathBuf> = None;
    let mut spines_path: Option<PathBuf> = None;
    let mut holdout_paths: Vec<PathBuf> = Vec::new();
    let mut receipt_out: Option<PathBuf> = None;
    let mut lock_ctx = ContinuityLockContext::default();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => base_path = Some(PathBuf::from(require_arg(args, &mut i, "--base")?)),
            "--candidate" => cand_path = Some(PathBuf::from(require_arg(args, &mut i, "--candidate")?)),
            "--spines" => spines_path = Some(PathBuf::from(require_arg(args, &mut i, "--spines")?)),
            "--holdout-paths" => {
                holdout_paths.extend(parse_csv_paths(&require_arg(args, &mut i, "--holdout-paths")?));
            }
            "--harness-gen" => lock_ctx.harness_gen = require_arg(args, &mut i, "--harness-gen")?,
            "--weights-semver" => lock_ctx.weights_semver = require_arg(args, &mut i, "--weights-semver")?,
            "--holdout-sha256" => lock_ctx.holdout_sha256 = require_arg(args, &mut i, "--holdout-sha256")?,
            "--receipt-out" => receipt_out = Some(PathBuf::from(require_arg(args, &mut i, "--receipt-out")?)),
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown check flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let b_path =
        base_path.ok_or_else(|| OntologyError::Validation("`--base <V1.toml>` is required".to_string()))?;
    let c_path = cand_path
        .ok_or_else(|| OntologyError::Validation("`--candidate <V2.toml>` is required".to_string()))?;

    let base_schema = OntologySchema::from_toml_file(&b_path)?;
    let cand_schema = OntologySchema::from_toml_file(&c_path)?;

    let base_spines = match spines_path {
        Some(p) => load_episodes_guarded(&[p], &holdout_paths, &IngestOptions::default())?,
        None => Vec::new(),
    };

    let receipt = check_continuity(
        &base_schema,
        &cand_schema,
        &base_spines,
        &holdout_paths,
        &lock_ctx,
    )?;

    if let Some(out) = receipt_out {
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out, serde_json::to_vec_pretty(&receipt)?)?;
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&receipt)?);
    } else {
        println!(
            "continuity check PASSED ({} -> {}, episodes={}, flips={}, digest={})",
            receipt.inner().from_version,
            receipt.inner().to_version,
            receipt.inner().historical_episodes_checked,
            receipt.inner().historical_verdict_flips,
            receipt.subject_digest()
        );
    }
    Ok(())
}

fn cmd_canary(args: &[String]) -> Result<(), OntologyError> {
    let mut suite = CanarySuite::All;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--suite" => suite = CanarySuite::parse(&require_arg(args, &mut i, "--suite")?)?,
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown canary flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let report = run_canaries(suite)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for c in &report.inner().cases {
            println!(
                "canary {} PASSED (expected {} exit={}, observed exit={})",
                c.id, c.expected_error, c.expected_exit_code, c.observed_exit_code
            );
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct RunMetaFile {
    #[serde(default)]
    run_id: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    baseline: Option<String>,
    #[serde(default)]
    dataset_id: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    holdout_sha256: Option<String>,
    #[serde(default)]
    promotion_lock: Option<serde_json::Value>,
    #[serde(default)]
    spines: Vec<RawEventSpine>,
}

fn cmd_reproject(args: &[String]) -> Result<(), OntologyError> {
    let mut schema_path: Option<PathBuf> = None;
    let mut runs_dir: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut pinned_view: Option<String> = None;
    let mut agent_id: Option<String> = None;
    let mut now_unix_s = 0u64;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--schema" => schema_path = Some(PathBuf::from(require_arg(args, &mut i, "--schema")?)),
            "--runs" => runs_dir = Some(PathBuf::from(require_arg(args, &mut i, "--runs")?)),
            "--out" => out_path = Some(PathBuf::from(require_arg(args, &mut i, "--out")?)),
            "--pinned-view" => pinned_view = Some(require_arg(args, &mut i, "--pinned-view")?),
            "--agent" => agent_id = Some(require_arg(args, &mut i, "--agent")?),
            "--now-unix" => now_unix_s = parse_u64(&require_arg(args, &mut i, "--now-unix")?, "--now-unix")?,
            "--json" => as_json = true,
            other => {
                return Err(OntologyError::Validation(format!(
                    "unknown reproject flag `{other}`"
                )));
            }
        }
        i += 1;
    }

    let s_path = schema_path
        .ok_or_else(|| OntologyError::Validation("`--schema <PATH>` is required".to_string()))?;
    let r_dir = runs_dir
        .ok_or_else(|| OntologyError::Validation("`--runs <DIR>` is required".to_string()))?;
    let o_path = out_path
        .ok_or_else(|| OntologyError::Validation("`--out <SCORECARDS.json>` is required".to_string()))?;

    HoldoutGuard::assert_paths_clean(std::slice::from_ref(&r_dir), &[])?;
    let mut schema = OntologySchema::from_toml_file(&s_path)?;
    if let Some(ref pv) = pinned_view {
        let parsed = alex_ontology::SemVer::parse(pv)?;
        schema.ontology.version = parsed.to_string();
    }

    let effective_agent = agent_id
        .or_else(|| schema.ontology.agent_id.clone())
        .unwrap_or_else(|| "default".to_string());
    let ingest_opts = IngestOptions {
        agent_id: effective_agent.clone(),
        split: "dev".to_string(),
        now_unix_s,
    };

    let mut entries: Vec<PathBuf> = fs::read_dir(&r_dir)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();

    let mut run_inputs = Vec::new();
    let mut flat_spines = Vec::new();

    for entry in entries {
        if entry.is_dir() {
            let meta_path = entry.join("run.json");
            let meta: Option<RunMetaFile> = if meta_path.is_file() {
                Some(serde_json::from_str(&fs::read_to_string(&meta_path)?)?)
            } else {
                None
            };
            let spines = load_episodes_guarded(std::slice::from_ref(&entry), &[], &ingest_opts)?;
            let dir_name = entry
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("run")
                .to_string();
            let version = meta
                .as_ref()
                .and_then(|m| m.version.clone())
                .unwrap_or_else(|| dir_name.clone());
            run_inputs.push(RunSpinesInput {
                run_id: meta
                    .as_ref()
                    .and_then(|m| m.run_id.clone())
                    .unwrap_or(dir_name),
                version,
                baseline: meta.as_ref().and_then(|m| m.baseline.clone()),
                dataset_id: meta
                    .as_ref()
                    .and_then(|m| m.dataset_id.clone())
                    .unwrap_or_else(|| "dev-watch".to_string()),
                created_at_iso: meta
                    .as_ref()
                    .and_then(|m| m.created_at.clone())
                    .unwrap_or_else(|| "2026-12-09T00:00:00Z".to_string()),
                holdout_sha256: meta.as_ref().and_then(|m| m.holdout_sha256.clone()),
                promotion_lock: meta.as_ref().and_then(|m| m.promotion_lock.clone()),
                spines,
            });
        } else if entry
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".json"))
        {
            let meta: RunMetaFile = serde_json::from_str(&fs::read_to_string(&entry)?)?;
            let stem = entry
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("run")
                .to_string();
            run_inputs.push(RunSpinesInput {
                run_id: meta.run_id.unwrap_or_else(|| stem.clone()),
                version: meta.version.unwrap_or(stem),
                baseline: meta.baseline,
                dataset_id: meta.dataset_id.unwrap_or_else(|| "dev-watch".to_string()),
                created_at_iso: meta
                    .created_at
                    .unwrap_or_else(|| "2026-12-09T00:00:00Z".to_string()),
                holdout_sha256: meta.holdout_sha256,
                promotion_lock: meta.promotion_lock,
                spines: meta.spines,
            });
        } else if entry
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".verbatim.zst") || n.ends_with(".jsonl"))
        {
            flat_spines.extend(load_episodes_guarded(&[entry], &[], &ingest_opts)?);
        }
    }

    if !flat_spines.is_empty() && run_inputs.is_empty() {
        run_inputs.push(RunSpinesInput {
            run_id: "run-001".to_string(),
            version: schema.parsed_version()?.to_string(),
            baseline: None,
            dataset_id: "dev-watch".to_string(),
            created_at_iso: "2026-12-09T00:00:00Z".to_string(),
            holdout_sha256: None,
            promotion_lock: None,
            spines: flat_spines,
        });
    }

    let doc = reproject_runs(
        &run_inputs,
        &schema,
        &effective_agent,
        "2026-12-09T00:00:00Z",
        now_unix_s,
    )?;

    if let Some(parent) = o_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&o_path, serde_json::to_vec_pretty(&doc)?)?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        println!(
            "reprojected {} versions under {} -> {}",
            doc.versions.len(),
            doc.pinned_ontology_view.as_deref().unwrap_or("unknown"),
            o_path.display()
        );
    }
    Ok(())
}

#[allow(dead_code)]
fn _keep_path_import_clean(_: &Path) {}
