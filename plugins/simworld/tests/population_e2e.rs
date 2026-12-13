//! Real-TCP and CLI end-to-end tests for SimWorld's opt-in Reusable Synthetic Population
//! (`population.v1`), `reset_session_with_citizen` hydration into `[simulated_apis]`, and
//! read-only `city-serve` HTTP API.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use alex_protocol::simworld::{AgentToolCall, WorldRpcRequest, WorldRpcResponse};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn unique_tmp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("alex-pop-e2e-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_loopback_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn sample_distribution_json() -> Value {
    json!({
        "schema": "alex.simworld.distribution_spec.v1",
        "source_label": "synthetic-e2e-aggregates",
        "k_anonymity_min": 20,
        "districts": [
            {
                "region": "SP",
                "city": "Sao Paulo",
                "neighborhoods": ["Pinheiros", "Moema", "Vila Mariana"],
                "branch_id": "001",
                "postal_prefix": "05422",
                "count": 500
            },
            {
                "region": "CE",
                "city": "Fortaleza",
                "neighborhoods": ["Aldeota", "Meireles"],
                "branch_id": "011",
                "postal_prefix": "60150",
                "count": 300
            },
            {
                "region": "RR",
                "city": "SuppressedHamlet",
                "neighborhoods": ["Centro"],
                "branch_id": "999",
                "postal_prefix": "69300",
                "count": 7
            }
        ],
        "age_bands": [
            { "label": "19-28", "min_age": 19, "max_age": 28, "count": 200 },
            { "label": "29-38", "min_age": 29, "max_age": 38, "count": 400 },
            { "label": "39-53", "min_age": 39, "max_age": 53, "count": 250 }
        ],
        "household_shapes": [
            { "value": "individual", "count": 400 },
            { "value": "family", "count": 300 },
            { "value": "couple", "count": 150 }
        ],
        "income_bands": [
            { "value": "B", "count": 250 },
            { "value": "C", "count": 450 },
            { "value": "D", "count": 200 }
        ],
        "current_plans": [
            { "value": "none", "count": 500 },
            { "value": "competitor", "count": 250 },
            { "value": "ex_customer_carencia", "count": 100 }
        ],
        "plan_preferences": [
            { "value": "copay", "count": 450 },
            { "value": "standard", "count": 300 },
            { "value": "dental", "count": 150 }
        ],
        "buyer_archetypes": [
            { "value": "price_sensitive", "count": 400 },
            { "value": "family_planner", "count": 250 },
            { "value": "time_sensitive", "count": 200 }
        ],
        "objections": [
            { "value": "price", "count": 400 },
            { "value": "waiting_period", "count": 250 },
            { "value": "network", "count": 200 }
        ],
        "health_declarations": [
            { "value": "none", "count": 700 },
            { "value": "hypertension", "count": 80 }
        ],
        "edge_flag_rates": [
            { "flag": "open_sibling_quote", "rate": 0.40 },
            { "flag": "voice_burst_user", "rate": 0.15 }
        ]
    })
}

#[tokio::test]
async fn population_generate_verify_city_serve_and_simulated_api_citizen_hydration_e2e() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let bin = env!("CARGO_BIN_EXE_alex-simworld");
    let dir = unique_tmp_dir("full");
    let dist_path = dir.join("dist.json");
    let pop_dir = dir.join("population");
    fs::write(
        &dist_path,
        serde_json::to_string_pretty(&sample_distribution_json()).unwrap(),
    )
    .unwrap();

    // 1. CLI `population generate` + `population verify`
    let gen_out = Command::new(bin)
        .args([
            "population",
            "generate",
            "--dist",
            dist_path.to_str().unwrap(),
            "--out",
            pop_dir.to_str().unwrap(),
            "--size",
            "100",
            "--seed",
            "20261211",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(gen_out.status.success(), "{}", String::from_utf8_lossy(&gen_out.stderr));
    let lock_json: Value = serde_json::from_slice(&gen_out.stdout).unwrap();
    let pop_sha = lock_json["population_sha256"].as_str().unwrap().to_string();
    assert_eq!(lock_json["size"], json!(100));
    assert_eq!(lock_json["suppressed_buckets"], json!(1));
    assert_eq!(lock_json["zero_pii_verified"], json!(true));

    let ver_out = Command::new(bin)
        .args([
            "population",
            "verify",
            "--dir",
            pop_dir.to_str().unwrap(),
            "--expected-sha256",
            &pop_sha,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(ver_out.status.success());

    // Pick one non-holdout citizen for dossier/history checks and one sealed holdout citizen
    // to prove city-serve NEVER exposes sealed holdouts!
    let cits_raw = fs::read_to_string(pop_dir.join("citizens.v1.jsonl")).unwrap();
    let mut visible_cid = String::new();
    let mut holdout_cid = String::new();
    for line in cits_raw.lines() {
        let v: Value = serde_json::from_str(line).unwrap();
        if v["split"] == json!("holdout") && holdout_cid.is_empty() {
            holdout_cid = v["citizen_id"].as_str().unwrap().to_string();
        } else if v["split"] != json!("holdout") && visible_cid.is_empty() {
            visible_cid = v["citizen_id"].as_str().unwrap().to_string();
        }
    }
    assert!(!visible_cid.is_empty() && !holdout_cid.is_empty());

    // Add a synthetic episode history entry for `visible_cid`.
    let hist_path = pop_dir.join("citizen_history.jsonl");
    fs::write(
        &hist_path,
        format!(
            "{}\n",
            json!({
                "episode_id": "ep-001",
                "citizen_id": visible_cid,
                "scenario_id": "sc-quote-01",
                "gen_id": "gen-0019",
                "timestamp": "2026-12-11T00:00:00Z",
                "turns": 4,
                "outcome": "success",
                "hard_pass": true,
                "quotes": [{
                    "control_id": "Q-12345678",
                    "plan_name": "Standard Copay",
                    "price_minor": 34990,
                    "status": "finalized"
                }],
                "tool_calls": ["quote_plans", "open_quote", "finalize_quote"],
                "objections_raised": ["price"],
                "transcript_preview": [
                    { "role": "user", "text": "Hello, I need a monthly quote." },
                    { "role": "assistant", "text": "Here is your plan for 349.90." }
                ]
            })
        ),
    )
    .unwrap();

    // 2. Non-loopback city-serve without opt-in MUST fail closed.
    let bad_bind = Command::new(bin)
        .args([
            "city-serve",
            "--dir",
            pop_dir.to_str().unwrap(),
            "--bind",
            "0.0.0.0:0",
        ])
        .output()
        .unwrap();
    assert!(!bad_bind.status.success());

    // 3. Real-TCP `city-serve`: verify `/healthz`, `/api/city/summary`, `/api/city/citizens`,
    //    `/api/city/citizens/cit-00001` dossier, and `405` on POST!
    let port = free_loopback_port();
    let base = format!("http://127.0.0.1:{port}");
    let mut srv = Command::new(bin)
        .args([
            "city-serve",
            "--dir",
            pop_dir.to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let http = reqwest::Client::new();
    for _ in 0..50 {
        if let Ok(r) = http.get(format!("{base}/healthz")).send().await
            && r.status() == 200
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let summary: Value = http
        .get(format!("{base}/api/city/summary"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(summary["size"], json!(100));
    assert_eq!(summary["total_episodes"], json!(1));
    assert_eq!(summary["total_quotes"], json!(1));
    assert!(summary["districts"].as_array().unwrap().len() == 2);

    let list: Value = http
        .get(format!("{base}/api/city/citizens?region=SP&edge_flag=open_sibling_quote&limit=10"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(list["total"].as_u64().unwrap() > 0);
    for item in list["items"].as_array().unwrap() {
        assert_eq!(item["region"], json!("SP"));
    }

    // Default listing MUST exclude sealed holdouts (only 90 train+eval of 100 visible).
    let all_list: Value = http
        .get(format!("{base}/api/city/citizens?limit=200"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(all_list["total"], json!(90));
    assert!(
        all_list["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|it| it["split"] != json!("holdout"))
    );

    // Explicit split=holdout MUST return 0 items (holdouts stay sealed).
    let holdout_list: Value = http
        .get(format!("{base}/api/city/citizens?split=holdout"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(holdout_list["total"], json!(0));

    // Sealed holdout dossier MUST be refused (404).
    let holdout_dossier = http
        .get(format!("{base}/api/city/citizens/{holdout_cid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(holdout_dossier.status(), 404);

    let dossier: Value = http
        .get(format!("{base}/api/city/citizens/{visible_cid}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dossier["citizen"]["citizen_id"], json!(visible_cid));
    assert_eq!(dossier["history"].as_array().unwrap().len(), 1);
    assert_eq!(dossier["history_total"], json!(1));
    assert_eq!(dossier["gen_comparison"]["gen-0019"]["hard_pass_rate"], json!(1.0));

    let post_denied = http.post(format!("{base}/api/city/summary")).send().await.unwrap();
    assert_eq!(post_denied.status(), 405);

    let _ = srv.kill();
    let _ = srv.wait();

    // 4. `serve-rpc` with BOTH `[population]` AND `[simulated_apis]` enabled:
    //    drawing a citizen with `edge_flag = "open_sibling_quote"` pre-seeds a real open quote
    //    in `EpisodeApiState`, so finalizing a new quote without canceling siblings MUST hit 409!
    let proj_dir = dir.join("proj");
    let alex_dir = proj_dir.join(".alex");
    let sc_dir = alex_dir.join("simworld").join("scenarios");
    fs::create_dir_all(&sc_dir).unwrap();

    let bundle_path = alex_dir.join("simworld").join("bundle.json");
    fs::write(
        &bundle_path,
        serde_json::to_string_pretty(&json!({
            "schema_version": "alex.simworld.simulated_api_bundle.v1",
            "bundle_id": "pop-link-bundle",
            "endpoints": [
                {
                    "id": "open_quote",
                    "tool_name": "open_quote",
                    "tier": "fixed_fixture",
                    "response_schema": {
                        "type": "object",
                        "required": ["quote_id", "status"],
                        "properties": {
                            "quote_id": { "type": "string" },
                            "status": { "type": "string" }
                        }
                    },
                    "fallback_response": { "quote_id": "", "status": "open" },
                    "state_rules": {
                        "create_entity": {
                            "entity_type": "quote",
                            "id_prefix": "Q-",
                            "copy_request_fields": { "owner_id": "owner_id" },
                            "pin_id_path": "/quote_id",
                            "pin_status_path": "/status"
                        }
                    }
                },
                {
                    "id": "finalize_quote",
                    "tool_name": "finalize_quote",
                    "tier": "fixed_fixture",
                    "response_schema": {
                        "type": "object",
                        "required": ["quote_id", "status"],
                        "properties": {
                            "quote_id": { "type": "string" },
                            "status": { "type": "string" }
                        }
                    },
                    "error_response_schema": {
                        "type": "object",
                        "required": ["error_code", "status_code"],
                        "properties": {
                            "error_code": { "type": "string" },
                            "status_code": { "type": "integer" }
                        }
                    },
                    "fallback_response": { "quote_id": "", "status": "finalized" },
                    "state_rules": {
                        "require_entity": {
                            "entity_type": "quote",
                            "id_field": "quote_id",
                            "required_status": "open",
                            "match_fields": { "owner_id": "owner_id" },
                            "pin_entity_fields": { "/quote_id": "id" }
                        },
                        "conflict_on_open_siblings": {
                            "entity_type": "quote",
                            "owner_field": "owner_id",
                            "exclude_id_field": "quote_id",
                            "http_status": 409,
                            "error_class": "sibling_conflict",
                            "pin_facts": { "/error_code": "sibling_conflict", "/status_code": 17 },
                            "fallback_body": { "error_code": "sibling_conflict", "status_code": 17 }
                        }
                    }
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    fs::write(
        alex_dir.join("simworld.toml"),
        format!(
            r#"
enabled = true
backend = "hybrid"
scenarios_dir = ".alex/simworld/scenarios"

[simulated_apis]
enabled = true
mode = "override"
bundle_path = ".alex/simworld/bundle.json"
telescope_mode = "d0"

[population]
enabled = true
population_dir = "{}"
"#,
            pop_dir.display()
        ),
    )
    .unwrap();

    fs::write(
        sc_dir.join("citizen-sibling.json"),
        serde_json::to_string_pretty(&json!({
            "id": "citizen-sibling",
            "title": "Citizen with preexisting open sibling quote",
            "split": "train",
            "initial_user_message": "Open and finalize a quote.",
            "initial_state": {},
            "max_turns": 5,
            "persona": {
                "id": "buyer",
                "patience": 5,
                "scripted_turns": ["Go ahead.", "Done."],
                "rules": []
            },
            "fixtures": [],
            "hard_oracles": []
        }))
        .unwrap(),
    )
    .unwrap();

    let mut rpc_child = tokio::process::Command::new(bin)
        .args(["serve-rpc", "--dir", proj_dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = rpc_child.stdin.take().unwrap();
    let mut reader = BufReader::new(rpc_child.stdout.take().unwrap());

    async fn rpc_call(
        stdin: &mut tokio::process::ChildStdin,
        reader: &mut BufReader<tokio::process::ChildStdout>,
        req: WorldRpcRequest,
    ) -> WorldRpcResponse {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await.unwrap();
        serde_json::from_str(&resp_line).unwrap()
    }

    let reset = rpc_call(
        &mut stdin,
        &mut reader,
        WorldRpcRequest::Reset {
            scenario_id: "citizen-sibling".into(),
            seed: 9,
            config: json!({
                "citizen_query": { "edge_flag": "open_sibling_quote" }
            }),
        },
    )
    .await;
    let (sid, citizen_id) = match reset {
        WorldRpcResponse::ResetResult {
            session_id,
            world_meta,
            ..
        } => {
            assert_eq!(
                world_meta.extra.get("population_sha256"),
                Some(&json!(pop_sha))
            );
            let cid = world_meta
                .extra
                .get("citizen_id")
                .and_then(Value::as_str)
                .unwrap()
                .to_string();
            (session_id, cid)
        }
        other => panic!("unexpected reset: {other:?}"),
    };

    // Look up citizen's tax_id from the generated JSONL to pass as owner_id.
    let citizens_raw = fs::read_to_string(pop_dir.join("citizens.v1.jsonl")).unwrap();
    let citizen_val: Value = citizens_raw
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|v| v["citizen_id"] == json!(citizen_id))
        .unwrap();
    let owner_tax_id = citizen_val["tax_id"].as_str().unwrap().to_string();

    // Turn 1: open a new quote for this citizen.
    let step1 = rpc_call(
        &mut stdin,
        &mut reader,
        WorldRpcRequest::Step {
            session_id: sid.clone(),
            agent_reply: "Opening quote.".into(),
            tool_calls: vec![AgentToolCall {
                id: "tc-1".into(),
                name: "open_quote".into(),
                arguments: json!({ "owner_id": owner_tax_id }),
            }],
            latency_ms: Some(10),
            kv_hit_rate: None,
        },
    )
    .await;
    let new_qid = match step1 {
        WorldRpcResponse::StepResult { tool_results, .. } => {
            assert!(tool_results[0].ok);
            tool_results[0].payload["quote_id"]
                .as_str()
                .unwrap()
                .to_string()
        }
        other => panic!("unexpected step1: {other:?}"),
    };

    // Turn 2: finalize WITHOUT canceling the pre-hydrated sibling quote -> MUST hit 409 status 17!
    let step2 = rpc_call(
        &mut stdin,
        &mut reader,
        WorldRpcRequest::Step {
            session_id: sid,
            agent_reply: "Finalizing.".into(),
            tool_calls: vec![AgentToolCall {
                id: "tc-2".into(),
                name: "finalize_quote".into(),
                arguments: json!({ "quote_id": new_qid, "owner_id": owner_tax_id }),
            }],
            latency_ms: Some(10),
            kv_hit_rate: None,
        },
    )
    .await;
    match step2 {
        WorldRpcResponse::StepResult { tool_results, .. } => {
            assert!(!tool_results[0].ok);
            assert_eq!(tool_results[0].payload["status_code"], json!(17));
            assert_eq!(tool_results[0].payload["error_code"], json!("sibling_conflict"));
        }
        other => panic!("unexpected step2: {other:?}"),
    }

    drop(stdin);
    let _ = rpc_child.wait().await;
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[path = "campaign/mod.rs"]
mod campaign;
