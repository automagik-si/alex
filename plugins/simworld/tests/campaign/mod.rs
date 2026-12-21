//! The process fixture speaks the app-server wire. It supplies no inference evidence.
use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

fn fixture(root: &Path) -> Value {
    let dist = root.join("distribution.json");
    fs::write(&dist, sample_distribution_json().to_string()).unwrap();
    let pop = root.join("population");
    let out = Command::new(env!("CARGO_BIN_EXE_alex-simworld"))
        .args(["population", "generate", "--dist"])
        .arg(dist)
        .arg("--out")
        .arg(&pop)
        .args(["--size", "100", "--seed", "20261211", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let people: Vec<Value> = fs::read_to_string(pop.join("citizens.v1.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|c| c["split"] == "train")
        .take(2)
        .collect();
    let scenarios = root.join(".alex/simworld/scenarios");
    fs::create_dir_all(&scenarios).unwrap();
    fs::write(
        root.join(".alex/simworld.toml"),
        r#"
enabled = true
[population]
enabled = true
population_dir = "population"
[simulated_apis]
enabled = true
mode = "override"
bundle_path = "api.json"
"#,
    )
    .unwrap();
    fs::write(root.join("api.json"),json!({
        "schema_version":"alex.simworld.simulated_api_bundle.v1","bundle_id":"items",
        "endpoints":[{"id":"create_item","tool_name":"create_item","tier":"fixed_fixture",
        "response_schema":{"type":"object","required":["id"],"properties":{"id":{"type":"string"}}},
        "fallback_response":{"id":""},"state_rules":{"create_entity":{
            "entity_type":"item","id_prefix":"I-","pin_id_path":"/id"}}}]
    }).to_string()).unwrap();
    fs::write(
        scenarios.join("example.json"),
        json!({
            "id":"example","split":"train","initial_user_message":"Start","max_turns":2,
            "persona":{"id":"visitor","scripted_turns":["Next"]},
            "hard_oracles":[{"kind":"must_not_contain","id":"private_gate","needle":"invalid"},
                {"kind":"must_contain","id":"private_goal","needle":"finished"}]
        })
        .to_string(),
    )
    .unwrap();
    let theses: Vec<_> = ["A", "B", "C"]
        .into_iter()
        .map(|id| {
            fs::write(root.join(id), format!("version-{id}")).unwrap();
            json!({"thesis_id":id,"label":id,"persona_ref":id,"harness_ref":"base",
            "interaction_policy_ref":"policy","generation":1,"parent_thesis_id":null})
        })
        .collect();
    fs::write(root.join("policy"), "Act").unwrap();
    fs::write(root.join("base"), "Respond").unwrap();
    let cases: Vec<_> = people
        .iter()
        .map(|c| {
            json!({"scenario_id":"example","citizen_id":c["citizen_id"],
        "seed":123,"goal":"Try a task","requires":{"age_min":c["age"]},
        "compliance_oracles":["private_gate"],"objective_oracles":["private_goal"]})
        })
        .collect();
    json!({"model":"fixture","theses":theses,"cases":cases,"tools":{"create_item":"Create item"},
        "retain_top":1,"replace_bottom":1})
}

fn invoke(root: &Path, plan: &Value, cards: bool) -> std::process::Output {
    fs::write(root.join("plan.json"), plan.to_string()).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_alex-simworld"));
    cmd.arg("campaign")
        .arg("--dir")
        .arg(root)
        .arg("--plan")
        .arg(root.join("plan.json"))
        .env("ALEX_HOME", root.join("isolated"));
    if cards {
        cmd.arg("--cards-only");
    } else {
        cmd.arg("--state-dir")
            .arg(root.join("state"))
            .arg("--alex-serve")
            .arg(root.join("server"))
            .args(["--jobs", "2", "--baseline", "C"]);
    }
    cmd.output().unwrap()
}

fn success(out: std::process::Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn paired_restart_restores_world_and_vetoes_an_objective_winner() {
    let root = unique_tmp_dir("campaign");
    let mut plan = fixture(&root);
    let home = root.join("isolated");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("SYSTEM.md"), "ambient-before-restart").unwrap();
    let server = root.join("server");
    fs::write(&server, include_str!("wire.py")).unwrap();
    fs::set_permissions(&server, fs::Permissions::from_mode(0o700)).unwrap();
    let cards = success(invoke(&root, &plan, true));
    assert_eq!(cards.as_array().unwrap().len(), 2);
    assert_ne!(cards[0]["pair_id"], cards[1]["pair_id"]);
    for key in [
        "tax_id",
        "birth_date",
        "full_name",
        "private_gate",
        "private_goal",
        "edge_flags",
    ] {
        assert!(!cards.to_string().contains(key));
    }
    let failure = invoke(&root, &plan, false);
    assert!(!failure.status.success());
    assert!(
        root.join("stopped").exists(),
        "{}",
        String::from_utf8_lossy(&failure.stderr)
    );
    assert!(failure.stdout.is_empty());
    let pending: Value =
        serde_json::from_slice(&fs::read(root.join("state/report.json")).unwrap()).unwrap();
    assert_eq!(pending["status"], "incomplete");
    assert_eq!(pending["rows"], json!([]));
    plan["theses"].as_array_mut().unwrap().reverse();
    plan["cases"].as_array_mut().unwrap().reverse();
    // A changed global prompt must affect neither resumed nor newly started episodes.
    fs::write(home.join("SYSTEM.md"), "ambient-after-restart").unwrap();
    let board = success(invoke(&root, &plan, false));
    assert_eq!(board["rankable"], false);
    assert!(board["kv_hit_rate"].is_null());
    assert_eq!(board["episodes"].as_array().unwrap().len(), 6);
    assert_eq!(board["rows"][0]["thesis_id"], "B");
    assert_eq!(board["rows"][0]["slot"], "retain");
    assert_eq!(board["rows"][2]["thesis_id"], "A");
    assert_eq!(board["rows"][2]["slot"], "replace");
    assert_eq!(board["rows"][2]["objective_passes"], 2);
    assert!(board["rows"][2]["rank"].is_null());
    assert_eq!(board["rows"][2]["tier"], "Disqualified");
    assert_eq!(board["rows"][0]["paired_delta_vs_baseline"], 1.0);
    assert_eq!(
        board["resolved_theses"][0]["ref_hashes"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let mut ids = std::collections::HashSet::new();
    for card in cards.as_array().unwrap() {
        let folder = root.join("state").join(
            card["pair_id"]
                .as_str()
                .unwrap()
                .trim_start_matches("sha256:"),
        );
        for index in 0..3 {
            let state: Value = serde_json::from_slice(
                &fs::read(folder.join(index.to_string()).join("state.json")).unwrap(),
            )
            .unwrap();
            assert!(ids.insert(state["episode_id"].clone()));
            let world = &state["snapshot"]["world"];
            assert_eq!(world["turns"].as_array().unwrap().len(), 2);
            let api = &world["api_state"]["state"];
            assert_eq!(api["call_seq"], 1);
            assert_eq!(api["entities"]["item"].as_object().unwrap().len(), 1);
            let profile = api["entities"]["citizen"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap();
            assert_eq!(profile["age"], card["card"]["age"]);
            assert_eq!(profile["city"], card["card"]["city"]);
        }
    }
    assert!(root.join("restored").exists());
    fs::write(root.join("finished"), "").unwrap();
    assert_eq!(success(invoke(&root, &plan, false)), board);
    fs::write(root.join("policy"), "changed").unwrap();
    assert!(!invoke(&root, &plan, false).status.success());
}

#[test]
fn reject_unsafe_references_and_incomplete_or_intersecting_groups() {
    let root = unique_tmp_dir("campaign-reject");
    let plan = fixture(&root);
    let outside = unique_tmp_dir("other").join("other");
    fs::write(&outside, "other").unwrap();
    symlink(&outside, root.join("link")).unwrap();
    for path in [outside.to_str().unwrap(), "link", ".alex/../base"] {
        let mut bad = plan.clone();
        bad["theses"][0]["persona_ref"] = json!(path);
        assert!(!invoke(&root, &bad, true).status.success());
    }
    for checks in [
        json!([]),
        json!(["unknown"]),
        json!(["private_gate"]),
        json!(["private_goal", "private_goal"]),
    ] {
        let mut bad = plan.clone();
        bad["cases"][0]["objective_oracles"] = checks;
        assert!(!invoke(&root, &bad, true).status.success());
    }
    let mut duplicate = plan.clone();
    duplicate["cases"][1] = plan["cases"][0].clone();
    assert!(!invoke(&root, &duplicate, true).status.success());
}
