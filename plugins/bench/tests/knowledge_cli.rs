//! End-to-end CLI integration tests for `alex-bench knowledge` (Exp K0).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_alex-bench"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "alex-bench-k0-cli-{tag}-{}-{}",
        std::process::id(),
        alex_protocol::utc_ms()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn manifest_registers_knowledge_qa_test_type_and_k0_scorer() {
    let out = bin().arg("--alex-manifest").output().expect("run --alex-manifest");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).expect("manifest JSON");

    let test_types: Vec<&str> = v["test_types"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(test_types.contains(&"knowledge_qa"), "manifest test_types={test_types:?}");

    let scorers: Vec<&str> = v["scorers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        scorers.contains(&"alex-bench.knowledge-k0"),
        "manifest scorers={scorers:?}"
    );
}

#[test]
fn knowledge_list_and_canary_and_verify_receipt_succeed_end_to_end() {
    let list_out = bin()
        .args(["knowledge", "list", "--json"])
        .output()
        .expect("run knowledge list --json");
    assert!(
        list_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let inv: Value = serde_json::from_slice(&list_out.stdout).expect("inventory JSON");
    assert_eq!(inv["datasets"].as_array().unwrap().len(), 5);
    assert_eq!(inv["pure_rust_brain_rlibs"].as_array().unwrap().len(), 9);
    assert_eq!(inv["boot_seed"], 20260926);

    let out_dir = temp_dir("canary");
    let canary_out = bin()
        .args([
            "knowledge",
            "canary",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run knowledge canary");
    assert!(
        canary_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&canary_out.stderr)
    );
    let report: Value = serde_json::from_slice(&canary_out.stdout).expect("canary JSON");
    assert_eq!(report["all_passed"], true);
    assert_eq!(report["empty_memory"]["qa_em_pct"], 0.0);
    assert_eq!(report["always_guess"]["fake_404"]["passed"], false);
    assert_eq!(report["always_guess"]["false_gap"]["contract_passed"], false);
    assert_eq!(report["grounded_oracle"]["qa_em_pct"], 100.0);
    assert_eq!(report["grounded_oracle"]["false_gap"]["scored_run_allowed"], false);
    assert_eq!(report["receipt_gate"]["receipt_gate_passed"], true);

    let receipt_path = out_dir.join("receipt.json");
    assert!(receipt_path.is_file());
    let verify_out = bin()
        .args(["verify-receipt", receipt_path.to_str().unwrap()])
        .output()
        .expect("run verify-receipt");
    assert!(
        verify_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn knowledge_cli_fails_closed_on_quarantined_scifact_and_locomo_public_board() {
    let dir = temp_dir("gates");

    // 1. SciFact verify-pin fails closed without --allow-quarantined-internal.
    let sf_pin = bin()
        .args(["knowledge", "verify-pin", "scifact", "--dir", dir.to_str().unwrap()])
        .output()
        .expect("run verify-pin scifact");
    assert!(!sf_pin.status.success());
    let stderr = String::from_utf8_lossy(&sf_pin.stderr);
    assert!(stderr.contains("QUARANTINED") && stderr.contains("#262"), "{stderr}");

    // 2. LoCoMo eval-offline with --public-board fails closed.
    let lc_preds = dir.join("locomo.jsonl");
    std::fs::write(&lc_preds, r#"{"id":"c1","prediction":"x","answer":"x"}"#).unwrap();
    let lc_pub = bin()
        .args([
            "knowledge",
            "eval-offline",
            "--dataset",
            "locomo",
            "--predictions",
            lc_preds.to_str().unwrap(),
            "--public-board",
        ])
        .output()
        .expect("run locomo eval-offline --public-board");
    assert!(!lc_pub.status.success());
    let lc_err = String::from_utf8_lossy(&lc_pub.stderr);
    assert!(lc_err.contains("non-commercial") || lc_err.contains("INTERNAL ONLY"), "{lc_err}");

    // 3. LongMemEval split-verify CLI works on synthetic input with --no-pin-check.
    let lme_in = dir.join("lme_syn.json");
    std::fs::write(
        &lme_in,
        r#"[
          {"question_id":"q1","question_type":"single-session-user","answer_session_ids":["s1"],"haystack_session_ids":["s1"],"haystack_sessions":[[{"role":"user","content":"alpha"}]]},
          {"question_id":"q2_abs","question_type":"single-session-user","answer_session_ids":["s1"],"haystack_session_ids":["s1"],"haystack_sessions":[[{"role":"user","content":"beta"}]]}
        ]"#,
    )
    .unwrap();
    let sv = bin()
        .args([
            "knowledge",
            "split-verify",
            "--dataset",
            "longmemeval_s",
            "--input",
            lme_in.to_str().unwrap(),
            "--no-pin-check",
            "--json",
        ])
        .output()
        .expect("run split-verify");
    assert!(sv.status.success(), "stderr: {}", String::from_utf8_lossy(&sv.stderr));
    let sv_json: Value = serde_json::from_slice(&sv.stdout).expect("split-verify JSON");
    assert_eq!(sv_json["total"], 2);
    assert_eq!(sv_json["component_count"], 1);
    assert_eq!(sv_json["entries"][0]["split"], sv_json["entries"][1]["split"]);

    let _ = std::fs::remove_dir_all(&dir);
}
