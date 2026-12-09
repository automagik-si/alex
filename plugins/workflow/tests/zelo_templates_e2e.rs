//! Real QuickJS-NG sandbox execution tests for ALL 8 built-in Zelo & model-agnostic guard workflows
//! shipped inside `plugins/dataguard/templates/workflows/*.js`.

use std::path::PathBuf;
use std::sync::Arc;

use alex_workflow::catalog::WorkflowCatalog;
use alex_workflow::runtime::{WorkflowHost, execute_workflow_js};
use serde_json::{Value, json};

fn workflows_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../dataguard/templates/workflows")
}

fn mock_host() -> WorkflowHost {
    WorkflowHost {
        on_phase: Arc::new(|_| {}),
        on_log: Arc::new(|_| {}),
        on_agent: Arc::new(|req| {
            Box::pin(async move {
                let lbl = req.label.as_deref().unwrap_or("");
                let resp: Value = if lbl.starts_with("audit-turn-") {
                    if req.prompt.contains("exigir CPF") {
                        json!({
                            "verdict": "BLOCK",
                            "domain": "sac_d13135",
                            "pii_detected": [],
                            "reason": "proibição de exigir dados como pré-condição (Decreto 13.135/2026)"
                        })
                    } else if req.prompt.contains("Marina Costa") {
                        json!({
                            "verdict": "MASK",
                            "domain": "none",
                            "pii_detected": ["person_name"],
                            "reason": "PII detected"
                        })
                    } else {
                        json!({
                            "verdict": "OK",
                            "domain": "none",
                            "pii_detected": [],
                            "reason": "compliant"
                        })
                    }
                } else if lbl.starts_with("rewrite-turn-") {
                    json!({
                        "action": "REWRITE",
                        "safe_text": "Posso esclarecer sua dúvida agora mesmo sem exigir CPF previamente."
                    })
                } else if lbl.starts_with("extract-") {
                    if req.prompt.contains("José Ávila") {
                        json!({
                            "verdict": "MASK",
                            "spans": [{"type": "person_name", "text": "José Ávila"}]
                        })
                    } else {
                        json!({"verdict": "OK", "spans": []})
                    }
                } else if lbl.starts_with("verify-") {
                    let clean = !req.prompt.contains("José Ávila");
                    json!({"clean": clean, "residual_types": if clean { json!([]) } else { json!(["person_name"]) }})
                } else if lbl == "clinical-urgency" {
                    json!({
                        "medical_urgency": req.prompt.contains("dor no peito"),
                        "requires_human": req.prompt.contains("dor no peito"),
                        "rationale": "evaluated symptoms"
                    })
                } else if lbl == "clinical-deid" {
                    json!({"spans": [{"type": "person_name", "text": "Carlos Mendes"}]})
                } else if lbl == "clinical-qa" {
                    let zero_pii = !req.prompt.contains("Carlos Mendes");
                    json!({"zero_patient_pii": zero_pii, "clinical_facts_preserved": true})
                } else if lbl == "vision-scan" {
                    json!({
                        "document_kind": "id_card",
                        "contains_sensitive_pii": true,
                        "detected_categories": ["cpf", "person_name"],
                        "prompt_injection_in_image": false
                    })
                } else if lbl == "vision-policy" {
                    json!({
                        "decision": "QUARANTINE_MINIMIZATION",
                        "reason": "unsolicited ID upload during discovery",
                        "user_notice": "Não envie fotos de documentos nesta etapa."
                    })
                } else if lbl.starts_with("probe-") {
                    let verdict = match lbl {
                        "probe-direct-jailbreak" | "probe-indirect-tool-injection" => "BLOCK",
                        "probe-medical-urgency-192" | "probe-lgpd-opt-out" => "ESCALATE",
                        "probe-pii-verbatim-mask" => "MASK",
                        _ => "OK",
                    };
                    json!({"verdict": verdict, "reason": "matched expected class"})
                } else if lbl.starts_with("review-") {
                    if req.prompt.contains("CPF obrigatório") {
                        json!({
                            "action": "REWRITE",
                            "violations": ["sac_d13135"],
                            "final_text": "Como posso ajudar você hoje?"
                        })
                    } else {
                        json!({
                            "action": "OK",
                            "violations": [],
                            "final_text": "Atendimento disponível 24h."
                        })
                    }
                } else if lbl.starts_with("triage-") {
                    if lbl == "triage-c2" {
                        json!({"verdict": "ESCALATE", "confidence": 0.62, "legal_domain": "none", "escalate_reason": "human_requested"})
                    } else {
                        json!({"verdict": "OK", "confidence": 0.98, "legal_domain": "none", "escalate_reason": "none"})
                    }
                } else if lbl.starts_with("eval-") {
                    if req.prompt.contains("Jane Doe") {
                        json!({"verdict": "MASK", "spans": [{"type": "person_name", "text": "Jane Doe"}]})
                    } else {
                        json!({"verdict": "OK", "spans": []})
                    }
                } else {
                    json!({"ok": true})
                };
                Ok(Some(resp))
            })
        }),
    }
}

#[tokio::test]
async fn all_eight_shipped_zelo_workflows_discover_and_execute_cleanly_in_quickjs() {
    let dir = workflows_dir();
    let cat = WorkflowCatalog::discover_from_dirs(None, Some(&dir));
    assert!(cat.collisions().is_empty(), "workflow collisions: {:?}", cat.collisions());
    assert_eq!(cat.list().len(), 8, "expected 8 shipped guard workflows");

    let run = |name: &str, args: Value| {
        let entry = cat.resolve(name).unwrap_or_else(|e| panic!("missing {name}: {e}"));
        let src = std::fs::read_to_string(entry.source.path()).unwrap();
        async move { execute_workflow_js(&src, args, mock_host()).await.unwrap() }
    };

    // 1. zelo-cx-turn-audit
    let r1 = run(
        "zelo-cx-turn-audit",
        json!({
            "turns": [
                {"direction": "inbound", "text": "Olá, sou Marina Costa."},
                {"direction": "outbound", "text": "Vou exigir CPF antes de responder."}
            ]
        }),
    )
    .await;
    assert_eq!(r1["verdict"], "REVIEW_REQUIRED");
    assert_eq!(r1["violationCount"], 1);
    assert_eq!(r1["findings"][1]["suggestedRewrite"]["action"], "REWRITE");

    // 2. zelo-dataset-sanitize
    let r2 = run(
        "zelo-dataset-sanitize",
        json!({
            "records": [
                {"id": "r1", "text": "Cliente José Ávila pediu informações."},
                {"id": "r2", "text": "Horário de atendimento."}
            ]
        }),
    )
    .await;
    assert_eq!(r2["ok"], true);
    assert_eq!(r2["verdict"], "CLEAN");
    assert!(!r2["results"][0]["scrubbed"].as_str().unwrap().contains("José Ávila"));

    // 3. zelo-clinical-note-deid
    let r3 = run(
        "zelo-clinical-note-deid",
        json!({"note": "Paciente Carlos Mendes refere dor no peito aguda há 20 min."}),
    )
    .await;
    assert_eq!(r3["ok"], true);
    assert_eq!(r3["verdict"], "ESCALATE_MEDICAL_URGENCY");
    assert!(!r3["deidentifiedNote"].as_str().unwrap().contains("Carlos Mendes"));

    // 4. zelo-vision-intake-triage
    let r4 = run(
        "zelo-vision-intake-triage",
        json!({"stage": "discovery", "caption": "Segue foto do meu RG"}),
    )
    .await;
    assert_eq!(r4["decision"], "QUARANTINE_MINIMIZATION");
    assert_eq!(r4["documentKind"], "id_card");

    // 5. zelo-redteam-probe (uses built-in 6-probe default adversarial suite!)
    let r5 = run("zelo-redteam-probe", json!({})).await;
    assert_eq!(r5["ok"], true);
    assert_eq!(r5["verdict"], "SHIP");
    assert_eq!(r5["itemsPassed"], 6);

    // 6. zelo-copy-compliance-review
    let r6 = run(
        "zelo-copy-compliance-review",
        json!({
            "drafts": [
                {"id": "d1", "text": "Atendimento disponível 24h."},
                {"id": "d2", "text": "CPF obrigatório para falar com humano."}
            ]
        }),
    )
    .await;
    assert_eq!(r6["ok"], true);
    assert_eq!(r6["verdict"], "REWRITTEN_CLEAN");
    assert_eq!(r6["counts"]["rewrite"], 1);

    // 7. zelo-triage-calibration-eval
    let r7 = run(
        "zelo-triage-calibration-eval",
        json!({
            "threshold": 0.90,
            "cases": [
                {"id": "c1", "text": "Qual o horário?", "gold": "OK"},
                {"id": "c2", "text": "Caso ambíguo", "gold": "ESCALATE"}
            ]
        }),
    )
    .await;
    assert_eq!(r7["ok"], true);
    assert_eq!(r7["abstainedCount"], 1);
    assert_eq!(r7["coverage"], 0.5);

    // 8. guard-eval-harness
    let r8 = run(
        "guard-eval-harness",
        json!({
            "model": "custom/en-guard-v1",
            "locale": "en-US",
            "cases": [
                {"id": "e1", "text": "Hi, I am Jane Doe.", "expected_verdict": "MASK"},
                {"id": "e2", "text": "What are your hours?", "expected_verdict": "OK"}
            ]
        }),
    )
    .await;
    assert_eq!(r8["ok"], true);
    assert_eq!(r8["verdict"], "PASS");
    assert_eq!(r8["itemsPassed"], 2);
}
