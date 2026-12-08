//! End-to-end tests for standalone Rust `alex-workflow` (embedded QuickJS-NG, zero Node/Bun/Python).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alex_workflow::catalog::{WorkflowCatalog, parse_static_meta};
use alex_workflow::protocol::{
    AgentCallRequest, MAX_PARENT_PROJECTION_BYTES, parse_agent_json_output, validate_json_schema,
    write_journal_and_project,
};
use alex_workflow::runtime::{WorkflowHost, execute_workflow_js};
use serde_json::{Value, json};

#[test]
fn static_meta_parses_without_evaluating_js_and_catalog_fails_closed_on_divergence() {
    let dir = std::env::temp_dir().join(format!("alex-wf-cat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let global_dir = dir.join("global");
    let proj_dir = dir.join("project");
    std::fs::create_dir_all(&global_dir).unwrap();
    std::fs::create_dir_all(&proj_dir).unwrap();

    let wf_same = r#"
export const meta = {
  name: 'council',
  description: 'Pressure-test a decision through independent lenses',
  whenToUse: 'Need multi-lens scrutiny',
  phases: [
    { title: 'Lenses', detail: 'parallel read-only lenses' },
    { title: 'Synthesis', detail: 'integrate findings' },
  ],
}
// Must NEVER execute during static discovery:
throw new Error('discovery must never execute JS!');
"#;
    let parsed = parse_static_meta(wf_same).expect("static meta");
    assert_eq!(parsed.name, "council");
    assert_eq!(parsed.phases.len(), 2);

    // Byte-identical across global & project -> deduplicates cleanly.
    std::fs::write(global_dir.join("council.js"), wf_same).unwrap();
    std::fs::write(proj_dir.join("council.js"), wf_same).unwrap();

    // Divergent bytes across global & project -> MUST fail closed!
    std::fs::write(
        global_dir.join("divergent.js"),
        "export const meta = { name: 'divergent', description: 'v1' }\nreturn { ok: true };\n",
    )
    .unwrap();
    std::fs::write(
        proj_dir.join("divergent.js"),
        "export const meta = { name: 'divergent', description: 'v2' }\nreturn { ok: false };\n",
    )
    .unwrap();

    let cat = WorkflowCatalog::discover_from_dirs(Some(&global_dir), Some(&proj_dir));
    assert_eq!(cat.list().len(), 1);
    assert_eq!(cat.list()[0].name, "council");
    assert_eq!(cat.list()[0].source.label(), "project");
    assert_eq!(cat.collisions().len(), 1);
    let err = cat.resolve("divergent").unwrap_err().to_string();
    assert!(err.contains("divergent workflow collision"), "{err}");

    let idx = cat.format_available_index().unwrap();
    assert!(idx.contains("<available_workflows>"));
    assert!(idx.contains("`council`"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn quickjs_executes_six_primitive_council_parallel_quorum_and_sandbox() {
    let script = r#"
export const meta = {
  name: 'council-test',
  description: 'Five-lens parallel quorum + synthesis test',
  phases: [{ title: 'Lenses' }, { title: 'Synthesis' }],
}

// 1) Verify strict QuickJS sandbox (zero Node/Bun/fs/net globals).
const sandboxOk = (typeof require === 'undefined') && (typeof process === 'undefined') && (typeof fetch === 'undefined');

// 2) Verify `args` is deeply frozen (cannot be mutated).
let argsFrozen = Object.isFrozen(args) && Object.isFrozen(args.nested);
try { args.nested.x = 999; } catch {}
argsFrozen = argsFrozen && args.nested.x === 1;

phase('Lenses');
log('Convening 3 parallel lenses');
const LENS_SCHEMA = {
  type: 'object',
  required: ['verdict', 'confidence'],
  properties: {
    verdict: { type: 'string', enum: ['support', 'oppose'] },
    confidence: { type: 'string', enum: ['low', 'medium', 'high'] },
  },
};
const lenses = ['arch', 'security', 'dissent'];
const raw = await parallel(
  lenses.map((k) => () => agent(`assess:${k}`, { label: `lens:${k}`, phase: 'Lenses', schema: LENS_SCHEMA }))
);
const responded = lenses.map((k, i) => ({ key: k, res: raw[i] })).filter((r) => r.res);

// 3) Verify waitAny race returns the fastest task first.
const fastest = await parallel([
  () => agent('slow', { label: 'slow' }),
  () => agent('fast', { label: 'fast' }),
], { waitAny: true });

// 4) Verify pipeline sequential composition.
phase('Synthesis');
const piped = await pipeline([
  async (v) => v + 10,
  async (v) => v * 2,
], 5);

return {
  ok: sandboxOk && argsFrozen && responded.length === 2,
  sandboxOk,
  argsFrozen,
  respondedCount: responded.length,
  fastest,
  piped,
};
"#;

    let phases = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let p_clone = phases.clone();
    let l_clone = logs.clone();

    let host = WorkflowHost {
        on_phase: Arc::new(move |t| p_clone.lock().unwrap().push(t)),
        on_log: Arc::new(move |m| l_clone.lock().unwrap().push(m)),
        on_agent: Arc::new(|req: AgentCallRequest| {
            Box::pin(async move {
                match req.prompt.as_str() {
                    "assess:arch" => {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        Ok(Some(json!({ "verdict": "support", "confidence": "high" })))
                    }
                    "assess:security" => {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        // Return fenced JSON string to verify automatic JSON extraction + schema check.
                        Ok(Some(Value::String(
                            "Here is my verdict:\n```json\n{\"verdict\":\"oppose\",\"confidence\":\"medium\"}\n```"
                                .into(),
                        )))
                    }
                    "assess:dissent" => {
                        // Schema violation (`invalid` not in enum) MUST degrade cleanly to null!
                        Ok(Some(json!({ "verdict": "invalid", "confidence": "high" })))
                    }
                    "slow" => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        Ok(Some(json!("slow-win")))
                    }
                    "fast" => {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                        Ok(Some(json!("fast-win")))
                    }
                    _ => Ok(None),
                }
            })
        }),
    };

    let t0 = Instant::now();
    let out = execute_workflow_js(script, json!({ "decision": "ship", "nested": { "x": 1 } }), host)
        .await
        .expect("workflow execution");
    let elapsed = t0.elapsed();

    assert_eq!(out["ok"], json!(true), "unexpected output: {out}");
    assert_eq!(out["sandboxOk"], json!(true));
    assert_eq!(out["argsFrozen"], json!(true));
    assert_eq!(out["respondedCount"], json!(2));
    assert_eq!(out["fastest"]["index"], json!(1));
    assert_eq!(out["fastest"]["value"], json!("fast-win"));
    assert_eq!(out["piped"], json!(30));
    assert_eq!(*phases.lock().unwrap(), vec!["Lenses".to_string(), "Synthesis".to_string()]);
    assert_eq!(*logs.lock().unwrap(), vec!["Convening 3 parallel lenses".to_string()]);
    // Real concurrency check: 2x60ms lenses + 15ms fast race should finish well under sequential 385ms.
    assert!(elapsed < Duration::from_millis(240), "parallel/waitAny took too long: {elapsed:?}");
}

#[test]
fn journal_writes_full_result_and_caps_parent_projection_at_20_kib() {
    let dir = std::env::temp_dir().join(format!("alex-wf-journal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let jpath = dir.join("run.json");
    let huge = json!({
        "ok": true,
        "decision": "proceed-with-conditions",
        "report": "x".repeat(40_000),
    });
    let (proj, written, truncated) =
        write_journal_and_project(&huge, Some(&jpath), MAX_PARENT_PROJECTION_BYTES).unwrap();
    assert!(truncated);
    assert_eq!(written.as_deref(), Some(jpath.as_path()));
    assert_eq!(proj["ok"], json!(true));
    assert_eq!(proj["decision"], json!("proceed-with-conditions"));
    let proj_bytes = serde_json::to_string(&proj).unwrap().len();
    assert!(proj_bytes <= MAX_PARENT_PROJECTION_BYTES, "projection too large: {proj_bytes}");
    let on_disk: Value = serde_json::from_str(&std::fs::read_to_string(&jpath).unwrap()).unwrap();
    assert_eq!(on_disk["report"].as_str().unwrap().len(), 40_000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn schema_validator_and_json_extractor_handle_edge_cases() {
    let parsed = parse_agent_json_output("note:\n```json\n{\"a\": 1}\n```\n").unwrap();
    assert_eq!(parsed, json!({"a": 1}));
    let schema = json!({"type": "object", "required": ["a"], "properties": {"a": {"type": "integer"}}});
    assert!(validate_json_schema(&schema, &parsed).is_ok());
    assert!(validate_json_schema(&schema, &json!({"a": "nope"})).is_err());
}

#[test]
fn all_candidate_workflows_parse_static_meta_and_compile_in_quickjs() {
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let dir = repo_root.join("benchmarks/workflows/candidates/workflows");
    let mut js_files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "js"))
        .collect();
    js_files.sort();
    assert!(js_files.len() >= 9, "expected >= 9 candidate workflows, got {}", js_files.len());

    let rt = rquickjs::Runtime::new().unwrap();
    let ctx = rquickjs::Context::full(&rt).unwrap();
    for path in &js_files {
        let src = std::fs::read_to_string(path).unwrap();
        let meta = parse_static_meta(&src)
            .unwrap_or_else(|| panic!("missing static export const meta in {}", path.display()));
        assert!(!meta.name.is_empty(), "empty meta.name in {}", path.display());
        assert!(!meta.description.is_empty(), "empty meta.description in {}", path.display());
        let body = alex_workflow::catalog::strip_export_meta(&src);
        ctx.with(|c| {
            let wrapper = format!(
                "(async function(args, agent, parallel, pipeline, phase, log) {{\n{body}\n}})"
            );
            let _: rquickjs::Function = c
                .eval(wrapper)
                .unwrap_or_else(|e| panic!("QuickJS compile failed for {}: {e}", path.display()));
        });
    }
}
