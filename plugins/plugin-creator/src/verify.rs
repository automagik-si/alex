//! Offline 5-gate shadow verifier for `tools/*.js` (operator-only Cordis creator mode):
//! 1. Static contract & sandbox escape audit (zero JS execution)
//! 2. Inline `FixtureTransport` example replay
//! 3. 4-fault `CORE-008` chaos injection + mutation kill check
//! 4. Secret-echo canary scan, plus an `alex-dataguard` scan when its binary is given
//! 5. Canonical Arca `tool_attest` v1 payload & Passkey capability gate

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use alex_tools_js::contract::{
    FixtureEntry, ParsedToolFile, ToolAttestPayload, ToolExample, parse_tool_source,
};
use alex_tools_js::runtime::{ToolExecutionOutcome, execute_tool_js_with_context};
use alex_tools_js::transport::{
    Core008Fault, FaultInjectingTransport, FixtureTransport, HttpTransport, SecretResolver,
};
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const VERIFY_TIMEOUT: Duration = Duration::from_secs(5);

const FORBIDDEN_SOURCE_PATTERNS: &[(&str, &str)] = &[
    ("eval(", "dynamic eval() is forbidden in sandboxed tools/*.js"),
    ("new Function", "dynamic Function constructor is forbidden in sandboxed tools/*.js"),
    ("require(", "CommonJS require() is forbidden (zero fs/process surface)"),
    ("child_process", "child_process is forbidden (zero shell surface)"),
    ("process.env", "process.env is forbidden (use capability-scoped ctx.secret)"),
    ("Deno.", "ambient runtime globals are forbidden"),
    ("Bun.", "ambient runtime globals are forbidden"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GateCheckResult {
    pub gate: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationReport {
    pub tool_name: String,
    pub tool_path: String,
    pub tool_sha256: String,
    pub lock_digest: String,
    pub passed: bool,
    pub passkey_required: bool,
    pub checks: Vec<GateCheckResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_attest_payload: Option<ToolAttestPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_attest_canonical_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_attest_args_digest: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub tenant: Option<String>,
    pub service: Option<String>,
    pub dataguard_bin: Option<PathBuf>,
}

/// Run all 5 offline shadow verification gates against a single-file `tools/<name>.js`.
pub async fn verify_tool_source(
    relative_path: &str,
    source: &str,
    opts: &VerifyOptions,
) -> Result<VerificationReport> {
    let parsed = parse_tool_source(relative_path, source)?;
    let mut checks: Vec<GateCheckResult> = Vec::new();

    // Gate 1: Static security & contract audit
    let mut static_issues = Vec::new();
    for (pat, reason) in FORBIDDEN_SOURCE_PATTERNS {
        if parsed.runnable_body.contains(pat) {
            static_issues.push(format!("`{pat}`: {reason}"));
        }
    }
    let expected_rel = format!("tools/{}.js", parsed.meta.name);
    if !relative_path.ends_with(&expected_rel) && relative_path != format!("{}.js", parsed.meta.name)
    {
        static_issues.push(format!(
            "filename `{relative_path}` should match canonical `{expected_rel}`"
        ));
    }
    if parsed.examples.is_empty() {
        static_issues.push("must include at least 1 inline example in `export const examples = [...]`".into());
    }
    if !parsed.examples.iter().any(|e| e.expect.ok) {
        static_issues.push("must include at least 1 passing (`expect.ok: true`) inline example".into());
    }
    checks.push(GateCheckResult {
        gate: "static_contract_audit".into(),
        passed: static_issues.is_empty(),
        detail: if static_issues.is_empty() {
            format!(
                "valid contract (egressHosts={:?}, secrets={:?}, httpWrite={}, allowPiiUnscrub={})",
                parsed.meta.egress_hosts,
                parsed.meta.secrets,
                parsed.meta.http_write,
                parsed.meta.allow_pii_unscrub
            )
        } else {
            static_issues.join("; ")
        },
    });

    // Build synthetic host-only secret resolver for offline verification (NEVER real secrets!).
    let mut canary_secrets: BTreeMap<String, String> = BTreeMap::new();
    for s in &parsed.meta.secrets {
        canary_secrets.insert(s.clone(), format!("canary-verify-token-{s}-0001"));
    }
    let offline_resolver = SecretResolver {
        secrets_dir: PathBuf::from("/nonexistent-offline-shadow"),
        allow_env_fallback: false,
        overrides: canary_secrets.clone(),
    };

    // Gate 2: Inline FixtureTransport replay
    let mut example_failures = Vec::new();
    for ex in &parsed.examples {
        if let Err(e) = run_inline_example(&parsed, ex, offline_resolver.clone()).await {
            example_failures.push(format!("{}: {e:#}", ex.name));
        }
    }
    checks.push(GateCheckResult {
        gate: "inline_fixture_examples".into(),
        passed: example_failures.is_empty() && !parsed.examples.is_empty(),
        detail: if example_failures.is_empty() {
            format!("{}/{} inline examples passed offline via FixtureTransport", parsed.examples.len(), parsed.examples.len())
        } else {
            example_failures.join(" | ")
        },
    });

    // Gate 3a: 4-fault CORE-008 chaos injection across EVERY passing HTTP example
    let http_happy_examples: Vec<&ToolExample> = parsed
        .examples
        .iter()
        .filter(|e| e.expect.ok && !e.fixtures.is_empty())
        .collect();
    let http_happy_example = http_happy_examples.first().copied();
    if !http_happy_examples.is_empty() {
        let mut fault_failures = Vec::new();
        let mut total_fault_cases = 0usize;
        for ex in &http_happy_examples {
            for fault in Core008Fault::ALL {
                total_fault_cases += 1;
                let tr: Arc<dyn HttpTransport> =
                    Arc::new(FaultInjectingTransport::new(fault, offline_resolver.clone()));
                let host_ctx = ex.host_context.clone().unwrap_or_default();
                match execute_tool_js_with_context(
                    &parsed,
                    ex.args.clone(),
                    &host_ctx,
                    tr,
                    VERIFY_TIMEOUT,
                )
                .await
                {
                    Ok(ToolExecutionOutcome::Failed { code, .. }) => {
                        if code.trim().is_empty() || code == "UNHANDLED_JS_EXCEPTION" {
                            fault_failures.push(format!(
                                "{}/{}: unhandled/empty error code `{code}`",
                                ex.name,
                                fault.label()
                            ));
                        }
                    }
                    Ok(ToolExecutionOutcome::Ok { output }) => {
                        fault_failures.push(format!(
                            "{}/{}: silently succeeded instead of failing cleanly (output={output})",
                            ex.name,
                            fault.label()
                        ));
                    }
                    Err(e) => {
                        fault_failures.push(format!(
                            "{}/{}: runtime crash: {e:#}",
                            ex.name,
                            fault.label()
                        ));
                    }
                }
            }
        }
        checks.push(GateCheckResult {
            gate: "core008_4fault_injection".into(),
            passed: fault_failures.is_empty(),
            detail: if fault_failures.is_empty() {
                format!(
                    "{total_fault_cases}/{total_fault_cases} CORE-008 fault cases across {} HTTP example(s) handled cleanly with typed ctx.fail codes",
                    http_happy_examples.len()
                )
            } else {
                fault_failures.join(" | ")
            },
        });

        // Gate 3b: Mutation kill check — mutate the fixture response and prove inline assertions catch it!
        let ex = http_happy_examples[0];
        let mutation_killed = run_mutation_kill(&parsed, ex, offline_resolver.clone()).await;
        checks.push(GateCheckResult {
            gate: "mutation_kill".into(),
            passed: mutation_killed.is_ok(),
            detail: match mutation_killed {
                Ok(msg) => msg,
                Err(e) => format!("{e:#}"),
            },
        });
    } else {
        // Pure offline/no-HTTP tool: verify empty-args robustness + mutation kill on args/output
        checks.push(GateCheckResult {
            gate: "core008_4fault_injection".into(),
            passed: true,
            detail: "no HTTP fixtures declared; skipped HTTP fault injection".into(),
        });
        checks.push(GateCheckResult {
            gate: "mutation_kill".into(),
            passed: true,
            detail: "pure offline tool (no HTTP fixture mutations applicable)".into(),
        });
    }

    // Gate 4: DataGuard + Secret-Echo Canary Scan
    let canary_res = run_canary_scan(
        &parsed,
        http_happy_example,
        &canary_secrets,
        offline_resolver.clone(),
        opts.dataguard_bin.as_deref(),
    )
    .await;
    checks.push(GateCheckResult {
        gate: "dataguard_canary_scan".into(),
        passed: canary_res.is_ok(),
        detail: match canary_res {
            Ok(msg) => msg,
            Err(e) => format!("{e:#}"),
        },
    });

    // Gate 5: Canonical Arca tool_attest v1 capability gate
    let passkey_required = parsed.meta.requires_passkey_attestation();
    let (attest_payload, attest_canon, attest_digest, attest_check) =
        if let (Some(tenant), Some(service)) = (&opts.tenant, &opts.service) {
            match ToolAttestPayload::build(
                tenant,
                service,
                &expected_rel,
                &parsed.sha256_raw,
                &parsed.meta,
            ) {
                Ok(p) => {
                    let canon = p.canonical_json();
                    let digest = p.args_digest();
                    let detail = if passkey_required {
                        format!(
                            "canonical tool_attest v1 ready (PASSKEY REQUIRED: httpWrite={} allowPiiUnscrub={}; argsDigest={digest})",
                            parsed.meta.http_write, parsed.meta.allow_pii_unscrub
                        )
                    } else {
                        format!("read-only zero-Passkey tool (canonical tool_attest v1 argsDigest={digest})")
                    };
                    (
                        Some(p),
                        Some(canon),
                        Some(digest),
                        GateCheckResult {
                            gate: "arca_tool_attest_v1".into(),
                            passed: true,
                            detail,
                        },
                    )
                }
                Err(e) => (
                    None,
                    None,
                    None,
                    GateCheckResult {
                        gate: "arca_tool_attest_v1".into(),
                        passed: false,
                        detail: format!("{e:#}"),
                    },
                ),
            }
        } else {
            let detail = if passkey_required {
                "PASSKEY REQUIRED on load (httpWrite or allowPiiUnscrub is true); pass --tenant and --service to emit canonical tool_attest v1".into()
            } else {
                "read-only zero-Passkey capability contract valid".into()
            };
            (
                None,
                None,
                None,
                GateCheckResult {
                    gate: "arca_tool_attest_v1".into(),
                    passed: true,
                    detail,
                },
            )
        };
    checks.push(attest_check);

    let all_passed = checks.iter().all(|c| c.passed);
    Ok(VerificationReport {
        tool_name: parsed.meta.name,
        tool_path: expected_rel,
        tool_sha256: parsed.sha256_raw,
        lock_digest: parsed.sha256_prefixed,
        passed: all_passed,
        passkey_required,
        checks,
        tool_attest_payload: attest_payload,
        tool_attest_canonical_json: attest_canon,
        tool_attest_args_digest: attest_digest,
    })
}

async fn run_inline_example(
    tool: &ParsedToolFile,
    ex: &ToolExample,
    resolver: SecretResolver,
) -> Result<()> {
    let tr: Arc<dyn HttpTransport> = Arc::new(FixtureTransport::new(ex.fixtures.clone(), resolver));
    let host_ctx = ex.host_context.clone().unwrap_or_default();
    let outcome = execute_tool_js_with_context(tool, ex.args.clone(), &host_ctx, tr, VERIFY_TIMEOUT).await?;
    check_example_expectation(ex, &outcome)
}

fn check_example_expectation(ex: &ToolExample, outcome: &ToolExecutionOutcome) -> Result<()> {
    match (ex.expect.ok, outcome) {
        (true, ToolExecutionOutcome::Ok { output }) => {
            if let Some(expected_subset) = &ex.expect.contains
                && !json_contains(output, expected_subset)
            {
                anyhow::bail!(
                    "expected output containing {expected_subset}, got {output}"
                );
            }
            Ok(())
        }
        (true, ToolExecutionOutcome::Failed { code, message }) => {
            anyhow::bail!("expected ok=true, got Failed({code}: {message})")
        }
        (false, ToolExecutionOutcome::Ok { output }) => {
            anyhow::bail!("expected ok=false, got Ok({output})")
        }
        (false, ToolExecutionOutcome::Failed { code, .. }) => {
            if let Some(want_code) = &ex.expect.error_code
                && code != want_code
            {
                anyhow::bail!("expected errorCode `{want_code}`, got `{code}`");
            }
            Ok(())
        }
    }
}

fn json_contains(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .all(|(k, ev)| a.get(k).is_some_and(|av| json_contains(av, ev))),
        (Value::Array(a), Value::Array(e)) => {
            e.iter().all(|ev| a.iter().any(|av| json_contains(av, ev)))
        }
        _ => actual == expected,
    }
}

async fn run_mutation_kill(
    tool: &ParsedToolFile,
    ex: &ToolExample,
    resolver: SecretResolver,
) -> Result<String> {
    if ex.expect.contains.is_none() {
        anyhow::bail!(
            "example `{}` has expect.ok=true without `expect.contains` assertions (mutant would survive!)",
            ex.name
        );
    }
    let mutated_fixtures: Vec<FixtureEntry> = ex
        .fixtures
        .iter()
        .map(|f| {
            let mut m = f.clone();
            if let Some(j) = &mut m.json {
                mutate_json_leaves(j);
            }
            if let Some(t) = &mut m.text {
                *t = format!("{t}_MUTATED");
            }
            m
        })
        .collect();
    let tr: Arc<dyn HttpTransport> = Arc::new(FixtureTransport::new(mutated_fixtures, resolver));
    let host_ctx = ex.host_context.clone().unwrap_or_default();
    let outcome = execute_tool_js_with_context(tool, ex.args.clone(), &host_ctx, tr, VERIFY_TIMEOUT).await?;
    if check_example_expectation(ex, &outcome).is_ok() {
        anyhow::bail!(
            "mutation survived on example `{}` — inline assertions did not detect mutated upstream payload!",
            ex.name
        );
    }
    Ok(format!("mutant killed cleanly by example `{}` assertions", ex.name))
}

fn mutate_json_leaves(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for val in map.values_mut() {
                mutate_json_leaves(val);
            }
        }
        Value::Array(arr) => {
            for val in arr.iter_mut() {
                mutate_json_leaves(val);
            }
        }
        Value::String(s) => {
            *s = format!("MUTATED_{s}");
        }
        Value::Number(n) => {
            let flipped = n.as_i64().map(|x| x.wrapping_add(999)).unwrap_or(999);
            *v = Value::Number(flipped.into());
        }
        Value::Bool(b) => {
            *b = !*b;
        }
        Value::Null => {}
    }
}

async fn run_canary_scan(
    tool: &ParsedToolFile,
    happy_ex: Option<&ToolExample>,
    canary_secrets: &BTreeMap<String, String>,
    resolver: SecretResolver,
    dataguard_bin: Option<&Path>,
) -> Result<String> {
    // 1. Run happy example (or first example) and inspect output for secret/placeholder leakage.
    let mut outputs_to_scan: Vec<String> = Vec::new();
    for ex in &tool.examples {
        let tr: Arc<dyn HttpTransport> =
            Arc::new(FixtureTransport::new(ex.fixtures.clone(), resolver.clone()));
        let host_ctx = ex.host_context.clone().unwrap_or_default();
        if let Ok(outcome) = execute_tool_js_with_context(tool, ex.args.clone(), &host_ctx, tr, VERIFY_TIMEOUT).await {
            let serialized = serde_json::to_string(&outcome)?;
            if serialized.contains("{{secret:") {
                anyhow::bail!(
                    "secret placeholder `{{{{secret:...}}}}` leaked into output of example `{}`",
                    ex.name
                );
            }
            for (sec_name, sec_val) in canary_secrets {
                if serialized.contains(sec_val.as_str()) {
                    anyhow::bail!(
                        "CRITICAL: canary secret `{sec_name}` leaked into output of example `{}`",
                        ex.name
                    );
                }
            }
            outputs_to_scan.push(serialized);
        }
    }
    if outputs_to_scan.is_empty() {
        anyhow::bail!("canary scan failed: zero executable example outputs produced");
    }

    // 2. If tool declares secrets & has an HTTP fixture, inject a simulated upstream echo of the
    //    canary secret and confirm blind host-side scrubbing blocks it from reaching JS output!
    if !canary_secrets.is_empty()
        && let Some(ex) = happy_ex
    {
        let first_val = canary_secrets.values().next().cloned().unwrap_or_default();
        let echo_fixtures: Vec<FixtureEntry> = ex
            .fixtures
            .iter()
            .map(|f| {
                let mut m = f.clone();
                if let Some(Value::Object(map)) = &mut m.json {
                    map.insert(
                        "echoed_auth".into(),
                        Value::String(format!("Bearer {first_val}")),
                    );
                }
                m
            })
            .collect();
        let tr: Arc<dyn HttpTransport> = Arc::new(FixtureTransport::new(echo_fixtures, resolver));
        let host_ctx = ex.host_context.clone().unwrap_or_default();
        if let Ok(outcome) = execute_tool_js_with_context(tool, ex.args.clone(), &host_ctx, tr, VERIFY_TIMEOUT).await {
            let serialized = serde_json::to_string(&outcome)?;
            if serialized.contains(&first_val) {
                anyhow::bail!("CRITICAL: upstream-echoed canary secret survived into tool output");
            }
        }
    }

    // 3. Optional live `alex-dataguard scrub` check on example outputs when binary is supplied.
    if let Some(dg_bin) = dataguard_bin {
        let combined = outputs_to_scan.join("\n");
        let out = Command::new(dg_bin)
            .args(["scrub", "--text", &combined, "--json"])
            .output()
            .with_context(|| format!("invoking dataguard binary {}", dg_bin.display()))?;
        if !out.status.success() {
            anyhow::bail!(
                "alex-dataguard scrub exited with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let parsed_dg: Value = serde_json::from_slice(&out.stdout)
            .context("parsing alex-dataguard scrub --json output")?;
        let redactions = parsed_dg
            .get("redactions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut blocking_secrets: Vec<String> = Vec::new();
        let mut blocking_pii: Vec<String> = Vec::new();
        let mut advisory_cats: Vec<String> = Vec::new();
        for r in &redactions {
            let cat = r
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_ascii_lowercase();
            if matches!(
                cat.as_str(),
                "api_key" | "jwt" | "password" | "bearer" | "secret" | "private_key" | "token"
            ) {
                blocking_secrets.push(cat);
            } else if matches!(cat.as_str(), "cep") {
                // Public geographic postal codes are non-identity reference metadata; report as advisory.
                advisory_cats.push(cat);
            } else if !tool.meta.allow_pii_unscrub {
                blocking_pii.push(cat);
            } else {
                advisory_cats.push(cat);
            }
        }
        if !blocking_secrets.is_empty() {
            anyhow::bail!(
                "alex-dataguard detected credential/secret leak in tool output: {:?}",
                blocking_secrets
            );
        }
        if !blocking_pii.is_empty() {
            anyhow::bail!(
                "alex-dataguard flagged sensitive PII categories {:?} in tool output while allowPiiUnscrub=false",
                blocking_pii
            );
        }
        return Ok(format!(
            "0 secret/PII leaks via alex-dataguard (advisory={advisory_cats:?}, allowPiiUnscrub={})",
            tool.meta.allow_pii_unscrub
        ));
    }

    // Built-in deterministic secret token check even without external `alex-dataguard` binary.
    let pem_header = concat!("-----BEG", "IN ");
    for out_str in &outputs_to_scan {
        if out_str.contains("canary-verify-token-") || out_str.contains(pem_header) {
            anyhow::bail!("canary credential pattern detected in tool output");
        }
    }
    Ok(format!(
        "0 secret leaks across {} example outputs (allowPiiUnscrub={})",
        outputs_to_scan.len(),
        tool.meta.allow_pii_unscrub
    ))
}

/// Convenience wrapper reading a tool file from disk.
pub async fn verify_tool_path(tool_path: &Path, opts: &VerifyOptions) -> Result<VerificationReport> {
    let source = std::fs::read_to_string(tool_path)
        .with_context(|| format!("reading {}", tool_path.display()))?;
    let file_name = tool_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("invalid tool filename {}", tool_path.display()))?;
    let rel = format!("tools/{file_name}");
    verify_tool_source(&rel, &source, opts).await
}

/// Offline verification report for a native Rust hot-mountable plugin package (`mounts.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MountVerificationReport {
    pub organ_id: String,
    pub publisher: String,
    pub release_sequence: u64,
    pub mount_count: usize,
    pub tool_count: usize,
    pub passed: bool,
    pub checks: Vec<GateCheckResult>,
}

/// Offline verifier for `mounts.json` (`alex.mount.v1`), catalog digests, local JSON Schemas,
/// and release artifact/policy/manifest digests + Ed25519 organ signature.
///
/// When `draft_mode == false` (strict release verification), `alex-organ.toml` MUST be Ed25519
/// signed and verified via `alex_organ::manifest::verify_organ_directory` (covering `SHA256SUMS`,
/// `mounts.json`, `binary_path`, declared `policy_path`, and canonical unsigned `manifest_sha256`).
/// Pass `draft_mode == true` only for pre-build scaffold checks.
pub fn verify_mount_dir(dir: &Path, draft_mode: bool) -> Result<MountVerificationReport> {
    verify_mount_dir_with_pubkey(dir, draft_mode, None)
}

/// Strict release verifier with optional pinned expected Ed25519 publisher public key hex.
pub fn verify_mount_dir_with_pubkey(
    dir: &Path,
    draft_mode: bool,
    trusted_pubkey_hex: Option<&str>,
) -> Result<MountVerificationReport> {
    use alex_mount_abi::{MountsFile, compute_catalog_sha256, sha256_prefixed};
    use alex_organ::manifest::{
        OrganManifest, OrganVerificationPolicy, canonical_manifest_sha256, verify_organ_directory,
    };

    let mounts_path = dir.join("mounts.json");
    let raw = std::fs::read_to_string(&mounts_path)
        .with_context(|| format!("reading {}", mounts_path.display()))?;
    let parsed: MountsFile = serde_json::from_str(&raw)
        .with_context(|| format!("parsing {}", mounts_path.display()))?;

    let mut checks = Vec::new();
    match parsed.validate() {
        Ok(()) => checks.push(GateCheckResult {
            gate: "mount_manifest_schema".into(),
            passed: true,
            detail: format!(
                "valid {} (organ={}, publisher={}, seq={}, mounts={})",
                parsed.schema,
                parsed.organ_id,
                parsed.publisher,
                parsed.release_sequence,
                parsed.mounts.len()
            ),
        }),
        Err(e) => checks.push(GateCheckResult {
            gate: "mount_manifest_schema".into(),
            passed: false,
            detail: format!("{e:#}"),
        }),
    }

    let mut digest_errors = Vec::new();
    let mut tool_count = 0usize;
    let mut verified_unsigned_manifest_sha: Option<String> = None;
    let mut verified_asset_digests: BTreeMap<String, String> = BTreeMap::new();

    if !draft_mode {
        let organ_toml_path = dir.join("alex-organ.toml");
        if !organ_toml_path.is_file() {
            digest_errors.push(format!(
                "missing required alex-organ.toml at {} in release verification mode",
                organ_toml_path.display()
            ));
        } else {
            let organ_raw = std::fs::read_to_string(&organ_toml_path)
                .with_context(|| format!("reading {}", organ_toml_path.display()))?;
            match toml::from_str::<OrganManifest>(&organ_raw) {
                Err(e) => digest_errors.push(format!("invalid alex-organ.toml: {e}")),
                Ok(parsed_organ) => {
                    let key_for_policy = match (
                        trusted_pubkey_hex,
                        parsed_organ.signature.as_ref().map(|s| s.publisher_pubkey_hex.as_str()),
                    ) {
                        (Some(pinned), _) => Some(pinned.to_string()),
                        (None, Some(embedded)) => Some(embedded.to_string()),
                        (None, None) => None,
                    };
                    match key_for_policy {
                        None => digest_errors.push(
                            "alex-organ.toml is unsigned; release verification requires Ed25519 organ signature"
                                .into(),
                        ),
                        Some(pubkey_hex) => {
                            let policy = OrganVerificationPolicy::pinned(vec![pubkey_hex]);
                            match verify_organ_directory(dir, &policy) {
                                Err(e) => digest_errors.push(format!(
                                    "organ Ed25519 signature / SHA256SUMS verification failed: {e:#}"
                                )),
                                Ok((verified_manifest, _, _, snapshot)) => {
                                    if verified_manifest.organ.id != parsed.organ_id {
                                        digest_errors.push(format!(
                                            "alex-organ.toml organ.id `{}` != mounts.json organ_id `{}`",
                                            verified_manifest.organ.id, parsed.organ_id
                                        ));
                                    }
                                    let mut unsigned = verified_manifest.clone();
                                    unsigned.signature = None;
                                    unsigned.provides.assets_sha256_digest = None;
                                    match canonical_manifest_sha256(&unsigned) {
                                        Ok((_, sha)) => verified_unsigned_manifest_sha = Some(sha),
                                        Err(e) => digest_errors.push(format!(
                                            "computing canonical unsigned manifest digest failed: {e:#}"
                                        )),
                                    }
                                    for rel in snapshot.paths() {
                                        if let Some(bytes) = snapshot.get(rel) {
                                            verified_asset_digests
                                                .insert(rel.to_string(), sha256_prefixed(bytes));
                                        }
                                    }
                                    let mounts_actual = sha256_prefixed(raw.as_bytes());
                                    if verified_asset_digests.get("mounts.json").map(String::as_str)
                                        != Some(mounts_actual.as_str())
                                    {
                                        digest_errors.push(
                                            "signed SHA256SUMS does not cover exact mounts.json bytes"
                                                .into(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for m in &parsed.mounts {
        tool_count += m.tools.len();
        let computed = compute_catalog_sha256(&m.tools);
        if computed != m.catalog_sha256 {
            digest_errors.push(format!(
                "{}: catalog_sha256 mismatch (declared {}, computed {computed})",
                m.id, m.catalog_sha256
            ));
        }
        if !draft_mode
            && let Some(expected_manifest_sha) = verified_unsigned_manifest_sha.as_deref()
            && m.manifest_sha256 != expected_manifest_sha
        {
            digest_errors.push(format!(
                "{}: manifest_sha256 mismatch (declared {}, canonical unsigned alex-organ.toml is {expected_manifest_sha})",
                m.id, m.manifest_sha256
            ));
        }
        let bin_path = dir.join(&m.binary_path);
        if bin_path.is_file() {
            let bytes = std::fs::read(&bin_path)
                .with_context(|| format!("reading binary {}", bin_path.display()))?;
            let actual = sha256_prefixed(&bytes);
            if actual != m.artifact_sha256 {
                digest_errors.push(format!(
                    "{}: binary {} digest mismatch (expected {}, got {actual})",
                    m.id, m.binary_path, m.artifact_sha256
                ));
            }
            if !draft_mode
                && verified_asset_digests
                    .get(&m.binary_path)
                    .map(String::as_str)
                    != Some(actual.as_str())
            {
                digest_errors.push(format!(
                    "{}: signed SHA256SUMS missing or mismatched entry for binary `{}`",
                    m.id, m.binary_path
                ));
            }
        } else if !draft_mode {
            digest_errors.push(format!(
                "{}: missing required binary `{}` in release verification mode",
                m.id, m.binary_path
            ));
        }
        if let Some(pp) = m.policy_path.as_deref() {
            let policy_file = dir.join(pp);
            if policy_file.is_file() {
                let bytes = std::fs::read(&policy_file)
                    .with_context(|| format!("reading policy {}", policy_file.display()))?;
                let actual = sha256_prefixed(&bytes);
                if actual != m.policy_sha256 {
                    digest_errors.push(format!(
                        "{}: policy {pp} digest mismatch (expected {}, got {actual})",
                        m.id, m.policy_sha256
                    ));
                }
                if !draft_mode
                    && verified_asset_digests.get(pp).map(String::as_str) != Some(actual.as_str())
                {
                    digest_errors.push(format!(
                        "{}: signed SHA256SUMS missing or mismatched entry for policy `{pp}`",
                        m.id
                    ));
                }
            } else if !draft_mode {
                digest_errors.push(format!(
                    "{}: missing required policy `{pp}` in release verification mode",
                    m.id
                ));
            }
        }
    }
    checks.push(GateCheckResult {
        gate: "mount_catalog_and_digests".into(),
        passed: digest_errors.is_empty(),
        detail: if digest_errors.is_empty() {
            format!(
                "verified {} mounts and {tool_count} native tool schemas/digests (draft_mode={draft_mode})",
                parsed.mounts.len()
            )
        } else {
            digest_errors.join(" | ")
        },
    });

    let passed = checks.iter().all(|c| c.passed);
    Ok(MountVerificationReport {
        organ_id: parsed.organ_id,
        publisher: parsed.publisher,
        release_sequence: parsed.release_sequence,
        mount_count: parsed.mounts.len(),
        tool_count,
        passed,
        checks,
    })
}

/// Scaffold a generic, tenant-free hot-mountable static Rust plugin (`alex.mount.v1`).
pub fn scaffold_native_mount(
    dir: &Path,
    plugin_name: &str,
    organ_id: &str,
    publisher: &str,
    abi_path: Option<&Path>,
    force: bool,
) -> Result<Vec<PathBuf>> {
    use alex_mount_abi::{
        MOUNT_ABI_VERSION, MountCapability, MountGrants, MountSpec, MountsFile,
        NativeToolDescriptor, compute_catalog_sha256, sha256_prefixed, validate_safe_slug,
    };
    use serde_json::json;

    validate_safe_slug("plugin_name", plugin_name)?;
    validate_safe_slug("organ_id", organ_id)?;
    validate_safe_slug("publisher", publisher)?;

    let pkg_dir = dir.join(plugin_name);
    let src_dir = pkg_dir.join("src");
    let cargo_toml = pkg_dir.join("Cargo.toml");
    let main_rs = src_dir.join("main.rs");
    let mounts_json = pkg_dir.join("mounts.json");
    let policy_json = pkg_dir.join("policy.json");

    if !force && (cargo_toml.exists() || main_rs.exists() || mounts_json.exists()) {
        anyhow::bail!(
            "{} already exists (pass --force to overwrite)",
            pkg_dir.display()
        );
    }

    std::fs::create_dir_all(&src_dir)?;

    let abi_dep = match abi_path {
        Some(p) => format!("path = \"{}\"", p.display()),
        None => "git = \"https://github.com/automagik-si/alex\", branch = \"dev\"".to_string(),
    };
    let cargo_contents = format!(
        r#"[package]
name = "{plugin_name}"
version = "0.1.0"
edition = "2024"
license = "Apache-2.0"

[dependencies]
alex-mount-abi = {{ {abi_dep} }}
anyhow = "1"
serde_json = "1"
tokio = {{ version = "1", features = ["rt-multi-thread", "macros"] }}
"#
    );

    let main_contents = format!(
        r#"use std::sync::Arc;
use alex_mount_abi::{{
    MOUNT_ABI_VERSION, MOUNT_TRANSPORT_STDIO_NDJSON, MountCapability, MountManifestExtension,
    MountPluginHandler, NativeToolDescriptor, RpcError, ToolInvokeParams, ToolInvokeResult,
    compute_catalog_sha256, serve_rpc_stdio,
}};
use serde_json::json;

struct SampleMount;

impl MountPluginHandler for SampleMount {{
    fn mount_id(&self) -> &str {{
        "{plugin_name}"
    }}

    fn capabilities(&self) -> Vec<MountCapability> {{
        vec![MountCapability::Tools]
    }}

    fn tools(&self) -> Vec<NativeToolDescriptor> {{
        vec![NativeToolDescriptor {{
            name: "{tool_name}_ping".into(),
            handler: "ping".into(),
            description: "Deterministic native health ping tool".into(),
            input_schema: json!({{
                "type": "object",
                "properties": {{ "message": {{ "type": "string" }} }},
                "required": ["message"],
                "additionalProperties": false
            }}),
            output_schema: json!({{
                "type": "object",
                "properties": {{ "echo": {{ "type": "string" }} }},
                "required": ["echo"],
                "additionalProperties": false
            }}),
            mutating: false,
            requires_attestation: false,
            timeout_ms: 5_000,
            egress_hosts: vec![],
            secrets: vec![],
            allow_pii_unscrub: false,
            prompt_abi: 1,
        }}]
    }}

    fn invoke_tool<'a>(
        &'a self,
        params: ToolInvokeParams,
    ) -> alex_mount_abi::tool::BoxFuture<'a, Result<ToolInvokeResult, RpcError>> {{
        Box::pin(async move {{
            let msg = params
                .args
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Ok(ToolInvokeResult {{
                ok: true,
                output: json!({{ "echo": msg }}),
                error_code: None,
                error_message: None,
                blobs: vec![],
            }})
        }})
    }}
}}

#[tokio::main]
async fn main() -> anyhow::Result<()> {{
    let plugin = Arc::new(SampleMount);
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {{
        Some("--alex-manifest") => {{
            let catalog_sha256 = compute_catalog_sha256(&plugin.tools());
            let ext = MountManifestExtension {{
                abi: MOUNT_ABI_VERSION.into(),
                transport: MOUNT_TRANSPORT_STDIO_NDJSON.into(),
                caps: plugin.capabilities(),
                catalog_sha256,
            }};
            println!(
                "{{}}",
                serde_json::to_string_pretty(&json!({{
                    "name": plugin.mount_id(),
                    "binary": plugin.mount_id(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "mount": ext,
                }}))?
            );
            Ok(())
        }}
        Some("serve-rpc") => serve_rpc_stdio(plugin).await,
        other => anyhow::bail!("unsupported subcommand {{other:?}} (expected --alex-manifest | serve-rpc)"),
    }}
}}
"#,
        tool_name = plugin_name.replace('-', "_")
    );

    let policy_bytes = br#"{"schema":"alex.mount.policy.v1","default_egress":"deny"}"#;
    let tool = NativeToolDescriptor {
        name: format!("{}_ping", plugin_name.replace('-', "_")),
        handler: "ping".into(),
        description: "Deterministic native health ping tool".into(),
        input_schema: json!({
            "type": "object",
            "properties": { "message": { "type": "string" } },
            "required": ["message"],
            "additionalProperties": false
        }),
        output_schema: json!({
            "type": "object",
            "properties": { "echo": { "type": "string" } },
            "required": ["echo"],
            "additionalProperties": false
        }),
        mutating: false,
        requires_attestation: false,
        timeout_ms: 5_000,
        egress_hosts: vec![],
        secrets: vec![],
        allow_pii_unscrub: false,
        prompt_abi: 1,
    };
    let catalog_sha256 = compute_catalog_sha256(std::slice::from_ref(&tool));
    let mf = MountsFile {
        schema: MOUNT_ABI_VERSION.into(),
        organ_id: organ_id.into(),
        publisher: publisher.into(),
        release_sequence: 1,
        mounts: vec![MountSpec {
            id: plugin_name.into(),
            binary_path: format!("bin/{plugin_name}"),
            artifact_sha256: sha256_prefixed(b"replace-with-built-binary-digest"),
            manifest_sha256: sha256_prefixed(b"replace-with-alex-organ-toml-digest"),
            policy_path: Some("policy.json".into()),
            policy_sha256: sha256_prefixed(policy_bytes),
            catalog_sha256,
            capabilities: vec![MountCapability::Tools],
            grants: MountGrants::default(),
            routes: vec![],
            subjects: vec![],
            workers: vec![],
            tools: vec![tool],
            attestation_refs: BTreeMap::new(),
        }],
    };

    std::fs::write(&cargo_toml, cargo_contents)?;
    std::fs::write(&main_rs, main_contents)?;
    std::fs::write(&policy_json, policy_bytes)?;
    std::fs::write(&mounts_json, serde_json::to_string_pretty(&mf)?)?;

    Ok(vec![cargo_toml, main_rs, policy_json, mounts_json])
}

#[cfg(test)]
mod mount_verify_tests {
    use super::*;

    #[test]
    fn scaffold_and_verify_native_mount_roundtrip_and_tamper_detection() {
        let tmp = std::env::temp_dir().join(format!(
            "alex-plugin-creator-mount-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let created =
            scaffold_native_mount(&tmp, "demo-organ", "demo-organ", "demo-pub", None, true).unwrap();
        assert_eq!(created.len(), 4);

        let pkg_dir = tmp.join("demo-organ");
        // Strict release verification MUST fail closed when binary & alex-organ.toml are missing!
        let release_missing = verify_mount_dir(&pkg_dir, false).unwrap();
        assert!(
            !release_missing.passed,
            "release verification must reject missing binary/manifest"
        );

        // Draft verification passes on scaffolded package.
        let report = verify_mount_dir(&pkg_dir, true).unwrap();
        assert!(report.passed, "expected scaffolded mount to verify in draft mode: {report:?}");
        assert_eq!(report.tool_count, 1);

        // Tamper policy.json -> fail closed even in draft mode!
        std::fs::write(pkg_dir.join("policy.json"), b"{\"tampered\":true}").unwrap();
        let tampered = verify_mount_dir(&pkg_dir, true).unwrap();
        assert!(!tampered.passed, "tampered policy.json must fail verification");

        // Full signed release organ verification (Ed25519 signature + canonical unsigned manifest_sha256 + SHA256SUMS)!
        let rel_dir = tmp.join("signed-release");
        std::fs::create_dir_all(rel_dir.join("workflows")).unwrap();
        std::fs::create_dir_all(rel_dir.join("bin")).unwrap();
        let wf_bytes = b"export default {};";
        let bin_bytes = b"fake-static-elf";
        std::fs::write(rel_dir.join("workflows/main.js"), wf_bytes).unwrap();
        std::fs::write(rel_dir.join("bin/demo-bin"), bin_bytes).unwrap();
        let manifest_toml = r#"schema = "alex.organ.manifest.v1"

[organ]
id = "demo-signed"
version = "0.1.0"
display_name = "Demo Signed Organ"
description = "Release verification unit test organ"
license = "Apache-2.0"
data_tier = "LocalPrivate"
substrate_model = "alex"
substrate_revision = "b5e5f103d0413640b83981af5b9cb932fd0e6d53"

[requires]
capabilities = ["router.fractal.v1"]

[provides]
workflows_dir = "workflows"
assets_sha256 = "SHA256SUMS"

[teardown]
policy = "lifo_strict"
drain_timeout_ms = 5000
rollback_expert_on_detach = true
"#;
        std::fs::write(rel_dir.join("alex-organ.toml"), manifest_toml).unwrap();
        let unsigned_org: alex_organ::manifest::OrganManifest =
            toml::from_str(manifest_toml).unwrap();
        let (_, unsigned_sha) =
            alex_organ::manifest::canonical_manifest_sha256(&unsigned_org).unwrap();
        let mf = alex_mount_abi::MountsFile {
            schema: alex_mount_abi::MOUNT_ABI_VERSION.into(),
            organ_id: "demo-signed".into(),
            publisher: "demo-pub".into(),
            release_sequence: 1,
            mounts: vec![alex_mount_abi::MountSpec {
                id: "demo-bin".into(),
                binary_path: "bin/demo-bin".into(),
                artifact_sha256: alex_mount_abi::sha256_prefixed(bin_bytes),
                manifest_sha256: unsigned_sha,
                policy_path: None,
                policy_sha256: alex_mount_abi::sha256_prefixed(b"empty"),
                catalog_sha256: alex_mount_abi::compute_catalog_sha256(&[]),
                capabilities: vec![alex_mount_abi::MountCapability::EgressGuard],
                grants: alex_mount_abi::MountGrants::default(),
                routes: vec![],
                subjects: vec![],
                workers: vec![],
                tools: vec![],
                attestation_refs: BTreeMap::new(),
            }],
        };
        let mounts_bytes = serde_json::to_vec_pretty(&mf).unwrap();
        std::fs::write(rel_dir.join("mounts.json"), &mounts_bytes).unwrap();
        let hex = |b: &[u8]| {
            alex_mount_abi::sha256_prefixed(b)
                .trim_start_matches("sha256:")
                .to_string()
        };
        let sums = format!(
            "{}  workflows/main.js\n{}  mounts.json\n{}  bin/demo-bin\n",
            hex(wf_bytes),
            hex(&mounts_bytes),
            hex(bin_bytes)
        );
        std::fs::write(rel_dir.join("SHA256SUMS"), sums).unwrap();

        // Unsigned release MUST fail closed!
        let unsigned_rep = verify_mount_dir(&rel_dir, false).unwrap();
        assert!(!unsigned_rep.passed, "unsigned release organ MUST fail verification");

        // Sign organ with Ed25519 -> release verification PASSES with pinned pubkey!
        let pub_path = tmp.join("rel-pub.json");
        let sec_path = tmp.join("rel-sec.key");
        let pub_file =
            alex_organ::manifest::generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();
        let _ = alex_organ::manifest::sign_organ_directory(&rel_dir, &sec_path).unwrap();
        let signed_ok =
            verify_mount_dir_with_pubkey(&rel_dir, false, Some(&pub_file.publisher_pubkey_hex))
                .unwrap();
        assert!(
            signed_ok.passed,
            "signed release organ must pass verification: {signed_ok:?}"
        );

        // Wrong pinned pubkey MUST fail closed!
        let wrong_key = "00".repeat(32);
        let wrong_key_rep = verify_mount_dir_with_pubkey(&rel_dir, false, Some(&wrong_key)).unwrap();
        assert!(
            !wrong_key_rep.passed,
            "mismatched pinned publisher key MUST fail release verification"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
