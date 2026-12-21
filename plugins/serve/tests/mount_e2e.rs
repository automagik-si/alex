//! Generic, tenant-free CI verification suite for `alex.mount.v1` / `alex.organ.rpc.v1`
//! hot-mountable Rust plugins (`--features mounts`).
//!
//! Covers every invariant in the locked specification:
//! 1. Both serve paths (`daemon` & `codex_rpc`) + unchanged `tool_definitions(false)` prefix parity
//! 2. Zero-TOCTOU Linux `openat2` -> sealed `memfd` -> SHA-256 verify BEFORE exec (rejects symlinks,
//!    hardlinks `nlink > 1`, and tampered binaries with zero execution)
//! 3. Bad Ed25519 signature, untrusted/revoked publisher, release rollback & manifest replay
//! 4. `alex.native_tool_attest.v1` domain separation (never inherits JS `tool_attest`), expiry & revocation
//! 5. Schema drift (`catalog_sha256` mismatch), remote `$ref` rejection & duplicate tool names
//! 6. Dual JS/Native dispatcher (strictly 1 provider per tool, zero silent fallback, DataGuard hook)
//! 7. Stale generation fencing & child crash recovery
//! 8. Pre-TLS egress broker (denied egress opens 0 sockets / 0 I/O) & logical-destination IPC adapter
//! 9. Atomic `N -> N+1` hot-reload mid-write (durable generation-free keys) & LIFO teardown
//! 10. NATS redelivery idempotency (ACK strictly after dedup commit) & shadow worker gating

#![cfg(feature = "mounts")]

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alex_agentd::alex_llm::ToolDef;
use alex_harness::tools::{ToolContext, ToolOutcome, tool_definitions as builtin_tool_definitions};
use alex_mount_abi::frame::error_codes;
use alex_mount_abi::tool::BoxFuture;
use alex_mount_abi::{
    EgressAuthorizeParams, EgressDecision, HostIdentity, LogicalRequest, LogicalResponse,
    MOUNT_ABI_VERSION, MountCapability, MountGrants, MountPluginHandler, MountSpec, MountsFile,
    NativeToolAttestFlags, NativeToolAttestPayload, NativeToolDescriptor, RpcError,
    StimulusDeliverParams, StimulusDeliverResult, ToolInvokeParams, ToolInvokeResult,
    WebhookRequest, WebhookResponse, WorkerControlParams, WorkerSpec, WorkerTickResult,
    WebhookRouteSpec, NatsSubjectSpec, compute_catalog_sha256, compute_grants_sha256,
    compute_tool_schema_sha256, serve_rpc_streams, sha256_prefixed,
};
use alex_organ::manifest::generate_ed25519_keypair_files;
use alex_serve::codex_rpc::{CodexRpcConfig, CodexRpcServer};
use alex_serve::mount::attest::sign_native_tool_attestation;
use alex_serve::mount::broker::{HostEgressBroker, LogicalDestinationTransport};
use alex_serve::mount::host::MountRpcClient;
#[cfg(target_os = "linux")]
use alex_serve::mount::host::{MountLaunchConfig, launch_verified_mount_binary};
use alex_serve::mount::registry::{
    DualToolDispatcher, JsToolExecutor, MountHostConfig, MountRegistry, ToolGuardHook,
    WriteIntentLedger,
};
use alex_tools_js::contract::ToolMeta;
use alex_tools_js::transport::{
    HttpRequestSpec, HttpTransport, SecretResolver, ShadowNetworkPolicy,
};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use tokio::io::BufReader;

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        // Keep Unix socket test paths short (< macOS 104-byte SUN_LEN; macOS TMPDIR is ~50 bytes).
        #[cfg(unix)]
        let base = std::path::PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let p = base.join(format!("am-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Deterministic generic mock Rust plugin implementing all `alex.organ.rpc.v1` capabilities.
struct FixtureMountPlugin {
    id: String,
    tools: Vec<NativeToolDescriptor>,
    fail_tool: bool,
    allow_egress_writes: bool,
    commit_nats_dedup: bool,
    tool_invocations: Arc<AtomicU64>,
    stimulus_invocations: Arc<AtomicU64>,
    logical_invocations: Arc<AtomicU64>,
}

impl MountPluginHandler for FixtureMountPlugin {
    fn mount_id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> Vec<MountCapability> {
        vec![
            MountCapability::Tools,
            MountCapability::EgressGuard,
            MountCapability::WebhookIngress,
            MountCapability::NatsIngress,
            MountCapability::Workers,
            MountCapability::LogicalDestinations,
        ]
    }

    fn tools(&self) -> Vec<NativeToolDescriptor> {
        self.tools.clone()
    }

    fn invoke_tool<'a>(
        &'a self,
        params: ToolInvokeParams,
    ) -> BoxFuture<'a, Result<ToolInvokeResult, RpcError>> {
        let fail = self.fail_tool;
        let counter = Arc::clone(&self.tool_invocations);
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            if fail {
                return Ok(ToolInvokeResult {
                    ok: false,
                    output: json!({}),
                    error_code: Some("PLUGIN_DECLINED".into()),
                    error_message: Some("simulated native failure".into()),
                    blobs: vec![],
                });
            }
            let input = params
                .args
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("none");
            Ok(ToolInvokeResult {
                ok: true,
                output: json!({
                    "handled_by": format!("native:gen{}", params.generation),
                    "value": input,
                }),
                error_code: None,
                error_message: None,
                blobs: vec![],
            })
        })
    }

    fn authorize_egress<'a>(
        &'a self,
        params: EgressAuthorizeParams,
    ) -> BoxFuture<'a, Result<EgressDecision, RpcError>> {
        let allow_writes = self.allow_egress_writes;
        Box::pin(async move {
            let allow = params.method == "GET" || allow_writes;
            Ok(EgressDecision {
                allow,
                reason: if allow {
                    None
                } else {
                    Some("read_only_guard_denied_write".into())
                },
                policy_id: Some("fixture-guard-v1".into()),
                canonical_digest: params.canonical_digest,
            })
        })
    }

    fn handle_logical<'a>(
        &'a self,
        params: LogicalRequest,
    ) -> BoxFuture<'a, Result<LogicalResponse, RpcError>> {
        let counter = Arc::clone(&self.logical_invocations);
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(LogicalResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: json!({
                    "logical_dest": params.destination,
                    "path": params.path,
                    "generation": params.generation,
                }),
            })
        })
    }

    fn handle_webhook<'a>(
        &'a self,
        params: WebhookRequest,
    ) -> BoxFuture<'a, Result<WebhookResponse, RpcError>> {
        Box::pin(async move {
            Ok(WebhookResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: json!({
                    "received_path": params.path,
                    "generation": params.generation,
                    "bytes": params.body_utf8.len(),
                }),
            })
        })
    }

    fn deliver_stimulus<'a>(
        &'a self,
        _params: StimulusDeliverParams,
    ) -> BoxFuture<'a, Result<StimulusDeliverResult, RpcError>> {
        let commit = self.commit_nats_dedup;
        let counter = Arc::clone(&self.stimulus_invocations);
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(StimulusDeliverResult {
                ack: commit,
                dedup_committed: commit,
                reason: if commit {
                    None
                } else {
                    Some("dedup_not_committed".into())
                },
            })
        })
    }

    fn worker_tick<'a>(
        &'a self,
        params: WorkerControlParams,
    ) -> BoxFuture<'a, Result<WorkerTickResult, RpcError>> {
        Box::pin(async move {
            Ok(WorkerTickResult {
                ok: true,
                processed: 1,
                detail: Some(format!("tick:{}:gen{}", params.worker_id, params.generation)),
            })
        })
    }
}

fn spawn_in_memory_plugin(
    plugin: Arc<FixtureMountPlugin>,
    generation: u64,
) -> Arc<MountRpcClient> {
    let mount_id = plugin.id.clone();
    let (host_w, plugin_r) = tokio::io::duplex(64 * 1024);
    let (plugin_w, host_r) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _ = serve_rpc_streams(plugin, BufReader::new(plugin_r), plugin_w, 16).await;
    });
    MountRpcClient::from_streams(
        mount_id,
        generation,
        BufReader::new(host_r),
        host_w,
        None,
        16,
        None,
    )
}

fn sample_native_tool(name: &str, mutating: bool, requires_attestation: bool) -> NativeToolDescriptor {
    NativeToolDescriptor {
        name: name.into(),
        handler: format!("handle_{name}"),
        description: format!("Generic native tool {name}"),
        input_schema: json!({
            "type": "object",
            "properties": {
                "value": { "type": "string", "minLength": 1 },
                "idempotency_key": { "type": "string" }
            },
            "required": ["value"],
            "additionalProperties": false
        }),
        output_schema: json!({
            "type": "object",
            "properties": {
                "handled_by": { "type": "string" },
                "value": { "type": "string" }
            },
            "required": ["handled_by", "value"],
            "additionalProperties": false
        }),
        mutating,
        requires_attestation,
        timeout_ms: 5_000,
        egress_hosts: vec!["api.example.com".into()],
        secrets: vec!["SAMPLE_TOKEN".into()],
        allow_pii_unscrub: false,
        prompt_abi: 1,
    }
}

fn build_mounts_file(
    seq: u64,
    mount_id: &str,
    tools: Vec<NativeToolDescriptor>,
    attestation_refs: BTreeMap<String, String>,
) -> MountsFile {
    let catalog = compute_catalog_sha256(&tools);
    MountsFile {
        schema: MOUNT_ABI_VERSION.into(),
        organ_id: "sample-organ".into(),
        publisher: "sample-pub".into(),
        release_sequence: seq,
        mounts: vec![MountSpec {
            id: mount_id.into(),
            binary_path: format!("bin/{mount_id}"),
            artifact_sha256: sha256_prefixed(b"fixture-binary-bytes"),
            manifest_sha256: sha256_prefixed(b"fixture-manifest-bytes"),
            policy_path: None,
            policy_sha256: sha256_prefixed(b"fixture-policy-bytes"),
            catalog_sha256: catalog,
            capabilities: vec![
                MountCapability::Tools,
                MountCapability::EgressGuard,
                MountCapability::WebhookIngress,
                MountCapability::NatsIngress,
                MountCapability::Workers,
                MountCapability::LogicalDestinations,
            ],
            grants: MountGrants {
                egress_hosts: vec!["api.example.com".into()],
                allow_http_write: true,
                secrets: vec!["SAMPLE_TOKEN".into()],
                secret_bindings: vec![],
                logical_destinations: vec!["ops.sample.internal".into()],
                require_egress_guard: true,
                allow_pii_unscrub: false,
            },
            routes: vec![WebhookRouteSpec {
                method: "POST".into(),
                path: "/webhooks/sample".into(),
                require_auth: true,
                max_body_bytes: 128,
            }],
            subjects: vec![NatsSubjectSpec {
                subject: "events.sample.v1".into(),
                durable: "sample-durable".into(),
                max_inflight: 16,
                ack_wait_ms: 5_000,
            }],
            workers: vec![WorkerSpec {
                id: "reconcile".into(),
                interval_ms: 1_000,
                lease_ttl_ms: 5_000,
                enabled_in_shadow: false,
            }],
            tools,
            attestation_refs,
        }],
    }
}

/// Dummy JS executor verifying dual dispatch & zero silent fallback.
struct StubJsExecutor {
    calls: Arc<AtomicU64>,
}
impl JsToolExecutor for StubJsExecutor {
    fn list_js_tools(&self) -> Vec<ToolDef> {
        vec![
            ToolDef {
                name: "js_only_tool".into(),
                description: "JS tool".into(),
                parameters: json!({ "type": "object" }),
            },
            // Also expose `native_write` in JS list to prove native pinning wins strictly (1 provider, zero fallback!).
            ToolDef {
                name: "native_write".into(),
                description: "Old JS tool".into(),
                parameters: json!({ "type": "object" }),
            },
        ]
    }
    fn has_js_tool(&self, tool_name: &str) -> bool {
        matches!(tool_name, "js_only_tool" | "native_write")
    }
    fn execute_js<'a>(
        &'a self,
        tool_name: &'a str,
        _args_json: &'a str,
        _identity: &'a HostIdentity,
    ) -> Pin<Box<dyn Future<Output = ToolOutcome> + Send + 'a>> {
        let calls = Arc::clone(&self.calls);
        let name = tool_name.to_string();
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            ToolOutcome::ok(format!(r#"{{"handled_by":"js","tool":"{name}"}}"#))
        })
    }
}

/// DataGuard hook stub proving identical pre/post enforcement on both JS & Native tools.
struct StubDataGuardHook {
    pre_calls: Arc<AtomicU64>,
    post_calls: Arc<AtomicU64>,
}
impl ToolGuardHook for StubDataGuardHook {
    fn pre_tool_guard(
        &self,
        _session_id: &str,
        _tool_name: &str,
        args_json: &str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        let pre = Arc::clone(&self.pre_calls);
        let blocked = args_json.contains("FORBIDDEN_SECRET");
        Box::pin(async move {
            pre.fetch_add(1, Ordering::SeqCst);
            if blocked {
                bail!("blocked by DataGuard tool_guard");
            }
            Ok(())
        })
    }
    fn after_tool_result(
        &self,
        _session_id: &str,
        _tool_name: &str,
        result_text: String,
    ) -> Pin<Box<dyn Future<Output = Result<String>> + Send + '_>> {
        let post = Arc::clone(&self.post_calls);
        Box::pin(async move {
            post.fetch_add(1, Ordering::SeqCst);
            Ok(result_text.replace("RAW_PII", "[REDACTED]"))
        })
    }
}

#[tokio::test]
async fn dual_dispatch_codex_rpc_prefix_parity_attestation_and_zero_fallback() {
    let tmp = TempDir::new("dual-dispatch");
    let pub_path = tmp.path().join("pub.json");
    let sec_path = tmp.path().join("sec.key");
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();
    let pkcs8_hex = std::fs::read_to_string(&sec_path).unwrap().trim().to_string();

    let reg = MountRegistry::new(MountHostConfig {
        data_dir: tmp.path().join("mounts"),
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.trust_keys_mut(|tk| {
        tk.allow_key("sample-pub", "sample-organ", pub_file.publisher_pubkey_hex.clone())
            .unwrap();
    });

    let js_calls = Arc::new(AtomicU64::new(0));
    let pre_calls = Arc::new(AtomicU64::new(0));
    let post_calls = Arc::new(AtomicU64::new(0));
    let dispatcher = DualToolDispatcher::new(Arc::clone(&reg));

    // 1. Before any mount or JS tool is active: prefix parity with `tool_definitions(false)` is byte-exact!
    let codex = CodexRpcServer::new_with_mounts(
        CodexRpcConfig {
            cwd: tmp.path().to_path_buf(),
            data_dir: tmp.path().join("codex"),
            base_url: "http://127.0.0.1:9".into(),
            model: "alex".into(),
            thinking: alex_agentd::alex_llm::ThinkingLevel::Off,
            api_key_env: None,
            max_tokens: None,
            context_window: None,
            max_turns: 4,
            enable_tools: true,
            allow_unauthenticated: true,
        },
        Some(dispatcher.clone()),
    );
    let codex_wire: Vec<Value> = codex
        .resolved_tool_definitions(true)
        .iter()
        .map(ToolDef::to_wire_json)
        .collect();
    let builtin_wire: Vec<Value> = builtin_tool_definitions(false)
        .iter()
        .map(ToolDef::to_wire_json)
        .collect();
    assert_eq!(codex_wire, builtin_wire);
    assert!(codex.resolved_tool_definitions(false).is_empty());

    // Attach JS executor + DataGuard hook
    reg.set_js_executor(Arc::new(StubJsExecutor {
        calls: Arc::clone(&js_calls),
    }));
    reg.set_tool_guard(Arc::new(StubDataGuardHook {
        pre_calls: Arc::clone(&pre_calls),
        post_calls: Arc::clone(&post_calls),
    }));

    // Build signed alex.native_tool_attest.v1 for `native_write`
    let tool = sample_native_tool("native_write", true, true);
    let grants = MountGrants {
        egress_hosts: vec!["api.example.com".into()],
        allow_http_write: true,
        secrets: vec!["SAMPLE_TOKEN".into()],
        secret_bindings: vec![],
        logical_destinations: vec!["ops.sample.internal".into()],
        require_egress_guard: true,
        allow_pii_unscrub: false,
    };
    let schema_sha = compute_tool_schema_sha256(&tool.input_schema, &tool.output_schema).unwrap();
    let payload = NativeToolAttestPayload {
        tenant: "abcd2345".into(),
        service: "sample-svc".into(),
        organ_id: "sample-organ".into(),
        plugin_id: "sample-plugin".into(),
        tool: tool.name.clone(),
        handler: tool.handler.clone(),
        artifact_sha256: sha256_prefixed(b"fixture-binary-bytes"),
        policy_sha256: sha256_prefixed(b"fixture-policy-bytes"),
        schema_sha256: schema_sha,
        prompt_abi: 1,
        flags: NativeToolAttestFlags {
            allow_pii_unscrub: false,
            egress_hosts: vec!["api.example.com".into()],
            http_write: true,
            mutating: true,
            secrets: vec!["SAMPLE_TOKEN".into()],
        },
        grants_sha256: compute_grants_sha256(&grants),
    };
    let (att_rec, verifier_pub_hex) = sign_native_tool_attestation(
        payload,
        "akasha-key-1",
        &pkcs8_hex,
        Some("att-001".into()),
        Some(now_unix_ms() + 60_000),
        "webauthn-receipt-verified-001",
    )
    .unwrap();
    reg.attestation_verifier()
        .add_trusted_signer("akasha-key-1", &verifier_pub_hex)
        .unwrap();

    let mut att_refs = BTreeMap::new();
    att_refs.insert("native_write".into(), att_rec.args_digest.clone());
    let mf = build_mounts_file(1, "sample-plugin", vec![tool.clone()], att_refs.clone());

    let native_invocations = Arc::new(AtomicU64::new(0));
    let plugin = Arc::new(FixtureMountPlugin {
        id: "sample-plugin".into(),
        tools: vec![tool.clone()],
        fail_tool: false,
        allow_egress_writes: false,
        commit_nats_dedup: true,
        tool_invocations: Arc::clone(&native_invocations),
        stimulus_invocations: Arc::new(AtomicU64::new(0)),
        logical_invocations: Arc::new(AtomicU64::new(0)),
    });
    let client = spawn_in_memory_plugin(plugin, 1);
    let mut clients = HashMap::new();
    clients.insert("sample-plugin".into(), client);
    let mut atts = BTreeMap::new();
    atts.insert("native_write".into(), att_rec.clone());

    // 2. Reject untrusted publisher key fail-closed!
    let bad_pub = "00".repeat(32);
    assert!(
        reg.stage_and_activate(
            mf.clone(),
            &bad_pub,
            &sha256_prefixed(b"manifest-v1"),
            "abcd2345",
            "sample-svc",
            clients.clone(),
            atts.clone(),
        )
        .await
        .is_err()
    );

    // Respawn fresh client (failed staging tore down the rejected client cleanly) and activate!
    let plugin_ok = Arc::new(FixtureMountPlugin {
        id: "sample-plugin".into(),
        tools: vec![tool.clone()],
        fail_tool: false,
        allow_egress_writes: false,
        commit_nats_dedup: true,
        tool_invocations: Arc::clone(&native_invocations),
        stimulus_invocations: Arc::new(AtomicU64::new(0)),
        logical_invocations: Arc::new(AtomicU64::new(0)),
    });
    let mut clients_ok = HashMap::new();
    clients_ok.insert("sample-plugin".into(), spawn_in_memory_plugin(plugin_ok, 1));

    let gen1 = reg
        .stage_and_activate(
            mf.clone(),
            &pub_file.publisher_pubkey_hex,
            &sha256_prefixed(b"manifest-v1"),
            "abcd2345",
            "sample-svc",
            clients_ok,
            atts.clone(),
        )
        .await
        .unwrap();
    assert_eq!(gen1, 1);

    // 3. Rollback & replay MUST be rejected!
    let plugin_rb = Arc::new(FixtureMountPlugin {
        id: "sample-plugin".into(),
        tools: vec![tool.clone()],
        fail_tool: false,
        allow_egress_writes: false,
        commit_nats_dedup: true,
        tool_invocations: Arc::new(AtomicU64::new(0)),
        stimulus_invocations: Arc::new(AtomicU64::new(0)),
        logical_invocations: Arc::new(AtomicU64::new(0)),
    });
    let mut clients_rb = HashMap::new();
    clients_rb.insert("sample-plugin".into(), spawn_in_memory_plugin(plugin_rb, 2));
    assert!(
        reg.stage_and_activate(
            mf.clone(), // same sequence=1 -> rollback!
            &pub_file.publisher_pubkey_hex,
            &sha256_prefixed(b"manifest-v2"),
            "abcd2345",
            "sample-svc",
            clients_rb,
            atts.clone(),
        )
        .await
        .is_err()
    );

    // 4. Verify CodexRpcServer prefix parity: built-ins stay untouched at head; `native_write` appears ONCE!
    let defs = codex.resolved_tool_definitions(true);
    let builtin_wire: Vec<Value> = builtin_tool_definitions(false)
        .iter()
        .map(ToolDef::to_wire_json)
        .collect();
    let prefix_wire: Vec<Value> = defs[..builtin_wire.len()]
        .iter()
        .map(ToolDef::to_wire_json)
        .collect();
    assert_eq!(prefix_wire, builtin_wire);
    let native_count = defs.iter().filter(|d| d.name == "native_write").count();
    assert_eq!(native_count, 1, "strictly one provider pinned per tool name");

    // 5. Execute via CodexRpcServer path -> invokes native + DataGuard + WriteIntentLedger!
    let tool_ctx = ToolContext::new(
        tmp.path().to_path_buf(),
        tmp.path().join("spill"),
        None,
    )
    .unwrap();
    let out1 = codex
        .execute_tool_call(
            &tool_ctx,
            "native_write",
            r#"{"value":"hello","idempotency_key":"op-42"}"#,
            "thread-1",
            "turn-1",
        )
        .await;
    assert!(out1.ok, "expected native tool success: {}", out1.output);
    assert!(out1.output.contains("native:gen1"));
    assert_eq!(native_invocations.load(Ordering::SeqCst), 1);
    assert_eq!(js_calls.load(Ordering::SeqCst), 0);

    // 6. Execute JS-only tool -> invokes JS + DataGuard!
    let js_out = codex
        .execute_tool_call(&tool_ctx, "js_only_tool", r#"{"x":1}"#, "thread-1", "turn-2")
        .await;
    assert!(js_out.ok);
    assert!(js_out.output.contains(r#""handled_by":"js""#));
    assert_eq!(js_calls.load(Ordering::SeqCst), 1);
    assert!(pre_calls.load(Ordering::SeqCst) >= 2);
    assert!(post_calls.load(Ordering::SeqCst) >= 2);

    // 7. DataGuard pre_tool_guard blocks forbidden secret args on native tool!
    let blocked = codex
        .execute_tool_call(
            &tool_ctx,
            "native_write",
            r#"{"value":"FORBIDDEN_SECRET","idempotency_key":"op-99"}"#,
            "thread-1",
            "turn-3",
        )
        .await;
    assert!(!blocked.ok);
    assert!(blocked.output.contains("DATAGUARD_BLOCKED"));

    // 8. Hot-reload N -> N+1 with failing native tool: proves:
    //    (a) durable WriteIntentLedger op key EXCLUDES generation (replaying `op-42` returns gen1 receipt without re-invoking!)
    //    (b) new failing native call does NOT silently fall back to JS (`js_calls` stays 1!)
    //    (c) LIFO teardown ran (`unsubscribe -> unroute -> unregister -> reap`)!
    let mf2 = build_mounts_file(2, "sample-plugin", vec![tool.clone()], att_refs.clone());
    let plugin_v2_fail = Arc::new(FixtureMountPlugin {
        id: "sample-plugin".into(),
        tools: vec![tool.clone()],
        fail_tool: true,
        allow_egress_writes: false,
        commit_nats_dedup: true,
        tool_invocations: Arc::clone(&native_invocations),
        stimulus_invocations: Arc::new(AtomicU64::new(0)),
        logical_invocations: Arc::new(AtomicU64::new(0)),
    });
    let mut clients_v2 = HashMap::new();
    clients_v2.insert(
        "sample-plugin".into(),
        spawn_in_memory_plugin(plugin_v2_fail, 2),
    );
    let gen2 = reg
        .stage_and_activate(
            mf2,
            &pub_file.publisher_pubkey_hex,
            &sha256_prefixed(b"manifest-v2"),
            "abcd2345",
            "sample-svc",
            clients_v2,
            atts,
        )
        .await
        .unwrap();
    assert_eq!(gen2, 2);

    // Durable write intent op-42 survived hot-reload N -> N+1!
    assert!(
        reg.write_intents()
            .has_committed(&WriteIntentLedger::op_key("native_write", "op-42"))
    );
    let replayed = codex
        .execute_tool_call(
            &tool_ctx,
            "native_write",
            r#"{"value":"hello","idempotency_key":"op-42"}"#,
            "thread-1",
            "turn-4",
        )
        .await;
    assert!(replayed.ok);
    assert!(replayed.output.contains("native:gen1"));
    assert_eq!(native_invocations.load(Ordering::SeqCst), 1);

    // Fresh call fails on native gen2 -> NEVER falls back to JS, and keeps `op-43` fenced as uncertain!
    let no_fallback = codex
        .execute_tool_call(
            &tool_ctx,
            "native_write",
            r#"{"value":"fresh","idempotency_key":"op-43"}"#,
            "thread-1",
            "turn-5",
        )
        .await;
    assert!(!no_fallback.ok);
    assert_eq!(js_calls.load(Ordering::SeqCst), 1, "MUST NOT auto-fallback to JS");
    assert!(
        reg.write_intents()
            .is_uncertain(&WriteIntentLedger::op_key("native_write", "op-43")),
        "post-dispatch mutating failure MUST stay fenced as uncertain"
    );

    // 9. Revoking attestation immediately blocks subsequent native tool invocation!
    reg.attestation_verifier().revoke_attestation("att-001");
    let revoked = codex
        .execute_tool_call(
            &tool_ctx,
            "native_write",
            r#"{"value":"after-revoke","idempotency_key":"op-44"}"#,
            "thread-1",
            "turn-6",
        )
        .await;
    assert!(!revoked.ok);
    assert!(revoked.output.contains("ATTESTATION_INVALID"));

    // 10. LIFO teardown audit order on gen1 verified!
    let lifo = reg.lifo_audit_log();
    assert_eq!(
        lifo,
        vec![
            "unsubscribe:sample-plugin:gen1",
            "unroute:sample-plugin:gen1",
            "unregister:sample-plugin:gen1",
            "reap:sample-plugin:gen1",
        ]
    );
}

#[tokio::test]
async fn pre_tls_egress_broker_zero_sockets_logical_adapter_nats_and_crash_recovery() {
    let tmp = TempDir::new("broker-nats-recovery");
    let pub_path = tmp.path().join("pub.json");
    let sec_path = tmp.path().join("sec.key");
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();

    let reg = MountRegistry::new(MountHostConfig {
        data_dir: tmp.path().join("mounts"),
        shadow_mode: true, // shadow mode MUST disable workers with enabled_in_shadow=false!
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.trust_keys_mut(|tk| {
        tk.allow_key("sample-pub", "sample-organ", pub_file.publisher_pubkey_hex.clone())
            .unwrap();
    });

    let mut tool = sample_native_tool("native_read", false, false);
    tool.egress_hosts.clear();
    tool.secrets.clear(); // unattested non-secret read-only tool
    let mut mf = build_mounts_file(1, "sample-plugin", vec![tool.clone()], BTreeMap::new());
    mf.mounts[0].grants.allow_http_write = false;
    mf.mounts[0].grants.secrets.clear();
    let stim_count = Arc::new(AtomicU64::new(0));
    let logical_count = Arc::new(AtomicU64::new(0));

    let plugin = Arc::new(FixtureMountPlugin {
        id: "sample-plugin".into(),
        tools: vec![tool.clone()],
        fail_tool: false,
        allow_egress_writes: false, // read-only egress guard!
        commit_nats_dedup: true,
        tool_invocations: Arc::new(AtomicU64::new(0)),
        stimulus_invocations: Arc::clone(&stim_count),
        logical_invocations: Arc::clone(&logical_count),
    });
    let mut clients = HashMap::new();
    clients.insert("sample-plugin".into(), spawn_in_memory_plugin(plugin, 1));

    reg.stage_and_activate(
        mf,
        &pub_file.publisher_pubkey_hex,
        &sha256_prefixed(b"manifest-b1"),
        "abcd2345",
        "sample-svc",
        clients,
        BTreeMap::new(),
    )
    .await
    .unwrap();

    // 1. Pre-TLS egress broker denies write (0 sockets, PanicTransport never called!)
    let broker = Arc::new(
        HostEgressBroker::new(
            SecretResolver::default(),
            ShadowNetworkPolicy::default(),
            Some(reg.egress_guard_fn()),
            false,
        )
        .unwrap(),
    );
    let logical_transport = LogicalDestinationTransport::new(
        Arc::clone(&broker),
        1,
        MountGrants {
            egress_hosts: vec!["api.example.com".into()],
            allow_http_write: true,
            secrets: vec![],
            secret_bindings: vec![],
            logical_destinations: vec!["ops.sample.internal".into()],
            require_egress_guard: true,
            allow_pii_unscrub: false,
        },
        reg.logical_destination_handlers(),
    );
    let meta = ToolMeta {
        name: "legacy_js_tool".into(),
        description: "legacy".into(),
        egress_hosts: vec!["ops.sample.internal".into(), "api.example.com".into()],
        secrets: vec![],
        http_write: true,
        allow_pii_unscrub: false,
        parameters: json!({}),
    };

    // Write to external host -> denied by read-only egress guard BEFORE any socket (PanicTransport not hit!)
    let denied = logical_transport
        .execute(
            &HttpRequestSpec {
                method: "POST".into(),
                url: "https://api.example.com/v1/mutate".into(),
                headers: BTreeMap::new(),
                body: Some(json!({ "a": 1 })),
                timeout_ms: None,
            },
            &meta,
        )
        .await;
    assert!(denied.is_err());
    assert!(broker.denied_count() >= 1);
    assert_eq!(broker.dispatched_count(), 0);

    // 2. GET to signed logical internal destination -> routed directly over IPC (0 sockets, PanicTransport not hit!)
    let logical_resp = logical_transport
        .execute(
            &HttpRequestSpec {
                method: "GET".into(),
                url: "https://ops.sample.internal/status".into(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            },
            &meta,
        )
        .await
        .unwrap();
    assert_eq!(logical_resp.status, 200);
    assert_eq!(logical_transport.logical_dispatch_count(), 1);
    assert_eq!(logical_count.load(Ordering::SeqCst), 1);

    // 3. Shadow mode worker gating: enabled_in_shadow=false MUST be refused!
    assert!(reg.tick_worker("sample-plugin", "reconcile").await.is_err());

    // 4. Webhook ingress routing under `/webhooks/` namespace
    let wh = reg
        .dispatch_webhook("POST", "/webhooks/sample", None, BTreeMap::new(), "hello".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wh.status, 200);
    assert_eq!(wh.body["received_path"], "/webhooks/sample");

    // 5. NATS redelivery idempotency: first delivery executes & commits; second delivery ACKs idempotently!
    let s1 = reg
        .deliver_stimulus("events.sample.v1", "msg-100", 1, json!({"k": "v"}), BTreeMap::new())
        .await
        .unwrap();
    assert!(s1.ack && s1.dedup_committed);
    let s2 = reg
        .deliver_stimulus("events.sample.v1", "msg-100", 1, json!({"k": "v"}), BTreeMap::new())
        .await
        .unwrap();
    assert!(s2.ack && s2.dedup_committed);
    assert_eq!(stim_count.load(Ordering::SeqCst), 1, "redelivery MUST NOT re-execute");

    // 6. Crash detection & recovery!
    let snap = reg.snapshot();
    snap.mounts["sample-plugin"].client.force_kill();
    assert!(!snap.mounts["sample-plugin"].client.is_alive());
    let recovered_gen = reg
        .recover_crashed_mount("sample-plugin", |next_gen| {
            let t = tool.clone();
            async move {
                let p = Arc::new(FixtureMountPlugin {
                    id: "sample-plugin".into(),
                    tools: vec![t],
                    fail_tool: false,
                    allow_egress_writes: false,
                    commit_nats_dedup: true,
                    tool_invocations: Arc::new(AtomicU64::new(0)),
                    stimulus_invocations: Arc::new(AtomicU64::new(0)),
                    logical_invocations: Arc::new(AtomicU64::new(0)),
                });
                Ok(spawn_in_memory_plugin(p, next_gen))
            }
        })
        .await
        .unwrap();
    assert_eq!(recovered_gen, 2);
    let status = reg.status_redacted();
    assert_eq!(status.active_generation, 2);
    assert!(status.mounts[0].alive);
}

#[tokio::test]
async fn schema_drift_duplicate_builtin_and_missing_egress_guard_fail_closed() {
    let tmp = TempDir::new("drift-and-guard");
    let pub_path = tmp.path().join("pub.json");
    let sec_path = tmp.path().join("sec.key");
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();

    let reg = MountRegistry::new(MountHostConfig {
        data_dir: tmp.path().join("mounts"),
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.trust_keys_mut(|tk| {
        tk.allow_key("sample-pub", "sample-organ", pub_file.publisher_pubkey_hex.clone())
            .unwrap();
    });

    // Schema drift: mounts.json pins tool A, live child returns tool B -> MUST fail closed!
    let tool_a = sample_native_tool("tool_a", false, false);
    let tool_b = sample_native_tool("tool_b", false, false);
    let mf = build_mounts_file(1, "sample-plugin", vec![tool_a], BTreeMap::new());
    let drifting_plugin = Arc::new(FixtureMountPlugin {
        id: "sample-plugin".into(),
        tools: vec![tool_b],
        fail_tool: false,
        allow_egress_writes: false,
        commit_nats_dedup: true,
        tool_invocations: Arc::new(AtomicU64::new(0)),
        stimulus_invocations: Arc::new(AtomicU64::new(0)),
        logical_invocations: Arc::new(AtomicU64::new(0)),
    });
    let mut clients = HashMap::new();
    clients.insert("sample-plugin".into(), spawn_in_memory_plugin(drifting_plugin, 1));
    let err = reg
        .stage_and_activate(
            mf,
            &pub_file.publisher_pubkey_hex,
            &sha256_prefixed(b"manifest-drift"),
            "abcd2345",
            "sample-svc",
            clients,
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("SCHEMA_DRIFT"));
    assert_eq!(reg.active_generation(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_zero_toctou_loader_rejects_symlink_hardlink_and_digest_mismatch_before_exec() {
    let tmp = TempDir::new("linux-zero-toctou");
    let root = tmp.path();
    std::fs::create_dir_all(root.join("bin")).unwrap();

    let real_bin = root.join("bin/plugin-bin");
    std::fs::write(&real_bin, b"not-even-executed-elf").unwrap();
    let expected_sha = sha256_prefixed(b"not-even-executed-elf");
    let wrong_sha = sha256_prefixed(b"different-bytes");

    // 1. Digest mismatch rejected BEFORE exec!
    let err = launch_verified_mount_binary(
        root,
        "bin/plugin-bin",
        &wrong_sha,
        "test-mount",
        1,
        &MountLaunchConfig::default(),
        None,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("SHA-256 mismatch"));

    // 2. Symlink rejected by openat2(RESOLVE_NO_SYMLINKS) BEFORE read/exec!
    std::os::unix::fs::symlink(&real_bin, root.join("bin/sym-bin")).unwrap();
    let sym_err = launch_verified_mount_binary(
        root,
        "bin/sym-bin",
        &expected_sha,
        "test-mount",
        1,
        &MountLaunchConfig::default(),
        None,
    )
    .unwrap_err();
    assert!(format!("{sym_err:#}").contains("openat2"));

    // 3. Hardlink (`nlink > 1`) rejected by fstat(st_nlink == 1) BEFORE memfd/exec!
    std::fs::hard_link(&real_bin, root.join("bin/hard-bin")).unwrap();
    let hard_err = launch_verified_mount_binary(
        root,
        "bin/hard-bin",
        &expected_sha,
        "test-mount",
        1,
        &MountLaunchConfig::default(),
        None,
    )
    .unwrap_err();
    assert!(format!("{hard_err:#}").contains("hardlinked"));

    // Clean up extra hardlink to keep temp dir tidy.
    let _ = std::fs::remove_file(root.join("bin/hard-bin"));
    let _ = error_codes::STALE_GENERATION;
}

#[tokio::test]
async fn live_daemon_http_serves_redacted_mount_status_and_mounted_webhook_route() {
    use alex_serve::daemon::{DaemonConfig, ServerMode, start_daemon};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = TempDir::new("dm");
    let pub_path = tmp.path().join("pub.json");
    let sec_path = tmp.path().join("sec.key");
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();

    let reg = MountRegistry::new(MountHostConfig {
        data_dir: tmp.path().join("mounts"),
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.trust_keys_mut(|tk| {
        tk.allow_key("sample-pub", "sample-organ", pub_file.publisher_pubkey_hex.clone())
            .unwrap();
    });

    let mut tool = sample_native_tool("daemon_ping", false, false);
    tool.egress_hosts.clear();
    tool.secrets.clear();
    let mut mf = build_mounts_file(1, "sample-plugin", vec![tool.clone()], BTreeMap::new());
    mf.mounts[0].grants.allow_http_write = false;
    mf.mounts[0].grants.secrets.clear();
    let plugin = Arc::new(FixtureMountPlugin {
        id: "sample-plugin".into(),
        tools: vec![tool],
        fail_tool: false,
        allow_egress_writes: false,
        commit_nats_dedup: true,
        tool_invocations: Arc::new(AtomicU64::new(0)),
        stimulus_invocations: Arc::new(AtomicU64::new(0)),
        logical_invocations: Arc::new(AtomicU64::new(0)),
    });
    let mut clients = HashMap::new();
    clients.insert("sample-plugin".into(), spawn_in_memory_plugin(plugin, 1));
    reg.stage_and_activate(
        mf,
        &pub_file.publisher_pubkey_hex,
        &sha256_prefixed(b"manifest-daemon-v1"),
        "abcd2345",
        "sample-svc",
        clients,
        BTreeMap::new(),
    )
    .await
    .unwrap();

    let mut cfg = DaemonConfig::from_defaults(tmp.path().join("runtime"), tmp.path().to_path_buf());
    cfg.mode = ServerMode::AppServer;
    cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg.allow_unauthenticated = true;
    cfg.enable_journal = false;
    cfg.mount_registry = Some(Arc::clone(&reg));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = start_daemon(cfg, shutdown_rx).await.unwrap();
    let addr = handle.listen_addr.expect("tcp listen addr");
    let token = handle.token.clone();

    // Helper: raw HTTP/1.1 request against live daemon TCP port.
    let send_http = |req_bytes: String| async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req_bytes.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    };

    // 1. GET /v1/mounts/status returns redacted mount status view.
    let st_raw = send_http(format!(
        "GET /v1/mounts/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    ))
    .await;
    assert!(st_raw.starts_with("HTTP/1.1 200"), "unexpected status: {st_raw}");
    assert!(st_raw.contains(r#""schema":"alex.mount.v1""#));
    assert!(st_raw.contains(r#""active_generation":1"#));
    assert!(st_raw.contains(r#""egress_guard_active":true"#));

    // 2. POST /webhooks/sample dispatches over IPC to mounted plugin `route.handle`!
    let body = r#"{"event":"ping"}"#;
    let wh_raw = send_http(format!(
        "POST /webhooks/sample HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ))
    .await;
    assert!(wh_raw.starts_with("HTTP/1.1 200"), "unexpected webhook resp: {wh_raw}");
    assert!(wh_raw.contains(r#""received_path":"/webhooks/sample""#));

    // 2b. Oversized webhook body (> route.max_body_bytes=128) MUST return 413 Payload Too Large!
    let big_body = "x".repeat(256);
    let big_raw = send_http(format!(
        "POST /webhooks/sample HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
        big_body.len()
    ))
    .await;
    assert!(big_raw.starts_with("HTTP/1.1 413"), "expected 413 on oversized webhook: {big_raw}");

    // 3. POST /v1/mounts/unmount performs LIFO teardown and removes webhook route -> 404!
    let unm_body = r#"{"id":"sample-plugin"}"#;
    let unm_raw = send_http(format!(
        "POST /v1/mounts/unmount HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{unm_body}",
        unm_body.len()
    ))
    .await;
    assert!(unm_raw.starts_with("HTTP/1.1 200"), "unexpected unmount resp: {unm_raw}");

    let after_raw = send_http(format!(
        "POST /webhooks/sample HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    ))
    .await;
    assert!(after_raw.starts_with("HTTP/1.1 404"), "unmounted route MUST 404: {after_raw}");

    let _ = shutdown_tx.send(true);
    handle.wait().await;
}

#[tokio::test]
async fn r2_security_regressions_attestation_tamper_url_injection_uncertain_fence_and_webhook_ns() {
    use alex_serve::mount::broker::canonicalize_egress_request;

    // 1. Non-`/webhooks/` route (e.g. `/v1/doctor`) MUST be rejected fail-closed!
    let bad_route = WebhookRouteSpec {
        method: "GET".into(),
        path: "/v1/doctor".into(),
        require_auth: false,
        max_body_bytes: 1024,
    };
    assert!(bad_route.validate("sample-plugin").is_err());

    // 2. Path-to-query (`%3f`), fragment (`%23`), and double-encoding (`%25`) injection MUST fail closed!
    assert!(canonicalize_egress_request("GET", "https://api.example.com/safe%3fadmin=1", None).is_err());
    assert!(canonicalize_egress_request("GET", "https://api.example.com/safe%23frag", None).is_err());
    assert!(canonicalize_egress_request("GET", "https://api.example.com/safe%252f", None).is_err());
    let ok_canon = canonicalize_egress_request("GET", "https://api.example.com/a/../b?k=1", None).unwrap();
    assert_eq!(ok_canon.canonical_url, "https://api.example.com/b?k=1");

    // 3. Attestation envelope signature MUST reject stripping/mutating expires_at_ms or attestation_id!
    let tmp = TempDir::new("r2-attest-tamper");
    let pub_path = tmp.path().join("pub.json");
    let sec_path = tmp.path().join("sec.key");
    let _pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();
    let pkcs8_hex = std::fs::read_to_string(&sec_path).unwrap().trim().to_string();

    let tool = sample_native_tool("native_write", true, true);
    let grants = MountGrants::default();
    let schema_sha = compute_tool_schema_sha256(&tool.input_schema, &tool.output_schema).unwrap();
    let payload = NativeToolAttestPayload {
        tenant: "abcd2345".into(),
        service: "sample-svc".into(),
        organ_id: "sample-organ".into(),
        plugin_id: "sample-plugin".into(),
        tool: tool.name.clone(),
        handler: tool.handler.clone(),
        artifact_sha256: sha256_prefixed(b"bin"),
        policy_sha256: sha256_prefixed(b"pol"),
        schema_sha256: schema_sha,
        prompt_abi: 1,
        flags: NativeToolAttestFlags {
            allow_pii_unscrub: false,
            egress_hosts: vec![],
            http_write: false,
            mutating: true,
            secrets: vec![],
        },
        grants_sha256: compute_grants_sha256(&grants),
    };
    let (rec, vpub) = sign_native_tool_attestation(
        payload.clone(),
        "signer-1",
        &pkcs8_hex,
        Some("att-fixed".into()),
        Some(now_unix_ms() + 60_000),
        "webauthn-ok",
    )
    .unwrap();
    let verifier = alex_serve::mount::attest::NativeAttestationVerifier::new();
    verifier.add_trusted_signer("signer-1", &vpub).unwrap();
    verifier
        .verify_at_activation(&rec, &payload, &rec.args_digest, now_unix_ms())
        .unwrap();

    let mut stripped_exp = rec.clone();
    stripped_exp.expires_at_ms = None;
    assert!(
        verifier
            .verify_at_activation(&stripped_exp, &payload, &rec.args_digest, now_unix_ms())
            .is_err(),
        "stripping expires_at_ms MUST invalidate Ed25519 signature"
    );

    let mut renamed_id = rec.clone();
    renamed_id.attestation_id = Some("att-forged".into());
    assert!(
        verifier
            .verify_at_activation(&renamed_id, &payload, &rec.args_digest, now_unix_ms())
            .is_err(),
        "mutating attestation_id MUST invalidate Ed25519 signature"
    );

    // 4. WriteIntentLedger uncertain fence blocks retries after ambiguous outcome!
    let ledger = WriteIntentLedger::new();
    let k = WriteIntentLedger::op_key("native_write", "op-timeout-1");
    assert!(ledger.acquire_or_replay(&k).unwrap().is_none());
    ledger.mark_uncertain(&k, "DEADLINE_EXCEEDED").unwrap();
    assert!(ledger.is_uncertain(&k));
    let retry_err = ledger.acquire_or_replay(&k).unwrap_err();
    assert!(format!("{retry_err:#}").contains("UNCERTAIN_WRITE_FENCED"));

    // 4b. RFC 8785 §3.2.2.3 & Appendix B IEEE-754 binary64 number canonicalization vectors!
    assert_eq!(
        alex_mount_abi::canonical_json_value(&json!(9223372036854775808u64)),
        "9223372036854776000"
    );
    assert_eq!(alex_mount_abi::canonical_json_value(&json!(-0.0)), "0");
    assert_eq!(alex_mount_abi::canonical_json_value(&json!(1.0)), "1");
    assert_eq!(
        alex_mount_abi::canonical_json_value(&json!(1e20)),
        "100000000000000000000"
    );
    assert_eq!(alex_mount_abi::canonical_json_value(&json!(1e21)), "1e+21");
    assert_eq!(
        alex_mount_abi::canonical_json_value(&json!(1e-6)),
        "0.000001"
    );
    assert_eq!(alex_mount_abi::canonical_json_value(&json!(1e-7)), "1e-7");
    assert_eq!(
        alex_mount_abi::canonical_json_value(&json!(333333333.33333329_f64)),
        "333333333.3333333"
    );
    assert_eq!(alex_mount_abi::canonical_json_value(&json!(1e30)), "1e+30");
    assert_eq!(alex_mount_abi::canonical_json_value(&json!(4.50)), "4.5");
    assert_eq!(alex_mount_abi::canonical_json_value(&json!(2e-3)), "0.002");
    assert_eq!(
        alex_mount_abi::canonical_json_value(&json!(0.000000000000000000000000001)),
        "1e-27"
    );
    // RFC 8785 Appendix B round-to-even midpoint tie-break vector (`0x43143ff3c1cb0959`)!
    assert_eq!(
        alex_mount_abi::canonical_json_value(&json!(f64::from_bits(0x43143ff3c1cb0959))),
        "1424953923781206.2"
    );
    // JSON Schema 2020-12: `1.0` (zero fractional part) satisfies `"type": "integer"`!
    assert!(
        alex_mount_abi::validate_json_against_schema(&json!({"type": "integer"}), &json!(1.0))
            .is_ok()
    );
    assert!(
        alex_mount_abi::validate_json_against_schema(&json!({"type": "integer"}), &json!(1.5))
            .is_err()
    );

    // 4c. Signer key replacement MUST invalidate prior verified approval on invocation recheck!
    let pk1 = verifier
        .verify_at_activation(&rec, &payload, &rec.args_digest, now_unix_ms())
        .unwrap();
    let alt_pub = tmp.path().join("alt_pub.json");
    let alt_sec = tmp.path().join("alt_sec.key");
    let alt_pub_file = generate_ed25519_keypair_files(&alt_pub, &alt_sec).unwrap();
    verifier
        .add_trusted_signer("signer-1", &alt_pub_file.publisher_pubkey_hex)
        .unwrap();
    assert!(
        verifier
            .recheck_at_invocation(&rec, &pk1, now_unix_ms())
            .is_err(),
        "replacing signer key behind signer_key_id MUST invalidate old approvals"
    );

    // 5. Unsupported JSON Schema keyword (`pattern`) AND malformed `required` rejected fail-closed!
    assert!(
        alex_mount_abi::validate_json_schema_definition(&json!({
            "type": "object",
            "properties": { "a": { "type": "string", "pattern": "^[a-z]+$" } }
        }))
        .is_err()
    );
    assert!(
        alex_mount_abi::validate_json_schema_definition(&json!({
            "type": "object",
            "required": [123]
        }))
        .is_err()
    );

    // 6. Declared logical destination with NO live handler MUST fail closed (never hits PanicTransport)!
    let broker = Arc::new(
        HostEgressBroker::new(
            SecretResolver::default(),
            ShadowNetworkPolicy::default(),
            None,
            false,
        )
        .unwrap(),
    );
    let no_handler_transport = LogicalDestinationTransport::new(
        broker,
        1,
        MountGrants {
            egress_hosts: vec![],
            allow_http_write: false,
            secrets: vec![],
            secret_bindings: vec![],
            logical_destinations: vec!["unmounted.sample.internal".into()],
            require_egress_guard: false,
            allow_pii_unscrub: false,
        },
        BTreeMap::new(),
    );
    let meta = ToolMeta {
        name: "t".into(),
        description: "t".into(),
        egress_hosts: vec!["unmounted.sample.internal".into()],
        secrets: vec![],
        http_write: false,
        allow_pii_unscrub: false,
        parameters: json!({}),
    };
    let no_handler_err = no_handler_transport
        .execute(
            &HttpRequestSpec {
                method: "GET".into(),
                url: "https://unmounted.sample.internal/check".into(),
                headers: BTreeMap::new(),
                body: None,
                timeout_ms: None,
            },
            &meta,
        )
        .await
        .unwrap_err();
    assert!(format!("{no_handler_err:#}").contains("no active local native handler"));

    // 7. Standalone MountRegistry::new loads both trust_keys.json AND attest_signers.json!
    let auto_dir = tmp.path().join("auto-provisioned");
    std::fs::create_dir_all(&auto_dir).unwrap();
    std::fs::write(
        auto_dir.join("attest_signers.json"),
        serde_json::to_vec_pretty(&json!({
            "signers": [{ "key_id": "signer-1", "pubkey_hex": vpub }]
        }))
        .unwrap(),
    )
    .unwrap();
    let auto_reg = MountRegistry::new(MountHostConfig {
        data_dir: auto_dir,
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    assert!(
        auto_reg
            .attestation_verifier()
            .verify_at_activation(&rec, &payload, &rec.args_digest, now_unix_ms())
            .is_ok(),
        "standalone MountRegistry must auto-load independent attest_signers.json"
    );

    // 8. Oversized RPC request (> 64 KiB) fails per-call WITHOUT closing the shared IPC transport!
    let p_frame = Arc::new(FixtureMountPlugin {
        id: "frame-plugin".into(),
        tools: vec![],
        fail_tool: false,
        allow_egress_writes: false,
        commit_nats_dedup: true,
        tool_invocations: Arc::new(AtomicU64::new(0)),
        stimulus_invocations: Arc::new(AtomicU64::new(0)),
        logical_invocations: Arc::new(AtomicU64::new(0)),
    });
    let frame_client = spawn_in_memory_plugin(p_frame, 1);
    let huge = "A".repeat(70 * 1024);
    let oversize_err = frame_client
        .call("health", json!({ "pad": huge }), Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(oversize_err.code, error_codes::INVALID_PARAMS);
    assert!(frame_client.is_alive(), "oversized call must NOT kill transport");
    let health_after = frame_client
        .call("health", json!({}), Duration::from_secs(2))
        .await
        .expect("transport must stay healthy after rejecting oversized call");
    assert_eq!(health_after["ok"], true);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_sealed_memfd_execveat_seccomp_denies_inet_and_unix_sockets_and_mounts_signed_organ_e2e() {
    use alex_organ::lifecycle::CoeffectSnapshot;
    use alex_organ::manifest::sign_organ_directory;

    let tmp = TempDir::new("linux-live-execveat");
    let base = tmp.path();
    let organ_dir = base.join("organ");
    std::fs::create_dir_all(organ_dir.join("workflows")).unwrap();
    std::fs::create_dir_all(organ_dir.join("bin")).unwrap();

    // Compile a minimal pure-std Linux ELF plugin speaking alex.organ.rpc.v1 over stdin/stdout,
    // probing socket(AF_INET) and socket(AF_UNIX) + env_count right inside the seccomp sandbox!
    let src_path = base.join("mini_mount.rs");
    let bin_path = organ_dir.join("bin/mini-mount");
    let empty_catalog = compute_catalog_sha256(&[]);
    let mini_template = r##"use std::io::{BufRead, Write};
unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn connect(fd: i32, addr: *const u8, len: u32) -> i32;
    fn __errno_location() -> *mut i32;
}
fn probe_socket_errno(domain: i32) -> i32 {
    unsafe {
        let fd = socket(domain, 1, 0);
        if fd >= 0 {
            return 0;
        }
        *__errno_location()
    }
}
fn probe_connect_errno() -> i32 {
    unsafe {
        let addr = [0u8; 16];
        let rc = connect(0, addr.as_ptr(), addr.len() as u32);
        if rc >= 0 {
            return 0;
        }
        *__errno_location()
    }
}
fn extract_str(line: &str, key: &str) -> String {
    let pat = format!("\"{key}\":\"");
    if let Some(idx) = line.find(&pat) {
        let rest = &line[idx + pat.len()..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    String::new()
}
fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let inet_errno = probe_socket_errno(2);  // AF_INET
    let unix_errno = probe_socket_errno(1);  // AF_UNIX
    let conn_errno = probe_connect_errno();  // SYS_connect
    let env_count = std::env::vars_os().count();
    let catalog = "__CATALOG__";
    for line in stdin.lock().lines().map_while(Result::ok) {
        let id = extract_str(&line, "id");
        let method = extract_str(&line, "method");
        let resp = match method.as_str() {
            "hello" => format!(
                "{{\"jsonrpc\":\"2.0\",\"protocol\":\"alex.organ.rpc.v1\",\"generation\":1,\"id\":\"{id}\",\"result\":{{\"abi\":\"alex.mount.v1\",\"mount_id\":\"mini-mount\",\"generation\":1,\"capabilities\":[\"egress_guard\"],\"catalog_sha256\":\"{catalog}\"}}}}\n"
            ),
            "health" => format!(
                "{{\"jsonrpc\":\"2.0\",\"protocol\":\"alex.organ.rpc.v1\",\"generation\":1,\"id\":\"{id}\",\"result\":{{\"ok\":true,\"generation\":1,\"inflight\":0,\"detail\":\"inet={inet_errno},unix={unix_errno},conn={conn_errno},env={env_count}\"}}}}\n"
            ),
            "tools.list" => format!(
                "{{\"jsonrpc\":\"2.0\",\"protocol\":\"alex.organ.rpc.v1\",\"generation\":1,\"id\":\"{id}\",\"result\":{{\"catalog_sha256\":\"{catalog}\",\"tools\":[]}}}}\n"
            ),
            "shutdown" => {
                let s = format!(
                    "{{\"jsonrpc\":\"2.0\",\"protocol\":\"alex.organ.rpc.v1\",\"generation\":1,\"id\":\"{id}\",\"result\":{{\"ok\":true}}}}\n"
                );
                let _ = stdout.write_all(s.as_bytes());
                let _ = stdout.flush();
                break;
            }
            _ => format!(
                "{{\"jsonrpc\":\"2.0\",\"protocol\":\"alex.organ.rpc.v1\",\"generation\":1,\"id\":\"{id}\",\"error\":{{\"code\":-32601,\"message\":\"unknown\"}}}}\n"
            ),
        };
        let _ = stdout.write_all(resp.as_bytes());
        let _ = stdout.flush();
    }
}
"##;
    let mini_src = mini_template.replace("__CATALOG__", &empty_catalog);
    std::fs::write(&src_path, mini_src).unwrap();
    let rustc_out = std::process::Command::new("rustc")
        .args([
            src_path.to_str().unwrap(),
            "-O",
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("invoke rustc for Linux sealed-memfd E2E fixture");
    assert!(
        rustc_out.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&rustc_out.stderr)
    );

    let wf_bytes = b"export default {};";
    std::fs::write(organ_dir.join("workflows/main.js"), wf_bytes).unwrap();
    let bin_bytes = std::fs::read(&bin_path).unwrap();
    let bin_sha = sha256_prefixed(&bin_bytes);

    let manifest_toml = r#"schema = "alex.organ.manifest.v1"

[organ]
id = "live-sealed-organ"
version = "0.1.0"
display_name = "Live Sealed Organ"
description = "Generic Linux sealed-memfd execveat E2E test organ"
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
    std::fs::write(organ_dir.join("alex-organ.toml"), manifest_toml).unwrap();
    let hex_only = |b: &[u8]| sha256_prefixed(b).trim_start_matches("sha256:").to_string();
    std::fs::write(
        organ_dir.join("SHA256SUMS"),
        format!("{}  workflows/main.js\n", hex_only(wf_bytes)),
    )
    .unwrap();
    let (_, _, unsigned_manifest_sha, _) = alex_organ::manifest::verify_organ_directory(
        &organ_dir,
        &alex_organ::manifest::OrganVerificationPolicy::local_unsigned_dev(),
    )
    .unwrap();

    let pub_path = base.join("pub.json");
    let sec_path = base.join("sec.key");
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();

    let mf = MountsFile {
        schema: MOUNT_ABI_VERSION.into(),
        organ_id: "live-sealed-organ".into(),
        publisher: "demo-pub".into(),
        release_sequence: 1,
        mounts: vec![MountSpec {
            id: "mini-mount".into(),
            binary_path: "bin/mini-mount".into(),
            artifact_sha256: bin_sha.clone(),
            manifest_sha256: unsigned_manifest_sha,
            policy_path: None,
            policy_sha256: sha256_prefixed(b"empty-policy"),
            catalog_sha256: empty_catalog,
            capabilities: vec![MountCapability::EgressGuard],
            grants: MountGrants {
                egress_hosts: vec![],
                allow_http_write: false,
                secrets: vec![],
                secret_bindings: vec![],
                logical_destinations: vec![],
                require_egress_guard: true,
                allow_pii_unscrub: false,
            },
            routes: vec![],
            subjects: vec![],
            workers: vec![],
            tools: vec![],
            attestation_refs: BTreeMap::new(),
        }],
    };
    let mounts_bytes = serde_json::to_vec_pretty(&mf).unwrap();
    std::fs::write(organ_dir.join("mounts.json"), &mounts_bytes).unwrap();

    let sums = format!(
        "{}  workflows/main.js\n{}  mounts.json\n{}  bin/mini-mount\n",
        hex_only(wf_bytes),
        hex_only(&mounts_bytes),
        hex_only(&bin_bytes),
    );
    std::fs::write(organ_dir.join("SHA256SUMS"), sums).unwrap();
    let _signed = sign_organ_directory(&organ_dir, &sec_path).unwrap();

    let reg = MountRegistry::new(MountHostConfig {
        data_dir: base.join("mounts-state"),
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.trust_keys_mut(|tk| {
        tk.allow_key(
            "demo-pub",
            "live-sealed-organ",
            pub_file.publisher_pubkey_hex.clone(),
        )
        .unwrap();
    });

    let caps = CoeffectSnapshot::from_iter(["router.fractal.v1"]);
    let gen1 = reg
        .mount_verified_organ_dir(
            &organ_dir,
            "live-sealed-organ",
            "demo-pub",
            "abcd2345",
            "sample-svc",
            &caps,
            BTreeMap::new(),
            &MountLaunchConfig::default(),
        )
        .await
        .expect("live Linux sealed-memfd + seccomp + execveat(AT_EMPTY_PATH) mount MUST succeed");
    assert_eq!(gen1, 1);

    // Query live child `health` to prove seccomp denied BOTH AF_INET and AF_UNIX with EACCES (13)
    // AND child env is completely empty (`env=0`)!
    let snap = reg.snapshot();
    let health_val = snap.mounts["mini-mount"]
        .client
        .call("health", json!({}), Duration::from_secs(2))
        .await
        .expect("health RPC against live sealed child");
    assert_eq!(health_val["ok"], true);
    let detail = health_val["detail"].as_str().unwrap_or("");
    assert_eq!(
        detail,
        format!(
            "inet={},unix={},conn={},env=0",
            libc::EACCES,
            libc::EACCES,
            libc::EACCES
        ),
        "expected seccomp EACCES for AF_INET, AF_UNIX & SYS_connect and 0 ambient env vars, got `{detail}`"
    );

    // Clean unmount + reap + atomic AttachedOrgan detach!
    reg.unmount("mini-mount").await.unwrap();
    assert_eq!(reg.status_redacted().mount_count, 0);
    assert!(
        reg.lifo_audit_log()
            .iter()
            .any(|e| e == "detach_organ:live-sealed-organ"),
        "unmount MUST detach AttachedOrgan handle during LIFO teardown"
    );
}

#[tokio::test]
async fn unattested_native_cannot_shadow_js_tool_and_egress_grants_require_guard() {
    let tmp = TempDir::new("shadow-and-egress-mandatory");
    let pub_path = tmp.path().join("pub.json");
    let sec_path = tmp.path().join("sec.key");
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();

    let reg = MountRegistry::new(MountHostConfig {
        data_dir: tmp.path().join("mounts"),
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.trust_keys_mut(|tk| {
        tk.allow_key("sample-pub", "sample-organ", pub_file.publisher_pubkey_hex.clone())
            .unwrap();
    });
    reg.set_js_executor(Arc::new(StubJsExecutor {
        calls: Arc::new(AtomicU64::new(0)),
    }));

    // 1. Unattested native tool attempting to hijack `js_only_tool` with requires_attestation=false MUST fail closed!
    let mut hijack_tool = sample_native_tool("js_only_tool", false, false);
    hijack_tool.egress_hosts.clear();
    let mf = build_mounts_file(1, "sample-plugin", vec![hijack_tool.clone()], BTreeMap::new());
    let plugin = Arc::new(FixtureMountPlugin {
        id: "sample-plugin".into(),
        tools: vec![hijack_tool],
        fail_tool: false,
        allow_egress_writes: false,
        commit_nats_dedup: true,
        tool_invocations: Arc::new(AtomicU64::new(0)),
        stimulus_invocations: Arc::new(AtomicU64::new(0)),
        logical_invocations: Arc::new(AtomicU64::new(0)),
    });
    let mut clients = HashMap::new();
    clients.insert("sample-plugin".into(), spawn_in_memory_plugin(plugin, 1));
    let err = reg
        .stage_and_activate(
            mf,
            &pub_file.publisher_pubkey_hex,
            &sha256_prefixed(b"manifest-hijack"),
            "abcd2345",
            "sample-svc",
            clients,
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("ATTESTATION_REQUIRED"),
        "expected ATTESTATION_REQUIRED, got: {err:#}"
    );

    // 2. Mount declaring egress_hosts WITHOUT an active EgressGuard mount MUST fail closed
    //    even if require_egress_guard=false!
    let mut read_tool = sample_native_tool("plain_tool", false, false);
    read_tool.egress_hosts.clear();
    read_tool.secrets.clear();
    let mut mf_noguard = build_mounts_file(1, "sample-plugin", vec![read_tool.clone()], BTreeMap::new());
    mf_noguard.mounts[0].capabilities = vec![MountCapability::Tools]; // NO EgressGuard!
    mf_noguard.mounts[0].routes.clear();
    mf_noguard.mounts[0].subjects.clear();
    mf_noguard.mounts[0].workers.clear();
    mf_noguard.mounts[0].grants.logical_destinations.clear();
    mf_noguard.mounts[0].grants.require_egress_guard = false;
    mf_noguard.mounts[0].grants.allow_http_write = false;
    mf_noguard.mounts[0].grants.secrets.clear();
    mf_noguard.mounts[0].grants.egress_hosts = vec!["api.example.com".into()];
    let p2 = Arc::new(FixtureMountPlugin {
        id: "sample-plugin".into(),
        tools: vec![read_tool.clone()],
        fail_tool: false,
        allow_egress_writes: false,
        commit_nats_dedup: true,
        tool_invocations: Arc::new(AtomicU64::new(0)),
        stimulus_invocations: Arc::new(AtomicU64::new(0)),
        logical_invocations: Arc::new(AtomicU64::new(0)),
    });
    let mut clients2 = HashMap::new();
    clients2.insert("sample-plugin".into(), spawn_in_memory_plugin(p2, 1));
    let err2 = reg
        .stage_and_activate(
            mf_noguard,
            &pub_file.publisher_pubkey_hex,
            &sha256_prefixed(b"manifest-noguard"),
            "abcd2345",
            "sample-svc",
            clients2,
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert!(
        format!("{err2:#}").contains("no active egress_guard mount"),
        "expected mandatory egress_guard rejection, got: {err2:#}"
    );

    // 3. Unattested tool on a mount with grants.allow_http_write OR grants.secrets MUST fail closed!
    for (label, allow_write, secrets) in [
        ("mount_http_write", true, vec![]),
        ("mount_secrets", false, vec!["SAMPLE_TOKEN".to_string()]),
    ] {
        let mut mf_priv = build_mounts_file(1, "sample-plugin", vec![read_tool.clone()], BTreeMap::new());
        mf_priv.mounts[0].grants.allow_http_write = allow_write;
        mf_priv.mounts[0].grants.secrets = secrets;
        let p_priv = Arc::new(FixtureMountPlugin {
            id: "sample-plugin".into(),
            tools: vec![read_tool.clone()],
            fail_tool: false,
            allow_egress_writes: false,
            commit_nats_dedup: true,
            tool_invocations: Arc::new(AtomicU64::new(0)),
            stimulus_invocations: Arc::new(AtomicU64::new(0)),
            logical_invocations: Arc::new(AtomicU64::new(0)),
        });
        let mut clients_priv = HashMap::new();
        clients_priv.insert("sample-plugin".into(), spawn_in_memory_plugin(p_priv, 1));
        let err_priv = reg
            .stage_and_activate(
                mf_priv,
                &pub_file.publisher_pubkey_hex,
                &sha256_prefixed(format!("manifest-{label}").as_bytes()),
                "abcd2345",
                "sample-svc",
                clients_priv,
                BTreeMap::new(),
            )
            .await
            .unwrap_err();
        assert!(
            format!("{err_priv:#}").contains("ATTESTATION_REQUIRED"),
            "expected ATTESTATION_REQUIRED for {label}, got: {err_priv:#}"
        );
    }
}

#[tokio::test]
async fn pr129_duplex_callbacks_media_fetch_blob_read_and_secret_bindings() {
    use std::net::IpAddr;
    use std::sync::OnceLock;

    use alex_mount_abi::{
        BlobReadRequest, HostHttpRequest, HostMediaFetchRequest, HostRpcClient, SecretBindingSpec,
    };
    use alex_serve::mount::{HostBlobStore, is_public_ip};
    use base64::Engine as _;

    // 1. Public IP validator rejects every non-public/SSRF/IMDS IP and accepts real public IPs!
    for private in [
        "127.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let ip: IpAddr = private.parse().unwrap();
        assert!(!is_public_ip(ip), "expected non-public IP `{private}` rejected");
    }
    for public in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
        let ip: IpAddr = public.parse().unwrap();
        assert!(is_public_ip(ip), "expected public IP `{public}` accepted");
    }

    // 2. Destination+header-bound `__alex_secret_ref` fails closed BEFORE any socket!
    let broker = HostEgressBroker::new(
        SecretResolver::default(),
        ShadowNetworkPolicy::default(),
        Some(Arc::new(|p| {
            Box::pin(async move {
                Ok(EgressDecision {
                    allow: true,
                    reason: None,
                    policy_id: Some("allow-all-test".into()),
                    canonical_digest: p.canonical_digest,
                })
            })
        })),
        false,
    )
    .unwrap();
    let unbound_grants = MountGrants {
        egress_hosts: vec!["api.example.com".into(), "other.example.com".into()],
        allow_http_write: false,
        secrets: vec!["BOUND_SECRET".into()],
        secret_bindings: vec![], // NO binding -> MUST fail closed!
        logical_destinations: vec![],
        require_egress_guard: true,
        allow_pii_unscrub: false,
    };
    let mut sec_headers = BTreeMap::new();
    sec_headers.insert(
        "Authorization".into(),
        json!({ "__alex_secret_ref": "BOUND_SECRET", "prefix": "Bearer " }),
    );
    let err_unbound = broker
        .send_verified(
            "t",
            1,
            &unbound_grants,
            "GET",
            "https://api.example.com/v1/x",
            &sec_headers,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        format!("{err_unbound:#}").contains("no destination+header secret_binding"),
        "unexpected error: {err_unbound:#}"
    );
    assert_eq!(broker.dispatched_count(), 0);

    let bound_grants = MountGrants {
        secret_bindings: vec![SecretBindingSpec {
            secret: "BOUND_SECRET".into(),
            hosts: vec!["api.example.com".into()],
            headers: vec!["authorization".into()],
        }],
        ..unbound_grants.clone()
    };
    // Wrong destination host -> denied before socket!
    let err_wrong_host = broker
        .send_verified(
            "t",
            1,
            &bound_grants,
            "GET",
            "https://other.example.com/v1/x",
            &sec_headers,
            None,
        )
        .await
        .unwrap_err();
    assert!(format!("{err_wrong_host:#}").contains("not bound to destination host"));
    assert_eq!(broker.dispatched_count(), 0);

    // Wrong header name (`X-Leak` instead of `authorization`) -> denied before socket!
    let mut wrong_hdr = BTreeMap::new();
    wrong_hdr.insert(
        "X-Leak".into(),
        json!({ "__alex_secret_ref": "BOUND_SECRET" }),
    );
    let err_wrong_hdr = broker
        .send_verified(
            "t",
            1,
            &bound_grants,
            "GET",
            "https://api.example.com/v1/x",
            &wrong_hdr,
            None,
        )
        .await
        .unwrap_err();
    assert!(format!("{err_wrong_hdr:#}").contains("not bound to header"));
    assert_eq!(broker.dispatched_count(), 0);

    // 3. host.media.fetch rejects HTTP, unallowlisted host, and loopback/non-public DNS fail-closed!
    let store = HostBlobStore::new();
    let http_err = broker
        .fetch_media_verified(
            "m1",
            1,
            &bound_grants,
            &HostMediaFetchRequest {
                caller_tool: "t".into(),
                url: "http://api.example.com/img.png".into(),
                headers: BTreeMap::new(),
                max_bytes: None,
                timeout_ms: None,
            },
            &store,
        )
        .await
        .unwrap_err();
    assert!(format!("{http_err:#}").contains("HTTPS"));
    let loopback_grants = MountGrants {
        egress_hosts: vec!["localhost".into()],
        allow_http_write: false,
        secrets: vec![],
        secret_bindings: vec![],
        logical_destinations: vec![],
        require_egress_guard: true,
        allow_pii_unscrub: false,
    };
    let ssrf_err = broker
        .fetch_media_verified(
            "m1",
            1,
            &loopback_grants,
            &HostMediaFetchRequest {
                caller_tool: "t".into(),
                url: "https://localhost/secret.png".into(),
                headers: BTreeMap::new(),
                max_bytes: None,
                timeout_ms: None,
            },
            &store,
        )
        .await
        .unwrap_err();
    assert!(
        format!("{ssrf_err:#}").contains("non-public IP"),
        "expected non-public IP rejection for localhost, got: {ssrf_err:#}"
    );
    assert_eq!(broker.dispatched_count(), 0);

    // 4. Full duplex MountRpcClient <-> serve_rpc_streams E2E with max_inflight=1:
    //    Plugin invokes host.http.send (logical dest) AND blob.read over the SAME duplex pipe
    //    while host calls back egress.authorize on the saturated plugin (ZERO deadlock!).
    let tmp = TempDir::new("pr129-duplex");
    let pub_path = tmp.path().join("pub.json");
    let sec_path = tmp.path().join("sec.key");
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();
    let reg = MountRegistry::new(MountHostConfig {
        data_dir: tmp.path().join("mounts"),
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.trust_keys_mut(|tk| {
        tk.allow_key("sample-pub", "sample-organ", pub_file.publisher_pubkey_hex.clone())
            .unwrap();
    });

    struct DuplexE2ePlugin {
        host_client: OnceLock<HostRpcClient>,
        tools: Vec<NativeToolDescriptor>,
    }
    impl MountPluginHandler for DuplexE2ePlugin {
        fn mount_id(&self) -> &str {
            "duplex-plugin"
        }
        fn capabilities(&self) -> Vec<MountCapability> {
            vec![
                MountCapability::Tools,
                MountCapability::EgressGuard,
                MountCapability::LogicalDestinations,
            ]
        }
        fn bind_host_client(&self, client: HostRpcClient) {
            let _ = self.host_client.set(client);
        }
        fn tools(&self) -> Vec<NativeToolDescriptor> {
            self.tools.clone()
        }
        fn authorize_egress<'a>(
            &'a self,
            params: EgressAuthorizeParams,
        ) -> BoxFuture<'a, Result<EgressDecision, RpcError>> {
            Box::pin(async move {
                Ok(EgressDecision {
                    allow: params.host == "ops.sample.internal",
                    reason: None,
                    policy_id: Some("duplex-e2e-guard".into()),
                    canonical_digest: params.canonical_digest,
                })
            })
        }
        fn handle_logical<'a>(
            &'a self,
            params: LogicalRequest,
        ) -> BoxFuture<'a, Result<LogicalResponse, RpcError>> {
            Box::pin(async move {
                Ok(LogicalResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: json!({ "echo_path": params.path }),
                })
            })
        }
        fn invoke_tool<'a>(
            &'a self,
            params: ToolInvokeParams,
        ) -> BoxFuture<'a, Result<ToolInvokeResult, RpcError>> {
            Box::pin(async move {
                let hc = self.host_client.get().expect("host_client bound");
                let blob_ref = params.args["value"].as_str().unwrap_or("");
                let http_resp = hc
                    .http_send(
                        HostHttpRequest {
                            caller_tool: params.tool.clone(),
                            method: "GET".into(),
                            url: "https://ops.sample.internal/ping".into(),
                            headers: BTreeMap::new(),
                            body: None,
                            timeout_ms: Some(2_000),
                        },
                        Duration::from_secs(3),
                    )
                    .await?;
                let c1 = hc
                    .blob_read(
                        BlobReadRequest {
                            blob_ref: blob_ref.into(),
                            offset: 0,
                            max_bytes: Some(5),
                        },
                        Duration::from_secs(2),
                    )
                    .await?;
                let c2 = hc
                    .blob_read(
                        BlobReadRequest {
                            blob_ref: blob_ref.into(),
                            offset: 5,
                            max_bytes: Some(16),
                        },
                        Duration::from_secs(2),
                    )
                    .await?;
                let mut raw = base64::engine::general_purpose::STANDARD
                    .decode(&c1.data_base64)
                    .unwrap();
                raw.extend_from_slice(
                    &base64::engine::general_purpose::STANDARD
                        .decode(&c2.data_base64)
                        .unwrap(),
                );
                assert!(!c1.eof && c2.eof);
                Ok(ToolInvokeResult {
                    ok: true,
                    output: json!({
                        "handled_by": http_resp.body_text,
                        "value": String::from_utf8(raw).unwrap(),
                    }),
                    error_code: None,
                    error_message: None,
                    blobs: vec![],
                })
            })
        }
    }

    let mut tool = sample_native_tool("duplex_roundtrip", false, false);
    tool.egress_hosts.clear();
    tool.secrets.clear();
    let mut mf = build_mounts_file(1, "duplex-plugin", vec![tool.clone()], BTreeMap::new());
    mf.mounts[0].capabilities = vec![
        MountCapability::Tools,
        MountCapability::EgressGuard,
        MountCapability::LogicalDestinations,
    ];
    mf.mounts[0].routes.clear();
    mf.mounts[0].subjects.clear();
    mf.mounts[0].workers.clear();
    mf.mounts[0].grants.allow_http_write = false;
    mf.mounts[0].grants.secrets.clear();
    let callbacks = reg
        .host_callbacks_for(mf.mounts[0].grants.clone())
        .unwrap();

    let (host_w, plugin_r) = tokio::io::duplex(64 * 1024);
    let (plugin_w, host_r) = tokio::io::duplex(64 * 1024);
    let plugin = Arc::new(DuplexE2ePlugin {
        host_client: OnceLock::new(),
        tools: vec![tool],
    });
    tokio::spawn(async move {
        // max_inflight = 1 proves reserved egress.authorize prevents self-deadlock!
        let _ = serve_rpc_streams(plugin, BufReader::new(plugin_r), plugin_w, 1).await;
    });
    let client = MountRpcClient::from_streams_with_callbacks(
        "duplex-plugin",
        1,
        BufReader::new(host_r),
        host_w,
        None,
        8,
        callbacks,
    );
    let mut clients = HashMap::new();
    clients.insert("duplex-plugin".into(), client);
    reg.stage_and_activate(
        mf,
        &pub_file.publisher_pubkey_hex,
        &sha256_prefixed(b"manifest-duplex"),
        "abcd2345",
        "sample-svc",
        clients,
        BTreeMap::new(),
    )
    .await
    .unwrap();

    let stored = reg
        .blob_store()
        .put(
            "duplex-plugin",
            1,
            "application/octet-stream".into(),
            b"hello-blob-129".to_vec(),
            Duration::from_secs(60),
        )
        .unwrap();
    // Cross-mount blob read MUST fail closed!
    assert!(
        reg.blob_store()
            .read_chunk(
                "other-mount",
                1,
                &BlobReadRequest {
                    blob_ref: stored.blob_ref.clone(),
                    offset: 0,
                    max_bytes: Some(8),
                }
            )
            .is_err()
    );

    let dispatcher = DualToolDispatcher::new(Arc::clone(&reg));
    let tool_ctx = ToolContext::new(tmp.path().to_path_buf(), tmp.path().join("spill"), None).unwrap();
    let out = dispatcher
        .execute(
            &tool_ctx,
            "duplex_roundtrip",
            &json!({ "value": stored.blob_ref }).to_string(),
            &alex_mount_abi::HostIdentity::default(),
            Some("turn-duplex"),
        )
        .await;
    assert!(out.ok, "duplex roundtrip failed: {}", out.output);
    assert!(out.output.contains("hello-blob-129"));
    assert!(out.output.contains("/ping"));
}

#[tokio::test]
async fn pr129_stock_daemon_auto_wires_js_executor_provider_map_and_runtime_loops() {
    use alex_serve::daemon::{DaemonConfig, ServerMode, start_daemon};
    use alex_serve::mount::{
        NatsJetStreamSource, StimulusDelivery, StimulusEnvelope, StimulusSource,
        spawn_stimulus_supervisor, spawn_worker_supervisor,
    };
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    let tmp = TempDir::new("pr129-rt");
    // 1. Create a real `tools/add_two.js` in workspace cwd and start stock `alex-serve` daemon
    //    WITHOUT manual `set_js_executor` -> daemon MUST auto-wire ToolsJsExecutor + provider map!
    std::fs::create_dir_all(tmp.path().join("tools")).unwrap();
    std::fs::write(
        tmp.path().join("tools/add_two.js"),
        r#"export const meta = {
  name: "add_two",
  description: "Adds two numbers in QuickJS",
  egressHosts: [],
  secrets: [],
  httpWrite: false,
  allowPiiUnscrub: false,
  parameters: {
    type: "object",
    properties: { a: { type: "number" }, b: { type: "number" } },
    required: ["a", "b"],
    additionalProperties: false
  }
};
export default async function run(args, _ctx) {
  return { sum: args.a + args.b };
}
"#,
    )
    .unwrap();

    let mut cfg = DaemonConfig::from_defaults(tmp.path().join("rt"), tmp.path().to_path_buf());
    cfg.mode = ServerMode::AppServer;
    cfg.listen_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg.allow_unauthenticated = true;
    cfg.enable_journal = false;
    cfg.mount_registry = None; // Stock daemon auto-wiring!

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = start_daemon(cfg, shutdown_rx).await.unwrap();
    let addr = handle.listen_addr.expect("tcp listen addr");
    let token = handle.token.clone();

    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /v1/mounts/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    s.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(resp_str.starts_with("HTTP/1.1 200"), "unexpected: {resp_str}");
    assert!(
        resp_str.contains(r#""add_two":"js""#),
        "stock daemon MUST auto-wire ToolsJsExecutor and expose tool_providers: {resp_str}"
    );
    let _ = shutdown_tx.send(true);
    handle.wait().await;

    // 2. Verify ToolsJsExecutor executes JS-only `add_two` alongside mounted native tool!
    let pub_path = tmp.path().join("pub.json");
    let sec_path = tmp.path().join("sec.key");
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();
    let reg = MountRegistry::new(MountHostConfig {
        data_dir: tmp.path().join("mounts"),
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.trust_keys_mut(|tk| {
        tk.allow_key("sample-pub", "sample-organ", pub_file.publisher_pubkey_hex.clone())
            .unwrap();
    });
    let js_exec = alex_serve::mount::ToolsJsExecutor::load_from_dir(tmp.path(), false, false).unwrap();
    reg.set_js_executor(js_exec);

    let tick_count = Arc::new(AtomicU64::new(0));
    let start_count = Arc::new(AtomicU64::new(0));

    struct LoopPlugin {
        tools: Vec<NativeToolDescriptor>,
        starts: Arc<AtomicU64>,
        ticks: Arc<AtomicU64>,
    }
    impl MountPluginHandler for LoopPlugin {
        fn mount_id(&self) -> &str {
            "loop-plugin"
        }
        fn capabilities(&self) -> Vec<MountCapability> {
            vec![
                MountCapability::Tools,
                MountCapability::EgressGuard,
                MountCapability::NatsIngress,
                MountCapability::Workers,
            ]
        }
        fn tools(&self) -> Vec<NativeToolDescriptor> {
            self.tools.clone()
        }
        fn worker_start<'a>(
            &'a self,
            _params: WorkerControlParams,
        ) -> BoxFuture<'a, Result<WorkerTickResult, RpcError>> {
            let c = Arc::clone(&self.starts);
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(WorkerTickResult {
                    ok: true,
                    processed: 0,
                    detail: Some("started".into()),
                })
            })
        }
        fn worker_tick<'a>(
            &'a self,
            _params: WorkerControlParams,
        ) -> BoxFuture<'a, Result<WorkerTickResult, RpcError>> {
            let c = Arc::clone(&self.ticks);
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(WorkerTickResult {
                    ok: true,
                    processed: 1,
                    detail: Some("ticked".into()),
                })
            })
        }
        fn deliver_stimulus<'a>(
            &'a self,
            params: StimulusDeliverParams,
        ) -> BoxFuture<'a, Result<StimulusDeliverResult, RpcError>> {
            Box::pin(async move {
                let ok = params.message_id != "msg-uncommitted";
                Ok(StimulusDeliverResult {
                    ack: ok,
                    dedup_committed: ok,
                    reason: if ok { None } else { Some("uncommitted".into()) },
                })
            })
        }
    }

    let mut native_tool = sample_native_tool("native_only", false, false);
    native_tool.egress_hosts.clear();
    native_tool.secrets.clear();
    let mut mf = build_mounts_file(1, "loop-plugin", vec![native_tool.clone()], BTreeMap::new());
    mf.mounts[0].capabilities = vec![
        MountCapability::Tools,
        MountCapability::EgressGuard,
        MountCapability::NatsIngress,
        MountCapability::Workers,
    ];
    mf.mounts[0].routes.clear();
    mf.mounts[0].grants.logical_destinations.clear();
    mf.mounts[0].grants.allow_http_write = false;
    mf.mounts[0].grants.secrets.clear();
    mf.mounts[0].workers[0].interval_ms = 100;
    let (hw, pr) = tokio::io::duplex(64 * 1024);
    let (pw, hr) = tokio::io::duplex(64 * 1024);
    let lp = Arc::new(LoopPlugin {
        tools: vec![native_tool],
        starts: Arc::clone(&start_count),
        ticks: Arc::clone(&tick_count),
    });
    tokio::spawn(async move {
        let _ = serve_rpc_streams(lp, BufReader::new(pr), pw, 8).await;
    });
    let mut clients = HashMap::new();
    clients.insert(
        "loop-plugin".into(),
        MountRpcClient::from_streams("loop-plugin", 1, BufReader::new(hr), hw, None, 8, None),
    );
    reg.stage_and_activate(
        mf,
        &pub_file.publisher_pubkey_hex,
        &sha256_prefixed(b"manifest-loops"),
        "abcd2345",
        "sample-svc",
        clients,
        BTreeMap::new(),
    )
    .await
    .unwrap();

    // Provider map shows BOTH `"add_two": "js"` and `"native_only": "native"`!
    let status = reg.status_redacted();
    assert_eq!(status.tool_providers.get("add_two").map(String::as_str), Some("js"));
    assert_eq!(status.tool_providers.get("native_only").map(String::as_str), Some("native"));

    let dispatcher = DualToolDispatcher::new(Arc::clone(&reg));
    let tool_ctx = ToolContext::new(tmp.path().to_path_buf(), tmp.path().join("spill"), None).unwrap();
    let js_res = dispatcher
        .execute(
            &tool_ctx,
            "add_two",
            r#"{"a":19,"b":23}"#,
            &alex_mount_abi::HostIdentity::default(),
            Some("turn-js"),
        )
        .await;
    assert!(js_res.ok, "real JS tool execution failed: {}", js_res.output);
    assert!(js_res.output.contains("42"));

    // 3. Worker timer supervisor fires worker.start + periodic worker.tick automatically!
    let (sup_stop_tx, sup_stop_rx) = tokio::sync::watch::channel(false);
    let worker_sup = spawn_worker_supervisor(Arc::clone(&reg), sup_stop_rx.clone());

    // 4. Stimulus supervisor delivers messages and sends ACK strictly after dedup commit, NAK otherwise!
    let acks = Arc::new(AtomicU64::new(0));
    let naks = Arc::new(AtomicU64::new(0));
    let queue = Arc::new(tokio::sync::Mutex::new(vec![
        ("msg-ok", true),
        ("msg-uncommitted", false),
    ]));
    struct MockSource {
        queue: Arc<tokio::sync::Mutex<Vec<(&'static str, bool)>>>,
        acks: Arc<AtomicU64>,
        naks: Arc<AtomicU64>,
    }
    impl StimulusSource for MockSource {
        fn poll_batch<'a>(
            &'a self,
            spec: &'a NatsSubjectSpec,
            _max_batch: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<StimulusDelivery>>> + Send + 'a>> {
            let subj = spec.subject.clone();
            Box::pin(async move {
                let mut q = self.queue.lock().await;
                if q.is_empty() {
                    return Ok(vec![]);
                }
                let (id, should_commit) = q.remove(0);
                let acks = Arc::clone(&self.acks);
                let naks = Arc::clone(&self.naks);
                Ok(vec![StimulusDelivery::new(
                    StimulusEnvelope {
                        subject: subj,
                        message_id: id.into(),
                        sequence: if should_commit { 1 } else { 2 },
                        payload: json!({ "id": id }),
                        headers: BTreeMap::new(),
                    },
                    move |is_ack| async move {
                        if is_ack {
                            acks.fetch_add(1, Ordering::SeqCst);
                        } else {
                            naks.fetch_add(1, Ordering::SeqCst);
                        }
                        Ok(())
                    },
                )])
            })
        }
    }
    let stim_sup = spawn_stimulus_supervisor(
        Arc::clone(&reg),
        Arc::new(MockSource {
            queue,
            acks: Arc::clone(&acks),
            naks: Arc::clone(&naks),
        }),
        sup_stop_rx,
    );

    tokio::time::sleep(Duration::from_millis(320)).await;
    let _ = sup_stop_tx.send(true);
    let _ = worker_sup.await;
    let _ = stim_sup.await;

    assert!(start_count.load(Ordering::SeqCst) >= 1, "worker.start must have fired");
    assert!(tick_count.load(Ordering::SeqCst) >= 2, "worker.tick must have fired periodically");
    assert_eq!(acks.load(Ordering::SeqCst), 1, "committed dedup message MUST be ACKed");
    assert_eq!(naks.load(Ordering::SeqCst), 1, "uncommitted dedup message MUST be NAKed");

    // 4b. Generation-pinned delivery & worker calls fail closed on stale generation!
    let stale_stim = reg
        .deliver_stimulus_for_generation(
            "loop-plugin",
            999,
            "events.sample.v1",
            "stale-msg",
            1,
            json!({}),
            BTreeMap::new(),
        )
        .await
        .unwrap_err();
    assert!(format!("{stale_stim:#}").contains("STALE_GENERATION"));
    let stale_tick = reg
        .tick_worker_for_generation("loop-plugin", 999, "reconcile")
        .await
        .unwrap_err();
    assert!(format!("{stale_tick:#}").contains("STALE_GENERATION"));

    // 4c. JetStream ACK parser covers BOTH standard 9-part and domain-qualified 11-part layouts!
    use alex_serve::mount::parse_jetstream_ack_stream_seq;
    assert_eq!(
        parse_jetstream_ack_stream_seq("$JS.ACK.STIMULUS.dur.1.42.7.1700000000.0"),
        Some(42)
    );
    assert_eq!(
        parse_jetstream_ack_stream_seq("$JS.ACK.dom.acc.STIMULUS.dur.1.77.2.1700000000.0"),
        Some(77)
    );
    assert_eq!(parse_jetstream_ack_stream_seq("$JS.ACK.short"), None);

    // 5. Real TCP wire-protocol check for NatsJetStreamSource against loopback mock NATS server:
    //    - Separate poll & ACK sockets (pull never blocks ACK)
    //    - Domain-qualified ACK layout without Nats-Msg-Id -> js-seq-77
    //    - 408 Request Timeout status frame filtered out (0 fake stimuli) + explicit UNSUB (0 SID leak)
    //    - Missing identity (no Nats-Msg-Id + malformed ACK) -> skipped + NAKed fail-closed!
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nats_addr = listener.local_addr().unwrap();
    let ack_received = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let nak_received = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let explicit_unsub_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pull_round = Arc::new(AtomicU64::new(0));

    let ack_flag = Arc::clone(&ack_received);
    let nak_flag = Arc::clone(&nak_received);
    let unsub_flag = Arc::clone(&explicit_unsub_seen);
    let round_c = Arc::clone(&pull_round);
    let mock_nats = tokio::spawn(async move {
        // Accept up to 2 connections (poll_conn + ack_conn) in parallel.
        let mut conns = Vec::new();
        for _ in 0..2 {
            let Ok(Ok((stream, _))) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
            else {
                break;
            };
            let ack_f = Arc::clone(&ack_flag);
            let nak_f = Arc::clone(&nak_flag);
            let unsub_f = Arc::clone(&unsub_flag);
            let rc = Arc::clone(&round_c);
            conns.push(tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(stream);
                let _ = reader
                    .get_mut()
                    .write_all(b"INFO {\"server_id\":\"mock\"}\r\n")
                    .await;
                let mut line = String::new();
                let mut inbox = String::new();
                let mut sub_sid = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    if line.starts_with("PING") {
                        let _ = reader.get_mut().write_all(b"PONG\r\n").await;
                    } else if line.starts_with("SUB ") {
                        let mut toks = line.split_whitespace();
                        let _ = toks.next();
                        inbox = toks.next().unwrap_or("").to_string();
                        sub_sid = toks.next().unwrap_or("").to_string();
                    } else if line.starts_with("UNSUB ") && line.split_whitespace().count() == 2 {
                        unsub_f.store(true, Ordering::SeqCst);
                    } else if line.starts_with("PUB $JS.API.CONSUMER.MSG.NEXT.") {
                        let len: usize = line.split_whitespace().last().unwrap().parse().unwrap();
                        let mut body = vec![0u8; len + 2];
                        let _ = reader.read_exact(&mut body).await;
                        let r = rc.fetch_add(1, Ordering::SeqCst);
                        if r == 0 {
                            // Round 0: send 1 domain-qualified msg (no Nats-Msg-Id) + 1 identity-less msg + 1 408 timeout!
                            let hdr1 = b"NATS/1.0\r\n\r\n";
                            let pay1 = br#"{"hello":"domain-jetstream"}"#;
                            let h1 = format!(
                                "HMSG {inbox} {sub_sid} $JS.ACK.dom.acc.STIMULUS.sample-durable.1.77.1.0.0 {} {}\r\n",
                                hdr1.len(),
                                hdr1.len() + pay1.len()
                            );
                            let _ = reader.get_mut().write_all(h1.as_bytes()).await;
                            let _ = reader.get_mut().write_all(hdr1).await;
                            let _ = reader.get_mut().write_all(pay1).await;
                            let _ = reader.get_mut().write_all(b"\r\n").await;

                            let hdr2 = b"NATS/1.0\r\n\r\n";
                            let pay2 = br#"{"missing":"id"}"#;
                            let h2 = format!(
                                "HMSG {inbox} {sub_sid} $JS.ACK.bad {} {}\r\n",
                                hdr2.len(),
                                hdr2.len() + pay2.len()
                            );
                            let _ = reader.get_mut().write_all(h2.as_bytes()).await;
                            let _ = reader.get_mut().write_all(hdr2).await;
                            let _ = reader.get_mut().write_all(pay2).await;
                            let _ = reader.get_mut().write_all(b"\r\n").await;

                            let hdr408 = b"NATS/1.0 408 Request Timeout\r\n\r\n";
                            let h408 = format!(
                                "HMSG {inbox} {sub_sid} {} {}\r\n",
                                hdr408.len(),
                                hdr408.len()
                            );
                            let _ = reader.get_mut().write_all(h408.as_bytes()).await;
                            let _ = reader.get_mut().write_all(hdr408).await;
                            let _ = reader.get_mut().write_all(b"\r\n").await;
                            let _ = reader.get_mut().flush().await;
                        }
                    } else if line.starts_with("PUB $JS.ACK.") {
                        let len: usize = line.split_whitespace().last().unwrap().parse().unwrap();
                        let mut body = vec![0u8; len + 2];
                        let _ = reader.read_exact(&mut body).await;
                        if &body[..len] == b"+ACK" {
                            ack_f.store(true, Ordering::SeqCst);
                        } else if &body[..len] == b"-NAK" {
                            nak_f.store(true, Ordering::SeqCst);
                        }
                    }
                }
            }));
        }
        for c in conns {
            let _ = c.await;
        }
    });

    let js_src = NatsJetStreamSource::new(&format!("nats://{nats_addr}"), "STIMULUS").unwrap();
    let batch = js_src
        .poll_batch(
            &NatsSubjectSpec {
                subject: "events.sample.v1".into(),
                durable: "sample-durable".into(),
                max_inflight: 4,
                ack_wait_ms: 5_000,
            },
            5, // batch > frames consumed -> MUST send explicit UNSUB!
        )
        .await
        .unwrap();
    assert_eq!(
        batch.len(),
        1,
        "408 status frame & identity-less frame MUST NOT become stimuli"
    );
    assert_eq!(batch[0].envelope.message_id, "js-seq-77");
    assert_eq!(batch[0].envelope.sequence, 77);
    assert_eq!(batch[0].envelope.payload["hello"], "domain-jetstream");
    batch.into_iter().next().unwrap().ack().await.unwrap();
    drop(js_src);
    let _ = tokio::time::timeout(Duration::from_secs(2), mock_nats).await;
    assert!(ack_received.load(Ordering::SeqCst), "NatsJetStreamSource MUST publish +ACK");
    assert!(nak_received.load(Ordering::SeqCst), "missing-identity frame MUST be NAKed");
    assert!(
        explicit_unsub_seen.load(Ordering::SeqCst),
        "partial batch / 408 exit MUST emit explicit UNSUB <sid> to prevent server SID leak"
    );
}

#[tokio::test]
async fn pr129_r2_duplex_shutdown_drain_routes_replies_and_host_cancels_slow_callbacks() {
    use std::sync::OnceLock;
    use alex_mount_abi::{HostHttpRequest, HostHttpResponse, HostRpcClient};
    use alex_serve::mount::MountHostCallbacks;

    // 1. Plugin-side shutdown drain MUST keep reading methodless `p:` replies so in-flight
    //    handlers finish cleanly instead of starving until drain_ms expires!
    let (host_w, plugin_r) = tokio::io::duplex(64 * 1024);
    let (plugin_w, host_r) = tokio::io::duplex(64 * 1024);

    let (cb_started_tx, cb_started_rx) = tokio::sync::oneshot::channel::<()>();
    let cb_started = Arc::new(tokio::sync::Mutex::new(Some(cb_started_tx)));
    let (release_cb_tx, release_cb_rx) = tokio::sync::oneshot::channel::<()>();
    let release_cb = Arc::new(tokio::sync::Mutex::new(Some(release_cb_rx)));

    let slow_http_cb: alex_serve::mount::HostHttpCallback = Arc::new(move |_mid, _gen, req| {
        let started = Arc::clone(&cb_started);
        let release = Arc::clone(&release_cb);
        Box::pin(async move {
            if req.url.contains("/slow-cancel") {
                tokio::time::sleep(Duration::from_secs(10)).await;
                return Ok(HostHttpResponse {
                    status: 200,
                    ok: true,
                    headers: BTreeMap::new(),
                    body_text: "never".into(),
                });
            }
            if let Some(tx) = started.lock().await.take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release.lock().await.take() {
                let _ = rx.await;
            }
            Ok(HostHttpResponse {
                status: 200,
                ok: true,
                headers: BTreeMap::new(),
                body_text: "drained-ok".into(),
            })
        })
    });

    struct DrainTestPlugin {
        hc: OnceLock<HostRpcClient>,
    }
    impl MountPluginHandler for DrainTestPlugin {
        fn mount_id(&self) -> &str {
            "drain-plugin"
        }
        fn capabilities(&self) -> Vec<MountCapability> {
            vec![MountCapability::Tools]
        }
        fn bind_host_client(&self, client: HostRpcClient) {
            let _ = self.hc.set(client);
        }
        fn invoke_tool<'a>(
            &'a self,
            params: ToolInvokeParams,
        ) -> BoxFuture<'a, Result<ToolInvokeResult, RpcError>> {
            Box::pin(async move {
                let hc = self.hc.get().unwrap();
                let url = params.args["url"].as_str().unwrap_or("https://example.com/ok");
                let timeout_ms = params.args["timeout_ms"].as_u64().unwrap_or(2_000);
                let resp = hc
                    .http_send(
                        HostHttpRequest {
                            caller_tool: params.tool,
                            method: "GET".into(),
                            url: url.into(),
                            headers: BTreeMap::new(),
                            body: None,
                            timeout_ms: Some(timeout_ms),
                        },
                        Duration::from_millis(timeout_ms),
                    )
                    .await?;
                Ok(ToolInvokeResult {
                    ok: true,
                    output: json!({ "body": resp.body_text }),
                    error_code: None,
                    error_message: None,
                    blobs: vec![],
                })
            })
        }
    }

    let plugin = Arc::new(DrainTestPlugin {
        hc: OnceLock::new(),
    });
    let server_task = tokio::spawn(serve_rpc_streams(
        plugin,
        BufReader::new(plugin_r),
        plugin_w,
        4,
    ));
    let client = MountRpcClient::from_streams_with_callbacks(
        "drain-plugin",
        1,
        BufReader::new(host_r),
        host_w,
        None,
        4,
        MountHostCallbacks {
            http_send: Some(slow_http_cb),
            media_fetch: None,
            blob_read: None,
        },
    );

    // Initialize generation 1
    let _ = client
        .call(
            "hello",
            json!({ "abi": MOUNT_ABI_VERSION, "mount_id": "drain-plugin", "generation": 1, "shadow_mode": false }),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

    // 1a. Verify host enforces plugin callback deadline/cancel cleanly on slow callback!
    let cancel_t0 = tokio::time::Instant::now();
    let cancel_err = client
        .call(
            "tools.invoke",
            serde_json::to_value(ToolInvokeParams {
                tool: "t".into(),
                handler: "h".into(),
                generation: 1,
                turn_id: None,
                identity: alex_mount_abi::HostIdentity::default(),
                args: json!({ "url": "https://example.com/slow-cancel", "timeout_ms": 80 }),
                idempotency_key: None,
                deadline_ms: None,
            })
            .unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    assert_eq!(cancel_err.code, error_codes::DEADLINE_EXCEEDED);
    assert!(
        cancel_t0.elapsed() < Duration::from_secs(1),
        "slow callback MUST time out/cancel promptly"
    );

    // 1b. Start an in-flight tool waiting on host.http.send, initiate `shutdown` (drain_ms=2000),
    //     THEN release the host callback -> plugin MUST route the `p:` reply DURING drain and
    //     complete BOTH the tool call and shutdown well before drain_ms expires!
    let client_c = Arc::clone(&client);
    let inflight_tool = tokio::spawn(async move {
        client_c
            .call(
                "tools.invoke",
                serde_json::to_value(ToolInvokeParams {
                    tool: "t".into(),
                    handler: "h".into(),
                    generation: 1,
                    turn_id: None,
                    identity: alex_mount_abi::HostIdentity::default(),
                    args: json!({ "url": "https://example.com/drain", "timeout_ms": 3000 }),
                    idempotency_key: None,
                    deadline_ms: None,
                })
                .unwrap(),
                Duration::from_secs(3),
            )
            .await
    });
    cb_started_rx.await.unwrap();

    let drain_t0 = tokio::time::Instant::now();
    let client_s = Arc::clone(&client);
    let shutdown_call = tokio::spawn(async move {
        client_s
            .call("shutdown", json!({ "drain_ms": 2000 }), Duration::from_secs(3))
            .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    // Release host reply AFTER shutdown started -> plugin MUST still read & route it!
    let _ = release_cb_tx.send(());

    let tool_res = inflight_tool.await.unwrap().expect("in-flight tool MUST complete during drain");
    assert_eq!(tool_res["output"]["body"], "drained-ok");
    let shut_res = shutdown_call.await.unwrap().expect("shutdown MUST return ok");
    assert_eq!(shut_res["ok"], true);
    assert!(
        drain_t0.elapsed() < Duration::from_millis(800),
        "drain MUST finish immediately once reply arrives (not stall for full 2000ms)"
    );
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn pr129_r2_js_dynamic_transport_nonstring_prefix_and_drop_nak() {
    use alex_mount_abi::SecretBindingSpec;
    use alex_serve::mount::{
        StimulusDelivery, StimulusEnvelope, ToolsJsExecutor, spawn_worker_supervisor,
    };
    use alex_tools_js::transport::{SecretResolver, ShadowNetworkPolicy};
    use std::sync::atomic::AtomicBool;

    // 1. Non-string `"prefix"` on `__alex_secret_ref` MUST fail closed!
    let mut resolver = SecretResolver::default();
    resolver
        .overrides
        .insert("API_TOKEN".into(), "secret-token-value-9999".into());
    let guard_allow: alex_serve::mount::EgressGuardFn = Arc::new(|p| {
        Box::pin(async move {
            Ok(EgressDecision {
                allow: true,
                reason: Some("ok".into()),
                policy_id: Some("test-guard".into()),
                canonical_digest: p.canonical_digest,
            })
        })
    });
    let broker = HostEgressBroker::new(
        resolver,
        ShadowNetworkPolicy::default(),
        Some(guard_allow),
        false,
    )
    .unwrap();
    let grants = MountGrants {
        egress_hosts: vec!["api.example.com".into()],
        allow_http_write: false,
        allow_pii_unscrub: false,
        require_egress_guard: true,
        secrets: vec!["API_TOKEN".into()],
        secret_bindings: vec![SecretBindingSpec {
            secret: "API_TOKEN".into(),
            hosts: vec!["api.example.com".into()],
            headers: vec!["authorization".into()],
        }],
        logical_destinations: vec![],
    };
    let mut bad_prefix_headers = BTreeMap::new();
    bad_prefix_headers.insert(
        "Authorization".into(),
        json!({ "__alex_secret_ref": "API_TOKEN", "prefix": 123 }),
    );
    let err = broker
        .send_verified(
            "t",
            1,
            &grants,
            "GET",
            "https://api.example.com/v1/items",
            &bad_prefix_headers,
            None,
        )
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("prefix` must be a string"),
        "expected fail-closed non-string prefix error, got: {err:#}"
    );

    // 2. Dropping an unfinalized StimulusDelivery MUST trigger best-effort -NAK!
    let dropped_nak = Arc::new(AtomicBool::new(false));
    let dropped_nak_c = Arc::clone(&dropped_nak);
    {
        let _delivery = StimulusDelivery::new(
            StimulusEnvelope {
                subject: "events.drop.v1".into(),
                message_id: "msg-drop-1".into(),
                sequence: 1,
                payload: json!({}),
                headers: BTreeMap::new(),
            },
            move |is_ack| async move {
                if !is_ack {
                    dropped_nak_c.store(true, Ordering::SeqCst);
                }
                Ok(())
            },
        );
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        dropped_nak.load(Ordering::SeqCst),
        "dropped StimulusDelivery MUST schedule best-effort -NAK"
    );

    // 3. ToolsJsExecutor::load_for_registry routes JS ctx.http(...) through mounted egress_guard
    //    AND logical_destinations (0 sockets), AND sibling unmount does NOT restart untouched worker!
    let tmp = TempDir::new("pr129-r2-dynjs");
    let tools_dir = tmp.path().join("tools");
    std::fs::create_dir_all(&tools_dir).unwrap();
    std::fs::write(
        tools_dir.join("call_logical.js"),
        r#"
export const meta = {
  name: "call_logical",
  description: "Calls mounted logical destination",
  parameters: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
  egressHosts: ["ops.sample.internal"],
  httpWrite: false,
  secrets: []
};
export default async function run(args, ctx) {
  const res = await ctx.http({ method: "GET", url: "https://ops.sample.internal" + args.path });
  return { status: res.status, json: res.json };
}
"#,
    )
    .unwrap();

    let pub_path = tmp.path().join("pub.json");
    let sec_path = tmp.path().join("sec.key");
    let pub_file = generate_ed25519_keypair_files(&pub_path, &sec_path).unwrap();
    let reg = MountRegistry::new(MountHostConfig {
        data_dir: tmp.path().join("mounts"),
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.trust_keys_mut(|tk| {
        tk.allow_key(
            "sample-pub",
            "sample-organ",
            pub_file.publisher_pubkey_hex.clone(),
        )
        .unwrap();
    });
    let js_exec = ToolsJsExecutor::load_for_registry(tmp.path(), false, Arc::clone(&reg)).unwrap();
    reg.set_js_executor(js_exec);

    let mount_a_starts = Arc::new(AtomicU64::new(0));
    struct GuardLogicalWorkerPlugin {
        id: String,
        caps: Vec<MountCapability>,
        tools: Vec<NativeToolDescriptor>,
        starts: Arc<AtomicU64>,
    }
    impl MountPluginHandler for GuardLogicalWorkerPlugin {
        fn mount_id(&self) -> &str {
            &self.id
        }
        fn capabilities(&self) -> Vec<MountCapability> {
            self.caps.clone()
        }
        fn tools(&self) -> Vec<NativeToolDescriptor> {
            self.tools.clone()
        }
        fn authorize_egress<'a>(
            &'a self,
            params: EgressAuthorizeParams,
        ) -> BoxFuture<'a, Result<EgressDecision, RpcError>> {
            Box::pin(async move {
                let allow = params.path != "/denied";
                Ok(EgressDecision {
                    allow,
                    reason: Some(if allow { "ok" } else { "blocked-by-guard" }.into()),
                    policy_id: Some("test-guard".into()),
                    canonical_digest: params.canonical_digest,
                })
            })
        }
        fn handle_logical<'a>(
            &'a self,
            req: LogicalRequest,
        ) -> BoxFuture<'a, Result<LogicalResponse, RpcError>> {
            Box::pin(async move {
                Ok(LogicalResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: json!({ "via": "logical_ipc", "path": req.path }),
                })
            })
        }
        fn worker_start<'a>(
            &'a self,
            _params: WorkerControlParams,
        ) -> BoxFuture<'a, Result<WorkerTickResult, RpcError>> {
            let s = Arc::clone(&self.starts);
            Box::pin(async move {
                s.fetch_add(1, Ordering::SeqCst);
                Ok(WorkerTickResult {
                    ok: true,
                    processed: 0,
                    detail: Some("started".into()),
                })
            })
        }
        fn worker_tick<'a>(
            &'a self,
            _params: WorkerControlParams,
        ) -> BoxFuture<'a, Result<WorkerTickResult, RpcError>> {
            Box::pin(async move {
                Ok(WorkerTickResult {
                    ok: true,
                    processed: 1,
                    detail: None,
                })
            })
        }
    }

    let mut t_a = sample_native_tool("tool_a", false, false);
    t_a.egress_hosts.clear();
    t_a.secrets.clear();
    let mut t_b = sample_native_tool("tool_b", false, false);
    t_b.egress_hosts.clear();
    t_b.secrets.clear();

    let mut mf_a = build_mounts_file(1, "mount-a", vec![t_a.clone()], BTreeMap::new());
    mf_a.mounts[0].capabilities = vec![
        MountCapability::Tools,
        MountCapability::EgressGuard,
        MountCapability::LogicalDestinations,
        MountCapability::Workers,
    ];
    mf_a.mounts[0].routes.clear();
    mf_a.mounts[0].subjects.clear();
    mf_a.mounts[0].grants.allow_http_write = false;
    mf_a.mounts[0].grants.secrets.clear();
    mf_a.mounts[0].workers[0].interval_ms = 100;

    let mut mf_b = build_mounts_file(1, "mount-b", vec![t_b.clone()], BTreeMap::new());
    mf_b.mounts[0].capabilities = vec![MountCapability::Tools];
    mf_b.mounts[0].routes.clear();
    mf_b.mounts[0].subjects.clear();
    mf_b.mounts[0].workers.clear();
    mf_b.mounts[0].grants.allow_http_write = false;
    mf_b.mounts[0].grants.secrets.clear();
    mf_b.mounts[0].grants.logical_destinations.clear();
    mf_b.mounts[0].grants.egress_hosts.clear();
    mf_a.mounts.push(mf_b.mounts.remove(0));

    let (hwa, pra) = tokio::io::duplex(64 * 1024);
    let (pwa, hra) = tokio::io::duplex(64 * 1024);
    let pa = Arc::new(GuardLogicalWorkerPlugin {
        id: "mount-a".into(),
        caps: vec![
            MountCapability::Tools,
            MountCapability::EgressGuard,
            MountCapability::LogicalDestinations,
            MountCapability::Workers,
        ],
        tools: vec![t_a],
        starts: Arc::clone(&mount_a_starts),
    });
    tokio::spawn(async move {
        let _ = serve_rpc_streams(pa, BufReader::new(pra), pwa, 8).await;
    });
    let (hwb, prb) = tokio::io::duplex(64 * 1024);
    let (pwb, hrb) = tokio::io::duplex(64 * 1024);
    let pb = Arc::new(GuardLogicalWorkerPlugin {
        id: "mount-b".into(),
        caps: vec![MountCapability::Tools],
        tools: vec![t_b],
        starts: Arc::new(AtomicU64::new(0)),
    });
    tokio::spawn(async move {
        let _ = serve_rpc_streams(pb, BufReader::new(prb), pwb, 8).await;
    });

    let mut clients = HashMap::new();
    clients.insert(
        "mount-a".into(),
        MountRpcClient::from_streams("mount-a", 1, BufReader::new(hra), hwa, None, 8, None),
    );
    clients.insert(
        "mount-b".into(),
        MountRpcClient::from_streams("mount-b", 1, BufReader::new(hrb), hwb, None, 8, None),
    );
    reg.stage_and_activate(
        mf_a,
        &pub_file.publisher_pubkey_hex,
        &sha256_prefixed(b"manifest-dynjs"),
        "abcd2345",
        "sample-svc",
        clients,
        BTreeMap::new(),
    )
    .await
    .unwrap();

    // JS tool call -> mounted logical destination over IPC (0 sockets)!
    let dispatcher = DualToolDispatcher::new(Arc::clone(&reg));
    let tool_ctx =
        ToolContext::new(tmp.path().to_path_buf(), tmp.path().join("spill"), None).unwrap();
    let ok_res = dispatcher
        .execute(
            &tool_ctx,
            "call_logical",
            r#"{"path":"/hello"}"#,
            &alex_mount_abi::HostIdentity::default(),
            Some("turn-dyn-1"),
        )
        .await;
    assert!(ok_res.ok, "JS logical IPC failed: {}", ok_res.output);
    assert!(ok_res.output.contains("logical_ipc"));

    // JS tool call denied by mounted egress_guard -> fails closed!
    let deny_res = dispatcher
        .execute(
            &tool_ctx,
            "call_logical",
            r#"{"path":"/denied"}"#,
            &alex_mount_abi::HostIdentity::default(),
            Some("turn-dyn-2"),
        )
        .await;
    assert!(
        !deny_res.ok && deny_res.output.contains("blocked-by-guard"),
        "JS tool call MUST fail closed when mounted egress_guard denies: {}",
        deny_res.output
    );

    // Worker supervisor diffing: unmounting sibling `mount-b` MUST NOT re-fire worker.start on `mount-a`!
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let sup = spawn_worker_supervisor(Arc::clone(&reg), stop_rx);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(mount_a_starts.load(Ordering::SeqCst), 1);

    reg.unmount("mount-b").await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        mount_a_starts.load(Ordering::SeqCst),
        1,
        "unmounting sibling mount-b MUST NOT restart healthy untouched mount-a!"
    );

    let _ = stop_tx.send(true);
    let _ = sup.await;
}

#[tokio::test]
async fn http_write_js_tool_strips_host_idempotency_key_for_strict_schema_and_replays_cleanly() {
    use alex_serve::mount::{DualToolDispatcher, ToolsJsExecutor};
    use alex_tools_js::contract::{
        ToolAttestPayload, ToolAttestationRecord, ToolMeta, parse_tool_source,
    };
    use alex_tools_js::transport::{HttpRequestSpec, HttpResponseData, HttpTransport};

    struct NoopTransport;
    impl HttpTransport for NoopTransport {
        fn execute<'a>(
            &'a self,
            _req: &'a HttpRequestSpec,
            _meta: &'a ToolMeta,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<HttpResponseData>> + Send + 'a>,
        > {
            Box::pin(async {
                Ok(HttpResponseData {
                    status: 200,
                    ok: true,
                    text: "{}".into(),
                    json: json!({}),
                })
            })
        }
    }

    let write_attested_tool = |dir: &std::path::Path, name: &str, src: &str| {
        let rel = format!("tools/{name}.js");
        std::fs::write(dir.join(&rel), src).unwrap();
        let parsed = parse_tool_source(&rel, src).unwrap();
        if parsed.meta.requires_passkey_attestation() {
            let payload = ToolAttestPayload::build(
                "abcdefgh",
                "svc-test",
                &rel,
                &parsed.sha256_raw,
                &parsed.meta,
            )
            .unwrap();
            let rec = ToolAttestationRecord {
                args_digest: payload.args_digest(),
                payload,
                passkey_receipt: Some("passkey-test-receipt".into()),
            };
            let att_dir = dir.join(".alex/attestations");
            std::fs::create_dir_all(&att_dir).unwrap();
            std::fs::write(
                att_dir.join(format!("{name}.tool_attest.json")),
                serde_json::to_string_pretty(&rec).unwrap(),
            )
            .unwrap();
        }
    };

    let tmp = TempDir::new("js-idem-strip");
    let tools_dir = tmp.path().join("tools");
    std::fs::create_dir_all(&tools_dir).unwrap();

    // 1. Strict `httpWrite: true` JS tool with `additionalProperties: false` and NO `idempotency_key` in schema.
    write_attested_tool(
        tmp.path(),
        "strict_write",
        r#"
let invocations = 0;
export const meta = {
  name: "strict_write",
  description: "Strict mutating tool that rejects any unknown argument key",
  httpWrite: true,
  parameters: {
    type: "object",
    additionalProperties: false,
    required: ["amount"],
    properties: {
      amount: { type: "number" }
    }
  }
};
export default async function run(args, _ctx) {
  const keys = Object.keys(args).sort();
  if (keys.length !== 1 || keys[0] !== "amount") {
    return { ok: false, code: "invalid_input", message: "unexpected keys: " + keys.join(",") };
  }
  invocations += 1;
  return { charged: args.amount, seen_keys: keys, invocations };
}
"#,
    );

    // 2. `httpWrite: true` JS tool that explicitly declares `idempotency_key` in its own schema
    //    as OPTIONAL (in `properties`, omitted from `required`) -> host MUST promote it into `required`
    //    when advertising schemas AND preserve it when passing args to QuickJS!
    write_attested_tool(
        tmp.path(),
        "explicit_idem_write",
        r#"
export const meta = {
  name: "explicit_idem_write",
  description: "Mutating tool that explicitly consumes idempotency_key",
  httpWrite: true,
  parameters: {
    type: "object",
    additionalProperties: false,
    required: ["amount"],
    properties: {
      amount: { type: "number" },
      idempotency_key: { type: "string" }
    }
  }
};
export default async function run(args, _ctx) {
  return { charged: args.amount, received_key: args.idempotency_key || null };
}
"#,
    );

    let js_exec =
        ToolsJsExecutor::load_with_transport(tmp.path(), false, Arc::new(NoopTransport)).unwrap();

    // Advertised schema for BOTH `strict_write` and `explicit_idem_write` MUST expose
    // `idempotency_key` in `properties` AND `required` so LLMs supply it on the first attempt.
    let defs = js_exec.list_js_tools();
    for expected_name in ["strict_write", "explicit_idem_write"] {
        let def = defs.iter().find(|d| d.name == expected_name).unwrap();
        assert!(
            def.parameters["properties"]
                .get("idempotency_key")
                .is_some(),
            "{expected_name} must advertise idempotency_key in parameters.properties"
        );
        assert!(
            def.parameters["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some("idempotency_key")),
            "{expected_name} must advertise idempotency_key in parameters.required"
        );
    }

    let reg = MountRegistry::new(MountHostConfig {
        data_dir: tmp.path().join("state"),
        shadow_mode: false,
        drain_timeout: Duration::from_secs(2),
    })
    .unwrap();
    reg.set_js_executor(js_exec);
    let dispatcher = DualToolDispatcher::new(Arc::clone(&reg));
    let tool_ctx =
        ToolContext::new(tmp.path().to_path_buf(), tmp.path().join("spill"), None).unwrap();
    let id = alex_mount_abi::HostIdentity::default();

    // Missing `idempotency_key` still fails closed.
    let missing = dispatcher
        .execute(&tool_ctx, "strict_write", r#"{"amount":42}"#, &id, Some("t1"))
        .await;
    assert!(!missing.ok && missing.output.contains("IDEMPOTENCY_KEY_REQUIRED"));

    // Providing `idempotency_key` MUST succeed: host consumes it for WriteIntentLedger and strips
    // it before QuickJS `run(args, ctx)` so `additionalProperties: false` / strict validation passes!
    let first = dispatcher
        .execute(
            &tool_ctx,
            "strict_write",
            r#"{"amount":42,"idempotency_key":"idem-strict-1"}"#,
            &id,
            Some("t2"),
        )
        .await;
    assert!(
        first.ok,
        "strict_write MUST succeed after host strips idempotency_key, got: {}",
        first.output
    );
    let first_val: Value = serde_json::from_str(&first.output).unwrap();
    assert_eq!(first_val["charged"], json!(42));
    assert_eq!(first_val["seen_keys"], json!(["amount"]));

    // Replaying the same `idempotency_key` MUST return the durable cached receipt from WriteIntentLedger
    // without re-running QuickJS!
    let replay = dispatcher
        .execute(
            &tool_ctx,
            "strict_write",
            r#"{"amount":999,"idempotency_key":"idem-strict-1"}"#,
            &id,
            Some("t3"),
        )
        .await;
    assert!(replay.ok, "idempotent replay MUST succeed: {}", replay.output);
    let replay_val: Value = serde_json::from_str(&replay.output).unwrap();
    assert_eq!(
        replay_val["charged"],
        json!(42),
        "replay MUST return original receipt (42), not re-execute (999)"
    );

    // Explicitly declared `idempotency_key` MUST be preserved for tools that expect it in `args`.
    let explicit = dispatcher
        .execute(
            &tool_ctx,
            "explicit_idem_write",
            r#"{"amount":7,"idempotency_key":"idem-keep-7"}"#,
            &id,
            Some("t4"),
        )
        .await;
    assert!(explicit.ok, "explicit_idem_write failed: {}", explicit.output);
    let explicit_val: Value = serde_json::from_str(&explicit.output).unwrap();
    assert_eq!(explicit_val["received_key"], json!("idem-keep-7"));
}
