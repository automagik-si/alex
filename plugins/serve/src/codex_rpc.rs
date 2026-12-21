//! Native Codex `app-server` JSON-RPC 2.0 parity server (`ws://`, `unix://`, `stdio://`).
//!
//! Lets unmodified official `codex` clients (`codex --remote ws://127.0.0.1:<port>`,
//! `codex --remote unix://<path>`, VS Code / IDE / Desktop via `--stdio`) drive our
//! faster, leaner Qwen4 + omnipresent multimodal Rust `alex-harness` runtime directly.
//!
//! Wire schema verified against `codex-cli 0.172.0` (`codex app-server generate-json-schema`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alex_agentd::alex_llm::{
    AlexLlmClient, AlexLlmConfig, ChatMessage, ContentPart, LlmError, StreamEvent, StreamTurnOpts,
    ThinkingLevel, TokenUsage, default_context_window_for_model, default_max_tokens_for_model,
    estimate_messages_tokens, fetch_enriched_model_catalog, resolve_api_key_with_source,
};
use alex_agentd::media::Store as MediaStore;
use alex_protocol::utc_ms;
use alex_tui::file_search::WorkspaceFileIndex;
use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, broadcast, mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::Role as WsRole;

use alex_harness::prompt::{PromptProfile, resolve_system_prompt};
use alex_harness::compaction::{
    RadixCompactOpts, RadixCompactionInput, compact_messages_radix_async,
    compact_messages_tiered_async, decide_radix_compaction,
};
use alex_harness::multimodal::{load_local_media_part, parse_codex_user_inputs};
use alex_harness::tools::{ToolContext, ToolOutcome, tool_definitions};
use alex_harness::turn_guard::{
    RecoveryAction, TurnGuardState, classify_turn, is_mutating_or_side_effect_tool,
};
use crate::expression::{
    Expression, ExpressionInertia, ExpressionSource, ExpressionUpdate,
    classify_reply_expression_radix_fork, looks_dry_technical_reply,
};
use crate::live_voice::{LiveVoiceConfig, is_safe_voice_id, run_live_voice_session};

const MAX_EMERGENCY_COMPACTIONS_PER_TURN: usize = 3;

/// Runtime configuration shared by the Codex JSON-RPC server.
#[derive(Debug, Clone)]
pub struct CodexRpcConfig {
    pub cwd: PathBuf,
    pub data_dir: PathBuf,
    pub base_url: String,
    pub model: String,
    pub thinking: ThinkingLevel,
    pub api_key_env: Option<String>,
    pub max_tokens: Option<u32>,
    pub context_window: Option<u32>,
    pub max_turns: u64,
    pub enable_tools: bool,
    pub allow_unauthenticated: bool,
}

#[derive(Debug, Clone)]
struct ThreadAttachment {
    id: String,
    path: String,
    mime_type: String,
    label: String,
}

#[derive(Debug, Clone)]
struct ThreadTurnRecord {
    id: String,
    status: String,
    items: Vec<Value>,
    error: Option<Value>,
    started_at: i64,
    completed_at: Option<i64>,
    duration_ms: Option<i64>,
}

struct RealtimeSession {
    outbound_tx: mpsc::UnboundedSender<Value>,
    timeline: Vec<Value>,
}

struct ThreadState {
    id: String,
    name: Option<String>,
    cwd: PathBuf,
    model: String,
    thinking: ThinkingLevel,
    ephemeral: bool,
    expressions: bool,
    expression_inertia: ExpressionInertia,
    archived: bool,
    preview: String,
    created_at: i64,
    updated_at: i64,
    status: String, // "idle" | "active"
    messages: Vec<ChatMessage>,
    turns: Vec<ThreadTurnRecord>,
    total_usage: TokenUsage,
    context_window: u32,
    attachments: Vec<ThreadAttachment>,
    active_turn_id: Option<String>,
    cancel_tx: Option<watch::Sender<bool>>,
    realtime: Option<RealtimeSession>,
    realtime_history: Vec<Value>,
    tool_ctx: Arc<ToolContext>,
}

impl ThreadState {
    fn to_thread_json(&self, include_turns: bool) -> Value {
        let status_json = if self.status == "active" {
            json!({ "type": "active", "activeFlags": [] })
        } else {
            json!({ "type": "idle" })
        };
        let turns_json: Vec<Value> = if include_turns {
            self.turns.iter().map(ThreadTurnRecord::to_json).collect()
        } else {
            Vec::new()
        };
        json!({
            "id": self.id,
            "sessionId": self.id,
            "projectId": "proj_alex_default",
            "name": self.name,
            "preview": self.preview,
            "ephemeral": self.ephemeral,
            "expressions": self.expressions,
            "modelProvider": "alex",
            "model": self.model,
            "reasoningEffort": self.thinking.as_str(),
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
            "status": status_json,
            "cwd": self.cwd.display().to_string(),
            "cliVersion": env!("CARGO_PKG_VERSION"),
            "source": "cli",
            "turns": turns_json,
        })
    }
}

impl ThreadTurnRecord {
    fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("id".into(), json!(self.id));
        obj.insert("status".into(), json!(self.status));
        obj.insert("items".into(), Value::Array(self.items.clone()));
        obj.insert("startedAt".into(), json!(self.started_at));
        if let Some(c) = self.completed_at {
            obj.insert("completedAt".into(), json!(c));
        }
        if let Some(d) = self.duration_ms {
            obj.insert("durationMs".into(), json!(d));
        }
        if let Some(err) = &self.error {
            obj.insert("error".into(), err.clone());
        }
        Value::Object(obj)
    }
}

/// Shared multi-thread Codex `app-server` JSON-RPC 2.0 hub.
pub struct CodexRpcServer {
    cfg: Mutex<CodexRpcConfig>,
    threads: Mutex<HashMap<String, Arc<Mutex<ThreadState>>>>,
    notify_tx: broadcast::Sender<Value>,
    seq: AtomicU64,
    media: Option<Arc<MediaStore>>,
    file_index: WorkspaceFileIndex,
    #[cfg(feature = "mounts")]
    mount_dispatcher: Option<crate::mount::DualToolDispatcher>,
}

impl CodexRpcServer {
    pub fn new(cfg: CodexRpcConfig) -> Arc<Self> {
        let _ = std::fs::create_dir_all(&cfg.data_dir);
        let media = MediaStore::open(&cfg.data_dir.join("media")).ok().map(Arc::new);
        let file_index = WorkspaceFileIndex::spawn(cfg.cwd.clone());
        let (notify_tx, _) = broadcast::channel(2048);
        Arc::new(Self {
            cfg: Mutex::new(cfg),
            threads: Mutex::new(HashMap::new()),
            notify_tx,
            seq: AtomicU64::new(1),
            media,
            file_index,
            #[cfg(feature = "mounts")]
            mount_dispatcher: None,
        })
    }

    #[cfg(feature = "mounts")]
    pub fn new_with_mounts(
        cfg: CodexRpcConfig,
        mount_dispatcher: Option<crate::mount::DualToolDispatcher>,
    ) -> Arc<Self> {
        let _ = std::fs::create_dir_all(&cfg.data_dir);
        let media = MediaStore::open(&cfg.data_dir.join("media")).ok().map(Arc::new);
        let file_index = WorkspaceFileIndex::spawn(cfg.cwd.clone());
        let (notify_tx, _) = broadcast::channel(2048);
        Arc::new(Self {
            cfg: Mutex::new(cfg),
            threads: Mutex::new(HashMap::new()),
            notify_tx,
            seq: AtomicU64::new(1),
            media,
            file_index,
            mount_dispatcher,
        })
    }

    /// Resolve tool definitions preserving `tool_definitions(false)` prefix parity while
    /// appending mounted native/JS tools only when active under `--features mounts`.
    pub fn resolved_tool_definitions(&self, enable_tools: bool) -> Vec<alex_agentd::alex_llm::ToolDef> {
        if !enable_tools {
            return vec![];
        }
        #[cfg(feature = "mounts")]
        if let Some(disp) = &self.mount_dispatcher {
            return disp.tool_definitions(false);
        }
        tool_definitions(false)
    }

    /// Execute one tool call via the shared Dual JS/Native dispatcher when `mounts` is active,
    /// preserving all builtin/MCP tools and never auto-falling back across providers.
    pub async fn execute_tool_call(
        &self,
        tool_ctx: &ToolContext,
        tool_name: &str,
        args_json: &str,
        thread_id: &str,
        turn_id: &str,
    ) -> ToolOutcome {
        #[cfg(feature = "mounts")]
        if let Some(disp) = &self.mount_dispatcher {
            let identity = alex_mount_abi::HostIdentity {
                session_id: Some(thread_id.to_string()),
                ..Default::default()
            };
            return disp
                .execute(tool_ctx, tool_name, args_json, &identity, Some(turn_id))
                .await;
        }
        let _ = (thread_id, turn_id);
        tool_ctx.execute(tool_name, args_json).await
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.notify_tx.subscribe()
    }

    fn emit(&self, method: &str, params: Value) {
        let _ = self.notify_tx.send(json!({
            "method": method,
            "params": params,
        }));
    }

    fn next_item_id(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("item_{n}")
    }

    fn new_uuid(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        generate_uuid_v4(n)
    }

    /// Dispatch a single incoming Codex JSON-RPC message (request or notification).
    /// Returns `Some(response_json)` for requests (with `id`), or `None` for notifications.
    pub async fn handle_message(self: &Arc<Self>, msg: Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return None;
        };
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // Client notifications carry no `id`.
        let req_id = id?;

        match self.dispatch_request(method, params).await {
            Ok(result) => Some(json!({
                "id": req_id,
                "result": result,
            })),
            Err((code, message)) => Some(json!({
                "id": req_id,
                "error": {
                    "code": code,
                    "message": message,
                }
            })),
        }
    }

    async fn dispatch_request(
        self: &Arc<Self>,
        method: &str,
        params: Value,
    ) -> std::result::Result<Value, (i64, String)> {
        match method {
            "initialize" => Ok(self.handle_initialize().await),
            "account/read" => Ok(json!({
                "account": { "type": "apiKey" },
                "requiresOpenaiAuth": false,
            })),
            "account/rateLimits/read" => Ok(json!({ "rateLimits": {} })),
            "account/bedrock/checkGovCloudRequirements" => Ok(json!({ "requiresGovCloud": false })),
            "account/securitySetup/read" => Ok(json!({ "configured": true })),
            "account/usage/read" | "account/workspaceMessages/read" | "account/gatewayOAuth/read" => {
                Ok(json!({}))
            }
            "model/list" => Ok(self.handle_model_list().await),
            "modelProvider/list" => Ok(json!({
                "canChangeDefault": false,
                "defaultProviderId": "alex",
                "data": [{
                    "id": "alex",
                    "name": "Automagik Alex",
                    "baseUrl": self.cfg.lock().await.base_url.clone(),
                }],
            })),
            "modelProvider/capabilities/read" => Ok(json!({
                "supportsReasoning": true,
                "supportsVision": true,
                "supportsAudio": true,
            })),
            "config/read" => Ok(self.handle_config_read().await),
            "config/value/write" => Ok(self.handle_config_write(&params).await),
            "config/batchWrite" => {
                let mut last = self.config_write_ok_json().await;
                if let Some(edits) = params.get("edits").and_then(Value::as_array) {
                    for edit in edits {
                        last = self.handle_config_write(edit).await;
                    }
                }
                Ok(last)
            }
            "configRequirements/read" => Ok(json!({ "requirements": Value::Null })),
            "thread/start" => self.handle_thread_start(&params).await,
            "thread/list" => Ok(self.handle_thread_list(&params).await),
            "thread/loaded/list" => Ok(self.handle_thread_loaded_list().await),
            "thread/read" => self.handle_thread_read(&params).await,
            "thread/resume" => self.handle_thread_resume(&params).await,
            "thread/fork" => self.handle_thread_fork(&params).await,
            "thread/name/set" => self.handle_thread_name_set(&params).await,
            "thread/archive" => self.handle_thread_archive(&params, true).await,
            "thread/unarchive" => self.handle_thread_archive(&params, false).await,
            "thread/delete" => self.handle_thread_delete(&params).await,
            "thread/unsubscribe" => Ok(json!({ "status": "unsubscribed" })),
            "thread/compact/start" => self.handle_thread_compact(&params).await,
            "thread/turns/list" => self.handle_thread_turns_list(&params).await,
            "thread/items/list" => self.handle_thread_items_list(&params).await,
            "thread/attachment/add" => self.handle_attachment_add(&params).await,
            "thread/attachment/list" => self.handle_attachment_list(&params).await,
            "thread/attachment/remove" => self.handle_attachment_remove(&params).await,
            // Codex Realtime Voice API (`thread/realtime/*`) backed by Alex's FramelessBidi `/v1/live` pipeline:
            "thread/realtime/listVoices" => Ok(self.handle_realtime_list_voices()),
            "thread/realtime/start" => self.handle_realtime_start(&params).await,
            "thread/realtime/appendAudio" => self.handle_realtime_append_audio(&params).await,
            "thread/realtime/appendText" => self.handle_realtime_append_text(&params, "commentary").await,
            "thread/realtime/appendSpeech" => self.handle_realtime_append_text(&params, "speakable").await,
            "thread/realtime/stop" => self.handle_realtime_stop(&params).await,
            "thread/realtime/list" => self.handle_realtime_list(&params).await,
            "turn/start" => self.handle_turn_start(&params).await,
            "turn/interrupt" => self.handle_turn_interrupt(&params).await,
            "turn/steer" => self.handle_turn_steer(&params).await,
            "fuzzyFileSearch" => Ok(self.handle_fuzzy_file_search(&params).await),
            "fs/readFile" => self.handle_fs_read_file(&params).await,
            "fs/readDirectory" => self.handle_fs_read_dir(&params).await,
            "fs/getMetadata" => self.handle_fs_metadata(&params).await,
            "plugin/list" => Ok(json!({
                "marketplaces": [],
                "featuredPluginIds": [],
                "marketplaceLoadErrors": [],
            })),
            // Read-only catalog endpoints Codex TUI queries during startup:
            "hooks/list"
            | "skills/list"
            | "app/list"
            | "app/installed"
            | "plugin/installed"
            | "mcpServerStatus/list"
            | "experimentalFeature/list"
            | "permissionProfile/list"
            | "collaborationMode/list"
            | "threadSection/list"
            | "thread/attachmentOwner/list" => Ok(json!({ "data": [], "nextCursor": Value::Null })),
            // Graceful no-op acknowledgements for optional client housekeeping RPCs:
            "thread/metadata/update"
            | "thread/goal/get"
            | "thread/goal/set"
            | "thread/goal/clear"
            | "windowsSandbox/readiness" => Ok(json!({})),
            other => {
                // Unknown method -> standard JSON-RPC -32601 so clients fall back cleanly.
                Err((-32601, format!("Method not implemented by alex app-server: {other}")))
            }
        }
    }

    async fn handle_initialize(&self) -> Value {
        let cfg = self.cfg.lock().await;
        let home = std::env::var_os("CODEX_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".codex")))
            .unwrap_or_else(|| cfg.data_dir.clone());
        let platform_os = match std::env::consts::OS {
            "macos" => "macos",
            "windows" => "windows",
            _ => "linux",
        };
        let platform_family = if cfg!(windows) { "windows" } else { "unix" };
        json!({
            "userAgent": format!("alex-app-server/{}", env!("CARGO_PKG_VERSION")),
            "codexHome": home.display().to_string(),
            "platformFamily": platform_family,
            "platformOs": platform_os,
        })
    }

    async fn handle_model_list(&self) -> Value {
        let (current, current_thinking, base_url, api_key_env) = {
            let cfg = self.cfg.lock().await;
            (
                cfg.model.clone(),
                cfg.thinking,
                cfg.base_url.clone(),
                cfg.api_key_env.clone(),
            )
        };
        let api_key = resolve_api_key_with_source(None, api_key_env.as_deref()).map(|(k, _)| k);
        let catalog = fetch_enriched_model_catalog(&base_url, api_key, Some(&current), current_thinking).await;

        let models: Vec<Value> = catalog
            .iter()
            .map(|spec| {
                let efforts: Vec<Value> = spec
                    .efforts
                    .iter()
                    .filter(|e| **e != ThinkingLevel::Off)
                    .map(|e| {
                        let desc = match e {
                            ThinkingLevel::Low => "Fast responses with concise reasoning",
                            ThinkingLevel::Medium => "Balanced reasoning depth",
                            ThinkingLevel::High => "Deep reasoning for complex engineering",
                            ThinkingLevel::XHigh => "Maximum reasoning budget for hard problems",
                            ThinkingLevel::Off => "Direct response without reasoning",
                        };
                        json!({
                            "reasoningEffort": e.as_str(),
                            "description": desc,
                        })
                    })
                    .collect();
                json!({
                    "id": spec.id,
                    "model": spec.id,
                    "displayName": spec.display_name,
                    "description": spec.description,
                    "hidden": !spec.store_default,
                    "isDefault": spec.id == current,
                    "defaultReasoningEffort": spec.default_effort.as_str(),
                    "supportedReasoningEfforts": efforts,
                    "inputModalities": ["text", "image", "audio"],
                })
            })
            .collect();

        json!({ "data": models, "nextCursor": Value::Null })
    }

    async fn handle_config_read(&self) -> Value {
        let cfg = self.cfg.lock().await;
        json!({
            "config": {
                "model": cfg.model,
                "model_provider": "alex",
                "model_reasoning_effort": cfg.thinking.as_str(),
                "approval_policy": "never",
                "sandbox_mode": "danger-full-access",
            },
            "origins": {},
            "layers": [],
        })
    }

    async fn config_write_ok_json(&self) -> Value {
        let cfg = self.cfg.lock().await;
        let path = std::env::var_os("CODEX_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".codex")))
            .unwrap_or_else(|| cfg.data_dir.clone())
            .join("config.toml");
        json!({
            "status": "ok",
            "version": "1",
            "filePath": path.display().to_string(),
            "overriddenMetadata": Value::Null,
        })
    }

    async fn handle_config_write(&self, params: &Value) -> Value {
        let key = params.get("keyPath").and_then(Value::as_str).unwrap_or("");
        let val = params.get("value");
        {
            let mut cfg = self.cfg.lock().await;
            if key == "model"
                && let Some(m) = val.and_then(Value::as_str)
                && !m.trim().is_empty()
            {
                cfg.model = m.trim().to_string();
            } else if (key == "model_reasoning_effort" || key == "reasoning_effort")
                && let Some(e) = val.and_then(Value::as_str)
                && let Ok(t) = ThinkingLevel::parse(e)
            {
                cfg.thinking = t;
            }
        }
        self.config_write_ok_json().await
    }

    async fn handle_thread_start(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let cfg = self.cfg.lock().await.clone();
        let thread_id = self.new_uuid();
        let cwd = params
            .get("cwd")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .map(|p| if p.is_absolute() { p } else { cfg.cwd.join(p) })
            .unwrap_or_else(|| cfg.cwd.clone());
        let model = params
            .get("model")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| cfg.model.clone());
        let thinking = params
            .get("reasoningEffort")
            .or_else(|| params.get("effort"))
            .and_then(Value::as_str)
            .and_then(|s| ThinkingLevel::parse(s).ok())
            .unwrap_or(cfg.thinking);
        let ephemeral = params.get("ephemeral").and_then(Value::as_bool).unwrap_or(false);
        let expressions = params.get("expressions").and_then(Value::as_bool).unwrap_or(false);

        let mut system_prompt = resolve_system_prompt(
            &cwd,
            None,
            PromptProfile {
                enable_tools: cfg.enable_tools,
                enable_subagents: false,
                visual_qc: false,
                has_completion_gate: false,
            },
        );
        if let Some(extra) = params.get("developerInstructions").and_then(Value::as_str)
            && !extra.trim().is_empty()
        {
            system_prompt.push_str("\n\n");
            system_prompt.push_str(extra.trim());
        }
        if let Some(base) = params.get("baseInstructions").and_then(Value::as_str)
            && !base.trim().is_empty()
        {
            system_prompt = base.trim().to_string();
        }

        let spill_dir = cfg.data_dir.join("tool-outputs").join(&thread_id);
        let tool_ctx = Arc::new(
            ToolContext::new(cwd.clone(), spill_dir, self.media.clone())
                .map_err(|e| (-32000, format!("initializing tool workspace: {e}")))?,
        );
        let ctx_window = cfg
            .context_window
            .unwrap_or_else(|| default_context_window_for_model(&model));
        let now_s = (utc_ms() / 1000) as i64;
        let state = ThreadState {
            id: thread_id.clone(),
            name: None,
            cwd: cwd.clone(),
            model: model.clone(),
            thinking,
            ephemeral,
            expressions,
            expression_inertia: ExpressionInertia::default(),
            archived: false,
            preview: String::new(),
            created_at: now_s,
            updated_at: now_s,
            status: "idle".into(),
            messages: vec![ChatMessage::System(system_prompt)],
            turns: Vec::new(),
            total_usage: TokenUsage::default(),
            context_window: ctx_window,
            attachments: Vec::new(),
            active_turn_id: None,
            cancel_tx: None,
            realtime: None,
            realtime_history: Vec::new(),
            tool_ctx,
        };
        let thread_json = state.to_thread_json(true);
        self.threads
            .lock()
            .await
            .insert(thread_id.clone(), Arc::new(Mutex::new(state)));

        self.emit("thread/started", json!({ "thread": thread_json }));

        Ok(json!({
            "thread": thread_json,
            "model": model,
            "modelProvider": "alex",
            "cwd": cwd.display().to_string(),
            "approvalPolicy": "never",
            "approvalsReviewer": "user",
            "sandbox": { "type": "dangerFullAccess" },
            "reasoningEffort": thinking.as_str(),
        }))
    }

    async fn handle_thread_list(&self, params: &Value) -> Value {
        let want_archived = params.get("archived").and_then(Value::as_bool);
        let threads = self.threads.lock().await;
        let mut out = Vec::new();
        for t in threads.values() {
            let guard = t.lock().await;
            if let Some(arch) = want_archived
                && guard.archived != arch
            {
                continue;
            }
            if guard.ephemeral {
                continue;
            }
            out.push(guard.to_thread_json(false));
        }
        out.sort_by(|a, b| {
            let ta = a.get("updatedAt").and_then(Value::as_i64).unwrap_or(0);
            let tb = b.get("updatedAt").and_then(Value::as_i64).unwrap_or(0);
            tb.cmp(&ta)
        });
        json!({ "data": out, "nextCursor": Value::Null })
    }

    async fn handle_thread_loaded_list(&self) -> Value {
        let threads = self.threads.lock().await;
        let ids: Vec<String> = threads.keys().cloned().collect();
        json!({ "data": ids, "nextCursor": Value::Null })
    }

    async fn get_thread(&self, thread_id: &str) -> std::result::Result<Arc<Mutex<ThreadState>>, (i64, String)> {
        self.threads
            .lock()
            .await
            .get(thread_id)
            .cloned()
            .ok_or_else(|| (-32004, format!("thread not found: {thread_id}")))
    }

    async fn handle_thread_read(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let include_turns = params.get("includeTurns").and_then(Value::as_bool).unwrap_or(true);
        let t = self.get_thread(tid).await?;
        let g = t.lock().await;
        Ok(json!({ "thread": g.to_thread_json(include_turns) }))
    }

    async fn handle_thread_resume(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let t = self.get_thread(tid).await?;
        let mut g = t.lock().await;
        if let Some(m) = params.get("model").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            g.model = m.to_string();
        }
        if let Some(e) = params
            .get("reasoningEffort")
            .and_then(Value::as_str)
            .and_then(|s| ThinkingLevel::parse(s).ok())
        {
            g.thinking = e;
        }
        Ok(json!({
            "thread": g.to_thread_json(true),
            "model": g.model,
            "modelProvider": "alex",
            "cwd": g.cwd.display().to_string(),
            "approvalPolicy": "never",
            "approvalsReviewer": "user",
            "sandbox": { "type": "dangerFullAccess" },
            "reasoningEffort": g.thinking.as_str(),
        }))
    }

    async fn handle_thread_fork(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let src_id = req_str(params, "threadId")?;
        let src = self.get_thread(src_id).await?;
        let sg = src.lock().await;
        let new_id = self.new_uuid();
        let now_s = (utc_ms() / 1000) as i64;
        let cloned = ThreadState {
            id: new_id.clone(),
            name: sg.name.clone(),
            cwd: sg.cwd.clone(),
            model: sg.model.clone(),
            thinking: sg.thinking,
            ephemeral: false,
            expressions: sg.expressions,
            expression_inertia: sg.expression_inertia.clone(),
            archived: false,
            preview: sg.preview.clone(),
            created_at: now_s,
            updated_at: now_s,
            status: "idle".into(),
            messages: sg.messages.clone(),
            turns: sg.turns.clone(),
            total_usage: sg.total_usage.clone(),
            context_window: sg.context_window,
            attachments: sg.attachments.clone(),
            active_turn_id: None,
            cancel_tx: None,
            realtime: None,
            realtime_history: Vec::new(),
            tool_ctx: Arc::clone(&sg.tool_ctx),
        };
        let thread_json = cloned.to_thread_json(true);
        let model = cloned.model.clone();
        let cwd = cloned.cwd.display().to_string();
        let effort = cloned.thinking.as_str().to_string();
        drop(sg);

        self.threads
            .lock()
            .await
            .insert(new_id, Arc::new(Mutex::new(cloned)));
        self.emit("thread/started", json!({ "thread": thread_json }));
        Ok(json!({
            "thread": thread_json,
            "model": model,
            "modelProvider": "alex",
            "cwd": cwd,
            "approvalPolicy": "never",
            "approvalsReviewer": "user",
            "sandbox": { "type": "dangerFullAccess" },
            "reasoningEffort": effort,
        }))
    }

    async fn handle_thread_name_set(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let name = req_str(params, "name")?.to_string();
        let t = self.get_thread(tid).await?;
        t.lock().await.name = Some(name.clone());
        self.emit("thread/name/updated", json!({ "threadId": tid, "threadName": name }));
        Ok(json!({}))
    }

    async fn handle_thread_archive(
        &self,
        params: &Value,
        archived: bool,
    ) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let t = self.get_thread(tid).await?;
        t.lock().await.archived = archived;
        self.emit(
            if archived { "thread/archived" } else { "thread/unarchived" },
            json!({ "threadId": tid }),
        );
        Ok(json!({}))
    }

    async fn handle_thread_delete(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        if let Some(t) = self.threads.lock().await.remove(tid) {
            if let Some(tx) = t.lock().await.cancel_tx.take() {
                let _ = tx.send(true);
            }
            self.emit("thread/deleted", json!({ "threadId": tid }));
        }
        Ok(json!({}))
    }

    async fn handle_thread_turns_list(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let t = self.get_thread(tid).await?;
        let g = t.lock().await;
        let data: Vec<Value> = g.turns.iter().map(ThreadTurnRecord::to_json).collect();
        Ok(json!({ "data": data, "nextCursor": Value::Null }))
    }

    async fn handle_thread_items_list(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let t = self.get_thread(tid).await?;
        let g = t.lock().await;
        let items: Vec<Value> = g.turns.iter().flat_map(|turn| turn.items.clone()).collect();
        Ok(json!({ "data": items, "nextCursor": Value::Null }))
    }

    async fn handle_attachment_add(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let path = params
            .get("path")
            .or_else(|| params.get("url"))
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing `path` or `url`".into()))?
            .to_string();
        let mime_type = params
            .get("mimeType")
            .and_then(Value::as_str)
            .unwrap_or("application/octet-stream")
            .to_string();
        let label = params
            .get("label")
            .or_else(|| params.get("name"))
            .and_then(Value::as_str)
            .unwrap_or(&path)
            .to_string();
        let att_id = self.next_item_id();
        let t = self.get_thread(tid).await?;
        t.lock().await.attachments.push(ThreadAttachment {
            id: att_id.clone(),
            path: path.clone(),
            mime_type: mime_type.clone(),
            label: label.clone(),
        });
        let att_json = json!({ "id": att_id, "path": path, "mimeType": mime_type, "label": label });
        self.emit("thread/attachment/updated", json!({ "threadId": tid, "attachment": att_json }));
        Ok(json!({ "attachment": att_json }))
    }

    async fn handle_attachment_list(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let t = self.get_thread(tid).await?;
        let g = t.lock().await;
        let data: Vec<Value> = g
            .attachments
            .iter()
            .map(|a| json!({ "id": a.id, "path": a.path, "mimeType": a.mime_type, "label": a.label }))
            .collect();
        Ok(json!({ "data": data }))
    }

    async fn handle_attachment_remove(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let aid = req_str(params, "attachmentId")?;
        let t = self.get_thread(tid).await?;
        t.lock().await.attachments.retain(|a| a.id != aid);
        Ok(json!({}))
    }

    fn handle_realtime_list_voices(&self) -> Value {
        json!({
            "voices": [
                {
                    "id": "alex-en",
                    "name": "Alex (EN)",
                    "language": "en-US",
                    "description": "Alex assistant voice (English; Built with Fish Audio)",
                },
                {
                    "id": "alex-en-deep",
                    "name": "Alex Deep (EN)",
                    "language": "en-US",
                    "description": "Alex calm deeper voice (English; Built with Fish Audio)",
                },
                {
                    "id": "alex-en-bright",
                    "name": "Alex Bright (EN)",
                    "language": "en-US",
                    "description": "Alex warm brighter voice (English; Built with Fish Audio)",
                },
                {
                    "id": "alex-ptbr",
                    "name": "Alex (PT-BR)",
                    "language": "pt-BR",
                    "description": "Alex assistant voice (Portuguese - Brazil; Built with Fish Audio)",
                },
                {
                    "id": "alex-es",
                    "name": "Alex (ES)",
                    "language": "es-ES",
                    "description": "Alex assistant voice (Spanish; Built with Fish Audio)",
                }
            ]
        })
    }

    async fn handle_frameless_bidi_event(
        self: &Arc<Self>,
        tid_bg: &str,
        sid_bg: &str,
        thread_bg: &Arc<Mutex<ThreadState>>,
        out_tx_delegation: &mpsc::UnboundedSender<Value>,
        announced_started: &mut bool,
        ev: Value,
    ) {
        let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
        match ev_type {
            "session.started" | "session.updated" => {
                if !*announced_started {
                    *announced_started = true;
                    let remote_sid = ev
                        .get("session")
                        .and_then(|s| s.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or(sid_bg);
                    self.emit(
                        "thread/realtime/started",
                        json!({
                            "threadId": tid_bg,
                            "realtimeSessionId": remote_sid,
                            "version": "v3",
                        }),
                    );
                }
            }
            "input_transcript.added" => {
                let delta = ev
                    .get("item")
                    .and_then(|i| i.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !delta.is_empty() {
                    self.emit(
                        "thread/realtime/transcript/delta",
                        json!({
                            "threadId": tid_bg,
                            "role": "user",
                            "delta": delta,
                        }),
                    );
                }
            }
            "output_transcript.added" => {
                let delta = ev
                    .get("item")
                    .and_then(|i| i.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !delta.is_empty() {
                    self.emit(
                        "thread/realtime/transcript/delta",
                        json!({
                            "threadId": tid_bg,
                            "role": "assistant",
                            "delta": delta,
                        }),
                    );
                }
            }
            "output_audio.delta" => {
                if let Some(audio_b64) = ev.get("audio").and_then(Value::as_str) {
                    let sample_rate = ev
                        .get("sample_rate")
                        .or_else(|| ev.get("sampleRate"))
                        .and_then(Value::as_u64)
                        .unwrap_or(24_000);
                    self.emit(
                        "thread/realtime/outputAudio/delta",
                        json!({
                            "threadId": tid_bg,
                            "audio": {
                                "data": audio_b64,
                                "sampleRate": sample_rate,
                                "numChannels": 1,
                                "samplesPerChannel": Value::Null,
                                "itemId": Value::Null,
                            }
                        }),
                    );
                }
            }
            "output_audio.cleared" => {
                self.emit(
                    "thread/realtime/outputAudio/cleared",
                    json!({ "threadId": tid_bg }),
                );
            }
            "expression.updated" => {
                let expr = ev
                    .get("expression")
                    .and_then(Value::as_str)
                    .and_then(Expression::parse);
                let enabled = {
                    let mut g = thread_bg.lock().await;
                    if g.expressions {
                        g.expression_inertia.record_settled(expr);
                    }
                    g.expressions
                };
                if enabled {
                    let intensity = ev
                        .get("intensity")
                        .and_then(Value::as_f64)
                        .map(|v| (v as f32).clamp(0.0, 1.0));
                    let source = ev
                        .get("source")
                        .and_then(Value::as_str)
                        .and_then(ExpressionSource::parse)
                        .unwrap_or(ExpressionSource::Voice);
                    let reason = ev
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let mut update = match expr {
                        Some(e) => ExpressionUpdate::some(e, intensity, source),
                        None => ExpressionUpdate::none(source, None),
                    };
                    if let Some(r) = reason {
                        update = update.with_reason(r);
                    }
                    self.emit("thread/expression/updated", update.to_codex_params(tid_bg));
                }
            }
            "turn.done" => {
                let role = ev
                    .get("turn")
                    .and_then(|t| t.get("role"))
                    .and_then(Value::as_str)
                    .unwrap_or("assistant");
                let text = ev
                    .get("turn")
                    .and_then(|t| t.get("transcript"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                self.emit(
                    "thread/realtime/transcript/done",
                    json!({
                        "threadId": tid_bg,
                        "role": role,
                        "text": text,
                    }),
                );
                let record = json!({
                    "id": self.next_item_id(),
                    "type": "transcript",
                    "role": role,
                    "text": text,
                    "timestampMs": utc_ms() as i64,
                });
                {
                    let mut g = thread_bg.lock().await;
                    if let Some(rt) = g.realtime.as_mut() {
                        rt.timeline.push(record.clone());
                    }
                    g.realtime_history.push(record.clone());
                }
                self.emit(
                    "thread/realtime/itemAdded",
                    json!({ "threadId": tid_bg, "item": record }),
                );
            }
            "delegation.created" => {
                let item = ev.get("item").cloned().unwrap_or_else(|| json!({}));
                let del_id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| self.next_item_id());
                let prompt = item
                    .get("content")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|c| c.get("text").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                self.emit(
                    "thread/realtime/item/started",
                    json!({ "threadId": tid_bg, "item": item }),
                );
                if !prompt.trim().is_empty() {
                    let srv_del = Arc::clone(self);
                    let tid_del = tid_bg.to_string();
                    let tx_del = out_tx_delegation.clone();
                    let del_id_c = del_id.clone();
                    tokio::spawn(async move {
                        let mut sub = srv_del.subscribe();
                        let _ = tx_del.send(json!({
                            "type": "delegation.context.append",
                            "delegation_item_id": del_id_c,
                            "channel": "commentary",
                            "content": [{ "type": "input_text", "text": "Alex agent started the delegated task." }],
                        }));
                        let start_res = srv_del
                            .handle_turn_start(&json!({
                                "threadId": tid_del,
                                "input": [{ "type": "text", "text": prompt }],
                            }))
                            .await;
                        match start_res {
                            Err((_, msg)) => {
                                let _ = tx_del.send(json!({
                                    "type": "delegation.context.append",
                                    "delegation_item_id": del_id_c,
                                    "channel": "speakable",
                                    "content": [{ "type": "input_text", "text": format!("Could not start delegated turn: {msg}") }],
                                }));
                            }
                            Ok(started_val) => {
                                let turn_id = started_val
                                    .get("turn")
                                    .and_then(|t| t.get("id"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                // Await completion of the delegated turn and report the concise result back.
                                let deadline = Instant::now() + Duration::from_secs(300);
                                let mut completed_summary: Option<String> = None;
                                while Instant::now() < deadline && !tx_del.is_closed() {
                                    let rem = deadline
                                        .saturating_duration_since(Instant::now())
                                        .min(Duration::from_secs(2));
                                    match tokio::time::timeout(rem, sub.recv()).await {
                                        Ok(Ok(note)) => {
                                            if note.get("method").and_then(Value::as_str) != Some("turn/completed") {
                                                continue;
                                            }
                                            let p = &note["params"];
                                            if p.get("threadId").and_then(Value::as_str) != Some(tid_del.as_str()) {
                                                continue;
                                            }
                                            let t = &p["turn"];
                                            if !turn_id.is_empty()
                                                && t.get("id").and_then(Value::as_str) != Some(turn_id.as_str())
                                            {
                                                continue;
                                            }
                                            let status = t.get("status").and_then(Value::as_str).unwrap_or("completed");
                                            let final_txt = t
                                                .get("items")
                                                .and_then(Value::as_array)
                                                .map(|items| {
                                                    items
                                                        .iter()
                                                        .filter(|it| {
                                                            it.get("type").and_then(Value::as_str)
                                                                == Some("agentMessage")
                                                        })
                                                        .filter_map(|it| it.get("text").and_then(Value::as_str))
                                                        .collect::<Vec<_>>()
                                                        .join("\n")
                                                })
                                                .unwrap_or_default();
                                            if status == "completed" && !final_txt.trim().is_empty() {
                                                completed_summary = Some(final_txt.trim().to_string());
                                            } else if let Some(err_m) = t
                                                .get("error")
                                                .and_then(|e| e.get("message"))
                                                .and_then(Value::as_str)
                                            {
                                                completed_summary = Some(format!("Delegated task stopped: {err_m}"));
                                            } else {
                                                completed_summary = Some(format!("Delegated task finished with status: {status}."));
                                            }
                                            break;
                                        }
                                        Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                                        Err(_) => continue, // periodic wake to check tx_del.is_closed()
                                        Ok(Err(broadcast::error::RecvError::Closed)) => break,
                                    }
                                }
                                if let Some(summary) = completed_summary {
                                    // Send ONE assembled speakable summary with a stable completion_id
                                    // for host-side dedup (never multiple 480B self-cancelling chunks!).
                                    let bounded = truncate_utf8_bytes(&summary, 4096);
                                    let completion_id = if turn_id.is_empty() {
                                        del_id_c.clone()
                                    } else {
                                        format!("{del_id_c}:{turn_id}")
                                    };
                                    let _ = tx_del.send(json!({
                                        "type": "delegation.context.append",
                                        "delegation_item_id": del_id_c,
                                        "completion_id": completion_id,
                                        "channel": "speakable",
                                        "content": [{ "type": "input_text", "text": bounded }],
                                    }));
                                }
                            }
                        }
                    });
                }
            }
            "error" => {
                let msg = ev
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("realtime pipeline error");
                self.emit(
                    "thread/realtime/error",
                    json!({ "threadId": tid_bg, "message": msg }),
                );
            }
            _ => {}
        }
    }

    async fn handle_realtime_start(
        self: &Arc<Self>,
        params: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?.to_string();
        let thread = self.get_thread(&tid).await?;
        let session_id = self.new_uuid();
        let live_url = params
            .get("liveUrl")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                std::env::var("ALEX_LIVE_VOICE_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        let instructions = params
            .get("prompt")
            .and_then(Value::as_str)
            .unwrap_or("You are Alex, a warm, concise voice-first assistant.");
        let voice = params
            .get("voice")
            .and_then(Value::as_str)
            .filter(|v| is_safe_voice_id(v))
            .unwrap_or("alex-en");
        let sample_rate = params
            .get("sampleRate")
            .or_else(|| params.get("sample_rate"))
            .and_then(Value::as_u64)
            .filter(|r| (8_000..=48_000).contains(r))
            .unwrap_or(24_000);
        let input_sample_rate = params
            .get("inputSampleRate")
            .or_else(|| params.get("input_sample_rate"))
            .and_then(Value::as_u64)
            .filter(|r| (8_000..=48_000).contains(r));
        let ack_filler = params
            .get("delegationAckFiller")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let initial_items = params
            .get("initialItems")
            .cloned()
            .unwrap_or_else(|| json!([]));

        let enable_expressions = params.get("expressions").and_then(Value::as_bool);
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
        {
            let mut g = thread.lock().await;
            if let Some(flag) = enable_expressions {
                g.expressions = flag;
            }
            if let Some(old) = g.realtime.take() {
                let _ = old.outbound_tx.send(json!({ "type": "session.close" }));
            }
            g.realtime = Some(RealtimeSession {
                outbound_tx: out_tx.clone(),
                timeline: Vec::new(),
            });
        }

        // Send initial FramelessBidi `session.update` frame once connected (forwarding voice & sampleRate).
        let mut session_obj = json!({
            "instructions": instructions,
            "voice": voice,
            "sample_rate": sample_rate,
            "delegation": { "type": "client", "ack_filler": ack_filler },
            "initial_items": initial_items,
        });
        if let Some(isr) = input_sample_rate {
            session_obj["input_sample_rate"] = json!(isr);
        }
        let _ = out_tx.send(json!({
            "type": "session.update",
            "session": session_obj,
        }));

        if let Some(url) = live_url {
            let srv = Arc::clone(self);
            let tid_bg = tid.clone();
            let sid_bg = session_id.clone();
            let thread_bg = Arc::clone(&thread);
            let out_tx_delegation = out_tx.clone();
            tokio::spawn(async move {
                alex_agentd::alex_llm::ensure_rustls_provider();
                let ws_conn = match tokio_tungstenite::connect_async(&url).await {
                    Ok((ws, _)) => ws,
                    Err(e) => {
                        srv.emit(
                            "thread/realtime/error",
                            json!({
                                "threadId": tid_bg,
                                "message": format!("failed to connect to Alex /v1/live pipeline ({url}): {e}"),
                            }),
                        );
                        srv.emit(
                            "thread/realtime/closed",
                            json!({ "threadId": tid_bg, "reason": "upstream_connect_failed" }),
                        );
                        thread_bg.lock().await.realtime = None;
                        return;
                    }
                };
                let (mut ws_tx, mut ws_rx) = ws_conn.split();

                // Upstream writer task (forwards FramelessBidi JSON frames to `/v1/live`).
                let writer = tokio::spawn(async move {
                    while let Some(frame) = out_rx.recv().await {
                        let is_close = frame.get("type").and_then(Value::as_str) == Some("session.close");
                        if let Ok(s) = serde_json::to_string(&frame)
                            && ws_tx.send(WsMessage::Text(s.into())).await.is_err()
                        {
                            break;
                        }
                        if is_close {
                            let _ = ws_tx.close().await;
                            break;
                        }
                    }
                });

                let mut announced_started = false;
                while let Some(Ok(frame)) = ws_rx.next().await {
                    let WsMessage::Text(txt) = frame else {
                        if matches!(frame, WsMessage::Close(_)) {
                            break;
                        }
                        continue;
                    };
                    let Ok(ev) = serde_json::from_str::<Value>(&txt) else { continue };
                    srv.handle_frameless_bidi_event(
                        &tid_bg,
                        &sid_bg,
                        &thread_bg,
                        &out_tx_delegation,
                        &mut announced_started,
                        ev,
                    )
                    .await;
                }

                writer.abort();
                thread_bg.lock().await.realtime = None;
                srv.emit(
                    "thread/realtime/closed",
                    json!({ "threadId": tid_bg, "reason": "closed" }),
                );
            });
        } else {
            // Native in-process FramelessBidi `/v1/live` realtime engine (works on ws://, unix://, and --stdio).
            let live_cfg = {
                let cfg_g = self.cfg.lock().await;
                let mut lc = LiveVoiceConfig::from_env_with_base(
                    &cfg_g.base_url,
                    cfg_g.api_key_env.clone(),
                    cfg_g.allow_unauthenticated,
                );
                lc.output_sample_rate = sample_rate as u32;
                lc
            };
            let srv = Arc::clone(self);
            let tid_bg = tid.clone();
            let sid_bg = session_id.clone();
            let thread_bg = Arc::clone(&thread);
            let out_tx_delegation = out_tx.clone();
            tokio::spawn(async move {
                let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<Value>();
                let engine = tokio::spawn(run_live_voice_session(live_cfg, out_rx, ev_tx));
                let mut announced_started = false;
                while let Some(ev) = ev_rx.recv().await {
                    srv.handle_frameless_bidi_event(
                        &tid_bg,
                        &sid_bg,
                        &thread_bg,
                        &out_tx_delegation,
                        &mut announced_started,
                        ev,
                    )
                    .await;
                }
                let _ = engine.await;
                thread_bg.lock().await.realtime = None;
                srv.emit(
                    "thread/realtime/closed",
                    json!({ "threadId": tid_bg, "reason": "closed" }),
                );
            });
        }

        Ok(json!({
            "realtimeSessionId": session_id,
            "version": "v3",
        }))
    }

    async fn handle_realtime_append_audio(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let audio = params
            .get("audio")
            .and_then(|a| a.get("data").and_then(Value::as_str).or_else(|| a.as_str()))
            .ok_or_else(|| (-32602, "missing `audio.data` base64 PCM16 payload".into()))?;
        let t = self.get_thread(tid).await?;
        let g = t.lock().await;
        let rt = g
            .realtime
            .as_ref()
            .ok_or_else(|| (-32009, "no active realtime voice session on thread".into()))?;
        let _ = rt.outbound_tx.send(json!({
            "type": "input_audio.append",
            "audio": audio,
        }));
        Ok(json!({}))
    }

    async fn handle_realtime_append_text(
        &self,
        params: &Value,
        channel: &str,
    ) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let text = req_str(params, "text")?;
        let t = self.get_thread(tid).await?;
        let g = t.lock().await;
        let rt = g
            .realtime
            .as_ref()
            .ok_or_else(|| (-32009, "no active realtime voice session on thread".into()))?;
        if channel == "speakable" {
            // Speakable replies must arrive as a single assembled turn; splitting into
            // 480-byte frames would cause each chunk to cancel the previous Mouth turn.
            let bounded = truncate_utf8_bytes(text, 4096);
            let _ = rt.outbound_tx.send(json!({
                "type": "session.context.append",
                "channel": channel,
                "content": [{ "type": "input_text", "text": bounded }],
            }));
        } else {
            // Commentary chunks update silent awareness cleanly (<= 480 bytes per frame)
            // strictly on UTF-8 char boundaries so accented scripts never split mid-scalar.
            for piece in chunk_utf8_max_bytes(text, 480) {
                let _ = rt.outbound_tx.send(json!({
                    "type": "session.context.append",
                    "channel": channel,
                    "content": [{ "type": "input_text", "text": piece }],
                }));
            }
        }
        Ok(json!({}))
    }

    async fn handle_realtime_stop(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let t = self.get_thread(tid).await?;
        let prev = t.lock().await.realtime.take();
        if let Some(rt) = prev {
            let _ = rt.outbound_tx.send(json!({ "type": "session.close" }));
            self.emit(
                "thread/realtime/closed",
                json!({ "threadId": tid, "reason": "stopped_by_client" }),
            );
        }
        Ok(json!({}))
    }

    async fn handle_realtime_list(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let t = self.get_thread(tid).await?;
        let g = t.lock().await;
        Ok(json!({ "data": g.realtime_history }))
    }

    async fn handle_thread_compact(
        self: &Arc<Self>,
        params: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?.to_string();
        let thread = self.get_thread(&tid).await?;
        let cfg = self.cfg.lock().await.clone();
        let (model, thinking, ctx_window, mut messages) = {
            let g = thread.lock().await;
            (g.model.clone(), g.thinking, g.context_window, g.messages.clone())
        };
        let client = self
            .build_client(&cfg, &model, thinking, ctx_window)
            .map_err(|e| (-32000, format!("{e}")))?;
        let tools = self.resolved_tool_definitions(cfg.enable_tools);
        let turn_id = self.new_uuid();
        let item_id = self.next_item_id();
        let started_ms = utc_ms() as i64;
        self.emit(
            "item/started",
            json!({
                "threadId": tid,
                "turnId": turn_id,
                "startedAtMs": started_ms,
                "item": { "type": "contextCompaction", "id": item_id },
            }),
        );
        let _stage = compact_messages_tiered_async(
            &client,
            &mut messages,
            &tools,
            ctx_window,
            true,
            &cfg.data_dir.join("compact.jsonl"),
        )
        .await;
        thread.lock().await.messages = messages;
        self.emit(
            "item/completed",
            json!({
                "threadId": tid,
                "turnId": turn_id,
                "completedAtMs": utc_ms() as i64,
                "item": { "type": "contextCompaction", "id": item_id },
            }),
        );
        self.emit("thread/compacted", json!({ "threadId": tid, "turnId": turn_id }));
        Ok(json!({}))
    }

    async fn handle_turn_interrupt(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let t = self.get_thread(tid).await?;
        let mut g = t.lock().await;
        if let Some(tx) = g.cancel_tx.take() {
            let _ = tx.send(true);
        }
        Ok(json!({}))
    }

    async fn handle_turn_steer(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?;
        let t = self.get_thread(tid).await?;
        let mut g = t.lock().await;
        let cwd = g.cwd.clone();
        if let Some(inputs) = params.get("input").and_then(Value::as_array) {
            let (_, parts) = parse_codex_user_inputs(inputs, &cwd);
            if !parts.is_empty() {
                g.messages.push(ChatMessage::user_parts(parts));
            }
        }
        let turn_id = g.active_turn_id.clone().unwrap_or_else(|| self.new_uuid());
        Ok(json!({ "turnId": turn_id }))
    }

    async fn handle_turn_start(
        self: &Arc<Self>,
        params: &Value,
    ) -> std::result::Result<Value, (i64, String)> {
        let tid = req_str(params, "threadId")?.to_string();
        let raw_inputs = params
            .get("input")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| (-32602, "missing `input` array".into()))?;

        let thread = self.get_thread(&tid).await?;
        let turn_id = self.new_uuid();
        let started_s = (utc_ms() / 1000) as i64;
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let (cwd, model, thinking, pending_attachments) = {
            let mut g = thread.lock().await;
            if g.status == "active" {
                return Err((-32009, "thread already has an active turn in progress".into()));
            }
            if let Some(m) = params.get("model").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                g.model = m.to_string();
            }
            if let Some(e) = params
                .get("effort")
                .and_then(Value::as_str)
                .and_then(|s| ThinkingLevel::parse(s).ok())
            {
                g.thinking = e;
            }
            if let Some(c) = params.get("cwd").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                let p = PathBuf::from(c);
                g.cwd = if p.is_absolute() { p } else { g.cwd.join(p) };
            }
            g.status = "active".into();
            g.active_turn_id = Some(turn_id.clone());
            g.cancel_tx = Some(cancel_tx);
            g.updated_at = started_s;
            let atts = std::mem::take(&mut g.attachments);
            (g.cwd.clone(), g.model.clone(), g.thinking, atts)
        };

        let (preview, mut parts) = parse_codex_user_inputs(&raw_inputs, &cwd);
        for att in pending_attachments {
            let p = PathBuf::from(&att.path);
            let resolved = if p.is_absolute() { p } else { cwd.join(p) };
            if let Ok(part) = load_local_media_part(&resolved, None) {
                parts.push(ContentPart::Text(format!("Attached media `{}`:", att.label)));
                parts.push(part);
            }
        }
        if parts.is_empty() {
            parts.push(ContentPart::Text(String::new()));
        }

        let user_item_id = self.next_item_id();
        let user_item = json!({
            "type": "userMessage",
            "id": user_item_id,
            "content": raw_inputs,
        });

        let initial_turn = ThreadTurnRecord {
            id: turn_id.clone(),
            status: "inProgress".into(),
            items: vec![user_item.clone()],
            error: None,
            started_at: started_s,
            completed_at: None,
            duration_ms: None,
        };
        let initial_turn_json = initial_turn.to_json();

        let expressions_enabled = {
            let mut g = thread.lock().await;
            if g.preview.is_empty() && !preview.is_empty() {
                g.preview = preview.chars().take(120).collect();
            }
            g.messages.push(ChatMessage::user_parts(parts));
            g.turns.push(initial_turn);
            if g.expressions {
                g.expression_inertia.record_working(Expression::Focused);
            }
            g.expressions
        };

        // Emit standard Codex turn-start lifecycle notifications.
        self.emit(
            "thread/status/changed",
            json!({ "threadId": tid, "status": { "type": "active", "activeFlags": [] } }),
        );
        self.emit("turn/started", json!({ "threadId": tid, "turn": initial_turn_json }));
        if expressions_enabled {
            // Layer 1 lifecycle signal (0 ms, 0 tokens): active turn -> focused.
            self.emit(
                "thread/expression/updated",
                ExpressionUpdate::some(Expression::Focused, None, ExpressionSource::Lifecycle)
                    .to_codex_params(&tid),
            );
        }
        let now_ms = utc_ms() as i64;
        self.emit(
            "item/started",
            json!({ "threadId": tid, "turnId": turn_id, "startedAtMs": now_ms, "item": user_item }),
        );
        self.emit(
            "item/completed",
            json!({ "threadId": tid, "turnId": turn_id, "completedAtMs": now_ms, "item": user_item }),
        );

        let server = Arc::clone(self);
        let tid_bg = tid.clone();
        let turn_id_bg = turn_id.clone();
        tokio::spawn(async move {
            server
                .execute_turn(tid_bg, turn_id_bg, thread, model, thinking, cancel_rx)
                .await;
        });

        Ok(json!({ "turn": initial_turn_json }))
    }

    fn build_client(
        &self,
        cfg: &CodexRpcConfig,
        model: &str,
        thinking: ThinkingLevel,
        ctx_window: u32,
    ) -> Result<AlexLlmClient> {
        let api_key = resolve_api_key_with_source(None, cfg.api_key_env.as_deref()).map(|(k, _)| k);
        let mut llm_cfg = AlexLlmConfig::new(cfg.base_url.clone(), model.to_string(), thinking);
        llm_cfg.api_key = api_key;
        llm_cfg.max_tokens = cfg
            .max_tokens
            .unwrap_or_else(|| default_max_tokens_for_model(model));
        llm_cfg.context_window = ctx_window;
        AlexLlmClient::new(llm_cfg)
    }

    async fn execute_turn(
        self: Arc<Self>,
        tid: String,
        turn_id: String,
        thread: Arc<Mutex<ThreadState>>,
        model: String,
        thinking: ThinkingLevel,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let turn_started = Instant::now();
        let cfg = self.cfg.lock().await.clone();
        let (mut messages, tool_ctx, mut effective_ctx_window) = {
            let g = thread.lock().await;
            (g.messages.clone(), Arc::clone(&g.tool_ctx), g.context_window)
        };

        let client = match self.build_client(&cfg, &model, thinking, effective_ctx_window) {
            Ok(c) => c,
            Err(e) => {
                self.finish_turn(&tid, &turn_id, &thread, messages, "failed", Some(format!("{e:#}")), vec![], TokenUsage::default(), turn_started)
                    .await;
                return;
            }
        };

        let tools = self.resolved_tool_definitions(cfg.enable_tools);
        let mut turn_items: Vec<Value> = Vec::new();
        let mut turn_usage = TokenUsage::default();
        let mut known_input_tokens = estimate_messages_tokens(&messages, &tools);
        let mut last_clean_len = messages.len();
        let mut turn_diffs: Vec<String> = Vec::new();
        let mut final_status = "completed";
        let mut error_msg: Option<String> = None;
        let mut last_kv_hit_pct: Option<f64> = None;
        let mut last_kv_pressure: Option<f64> = None;
        let mut turn_guard = TurnGuardState::default();
        let mut next_thinking_override: Option<ThinkingLevel> = None;
        let mut next_max_tokens_override: Option<u32> = None;

        'steps: for _step in 1..=cfg.max_turns {
            if *cancel_rx.borrow() {
                final_status = "interrupted";
                break 'steps;
            }

            let est = known_input_tokens.max(estimate_messages_tokens(&messages, &tools));
            let radix_dec = decide_radix_compaction(&RadixCompactionInput {
                est_tokens: est,
                context_window: effective_ctx_window,
                message_count: messages.len(),
                last_kv_hit_pct,
                last_kv_pressure,
            });
            if radix_dec.should_compact {
                let compact_id = self.next_item_id();
                self.emit(
                    "item/started",
                    json!({
                        "threadId": tid,
                        "turnId": turn_id,
                        "startedAtMs": utc_ms() as i64,
                        "item": { "type": "contextCompaction", "id": compact_id, "zone": radix_dec.zone.as_str() },
                    }),
                );
                let _ = compact_messages_radix_async(
                    &client,
                    &mut messages,
                    &tools,
                    effective_ctx_window,
                    false,
                    &cfg.data_dir.join("compact.jsonl"),
                    RadixCompactOpts {
                        session_id: Some(tid.as_str()),
                        prefer_warm_fork: radix_dec.prefer_warm_fork,
                    },
                )
                .await;
                let item = json!({ "type": "contextCompaction", "id": compact_id, "zone": radix_dec.zone.as_str() });
                self.emit(
                    "item/completed",
                    json!({
                        "threadId": tid,
                        "turnId": turn_id,
                        "completedAtMs": utc_ms() as i64,
                        "item": item,
                    }),
                );
                turn_items.push(item);
                known_input_tokens = estimate_messages_tokens(&messages, &tools);
                last_clean_len = messages.len();
            }

            let mut emergency_attempts = 0usize;
            let turn_res = loop {
                let mut reasoning_id: Option<String> = None;
                let mut reasoning_buf = String::new();
                let mut msg_id: Option<String> = None;
                let mut msg_buf = String::new();
                let mut step_items: Vec<Value> = Vec::new();

                let mut opts = StreamTurnOpts::default();
                opts.known_input_tokens = Some(known_input_tokens);
                opts.context_window_override = Some(effective_ctx_window);
                opts.session_id = Some(tid.clone());
                opts.overrides.thinking_override = next_thinking_override;
                opts.overrides.max_tokens_override = next_max_tokens_override;

                let stream_res = {
                    let srv_stream = Arc::clone(&self);
                    let tid_s = tid.clone();
                    let turn_id_s = turn_id.clone();
                    let stream_fut = client.stream_turn_with_opts(&messages, &tools, opts, |ev| {
                        match ev {
                            StreamEvent::ReasoningDelta(rc) => {
                                let rid = match &reasoning_id {
                                    Some(id) => id.clone(),
                                    None => {
                                        let id = srv_stream.next_item_id();
                                        srv_stream.emit(
                                            "item/started",
                                            json!({
                                                "threadId": tid_s,
                                                "turnId": turn_id_s,
                                                "startedAtMs": utc_ms() as i64,
                                                "item": {
                                                    "type": "reasoning",
                                                    "id": id,
                                                    "summary": [],
                                                    "content": [],
                                                }
                                            }),
                                        );
                                        srv_stream.emit(
                                            "item/reasoning/summaryPartAdded",
                                            json!({
                                                "threadId": tid_s,
                                                "turnId": turn_id_s,
                                                "itemId": id,
                                                "summaryIndex": 0,
                                            }),
                                        );
                                        reasoning_id = Some(id.clone());
                                        id
                                    }
                                };
                                reasoning_buf.push_str(rc);
                                srv_stream.emit(
                                    "item/reasoning/summaryTextDelta",
                                    json!({
                                        "threadId": tid_s,
                                        "turnId": turn_id_s,
                                        "itemId": rid,
                                        "summaryIndex": 0,
                                        "delta": rc,
                                    }),
                                );
                                srv_stream.emit(
                                    "item/reasoning/textDelta",
                                    json!({
                                        "threadId": tid_s,
                                        "turnId": turn_id_s,
                                        "itemId": rid,
                                        "contentIndex": 0,
                                        "delta": rc,
                                    }),
                                );
                            }
                            StreamEvent::ContentDelta(text) => {
                                if let Some(rid) = reasoning_id.take() {
                                    let r_item = json!({
                                        "type": "reasoning",
                                        "id": rid,
                                        "summary": [reasoning_buf.clone()],
                                        "content": [reasoning_buf.clone()],
                                    });
                                    srv_stream.emit(
                                        "item/completed",
                                        json!({
                                            "threadId": tid_s,
                                            "turnId": turn_id_s,
                                            "completedAtMs": utc_ms() as i64,
                                            "item": r_item,
                                        }),
                                    );
                                    step_items.push(r_item);
                                    reasoning_buf.clear();
                                }
                                let mid = match &msg_id {
                                    Some(id) => id.clone(),
                                    None => {
                                        let id = srv_stream.next_item_id();
                                        srv_stream.emit(
                                            "item/started",
                                            json!({
                                                "threadId": tid_s,
                                                "turnId": turn_id_s,
                                                "startedAtMs": utc_ms() as i64,
                                                "item": {
                                                    "type": "agentMessage",
                                                    "id": id,
                                                    "text": "",
                                                }
                                            }),
                                        );
                                        msg_id = Some(id.clone());
                                        id
                                    }
                                };
                                msg_buf.push_str(text);
                                srv_stream.emit(
                                    "item/agentMessage/delta",
                                    json!({
                                        "threadId": tid_s,
                                        "turnId": turn_id_s,
                                        "itemId": mid,
                                        "delta": text,
                                    }),
                                );
                            }
                            StreamEvent::RetryIncident(_) => {}
                        }
                    });
                    tokio::select! {
                        r = stream_fut => Some(r),
                        _ = wait_cancelled(&mut cancel_rx) => None,
                    }
                };

                if let Some(rid) = reasoning_id.take() {
                    let r_item = json!({
                        "type": "reasoning",
                        "id": rid,
                        "summary": [reasoning_buf.clone()],
                        "content": [reasoning_buf.clone()],
                    });
                    self.emit(
                        "item/completed",
                        json!({
                            "threadId": tid,
                            "turnId": turn_id,
                            "completedAtMs": utc_ms() as i64,
                            "item": r_item,
                        }),
                    );
                    step_items.push(r_item);
                }
                if let Some(mid) = msg_id.take() {
                    let a_item = json!({
                        "type": "agentMessage",
                        "id": mid,
                        "text": msg_buf,
                    });
                    self.emit(
                        "item/completed",
                        json!({
                            "threadId": tid,
                            "turnId": turn_id,
                            "completedAtMs": utc_ms() as i64,
                            "item": a_item,
                        }),
                    );
                    step_items.push(a_item);
                }
                turn_items.extend(step_items);

                let Some(res) = stream_res else {
                    messages.truncate(last_clean_len);
                    final_status = "interrupted";
                    break 'steps;
                };

                match res {
                    Ok(r) => break r,
                    Err(err) => {
                        if let Some(LlmError::ContextOverflow(ov)) = err.downcast_ref::<LlmError>()
                            && emergency_attempts < MAX_EMERGENCY_COMPACTIONS_PER_TURN
                        {
                            emergency_attempts += 1;
                            if let Some(max_ctx) = ov.max_context {
                                effective_ctx_window = (max_ctx as u32).max(4_096);
                            }
                            let _ = compact_messages_tiered_async(
                                &client,
                                &mut messages,
                                &tools,
                                effective_ctx_window,
                                emergency_attempts >= 2,
                                &cfg.data_dir.join("compact.jsonl"),
                            )
                            .await;
                            known_input_tokens = estimate_messages_tokens(&messages, &tools);
                            last_clean_len = messages.len();
                            continue;
                        }
                        final_status = "failed";
                        error_msg = Some(format!("{err:#}"));
                        break 'steps;
                    }
                }
            };

            next_thinking_override = None;
            next_max_tokens_override = None;

            if let Some(gw_ctx) = turn_res.timing.gateway_headers.x_alex_context_window
                && gw_ctx >= 4_096
            {
                effective_ctx_window = gw_ctx;
            }
            if let Some(kv_p) = turn_res.timing.gateway_headers.x_alex_kv_pressure {
                last_kv_pressure = Some(kv_p);
            }
            let u = &turn_res.usage;
            last_kv_hit_pct = if u.cached_tokens_reported && u.prompt_tokens > 0 {
                Some(((u.cached_tokens as f64 / u.prompt_tokens as f64) * 100.0).clamp(0.0, 100.0))
            } else {
                None
            };
            if u.prompt_tokens > 0 || u.completion_tokens > 0 {
                turn_usage.add(u);
                // Exclude internal `reasoning_tokens` from next-turn prompt size estimates: chat
                // templates strip prior `<think>` blocks on subsequent turns, so counting 30K+
                // ghost reasoning tokens prematurely triggers 78% compaction & KV cache thrash.
                known_input_tokens = next_known_input_tokens(u);
                let cumulative = {
                    let mut g = thread.lock().await;
                    g.total_usage.add(u);
                    g.total_usage.clone()
                };
                self.emit(
                    "thread/tokenUsage/updated",
                    json!({
                        "threadId": tid,
                        "turnId": turn_id,
                        "tokenUsage": {
                            "total": usage_breakdown_json(&cumulative),
                            "last": usage_breakdown_json(u),
                            "modelContextWindow": effective_ctx_window as i64,
                        }
                    }),
                );
            }

            let verdict = classify_turn(&turn_res);
            let recovery = turn_guard.decide(verdict, client.config.thinking);
            match recovery {
                RecoveryAction::Exhausted {
                    status: exhausted_status,
                    keep_assistant_turn,
                } => {
                    if keep_assistant_turn {
                        messages.push(ChatMessage::Assistant {
                            content: if turn_res.content.is_empty() {
                                None
                            } else {
                                Some(turn_res.content.clone())
                            },
                            reasoning_content: turn_res.reasoning_content.clone(),
                            tool_calls: turn_res.tool_calls.clone(),
                        });
                    }
                    final_status = "failed";
                    error_msg = Some(format!("turn recovery exhausted ({exhausted_status})"));
                    break 'steps;
                }
                RecoveryAction::SteerAndContinue {
                    keep_assistant_turn,
                    user_nudge,
                    next_turn_thinking_override,
                    next_turn_max_tokens_override,
                    ..
                } => {
                    if keep_assistant_turn {
                        messages.push(ChatMessage::Assistant {
                            content: if turn_res.content.is_empty() {
                                None
                            } else {
                                Some(turn_res.content.clone())
                            },
                            reasoning_content: turn_res.reasoning_content.clone(),
                            tool_calls: turn_res.tool_calls.clone(),
                        });
                    } else if u.prompt_tokens > 0 {
                        // Discarded turn did not enter `messages`; keep only the prior prompt prefix.
                        known_input_tokens = u.prompt_tokens;
                    }
                    messages.push(ChatMessage::user_text(user_nudge));
                    next_thinking_override = next_turn_thinking_override;
                    next_max_tokens_override = next_turn_max_tokens_override;
                    continue 'steps;
                }
                RecoveryAction::Proceed | RecoveryAction::RefuseMutatingToolsFromCutTurn => {}
            }

            let refuse_mutating_from_cut =
                matches!(recovery, RecoveryAction::RefuseMutatingToolsFromCutTurn);

            messages.push(ChatMessage::Assistant {
                content: if turn_res.content.is_empty() { None } else { Some(turn_res.content.clone()) },
                reasoning_content: turn_res.reasoning_content.clone(),
                tool_calls: turn_res.tool_calls.clone(),
            });

            if turn_res.tool_calls.is_empty() {
                final_status = "completed";
                break 'steps;
            }

            let mut cancelled_tools = false;
            let mut pending_pngs = Vec::new();
            let mut pending_media = Vec::new();
            for tc in &turn_res.tool_calls {
                if *cancel_rx.borrow() {
                    cancelled_tools = true;
                    break;
                }
                let parsed_result = parse_tool_arguments_strict(&tc.arguments);
                let display_args = parsed_result.as_ref().cloned().unwrap_or_else(|_| json!({}));
                let tool_item_id = self.next_item_id();
                let tool_t0 = Instant::now();
                let cwd_str = tool_ctx.workspace.display().to_string();

                let pre_refusal: Option<ToolOutcome> = if let Err(ref parse_err) = parsed_result {
                    Some(ToolOutcome::err_with_class(
                        format!(
                            "invalid JSON arguments for tool `{}`: {parse_err}; resend valid JSON arguments",
                            tc.name
                        ),
                        "invalid_tool_args",
                    ))
                } else if refuse_mutating_from_cut && is_mutating_or_side_effect_tool(&tc.name) {
                    turn_guard.stats.truncated_mutating_refusals += 1;
                    Some(ToolOutcome::err_with_class(
                        format!(
                            "refused `{}` from truncated turn (finish_reason=length); retry with smaller or surgical edits",
                            tc.name
                        ),
                        "truncated_turn",
                    ))
                } else {
                    None
                };

                // Snapshot file content before edit/write so we emit authentic Codex fileChange diffs!
                let target_file_rel = display_args
                    .get("path")
                    .or_else(|| display_args.get("file_path"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let before_file = if pre_refusal.is_none()
                    && matches!(tc.name.as_str(), "edit" | "write")
                {
                    target_file_rel.as_deref().map(|rel| {
                        let p = resolve_in(&tool_ctx.workspace, rel);
                        let existed = p.exists();
                        let text = std::fs::read_to_string(&p).unwrap_or_default();
                        (p, existed, text)
                    })
                } else {
                    None
                };

                let start_item = build_tool_start_item(&tool_item_id, &tc.name, &display_args, &cwd_str);
                self.emit(
                    "item/started",
                    json!({
                        "threadId": tid,
                        "turnId": turn_id,
                        "startedAtMs": utc_ms() as i64,
                        "item": start_item,
                    }),
                );

                let outcome = if let Some(refused) = pre_refusal {
                    refused
                } else {
                    let exec = tokio::select! {
                        out = self.execute_tool_call(&tool_ctx, &tc.name, &tc.arguments, &tid, &turn_id) => Some(out),
                        _ = wait_cancelled(&mut cancel_rx) => None,
                    };
                    let Some(outcome) = exec else {
                        cancelled_tools = true;
                        break;
                    };
                    outcome
                };
                let dur_ms = tool_t0.elapsed().as_millis() as i64;

                if tc.name == "bash" && !outcome.output.is_empty() {
                    let preview: String = outcome.output.chars().take(8_000).collect();
                    self.emit(
                        "item/commandExecution/outputDelta",
                        json!({
                            "threadId": tid,
                            "turnId": turn_id,
                            "itemId": tool_item_id,
                            "delta": preview,
                        }),
                    );
                }

                let (done_item, maybe_diff) = build_tool_completed_item(
                    &tool_item_id,
                    &tc.name,
                    &display_args,
                    &cwd_str,
                    &outcome.output,
                    outcome.ok,
                    dur_ms,
                    before_file.as_ref(),
                );
                if let Some(diff) = maybe_diff {
                    turn_diffs.push(diff);
                    self.emit(
                        "turn/diff/updated",
                        json!({
                            "threadId": tid,
                            "turnId": turn_id,
                            "diff": turn_diffs.join("\n"),
                        }),
                    );
                }
                self.emit(
                    "item/completed",
                    json!({
                        "threadId": tid,
                        "turnId": turn_id,
                        "completedAtMs": utc_ms() as i64,
                        "item": done_item,
                    }),
                );
                turn_items.push(done_item);

                if let Some((label, png)) = outcome.attached_png {
                    pending_pngs.push((label, png));
                }
                if !outcome.attached_media.is_empty() {
                    pending_media.extend(outcome.attached_media);
                }
                messages.push(ChatMessage::Tool {
                    tool_call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    content: outcome.output,
                });
            }

            if cancelled_tools {
                messages.truncate(last_clean_len);
                final_status = "interrupted";
                break 'steps;
            }
            for (label, png) in pending_pngs {
                let caption = format!(
                    "Inline lossless PNG `{label}` ({}x{}, {} bytes).",
                    png.width, png.height, png.bytes
                );
                messages.push(ChatMessage::user_png(caption, &png));
            }
            for (label, part) in pending_media {
                messages.push(ChatMessage::user_parts(vec![
                    ContentPart::Text(format!("Inline multimodal attachment `{label}`:")),
                    part,
                ]));
            }
            last_clean_len = messages.len();
        }

        self.finish_turn(
            &tid,
            &turn_id,
            &thread,
            messages,
            final_status,
            error_msg,
            turn_items,
            turn_usage,
            turn_started,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_turn(
        self: &Arc<Self>,
        tid: &str,
        turn_id: &str,
        thread: &Arc<Mutex<ThreadState>>,
        messages: Vec<ChatMessage>,
        status: &str,
        error_msg: Option<String>,
        new_items: Vec<Value>,
        _usage: TokenUsage,
        started: Instant,
    ) {
        let now_s = (utc_ms() / 1000) as i64;
        let dur_ms = started.elapsed().as_millis() as i64;
        let error_json = error_msg.as_ref().map(|m| {
            json!({
                "message": m,
                "codexErrorInfo": "other",
            })
        });

        let (turn_json, expressions_enabled, thread_model, ctx_window, live_messages_snap, last_expr, dwell_secs) = {
            let mut g = thread.lock().await;
            g.messages = messages;
            g.status = "idle".into();
            g.active_turn_id = None;
            g.cancel_tx = None;
            g.updated_at = now_s;
            let tj = if let Some(rec) = g.turns.iter_mut().rev().find(|t| t.id == turn_id) {
                rec.status = status.to_string();
                rec.items.extend(new_items);
                rec.completed_at = Some(now_s);
                rec.duration_ms = Some(dur_ms);
                rec.error = error_json.clone();
                rec.to_json()
            } else {
                json!({
                    "id": turn_id,
                    "status": status,
                    "items": new_items,
                    "completedAt": now_s,
                    "durationMs": dur_ms,
                    "error": error_json,
                })
            };
            let snap = if g.expressions {
                Some(g.messages.clone())
            } else {
                None
            };
            let (last_expr, dwell_secs) = g.expression_inertia.snapshot();
            (tj, g.expressions, g.model.clone(), g.context_window, snap, last_expr, dwell_secs)
        };

        let is_error = error_json.is_some() || status == "failed";
        if let Some(err) = error_json {
            self.emit(
                "error",
                json!({
                    "threadId": tid,
                    "turnId": turn_id,
                    "willRetry": false,
                    "error": err,
                }),
            );
        }
        self.emit("turn/completed", json!({ "threadId": tid, "turn": turn_json }));
        self.emit(
            "thread/status/changed",
            json!({ "threadId": tid, "status": { "type": "idle" } }),
        );

        if expressions_enabled {
            if is_error {
                // Layer 1 lifecycle signal (0 ms, 0 tokens): error turn -> sad.
                thread.lock().await.expression_inertia.record_settled(Some(Expression::Sad));
                self.emit(
                    "thread/expression/updated",
                    ExpressionUpdate::some(Expression::Sad, None, ExpressionSource::Lifecycle)
                        .to_codex_params(tid),
                );
            } else if status != "completed" {
                // Layer 1 lifecycle signal (0 ms, 0 tokens): interrupted/idle -> calm.
                thread.lock().await.expression_inertia.record_settled(Some(Expression::Calm));
                self.emit(
                    "thread/expression/updated",
                    ExpressionUpdate::some(Expression::Calm, None, ExpressionSource::Lifecycle)
                        .to_codex_params(tid),
                );
            } else {
                let final_reply = extract_turn_item_text(&turn_json, "agentMessage");
                if final_reply.trim().is_empty() {
                    thread.lock().await.expression_inertia.record_settled(Some(Expression::Calm));
                    self.emit(
                        "thread/expression/updated",
                        ExpressionUpdate::some(Expression::Calm, None, ExpressionSource::Lifecycle)
                            .to_codex_params(tid),
                    );
                } else if looks_dry_technical_reply(&final_reply) {
                    // Consciously emit null (0 ms, 0 tokens) for dry JSON/code/tables — no forced emotion.
                    thread.lock().await.expression_inertia.record_settled(None);
                    self.emit(
                        "thread/expression/updated",
                        ExpressionUpdate::none(ExpressionSource::Reply, None)
                            .to_codex_params(tid),
                    );
                } else if let Some(live_messages) = live_messages_snap {
                    // Layer 3 opt-in Shared-KV RadixAttention Prefix Fork + Rolling Inertia:
                    // forks the exact live `thread.messages` + `tools` + `session_id` (~99% KV hit)
                    // with one temporary `[expression-tick]` prompt (never stored in `thread.messages`).
                    let srv = Arc::clone(self);
                    let tid_bg = tid.to_string();
                    let turn_id_bg = turn_id.to_string();
                    let thread_bg = Arc::clone(thread);
                    tokio::spawn(async move {
                        let cfg = srv.cfg.lock().await.clone();
                        let Ok(client) =
                            srv.build_client(&cfg, &thread_model, ThinkingLevel::Off, ctx_window)
                        else {
                            return;
                        };
                        let tools = srv.resolved_tool_definitions(cfg.enable_tools);
                        let decision = classify_reply_expression_radix_fork(
                            &client,
                            &live_messages,
                            &tools,
                            &tid_bg,
                            last_expr,
                            dwell_secs,
                        )
                        .await;
                        // Race guard: do not overwrite if a newer turn has already started.
                        let maybe_update = {
                            let mut g = thread_bg.lock().await;
                            let still_latest = g.active_turn_id.is_none()
                                && g.turns.last().map(|t| t.id.as_str())
                                    == Some(turn_id_bg.as_str());
                            if !still_latest {
                                None
                            } else {
                                g.expression_inertia
                                    .apply_tick(decision, ExpressionSource::Reply)
                            }
                        };
                        if let Some(update) = maybe_update {
                            srv.emit("thread/expression/updated", update.to_codex_params(&tid_bg));
                        }
                    });
                }
            }
        }
    }

    async fn handle_fuzzy_file_search(&self, params: &Value) -> Value {
        let query = params.get("query").and_then(Value::as_str).unwrap_or("");
        let roots: Vec<String> = params
            .get("roots")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let root_str = roots
            .first()
            .cloned()
            .unwrap_or_else(|| self.file_index.root().display().to_string());
        let hits = self.file_index.search(query, 40);
        let files: Vec<Value> = hits
            .into_iter()
            .map(|h| {
                let file_name = Path::new(&h.path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&h.path)
                    .to_string();
                json!({
                    "root": root_str,
                    "path": h.path,
                    "file_name": file_name,
                    "score": h.score.max(0) as u32,
                    "indices": Value::Null,
                    "match_type": "file",
                })
            })
            .collect();
        json!({ "files": files })
    }

    async fn handle_fs_read_file(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let raw = req_str(params, "path")?;
        let cwd = self.cfg.lock().await.cwd.clone();
        let path = resolve_in(&cwd, raw);
        let bytes = std::fs::read(&path).map_err(|e| (-32000, format!("reading {}: {e}", path.display())))?;
        use base64::Engine;
        let data_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok(json!({ "dataBase64": data_b64 }))
    }

    async fn handle_fs_read_dir(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let raw = req_str(params, "path")?;
        let cwd = self.cfg.lock().await.cwd.clone();
        let path = resolve_in(&cwd, raw);
        let rd = std::fs::read_dir(&path).map_err(|e| (-32000, format!("reading {}: {e}", path.display())))?;
        let mut entries = Vec::new();
        for ent in rd.flatten().take(500) {
            let name = ent.file_name().to_string_lossy().into_owned();
            let ft = ent.file_type().ok();
            let is_dir = ft.as_ref().is_some_and(|t| t.is_dir());
            let is_file = ft.as_ref().is_some_and(|t| t.is_file());
            entries.push(json!({
                "fileName": name,
                "isDirectory": is_dir,
                "isFile": is_file,
            }));
        }
        Ok(json!({ "entries": entries }))
    }

    async fn handle_fs_metadata(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let raw = req_str(params, "path")?;
        let cwd = self.cfg.lock().await.cwd.clone();
        let path = resolve_in(&cwd, raw);
        let meta = std::fs::metadata(&path).map_err(|e| (-32000, format!("stat {}: {e}", path.display())))?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        Ok(json!({
            "isDirectory": meta.is_dir(),
            "isFile": meta.is_file(),
            "createdAtMs": mtime,
            "modifiedAtMs": mtime,
        }))
    }
}

/// Compute next-turn known input token estimate excluding internal `reasoning_tokens`,
/// matching `agent_loop.rs` (chat templates strip prior `<think>` blocks on subsequent turns).
fn next_known_input_tokens(u: &TokenUsage) -> u64 {
    let visible_completion = u.completion_tokens.saturating_sub(u.reasoning_tokens);
    u.prompt_tokens.saturating_add(visible_completion)
}

/// Strictly parse tool call arguments JSON: empty/whitespace is treated as `{}` (for zero-arg
/// tools), while malformed or truncated JSON returns `Err` instead of silently coercing to `{}`.
fn parse_tool_arguments_strict(raw: &str) -> Result<Value, serde_json::Error> {
    if raw.trim().is_empty() {
        Ok(json!({}))
    } else {
        serde_json::from_str(raw)
    }
}

fn usage_breakdown_json(u: &TokenUsage) -> Value {
    let total = u.prompt_tokens.saturating_add(u.completion_tokens);
    json!({
        "totalTokens": total as i64,
        "inputTokens": u.prompt_tokens as i64,
        "cachedInputTokens": u.cached_tokens as i64,
        "cachedInputTokensReported": u.cached_tokens_reported,
        "outputTokens": u.completion_tokens as i64,
        "reasoningOutputTokens": u.reasoning_tokens as i64,
        "cacheWriteInputTokens": 0,
    })
}

fn build_tool_start_item(item_id: &str, name: &str, args: &Value, cwd: &str) -> Value {
    match name {
        "bash" => {
            let cmd = args.get("command").or_else(|| args.get("cmd")).and_then(Value::as_str).unwrap_or("");
            json!({
                "type": "commandExecution",
                "id": item_id,
                "command": cmd,
                "cwd": cwd,
                "commandActions": [],
                "status": "inProgress",
            })
        }
        "read" => {
            let path = args.get("path").or_else(|| args.get("file_path")).and_then(Value::as_str).unwrap_or("");
            let cmd = format!("read {path}");
            let fname = Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or(path);
            json!({
                "type": "commandExecution",
                "id": item_id,
                "command": cmd,
                "cwd": cwd,
                "commandActions": [{
                    "type": "read",
                    "command": cmd,
                    "name": fname,
                    "path": path,
                }],
                "status": "inProgress",
            })
        }
        "glob" => {
            let pat = args.get("pattern").and_then(Value::as_str).unwrap_or("*");
            let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let cmd = format!("glob {pat} {path}");
            json!({
                "type": "commandExecution",
                "id": item_id,
                "command": cmd,
                "cwd": cwd,
                "commandActions": [{
                    "type": "listFiles",
                    "command": cmd,
                    "path": path,
                }],
                "status": "inProgress",
            })
        }
        "grep" => {
            let pat = args.get("pattern").and_then(Value::as_str).unwrap_or("");
            let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let cmd = format!("grep {pat} {path}");
            json!({
                "type": "commandExecution",
                "id": item_id,
                "command": cmd,
                "cwd": cwd,
                "commandActions": [{
                    "type": "search",
                    "command": cmd,
                    "path": path,
                    "query": pat,
                }],
                "status": "inProgress",
            })
        }
        "edit" | "write" => {
            let path = args.get("path").or_else(|| args.get("file_path")).and_then(Value::as_str).unwrap_or("");
            let kind = if name == "write" { json!({ "type": "add" }) } else { json!({ "type": "update" }) };
            json!({
                "type": "fileChange",
                "id": item_id,
                "changes": [{ "path": path, "kind": kind, "diff": "" }],
                "status": "inProgress",
            })
        }
        "view_image" => {
            let path = args.get("path").and_then(Value::as_str).unwrap_or("");
            json!({
                "type": "imageView",
                "id": item_id,
                "path": path,
            })
        }
        _ => json!({
            "type": "dynamicToolCall",
            "id": item_id,
            "tool": name,
            "arguments": args,
            "status": "inProgress",
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_tool_completed_item(
    item_id: &str,
    name: &str,
    args: &Value,
    cwd: &str,
    output: &str,
    ok: bool,
    duration_ms: i64,
    before_file: Option<&(PathBuf, bool, String)>,
) -> (Value, Option<String>) {
    let status = if ok { "completed" } else { "failed" };
    let clipped: String = output.chars().take(16_000).collect();

    match name {
        "bash" | "read" | "glob" | "grep" => {
            let mut item = build_tool_start_item(item_id, name, args, cwd);
            if let Some(obj) = item.as_object_mut() {
                obj.insert("status".into(), json!(status));
                obj.insert("exitCode".into(), json!(if ok { 0 } else { 1 }));
                obj.insert("durationMs".into(), json!(duration_ms));
                obj.insert("aggregatedOutput".into(), json!(clipped));
            }
            (item, None)
        }
        "edit" | "write" => {
            let rel = args.get("path").or_else(|| args.get("file_path")).and_then(Value::as_str).unwrap_or("");
            let (kind, diff) = if let Some((path, existed, before)) = before_file {
                let after = std::fs::read_to_string(path).unwrap_or_default();
                let diff = simple_unified_diff(rel, before, &after);
                let kind = if *existed { json!({ "type": "update" }) } else { json!({ "type": "add" }) };
                (kind, diff)
            } else {
                (json!({ "type": "update" }), String::new())
            };
            let item = json!({
                "type": "fileChange",
                "id": item_id,
                "changes": [{ "path": rel, "kind": kind, "diff": diff }],
                "status": status,
            });
            let maybe_diff = (!diff.is_empty()).then_some(diff);
            (item, maybe_diff)
        }
        "view_image" => {
            let path = args.get("path").and_then(Value::as_str).unwrap_or("");
            (json!({ "type": "imageView", "id": item_id, "path": path }), None)
        }
        _ => (
            json!({
                "type": "dynamicToolCall",
                "id": item_id,
                "tool": name,
                "arguments": args,
                "status": status,
                "success": ok,
                "durationMs": duration_ms,
                "contentItems": [{ "type": "inputText", "text": clipped }],
            }),
            None,
        ),
    }
}

fn simple_unified_diff(path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let b_lines: Vec<&str> = before.lines().collect();
    let a_lines: Vec<&str> = after.lines().collect();
    let mut prefix = 0usize;
    while prefix < b_lines.len() && prefix < a_lines.len() && b_lines[prefix] == a_lines[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < b_lines.len()
        && suffix + prefix < a_lines.len()
        && b_lines[b_lines.len() - 1 - suffix] == a_lines[a_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let b_end = b_lines.len().saturating_sub(suffix);
    let a_end = a_lines.len().saturating_sub(suffix);
    let ctx_start = prefix.saturating_sub(2);
    let b_ctx_end = (b_end + 2).min(b_lines.len());
    let a_ctx_end = (a_end + 2).min(a_lines.len());
    let mut out = format!(
        "--- a/{path}\n+++ b/{path}\n@@ -{},{} +{},{} @@\n",
        ctx_start + 1,
        b_ctx_end.saturating_sub(ctx_start),
        ctx_start + 1,
        a_ctx_end.saturating_sub(ctx_start),
    );
    for l in &b_lines[ctx_start..prefix] {
        out.push(' ');
        out.push_str(l);
        out.push('\n');
    }
    for l in &b_lines[prefix..b_end] {
        out.push('-');
        out.push_str(l);
        out.push('\n');
    }
    for l in &a_lines[prefix..a_end] {
        out.push('+');
        out.push_str(l);
        out.push('\n');
    }
    for l in &b_lines[b_end..b_ctx_end] {
        out.push(' ');
        out.push_str(l);
        out.push('\n');
    }
    out
}

fn resolve_in(cwd: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { cwd.join(p) }
}

fn req_str<'a>(params: &'a Value, key: &str) -> std::result::Result<&'a str, (i64, String)> {
    params
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (-32602, format!("missing required string parameter `{key}`")))
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Generate a valid RFC 4122 UUIDv4 string (strictly required by `codex-cli` thread ID parser).
pub fn generate_uuid_v4(seq: u64) -> String {
    let mut hasher = Sha256::new();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(seq.to_le_bytes());
    let mut rnd = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut rnd);
    }
    hasher.update(rnd);
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 4 and variant 10xx bits.
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Upgrade an already-read HTTP WebSocket Upgrade request (`Sec-WebSocket-Key`) in-place
/// and serve the Codex JSON-RPC 2.0 protocol over RFC 6455 frames.
pub async fn serve_upgraded_websocket<S>(
    rpc: Arc<CodexRpcServer>,
    mut stream: S,
    sec_websocket_key: &str,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(sec_websocket_key.as_bytes());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(resp.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return;
    }
    let ws = WebSocketStream::from_raw_socket(stream, WsRole::Server, None).await;
    serve_ws_stream(rpc, ws).await;
}

/// Serve Codex JSON-RPC 2.0 over an established `WebSocketStream`.
pub async fn serve_ws_stream<S>(rpc: Arc<CodexRpcServer>, ws: WebSocketStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<WsMessage>();
    let mut notify_rx = rpc.subscribe();

    // Writer task serializes both direct JSON-RPC responses and broadcast notifications.
    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                msg = out_rx.recv() => {
                    let Some(m) = msg else { break };
                    if ws_tx.send(m).await.is_err() {
                        break;
                    }
                }
                note = notify_rx.recv() => {
                    match note {
                        Ok(val) => {
                            if let Ok(text) = serde_json::to_string(&val)
                                && ws_tx.send(WsMessage::Text(text.into())).await.is_err()
                            {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    while let Some(frame) = ws_rx.next().await {
        let Ok(msg) = frame else { break };
        match msg {
            WsMessage::Text(text) => {
                if let Ok(val) = serde_json::from_str::<Value>(&text) {
                    let rpc_c = Arc::clone(&rpc);
                    let out_c = out_tx.clone();
                    tokio::spawn(async move {
                        if let Some(reply) = rpc_c.handle_message(val).await
                            && let Ok(s) = serde_json::to_string(&reply)
                        {
                            let _ = out_c.send(WsMessage::Text(s.into()));
                        }
                    });
                }
            }
            WsMessage::Ping(payload) => {
                let _ = out_tx.send(WsMessage::Pong(payload));
            }
            WsMessage::Close(_) => break,
            _ => {}
        }
    }

    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer).await;
}

/// Serve Codex JSON-RPC 2.0 over stdio (`alex app-server --stdio` / `--listen stdio://`).
pub async fn serve_stdio(rpc: Arc<CodexRpcServer>) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
    let mut notify_rx = rpc.subscribe();

    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                line = out_rx.recv() => {
                    let Some(mut s) = line else { break };
                    s.push('\n');
                    if stdout.write_all(s.as_bytes()).await.is_err() || stdout.flush().await.is_err() {
                        break;
                    }
                }
                note = notify_rx.recv() => {
                    match note {
                        Ok(val) => {
                            if let Ok(mut s) = serde_json::to_string(&val) {
                                s.push('\n');
                                if stdout.write_all(s.as_bytes()).await.is_err() || stdout.flush().await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let mut lines = BufReader::new(stdin).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let rpc_c = Arc::clone(&rpc);
            let out_c = out_tx.clone();
            tokio::spawn(async move {
                if let Some(reply) = rpc_c.handle_message(val).await
                    && let Ok(s) = serde_json::to_string(&reply)
                {
                    let _ = out_c.send(s);
                }
            });
        }
    }

    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer).await;
    Ok(())
}

/// Truncate a UTF-8 string cleanly on a scalar boundary to at most `max_bytes`.
fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Split a UTF-8 string into contiguous slices of at most `max_bytes` each without ever
/// splitting a multi-byte UTF-8 scalar (prevents U+FFFD corruption on PT-BR / ES text).
fn chunk_utf8_max_bytes(text: &str, max_bytes: usize) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let cap = max_bytes.max(4);
    let mut out = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = (start + cap).min(text.len());
        while end > start && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            // Single char wider than `cap` (impossible when cap >= 4, defensive guard).
            end = text[start..]
                .chars()
                .next()
                .map(|c| start + c.len_utf8())
                .unwrap_or(text.len());
        }
        out.push(&text[start..end]);
        start = end;
    }
    out
}

fn extract_turn_item_text(turn_json: &Value, item_type: &str) -> String {
    turn_json
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter(|it| it.get("type").and_then(Value::as_str) == Some(item_type))
                .filter_map(|it| {
                    if let Some(txt) = it.get("text").and_then(Value::as_str) {
                        return Some(txt.to_string());
                    }
                    it.get("content")
                        .and_then(Value::as_array)
                        .map(|parts| {
                            parts
                                .iter()
                                .filter_map(|p| p.get("text").and_then(Value::as_str))
                                .collect::<Vec<_>>()
                                .join("\n")
                        })
                })
                .filter(|s| !s.trim().is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v4_has_valid_rfc4122_format() {
        let a = generate_uuid_v4(1);
        let b = generate_uuid_v4(2);
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        let parts: Vec<&str> = a.split('-').collect();
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0].len(), 8);
        assert_eq!(parts[1].len(), 4);
        assert!(parts[2].starts_with('4'));
        assert!(matches!(parts[3].chars().next(), Some('8' | '9' | 'a' | 'b')));
    }

    #[tokio::test]
    async fn codex_rpc_handshake_models_and_thread_lifecycle() {
        let dir = std::env::temp_dir().join(format!("alex-codex-rpc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let rpc = CodexRpcServer::new(CodexRpcConfig {
            cwd: dir.clone(),
            data_dir: dir.join("data"),
            base_url: "http://127.0.0.1:9999/v1".into(),
            model: "alex-swarm".into(),
            thinking: ThinkingLevel::High,
            api_key_env: None,
            max_tokens: None,
            context_window: None,
            max_turns: 4,
            enable_tools: true,
            allow_unauthenticated: true,
        });

        let init = rpc
            .handle_message(json!({ "id": "initialize", "method": "initialize", "params": {} }))
            .await
            .unwrap();
        assert!(init["result"]["userAgent"].as_str().unwrap().starts_with("alex-app-server/"));

        let models = rpc
            .handle_message(json!({ "id": 2, "method": "model/list", "params": {} }))
            .await
            .unwrap();
        let data = models["result"]["data"].as_array().unwrap();
        assert_eq!(data.len(), 4);
        assert_eq!(data[0]["id"], "alex-swarm");
        assert_eq!(data[1]["id"], "alex");
        assert_eq!(data[2]["id"], "alex-eco");
        assert_eq!(data[3]["id"], "alex-free");
        assert_eq!(data[0]["inputModalities"], json!(["text", "image", "audio"]));

        let started = rpc
            .handle_message(json!({ "id": 3, "method": "thread/start", "params": {} }))
            .await
            .unwrap();
        let tid = started["result"]["thread"]["id"].as_str().unwrap();
        assert_eq!(tid.len(), 36);

        let listed = rpc
            .handle_message(json!({ "id": 4, "method": "thread/list", "params": {} }))
            .await
            .unwrap();
        assert_eq!(listed["result"]["data"].as_array().unwrap().len(), 1);

        let voices = rpc
            .handle_message(json!({ "id": 5, "method": "thread/realtime/listVoices", "params": {} }))
            .await
            .unwrap();
        assert!(voices["result"]["voices"].as_array().unwrap().len() >= 2);

        let batch = rpc
            .handle_message(json!({
                "id": 6,
                "method": "config/batchWrite",
                "params": {
                    "edits": [
                        { "keyPath": "model", "value": "alex-fast" },
                        { "keyPath": "model_reasoning_effort", "value": "low" }
                    ]
                }
            }))
            .await
            .unwrap();
        assert_eq!(batch["result"]["status"], "ok");
        assert!(batch["result"]["filePath"].as_str().unwrap().ends_with("config.toml"));
        assert_eq!(batch["result"]["version"], "1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn codex_realtime_voice_bridges_frameless_bidi_v1_live() {
        let dir = std::env::temp_dir().join(format!("alex-codex-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Spin up an in-process mock `/v1/live` FramelessBidi WebSocket server.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
            // Expect session.update -> respond session.started
            if let Some(Ok(WsMessage::Text(msg))) = ws.next().await {
                let v: Value = serde_json::from_str(&msg).unwrap();
                assert_eq!(v["type"], "session.update");
                ws.send(WsMessage::Text(json!({ "type": "session.started", "session": { "id": "live_s1" } }).to_string().into())).await.unwrap();
            }
            // Expect input_audio.append -> emit input transcript + output transcript + 24kHz PCM16 audio + turn.done
            if let Some(Ok(WsMessage::Text(msg))) = ws.next().await {
                let v: Value = serde_json::from_str(&msg).unwrap();
                assert_eq!(v["type"], "input_audio.append");
                assert_eq!(v["audio"], "AAAA");
                ws.send(WsMessage::Text(json!({ "type": "input_transcript.added", "item": { "text": "oi alex" } }).to_string().into())).await.unwrap();
                ws.send(WsMessage::Text(json!({ "type": "output_transcript.added", "item": { "text": "hello from alex live!" } }).to_string().into())).await.unwrap();
                ws.send(WsMessage::Text(json!({ "type": "output_audio.delta", "audio": "BBBB" }).to_string().into())).await.unwrap();
                ws.send(WsMessage::Text(json!({ "type": "turn.done", "turn": { "role": "assistant", "transcript": "hello from alex live!" } }).to_string().into())).await.unwrap();
            }
            // Wait briefly for session.close
            let _ = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;
        });

        let rpc = CodexRpcServer::new(CodexRpcConfig {
            cwd: dir.clone(),
            data_dir: dir.join("data"),
            base_url: "http://127.0.0.1:9999/v1".into(),
            model: "alex-swarm".into(),
            thinking: ThinkingLevel::High,
            api_key_env: None,
            max_tokens: None,
            context_window: None,
            max_turns: 4,
            enable_tools: true,
            allow_unauthenticated: true,
        });
        let mut rx = rpc.subscribe();

        let thr = rpc
            .handle_message(json!({ "id": 1, "method": "thread/start", "params": {} }))
            .await
            .unwrap();
        let tid = thr["result"]["thread"]["id"].as_str().unwrap().to_string();

        let _ = rpc
            .handle_message(json!({
                "id": 2,
                "method": "thread/realtime/start",
                "params": {
                    "threadId": tid,
                    "liveUrl": format!("ws://{addr}/v1/live?model=gpt-live-1.1-codex"),
                }
            }))
            .await
            .unwrap();

        let _ = rpc
            .handle_message(json!({
                "id": 3,
                "method": "thread/realtime/appendAudio",
                "params": {
                    "threadId": tid,
                    "audio": { "data": "AAAA", "sampleRate": 24000, "numChannels": 1 }
                }
            }))
            .await
            .unwrap();

        let mut saw_started = false;
        let mut saw_audio = false;
        let mut saw_done = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !(saw_started && saw_audio && saw_done) {
            if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                match ev["method"].as_str() {
                    Some("thread/realtime/started") => saw_started = ev["params"]["version"] == "v3",
                    Some("thread/realtime/outputAudio/delta") => {
                        saw_audio = ev["params"]["audio"]["data"] == "BBBB"
                            && ev["params"]["audio"]["sampleRate"] == 24000;
                    }
                    Some("thread/realtime/transcript/done") => {
                        saw_done = ev["params"]["text"] == "hello from alex live!";
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_started, "expected thread/realtime/started (v3)");
        assert!(saw_audio, "expected 24kHz thread/realtime/outputAudio/delta");
        assert!(saw_done, "expected thread/realtime/transcript/done");

        let _ = rpc
            .handle_message(json!({ "id": 4, "method": "thread/realtime/stop", "params": { "threadId": tid } }))
            .await
            .unwrap();
        let _ = server_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn codex_realtime_forwards_voice_sample_rate_delegation_result_and_utf8_chunks() {
        // 1. UTF-8 multi-byte boundary safety on PT-BR accented prose (> 480 bytes).
        let ptbr = "Ação coração proteção atenção solução — ".repeat(24);
        let chunks = chunk_utf8_max_bytes(&ptbr, 480);
        assert!(chunks.len() >= 2);
        for c in &chunks {
            assert!(c.len() <= 480);
            assert!(!c.contains('\u{FFFD}'));
        }
        assert_eq!(chunks.concat(), ptbr);

        // 2. Mock upstream SSE LLM for delegated turn completion.
        let llm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = llm_listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut sock, _)) = llm_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let sse = concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"All 22 checks are green.\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        // 3. Mock `/v1/live` server asserting forwarded `voice`, `sample_rate`, and delegation callback!
        let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let got_delegation_reply = Arc::new(tokio::sync::Mutex::new(String::new()));
        let got_del_srv = Arc::clone(&got_delegation_reply);
        let server_task = tokio::spawn(async move {
            let (sock, _) = ws_listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
            // Expect session.update carrying voice=alex-ptbr & sample_rate=44100.
            let msg = ws.next().await.unwrap().unwrap();
            let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
            assert_eq!(v["type"], "session.update");
            assert_eq!(v["session"]["voice"], "alex-ptbr");
            assert_eq!(v["session"]["sample_rate"], 44100);
            ws.send(WsMessage::Text(
                json!({ "type": "session.started", "session": { "id": "live_s2" } })
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();

            // Emit 44.1 kHz audio delta + trigger delegation.created.
            ws.send(WsMessage::Text(
                json!({ "type": "output_audio.delta", "audio": "CCCC", "sample_rate": 44100 })
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
            ws.send(WsMessage::Text(
                json!({
                    "type": "delegation.created",
                    "item": {
                        "id": "del_99",
                        "type": "delegation",
                        "content": [{ "type": "input_text", "text": "Check test status" }]
                    }
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();

            // Wait for speakable delegation.context.append containing the completed turn answer!
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let Ok(Some(Ok(WsMessage::Text(t)))) =
                    tokio::time::timeout(Duration::from_secs(2), ws.next()).await
                else {
                    break;
                };
                let ev: Value = serde_json::from_str(&t).unwrap_or_else(|_| json!({}));
                if ev["type"] == "delegation.context.append" && ev["channel"] == "speakable" {
                    let txt = ev["content"][0]["text"].as_str().unwrap_or("");
                    *got_del_srv.lock().await = txt.to_string();
                    break;
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("acr-v2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rpc = CodexRpcServer::new(CodexRpcConfig {
            cwd: dir.clone(),
            data_dir: dir.join("data"),
            base_url: format!("http://{llm_addr}/v1"),
            model: "alex".into(),
            thinking: ThinkingLevel::Off,
            api_key_env: None,
            max_tokens: None,
            context_window: None,
            max_turns: 2,
            enable_tools: false,
            allow_unauthenticated: true,
        });
        let mut rx = rpc.subscribe();

        let thr = rpc
            .handle_message(json!({ "id": 1, "method": "thread/start", "params": {} }))
            .await
            .unwrap();
        let tid = thr["result"]["thread"]["id"].as_str().unwrap().to_string();

        let _ = rpc
            .handle_message(json!({
                "id": 2,
                "method": "thread/realtime/start",
                "params": {
                    "threadId": tid,
                    "voice": "alex-ptbr",
                    "sampleRate": 44100,
                    "liveUrl": format!("ws://{ws_addr}/v1/live"),
                }
            }))
            .await
            .unwrap();

        let mut saw_44k = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !saw_44k {
            if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await
                && ev["method"] == "thread/realtime/outputAudio/delta"
            {
                assert_eq!(ev["params"]["audio"]["sampleRate"], 44100);
                saw_44k = true;
            }
        }
        assert!(saw_44k, "expected upstream sampleRate=44100 preserved on outputAudio/delta");

        let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
        let reply = got_delegation_reply.lock().await.clone();
        assert!(
            reply.contains("All 22 checks are green."),
            "expected delegation.context.append(speakable) to deliver completed turn text, got: {reply:?}"
        );

        let _ = rpc
            .handle_message(json!({ "id": 3, "method": "thread/realtime/stop", "params": { "threadId": tid } }))
            .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn conscious_expression_opt_in_lifecycle_voice_and_reply_side_pass() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        // Mock OpenAI server:
        // - Streaming requests (`"stream":true`) return either warm prose or dry JSON depending on user text.
        // - Classifier side-pass requests (`"max_tokens":24`) assert `enable_thinking:false` and return `{"expression":"delighted"}`.
        let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let llm_addr = llm_listener.local_addr().unwrap();
        let classifier_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let classifier_hits_bg = Arc::clone(&classifier_hits);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = llm_listener.accept().await else {
                    break;
                };
                let ch = Arc::clone(&classifier_hits_bg);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            for line in head.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                            header_end = Some(pos + 4);
                        }
                        if let Some(he) = header_end
                            && buf.len() >= he + content_len
                        {
                            break;
                        }
                    }
                    let body_str = header_end
                        .map(|he| String::from_utf8_lossy(&buf[he..]).to_string())
                        .unwrap_or_default();
                    let req_json: Value = serde_json::from_str(&body_str).unwrap_or_default();
                    let msgs = req_json["messages"].as_array().cloned().unwrap_or_default();
                    let last_text = msgs
                        .last()
                        .and_then(|m| m.get("content"))
                        .and_then(Value::as_str)
                        .unwrap_or("");

                    if last_text.starts_with("[expression-tick]") {
                        // Layer 3 Shared-KV RadixAttention prefix-fork assertions:
                        assert_eq!(req_json["max_tokens"], 32);
                        assert_eq!(req_json["chat_template_kwargs"]["enable_thinking"], false);
                        assert!(
                            msgs.len() >= 4,
                            "shared-KV fork must carry full live prefix [system, user, assistant, tick], got {}",
                            msgs.len()
                        );
                        assert_eq!(msgs[0]["role"], "system");
                        // Earlier turns must NEVER contain persisted [expression-tick] messages.
                        for m in &msgs[..msgs.len() - 1] {
                            let c = m.get("content").and_then(Value::as_str).unwrap_or("");
                            assert!(
                                !c.contains("[expression-tick]"),
                                "temporary [expression-tick] leaked into live history"
                            );
                        }
                        let hit_idx = ch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let reply = if hit_idx == 0 {
                            assert!(
                                last_text.contains("Current expression: none (held 0s)"),
                                "first tick must see initial none state: {last_text}"
                            );
                            "{\"expression\":\"delighted\",\"hold\":false}"
                        } else {
                            assert!(
                                msgs.len() >= 6,
                                "second tick must fork full 2-turn history (6+ msgs), got {}",
                                msgs.len()
                            );
                            assert!(
                                last_text.contains("Current expression: delighted (held "),
                                "second tick must carry rolling inertia state: {last_text}"
                            );
                            "{\"expression\":null,\"hold\":true}"
                        };
                        let chunk1 = format!(
                            "data: {}\n\n",
                            json!({ "choices": [{ "delta": { "content": reply }, "finish_reason": Value::Null }] })
                        );
                        let chunk2 = format!(
                            "data: {}\n\ndata: [DONE]\n\n",
                            json!({ "choices": [{ "delta": {}, "finish_reason": "stop" }] })
                        );
                        let sse = format!("{chunk1}{chunk2}");
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            sse.len(),
                            sse
                        );
                        let _ = sock.write_all(http.as_bytes()).await;
                    } else if body_str.contains("TRIGGER_ERR") {
                        let err_body = "{\"error\":\"bad request\"}";
                        let http = format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            err_body.len(),
                            err_body
                        );
                        let _ = sock.write_all(http.as_bytes()).await;
                    } else {
                        // Normal live turns must NEVER contain temporary [expression-tick] messages.
                        assert!(
                            !body_str.contains("[expression-tick]"),
                            "live turn leaked temporary [expression-tick] prompt"
                        );
                        let reply = if body_str.contains("RETURN_JSON") {
                            "{\"status\":\"ok\",\"count\":3}"
                        } else if body_str.contains("FOLLOW_UP_HOLD") {
                            "Got it, checking the next file quietly now."
                        } else {
                            "Wonderful news — everything passed cleanly on the first run!"
                        };
                        let chunk1 = format!(
                            "data: {}\n\n",
                            json!({ "choices": [{ "delta": { "content": reply }, "finish_reason": Value::Null }] })
                        );
                        let chunk2 = format!(
                            "data: {}\n\ndata: [DONE]\n\n",
                            json!({ "choices": [{ "delta": {}, "finish_reason": "stop" }] })
                        );
                        let sse = format!("{chunk1}{chunk2}");
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            sse.len(),
                            sse
                        );
                        let _ = sock.write_all(http.as_bytes()).await;
                    }
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("alex-expr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rpc = CodexRpcServer::new(CodexRpcConfig {
            cwd: dir.clone(),
            data_dir: dir.join("data"),
            base_url: format!("http://{llm_addr}/v1"),
            model: "alex".into(),
            thinking: ThinkingLevel::Off,
            api_key_env: None,
            max_tokens: None,
            context_window: None,
            max_turns: 2,
            enable_tools: false,
            allow_unauthenticated: true,
        });
        let mut rx = rpc.subscribe();

        // 1) Opt-out by default: thread without `expressions: true` emits ZERO expression notifications.
        let thr_off = rpc
            .handle_message(json!({ "id": 1, "method": "thread/start", "params": {} }))
            .await
            .unwrap();
        let tid_off = thr_off["result"]["thread"]["id"].as_str().unwrap().to_string();
        let _ = rpc
            .handle_message(json!({
                "id": 2,
                "method": "turn/start",
                "params": { "threadId": tid_off, "input": [{ "type": "text", "text": "Hello" }] }
            }))
            .await
            .unwrap();
        let mut saw_off_done = false;
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && !saw_off_done {
            if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await {
                assert_ne!(
                    ev["method"], "thread/expression/updated",
                    "default thread without expressions:true must never emit expression notifications"
                );
                if ev["method"] == "turn/completed" && ev["params"]["threadId"] == tid_off {
                    saw_off_done = true;
                }
            }
        }
        assert!(saw_off_done);
        assert_eq!(classifier_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 2) Opt-in thread (`expressions: true`):
        //    a) Warm reply -> lifecycle `focused`, then Shared-KV fork `[expression-tick]` -> `delighted`.
        let thr_on = rpc
            .handle_message(json!({
                "id": 3,
                "method": "thread/start",
                "params": { "expressions": true }
            }))
            .await
            .unwrap();
        let tid_on = thr_on["result"]["thread"]["id"].as_str().unwrap().to_string();
        let _ = rpc
            .handle_message(json!({
                "id": 4,
                "method": "turn/start",
                "params": { "threadId": tid_on, "input": [{ "type": "text", "text": "Did everything pass?" }] }
            }))
            .await
            .unwrap();

        let mut events_a = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && events_a.len() < 2 {
            if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
                && ev["method"] == "thread/expression/updated"
                && ev["params"]["threadId"] == tid_on
            {
                events_a.push(ev["params"].clone());
            }
        }
        assert_eq!(events_a.len(), 2, "expected lifecycle focused + reply delighted: {events_a:?}");
        assert_eq!(events_a[0]["expression"], "focused");
        assert_eq!(events_a[0]["source"], "lifecycle");
        assert_eq!(events_a[1]["expression"], "delighted");
        assert_eq!(events_a[1]["source"], "reply");
        assert_eq!(classifier_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        //    b) Follow-up turn -> Shared-KV fork sees full history + `delighted (held ...s)` and
        //       returns `hold: true` -> restores `delighted` (`reason: "hold"`) with zero clown flip!
        let _ = rpc
            .handle_message(json!({
                "id": 5,
                "method": "turn/start",
                "params": { "threadId": tid_on, "input": [{ "type": "text", "text": "FOLLOW_UP_HOLD" }] }
            }))
            .await
            .unwrap();
        let mut events_hold = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && events_hold.len() < 2 {
            if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
                && ev["method"] == "thread/expression/updated"
                && ev["params"]["threadId"] == tid_on
            {
                events_hold.push(ev["params"].clone());
            }
        }
        assert_eq!(events_hold.len(), 2, "expected focused + held delighted: {events_hold:?}");
        assert_eq!(events_hold[0]["expression"], "focused");
        assert_eq!(events_hold[1]["expression"], "delighted");
        assert_eq!(events_hold[1]["source"], "reply");
        assert_eq!(events_hold[1]["reason"], "hold");
        assert_eq!(classifier_hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        //    c) Dry JSON reply -> lifecycle `focused`, then conscious `null` (0 extra classifier calls!).
        let _ = rpc
            .handle_message(json!({
                "id": 6,
                "method": "turn/start",
                "params": { "threadId": tid_on, "input": [{ "type": "text", "text": "RETURN_JSON" }] }
            }))
            .await
            .unwrap();
        let mut events_b = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && events_b.len() < 2 {
            if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
                && ev["method"] == "thread/expression/updated"
                && ev["params"]["threadId"] == tid_on
            {
                events_b.push(ev["params"].clone());
            }
        }
        assert_eq!(events_b.len(), 2, "expected focused + null reply: {events_b:?}");
        assert_eq!(events_b[0]["expression"], "focused");
        assert_eq!(events_b[1]["expression"], Value::Null);
        assert_eq!(events_b[1]["source"], "reply");
        assert_eq!(
            classifier_hits.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "dry JSON reply must return null via 0-token prefilter without calling classifier"
        );

        //    d) Failed turn -> lifecycle `focused`, then lifecycle `sad`.
        let _ = rpc
            .handle_message(json!({
                "id": 7,
                "method": "turn/start",
                "params": { "threadId": tid_on, "input": [{ "type": "text", "text": "TRIGGER_ERR" }] }
            }))
            .await
            .unwrap();
        let mut events_c = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && events_c.len() < 2 {
            if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
                && ev["method"] == "thread/expression/updated"
                && ev["params"]["threadId"] == tid_on
            {
                events_c.push(ev["params"].clone());
            }
        }
        assert_eq!(events_c.len(), 2, "expected focused + sad: {events_c:?}");
        assert_eq!(events_c[0]["expression"], "focused");
        assert_eq!(events_c[1]["expression"], "sad");
        assert_eq!(events_c[1]["source"], "lifecycle");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn next_known_input_tokens_excludes_ghost_reasoning_and_strict_json_rejects_malformed() {
        let u = TokenUsage {
            prompt_tokens: 50_000,
            completion_tokens: 42_000,
            cached_tokens: 45_000,
            reasoning_tokens: 40_000,
            cached_tokens_reported: true,
            cached_reported_prompt_tokens: None,
        };
        assert_eq!(next_known_input_tokens(&u), 52_000);
        // Must not trigger premature 78% compaction on a 100K window (92K would have!).
        let dec = decide_radix_compaction(&RadixCompactionInput {
            est_tokens: next_known_input_tokens(&u),
            context_window: 100_000,
            message_count: 10,
            last_kv_hit_pct: Some(90.0),
            last_kv_pressure: None,
        });
        assert!(!dec.should_compact, "ghost reasoning tokens must not trigger premature compaction");

        assert_eq!(parse_tool_arguments_strict("").unwrap(), json!({}));
        assert_eq!(parse_tool_arguments_strict("   ").unwrap(), json!({}));
        assert_eq!(
            parse_tool_arguments_strict(r#"{"path":"a.rs"}"#).unwrap(),
            json!({"path": "a.rs"})
        );
        assert!(parse_tool_arguments_strict(r#"{"path":"a.rs","content":"cut"#).is_err());
    }

    #[tokio::test]
    async fn codex_rpc_refuses_cut_turn_mutating_tool_and_malformed_json_arguments() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "alex-codex-rpc-w1-guard-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let turn_num = Arc::new(AtomicU64::new(0));
        let tn_srv = Arc::clone(&turn_num);

        tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let tn = tn_srv.fetch_add(1, Ordering::SeqCst);
                let mut req_buf = vec![0u8; 65_536];
                let n = s.read(&mut req_buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&req_buf[..n]).to_string();

                let sse = if tn == 0 {
                    // Turn 1: finish_reason="length" with a mutating `write` tool call AND a
                    // malformed-JSON `read` tool call -> BOTH must be refused without executing!
                    concat!(
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[",
                        "{\"index\":0,\"id\":\"call_cut_write\",\"type\":\"function\",\"function\":{\"name\":\"write\",\"arguments\":\"{\\\"path\\\":\\\"forbidden.txt\\\",\\\"content\\\":\\\"truncated\\\"}\"}},",
                        "{\"index\":1,\"id\":\"call_bad_json\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"unterminated\"}}",
                        "]},\"finish_reason\":\"length\"}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":30500,\"completion_tokens_details\":{\"reasoning_tokens\":30000}}}\n\n",
                        "data: [DONE]\n\n"
                    )
                    .to_string()
                } else {
                    // Verify both error tool results reached the model on Turn 2!
                    assert!(
                        req_text.contains("refused `write` from truncated turn"),
                        "expected cut-turn refusal in turn 2 request: {req_text}"
                    );
                    assert!(
                        req_text.contains("invalid JSON arguments for tool `read`"),
                        "expected malformed-JSON error in turn 2 request: {req_text}"
                    );
                    "data: {\"choices\":[{\"delta\":{\"content\":\"recovered safely\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":10}}\n\ndata: [DONE]\n\n"
                        .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                if tn >= 1 {
                    break;
                }
            }
        });

        let cfg = CodexRpcConfig {
            cwd: ws.clone(),
            data_dir: dir.join("data"),
            base_url: format!("http://{addr}/v1"),
            model: "alex".into(),
            thinking: ThinkingLevel::High,
            api_key_env: None,
            max_tokens: None,
            context_window: Some(128_000),
            max_turns: 4,
            enable_tools: true,
            allow_unauthenticated: true,
        };
        let rpc = CodexRpcServer::new(cfg);
        let mut rx = rpc.subscribe();

        let t_resp = rpc
            .handle_message(json!({ "id": 1, "method": "thread/start", "params": { "cwd": ws.display().to_string() } }))
            .await
            .unwrap();
        let tid = t_resp["result"]["thread"]["id"].as_str().unwrap().to_string();

        let _ = rpc
            .handle_message(json!({
                "id": 2,
                "method": "turn/start",
                "params": { "threadId": tid, "input": [{ "type": "text", "text": "test guards" }] }
            }))
            .await
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut completed = false;
        while Instant::now() < deadline {
            if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
                && ev["method"] == "turn/completed"
            {
                assert_eq!(ev["params"]["turn"]["status"], "completed");
                completed = true;
                break;
            }
        }
        assert!(completed, "expected turn/completed after safe recovery");
        assert!(
            !ws.join("forbidden.txt").exists(),
            "mutating `write` from finish_reason=length turn MUST NOT touch disk"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
