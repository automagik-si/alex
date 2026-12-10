//! Sandboxed QuickJS-NG (`rquickjs 0.15`) runtime and hot-swappable `ToolRegistry` for `tools/*.js`.
//!
//! - Fresh isolated `AsyncRuntime` per invocation (`32 MiB` heap cap, `1 MiB` stack cap, hard wall timeout).
//! - Zero `fs`, `process`, `env`, `fetch`, `require`, `eval`, or ambient network globals.
//! - Capability-scoped `ctx`:
//!   * `ctx.http({ method, url, headers?, body?, timeoutMs? })` -> async PQ TLS 1.3 / Fixture transport
//!   * `ctx.secret(name)` -> opaque placeholder handle (`{{secret:NAME}}`, validated against `meta.secrets`, ZERO raw secret bytes in JS!)
//!   * `ctx.fail(code, message)` -> structured typed failure (`ToolExecutionOutcome::Failed`)
//!   * `ctx.sessionPhone` / `ctx.session` -> deeply frozen, host-injected authenticated session identity (NEVER overridable by model `args`)
//! - Between-turn hot reload (`ToolRegistry::reload`) returning newly added or modified tools for
//!   append-only tail `<tool_disclosure>` without mutating Block 0.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use rquickjs::function::{Async, Func};
use rquickjs::promise::Promise;
use rquickjs::{AsyncContext, AsyncRuntime, CatchResultExt, Function};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::contract::{
    AlexLockfile, HostSessionContext, ParsedToolFile, ToolAttestationRecord, ToolMeta,
    parse_tool_source, render_tail_tool_disclosure,
};
use crate::transport::{HttpRequestSpec, HttpTransport};

pub const JS_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const JS_STACK_LIMIT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_TOOL_TIMEOUT_MS: u64 = 15_000;

/// Structured outcome returned by executing a single-file `tools/<name>.js`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ToolExecutionOutcome {
    Ok {
        output: Value,
    },
    Failed {
        code: String,
        message: String,
    },
}

const TOOL_PRELUDE_JS: &str = r#"
function __deepFreeze(obj) {
  if (obj && typeof obj === 'object' && !Object.isFrozen(obj)) {
    Object.freeze(obj);
    for (const k of Object.keys(obj)) {
      __deepFreeze(obj[k]);
    }
  }
  return obj;
}

class __AlexToolFail extends Error {
  constructor(code, message) {
    super(String(message ?? ''));
    this.name = '__AlexToolFail';
    this.code = String(code ?? 'TOOL_FAILED');
    this.toolMessage = String(message ?? '');
  }
}

function __cleanSessionString(val) {
  if (typeof val !== 'string') return undefined;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function __makeCtx(allowedSecrets, rawHostCtx) {
  const secretSet = new Set(Array.isArray(allowedSecrets) ? allowedSecrets : []);
  const hostObj = rawHostCtx && typeof rawHostCtx === 'object' && !Array.isArray(rawHostCtx) ? rawHostCtx : {};
  const sessionId = __cleanSessionString(hostObj.sessionId);
  const principal = __cleanSessionString(hostObj.principal);
  const channel = __cleanSessionString(hostObj.channel);
  const sessionPhone = __cleanSessionString(hostObj.sessionPhone);
  const session = Object.freeze({
    id: sessionId,
    principal,
    channel,
    phone: sessionPhone,
  });
  return Object.freeze({
    sessionPhone,
    session,
    secret(name) {
      const key = String(name ?? '').trim();
      if (!secretSet.has(key)) {
        throw new __AlexToolFail('UNDECLARED_SECRET', `secret "${key}" is not declared in meta.secrets`);
      }
      // Opaque host-side placeholder only — raw secret bytes NEVER enter QuickJS memory.
      return `{{secret:${key}}}`;
    },
    fail(code, message) {
      throw new __AlexToolFail(code, message);
    },
    async http(req) {
      if (!req || typeof req !== 'object') {
        throw new __AlexToolFail('INVALID_HTTP_REQUEST', 'ctx.http expects an options object');
      }
      const headers = {};
      if (req.headers && typeof req.headers === 'object') {
        for (const [k, v] of Object.entries(req.headers)) {
          if (v !== undefined && v !== null) {
            headers[String(k)] = String(v);
          }
        }
      }
      const payload = JSON.stringify({
        method: req.method ? String(req.method) : 'GET',
        url: req.url ? String(req.url) : '',
        headers,
        body: req.body === undefined ? null : req.body,
        timeoutMs: typeof req.timeoutMs === 'number' ? req.timeoutMs : null,
      });
      const raw = await __host_http_json(payload);
      const env = JSON.parse(raw);
      if (!env.ok) {
        throw new __AlexToolFail(env.code || 'HTTP_TRANSPORT_ERROR', env.message || 'HTTP request failed');
      }
      return Object.freeze(env.response);
    },
  });
}
"#;

/// Execute a parsed `tools/*.js` module inside a fresh isolated QuickJS-NG sandbox with an empty
/// host session context.
pub async fn execute_tool_js(
    tool: &ParsedToolFile,
    args: Value,
    transport: Arc<dyn HttpTransport>,
    timeout: Duration,
) -> Result<ToolExecutionOutcome> {
    execute_tool_js_with_context(
        tool,
        args,
        &HostSessionContext::default(),
        transport,
        timeout,
    )
    .await
}

/// Execute a parsed `tools/*.js` module inside a fresh isolated QuickJS-NG sandbox with a trusted,
/// host-injected [`HostSessionContext`] supplied outside LLM tool arguments.
pub async fn execute_tool_js_with_context(
    tool: &ParsedToolFile,
    args: Value,
    host_ctx: &HostSessionContext,
    transport: Arc<dyn HttpTransport>,
    timeout: Duration,
) -> Result<ToolExecutionOutcome> {
    let args_json = serde_json::to_string(&args).context("serializing tool args")?;
    let secrets_json =
        serde_json::to_string(&tool.meta.secrets).context("serializing declared secrets")?;
    let host_ctx_json = serde_json::to_string(&host_ctx.normalized())
        .context("serializing host session context")?;
    let runnable = tool.runnable_body.clone();
    let meta_cloned = tool.meta.clone();

    let deadline = Instant::now() + timeout;
    let exec_fut = async move {
        let rt = AsyncRuntime::new().context("initializing QuickJS-NG AsyncRuntime")?;
        rt.set_memory_limit(JS_MEMORY_LIMIT_BYTES).await;
        rt.set_max_stack_size(JS_STACK_LIMIT_BYTES).await;
        // Enforce deadline INSIDE QuickJS so synchronous `while (true) {}` loops abort promptly!
        rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)))
            .await;
        let ctx = AsyncContext::full(&rt)
            .await
            .context("initializing QuickJS-NG AsyncContext")?;

        let raw_envelope: String = ctx
            .async_with(async |ctx| {
                let globals = ctx.globals();
                let transport_cb = Arc::clone(&transport);
                let meta_cb = meta_cloned.clone();

                globals
                    .set(
                        "__host_http_json",
                        Func::from(Async(move |payload_json: String| {
                            let tr = Arc::clone(&transport_cb);
                            let meta = meta_cb.clone();
                            async move {
                                let spec: HttpRequestSpec = match serde_json::from_str(&payload_json)
                                {
                                    Ok(s) => s,
                                    Err(e) => {
                                        return serde_json::to_string(&json!({
                                            "ok": false,
                                            "code": "INVALID_HTTP_REQUEST",
                                            "message": format!("malformed ctx.http request: {e}"),
                                        }))
                                        .unwrap_or_default();
                                    }
                                };
                                match tr.execute(&spec, &meta).await {
                                    Ok(resp) => serde_json::to_string(&json!({
                                        "ok": true,
                                        "response": resp,
                                    }))
                                    .unwrap_or_default(),
                                    Err(err) => {
                                        let msg = format!("{err:#}");
                                        let code = if msg.contains("SHADOW_NETWORK_WRITE_BLOCKED") {
                                            "SHADOW_NETWORK_WRITE_BLOCKED"
                                        } else if msg.contains("capability violation") {
                                            "CAPABILITY_VIOLATION"
                                        } else if msg.contains("egress denied") {
                                            "EGRESS_DENIED"
                                        } else {
                                            "HTTP_TRANSPORT_ERROR"
                                        };
                                        serde_json::to_string(&json!({
                                            "ok": false,
                                            "code": code,
                                            "message": msg,
                                        }))
                                        .unwrap_or_default()
                                    }
                                }
                            }
                        })),
                    )
                    .catch(&ctx)
                    .map_err(|e| anyhow!("binding __host_http_json: {e}"))?;

                ctx.eval::<(), _>(TOOL_PRELUDE_JS)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("evaluating tool prelude: {e}"))?;

                // Remove ambient JS `eval` from globalThis (native Rust `ctx.eval` uses QuickJS C API).
                ctx.eval::<(), _>("try { delete globalThis.eval; } catch {}")
                    .catch(&ctx)
                    .map_err(|e| anyhow!("hardening QuickJS globals: {e}"))?;

                // Shadow `Function`, `globalThis`, `process`, `require`, `fetch` inside tool scope.
                let module_factory = format!(
                    "(function(Function, globalThis, process, require, fetch) {{\n'use strict';\n{runnable}\nreturn __tool_default;\n}})"
                );
                let factory_fn: Function = ctx
                    .eval(module_factory)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("compiling tool JS: {e}"))?;

                globals
                    .set("__tool_factory", factory_fn)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __tool_factory: {e}"))?;
                globals
                    .set("__tool_args_json", args_json)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __tool_args_json: {e}"))?;
                globals
                    .set("__tool_secrets_json", secrets_json)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __tool_secrets_json: {e}"))?;
                globals
                    .set("__tool_host_ctx_json", host_ctx_json)
                    .catch(&ctx)
                    .map_err(|e| anyhow!("storing __tool_host_ctx_json: {e}"))?;

                let promise: Promise = ctx
                    .eval(
                        r#"
                        (async () => {
                          try {
                            const runFn = __tool_factory(undefined, undefined, undefined, undefined, undefined);
                            if (typeof runFn !== 'function') {
                              return JSON.stringify({
                                status: 'failed',
                                code: 'INVALID_TOOL_EXPORT',
                                message: 'default export must be an async function run(args, ctx)'
                              });
                            }
                            const args = __deepFreeze(JSON.parse(__tool_args_json));
                            const ctxObj = __makeCtx(
                              JSON.parse(__tool_secrets_json),
                              JSON.parse(__tool_host_ctx_json)
                            );
                            try {
                              delete globalThis.__tool_factory;
                              delete globalThis.__tool_args_json;
                              delete globalThis.__tool_secrets_json;
                              delete globalThis.__tool_host_ctx_json;
                            } catch {}
                            const out = await runFn(args, ctxObj);
                            return JSON.stringify({
                              status: 'ok',
                              output: out === undefined ? null : out
                            });
                          } catch (err) {
                            if (err && err.name === '__AlexToolFail') {
                              return JSON.stringify({
                                status: 'failed',
                                code: err.code || 'TOOL_FAILED',
                                message: err.toolMessage || err.message || ''
                              });
                            }
                            return JSON.stringify({
                              status: 'failed',
                              code: 'UNHANDLED_JS_EXCEPTION',
                              message: String(err && err.message ? err.message : err)
                            });
                          }
                        })()
                        "#,
                    )
                    .catch(&ctx)
                    .map_err(|e| anyhow!("starting tool execution: {e}"))?;

                let json_str: String = promise
                    .into_future()
                    .await
                    .catch(&ctx)
                    .map_err(|e| anyhow!("tool JS promise failed: {e}"))?;
                Ok::<String, anyhow::Error>(json_str)
            })
            .await??;

        let outcome: ToolExecutionOutcome = serde_json::from_str(&raw_envelope)
            .with_context(|| format!("parsing tool execution envelope: {raw_envelope}"))?;
        Ok(outcome)
    };

    tokio::time::timeout(timeout, exec_fut)
        .await
        .with_context(|| {
            format!(
                "tool `{}` exceeded wall-clock timeout ({}ms)",
                tool.meta.name,
                timeout.as_millis()
            )
        })?
}

/// Summary of one between-turn hot-reload event (drives append-only tail `<tool_disclosure>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReloadReport {
    pub generation: u64,
    pub total_tools: usize,
    pub added_or_updated: Vec<String>,
    pub removed: Vec<String>,
    pub tail_disclosure: String,
}

/// Hot-swappable registry of `tools/*.js` inside a specialist directory.
/// Enforces `.alex/alex.lock` SHA-256 verification and Arca `tool_attest` v1 capability gates.
pub struct ToolRegistry {
    root_dir: PathBuf,
    locked_only: bool,
    generation: u64,
    tools: BTreeMap<String, ParsedToolFile>,
}

impl ToolRegistry {
    pub fn load(root_dir: &Path, locked_only: bool) -> Result<Self> {
        let mut reg = Self {
            root_dir: root_dir.to_path_buf(),
            locked_only,
            generation: 0,
            tools: BTreeMap::new(),
        };
        let _ = reg.reload()?;
        Ok(reg)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn get(&self, name: &str) -> Option<&ParsedToolFile> {
        self.tools.get(name)
    }

    pub fn list(&self) -> Vec<&ParsedToolFile> {
        self.tools.values().collect()
    }

    /// Hot-swap the loaded tool catalog between turns, returning newly added or modified tools
    /// formatted as an append-only tail `<tool_disclosure>` block (preserving Block 0 KV cache).
    pub fn reload(&mut self) -> Result<ReloadReport> {
        let tools_dir = self.root_dir.join("tools");
        let lock_path = self.root_dir.join(".alex").join("alex.lock");
        let attest_dir = self.root_dir.join(".alex").join("attestations");

        let lockfile = if lock_path.is_file() {
            Some(AlexLockfile::load(&lock_path)?)
        } else if self.locked_only {
            bail!(
                "locked mode requires {} (run `alex-plugin-creator load` first)",
                lock_path.display()
            );
        } else {
            None
        };

        let mut next_tools = BTreeMap::new();
        match fs::metadata(&tools_dir) {
            Ok(md) if md.is_dir() => {
                let mut entries: Vec<PathBuf> = Vec::new();
                for entry_res in fs::read_dir(&tools_dir)
                    .with_context(|| format!("reading {}", tools_dir.display()))?
                {
                    let entry = entry_res
                        .with_context(|| format!("iterating {}", tools_dir.display()))?;
                    let path = entry.path();
                    let ft = entry
                        .file_type()
                        .with_context(|| format!("stat {}", path.display()))?;
                    if ft.is_file()
                        && path
                            .extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("js"))
                    {
                        entries.push(path);
                    }
                }
                entries.sort();

                for path in entries {
                let file_name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| anyhow!("invalid UTF-8 filename in {}", path.display()))?;
                let rel_path = format!("tools/{file_name}");
                let source = fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let parsed = parse_tool_source(&rel_path, &source)?;
                let expected_file = format!("{}.js", parsed.meta.name);
                if file_name != expected_file {
                    bail!(
                        "tool filename `{rel_path}` does not match `meta.name` `{}` (expected `tools/{expected_file}`)",
                        parsed.meta.name
                    );
                }

                // Lockfile SHA-256 verification (fail-closed whenever locked or entry exists in alex.lock).
                if let Some(lock) = &lockfile {
                    if let Some(locked_entry) = lock.tools.get(&parsed.meta.name) {
                        if locked_entry.sha256 != parsed.sha256_prefixed {
                            bail!(
                                "digest mismatch for `{}`: alex.lock pins `{}`, disk has `{}` (fail-closed)",
                                parsed.meta.name,
                                locked_entry.sha256,
                                parsed.sha256_prefixed
                            );
                        }
                    } else if self.locked_only {
                        bail!(
                            "tool `{}` is not pinned in {} (fail-closed under --locked)",
                            parsed.meta.name,
                            lock_path.display()
                        );
                    }
                }

                // Capability-based Arca Passkey gate for `httpWrite` or `allowPiiUnscrub`.
                if parsed.meta.requires_passkey_attestation() {
                    let att_path = attest_dir.join(format!("{}.tool_attest.json", parsed.meta.name));
                    if !att_path.is_file() {
                        bail!(
                            "tool `{}` sets httpWrite={} allowPiiUnscrub={} and requires Arca Passkey attestation at {} (fail-closed)",
                            parsed.meta.name,
                            parsed.meta.http_write,
                            parsed.meta.allow_pii_unscrub,
                            att_path.display()
                        );
                    }
                    let raw_att = fs::read_to_string(&att_path)
                        .with_context(|| format!("reading {}", att_path.display()))?;
                    let rec: ToolAttestationRecord = serde_json::from_str(&raw_att)
                        .with_context(|| format!("parsing {}", att_path.display()))?;
                    rec.verify_matches(&parsed.sha256_raw, &parsed.meta)?;
                    if let Some(lock) = &lockfile
                        && let Some(locked_entry) = lock.tools.get(&parsed.meta.name)
                        && locked_entry.attestation_digest.as_deref() != Some(rec.args_digest.as_str())
                    {
                        bail!(
                            "tool `{}` attestation_digest in alex.lock does not match {}",
                            parsed.meta.name,
                            att_path.display()
                        );
                    }
                }

                next_tools.insert(parsed.meta.name.clone(), parsed);
            }
            }
            Ok(_) => bail!("{} exists but is not a directory", tools_dir.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("accessing {}", tools_dir.display())),
        }

        let mut added_or_updated = Vec::new();
        for (name, parsed) in &next_tools {
            match self.tools.get(name) {
                Some(prev) if prev.sha256_raw == parsed.sha256_raw => {}
                _ => added_or_updated.push(name.clone()),
            }
        }
        let mut removed = Vec::new();
        for name in self.tools.keys() {
            if !next_tools.contains_key(name) {
                removed.push(name.clone());
            }
        }

        self.tools = next_tools;
        if !added_or_updated.is_empty() || !removed.is_empty() || self.generation == 0 {
            self.generation += 1;
        }

        let disclosed_metas: Vec<&ToolMeta> = added_or_updated
            .iter()
            .filter_map(|n| self.tools.get(n).map(|t| &t.meta))
            .collect();
        let tail_disclosure = render_tail_tool_disclosure(self.generation, &disclosed_metas);

        Ok(ReloadReport {
            generation: self.generation,
            total_tools: self.tools.len(),
            added_or_updated,
            removed,
            tail_disclosure,
        })
    }
}
