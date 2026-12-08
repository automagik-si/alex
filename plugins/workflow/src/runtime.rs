//! Embedded QuickJS-NG (`rquickjs`) sandboxed runtime for Alex dynamic workflows (RFC 0002).
//!
//! Executes the 6-primitive semi-deterministic JS dialect with ZERO ambient filesystem,
//! shell, network, or process access:
//!   - `args`: deeply frozen structured input object
//!   - `agent(prompt, opts?)`: async RPC to Alex Core task worker (+ JSON schema validation)
//!   - `parallel(fns, opts?)`: concurrent Promise fan-out (optional `{ waitAny: true }` race)
//!   - `pipeline(fns)`: deterministic sequential composition
//!   - `phase(name)` & `log(msg)`: structured progress hooks

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow};
use rquickjs::function::{Async, Func};
use rquickjs::promise::Promise;
use rquickjs::{AsyncContext, AsyncRuntime, CatchResultExt, Function};
use serde_json::Value;

use crate::catalog::strip_export_meta;
use crate::protocol::{AgentCallRequest, parse_agent_json_output, validate_json_schema};

pub type AgentCallback = Arc<
    dyn Fn(AgentCallRequest) -> Pin<Box<dyn Future<Output = Result<Option<Value>>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub struct WorkflowHost {
    pub on_phase: Arc<dyn Fn(String) + Send + Sync>,
    pub on_log: Arc<dyn Fn(String) + Send + Sync>,
    pub on_agent: AgentCallback,
}

const PRELUDE_JS: &str = r#"
function __deepFreeze(obj) {
  if (obj && typeof obj === 'object' && !Object.isFrozen(obj)) {
    Object.freeze(obj);
    for (const k of Object.keys(obj)) {
      __deepFreeze(obj[k]);
    }
  }
  return obj;
}

async function __alex_agent(prompt, opts) {
  const payload = JSON.stringify({
    prompt: String(prompt ?? ''),
    opts: opts && typeof opts === 'object' ? opts : {},
  });
  const raw = await __host_agent_json(payload);
  if (raw === null || raw === undefined || raw === '') return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function __alex_parallel(items, opts) {
  if (!Array.isArray(items)) return [];
  const runOne = async (fn) => {
    try {
      return typeof fn === 'function' ? await fn() : await fn;
    } catch {
      return null;
    }
  };
  if (opts && typeof opts === 'object' && opts.waitAny) {
    if (items.length === 0) return null;
    return await Promise.race(items.map((fn, index) => runOne(fn).then((value) => ({ index, value }))));
  }
  const maxConc = opts && typeof opts === 'object' && Number.isInteger(opts.maxConcurrency) && opts.maxConcurrency > 0
    ? opts.maxConcurrency
    : items.length || 1;
  if (maxConc >= items.length) {
    return await Promise.all(items.map(runOne));
  }
  const results = new Array(items.length);
  let cursor = 0;
  const worker = async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await runOne(items[idx]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(maxConc, items.length) }, worker));
  return results;
}

async function __alex_pipeline(steps, initial) {
  let acc = initial;
  if (!Array.isArray(steps)) return acc;
  for (const step of steps) {
    if (typeof step === 'function') {
      acc = await step(acc);
    }
  }
  return acc;
}
"#;

/// Execute a workflow JS source string inside an isolated QuickJS-NG runtime and return its JSON output.
pub async fn execute_workflow_js(
    source: &str,
    args: Value,
    host: WorkflowHost,
) -> Result<Value> {
    let body = strip_export_meta(source);
    let args_json = serde_json::to_string(&args).context("serializing workflow args")?;
    let next_call_id = Arc::new(AtomicU64::new(1));

    let rt = AsyncRuntime::new().context("initializing QuickJS-NG AsyncRuntime")?;
    // Bound JS heap memory (64 MiB) and stack (2 MiB) so runaway workflow scripts cannot OOM the host.
    rt.set_memory_limit(64 * 1024 * 1024).await;
    rt.set_max_stack_size(2 * 1024 * 1024).await;
    let ctx = AsyncContext::full(&rt)
        .await
        .context("initializing QuickJS-NG AsyncContext")?;

    let result_json: String = ctx
        .async_with(async |ctx| {
        let globals = ctx.globals();

        let phase_cb = host.on_phase.clone();
        globals
            .set(
                "__host_phase",
                Func::from(move |title: String| {
                    (phase_cb)(title);
                }),
            )
            .catch(&ctx)
            .map_err(|e| anyhow!("binding __host_phase: {e}"))?;

        let log_cb = host.on_log.clone();
        globals
            .set(
                "__host_log",
                Func::from(move |msg: String| {
                    (log_cb)(msg);
                }),
            )
            .catch(&ctx)
            .map_err(|e| anyhow!("binding __host_log: {e}"))?;

        let agent_cb = host.on_agent.clone();
        let id_gen = next_call_id.clone();
        globals
            .set(
                "__host_agent_json",
                Func::from(Async(move |payload_json: String| {
                    let cb = agent_cb.clone();
                    let seq = id_gen.fetch_add(1, Ordering::Relaxed);
                    async move {
                        let parsed: Value = match serde_json::from_str(&payload_json) {
                            Ok(v) => v,
                            Err(_) => return String::new(),
                        };
                        let prompt = parsed
                            .get("prompt")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        let opts = parsed.get("opts").and_then(Value::as_object);
                        let get_str = |k: &str| -> Option<String> {
                            opts.and_then(|m| m.get(k))
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        };
                        let schema = opts.and_then(|m| m.get("schema")).cloned();
                        let req = AgentCallRequest {
                            id: seq,
                            prompt,
                            label: get_str("label"),
                            phase: get_str("phase"),
                            schema: schema.clone(),
                            model: get_str("model"),
                            effort: get_str("effort").or_else(|| get_str("thinking")),
                            task_type: get_str("taskType").or_else(|| get_str("task_type")),
                            read_only: opts
                                .and_then(|m| m.get("readOnly").or_else(|| m.get("read_only")))
                                .and_then(Value::as_bool),
                            max_turns: opts
                                .and_then(|m| m.get("maxTurns").or_else(|| m.get("max_turns")))
                                .and_then(Value::as_u64),
                        };
                        match (cb)(req).await {
                            Ok(Some(val)) => {
                                // Accept either structured JSON or a string containing JSON when schema is set.
                                let resolved = if schema.is_some() {
                                    if let Some(s) = val.as_str() {
                                        parse_agent_json_output(s).unwrap_or(val)
                                    } else {
                                        val
                                    }
                                } else {
                                    val
                                };
                                if let Some(sc) = &schema
                                    && validate_json_schema(sc, &resolved).is_err()
                                {
                                    // Per 6-primitive contract (`schema` is a request; invalid response degrades cleanly to null).
                                    return String::new();
                                }
                                serde_json::to_string(&resolved).unwrap_or_default()
                            }
                            _ => String::new(),
                        }
                    }
                })),
            )
            .catch(&ctx)
            .map_err(|e| anyhow!("binding __host_agent_json: {e}"))?;

        ctx.eval::<(), _>(PRELUDE_JS)
            .catch(&ctx)
            .map_err(|e| anyhow!("evaluating workflow prelude: {e}"))?;

        let wrapper = format!(
            "(async function(args, agent, parallel, pipeline, phase, log) {{\n{body}\n}})"
        );
        let runner: Function = ctx
            .eval(wrapper)
            .catch(&ctx)
            .map_err(|e| anyhow!("compiling workflow JS: {e}"))?;

        globals
            .set("__workflow_runner", runner)
            .catch(&ctx)
            .map_err(|e| anyhow!("storing __workflow_runner: {e}"))?;
        globals
            .set("__workflow_args_json", args_json)
            .catch(&ctx)
            .map_err(|e| anyhow!("storing __workflow_args_json: {e}"))?;

        let promise: Promise = ctx
            .eval(
                r#"
                (async () => {
                  const __args = __deepFreeze(JSON.parse(__workflow_args_json));
                  const __out = await __workflow_runner(
                    __args,
                    __alex_agent,
                    __alex_parallel,
                    __alex_pipeline,
                    (t) => __host_phase(String(t ?? '')),
                    (m) => __host_log(String(m ?? ''))
                  );
                  return JSON.stringify(__out === undefined ? null : __out);
                })()
                "#,
            )
            .catch(&ctx)
            .map_err(|e| anyhow!("starting workflow execution: {e}"))?;

        let json_str: String = promise
            .into_future()
            .await
            .catch(&ctx)
            .map_err(|e| anyhow!("workflow execution failed: {e}"))?;
        Ok::<String, anyhow::Error>(json_str)
    })
    .await??;

    let val: Value = serde_json::from_str(&result_json)
        .with_context(|| format!("parsing workflow JSON return: {result_json}"))?;
    Ok(val)
}
