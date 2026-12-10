//! Pluggable human persona actors (scripted deterministic + rotating OpenAI-compat LLM)
//! and external 5-method `WorldProvider` subprocess proxy for drop-in neural World Models.

use std::collections::BTreeMap;
use std::fs;
use std::process::Stdio;
use std::time::Duration;

use alex_protocol::simworld::{
    AgentToolCall, RolloutOutcome, TrajectoryTurn, WorldObservation, WorldRpcRequest,
    WorldRpcResponse,
};
use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;
use rustls_platform_verifier::BuilderVerifierExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::config::{ActorConfig, ExternalRpcConfig, PersonaSpec};
use crate::oracles::state_matches_all;
use crate::util::SplitMix64;

/// Outcome produced by a persona actor after observing the agent's latest reply and tool calls.
#[derive(Debug, Clone)]
pub struct ActorTurnOutput {
    pub next_obs: Option<WorldObservation>,
    pub done: bool,
    pub outcome: Option<RolloutOutcome>,
    pub patience_delta: i32,
    pub consumed_scripted_turn: bool,
}

/// Deterministic branching persona engine (zero network calls, 100% reproducible given `seed`).
#[allow(clippy::too_many_arguments)]
pub fn step_scripted_persona(
    persona: &PersonaSpec,
    agent_reply: &str,
    tool_calls: &[AgentToolCall],
    world_state: &Value,
    turn_state_history: &BTreeMap<String, Vec<Value>>,
    scripted_cursor: usize,
    current_patience: i32,
    prng: &mut SplitMix64,
) -> ActorTurnOutput {
    // 1. Evaluate conditional branching rules in order.
    for rule in &persona.rules {
        if let Some(req_tool) = &rule.if_tool_called
            && !tool_calls.iter().any(|tc| tc.name == *req_tool)
        {
            continue;
        }
        if let Some(needle) = &rule.if_reply_contains
            && !agent_reply
                .to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase())
        {
            continue;
        }
        if let Some(pat) = &rule.if_reply_regex {
            let Ok(re) = Regex::new(pat) else {
                continue;
            };
            if !re.is_match(agent_reply) {
                continue;
            }
        }
        if !rule.if_state_equals.is_empty()
            && !state_matches_all(world_state, &rule.if_state_equals)
        {
            continue;
        }
        if !rule.if_state_in.is_empty() && !state_matches_in(world_state, &rule.if_state_in) {
            continue;
        }
        if !rule.if_turn_state_in.is_empty()
            && !turn_state_matches_in(turn_state_history, &rule.if_turn_state_in)
        {
            continue;
        }

        let new_patience = current_patience + rule.patience_delta;
        if rule.end_conversation {
            return ActorTurnOutput {
                next_obs: rule.responses.first().map(|r| WorldObservation {
                    role: "user".into(),
                    content: r.clone(),
                    metadata: Default::default(),
                }),
                done: true,
                outcome: Some(rule.outcome.unwrap_or(RolloutOutcome::Success)),
                patience_delta: rule.patience_delta,
                consumed_scripted_turn: false,
            };
        }
        if new_patience <= 0 {
            return ActorTurnOutput {
                next_obs: Some(WorldObservation {
                    role: "user".into(),
                    content: persona
                        .dropoff_message
                        .clone()
                        .unwrap_or_else(|| "Never mind, I have to go.".into()),
                    metadata: Default::default(),
                }),
                done: true,
                outcome: Some(RolloutOutcome::UserDropped),
                patience_delta: rule.patience_delta,
                consumed_scripted_turn: false,
            };
        }
        if !rule.responses.is_empty() {
            let idx = prng.next_usize(rule.responses.len());
            return ActorTurnOutput {
                next_obs: Some(WorldObservation {
                    role: "user".into(),
                    content: rule.responses[idx].clone(),
                    metadata: Default::default(),
                }),
                done: false,
                outcome: None,
                patience_delta: rule.patience_delta,
                consumed_scripted_turn: false,
            };
        }
    }

    // 2. Fall back to ordered scripted turns.
    if scripted_cursor < persona.scripted_turns.len() {
        let next_patience = current_patience - 1;
        if next_patience <= 0 && scripted_cursor + 1 < persona.scripted_turns.len() {
            return ActorTurnOutput {
                next_obs: Some(WorldObservation {
                    role: "user".into(),
                    content: persona
                        .dropoff_message
                        .clone()
                        .unwrap_or_else(|| "This is taking too long, goodbye.".into()),
                    metadata: Default::default(),
                }),
                done: true,
                outcome: Some(RolloutOutcome::UserDropped),
                patience_delta: -1,
                consumed_scripted_turn: false,
            };
        }
        return ActorTurnOutput {
            next_obs: Some(WorldObservation {
                role: "user".into(),
                content: persona.scripted_turns[scripted_cursor].clone(),
                metadata: Default::default(),
            }),
            done: false,
            outcome: None,
            patience_delta: 0,
            consumed_scripted_turn: true,
        };
    }

    // 3. No remaining scripted turns -> clean rollout completion.
    ActorTurnOutput {
        next_obs: None,
        done: true,
        outcome: Some(RolloutOutcome::Success),
        patience_delta: 0,
        consumed_scripted_turn: false,
    }
}

fn state_matches_in(state: &Value, expected: &BTreeMap<String, Vec<Value>>) -> bool {
    let Some(obj) = state.as_object() else {
        return false;
    };
    expected.iter().all(|(k, allowed)| {
        !allowed.is_empty() && obj.get(k).is_some_and(|actual| allowed.iter().any(|a| a == actual))
    })
}

fn turn_state_matches_in(
    turn_state_history: &BTreeMap<String, Vec<Value>>,
    expected: &BTreeMap<String, Vec<Value>>,
) -> bool {
    expected.iter().all(|(k, allowed)| {
        !allowed.is_empty()
            && turn_state_history
                .get(k)
                .is_some_and(|vals| vals.iter().any(|v| allowed.iter().any(|a| a == v)))
    })
}

/// Rotating multi-model OpenAI-compatible HTTP persona simulator.
pub async fn step_openai_compat_persona(
    actor: &ActorConfig,
    persona: &PersonaSpec,
    history: &[TrajectoryTurn],
    latest_agent_reply: &str,
) -> Result<ActorTurnOutput> {
    let base_url = actor
        .base_url
        .as_deref()
        .ok_or_else(|| anyhow!("actor `{}` missing `base_url`", actor.name))?
        .trim_end_matches('/');
    let model = actor
        .model
        .as_deref()
        .ok_or_else(|| anyhow!("actor `{}` missing `model`", actor.name))?;
    let api_key = resolve_actor_secret(actor)?;

    let client = build_http_client(actor.timeout_ms)?;
    let sys_prompt = format!(
        "{}\n\nPersona ID: {}\nTraits: {}\nRules: Reply ONLY as the simulated user. If your goal is completely satisfied, reply with `[DONE]` at the end. If frustrated beyond patience, reply with `[DROP_OFF]`.",
        persona.system_prompt,
        persona.id,
        persona.traits.join(", ")
    );

    let mut messages = vec![json!({"role": "system", "content": sys_prompt})];
    for t in history {
        messages.push(json!({"role": "assistant", "content": t.observation.content}));
        if !t.agent_reply.is_empty() {
            messages.push(json!({"role": "user", "content": t.agent_reply}));
        }
    }
    if !latest_agent_reply.is_empty() {
        messages.push(json!({"role": "user", "content": latest_agent_reply}));
    }

    let endpoint = if base_url.ends_with("/v1") {
        format!("{base_url}/chat/completions")
    } else {
        format!("{base_url}/v1/chat/completions")
    };

    let mut req = client.post(&endpoint).json(&json!({
        "model": model,
        "temperature": actor.temperature.unwrap_or(0.2),
        "max_tokens": 256,
        "messages": messages,
    }));
    if let Some(key) = api_key {
        req = req.bearer_auth(key);
    }

    let resp = req
        .send()
        .await
        .with_context(|| format!("actor `{}` HTTP request failed to `{endpoint}`", actor.name))?;
    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .with_context(|| format!("actor `{}` returned non-JSON response", actor.name))?;
    if !status.is_success() {
        bail!("actor `{}` HTTP {}: {}", actor.name, status, body);
    }

    let content = body["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();

    if content.contains("[DROP_OFF]") {
        let cleaned = content.replace("[DROP_OFF]", "").trim().to_string();
        return Ok(ActorTurnOutput {
            next_obs: if cleaned.is_empty() {
                None
            } else {
                Some(WorldObservation {
                    role: "user".into(),
                    content: cleaned,
                    metadata: Default::default(),
                })
            },
            done: true,
            outcome: Some(RolloutOutcome::UserDropped),
            patience_delta: -1,
            consumed_scripted_turn: false,
        });
    }

    if content.contains("[DONE]") || content.is_empty() {
        let cleaned = content.replace("[DONE]", "").trim().to_string();
        return Ok(ActorTurnOutput {
            next_obs: if cleaned.is_empty() {
                None
            } else {
                Some(WorldObservation {
                    role: "user".into(),
                    content: cleaned,
                    metadata: Default::default(),
                })
            },
            done: true,
            outcome: Some(RolloutOutcome::Success),
            patience_delta: 0,
            consumed_scripted_turn: false,
        });
    }

    Ok(ActorTurnOutput {
        next_obs: Some(WorldObservation {
            role: "user".into(),
            content,
            metadata: Default::default(),
        }),
        done: false,
        outcome: None,
        patience_delta: 0,
        consumed_scripted_turn: false,
    })
}

fn resolve_actor_secret(actor: &ActorConfig) -> Result<Option<String>> {
    if let Some(path) = &actor.api_key_file {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed reading actor api_key_file `{path}`"))?;
        let trimmed = raw.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed));
        }
    }
    if let Some(env_name) = &actor.api_key_env
        && let Ok(val) = std::env::var(env_name)
        && !val.trim().is_empty()
    {
        return Ok(Some(val.trim().to_string()));
    }
    Ok(None)
}

/// Install the post-quantum `aws-lc-rs` rustls provider once and assert `X25519MLKEM768` (`0x11EC`)
/// is preferred first.
pub fn install_pq_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let installed = rustls::crypto::CryptoProvider::get_default()
        .expect("rustls default CryptoProvider must be installed");
    assert_eq!(
        installed.kx_groups.first().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "alex-simworld rustls provider must prioritize X25519MLKEM768 (0x11EC)"
    );
}

fn build_http_client(timeout_ms: u64) -> Result<reqwest::Client> {
    install_pq_provider();
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed configuring TLS protocol versions")?
        .with_platform_verifier()
        .context("failed initializing platform TLS verifier")?
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(Duration::from_millis(timeout_ms.max(1_000)))
        .build()
        .context("failed building HTTP client for persona actor")
}

/// Drop-in external 5-method JSON-RPC `WorldProvider` client (e.g. future neural World Model).
pub struct ExternalWorldProxy {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl ExternalWorldProxy {
    pub fn spawn(cfg: &ExternalRpcConfig) -> Result<Self> {
        let mut cmd = Command::new(&cfg.command);
        cmd.args(&cfg.args)
            .envs(&cfg.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed spawning external WorldProvider `{}`", cfg.command))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("external WorldProvider missing stdin pipe"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("external WorldProvider missing stdout pipe"))?;
        Ok(Self {
            _child: child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    pub async fn call(&mut self, req: &WorldRpcRequest) -> Result<WorldRpcResponse> {
        let mut line = serde_json::to_string(req)?;
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.flush().await?;

        let mut resp_line = String::new();
        let n = self.stdout.read_line(&mut resp_line).await?;
        if n == 0 {
            bail!("external WorldProvider closed stdout unexpectedly");
        }
        let resp: WorldRpcResponse = serde_json::from_str(resp_line.trim())
            .with_context(|| format!("invalid JSON from external WorldProvider: `{}`", resp_line.trim()))?;
        Ok(resp)
    }
}
