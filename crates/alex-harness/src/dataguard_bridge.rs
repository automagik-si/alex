//! Thin, zero-dependency opt-in stdio JSON-RPC bridge from `alex` Core to standalone
//! `plugins/dataguard` (`alex-dataguard serve-rpc`, RFC 0003).
//!
//! Architectural invariants:
//! - Adds **0 B** of extra crate dependencies to `alex-harness` (`regex`, `toml`, `ring`, etc. stay
//!   strictly inside `plugins/dataguard`).
//! - Zero runtime cost when neither `.alex/dataguard.toml` nor `.alex/pipeline.toml` enables it.
//! - Never mutates `messages[0]` (`H_0` system prompt) -> `99%+` Radix KV prefix reuse preserved.
//! - Fail-closed: if `.alex/dataguard.toml` or `.alex/pipeline.toml` sets `enabled = true` (and
//!   does not explicitly disable `fail_closed`) while `alex-dataguard` is missing or errors, returns
//!   an error instead of silently leaking raw text.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use alex_agentd::auth::alex_home_dir;
use alex_protocol::dataguard::{DataGuardRpcRequest, DataGuardRpcResponse};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::plugins::resolve_plugin_binary;

const RPC_TIMEOUT: Duration = Duration::from_secs(12);

/// Zero-TOML-dep detection result for whether `.alex/` or `~/.alex/` opts into DataGuard / System-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivationProbe {
    pub enabled: bool,
    pub fail_closed: bool,
}

/// Fast zero-dependency line scan of `.alex/{dataguard,pipeline}.toml` (+ `~/.alex/` fallback).
/// Full TOML validation & execution happens inside standalone `alex-dataguard`.
pub fn probe_activation(workspace: &Path) -> ActivationProbe {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(home) = alex_home_dir() {
        paths.push(home.join("dataguard.toml"));
        paths.push(home.join("pipeline.toml"));
    }
    paths.push(workspace.join(".alex/dataguard.toml"));
    paths.push(workspace.join(".alex/pipeline.toml"));

    let mut enabled = false;
    let mut fail_closed = true;

    for path in paths {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let mut in_table = false;
        for line in raw.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('[') {
                in_table = true;
                continue;
            }
            if in_table {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if key == "enabled" {
                    if val == "true" {
                        enabled = true;
                    } else if val == "false" {
                        enabled = false;
                    }
                } else if key == "fail_closed" {
                    if val == "false" {
                        fail_closed = false;
                    } else if val == "true" {
                        fail_closed = true;
                    }
                }
            }
        }
    }

    ActivationProbe {
        enabled,
        fail_closed,
    }
}

/// Live stdio JSON-RPC client connected to a lazily spawned `alex-dataguard serve-rpc` child.
pub struct DataGuardSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    pub fail_closed: bool,
}

impl DataGuardSession {
    /// Lazily connect if `.alex/dataguard.toml` or `.alex/pipeline.toml` is enabled in `workspace`.
    /// Returns `Ok(None)` immediately (zero subprocesses!) when not enabled.
    pub async fn maybe_start(workspace: &Path) -> Result<Option<Self>> {
        let probe = probe_activation(workspace);
        if !probe.enabled {
            return Ok(None);
        }
        let bin = match resolve_plugin_binary("dataguard") {
            Some(p) => p,
            None => {
                if probe.fail_closed {
                    bail!(
                        "DataGuard / System-1 pipeline is enabled in `.alex/` (fail_closed=true), \
                         but optional plugin `alex-dataguard` is not installed. \
                         Run `alex plugin install dataguard` (or build `cargo build -p alex-dataguard`)."
                    );
                }
                return Ok(None);
            }
        };
        Self::spawn_with_binary(&bin, workspace, probe.fail_closed)
            .await
            .map(Some)
    }

    /// Spawn a specific `alex-dataguard` binary directly (used by tests and `maybe_start`).
    pub async fn spawn_with_binary(
        bin: &Path,
        workspace: &Path,
        fail_closed: bool,
    ) -> Result<Self> {
        let mut child = Command::new(bin)
            .arg("serve-rpc")
            .arg("--dir")
            .arg(workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("failed spawning `alex-dataguard` at {}", bin.display()))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("alex-dataguard stdin unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("alex-dataguard stdout unavailable"))?;

        let mut sess = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            fail_closed,
        };

        // Fast liveness probe so malformed configs fail immediately before any turn runs.
        match sess.call(DataGuardRpcRequest::Health).await {
            Ok(DataGuardRpcResponse::Health { .. }) => Ok(sess),
            Ok(DataGuardRpcResponse::Error { message, .. }) => {
                bail!("alex-dataguard startup health error: {message}")
            }
            Ok(other) => bail!("unexpected alex-dataguard health response: {other:?}"),
            Err(err) => Err(err.context("alex-dataguard failed startup health check")),
        }
    }

    pub async fn call(&mut self, req: DataGuardRpcRequest) -> Result<DataGuardRpcResponse> {
        let line = serde_json::to_string(&req)?;
        self.stdin
            .write_all(line.as_bytes())
            .await
            .context("failed writing RPC request to alex-dataguard")?;
        self.stdin.write_all(b"\n").await?;
        self.stdin.flush().await?;

        let mut resp_line = String::new();
        let n = tokio::time::timeout(RPC_TIMEOUT, self.stdout.read_line(&mut resp_line))
            .await
            .map_err(|_| anyhow!("alex-dataguard RPC timed out after {}s", RPC_TIMEOUT.as_secs()))?
            .context("failed reading RPC response from alex-dataguard")?;
        if n == 0 {
            let status = self.child.try_wait().ok().flatten();
            bail!("alex-dataguard closed stdio unexpectedly (status={status:?})");
        }
        serde_json::from_str::<DataGuardRpcResponse>(resp_line.trim())
            .context("invalid JSON-RPC response from alex-dataguard")
    }

    pub async fn inbound(
        &mut self,
        session_id: &str,
        text: &str,
        context: Option<String>,
    ) -> Result<DataGuardRpcResponse> {
        self.call(DataGuardRpcRequest::Inbound {
            session_id: session_id.to_string(),
            text: text.to_string(),
            context,
            images: Vec::new(),
        })
        .await
    }

    pub async fn outbound(
        &mut self,
        session_id: &str,
        draft: &str,
        context: Option<String>,
        tool_payloads: Vec<Value>,
        unscrub_for_user: bool,
    ) -> Result<DataGuardRpcResponse> {
        self.call(DataGuardRpcRequest::Outbound {
            session_id: session_id.to_string(),
            draft: draft.to_string(),
            context,
            tool_payloads,
            unscrub_for_user,
            images: Vec::new(),
        })
        .await
    }

    pub async fn before_tool_call(
        &mut self,
        session_id: &str,
        tool_name: &str,
        args_json: &str,
    ) -> Result<String> {
        match self
            .call(DataGuardRpcRequest::BeforeToolCall {
                session_id: session_id.to_string(),
                tool_name: tool_name.to_string(),
                args_json: args_json.to_string(),
            })
            .await?
        {
            DataGuardRpcResponse::ToolResult {
                text,
                blocked,
                violation_code,
                reason,
                ..
            } => {
                if blocked {
                    bail!(
                        "tool call `{tool_name}` blocked by DataGuard/tool-guard ({}: {})",
                        violation_code.as_deref().unwrap_or("TOOL_GUARD"),
                        reason.as_deref().unwrap_or("blocked")
                    );
                }
                Ok(text)
            }
            DataGuardRpcResponse::Error { message, .. } => bail!("{message}"),
            other => bail!("unexpected BeforeToolCall response: {other:?}"),
        }
    }

    pub async fn tool_guard(
        &mut self,
        session_id: &str,
        tool_name: &str,
        args_json: &str,
        context: Option<String>,
    ) -> Result<DataGuardRpcResponse> {
        self.call(DataGuardRpcRequest::ToolGuard {
            session_id: session_id.to_string(),
            tool_name: tool_name.to_string(),
            args_json: args_json.to_string(),
            context,
        })
        .await
    }

    pub async fn after_tool_result(
        &mut self,
        session_id: &str,
        tool_name: &str,
        result_text: &str,
    ) -> Result<String> {
        match self
            .call(DataGuardRpcRequest::AfterToolResult {
                session_id: session_id.to_string(),
                tool_name: tool_name.to_string(),
                result_text: result_text.to_string(),
            })
            .await?
        {
            DataGuardRpcResponse::ToolResult {
                text,
                blocked,
                violation_code,
                reason,
                ..
            } => {
                if blocked {
                    bail!(
                        "tool result `{tool_name}` blocked by DataGuard ({}: {})",
                        violation_code.as_deref().unwrap_or("TOOL_RESULT_BLOCKED"),
                        reason.as_deref().unwrap_or("blocked")
                    );
                }
                Ok(text)
            }
            DataGuardRpcResponse::Error { message, .. } => bail!("{message}"),
            other => bail!("unexpected AfterToolResult response: {other:?}"),
        }
    }

    pub async fn close_session(&mut self, session_id: &str) {
        let _ = self
            .call(DataGuardRpcRequest::CloseSession {
                session_id: session_id.to_string(),
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_protocol::dataguard::{InboundAction, OutboundAction};

    #[test]
    fn probe_activation_defaults_disabled_and_respects_toml_flags() {
        let tmp = std::env::temp_dir().join(format!("alex-dg-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".alex")).unwrap();
        // Absent -> disabled
        assert!(!probe_activation(&tmp).enabled);

        fs::write(
            tmp.join(".alex/dataguard.toml"),
            "enabled = true\nfail_closed = true\nguard = [\"cpf\"]\n",
        )
        .unwrap();
        let p = probe_activation(&tmp);
        assert!(p.enabled);
        assert!(p.fail_closed);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn core_bridge_runs_standalone_alex_dataguard_over_stdio_rpc_end_to_end() {
        // Locate compiled `alex-dataguard` binary cleanly across both standard target/ and Cargo build-dir layouts.
        let bin_name = format!("alex-dataguard{}", std::env::consts::EXE_SUFFIX);
        let exe = std::env::current_exe().unwrap();
        let ws_target_bin = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/debug")
            .join(&bin_name);
        let sibling_bin = exe
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.join(&bin_name))
            .unwrap_or_default();
        let bin = if ws_target_bin.is_file() {
            ws_target_bin
        } else if sibling_bin.is_file() {
            sibling_bin
        } else {
            if std::env::var("ALEX_REQUIRE_DATAGUARD_E2E").as_deref() == Ok("1") {
                panic!(
                    "expected compiled alex-dataguard binary at {} or {}",
                    ws_target_bin.display(),
                    sibling_bin.display()
                );
            }
            return;
        };

        let tmp = std::env::temp_dir().join(format!("alex-dg-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".alex")).unwrap();
        fs::write(
            tmp.join(".alex/dataguard.toml"),
            "enabled = true\nfail_closed = true\ntoken_style = \"hmac\"\nguard = [\"cpf\", \"email\", \"api_key\"]\n",
        )
        .unwrap();

        let mut dg = DataGuardSession::spawn_with_binary(&bin, &tmp, true)
            .await
            .unwrap();

        let resp = dg
            .inbound(
                "sess-e2e",
                "Cliente CPF 529.982.247-25 e email teste@exemplo.com.br",
                None,
            )
            .await
            .unwrap();
        let scrubbed = match resp {
            DataGuardRpcResponse::InboundResult {
                action,
                scrubbed_text,
                tag_count,
                ..
            } => {
                assert_eq!(action, InboundAction::Allow);
                assert_eq!(tag_count, 2);
                assert!(!scrubbed_text.contains("529.982.247-25"));
                assert!(!scrubbed_text.contains("teste@exemplo.com.br"));
                scrubbed_text
            }
            other => panic!("unexpected: {other:?}"),
        };

        let out = dg
            .outbound(
                "sess-e2e",
                &format!("Confirmado para {scrubbed} no valor de R$ 483,17."),
                None,
                vec![serde_json::json!({"valor": 483.17})],
                true,
            )
            .await
            .unwrap();
        match out {
            DataGuardRpcResponse::OutboundResult {
                action,
                final_text,
                unscrubbed,
                orphan_tags,
                ..
            } => {
                assert_eq!(action, OutboundAction::Allow);
                assert!(unscrubbed);
                assert!(orphan_tags.is_empty());
                assert!(final_text.contains("529.982.247-25"));
                assert!(final_text.contains("teste@exemplo.com.br"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        dg.close_session("sess-e2e").await;
        let _ = fs::remove_dir_all(&tmp);
    }
}
