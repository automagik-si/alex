//! One isolated Alex app-server and one ephemeral thread per uninterrupted episode.
use super::*;
use crate::engine::WorldCheckpoint;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Action {
    pub agent_reply: String,
    pub tool_calls: Vec<AgentToolCall>,
}

pub(super) struct Alex {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    thread: String,
}

impl Alex {
    pub async fn start(run: &Run, index: usize, dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let mut child = Command::new(&run.exe)
            .args([
                "app-server",
                "--stdio",
                "--no-tools",
                "--no-journal",
                "--thinking",
                "off",
                "--model",
            ])
            .arg(&run.plan.model)
            .arg("--cwd")
            .arg(dir)
            .arg("--data-dir")
            .arg(dir)
            .current_dir(dir)
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut client = Self {
            input: child.stdin.take().context("missing server stdin")?,
            output: BufReader::new(child.stdout.take().context("missing server stdout")?),
            child,
            thread: String::new(),
        };
        // Replace the ambient system prompt. Appending to it would admit unpinned instructions.
        let result = client
            .rpc(
                "thread/start",
                "start",
                json!({
                    "model": run.plan.model,
                    "ephemeral": true,
                    "baseInstructions": run.prompts[index],
                }),
            )
            .await?;
        client.thread = result["thread"]["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .context("invalid thread/start response")?
            .to_owned();
        Ok(client)
    }

    async fn rpc(&mut self, method: &str, id: &str, params: Value) -> Result<Value> {
        let mut wire =
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        wire.push(b'\n');
        self.input.write_all(&wire).await?;
        self.input.flush().await?;
        let mut ack = None;
        let mut completed = None;
        loop {
            let mut line = Vec::new();
            (&mut self.output)
                .take(4 * 1024 * 1024)
                .read_until(b'\n', &mut line)
                .await?;
            ensure!(
                line.last() == Some(&b'\n'),
                "app-server closed or exceeded frame limit"
            );
            let msg: Value = serde_json::from_slice(&line)?;
            if msg["id"] == id {
                ensure!(msg["error"].is_null(), "app-server rejected {method}");
                if method == "thread/start" {
                    return Ok(msg["result"].clone());
                }
                ack = Some(
                    msg["result"]["turn"]["id"]
                        .as_str()
                        .context("missing turn id")?
                        .to_owned(),
                );
            } else if msg["method"] == "turn/completed" && msg["params"]["threadId"] == self.thread
            {
                completed = Some(msg["params"]["turn"].clone());
            }
            if let (Some(expected), Some(turn)) = (&ack, &completed) {
                ensure!(
                    turn["id"].as_str() == Some(expected) && turn["status"] == "completed",
                    "failed or mismatched Alex turn"
                );
                return Ok(turn.clone());
            }
        }
    }

    pub async fn respond(&mut self, cp: &WorldCheckpoint, fresh: bool, id: &str) -> Result<Action> {
        let mut data = json!({"user":cp.last_obs.content});
        if fresh && !cp.turns.is_empty() {
            data["committed_history"] = Value::Array(
                cp.turns
                    .iter()
                    .map(|t| {
                        json!({
                            "user":t.observation.content, "agent_reply":t.agent_reply,
                            "tool_calls":t.tool_calls, "tool_results":t.tool_results
                        })
                    })
                    .collect(),
            );
        } else if let Some(last) = cp.turns.last() {
            data["tool_results"] = json!(last.tool_results);
        }
        let result = self
            .rpc(
                "turn/start",
                id,
                json!({
                    "threadId":self.thread, "input":[{"type":"text","text":data.to_string()}]
                }),
            )
            .await?;
        let text = result["items"]
            .as_array()
            .context("missing turn items")?
            .iter()
            .rev()
            .find(|i| i["type"] == "agentMessage")
            .and_then(|i| i["text"].as_str())
            .context("missing agent message")?;
        let action: Action =
            serde_json::from_str(text).map_err(|_| anyhow!("invalid Alex action JSON"))?;
        ensure!(
            !action.agent_reply.trim().is_empty() || !action.tool_calls.is_empty(),
            "empty Alex turn"
        );
        Ok(action)
    }

    pub async fn close(mut self) -> Result<()> {
        self.child.kill().await?;
        Ok(())
    }
}
