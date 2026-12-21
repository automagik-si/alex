//! Private, line-framed transport. The Desktop adapter owns Arca approval and
//! authentication. No local runner or workspace is constructed on this path.
use alex_agentd::alex_llm::ThinkingLevel;
use alex_tui::{TuiCommand, TuiConfig, TuiEvent};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{path::PathBuf, process::Stdio};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
    sync::mpsc,
};

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

fn event(v: &Value) -> Option<TuiEvent> {
    let text = || v["text"].as_str().map(clean);
    Some(match v["type"].as_str()? {
        "history" => TuiEvent::PersonalHistory {
            user: v["role"] == "user",
            text: text()?,
        },
        "delta" => TuiEvent::ContentDelta {
            agent: "orchestrator".into(),
            turn: 1,
            delta: text()?,
        },
        "done" => TuiEvent::RunComplete {
            turns: 1,
            wall_ms: 0,
        },
        "synced" => TuiEvent::SystemNotice("Conversation up to date".into()),
        "cancelled" => TuiEvent::RunCancelled,
        "error" => TuiEvent::RunError(text()?),
        _ => return None,
    })
}

pub async fn launch(path: PathBuf) -> Result<()> {
    ensure!(
        path.is_absolute(),
        "Personal adapter must be an absolute path"
    );
    let mut child = Command::new(path)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    eprintln!("Alex · Waiting for Arca approval…");
    ensure!(
        lines.next_line().await?.as_deref() == Some("alex-personal-v1"),
        "Arca unavailable or cancelled. Local tools remain off."
    );
    let mut config = TuiConfig::with_defaults(
        PathBuf::new(),
        "Alex".into(),
        ThinkingLevel::Off,
        String::new(),
    );
    config.personal = true;
    config.tools_enabled = false;
    config.subagents_enabled = false;
    let (tx, mut commands) = mpsc::unbounded_channel();
    let (events, rx) = mpsc::unbounded_channel();
    let ui = alex_tui::run_tui(config, tx, rx);
    tokio::pin!(ui);
    let mut connected = true;
    loop {
        tokio::select! {
            result = &mut ui => return result,
            line = lines.next_line(), if connected => {
                if let Some(ev) = line?.and_then(|s| serde_json::from_str::<Value>(&s).ok()).and_then(|v| event(&v)) {
                    events.send(ev)?;
                } else {
                    connected = false;
                    events.send(TuiEvent::RunError("Disconnected. Restart alex to reconnect.".into()))?;
                }
            }
            Some(cmd) = commands.recv() => {
                if !connected {
                    events.send(TuiEvent::RunError("Offline. Message not sent.".into()))?;
                    continue;
                }
                let msg = match cmd {
                    TuiCommand::Submit { text, .. } => json!({"type":"send", "text": text}),
                    TuiCommand::RefreshPersonal => json!({"type":"refresh"}),
                    TuiCommand::Cancel => json!({"type":"cancel"}),
                    _ => continue,
                };
                input.write_all(format!("{msg}\n").as_bytes()).await?;
            }
        }
    }
}

#[test]
fn history_is_text_only() {
    assert!(event(&json!({"type":"tool"})).is_none());
    assert!(
        matches!(event(&json!({"type":"history","role":"user","text":"a\u{1b}\u{7}b"})), Some(TuiEvent::PersonalHistory { user:true, text }) if text == "ab")
    );
}
