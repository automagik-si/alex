//! `alex-tui`: Codex-grade inline Ratatui terminal shell for the Alex harness.
//!
//! Architecture highlights:
//! - Non-alt-screen `Viewport::Inline` + native terminal scrollback (`insert_before`)
//! - Vendored Codex `ignore` + `nucleo` fuzzy `@file` picker, cosine shimmer, & streaming markdown
//! - Collapsible live Qwen4 `reasoning_content` drawer (`Ctrl+T`)
//! - Interactive `/model` (all 12 Alex models) & `/thinking` (`off|low|high|xhigh`) modal pickers
//! - Live TTFT / `decode_tok_s` / KV-cache % / context occupancy footer bar
//! - Real `Ctrl+C` / `Esc` cancellation preserving conversation state cleanly

pub mod color;
pub mod composer;
pub mod diff_render;
pub mod file_search;
pub mod markdown;
pub mod picker;
pub mod render;
pub mod shimmer;
pub mod slash;
pub mod state;

use std::io::{self, Stdout};
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event as TermEvent};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use ratatui::backend::CrosstermBackend;
use ratatui::{Terminal, TerminalOptions, Viewport};
use tokio::sync::mpsc;

pub use diff_render::{DiffStats, compute_unified_diff, render_diff_lines};
pub use file_search::{FileMatch, WorkspaceFileIndex};
pub use picker::{ModelChoice, canonical_alex_models};
pub use state::{TuiApp, TuiCommand, TuiConfig, TuiEvent};

/// RAII terminal guard ensuring raw mode and bracketed paste are ALWAYS restored on exit or panic.
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnableBracketedPaste)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableBracketedPaste);
        let _ = disable_raw_mode();
    }
}

/// Run the interactive inline Ratatui TUI until the user exits (`/quit`, `Ctrl+D`, or double `Ctrl+C`).
pub async fn run_tui(
    config: TuiConfig,
    cmd_tx: mpsc::UnboundedSender<TuiCommand>,
    mut ev_rx: mpsc::UnboundedReceiver<TuiEvent>,
) -> Result<()> {
    let file_index = WorkspaceFileIndex::spawn(config.workspace.clone());
    let mut app = TuiApp::new(config, file_index);

    let _guard = TerminalGuard::enter()?;
    let (init_w, init_h) = crossterm::terminal::size().unwrap_or((100, 30));
    app.set_width(init_w);
    let mut current_vp_h = render::desired_viewport_height(&app, init_h);

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::with_options(backend, TerminalOptions { viewport: Viewport::Inline(current_vp_h) })?;

    // Dedicated OS thread reading crossterm events without blocking tokio worker threads.
    let (term_tx, mut term_rx) = mpsc::unbounded_channel::<TermEvent>();
    let stop_reader = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = std::sync::Arc::clone(&stop_reader);
    let reader_handle = std::thread::Builder::new()
        .name("alex-tui-input".into())
        .spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                match event::poll(Duration::from_millis(40)) {
                    Ok(true) => {
                        if let Ok(ev) = event::read()
                            && term_tx.send(ev).is_err()
                        {
                            break;
                        }
                    }
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
        })?;

    // Tick at ~20fps while streaming for smooth Codex cosine shimmer, slower when idle.
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    flush_scrollback(&mut terminal, &mut app)?;
    terminal.draw(|f| render::render_viewport(f, &app))?;

    let loop_res: Result<()> = loop {
        tokio::select! {
            biased;
            maybe_term = term_rx.recv() => {
                match maybe_term {
                    Some(ev) => app.handle_term_event(ev),
                    None => break Ok(()),
                }
            }
            maybe_ev = ev_rx.recv() => {
                match maybe_ev {
                    Some(ev) => app.handle_tui_event(ev),
                    None => {
                        app.busy = false;
                    }
                }
            }
            _ = tick.tick() => {}
        }

        // Drain any burst of harness events before drawing so fast streaming doesn't lag behind.
        for _ in 0..64 {
            match ev_rx.try_recv() {
                Ok(ev) => app.handle_tui_event(ev),
                Err(_) => break,
            }
        }

        // Forward queued user commands to the harness runner.
        for cmd in app.outgoing_commands.drain(..) {
            let _ = cmd_tx.send(cmd);
        }

        if app.quit {
            flush_scrollback(&mut terminal, &mut app)?;
            break Ok(());
        }

        let (tw, th) = crossterm::terminal::size().unwrap_or((100, 30));
        app.set_width(tw);
        let desired_h = render::desired_viewport_height(&app, th);
        if desired_h != current_vp_h {
            // Re-anchor inline viewport cleanly when overlay/drawer/composer grows or shrinks.
            let _ = terminal.clear();
            let new_backend = CrosstermBackend::new(io::stdout());
            if let Ok(rebuilt) = Terminal::with_options(
                new_backend,
                TerminalOptions { viewport: Viewport::Inline(desired_h) },
            ) {
                terminal = rebuilt;
                current_vp_h = desired_h;
            }
        }

        if let Err(e) = flush_scrollback(&mut terminal, &mut app) {
            break Err(e.into());
        }
        if let Err(e) = terminal.draw(|f| render::render_viewport(f, &app)) {
            break Err(e.into());
        }
    };

    stop_reader.store(true, std::sync::atomic::Ordering::Release);
    let _ = terminal.clear();
    let _ = reader_handle.join();
    loop_res
}

fn flush_scrollback(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &mut TuiApp) -> io::Result<()> {
    if app.pending_scrollback.is_empty() {
        return Ok(());
    }
    let lines: Vec<ratatui::text::Line<'static>> = app.pending_scrollback.drain(..).collect();
    let height = lines.len() as u16;
    terminal.insert_before(height, |buf| {
        for (row, line) in lines.iter().enumerate() {
            if (row as u16) < buf.area.height {
                buf.set_line(0, row as u16, line, buf.area.width);
            }
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::alex_llm::{ThinkingLevel, TokenUsage, TurnTiming};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use std::fs;

    fn render_to_string(app: &TuiApp, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| render::render_viewport(f, app)).unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn tui_end_to_end_file_picker_model_modal_reasoning_drawer_and_cancel() {
        let dir = std::env::temp_dir().join(format!("alex-tui-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/shader.glsl"), "void main() {}\n").unwrap();

        let cfg = TuiConfig::with_defaults(
            dir.clone(),
            "alex-swarm".into(),
            ThinkingLevel::High,
            "https://llm.automagik.si/v1".into(),
        );
        let idx = WorkspaceFileIndex::build_sync(dir.clone());
        let mut app = TuiApp::new(cfg, idx);
        app.set_width(100);

        // 1. Welcome banner queued for native scrollback.
        assert!(!app.pending_scrollback.is_empty());
        app.pending_scrollback.clear();

        // 2. `@sh` opens fuzzy file popup and Tab inserts `@src/shader.glsl `.
        for ch in "fix @sh".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        let popup_frame = render_to_string(&app, 100, 14);
        assert!(popup_frame.contains("shader.glsl"), "file popup must show fuzzy match:\n{popup_frame}");
        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(app.composer.text(), "fix @src/shader.glsl ");

        // 3. Submitting emits TuiCommand::Submit with extracted file mention and enters busy mode.
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(app.busy);
        assert_eq!(
            app.outgoing_commands.pop(),
            Some(TuiCommand::Submit {
                text: "fix @src/shader.glsl".into(),
                file_mentions: vec!["src/shader.glsl".into()],
            })
        );

        // 4. Streaming reasoning + Ctrl+T drawer expansion renders live thought lines.
        app.handle_tui_event(TuiEvent::TurnStart { agent: "orchestrator".into(), turn: 1 });
        app.handle_tui_event(TuiEvent::ReasoningDelta {
            agent: "orchestrator".into(),
            turn: 1,
            delta: "Checking specular normal calculation\n".into(),
        });
        let folded = render_to_string(&app, 100, 12);
        assert!(folded.contains("▸ 💭") && folded.contains("thinking (37 chars)"), "collapsed drawer must show summary:\n{folded}");

        app.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL));
        assert!(app.reasoning_expanded);
        let expanded = render_to_string(&app, 100, 14);
        assert!(expanded.contains("Checking specular normal"), "expanded drawer must show live reasoning:\n{expanded}");

        // 5. Ctrl+C while busy emits Cancel without quitting.
        app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(!app.quit);
        assert_eq!(app.outgoing_commands.pop(), Some(TuiCommand::Cancel));
        app.handle_tui_event(TuiEvent::RunCancelled);
        assert!(!app.busy);

        // 6. Tool diff + turn telemetry update footer cleanly.
        let (diff, _) = compute_unified_diff("src/shader.glsl", "void main() {}\n", "void main() { gl_FragColor = vec4(1.0); }\n", 20);
        app.handle_tui_event(TuiEvent::ToolEnd {
            agent: "orchestrator".into(),
            turn: 1,
            name: "edit".into(),
            elapsed_ms: 14,
            ok: true,
            output_bytes: 64,
            diff: Some(diff),
            png_summary: None,
            error: None,
        });
        app.handle_tui_event(TuiEvent::TurnEnd {
            agent: "orchestrator".into(),
            turn: 1,
            elapsed_ms: 820,
            usage: TokenUsage {
                prompt_tokens: 10_000,
                cached_tokens: 9_800,
                completion_tokens: 180,
                reasoning_tokens: 60,
            },
            timing: TurnTiming {
                wall_ms: 820,
                http_headers_ms: 40,
                ttft_ms: Some(112),
                first_answer_ms: Some(250),
                decode_tok_s: 96.4,
                e2e_tok_s: 78.0,
                gateway_headers: Default::default(),
                transport_retries: 0,
            },
            tool_count: 1,
            finish_reason: Some("stop".into()),
        });
        let footer_frame = render_to_string(&app, 120, 6);
        assert!(footer_frame.contains("ttft 112ms"), "{footer_frame}");
        assert!(footer_frame.contains("96.4 t/s"), "{footer_frame}");
        assert!(footer_frame.contains("98%"), "{footer_frame}");

        // 7. `/model` opens modal picker across all 12 Alex models and switches cleanly.
        for ch in "/model".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(app.modal.is_some());
        for ch in "vision".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.config.model, "alex-vision");
        assert_eq!(app.outgoing_commands.pop(), Some(TuiCommand::SetModel("alex-vision".into())));

        let _ = fs::remove_dir_all(&dir);
    }
}
