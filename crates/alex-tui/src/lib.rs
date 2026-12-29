//! `alex-tui`: Codex-grade inline Ratatui terminal shell for the Alex harness.
//!
//! Architecture (vendored core from `openai/codex` @ `57a86aa4`, Apache-2.0):
//! - `CustomTerminal` + DEC Mode 2026 Synchronized Updates (`BeginSynchronizedUpdate` / `EndSynchronizedUpdate`)
//!   with ZERO runtime `ESC[6n]` cursor queries (zero stdin races, zero flicker!)
//! - DECSTBM scroll-region `insert_history_lines` + hanging-indent line pre-wrapping
//! - Codex two-region `StreamController` + `AdaptiveChunkingPolicy` (smooth 30fps line glide + burst catch-up)
//! - `.gitignore`-aware `ignore` + `nucleo` fuzzy `@file` picker, `pulldown-cmark` markdown, colored unified diffs
//! - Borderless subtle-shaded composer, collapsible Qwen4 `reasoning_content` drawer (`Ctrl+T`),
//!   interactive `/model` (the Alex tiers and live models) & `/thinking` pickers, width-aware telemetry footer,
//!   and instant `Ctrl+C` / `Esc` mid-stream cancellation.

pub mod color;
pub mod composer;
pub mod custom_terminal;
pub mod diff_render;
pub mod file_search;
pub mod herdr_status;
pub mod insert_history;
pub mod markdown;
pub mod picker;
pub mod reflow;
pub mod render;
pub mod shimmer;
pub mod slash;
pub mod state;
pub mod streaming;

use std::io::{self, Stdout, Write};
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event as TermEvent};
use crossterm::terminal::{
    BeginSynchronizedUpdate, EndSynchronizedUpdate, disable_raw_mode, enable_raw_mode,
};
use crossterm::{execute, queue};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Rect, Size};
use tokio::sync::mpsc;

use crate::custom_terminal::CustomTerminal;
pub use diff_render::{DiffStats, compute_unified_diff, render_diff_lines};
pub use file_search::{FileMatch, WorkspaceFileIndex};
pub use picker::{ModelChoice, canonical_alex_models};
pub use reflow::TranscriptReflowState;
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
        let _ = execute!(io::stdout(), EndSynchronizedUpdate, DisableBracketedPaste);
        let _ = disable_raw_mode();
    }
}

/// Run the interactive inline Ratatui TUI until the user exits (`/quit`, `Ctrl+D`, or double `Ctrl+C`).
pub async fn run_tui(
    config: TuiConfig,
    cmd_tx: mpsc::UnboundedSender<TuiCommand>,
    mut ev_rx: mpsc::UnboundedReceiver<TuiEvent>,
) -> Result<()> {
    let file_index = if config.personal {
        WorkspaceFileIndex::disabled()
    } else {
        WorkspaceFileIndex::spawn(config.workspace.clone())
    };
    let mut app = TuiApp::new(config, file_index);

    let _guard = TerminalGuard::enter()?;
    // Query initial cursor position ONCE strictly BEFORE spawning the stdin reader thread.
    let mut terminal = CustomTerminal::new(CrosstermBackend::new(io::stdout()))?;
    let init_size = terminal.last_known_screen_size;
    app.set_width(init_size.width);

    // Dedicated OS thread reading crossterm events with zero stdin contention.
    let (term_tx, mut term_rx) = mpsc::unbounded_channel::<TermEvent>();
    let stop_reader = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = std::sync::Arc::clone(&stop_reader);
    let reader_handle = std::thread::Builder::new()
        .name("alex-tui-input".into())
        .spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                match event::poll(Duration::from_millis(25)) {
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

    // 33 ms (~30 fps) commit tick driving Codex adaptive stream pacing + cosine shimmer.
    let mut tick = tokio::time::interval(Duration::from_millis(33));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut herdr = herdr_status::HerdrReporter::from_env();
    report_herdr(&mut herdr, &app);
    draw_synchronized(&mut terminal, &mut app)?;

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
            _ = tick.tick() => {
                app.on_commit_tick();
            }
        }

        // Drain any burst of harness events before drawing so streaming stays ultra-responsive.
        for _ in 0..64 {
            match ev_rx.try_recv() {
                Ok(ev) => app.handle_tui_event(ev),
                Err(_) => break,
            }
        }
        // Also drain any queued key events so fast typing never lags.
        for _ in 0..16 {
            match term_rx.try_recv() {
                Ok(ev) => app.handle_term_event(ev),
                Err(_) => break,
            }
        }

        // Forward queued user commands to the harness runner.
        for cmd in app.outgoing_commands.drain(..) {
            let _ = cmd_tx.send(cmd);
        }

        if app.quit {
            let _ = draw_synchronized(&mut terminal, &mut app);
            break Ok(());
        }

        report_herdr(&mut herdr, &app);
        if let Err(e) = draw_synchronized(&mut terminal, &mut app) {
            break Err(e.into());
        }
    };

    stop_reader.store(true, std::sync::atomic::Ordering::Release);
    let _ = terminal.clear_viewport();
    let _ = terminal.show_cursor();
    let _ = io::stdout().flush();
    let _ = reader_handle.join();
    loop_res
}

/// Tell Herdr (`hc`) the agent's state when it changes; a no-op outside herdr-core.
/// Written between frames so it never lands inside a synchronized update.
fn report_herdr(herdr: &mut herdr_status::HerdrReporter, app: &TuiApp) {
    let state = herdr_status::state_for(app.busy, app.last_run_outcome.as_ref());
    let _ = herdr.update(&mut io::stdout(), state);
}

/// Atomic Codex-style synchronized frame: viewport resize + DECSTBM history insert + buffer diff draw.
fn draw_synchronized(
    terminal: &mut CustomTerminal<CrosstermBackend<Stdout>>,
    app: &mut TuiApp,
) -> io::Result<()> {
    let (tw, th) = crossterm::terminal::size().unwrap_or((100, 30));
    let screen_size = Size::new(tw.max(20), th.max(8));
    app.observe_width(screen_size.width);
    let _ = app.poll_reflow();

    let desired_h = render::desired_viewport_height(app, screen_size.height);

    queue!(terminal.backend_mut(), BeginSynchronizedUpdate)?;
    let res = (|| -> io::Result<()> {
        terminal.last_known_screen_size = screen_size;

        let old_area = terminal.viewport_area;
        let mut area = old_area;
        area.x = 0;
        area.width = screen_size.width;
        area.height = desired_h.min(screen_size.height);

        // If growing the viewport would exceed the screen bottom, scroll history rows up cleanly!
        if area.bottom() > screen_size.height {
            let scroll_by = area.bottom() - screen_size.height;
            insert_history::grow_viewport(terminal, area.top(), screen_size, scroll_by)?;
            area.y = screen_size.height.saturating_sub(area.height);
        }

        if area != old_area {
            let clear_pos = if old_area.is_empty() {
                area.as_position()
            } else {
                Rect::new(0, old_area.y.min(area.y), area.width, area.height).as_position()
            };
            terminal.clear_after_position(clear_pos)?;
            terminal.set_viewport_area(area);
        }

        if !app.pending_scrollback.is_empty() {
            let lines: Vec<ratatui::text::Line<'static>> = app.pending_scrollback.drain(..).collect();
            insert_history::insert_history_lines(terminal, lines)?;
        }

        terminal.draw_with_size(screen_size, |frame| {
            render::render_viewport(frame, app);
        })
    })();
    let _ = queue!(terminal.backend_mut(), EndSynchronizedUpdate);
    let _ = terminal.backend_mut().flush();
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::alex_llm::{ThinkingLevel, TokenUsage, TurnTiming};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;
    use std::fs;

    fn render_to_string(app: &TuiApp, width: u16, height: u16) -> String {
        let area = Rect::new(0, 0, width, height);
        let mut buf = Buffer::empty(area);
        let mut frame = custom_terminal::Frame {
            cursor_position: None,
            viewport_area: area,
            buffer: &mut buf,
        };
        render::render_viewport(&mut frame, app);
        let mut out = String::new();
        for y in 0..area.height {
            let mut x = 0u16;
            while x < area.width {
                let sym = buf[(x, y)].symbol();
                out.push_str(sym);
                let w = unicode_width::UnicodeWidthStr::width(sym).max(1) as u16;
                x = x.saturating_add(w);
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn personal_chat_never_attaches_files_or_enables_tools() {
        let mut config = TuiConfig::with_defaults(Default::default(), "Alex".into(), ThinkingLevel::Off, String::new());
        config.personal = true;
        config.tools_enabled = false;
        let mut app = TuiApp::new(config, WorkspaceFileIndex::disabled());
        let narrow = render_to_string(&app, 18, 6);
        assert!(narrow.contains("Arca · Personal"));
        for line in ["/tools on", "@notes.txt"] {
            for c in line.chars() {
                app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
            }
            app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        }
        assert!(!app.config.tools_enabled);
        assert_eq!(app.outgoing_commands, vec![TuiCommand::Submit {
            text: "@notes.txt".into(), file_mentions: vec![],
        }]);
    }

    #[test]
    fn tui_end_to_end_file_picker_model_modal_reasoning_drawer_stream_and_cancel() {
        let dir = std::env::temp_dir().join(format!("alex-tui-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/shader.glsl"), "void main() {}\n").unwrap();

        let cfg = TuiConfig::with_defaults(
            dir.clone(),
            "alex".into(),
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

        // 4. Streaming reasoning + Ctrl+T drawer expansion + smooth line-by-line commit tick.
        app.handle_tui_event(TuiEvent::TurnStart { agent: "orchestrator".into(), turn: 1 });
        app.handle_tui_event(TuiEvent::ReasoningDelta {
            agent: "orchestrator".into(),
            turn: 1,
            delta: "Checking specular normal calculation\n".into(),
        });
        let folded = render_to_string(&app, 100, 12);
        assert!(folded.contains("thinking (37 chars)"), "collapsed drawer must show summary:\n{folded}");

        app.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL));
        assert!(app.reasoning_expanded);
        let expanded = render_to_string(&app, 100, 14);
        assert!(expanded.contains("Checking specular normal"), "expanded drawer must show live reasoning:\n{expanded}");

        // Stream content line-by-line and verify Codex bullet commit on tick.
        app.pending_scrollback.clear();
        app.handle_tui_event(TuiEvent::ContentDelta {
            agent: "orchestrator".into(),
            turn: 1,
            delta: "Fixed specular term.\nNext line partial".into(),
        });
        app.on_commit_tick();
        assert_eq!(app.pending_scrollback.len(), 1);
        let committed_line: String = app.pending_scrollback[0].spans.iter().map(|s| s.content.as_ref()).collect();
        assert!(committed_line.starts_with("• Fixed specular term."), "{committed_line}");
        let live_frame = render_to_string(&app, 100, 14);
        assert!(live_frame.contains("Next line partial"), "live tail must show partial line:\n{live_frame}");

        // 5. Ctrl+C while busy emits Cancel without quitting.
        app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(!app.quit);
        assert_eq!(app.outgoing_commands.pop(), Some(TuiCommand::Cancel));
        app.handle_tui_event(TuiEvent::RunCancelled);
        assert!(!app.busy);

        // 6. Tool diff + turn telemetry update width-aware footer cleanly without mid-word clipping.
        let (diff, _) = compute_unified_diff("src/shader.glsl", "void main() {}\n", "void main() { gl_FragColor = vec4(1.0); }\n", 20);
        app.handle_tui_event(TuiEvent::ToolEnd {
            agent: "orchestrator".into(),
            run_id: None,
            turn: 1,
            call_id: Some("e1".into()),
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
                cached_tokens_reported: true,
                cached_reported_prompt_tokens: None,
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
                ..TurnTiming::default()
            },
            tool_count: 1,
            finish_reason: Some("stop".into()),
        });
        let footer_frame = render_to_string(&app, 80, 6);
        assert!(footer_frame.contains("ttft 112ms"), "{footer_frame}");
        assert!(footer_frame.contains("96.4 t/s"), "{footer_frame}");
        assert!(footer_frame.contains("98%"), "{footer_frame}");
        assert!(!footer_frame.contains("thoug "), "footer must never clip mid-word:\n{footer_frame}");

        // 6b. When backend omits cached_tokens (`cached_tokens_reported == false`), footer must not
        //     fabricate a misleading `kv 0%`.
        app.handle_tui_event(TuiEvent::TurnEnd {
            agent: "orchestrator".into(),
            turn: 2,
            elapsed_ms: 400,
            usage: TokenUsage {
                prompt_tokens: 12_000,
                cached_tokens: 0,
                completion_tokens: 120,
                reasoning_tokens: 0,
                cached_tokens_reported: false,
                cached_reported_prompt_tokens: None,
            },
            timing: TurnTiming::default(),
            tool_count: 0,
            finish_reason: Some("stop".into()),
        });
        assert!(app.telemetry.kv_cache_pct().is_none());
        let unreported_footer = render_to_string(&app, 100, 6);
        assert!(
            !unreported_footer.contains("kv 0%"),
            "footer must not fabricate kv 0% when unreported:\n{unreported_footer}"
        );

        // 7. `/fast` enables speed mode on `alex`, shows badge in footer, then `/model` switching
        //    to `alex-eco` automatically turns `/fast` off to honor tier economics.
        for ch in "/fast on".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(app.config.fast);
        assert_eq!(app.outgoing_commands.pop(), Some(TuiCommand::SetFast(true)));
        let fast_footer = render_to_string(&app, 90, 6);
        assert!(fast_footer.contains("fast"), "footer should show fast badge:\n{fast_footer}");

        for ch in "/model".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(app.modal.is_some());
        for ch in "eco".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.config.model, "alex-eco");
        assert!(!app.config.fast, "switching to alex-eco must disable paid fast mode automatically");
        assert_eq!(app.outgoing_commands.pop(), Some(TuiCommand::SetFast(false)));
        assert_eq!(app.outgoing_commands.pop(), Some(TuiCommand::SetModel("alex-eco".into())));

        // Refusing `/fast on` while on `alex-eco` must keep `fast == false`.
        for ch in "/fast on".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(!app.config.fast);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn composite_tui_golden_width_fixtures_across_60_80_120_160_cols() {
        let dir = std::env::temp_dir().join(format!("alex-tui-composite-golden-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut cfg = TuiConfig::with_defaults(
            dir.clone(),
            "qwen4-35b-a3b".into(),
            ThinkingLevel::High,
            "https://llm.automagik.si/v1".into(),
        );
        cfg.max_conversation_width = Some(110);
        let idx = WorkspaceFileIndex::build_sync(dir.clone());
        let mut app = TuiApp::new(cfg, idx);
        app.pending_scrollback.clear();

        // Start a composite turn with Router metadata, 5 parallel workers (normal, Amber 78%, Red 86% handoff!),
        // and Visual Verifier reject -> approve history.
        app.busy = true;
        app.handle_tui_event(TuiEvent::RunStart { run_id: "run-1".into() });
        app.handle_tui_event(TuiEvent::RouterMeta {
            model: Some("qwen4-35b-a3b".into()),
            effort: Some("high".into()),
            escalated: true,
            spin_loop_cut: false,
        });
        app.handle_tui_event(TuiEvent::TurnStart {
            agent: "orchestrator".into(),
            turn: 4,
        });
        let orch_header: String = app
            .pending_scrollback
            .last()
            .unwrap()
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert!(
            orch_header.contains("● orchestrator [t4 · qwen4-35b-a3b@high]"),
            "organ-1 orchestrator turn header mismatch: {orch_header}"
        );

        app.handle_tui_event(TuiEvent::SubagentStart {
            id: "w-shader".into(),
            role: "code".into(),
            instance_id: Some("run-1-w-shader-1".into()),
            run_id: Some("run-1".into()),
        });
        app.handle_tui_event(TuiEvent::SubagentProgress {
            id: "w-shader".into(),
            instance_id: Some("run-1-w-shader-1".into()),
            run_id: Some("run-1".into()),
            turn: 3,
            max_turns: 12,
            model: Some("qwen4-swift".into()),
            effort: Some("high".into()),
            ctx_pct: 48,
            active_tool: Some("edit(scene.wgsl)".into()),
            handoff_pending: false,
        });
        app.handle_tui_event(TuiEvent::SubagentStart {
            id: "w-camera".into(),
            role: "code".into(),
            instance_id: Some("run-1-w-camera-2".into()),
            run_id: Some("run-1".into()),
        });
        app.handle_tui_event(TuiEvent::SubagentProgress {
            id: "w-camera".into(),
            instance_id: Some("run-1-w-camera-2".into()),
            run_id: Some("run-1".into()),
            turn: 6,
            max_turns: 8,
            model: Some("qwen4-swift".into()),
            effort: Some("low".into()),
            ctx_pct: 86,
            active_tool: Some("bash(cargo test)".into()),
            handoff_pending: true,
        });
        for extra_idx in 1..=3 {
            app.handle_tui_event(TuiEvent::SubagentStart {
                id: format!("w-extra-{extra_idx}"),
                role: "verify".into(),
                instance_id: Some(format!("run-1-w-extra-{extra_idx}")),
                run_id: Some("run-1".into()),
            });
        }

        // Record Visual Verifier reject -> approve band into scrollback.
        app.handle_tui_event(TuiEvent::VisualVerifier {
            turn: 4,
            decision: "reject".into(),
            rejects: 1,
            max_rejects: 1,
            detail: "specular clipped".into(),
        });
        app.handle_tui_event(TuiEvent::VisualVerifier {
            turn: 5,
            decision: "approve".into(),
            rejects: 1,
            max_rejects: 1,
            detail: "lighting calibrated".into(),
        });
        let scrollback_dump: String = app
            .pending_scrollback
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(scrollback_dump.contains("◈ verifier REJECTED [1/1 · t4]"), "{scrollback_dump}");
        assert!(scrollback_dump.contains("◈ verifier APPROVED [t5]"), "{scrollback_dump}");
        assert_eq!(app.telemetry.verifier_rejects, 1);
        assert_eq!(app.telemetry.verifier_approves, 1);

        // Attach TurnEnd telemetry with reported KV hit.
        app.handle_tui_event(TuiEvent::TurnEnd {
            agent: "orchestrator".into(),
            turn: 4,
            elapsed_ms: 900,
            usage: TokenUsage {
                prompt_tokens: 40_000,
                cached_tokens: 38_800,
                completion_tokens: 240,
                reasoning_tokens: 80,
                cached_tokens_reported: true,
                cached_reported_prompt_tokens: None,
            },
            timing: TurnTiming {
                wall_ms: 900,
                ttft_ms: Some(140),
                decode_tok_s: 94.2,
                ..TurnTiming::default()
            },
            tool_count: 1,
            finish_reason: Some("tool_calls".into()),
        });

        // Verify deterministic golden renders across all 4 target widths: 60 / 80 / 120 / 160 cols.
        for width in [60u16, 80, 120, 160] {
            app.set_width(width);
            if width >= 120 {
                assert_eq!(app.viewport_width, 110, "max_conversation_width must cap ultrawide wraps");
            } else {
                assert_eq!(app.viewport_width, usize::from(width));
            }
            let h = render::desired_viewport_height(&app, 30);
            let frame = render_to_string(&app, width, h);
            let lines: Vec<&str> = frame.lines().collect();
            assert_eq!(lines.len(), usize::from(h), "exact viewport height at width={width}");
            assert!(frame.contains("5 workers active"), "worker summary missing at width={width}:\n{frame}");
            assert!(frame.contains("[w-shader]"), "visible worker lane 1 missing at width={width}:\n{frame}");
            assert!(frame.contains("[w-camera]"), "visible worker lane 2 missing at width={width}:\n{frame}");
            assert!(frame.contains("86%"), "high-ctx worker % missing at width={width}:\n{frame}");
            assert!(frame.contains("handoff!"), "86% handoff badge missing at width={width}:\n{frame}");
            assert!(frame.contains("+1 more worker"), "overflow row (>4 workers) missing at width={width}:\n{frame}");
            let footer = lines.last().copied().unwrap_or("");
            assert!(footer.contains("qwen4-35b-a3b"), "model missing in footer at width={width}: {footer}");
            assert!(footer.contains("workers 5"), "worker count missing in footer at width={width}: {footer}");
            assert!(!footer.contains("thoug "), "mid-word clipping in footer at width={width}: {footer}");
            if width >= 120 {
                // Decode/cache stats only show while the reasoning drawer is open.
                assert!(!footer.contains("kv 97%"), "KV % must stay behind the reasoning drawer at width={width}: {footer}");
                app.reasoning_expanded = true;
                let drawer_frame = render_to_string(&app, width, render::desired_viewport_height(&app, 30));
                let drawer_footer = drawer_frame.lines().last().unwrap_or("");
                assert!(drawer_footer.contains("kv 97%"), "real KV % missing on wide footer at width={width}: {drawer_footer}");
                app.reasoning_expanded = false;
                assert!(frame.contains("qwen4-swift@high"), "model@effort missing on wide lane at width={width}:\n{frame}");
            }
        }

        // Ctrl+O compacts parallel worker lanes to a single summary row and toggles back cleanly.
        app.handle_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
        assert!(!app.lanes_expanded);
        let compact = render_to_string(&app, 100, render::desired_viewport_height(&app, 30));
        assert!(compact.contains("max ctx 86%"), "compact lane summary missing:\n{compact}");
        assert!(!compact.contains("[w-shader]"), "compact mode must collapse individual lanes:\n{compact}");
        app.handle_key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
        assert!(app.lanes_expanded);

        // CJK + combining-emoji (`❤️`) tool summary in a VISIBLE lane (#1) with real tool budget at
        // 60 cols must render the complete grapheme + ellipsis on a single row without overflowing!
        let prev_workers = std::mem::take(&mut app.active_subagents);
        app.handle_tui_event(TuiEvent::SubagentStart {
            id: "w-cjk".into(),
            role: "fix".into(),
            instance_id: Some("run-1-w-cjk-9".into()),
            run_id: Some("run-1".into()),
        });
        app.handle_tui_event(TuiEvent::SubagentProgress {
            id: "w-cjk".into(),
            instance_id: Some("run-1-w-cjk-9".into()),
            run_id: Some("run-1".into()),
            turn: 2,
            max_turns: 6,
            model: Some("qwen4-swift".into()),
            effort: Some("high".into()),
            ctx_pct: 55,
            active_tool: Some("edit(❤️❤️❤️日本語ファイル名テスト.rs)".into()),
            handoff_pending: false,
        });
        app.set_width(60);
        let narrow_h = render::desired_viewport_height(&app, 30);
        let narrow_frame = render_to_string(&app, 60, narrow_h);
        assert_eq!(narrow_frame.lines().count(), usize::from(narrow_h));
        let lane_rows: Vec<&str> = narrow_frame.lines().filter(|l| l.contains('▸')).collect();
        assert_eq!(lane_rows.len(), 1, "visible CJK/emoji worker lane must occupy exactly 1 row:\n{narrow_frame}");
        assert!(lane_rows[0].contains("edit(❤️"), "grapheme-clipped tool must appear on visible row:\n{}", lane_rows[0]);
        assert!(lane_rows[0].contains('…'), "truncated CJK/emoji tool must include ellipsis:\n{}", lane_rows[0]);
        assert!(unicode_width::UnicodeWidthStr::width(lane_rows[0].trim_end()) <= 60);
        app.active_subagents = prev_workers;

        // Parallel same-named tools (`read`) match strictly by call_id; unmatched call_id never removes a live tool!
        app.pending_scrollback.clear();
        app.handle_tui_event(TuiEvent::ToolStart {
            agent: "task:run-1-w-shader-1".into(),
            run_id: Some("run-1".into()),
            turn: 4,
            call_id: Some("tc-a".into()),
            name: "read".into(),
            summary: "read(src/a.wgsl)".into(),
        });
        app.handle_tui_event(TuiEvent::ToolStart {
            agent: "task:run-1-w-shader-1".into(),
            run_id: Some("run-1".into()),
            turn: 4,
            call_id: Some("tc-b".into()),
            name: "read".into(),
            summary: "read(src/b.wgsl)".into(),
        });
        // Unmatched explicit call_id must NOT remove tc-a or tc-b.
        app.handle_tui_event(TuiEvent::ToolEnd {
            agent: "task:run-1-w-shader-1".into(),
            run_id: Some("run-1".into()),
            turn: 4,
            call_id: Some("tc-stale".into()),
            name: "read".into(),
            elapsed_ms: 5,
            ok: true,
            output_bytes: 10,
            diff: None,
            png_summary: None,
            error: None,
        });
        assert_eq!(app.active_subagents.iter().find(|s| s.id == "w-shader").unwrap().active_tools.len(), 2);
        app.handle_tui_event(TuiEvent::ToolEnd {
            agent: "task:run-1-w-shader-1".into(),
            run_id: Some("run-1".into()),
            turn: 4,
            call_id: Some("tc-b".into()),
            name: "read".into(),
            elapsed_ms: 10,
            ok: true,
            output_bytes: 120,
            diff: None,
            png_summary: None,
            error: None,
        });
        let w_shader = app.active_subagents.iter().find(|s| s.id == "w-shader").unwrap();
        assert_eq!(w_shader.active_tool.as_deref(), Some("read(src/a.wgsl)"));
        let ended_line: String = app
            .pending_scrollback
            .last()
            .unwrap()
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert!(ended_line.contains("read(src/b.wgsl)"), "out-of-order parallel tool matched wrong call_id: {ended_line}");

        // Concurrent duplicate-ID workers (`task-1`) distinguish lanes strictly via instance_id!
        app.handle_tui_event(TuiEvent::SubagentStart {
            id: "task-1".into(),
            role: "batch-a".into(),
            instance_id: Some("run-1-task-1-a".into()),
            run_id: Some("run-1".into()),
        });
        app.handle_tui_event(TuiEvent::SubagentStart {
            id: "task-1".into(),
            role: "batch-b".into(),
            instance_id: Some("run-1-task-1-b".into()),
            run_id: Some("run-1".into()),
        });
        app.handle_tui_event(TuiEvent::SubagentEnd {
            id: "task-1".into(),
            instance_id: Some("run-1-task-1-b".into()),
            run_id: Some("run-1".into()),
            ok: true,
            turns: 1,
            elapsed_ms: 100,
            usage: TokenUsage::default(),
        });
        let remaining_task1: Vec<_> = app.active_subagents.iter().filter(|s| s.id == "task-1").collect();
        assert_eq!(remaining_task1.len(), 1);
        assert_eq!(remaining_task1[0].role, "batch-a", "completing instance b must keep instance a alive");

        // Out-of-order SubagentProgress before SubagentStart must upgrade role in place cleanly.
        app.handle_tui_event(TuiEvent::SubagentProgress {
            id: "w-early".into(),
            instance_id: Some("run-1-w-early-1".into()),
            run_id: Some("run-1".into()),
            turn: 1,
            max_turns: 4,
            model: Some("qwen4-swift".into()),
            effort: Some("high".into()),
            ctx_pct: 25,
            active_tool: None,
            handoff_pending: false,
        });
        app.handle_tui_event(TuiEvent::SubagentStart {
            id: "w-early".into(),
            role: "auditor".into(),
            instance_id: Some("run-1-w-early-1".into()),
            run_id: Some("run-1".into()),
        });
        let early_lanes: Vec<_> = app.active_subagents.iter().filter(|s| s.id == "w-early").collect();
        assert_eq!(early_lanes.len(), 1);
        assert_eq!(early_lanes[0].role, "auditor");
        assert_eq!(early_lanes[0].ctx_pct, 25);

        // RunComplete clears transient router flags; late progress from run-1 is rejected even after run-2 starts!
        app.handle_tui_event(TuiEvent::RouterMeta {
            model: Some("routed-heavy".into()),
            effort: Some("xhigh".into()),
            escalated: true,
            spin_loop_cut: true,
        });
        app.handle_tui_event(TuiEvent::RunComplete { turns: 5, wall_ms: 4200 });
        assert!(app.telemetry.active_router_model.is_none());
        assert!(app.telemetry.active_router_effort.is_none());
        assert!(!app.telemetry.router_escalated);
        assert!(!app.telemetry.router_spin_cut);
        app.busy = true;
        app.active_phase = "Working".into();
        app.handle_tui_event(TuiEvent::RunStart { run_id: "run-2".into() });
        app.pending_scrollback.clear();
        app.handle_tui_event(TuiEvent::SubagentProgress {
            id: "w-stale".into(),
            instance_id: Some("run-1-w-stale-1".into()),
            run_id: Some("run-1".into()),
            turn: 9,
            max_turns: 10,
            model: None,
            effort: None,
            ctx_pct: 90,
            active_tool: None,
            handoff_pending: true,
        });
        assert!(app.active_subagents.is_empty(), "run-2 must reject late SubagentProgress scoped to run-1");
        app.handle_tui_event(TuiEvent::ToolStart {
            agent: "task:run-1-w-stale-1".into(),
            run_id: Some("run-1".into()),
            turn: 9,
            call_id: Some("tc-old".into()),
            name: "bash".into(),
            summary: "bash(echo stale)".into(),
        });
        app.handle_tui_event(TuiEvent::ToolEnd {
            agent: "task:run-1-w-stale-1".into(),
            run_id: Some("run-1".into()),
            turn: 9,
            call_id: Some("tc-old".into()),
            name: "bash".into(),
            elapsed_ms: 5,
            ok: true,
            output_bytes: 5,
            diff: None,
            png_summary: None,
            error: None,
        });
        assert!(app.active_tools.is_empty(), "run-2 must reject late ToolStart from run-1 worker");
        assert_eq!(app.active_phase, "Working", "late ToolStart from run-1 must not overwrite run-2 phase");
        assert!(app.pending_scrollback.is_empty(), "run-2 must reject late ToolEnd scrollback from run-1 worker");
        app.handle_tui_event(TuiEvent::RunComplete { turns: 1, wall_ms: 10 });

        // `/thinking` independently clears stale effort AND router escalation/spin-cut flags.
        app.handle_tui_event(TuiEvent::RouterMeta {
            model: Some("routed-heavy".into()),
            effort: Some("xhigh".into()),
            escalated: true,
            spin_loop_cut: true,
        });
        for ch in "/thinking low".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(app.telemetry.active_router_effort.is_none());
        assert!(!app.telemetry.router_escalated);
        assert!(!app.telemetry.router_spin_cut);

        for ch in "/model alex-eco".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(app.telemetry.active_router_model.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn composite_tui_lane_focus_switching_mid_compaction_steering_diff_and_grouped_status() {
        let dir = std::env::temp_dir().join(format!("alex-tui-prt2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let idx = WorkspaceFileIndex::build_sync(dir.clone());
        let cfg = TuiConfig::with_defaults(
            dir.clone(),
            "alex".into(),
            ThinkingLevel::High,
            "https://llm.automagik.si/v1".into(),
        );
        let mut app = TuiApp::new(cfg, idx);
        app.set_width(100);

        // 1. Start a run with 2 parallel workers & stream worker output into bounded lane records.
        app.busy = true;
        app.handle_tui_event(TuiEvent::RunStart { run_id: "r1".into() });
        app.handle_tui_event(TuiEvent::SubagentStart {
            id: "w-shader".into(),
            role: "code".into(),
            instance_id: Some("r1-w-shader-1".into()),
            run_id: Some("r1".into()),
        });
        app.handle_tui_event(TuiEvent::SubagentStart {
            id: "w-camera".into(),
            role: "test".into(),
            instance_id: Some("r1-w-camera-2".into()),
            run_id: Some("r1".into()),
        });
        app.handle_tui_event(TuiEvent::ContentDelta {
            agent: "task:r1-w-shader-1".into(),
            turn: 1,
            delta: "compiled shader pass cleanly\n".into(),
        });
        app.handle_tui_event(TuiEvent::ContentDelta {
            agent: "task:r1-w-camera-2".into(),
            turn: 1,
            delta: "camera regression suite ok\n".into(),
        });

        // 2. Type an unsent composer draft, then cycle Ctrl+] across Orchestrator -> w-shader -> w-camera -> Orchestrator.
        for ch in "keep this draft intact".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        assert_eq!(app.composer.text(), "keep this draft intact");
        assert!(app.focused_lane.is_none());

        app.handle_key(KeyEvent::new(KeyCode::Char(']'), KeyModifiers::CONTROL));
        assert_eq!(app.focused_worker_lane().map(|l| l.id.as_str()), Some("w-shader"));
        assert_eq!(app.composer.text(), "keep this draft intact", "Ctrl+] must preserve composer draft");
        app.status_flash = None;
        // Even on a busy 10-row viewport with a 6-line draft and 6 worker lines, focused header & NEWEST line stay visible!
        for n in 1..=5 {
            app.handle_tui_event(TuiEvent::ContentDelta {
                agent: "task:r1-w-shader-1".into(),
                turn: 1,
                delta: format!("worker line {n}\n"),
            });
        }
        app.composer.set_text("d1\nd2\nd3\nd4\nd5\nd6".into());
        app.status_flash = None;
        for test_w in [60u16, 100u16] {
            let frame_shader = render_to_string(&app, test_w, 10);
            assert!(
                frame_shader.contains("focused [w-shader]"),
                "expected focused inspector on {test_w}x10 viewport w/ 6-line draft:\n{frame_shader}"
            );
            assert!(
                frame_shader.contains("worker line 5"),
                "expected NEWEST worker output line on {test_w}x10 viewport:\n{frame_shader}"
            );
            assert!(frame_shader.contains("[focus:w-shader]"));
        }
        app.composer.set_text("keep this draft intact".into());

        // Crossterm 0.29 Unix raw 0x1d (Ctrl+]) arrives as Ctrl+5 — must cycle identically!
        app.handle_key(KeyEvent::new(KeyCode::Char('5'), KeyModifiers::CONTROL));
        assert_eq!(app.focused_worker_lane().map(|l| l.id.as_str()), Some("w-camera"));
        assert_eq!(app.composer.text(), "keep this draft intact");

        app.handle_key(KeyEvent::new(KeyCode::Char(']'), KeyModifiers::CONTROL));
        assert!(app.focused_lane.is_none());
        assert_eq!(app.composer.text(), "keep this draft intact");

        // Duplicate logical IDs disambiguate via (key=...) in `/lanes`.
        app.handle_tui_event(TuiEvent::SubagentStart {
            id: "w-camera".into(),
            role: "test-2".into(),
            instance_id: Some("r1-w-camera-3".into()),
            run_id: Some("r1".into()),
        });
        app.pending_scrollback.clear();
        app.composer.clear();
        for ch in "/lanes".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        let lanes_dump: String = app
            .pending_scrollback
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(lanes_dump.contains("(key=r1-w-camera-2)") && lanes_dump.contains("(key=r1-w-camera-3)"), "missing duplicate disambiguator:\n{lanes_dump}");

        // Complete run; worker lane history remains inspectable via `/lanes w-camera` until next submit or `/clear`.
        app.handle_tui_event(TuiEvent::SubagentEnd {
            id: "w-shader".into(),
            instance_id: Some("r1-w-shader-1".into()),
            run_id: Some("r1".into()),
            ok: true,
            turns: 2,
            elapsed_ms: 800,
            usage: TokenUsage::default(),
        });
        app.handle_tui_event(TuiEvent::RunComplete { turns: 2, wall_ms: 900 });
        for ch in "/lanes w-camera".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.focused_worker_lane().map(|l| l.id.as_str()), Some("w-camera"));

        // 3. Usage-less turn after a measured turn resets KV cache reporting to `kv=n/a`.
        app.handle_tui_event(TuiEvent::TurnEnd {
            agent: "orchestrator".into(),
            turn: 1,
            elapsed_ms: 100,
            usage: TokenUsage {
                prompt_tokens: 1000,
                cached_tokens: 800,
                cached_tokens_reported: true,
                cached_reported_prompt_tokens: Some(1000),
                completion_tokens: 50,
                reasoning_tokens: 0,
            },
            timing: TurnTiming::default(),
            tool_count: 0,
            finish_reason: Some("stop".into()),
        });
        assert!(app.telemetry.kv_cache_pct().is_some());
        app.handle_tui_event(TuiEvent::TurnEnd {
            agent: "orchestrator".into(),
            turn: 2,
            elapsed_ms: 100,
            usage: TokenUsage::default(),
            timing: TurnTiming::default(),
            tool_count: 0,
            finish_reason: Some("stop".into()),
        });
        assert!(app.telemetry.kv_cache_pct().is_none(), "usage-less turn must reset stale KV percentage");

        app.pending_scrollback.clear();
        for ch in "/status".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        let status_dump: String = app
            .pending_scrollback
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(status_dump.contains("[Model / Router]"), "missing Model/Router section:\n{status_dump}");
        assert!(status_dump.contains("[Context / KV]") && status_dump.contains("kv=n/a"));
        assert!(status_dump.contains("[Workers]") && status_dump.contains("focus=w-camera"));
        assert!(status_dump.contains("[Verifier]"));

        // 4. `/diff` dispatches TuiCommand::Diff and DiffOutput renders cleanly into scrollback.
        app.outgoing_commands.clear();
        for ch in "/diff".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(app.outgoing_commands.last(), Some(TuiCommand::Diff)));
        app.pending_scrollback.clear();
        app.handle_tui_event(TuiEvent::DiffOutput {
            summary: "4 diff lines (excluding .alex-scratch/)".into(),
            diff: "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n".into(),
        });
        let diff_dump: String = app
            .pending_scrollback
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(diff_dump.contains("/diff") && diff_dump.contains("+new"));

        // 5a. Manual `/compact` -> Ctrl+D must NOT quit, Esc cancels cleanly, and `/compact` -> `/clear`
        //     rejects delayed CompactionStarted from the cleared compaction_id.
        app.outgoing_commands.clear();
        for ch in "/compact".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        let cid1 = match app.outgoing_commands.last() {
            Some(TuiCommand::Compact { compaction_id }) => *compaction_id,
            other => panic!("expected Compact command, got {other:?}"),
        };
        assert!(app.compacting);
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL));
        assert!(!app.quit, "Ctrl+D must not quit during manual compaction");
        app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(!app.compacting);
        assert!(matches!(app.outgoing_commands.last(), Some(TuiCommand::Cancel)));
        // Delayed CompactionStarted for cancelled cid1 must be ignored!
        app.handle_tui_event(TuiEvent::CompactionStarted {
            compaction_id: Some(cid1),
            reason: "manual /compact".into(),
        });
        assert!(!app.compacting, "stale CompactionStarted must not re-wedge compacting");

        // 5b. Manual `/compact` steering queue -> auto-submits when scoped Compaction finishes.
        app.outgoing_commands.clear();
        for ch in "/compact".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        let cid2 = match app.outgoing_commands.pop() {
            Some(TuiCommand::Compact { compaction_id }) => compaction_id,
            other => panic!("expected Compact command, got {other:?}"),
        };
        app.handle_tui_event(TuiEvent::CompactionStarted {
            compaction_id: Some(cid2),
            reason: "manual /compact".into(),
        });
        // Delayed CompactionCancelled for old cid1 MUST NOT clear active cid2!
        app.handle_tui_event(TuiEvent::CompactionCancelled { compaction_id: cid1 });
        assert!(app.compacting && app.active_compaction_id == Some(cid2), "late cancel from cid1 must not clobber cid2");
        for ch in "steer after compact".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.queued_steering.len(), 1);
        assert!(app.outgoing_commands.is_empty(), "must wait for compaction before submitting steering");
        app.handle_tui_event(TuiEvent::Compaction {
            compaction_id: Some(cid2),
            stage: "stage2_summary".into(),
            before_tokens: 90_000,
            after_tokens: 22_000,
            reason: "manual /compact".into(),
        });
        assert!(!app.compacting);
        assert!(app.queued_steering.is_empty());
        assert!(app.busy);
        assert!(matches!(
            app.outgoing_commands.as_slice(),
            [TuiCommand::Submit { text, .. }] if text == "steer after compact"
        ));

        // 5c. Automatic mid-turn compaction (busy == true) forwards steering via TuiCommand::Steer
        //     immediately and CompactionFinished clears compacting even on no-op compaction.
        app.outgoing_commands.clear();
        app.handle_tui_event(TuiEvent::CompactionStarted {
            compaction_id: None,
            reason: "radix_proactive".into(),
        });
        assert!(app.compacting);
        for ch in "focus on tests next".chars() {
            app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(
            app.outgoing_commands.as_slice(),
            [TuiCommand::Steer { text, .. }] if text == "focus on tests next"
        ));
        app.handle_tui_event(TuiEvent::CompactionFinished { compaction_id: None });
        assert!(!app.compacting, "CompactionFinished must clear compacting on no-op compaction");
        // SteeringRejected restores unsent text into composer so user input is never lost.
        app.composer.clear();
        app.handle_tui_event(TuiEvent::SteeringRejected {
            text: "preserve my rejected steer".into(),
            reason: "steering queue full (4 max)".into(),
        });
        assert_eq!(app.composer.text(), "preserve my rejected steer");

        let _ = fs::remove_dir_all(&dir);
    }
}
