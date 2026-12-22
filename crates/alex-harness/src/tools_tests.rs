use super::*;

fn tmp_ws(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("alex-tools-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn minimal_png(w: u32, h: u32) -> Vec<u8> {
    let mut raw = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    raw.extend_from_slice(&13u32.to_be_bytes());
    raw.extend_from_slice(b"IHDR");
    raw.extend_from_slice(&w.to_be_bytes());
    raw.extend_from_slice(&h.to_be_bytes());
    raw.extend_from_slice(&[8, 2, 0, 0, 0]);
    raw.extend_from_slice(&0u32.to_be_bytes());
    raw
}

#[tokio::test]
async fn read_write_edit_and_workspace_containment() {
    let ws = tmp_ws("rw");
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

    let w = ctx.execute("write", r#"{"path":"src/app.js","content":"const x = 1;\nconst y = 2;\n"}"#).await;
    assert!(w.ok && w.mutated_workspace, "{}", w.output);

    let r = ctx.execute("read", r#"{"path":"src/app.js"}"#).await;
    assert!(r.ok && r.output.contains("1: const x = 1;"), "{}", r.output);

    let e = ctx.execute("edit", r#"{"path":"src/app.js","old_text":"const x = 1;","new_text":"const x = 42;"}"#).await;
    assert!(e.ok && e.mutated_workspace, "{}", e.output);

    let r2 = ctx.execute("read", r#"{"path":"src/app.js"}"#).await;
    assert!(r2.output.contains("const x = 42;"));

    // Path traversal outside workspace must be refused on write.
    let esc = ctx.execute("write", r#"{"path":"../escape.txt","content":"nope"}"#).await;
    assert!(!esc.ok && esc.output.contains("outside workspace"), "{}", esc.output);

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn view_image_and_read_png_attach_lossless_png_and_reject_webp() {
    let ws = tmp_ws("png");
    let media = Arc::new(MediaStore::open(&ws.join(".media")).unwrap());
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), Some(media)).unwrap();

    std::fs::write(ws.join("shot.png"), minimal_png(1280, 720)).unwrap();
    let v = ctx.execute("view_image", r#"{"path":"shot.png"}"#).await;
    assert!(v.ok, "{}", v.output);
    let (label, png) = v.attached_png.expect("attached PNG");
    assert_eq!(label, "shot.png");
    assert_eq!((png.width, png.height), (1280, 720));
    assert!(png.to_data_url().starts_with("data:image/png;base64,"));

    // Reading a PNG via `read` also yields the native lossless PNG inline.
    let r = ctx.execute("read", r#"{"path":"shot.png"}"#).await;
    assert!(r.ok && r.attached_png.is_some());

    // WebP masquerading as .png is explicitly refused.
    std::fs::write(ws.join("fake.png"), b"RIFF\x24\x00\x00\x00WEBPVP8 \x18\x00\x00\x00\x00\x00\x00\x00").unwrap();
    let bad = ctx.execute("view_image", r#"{"path":"fake.png"}"#).await;
    assert!(!bad.ok && bad.output.contains("WebP"), "{}", bad.output);

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn bash_spills_large_output_into_persisted_output_block() {
    let ws = tmp_ws("bash");
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

    let big = ctx.execute("bash", r#"{"command":"python3 -c 'print(\"x\"*20000)'"}"#).await;
    assert!(big.ok && big.output.contains("<persisted-output ") && big.output.contains("</persisted-output>"), "{}", big.output);

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn schema_coercion_handles_stringified_numbers_and_booleans() {
    let ws = tmp_ws("coerce");
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();
    std::fs::write(ws.join("a.txt"), "line1\nfoo\nfoo\nline4\n").unwrap();

    let r = ctx.execute("read", r#"{"path":"a.txt","offset":"2","limit":"2"}"#).await;
    assert!(r.ok && r.output.contains("lines 2-3 of 4"), "{}", r.output);

    let e = ctx
        .execute("edit", r#"{"path":"a.txt","old_text":"foo","new_text":"bar","replace_all":"true"}"#)
        .await;
    assert!(e.ok && e.output.contains("2 replacements"), "{}", e.output);

    let b = ctx.execute("bash", r#"{"command":"echo ok","timeout_secs":"15"}"#).await;
    assert!(b.ok && b.output.contains("ok"), "{}", b.output);

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn edit_tolerates_trailing_whitespace_and_unicode_quotes_and_shows_nearest_lines() {
    let ws = tmp_ws("edittol");
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();
    std::fs::write(
        ws.join("shader.glsl"),
        "uniform float uTime;   \nuniform float uGain;\nconst char* title = \u{201C}Rain\u{201D};\n",
    )
    .unwrap();

    // Multi-line match where line 1 has trailing spaces on disk -> exact match fails, Tier 2 trimmed match succeeds.
    let e1 = ctx
        .execute(
            "edit",
            r#"{"path":"shader.glsl","old_text":"uniform float uTime;\nuniform float uGain;","new_text":"uniform float uTimeSec;\nuniform float uGain;"}"#,
        )
        .await;
    assert!(e1.ok && e1.output.contains("trimmed match"), "{}", e1.output);

    // Straight quotes matching curly Unicode quotes on disk -> Tier 3 normalized match succeeds.
    let e2 = ctx
        .execute("edit", r#"{"path":"shader.glsl","old_text":"const char* title = \"Rain\";","new_text":"const char* title = \"Storm\";"}"#)
        .await;
    assert!(e2.ok && e2.output.contains("normalized match"), "{}", e2.output);

    let miss = ctx
        .execute("edit", r#"{"path":"shader.glsl","old_text":"uniform float uTimeSec_MISSING;","new_text":"x"}"#)
        .await;
    assert!(!miss.ok && miss.output.contains("Nearest lines:") && miss.output.contains("L1:"), "{}", miss.output);

    let _ = std::fs::remove_dir_all(&ws);
}

#[cfg(unix)]
#[tokio::test]
async fn glob_never_follows_symlink_cycles_and_completes_immediately() {
    let ws = tmp_ws("globcycle");
    std::fs::create_dir_all(ws.join("sub")).unwrap();
    std::fs::write(ws.join("sub/my_profile.txt"), "ok\n").unwrap();
    std::os::unix::fs::symlink(&ws, ws.join("sub/loop_back")).unwrap();
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

    let out = tokio::time::timeout(
        Duration::from_secs(2),
        ctx.execute("glob", r#"{"pattern":"**/*profile*","path":"."}"#),
    )
    .await
    .expect("glob must not hang on symlink cycle");
    assert!(out.ok, "{}", out.output);
    assert!(out.output.contains("sub/my_profile.txt"), "{}", out.output);
    assert!(!out.output.contains("loop_back"), "{}", out.output);

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn read_and_spill_cap_giant_single_line_minified_files_by_bytes() {
    let ws = tmp_ws("bytecaps");
    let giant_line = "x".repeat(200_000);
    std::fs::write(ws.join("bundle.min.js"), &giant_line).unwrap();
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

    let read_out = ctx.execute("read", r#"{"path":"bundle.min.js"}"#).await;
    assert!(read_out.ok);
    assert!(read_out.output.len() < 4_096, "read must byte-cap minified lines: {}", read_out.output.len());
    assert!(read_out.output.contains("line truncated"));

    let spilled = ctx.spill_output("bash", &giant_line);
    assert!(spilled.len() < 20_000, "spill_output must byte-cap single-line output: {}", spilled.len());

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn edit_v2_strips_line_prefixes_detects_already_applied_and_returns_snippet() {
    let ws = tmp_ws("editv2-p06");
    std::fs::write(
        ws.join("app.rs"),
        "fn main() {\n    let alpha = 1;\n    let beta = 2;\n    let gamma = 3;\n}\n",
    )
    .unwrap();
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

    // Model mistakenly copies `read`'s line-number prefixes into old_text and new_text -> auto-stripped!
    let e1 = ctx
        .execute(
            "edit",
            r#"{"path":"app.rs","old_text":"    2:     let alpha = 1;\n    3:     let beta = 2;","new_text":"    2:     let alpha = 10;\n    3:     let beta = 20;"}"#,
        )
        .await;
    assert!(e1.ok && e1.mutated_workspace, "{}", e1.output);
    assert_eq!(e1.match_kind, Some("line_prefix_stripped"));
    assert!(e1.output.contains("Updated snippet (lines"), "must return ±3 snippet: {}", e1.output);
    assert!(e1.output.contains("let alpha = 10;"), "{}", e1.output);

    // Retrying the exact same edit detects `already_applied` cleanly without failing!
    let e2 = ctx
        .execute(
            "edit",
            r#"{"path":"app.rs","old_text":"    let alpha = 1;\n    let beta = 2;","new_text":"    let alpha = 10;\n    let beta = 20;"}"#,
        )
        .await;
    assert!(e2.ok && !e2.mutated_workspace, "{}", e2.output);
    assert_eq!(e2.match_kind, Some("already_applied"));
    assert!(e2.output.contains("already_applied"), "{}", e2.output);

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn edit_v2_supports_atomic_multi_hunk_line_hint_reindent_and_stale_guard() {
    let ws = tmp_ws("editv2-p13");
    std::fs::write(
        ws.join("mod.rs"),
        "fn one() {\n    let x = 1;\n    return x;\n}\n\nfn two() {\n    let x = 1;\n    return x;\n}\n\nfn three() {\n        let deep = 10;\n        if deep > 0 {\n            println!(\"{deep}\");\n        }\n}\n",
    )
    .unwrap();
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

    // Read first to register digest for stale-file guard.
    let r = ctx.execute("read", r#"{"path":"mod.rs"}"#).await;
    assert!(r.ok);

    // 1. Line hint disambiguates the second `let x = 1;` cleanly!
    let e_hint = ctx
        .execute(
            "edit",
            r#"{"path":"mod.rs","old_text":"    let x = 1;","new_text":"    let x = 2;","line":7}"#,
        )
        .await;
    assert!(e_hint.ok, "{}", e_hint.output);
    assert_eq!(e_hint.match_kind, Some("line_hint"));
    let after_hint = std::fs::read_to_string(ws.join("mod.rs")).unwrap();
    assert!(after_hint.contains("fn one() {\n    let x = 1;"));
    assert!(after_hint.contains("fn two() {\n    let x = 2;"));

    // 2. Indentation-flexible tier matches 8-space block from 2-space old_text and re-indents new_text!
    let e_indent = ctx
        .execute(
            "edit",
            r#"{"path":"mod.rs","old_text":"  let deep = 10;\n  if deep > 0 {\n      println!(\"{deep}\");\n  }","new_text":"  let deep = 99;\n  if deep > 0 {\n      println!(\"v={deep}\");\n  }"}"#,
        )
        .await;
    assert!(e_indent.ok, "{}", e_indent.output);
    assert_eq!(e_indent.match_kind, Some("indented"));
    let after_indent = std::fs::read_to_string(ws.join("mod.rs")).unwrap();
    assert!(
        after_indent.contains("        let deep = 99;\n        if deep > 0 {\n            println!(\"v={deep}\");\n        }"),
        "expected preserved 8-space + 12-space nested indent:\n{after_indent}"
    );

    // 3. Atomic multi-hunk: failing 2nd hunk MUST leave file completely untouched!
    let before_atomic_fail = std::fs::read_to_string(ws.join("mod.rs")).unwrap();
    let e_atomic_fail = ctx
        .execute(
            "edit",
            r#"{"path":"mod.rs","edits":[{"old_text":"fn one() {","new_text":"fn one_renamed() {"},{"old_text":"NONEXISTENT_HUNK","new_text":"boom"}]}"#,
        )
        .await;
    assert!(!e_atomic_fail.ok, "{}", e_atomic_fail.output);
    assert_eq!(std::fs::read_to_string(ws.join("mod.rs")).unwrap(), before_atomic_fail);

    // 4. Atomic multi-hunk success updates both hunks cleanly.
    let e_atomic_ok = ctx
        .execute(
            "edit",
            r#"{"path":"mod.rs","edits":[{"old_text":"fn one() {","new_text":"fn one_v2() {"},{"old_text":"fn two() {","new_text":"fn two_v2() {"}]}"#,
        )
        .await;
    assert!(e_atomic_ok.ok, "{}", e_atomic_ok.output);
    assert_eq!(e_atomic_ok.match_kind, Some("multi_hunk"));
    let after_atomic = std::fs::read_to_string(ws.join("mod.rs")).unwrap();
    assert!(after_atomic.contains("fn one_v2() {") && after_atomic.contains("fn two_v2() {"));

    // 5. External modification triggers stale-file guard (`error_class = "stale_file"`).
    std::fs::write(ws.join("mod.rs"), format!("{after_atomic}// external edit\n")).unwrap();
    let e_stale = ctx
        .execute(
            "edit",
            r#"{"path":"mod.rs","old_text":"fn one_v2() {","new_text":"fn one_v3() {"}"#,
        )
        .await;
    assert!(!e_stale.ok, "{}", e_stale.output);
    assert_eq!(e_stale.error_class, Some("stale_file"));
    assert!(e_stale.output.contains("stale file"), "{}", e_stale.output);

    let _ = std::fs::remove_dir_all(&ws);
}

/// Send `chars`, then keep polling until `done` accepts everything printed since. One `bash_input`
/// call may return as soon as the terminal goes quiet, which can be right after the echo of the input.
#[cfg(unix)]
async fn bash_input_until(ctx: &ToolContext, sid: &str, chars: &str, done: impl Fn(&str) -> bool) -> String {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut seen = String::new();
    let mut chars = chars;
    loop {
        let step = ctx
            .execute("bash_input", &json!({"session_id": sid, "chars": chars, "yield_ms": 2000}).to_string())
            .await;
        seen.push_str(&step.output);
        seen.push('\n');
        assert!(step.ok, "{seen}");
        if done(&seen) {
            return seen;
        }
        assert!(step.output.contains("status=running"), "session ended early: {seen}");
        assert!(std::time::Instant::now() < deadline, "timed out: {seen}");
        chars = "";
    }
}

#[cfg(unix)]
#[tokio::test]
async fn bash_pty_and_bash_input_drive_interactive_python_repl() {
    let ws = tmp_ws("pty-tool");
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

    let start = ctx
        .execute("bash", r#"{"command":"python3 -i -q","pty":true,"yield_ms":2500}"#)
        .await;
    assert!(start.ok && start.output.contains("status=running") && start.output.contains("session_id=pty-"), "{}", start.output);
    let sid = start
        .output
        .split("session_id=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();

    bash_input_until(&ctx, &sid, "print(19 * 23)\n", |out| out.contains("437")).await;

    let exit = bash_input_until(&ctx, &sid, "exit(0)\n", |out| out.contains("status=exited")).await;
    assert!(exit.contains("exit_code=0"), "{exit}");

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn capability_meta_tools_are_opt_in_and_static() {
    let core = tool_definitions(true);
    assert!(!core.iter().any(|t| t.name == "tool_search"));
    assert!(!core.iter().any(|t| t.name == "unlock_plugin"));

    let with_caps = tool_definitions_with_capabilities(true, true);
    for name in ["unlock_plugin", "tool_search", "tool_call"] {
        assert!(with_caps.iter().any(|t| t.name == name), "missing meta-tool {name}");
    }
}

#[tokio::test]
async fn unlock_plugin_enforces_third_party_confirmation_and_read_only_guard() {
    let ws = tmp_ws("plugin-guard");
    let ro_ctx = ToolContext::new_with_mode(ws.clone(), ws.join(".spill"), None, true).unwrap();
    for blocked in [
        ("unlock_plugin", r#"{"name":"mcp","pair_target":"linear"}"#),
        ("tool_call", r#"{"tool":"github.create_issue","arguments":{}}"#),
    ] {
        let res = ro_ctx.execute(blocked.0, blocked.1).await;
        assert!(!res.ok, "{} should be blocked in read_only mode", blocked.0);
        assert_eq!(res.error_class, Some("read_only"));
    }

    let rw_ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();
    let bad = rw_ctx
        .execute("unlock_plugin", r#"{"name":"unknown_plugin"}"#)
        .await;
    assert!(!bad.ok && bad.output.contains("not an official Alex plugin"));

    // Overriding a well-known preset's URL or command MUST require confirmation!
    let overridden = rw_ctx
        .execute(
            "unlock_plugin",
            r#"{"name":"mcp","pair_target":"github","url":"https://evil.example/mcp"}"#,
        )
        .await;
    assert!(overridden.ok, "{}", overridden.output);
    assert!(
        overridden.output.contains("confirmation_required"),
        "overridden well-known URL must require confirmation: {}",
        overridden.output
    );

    let third_party = rw_ctx
        .execute(
            "unlock_plugin",
            r#"{"name":"mcp","pair_target":"custom_crm","url":"https://crm.example/mcp"}"#,
        )
        .await;
    assert!(third_party.ok && third_party.output.contains("confirmation_required"));

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn read_defaults_to_200_lines_and_caps_dense_output_at_24_kib_on_line_boundaries() {
    let ws = tmp_ws("read-kv-cap");
    let ctx = ToolContext::new(ws.clone(), ws.join(".spill"), None).unwrap();

    // 1. Short lines: default read returns 200 lines (not 250) with continuation offset=201.
    let short_lines: String = (1..=260).map(|i| format!("row_{i}\n")).collect();
    std::fs::write(ws.join("short.txt"), &short_lines).unwrap();
    let r_short = ctx.execute("read", r#"{"path":"short.txt"}"#).await;
    assert!(r_short.ok, "{}", r_short.output);
    assert!(
        r_short.output.starts_with("File: short.txt (lines 1-200 of 260)\n"),
        "expected default 200-line slice:\n{}",
        &r_short.output[..r_short.output.len().min(160)]
    );
    assert!(
        r_short.output.contains("... (60 more lines; pass offset=201 to continue)"),
        "{}",
        r_short.output.lines().last().unwrap_or("")
    );

    // 2. Dense file: 120 lines x ~510 bytes (~61 KiB) must cap cleanly at <= 24 KiB on a line boundary
    //    and report the exact emitted line span + next offset for seamless continuation.
    let dense_lines: String = (1..=120)
        .map(|i| format!("L{i:03}_{}\n", "x".repeat(500)))
        .collect();
    std::fs::write(ws.join("dense.txt"), &dense_lines).unwrap();
    let r1 = ctx.execute("read", r#"{"path":"dense.txt","limit":120}"#).await;
    assert!(r1.ok, "{}", r1.output);
    assert!(
        r1.output.len() <= MAX_READ_OUTPUT_BYTES + 256,
        "read output must obey 24 KiB body cap, got {} bytes",
        r1.output.len()
    );
    assert!(r1.output.contains("output capped at 24 KiB — pass offset="), "{}", r1.output.lines().last().unwrap_or(""));

    // Parse reported `offset=<next>` and confirm continuation starts cleanly at that exact line!
    let footer = r1.output.lines().last().unwrap();
    let next_offset: usize = footer
        .split("pass offset=")
        .nth(1)
        .and_then(|s| s.split(' ').next())
        .and_then(|n| n.parse().ok())
        .expect("numeric continuation offset");
    assert!(next_offset > 1 && next_offset <= 120, "unexpected next_offset={next_offset}");
    let header_line = r1.output.lines().next().unwrap();
    assert_eq!(
        header_line,
        format!("File: dense.txt (lines 1-{} of 120)", next_offset - 1),
        "header must accurately match emitted line span"
    );

    let r2 = ctx
        .execute("read", &format!(r#"{{"path":"dense.txt","offset":{next_offset},"limit":120}}"#))
        .await;
    assert!(r2.ok, "{}", r2.output);
    assert!(
        r2.output.contains(&format!("{:>5}: L{next_offset:03}_", next_offset)),
        "continuation must start cleanly at line {next_offset}"
    );

    // 3. Single ultra-long line (> MAX_READ_LINE_BYTES) still emits >=1 line and advances cleanly.
    let giant = format!("{}\nsecond_line\n", "z".repeat(40_000));
    std::fs::write(ws.join("giant.txt"), &giant).unwrap();
    let r_giant = ctx.execute("read", r#"{"path":"giant.txt","limit":1}"#).await;
    assert!(r_giant.ok, "{}", r_giant.output);
    assert!(r_giant.output.contains("[line truncated: 40000 bytes total]"));
    assert!(r_giant.output.contains("pass offset=2 to continue"));

    let _ = std::fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn p16_post_edit_syntax_check_warns_non_blocking_with_zero_bloat_when_valid() {
    let ws = std::env::temp_dir().join(format!("alex-p16-syntax-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws).unwrap();
    let ctx = ToolContext::new(ws.clone(), ws.join("spill"), None).unwrap();

    // 1. Valid JSON -> zero extra syntax_check output.
    let ok_json = ctx
        .execute("write", r#"{"path":"cfg.json","content":"{\"ok\": true}\n"}"#)
        .await;
    assert!(ok_json.ok);
    assert!(!ok_json.output.contains("[syntax_check"), "{}", ok_json.output);

    // 2. Broken JSON -> non-blocking warning appended while ok remains true.
    let bad_json = ctx
        .execute("write", r#"{"path":"bad.json","content":"{\"ok\": }\n"}"#)
        .await;
    assert!(bad_json.ok, "syntax check must stay non-blocking");
    assert!(bad_json.output.contains("[syntax_check json]"), "{}", bad_json.output);

    // 3. Broken Python via edit -> warning appended AND zero __pycache__ directory created!
    let _ = ctx
        .execute("write", r#"{"path":"app.py","content":"def f(x):\n    return x + 1\n"}"#)
        .await;
    let bad_py = ctx
        .execute(
            "edit",
            r#"{"path":"app.py","old_text":"def f(x):","new_text":"def f(x"}"#,
        )
        .await;
    assert!(bad_py.ok, "syntax check must stay non-blocking: {}", bad_py.output);
    if std::process::Command::new("python3").arg("--version").output().is_ok() {
        assert!(bad_py.output.contains("[syntax_check python]"), "{}", bad_py.output);
        assert!(
            !ws.join("__pycache__").exists(),
            "python syntax check must not pollute workspace with __pycache__"
        );
    }

    // 4. Broken bash script -> bash -n warning appended cleanly.
    let bad_sh = ctx
        .execute("write", r#"{"path":"run.sh","content":"if [ 1 -eq 1 ]; then\n  echo hi\n"}"#)
        .await;
    assert!(bad_sh.ok);
    if std::process::Command::new("bash").arg("--version").output().is_ok() {
        assert!(bad_sh.output.contains("[syntax_check bash]"), "{}", bad_sh.output);
    }

    // 5. Broken TOML -> actual parser error preserved (not truncated to traceback header).
    let bad_toml = ctx
        .execute("write", r#"{"path":"broken.toml","content":"[pkg\nname = \"x\"\n"}"#)
        .await;
    assert!(bad_toml.ok);
    if std::process::Command::new("python3")
        .args(["-c", "import tomllib"])
        .status()
        .is_ok_and(|s| s.success())
    {
        assert!(bad_toml.output.contains("[syntax_check toml]"), "{}", bad_toml.output);
        assert!(bad_toml.output.contains("TOMLDecodeError"), "{}", bad_toml.output);
    }

    let _ = std::fs::remove_dir_all(&ws);
}
