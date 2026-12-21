//! Structured system prompt builder, prefix-cache-safe `prompt-context-order`,
//! and `REATTACH_BOUNDARY` marker for volatile PNG attachments.
//!
//! Key invariants (from Qwen4 empirical traces & audit 03/05):
//! 1. **Byte-identical system prompt across workspaces:** workspace path, OS, and project
//!    instruction files (`AGENTS.md`, `QWEN.md`, `CLAUDE.md`) live in the FIRST user message
//!    rather than mutating message[0], maximizing SGLang RadixAttention prefix-cache hits.
//! 2. **`prompt-context-order` (`format_user_turn_with_context`):** injected environment,
//!    gate feedback, or reminder blocks ALWAYS precede the primary user instruction identically
//!    across turns (prevents Qwen #16259 "no task received" while preserving prefix cache).
//! 3. **`REATTACH_BOUNDARY`:** volatile inline PNG attachments sit strictly behind a trailing
//!    boundary marker so pruning/re-attaching images never invalidates the text prefix cache.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Trailing delimiter placed immediately ahead of volatile inline PNG attachments.
pub const REATTACH_BOUNDARY: &str = "<!-- ALEX_REATTACH_BOUNDARY -->";

const INSTRUCTION_FILES: &[&str] = &["AGENTS.md", "QWEN.md", "CLAUDE.md"];
const MAX_INSTRUCTION_FILE_BYTES: usize = 16 * 1024;

/// Max bytes read from a `SYSTEM.md` override file before truncation.
const MAX_SYSTEM_FILE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct PromptProfile {
    pub enable_tools: bool,
    pub enable_subagents: bool,
    pub visual_qc: bool,
    pub has_completion_gate: bool,
}

/// Resolve the canonical Alex home directory (`$ALEX_DIR`):
/// 1. `$ALEX_DIR` (if non-empty, tilde-expanded)
/// 2. Legacy `$ALEX_HOME` / `$HOME/.alex` via `alex_agentd::auth::alex_home_dir()`
pub fn resolve_alex_dir() -> Option<PathBuf> {
    if let Some(raw) = std::env::var_os("ALEX_DIR") {
        let s = raw.to_string_lossy();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(expand_tilde_path(trimmed));
        }
    }
    alex_agentd::auth::alex_home_dir()
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    if raw == "~"
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

/// Resolve the effective system prompt (`message[0]`) with canonical `SOUL.md`:
/// 1. Explicit CLI override (`--system` / `--system-file`)
/// 2. Project `<workspace>/.alex/SYSTEM.md` CLI override (skipped when `ALEX_POLICY_LOCKED=1`)
/// 3. Global `<alex_dir>/SYSTEM.md` override (when explicitly present)
/// 4. Canonical persona `<alex_dir>/repo/SOUL.md` (or `<alex_dir>/SOUL.md`)
/// 5. Embedded model-agnostic Core default (`build_system_prompt`)
pub fn resolve_system_prompt(
    workspace: &Path,
    explicit_override: Option<&str>,
    profile: PromptProfile,
) -> String {
    let global_home = resolve_alex_dir();
    resolve_system_prompt_with_alex_dir(workspace, global_home.as_deref(), explicit_override, profile)
}

/// Resolve the effective system prompt using an explicit `$ALEX_DIR` root (e.g., from `alex-serve`).
pub fn resolve_system_prompt_with_alex_dir(
    workspace: &Path,
    alex_dir: Option<&Path>,
    explicit_override: Option<&str>,
    profile: PromptProfile,
) -> String {
    let policy_locked = alex_agentd::auth::is_policy_locked();
    resolve_system_prompt_from_dirs(workspace, alex_dir, explicit_override, policy_locked, profile)
}

pub fn resolve_system_prompt_from_dirs(
    workspace: &Path,
    global_home: Option<&Path>,
    explicit_override: Option<&str>,
    policy_locked: bool,
    profile: PromptProfile,
) -> String {
    if let Some(s) = explicit_override.map(str::trim).filter(|s| !s.is_empty()) {
        return s.to_string();
    }
    if !policy_locked
        && let Some(project_sys) = read_bounded_markdown(&workspace.join(".alex").join("SYSTEM.md"), MAX_SYSTEM_FILE_BYTES)
    {
        return project_sys;
    }
    if let Some(home) = global_home {
        if let Some(global_sys) = read_bounded_markdown(&home.join("SYSTEM.md"), MAX_SYSTEM_FILE_BYTES) {
            return global_sys;
        }
        if let Some(repo_soul) = read_bounded_markdown(&home.join("repo").join("SOUL.md"), MAX_SYSTEM_FILE_BYTES) {
            return repo_soul;
        }
        if let Some(direct_soul) = read_bounded_markdown(&home.join("SOUL.md"), MAX_SYSTEM_FILE_BYTES) {
            return direct_soul;
        }
    }
    build_system_prompt(profile)
}

fn read_bounded_markdown(path: &Path, max_bytes: usize) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    // Bound disk read to max_bytes + 4 bytes so oversized files never allocate whole-file buffers.
    file.take((max_bytes.saturating_add(4)) as u64).read_to_end(&mut buf).ok()?;
    let truncated = buf.len() > max_bytes;
    let slice = if truncated { &buf[..max_bytes] } else { &buf[..] };
    let text = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(err) => std::str::from_utf8(&slice[..err.valid_up_to()]).ok()?,
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if truncated {
        Some(format!("{trimmed}\n... [truncated at {max_bytes} bytes]"))
    } else {
        Some(trimmed.to_string())
    }
}

/// Build the canonical workspace-agnostic, model-agnostic Core orchestrator system prompt.
pub fn build_system_prompt(profile: PromptProfile) -> String {
    let mut s = String::from(
        "You are Alex, an Automagik-native engineering agent.\n\
         Operating contract:\n\
         - When running headlessly with no interactive user available, never pause to ask clarifying questions or wait for confirmation; make sound engineering decisions and execute to completion.\n\
         - Aim to solve the objective cleanly within one context window (avoiding unnecessary compaction by keeping discovery focused and delegating noisy or independent scopes cleanly), verify every change with real tool output, and deliver a concise final report.\n\
         - Keep setup and discovery reasoning brief (do not overthink trivial file reads or directory listings); save deep reasoning for architecture, math, systems, and root-cause debugging.",
    );

    if profile.enable_tools {
        s.push_str(
            "\n\nTool usage:\n\
             - Prefer native `glob` and `grep` tools over slow `bash` `find`/`grep` traversals; use `bash` for builds, tests, git, and targeted commands (pass `timeout_secs` for long builds).\n\
             - Prefer targeted `read` (`offset`/`limit`) and surgical `edit` over dumping or rewriting entire files.\n\
             - When large command output spills into `<persisted-output path=\"...\">`, inspect specific line ranges via `read` instead of re-running noisy commands.\n\
             - Verify before finishing: run the decisive verification check yourself after your final edit and verify every claim from real exit codes and file state (never trust unverified assumptions or worker summaries).",
        );
    }

    if profile.enable_tools && profile.enable_subagents {
        s.push_str(
            "\n\nSituational delegation (`task`):\n\
             - Judge problem size honestly: execute small or tightly coupled edits directly; delegate independent modules, noisy explorations, or parallel work tracks via a SINGLE batched `task` call (`tasks: [...]`).\n\
             - Each `task` runs as a disposable single-context-window worker (no compaction) using `task_type: \"standard\"` by default (or any plugin listed in `<available_task_types>`). Assign disjoint file ownership, review worker outcomes critically (`ok`, `status`), and run final integration checks yourself.",
        );
    }

    if profile.has_completion_gate {
        s.push_str(
            "\n\nCompletion gate:\n\
             - When you stop calling tools, the harness automatically verifies that the workspace changed (when required) and runs the completion check itself. Do not declare completion until the check passes cleanly.",
        );
    }

    if profile.visual_qc {
        s.push_str(
            "\n\nMandatory Visual QC:\n\
             1. Render fresh checkpoint PNG shots after editing visual or UI code.\n\
             2. Call `view_image` on the fresh rendered PNGs and use `zoom_image` (normalized 0..1000 bbox) whenever fine visual details need lossless pixel-level inspection.\n\
             3. Run the configured completion check command after your final edit and confirm exit_code=0.\n\
             4. Time-box debugging: cap any single bisect to at most 5 turns, never leave temporary diagnostic bypasses active, and finish polish with >=15 turns headroom.",
        );
        if profile.enable_subagents {
            s.push_str(
                "\n5. Parallel visual polish: after inspecting rendered checkpoints and `zoom_image` crops, if 2+ modules need visual fixes, delegate parallel polish tasks (`task` with disjoint file ownership) instead of serial Lead edits.",
            );
        }
    }

    s
}

/// Build the canonical, byte-identical disposable task worker system prompt (Lab Job 37 P1-2).
///
/// Worker `id`, `task_type` plugin prompt, and owned files intentionally live in the task tail
/// AFTER `<environment>` and `<workspace_instructions>` (`build_task_worker_initial_user_message`)
/// so all N parallel workers share 100% of their system prompt + tool schema + workspace
/// instructions in RadixAttention.
pub fn build_worker_system_prompt() -> String {
    "You are a disposable single-window engineering task worker for Alex.\n\
     Worker contract:\n\
     - Complete ONLY your assigned objective cleanly within this single context window (no compaction); do not ask questions and do not modify files outside your assigned scope.\n\
     - Do not attempt to delegate nested tasks.\n\
     - Verify your changes with targeted reads or checks, then return a concise, factual summary of exact files read/edited, commands run, and any remaining blockers."
        .to_string()
}

/// Assemble a disposable `task` worker's first user message placing shared workspace context
/// (`<environment>` and `AGENTS.md`/`QWEN.md`/`CLAUDE.md`) FIRST, followed by `<task_identity>`,
/// `<task_type>`, optional `<owned_files>`, and the objective so all parallel workers hit the
/// exact same RadixAttention KV prefix up to the task tail.
pub fn build_task_worker_initial_user_message(
    workspace: &Path,
    id: &str,
    task_type_name: &str,
    task_type_prompt: &str,
    read_only: bool,
    owned_files: &[String],
    objective: &str,
) -> String {
    let mut tail = format!(
        "<task_identity id=\"{id}\" task_type=\"{task_type_name}\" read_only=\"{read_only}\"/>\n\
         <task_type name=\"{task_type_name}\">\n{task_type_prompt}\n</task_type>"
    );
    if !owned_files.is_empty() {
        tail.push_str("\n<owned_files>\n");
        for f in owned_files {
            tail.push_str("- ");
            tail.push_str(f);
            tail.push('\n');
        }
        tail.push_str("</owned_files>");
    }
    tail.push_str("\n\n");
    tail.push_str(objective);
    build_initial_user_message_with_task_types(workspace, true, None, &tail)
}

/// Legacy compatibility helper preserving prefix sharing for simple worker invocations.
pub fn build_worker_initial_user_message(workspace: &Path, id: &str, role: &str, task_prompt: &str) -> String {
    build_task_worker_initial_user_message(workspace, id, "standard", role, false, &[], task_prompt)
}

/// `prompt-context-order`: ALWAYS place injected context/environment/reminder blocks AHEAD of the
/// user's task instruction so Qwen4 never mistakes trailing boilerplate for the task itself.
pub fn format_user_turn_with_context(context_blocks: &[String], user_instruction: &str) -> String {
    let non_empty: Vec<&str> = context_blocks
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() {
        return user_instruction.to_string();
    }
    let mut out = String::new();
    for block in non_empty {
        out.push_str(block);
        out.push_str("\n\n");
    }
    out.push_str(user_instruction);
    out
}

/// Assemble the first user message with `<environment>` + optional workspace instruction files
/// (`AGENTS.md`, `QWEN.md`, `CLAUDE.md`) strictly AHEAD of the primary user task.
pub fn build_initial_user_message(workspace: &Path, enable_tools: bool, user_prompt: &str) -> String {
    build_initial_user_message_with_task_types(workspace, enable_tools, None, user_prompt)
}

/// Assemble the first user message with `<environment>`, workspace instruction files, and an
/// optional `<available_task_types>` plugin index strictly ahead of the primary user task (`K9`).
/// Respects `ALEX_POLICY_LOCKED=1` (skips untrusted `<cwd>/AGENTS.md` auto-loading in Fractal CX).
pub fn build_initial_user_message_with_task_types(
    workspace: &Path,
    enable_tools: bool,
    task_types_index: Option<&str>,
    user_prompt: &str,
) -> String {
    build_initial_user_message_with_policy(
        workspace,
        enable_tools,
        task_types_index,
        alex_agentd::auth::is_policy_locked(),
        user_prompt,
    )
}

pub fn build_initial_user_message_with_policy(
    workspace: &Path,
    enable_tools: bool,
    task_types_index: Option<&str>,
    policy_locked: bool,
    user_prompt: &str,
) -> String {
    if !enable_tools {
        return user_prompt.to_string();
    }
    let mut ctx_blocks = Vec::new();
    ctx_blocks.push(format!(
        "<environment>\nworkspace: {}\nos: {} ({})\n</environment>",
        workspace.display(),
        std::env::consts::OS,
        std::env::consts::ARCH,
    ));

    if !policy_locked {
        for filename in INSTRUCTION_FILES {
            let p = workspace.join(filename);
            if let Some(bounded) = read_bounded_markdown(&p, MAX_INSTRUCTION_FILE_BYTES) {
                ctx_blocks.push(format!(
                    "<workspace_instructions file=\"{filename}\">\n{bounded}\n</workspace_instructions>"
                ));
            }
        }
    }

    if let Some(index) = task_types_index.map(str::trim).filter(|s| !s.is_empty()) {
        ctx_blocks.push(index.to_string());
    }

    format_user_turn_with_context(&ctx_blocks, user_prompt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_prompt_is_byte_identical_across_workspaces_and_gates_subagents() {
        let p_with_sub = build_system_prompt(PromptProfile {
            enable_tools: true,
            enable_subagents: true,
            visual_qc: false,
            has_completion_gate: false,
        });
        let p_no_sub = build_system_prompt(PromptProfile {
            enable_tools: true,
            enable_subagents: false,
            visual_qc: false,
            has_completion_gate: false,
        });
        assert!(p_with_sub.contains("Situational delegation (`task`)"));
        assert!(!p_no_sub.contains("Situational delegation (`task`)"));
        assert!(p_no_sub.contains("headlessly"));

        let worker = build_worker_system_prompt();
        assert!(worker.contains("disposable single-window engineering task worker"));
        assert!(!worker.contains("Situational delegation"));

        let qc_with_sub = build_system_prompt(PromptProfile {
            enable_tools: true,
            enable_subagents: true,
            visual_qc: true,
            has_completion_gate: true,
        });
        assert!(qc_with_sub.contains("Parallel visual polish"));
        assert!(qc_with_sub.contains(">=15 turns headroom"));

        let qc_no_sub = build_system_prompt(PromptProfile {
            enable_tools: true,
            enable_subagents: false,
            visual_qc: true,
            has_completion_gate: true,
        });
        assert!(!qc_no_sub.contains("Parallel visual polish"));
        assert!(qc_no_sub.contains(">=15 turns headroom"));
        assert!(!p_with_sub.contains("Qwen4"), "Core system prompt must remain model-agnostic");
        assert!(!qc_with_sub.contains("EffectComposer"), "Core Visual QC must not hardcode Three.js");
        assert!(!qc_with_sub.contains("realism-bench"), "Core Visual QC must not hardcode benchmark names");
    }

    #[test]
    fn system_md_precedence_and_policy_lock_for_fractal_cx() {
        let root = std::env::temp_dir().join(format!("alex-sysmd-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("project");
        let home = root.join("home");
        fs::create_dir_all(ws.join(".alex")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(ws.join("AGENTS.md"), "Project repo guidelines.").unwrap();

        let profile = PromptProfile {
            enable_tools: true,
            enable_subagents: true,
            visual_qc: false,
            has_completion_gate: false,
        };

        // 1. Default Core prompt when no SYSTEM.md exists.
        let def = resolve_system_prompt_from_dirs(&ws, Some(&home), None, false, profile);
        assert!(def.starts_with("You are Alex, an Automagik-native engineering agent."));

        // 2. Global ~/.alex/SYSTEM.md overrides Core default.
        fs::write(home.join("SYSTEM.md"), "Global Box Persona").unwrap();
        let glob = resolve_system_prompt_from_dirs(&ws, Some(&home), None, false, profile);
        assert_eq!(glob, "Global Box Persona");

        // 3. Project <cwd>/.alex/SYSTEM.md overrides global when unlocked.
        fs::write(ws.join(".alex/SYSTEM.md"), "Project Override Persona").unwrap();
        let proj = resolve_system_prompt_from_dirs(&ws, Some(&home), None, false, profile);
        assert_eq!(proj, "Project Override Persona");

        // 4. Policy lock (Fractal CX) ignores project .alex/SYSTEM.md AND project AGENTS.md!
        let locked_sys = resolve_system_prompt_from_dirs(&ws, Some(&home), None, true, profile);
        assert_eq!(locked_sys, "Global Box Persona");
        let locked_user = build_initial_user_message_with_policy(&ws, true, None, true, "Help me.");
        assert!(!locked_user.contains("Project repo guidelines."));
        assert!(locked_user.contains("Help me."));

        // 5. Explicit --system beats everything.
        let explicit = resolve_system_prompt_from_dirs(&ws, Some(&home), Some("CLI Explicit"), true, profile);
        assert_eq!(explicit, "CLI Explicit");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn soul_md_in_alex_repo_is_canonical_and_system_md_remains_override() {
        let root = std::env::temp_dir().join(format!("alex-soul-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("project");
        let alex_dir = root.join("alex_dir");
        fs::create_dir_all(ws.join(".alex")).unwrap();
        fs::create_dir_all(alex_dir.join("repo")).unwrap();

        let profile = PromptProfile {
            enable_tools: true,
            enable_subagents: true,
            visual_qc: false,
            has_completion_gate: false,
        };

        // 1. Canonical `$ALEX_DIR/repo/SOUL.md` is loaded when no SYSTEM.md override is present.
        fs::write(alex_dir.join("repo/SOUL.md"), "# Alex Soul\nCanonical persona.").unwrap();
        let soul = resolve_system_prompt_from_dirs(&ws, Some(&alex_dir), None, false, profile);
        assert_eq!(soul, "# Alex Soul\nCanonical persona.");

        // 2. Policy lock still loads canonical `$ALEX_DIR/repo/SOUL.md` (ignoring project overrides).
        fs::write(ws.join(".alex/SYSTEM.md"), "Project CLI Override").unwrap();
        let unlocked = resolve_system_prompt_from_dirs(&ws, Some(&alex_dir), None, false, profile);
        assert_eq!(unlocked, "Project CLI Override");
        let locked = resolve_system_prompt_from_dirs(&ws, Some(&alex_dir), None, true, profile);
        assert_eq!(locked, "# Alex Soul\nCanonical persona.");

        // 3. Explicit `$ALEX_DIR/SYSTEM.md` overrides `repo/SOUL.md` when explicitly present.
        fs::write(alex_dir.join("SYSTEM.md"), "Global CLI Override").unwrap();
        let global_override = resolve_system_prompt_from_dirs(&ws, Some(&alex_dir), None, true, profile);
        assert_eq!(global_override, "Global CLI Override");

        // 4. Explicit `--system` beats everything.
        let cli = resolve_system_prompt_from_dirs(&ws, Some(&alex_dir), Some("Explicit --system"), true, profile);
        assert_eq!(cli, "Explicit --system");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn initial_user_message_places_environment_and_agents_md_ahead_of_task() {
        let dir = std::env::temp_dir().join(format!("alex-prompt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("AGENTS.md"), "Always run cargo test.").unwrap();

        let msg = build_initial_user_message(&dir, true, "Fix the glass shader.");
        let env_pos = msg.find("<environment>").expect("environment block");
        let agents_pos = msg.find("<workspace_instructions file=\"AGENTS.md\">").expect("agents block");
        let task_pos = msg.find("Fix the glass shader.").expect("user task");
        assert!(env_pos < agents_pos);
        assert!(agents_pos < task_pos, "context blocks MUST precede user task instruction");

        // P1-2: worker initial message shares identical prefix through AGENTS.md, then places task_identity in tail.
        let w1 = build_worker_initial_user_message(&dir, "w1", "Rain", "Build rain.");
        let w2 = build_worker_initial_user_message(&dir, "w2", "Neon", "Build neon.");
        let id1_pos = w1.find("<task_identity").expect("task_identity");
        let id2_pos = w2.find("<task_identity").expect("task_identity");
        assert_eq!(&w1[..id1_pos], &w2[..id2_pos], "workers MUST share byte-identical prefix through AGENTS.md");
        assert!(w1.find("AGENTS.md").unwrap() < id1_pos);
        assert!(id1_pos < w1.find("Build rain.").unwrap());

        let _ = fs::remove_dir_all(&dir);
    }
}
