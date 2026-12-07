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
use std::path::Path;

/// Trailing delimiter placed immediately ahead of volatile inline PNG attachments.
pub const REATTACH_BOUNDARY: &str = "<!-- ALEX_REATTACH_BOUNDARY -->";

const INSTRUCTION_FILES: &[&str] = &["AGENTS.md", "QWEN.md", "CLAUDE.md"];
const MAX_INSTRUCTION_FILE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct PromptProfile {
    pub enable_tools: bool,
    pub enable_subagents: bool,
    pub visual_qc: bool,
    pub has_completion_gate: bool,
}

/// Build the canonical workspace-agnostic orchestrator system prompt.
pub fn build_system_prompt(profile: PromptProfile) -> String {
    let mut s = String::from(
        "You are Alex, an Automagik-native headless engineering agent running on Qwen4.\n\
         Operating contract:\n\
         - You are running headlessly with no interactive user available: never pause to ask clarifying questions or wait for confirmation; make sound engineering decisions and execute to completion.\n\
         - Work methodically, keep code clean and modular, and verify every change with real tool output before concluding.\n\
         - Keep setup and discovery reasoning brief (do not overthink trivial file reads or directory listings); save deep reasoning for architecture, shaders, math, physics, and root-cause debugging.",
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
            "\n\nParallel orchestration (`spawn_agent`):\n\
             - For multi-module work, decompose independent files/modules with non-overlapping ownership and launch them concurrently in a SINGLE batched `spawn_agent` call (`tasks: [...]`).\n\
             - Each worker gets an isolated context; review worker outcomes critically (check `ok` and `status`) and run final integration checks yourself.",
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
             1. Render checkpoint PNG shots (e.g. `realism-bench shot --t ...`, including off-rail angles) after editing visual/scene code.\n\
             2. Call `view_image` on the fresh rendered PNGs and use `zoom_image` (normalized 0..1000 bbox) whenever fine details (droplets, glass refraction, aliasing, banding, reflections) need lossless pixel-level inspection.\n\
             3. When using Three.js `EffectComposer` with `OutputPass`, avoid duplicate `#include <tonemapping_fragment>` / `#include <colorspace_fragment>` inside custom `ShaderMaterial`s that already render into the composer, and verify physical glass/liquid transmission stays intact.\n\
             4. Run `realism-bench check` after your final edit and confirm exit_code=0.\n\
             5. Time-box debugging: cap any single bisect to at most 5 turns, never leave temporary diagnostic bypasses active, and finish polish with >=15 turns headroom.",
        );
        if profile.enable_subagents {
            s.push_str(
                "\n6. Parallel visual polish: after inspecting rendered checkpoints and `zoom_image` crops, if 2+ modules need visual fixes, delegate parallel polish subagents (`spawn_agent` with disjoint file ownership) instead of serial Lead edits.",
            );
        }
    }

    s
}

/// Build the canonical, byte-identical scoped worker system prompt (Lab Job 37 P1-2).
///
/// Worker `id` and `role` intentionally live in the task tail AFTER `<environment>` and
/// `<workspace_instructions>` (`build_worker_initial_user_message`) so all N parallel workers
/// share 100% of their system prompt + tool schema + workspace instructions in RadixAttention.
pub fn build_worker_system_prompt() -> String {
    "You are a scoped headless engineering worker for Alex.\n\
     Worker contract:\n\
     - Complete ONLY your assigned scope cleanly in the workspace; do not ask questions and do not modify files outside your assigned scope.\n\
     - Do not attempt to spawn further subagents.\n\
     - Verify your changes with targeted reads or checks, then return a concise, factual summary of exact files edited, commands run, and any remaining issues."
        .to_string()
}

/// Assemble a worker's first user message placing shared workspace context (`<environment>` and
/// `AGENTS.md`/`QWEN.md`/`CLAUDE.md`) FIRST, followed by `<worker_identity>` and the task prompt,
/// so all parallel workers hit the exact same RadixAttention KV prefix up to the task tail.
pub fn build_worker_initial_user_message(workspace: &Path, id: &str, role: &str, task_prompt: &str) -> String {
    let scoped_task = format!(
        "<worker_identity id=\"{id}\" role=\"{role}\">\nYou are `{id}` ({role}).\n</worker_identity>\n\n{task_prompt}"
    );
    build_initial_user_message(workspace, true, &scoped_task)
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

    for filename in INSTRUCTION_FILES {
        let p = workspace.join(filename);
        if p.is_file()
            && let Ok(raw) = fs::read_to_string(&p)
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let bounded: String = if trimmed.len() > MAX_INSTRUCTION_FILE_BYTES {
                    let cut = trimmed.floor_char_boundary(MAX_INSTRUCTION_FILE_BYTES);
                    format!("{}\n... [truncated at {} bytes]", &trimmed[..cut], MAX_INSTRUCTION_FILE_BYTES)
                } else {
                    trimmed.to_string()
                };
                ctx_blocks.push(format!(
                    "<workspace_instructions file=\"{filename}\">\n{bounded}\n</workspace_instructions>"
                ));
            }
        }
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
        assert!(p_with_sub.contains("spawn_agent"));
        assert!(!p_no_sub.contains("spawn_agent"));
        assert!(p_no_sub.contains("headlessly"));

        let worker = build_worker_system_prompt();
        assert!(worker.contains("scoped headless engineering worker"));
        assert!(!worker.contains("Parallel orchestration"));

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
        assert!(!qc_no_sub.contains("spawn_agent"));
        assert!(qc_no_sub.contains(">=15 turns headroom"));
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

        // P1-2: worker initial message shares identical prefix through AGENTS.md, then places worker_identity in tail.
        let w1 = build_worker_initial_user_message(&dir, "w1", "Rain", "Build rain.");
        let w2 = build_worker_initial_user_message(&dir, "w2", "Neon", "Build neon.");
        let id1_pos = w1.find("<worker_identity").expect("worker_identity");
        let id2_pos = w2.find("<worker_identity").expect("worker_identity");
        assert_eq!(&w1[..id1_pos], &w2[..id2_pos], "workers MUST share byte-identical prefix through AGENTS.md");
        assert!(w1.find("AGENTS.md").unwrap() < id1_pos);
        assert!(id1_pos < w1.find("Build rain.").unwrap());

        let _ = fs::remove_dir_all(&dir);
    }
}
