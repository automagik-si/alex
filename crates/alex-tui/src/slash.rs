//! Slash command registry and prefix/subsequence filter for the Alex TUI composer.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlashKind {
    Model,
    Fast,
    Thinking,
    ToggleThought,
    Compact,
    Clear,
    Tools,
    Diff,
    Lanes,
    Status,
    Help,
    Quit,
}

#[derive(Debug, Clone, Copy)]
pub struct SlashCommand {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub args_hint: &'static str,
    pub description: &'static str,
    pub kind: SlashKind,
}

pub const SLASH_COMMANDS: &[SlashCommand] = &[
    SlashCommand {
        name: "model",
        aliases: &["m"],
        args_hint: "[id]",
        description: "Switch Alex tier (opens picker: alex, alex-eco, alex-free)",
        kind: SlashKind::Model,
    },
    SlashCommand {
        name: "fast",
        aliases: &["speed"],
        args_hint: "[on|off]",
        description: "Toggle paid fast speed mode (X-Alex-Speed: fast; requires `alex` tier)",
        kind: SlashKind::Fast,
    },
    SlashCommand {
        name: "thinking",
        aliases: &["effort"],
        args_hint: "[off|low|high|xhigh]",
        description: "Set Qwen4 reasoning effort level (opens picker if omitted)",
        kind: SlashKind::Thinking,
    },
    SlashCommand {
        name: "thought",
        aliases: &["reasoning"],
        args_hint: "",
        description: "Toggle live collapsible reasoning_content drawer (Ctrl+T)",
        kind: SlashKind::ToggleThought,
    },
    SlashCommand {
        name: "compact",
        aliases: &[],
        args_hint: "",
        description: "Compact conversation history to free context window",
        kind: SlashKind::Compact,
    },
    SlashCommand {
        name: "clear",
        aliases: &["new", "reset"],
        args_hint: "",
        description: "Start a fresh conversation session",
        kind: SlashKind::Clear,
    },
    SlashCommand {
        name: "tools",
        aliases: &[],
        args_hint: "[on|off]",
        description: "Toggle local workspace coding tools",
        kind: SlashKind::Tools,
    },
    SlashCommand {
        name: "diff",
        aliases: &["d"],
        args_hint: "",
        description: "Show workspace git diff (excluding .alex-scratch/)",
        kind: SlashKind::Diff,
    },
    SlashCommand {
        name: "lanes",
        aliases: &["workers", "lane"],
        args_hint: "[id|orchestrator]",
        description: "Focus Orchestrator or a worker lane live stream (Ctrl+])",
        kind: SlashKind::Lanes,
    },
    SlashCommand {
        name: "status",
        aliases: &["stats"],
        args_hint: "",
        description: "Show grouped Model/Router, Context/KV, Workers & Verifier status",
        kind: SlashKind::Status,
    },
    SlashCommand {
        name: "help",
        aliases: &["?"],
        args_hint: "",
        description: "Show keyboard shortcuts and slash commands",
        kind: SlashKind::Help,
    },
    SlashCommand {
        name: "quit",
        aliases: &["exit", "q"],
        args_hint: "",
        description: "Exit Alex TUI cleanly",
        kind: SlashKind::Quit,
    },
];

/// Return matching slash commands for a query typed after `/` (case-insensitive prefix, then substring).
pub fn filter_slash_commands(query: &str) -> Vec<&'static SlashCommand> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return SLASH_COMMANDS.iter().collect();
    }
    let mut prefix = Vec::new();
    let mut contains = Vec::new();
    for cmd in SLASH_COMMANDS {
        if cmd.name.starts_with(&q) || cmd.aliases.iter().any(|a| a.starts_with(&q)) {
            prefix.push(cmd);
        } else if cmd.name.contains(&q) || cmd.description.to_ascii_lowercase().contains(&q) {
            contains.push(cmd);
        }
    }
    prefix.extend(contains);
    prefix
}

/// Parse an exact slash command line like `/model alex-fast` or `/quit`.
pub fn parse_slash_line(line: &str) -> Option<(SlashKind, String)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix('/')?;
    let mut parts = rest.splitn(2, char::is_whitespace);
    let head = parts.next()?.trim().to_ascii_lowercase();
    let tail = parts.next().unwrap_or("").trim().to_string();
    for cmd in SLASH_COMMANDS {
        if cmd.name == head || cmd.aliases.iter().any(|a| *a == head) {
            return Some((cmd.kind, tail));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_and_parses_slash_commands_and_aliases() {
        assert_eq!(parse_slash_line("/model alex-eco"), Some((SlashKind::Model, "alex-eco".into())));
        assert_eq!(parse_slash_line("/fast on"), Some((SlashKind::Fast, "on".into())));
        assert_eq!(parse_slash_line("/effort xhigh"), Some((SlashKind::Thinking, "xhigh".into())));
        assert_eq!(parse_slash_line("/diff"), Some((SlashKind::Diff, String::new())));
        assert_eq!(parse_slash_line("/d"), Some((SlashKind::Diff, String::new())));
        assert_eq!(parse_slash_line("/lanes w-1"), Some((SlashKind::Lanes, "w-1".into())));
        assert_eq!(parse_slash_line("/workers"), Some((SlashKind::Lanes, String::new())));
        assert_eq!(parse_slash_line("/q"), Some((SlashKind::Quit, String::new())));
        assert_eq!(parse_slash_line("not a command"), None);

        let hits = filter_slash_commands("th");
        assert!(hits.iter().any(|c| c.name == "thinking"));
        assert!(hits.iter().any(|c| c.name == "thought"));
    }
}
