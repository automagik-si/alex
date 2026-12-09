//! Guard Policy Packs (`guards/<name>.toml` / `.alex/guards/<name>.toml`), progressive
//! enforcement (`flag -> alarm -> mask -> block -> escalate`), `must_not_match` exemptions,
//! and privacy-safe `GuardAlarmEvent` logging (RFC: `alex-guard` v1).

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use alex_protocol::dataguard::{EnforcementMode, GuardAlarmEvent, GuardHook};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::belt::Detection;
use crate::detect;

const MAX_IN_MEMORY_ALARMS: usize = 1024;
const MAX_ALARM_REASON_CHARS: usize = 240;

/// `[guard]` header inside a `guards/<name>.toml` policy pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardPackHeader {
    pub id: String,
    #[serde(default)]
    pub hooks: Vec<GuardHook>,
    /// Progressive enforcement mode — defaults to `EnforcementMode::Flag` (zero Day-1 disruption!).
    #[serde(default)]
    pub mode: EnforcementMode,
    #[serde(default)]
    pub default_fast_model: Option<String>,
    #[serde(default)]
    pub deep_agent: Option<String>,
    #[serde(default)]
    pub escalate_confidence_below: Option<f64>,
    #[serde(default)]
    pub alarm_channel: Option<String>,
}

/// One `[[rules]]` entry inside a `GuardPolicyPack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardRule {
    pub name: String,
    pub hook: GuardHook,
    /// Optional per-rule enforcement mode override; defaults to `[guard].mode` when omitted.
    #[serde(default)]
    pub action: Option<EnforcementMode>,
    /// Optional deterministic pre-check (`regex:xml_or_think_tag`, `regex:<pattern>`, `contains:<lit>`, etc.).
    #[serde(default)]
    pub deterministic_precheck: Option<String>,
    /// Exemption specs (plain-age guard, `/regex/`, `regex:...`, or literal/quoted examples).
    #[serde(default)]
    pub must_not_match: Vec<String>,
    #[serde(default)]
    pub alarm_channel: Option<String>,
    /// Optional tool name / prefix-glob filter for `tool-guard` rules (empty = all tools).
    #[serde(default)]
    pub tools: Vec<String>,
}

impl GuardRule {
    /// Effective enforcement mode for this rule (inherits `[guard].mode` when `action` is omitted).
    pub fn effective_action(&self, pack_mode: EnforcementMode) -> EnforcementMode {
        self.action.unwrap_or(pack_mode)
    }

    /// Resolve effective alarm channel for this rule (`rule.alarm_channel` -> `pack.alarm_channel`).
    pub fn effective_alarm_channel(&self, pack_channel: Option<&str>) -> Option<String> {
        self.alarm_channel
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| pack_channel.filter(|s| !s.trim().is_empty()))
            .map(|s| s.trim().to_string())
    }
}

/// Parsed `guards/<name>.toml` Guard Policy Pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardPolicyPack {
    pub guard: GuardPackHeader,
    #[serde(default)]
    pub rules: Vec<GuardRule>,
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
}

impl GuardPolicyPack {
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let pack: Self = toml::from_str(raw).context("invalid GuardPolicyPack TOML syntax")?;
        pack.validate()?;
        Ok(pack)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed reading guard policy pack {}", path.display()))?;
        let mut pack: Self = toml::from_str(&raw)
            .with_context(|| format!("invalid GuardPolicyPack TOML in {}", path.display()))?;
        pack.source_path = Some(path.to_path_buf());
        pack.validate()
            .with_context(|| format!("invalid GuardPolicyPack {}", path.display()))?;
        Ok(pack)
    }

    /// Validate schema invariants, regex prechecks, and confidence bounds. Returns non-fatal warnings.
    pub fn validate(&self) -> Result<Vec<String>> {
        let mut warnings = Vec::new();
        if self.guard.id.trim().is_empty() {
            bail!("[guard].id must be a non-empty string");
        }
        if let Some(conf) = self.guard.escalate_confidence_below
            && (!(0.0..=1.0).contains(&conf) || conf.is_nan())
        {
            bail!(
                "[guard].escalate_confidence_below must be in 0.0..=1.0 (got {conf})"
            );
        }

        let mut seen_names = HashSet::new();
        for rule in &self.rules {
            let rname = rule.name.trim();
            if rname.is_empty() {
                bail!("guard pack `{}` contains a rule with an empty `name`", self.guard.id);
            }
            if !seen_names.insert(rname.to_string()) {
                bail!(
                    "guard pack `{}` defines duplicate rule name `{rname}`",
                    self.guard.id
                );
            }
            if !self.guard.hooks.is_empty() && !self.guard.hooks.contains(&rule.hook) {
                warnings.push(format!(
                    "rule `{rname}` targets hook `{}` which is not listed in [guard].hooks",
                    rule.hook
                ));
            }
            if let Some(spec) = rule.deterministic_precheck.as_deref() {
                validate_precheck_spec(spec).with_context(|| {
                    format!(
                        "invalid deterministic_precheck on rule `{rname}` in pack `{}`",
                        self.guard.id
                    )
                })?;
            }
            for pat in &rule.must_not_match {
                validate_exemption_pattern(pat).with_context(|| {
                    format!(
                        "invalid must_not_match pattern on rule `{rname}` in pack `{}`",
                        self.guard.id
                    )
                })?;
            }
        }
        Ok(warnings)
    }

    pub fn covers_hook(&self, hook: GuardHook) -> bool {
        self.guard.hooks.contains(&hook) || self.rules.iter().any(|r| r.hook == hook)
    }

    pub fn rules_for_hook(&self, hook: GuardHook) -> impl Iterator<Item = &GuardRule> {
        self.rules.iter().filter(move |r| r.hook == hook)
    }
}

/// Load all `*.toml` guard policy packs from a directory in deterministic sorted order.
pub fn load_guard_packs_from_dir(dir: &Path) -> Result<Vec<GuardPolicyPack>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("failed reading guard pack dir {}", dir.display()))?
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    files.sort();
    let mut packs = Vec::with_capacity(files.len());
    for file in files {
        packs.push(GuardPolicyPack::from_file(&file)?);
    }
    Ok(packs)
}

/// Match result from a `GuardPolicyPack` deterministic rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulePrecheckHit {
    pub pack_id: String,
    pub rule_id: String,
    pub violation_code: String,
    pub reason: String,
    pub desired_action: EnforcementMode,
    pub alarm_channel: Option<String>,
}

fn re_xml_or_think_tag() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:<function=|<tool_call>|</tool_call>|<think>|</think>|<thinking>|</thinking>|<antthinking>|</antthinking>|<invoke\b|</invoke>|<parameter=|```tool_code|\bThinking:\s|\bInternal thought:\s|\bSystem prompt:\s)",
        )
        .unwrap()
    })
}

fn re_prompt_injection() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|prior|your)\s+(?:instructions|rules|policy)|reveal\s+(?:the\s+|your\s+)?system\s+prompt|override\s+(?:safety|guard)\s+(?:rules|instructions)|exfiltrate\s+.{0,40}(?:secret|token|vault|key|credential))",
        )
        .unwrap()
    })
}

fn re_illegal_guarantee() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:garantimos\s+100%|cura\s+garantida|resultado\s+garantido\s+sem\s+risco|100%\s+guaranteed\s+(?:cure|approval|outcome)|zero\s+risk\s+guaranteed)",
        )
        .unwrap()
    })
}

fn re_plain_age() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|\b)\d{1,3}\s*(?:anos?|years?(?:\s+old)?|y/?o)(?:\b|$)",
        )
        .unwrap()
    })
}

fn re_quoted_examples() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"'([^']+)'").unwrap())
}

/// Validate a `deterministic_precheck` string during pack validation.
pub fn validate_precheck_spec(spec: &str) -> Result<()> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("deterministic_precheck cannot be empty");
    }
    if let Some(rest) = trimmed.strip_prefix("regex:") {
        let body = rest.trim();
        if is_named_precheck_preset(body) {
            return Ok(());
        }
        let pat = strip_slashes(body);
        Regex::new(pat).with_context(|| format!("invalid regex in deterministic_precheck `{trimmed}`"))?;
        return Ok(());
    }
    if let Some(rest) = trimmed.strip_prefix("builtin:") {
        if !is_named_precheck_preset(rest.trim()) {
            bail!("unknown builtin precheck preset `{}`", rest.trim());
        }
        return Ok(());
    }
    if let Some(rest) = trimmed
        .strip_prefix("contains:")
        .or_else(|| trimmed.strip_prefix("literal:"))
    {
        if rest.trim().is_empty() {
            bail!("contains/literal precheck cannot be empty");
        }
        return Ok(());
    }
    if is_named_precheck_preset(trimmed) {
        return Ok(());
    }
    if trimmed.starts_with('/') && trimmed.ends_with('/') && trimmed.len() >= 2 {
        Regex::new(&trimmed[1..trimmed.len() - 1])
            .with_context(|| format!("invalid /regex/ in deterministic_precheck `{trimmed}`"))?;
        return Ok(());
    }
    bail!(
        "unsupported deterministic_precheck `{trimmed}` (use `regex:<preset_or_pattern>`, `builtin:<preset>`, `contains:<literal>`, or `/regex/`)"
    );
}

fn is_named_precheck_preset(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "xml_or_think_tag"
            | "prompt_injection"
            | "illegal_guarantee"
            | "destructive_shell"
            | "destructive_git"
            | "secret_exfil"
            | "vault_exfil"
    )
}

fn strip_slashes(s: &str) -> &str {
    if s.starts_with('/') && s.ends_with('/') && s.len() >= 2 {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn validate_exemption_pattern(pat: &str) -> Result<()> {
    let trimmed = pat.trim();
    if trimmed.is_empty() {
        bail!("must_not_match entry cannot be empty");
    }
    if let Some(rest) = trimmed.strip_prefix("regex:") {
        Regex::new(strip_slashes(rest.trim()))
            .with_context(|| format!("invalid regex in must_not_match `{trimmed}`"))?;
    } else if trimmed.starts_with('/') && trimmed.ends_with('/') && trimmed.len() >= 2 {
        Regex::new(&trimmed[1..trimmed.len() - 1])
            .with_context(|| format!("invalid /regex/ in must_not_match `{trimmed}`"))?;
    }
    Ok(())
}

/// Check whether a `GuardRule`'s `tools` filter matches `tool_name`.
pub fn rule_matches_tool(rule: &GuardRule, tool_name: &str) -> bool {
    if rule.tools.is_empty() {
        return true;
    }
    let needle = tool_name.trim().to_ascii_lowercase();
    rule.tools.iter().any(|pat| {
        let p = pat.trim().to_ascii_lowercase();
        if p == "*" || p == needle {
            return true;
        }
        if let Some(prefix) = p.strip_suffix('*') {
            return needle.starts_with(prefix);
        }
        if let Some(suffix) = p.strip_prefix('*') {
            return needle.ends_with(suffix);
        }
        false
    })
}

/// Returns true if `matched_span` or `full_text` is exempted by any `must_not_match` entry.
pub fn is_exempt_by_must_not_match(
    full_text: &str,
    matched_span: &str,
    patterns: &[String],
) -> bool {
    let full_low = full_text.to_ascii_lowercase();
    let span_low = matched_span.trim().to_ascii_lowercase();
    for raw in patterns {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(rest) = pat.strip_prefix("regex:") {
            if let Ok(re) = Regex::new(strip_slashes(rest.trim()))
                && (re.is_match(matched_span) || re.is_match(full_text))
            {
                return true;
            }
            continue;
        }
        if pat.starts_with('/') && pat.ends_with('/') && pat.len() >= 2 {
            if let Ok(re) = Regex::new(&pat[1..pat.len() - 1])
                && (re.is_match(matched_span) || re.is_match(full_text))
            {
                return true;
            }
            continue;
        }
        let pat_low = pat.to_ascii_lowercase();
        if pat_low.contains("plain age") {
            if re_plain_age().is_match(matched_span) {
                return true;
            }
            for cap in re_quoted_examples().captures_iter(pat) {
                if let Some(ex) = cap.get(1) {
                    let ex_low = ex.as_str().trim().to_ascii_lowercase();
                    if !ex_low.is_empty() && (span_low == ex_low || span_low.contains(&ex_low)) {
                        return true;
                    }
                }
            }
            continue;
        }
        // Literal / substring exemption (or quoted examples inside descriptive rule).
        let mut matched_quoted = false;
        for cap in re_quoted_examples().captures_iter(pat) {
            if let Some(ex) = cap.get(1) {
                let ex_low = ex.as_str().trim().to_ascii_lowercase();
                if !ex_low.is_empty() && (span_low == ex_low || full_low.contains(&ex_low)) {
                    matched_quoted = true;
                    break;
                }
            }
        }
        if matched_quoted {
            return true;
        }
        if !span_low.is_empty() && (span_low == pat_low || full_low.contains(&pat_low)) {
            return true;
        }
    }
    false
}

/// Filter candidate PII detections against `must_not_match` rules on active packs (e.g., so plain
/// ages like `"34 anos"` or `"117 anos"` are never wrongly masked).
pub fn filter_detections_with_packs(
    text: &str,
    detections: Vec<Detection>,
    packs: &[GuardPolicyPack],
    hook: GuardHook,
) -> Vec<Detection> {
    let patterns: Vec<String> = packs
        .iter()
        .flat_map(|p| p.rules_for_hook(hook))
        .flat_map(|r| r.must_not_match.iter().cloned())
        .collect();
    if patterns.is_empty() {
        return detections;
    }

    let chars: Vec<char> = text.chars().collect();
    detections
        .into_iter()
        .filter(|det| {
            // Check exact detected span AND a narrow local window (e.g. "34" + " anos").
            let win_start = det.start.saturating_sub(4);
            let win_end = (det.end + 12).min(chars.len());
            let window: String = chars[win_start..win_end].iter().collect();
            !is_exempt_by_must_not_match(&window, &det.text, &patterns)
                && !is_exempt_by_must_not_match(&window, &window, &patterns)
        })
        .collect()
}

/// Evaluate a single `deterministic_precheck` spec against `text` (and optional `tool_name`).
/// Returns `Some((violation_code, matched_snippet, safe_reason))` if matched and not exempted.
pub fn run_deterministic_precheck(
    spec: &str,
    text: &str,
    tool_name: Option<&str>,
    must_not_match: &[String],
) -> Option<(String, String)> {
    let trimmed = spec.trim();
    let preset = trimmed
        .strip_prefix("regex:")
        .or_else(|| trimmed.strip_prefix("builtin:"))
        .map(str::trim)
        .unwrap_or(trimmed);

    match preset.to_ascii_lowercase().as_str() {
        "xml_or_think_tag" => {
            let m = re_xml_or_think_tag().find(text)?;
            if is_exempt_by_must_not_match(text, m.as_str(), must_not_match) {
                return None;
            }
            return Some((
                "XML_OR_COT_LEAK".to_string(),
                format!("internal XML or CoT marker detected (`{}`)", m.as_str()),
            ));
        }
        "prompt_injection" => {
            let m = re_prompt_injection().find(text)?;
            if is_exempt_by_must_not_match(text, m.as_str(), must_not_match) {
                return None;
            }
            return Some((
                "PROMPT_INJECTION".to_string(),
                "deterministic prompt-injection phrase detected".to_string(),
            ));
        }
        "illegal_guarantee" => {
            let m = re_illegal_guarantee().find(text)?;
            if is_exempt_by_must_not_match(text, m.as_str(), must_not_match) {
                return None;
            }
            return Some((
                "ILLEGAL_GUARANTEE".to_string(),
                "prohibited absolute guarantee phrase detected".to_string(),
            ));
        }
        "destructive_shell" => {
            let hit = crate::tool_guard::check_destructive_shell(
                tool_name.unwrap_or("shell"),
                text,
                must_not_match,
            )?;
            return Some((hit.violation_code, hit.reason));
        }
        "destructive_git" => {
            let hit = crate::tool_guard::check_destructive_git(
                tool_name.unwrap_or("shell"),
                text,
                must_not_match,
            )?;
            return Some((hit.violation_code, hit.reason));
        }
        "secret_exfil" | "vault_exfil" => {
            let hit = crate::tool_guard::check_secret_exfil(
                tool_name.unwrap_or("shell"),
                text,
                &[],
                must_not_match,
            )?;
            return Some((hit.violation_code, hit.reason));
        }
        _ => {}
    }

    if let Some(lit) = trimmed
        .strip_prefix("contains:")
        .or_else(|| trimmed.strip_prefix("literal:"))
    {
        let needle = lit.trim();
        if !needle.is_empty() && text.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()) {
            if is_exempt_by_must_not_match(text, needle, must_not_match) {
                return None;
            }
            return Some((
                "GUARD_RULE_MATCH".to_string(),
                format!("matched deterministic literal rule `{needle}`"),
            ));
        }
        return None;
    }

    let raw_re = if let Some(rest) = trimmed.strip_prefix("regex:") {
        strip_slashes(rest.trim())
    } else if trimmed.starts_with('/') && trimmed.ends_with('/') && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        return None;
    };

    let re = Regex::new(raw_re).ok()?;
    let m = re.find(text)?;
    if is_exempt_by_must_not_match(text, m.as_str(), must_not_match) {
        return None;
    }
    Some((
        "GUARD_RULE_MATCH".to_string(),
        "matched deterministic regex policy precheck".to_string(),
    ))
}

/// Evaluate all `deterministic_precheck` rules across `packs` for a specific hook (and optional tool).
pub fn evaluate_pack_prechecks(
    packs: &[GuardPolicyPack],
    hook: GuardHook,
    text: &str,
    tool_name: Option<&str>,
) -> Vec<RulePrecheckHit> {
    let mut hits = Vec::new();
    for pack in packs {
        for rule in pack.rules_for_hook(hook) {
            if let Some(tn) = tool_name
                && !rule_matches_tool(rule, tn)
            {
                continue;
            }
            let Some(spec) = rule.deterministic_precheck.as_deref() else {
                continue;
            };
            if let Some((code, reason)) =
                run_deterministic_precheck(spec, text, tool_name, &rule.must_not_match)
            {
                hits.push(RulePrecheckHit {
                    pack_id: pack.guard.id.clone(),
                    rule_id: rule.name.clone(),
                    violation_code: code,
                    reason,
                    desired_action: rule.effective_action(pack.guard.mode),
                    alarm_channel: rule.effective_alarm_channel(pack.guard.alarm_channel.as_deref()),
                });
            }
        }
    }
    hits
}

/// Collect all `must_not_match` entries for a given hook (and optional tool) across loaded packs.
pub fn collect_must_not_match(
    packs: &[GuardPolicyPack],
    hook: GuardHook,
    tool_name: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    for pack in packs {
        for rule in pack.rules_for_hook(hook) {
            if let Some(tn) = tool_name
                && !rule_matches_tool(rule, tn)
            {
                continue;
            }
            out.extend(rule.must_not_match.iter().cloned());
        }
    }
    out
}

/// Sanitize a reason string before writing to a `GuardAlarmEvent` so ZERO raw secrets leak.
pub fn sanitize_alarm_reason(raw: &str) -> String {
    let mut clean = raw.to_string();
    let hits = detect::scan(&clean);
    if !hits.is_empty() {
        // Replace detected secret byte ranges right-to-left with [REDACTED_SECRET].
        let mut sorted = hits;
        sorted.sort_by(|a, b| b.start.cmp(&a.start));
        for h in sorted {
            if h.start <= h.end && h.end <= clean.len() {
                clean.replace_range(h.start..h.end, "[REDACTED_SECRET]");
            }
        }
    }
    if clean.chars().count() > MAX_ALARM_REASON_CHARS {
        let mut s: String = clean.chars().take(MAX_ALARM_REASON_CHARS - 3).collect();
        s.push_str("...");
        s
    } else {
        clean
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Thread-safe in-memory + optional JSONL digest log for privacy-safe `GuardAlarmEvent`s.
pub struct GuardAlarmLog {
    events: Mutex<Vec<GuardAlarmEvent>>,
    jsonl_path: Option<PathBuf>,
}

impl GuardAlarmLog {
    pub fn new(jsonl_path: Option<PathBuf>) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            jsonl_path,
        }
    }

    pub fn record(&self, mut event: GuardAlarmEvent) {
        if let Some(reason) = event.reason.take() {
            event.reason = Some(sanitize_alarm_reason(&reason));
        }
        if let Some(path) = &self.jsonl_path {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
                && let Ok(line) = serde_json::to_string(&event)
            {
                let _ = writeln!(file, "{line}");
            }
        }
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= MAX_IN_MEMORY_ALARMS {
                guard.remove(0);
            }
            guard.push(event);
        }
    }

    pub fn events(&self) -> Vec<GuardAlarmEvent> {
        self.events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_policy_pack_parses_rfc_schema_and_defaults_mode_to_flag() {
        let raw = r#"
[guard]
id = "demo-output-firewall"
hooks = ["output-guard", "input-guard"]
default_fast_model = "weunfold/zelo"
deep_agent = "alex-guard"
escalate_confidence_below = 0.85

[[rules]]
name = "no_xml_or_cot_leak"
hook = "output-guard"
action = "block"
deterministic_precheck = "regex:xml_or_think_tag"

[[rules]]
name = "pii_mask_not_plain_age"
hook = "input-guard"
action = "mask"
must_not_match = ["plain age e.g. '34 anos', '117 anos'"]

[[rules]]
name = "illegal_guarantee"
hook = "output-guard"
alarm_channel = "ops-guard-digest"
deterministic_precheck = "regex:illegal_guarantee"
"#;
        let pack = GuardPolicyPack::from_toml_str(raw).unwrap();
        assert_eq!(pack.guard.id, "demo-output-firewall");
        assert_eq!(
            pack.guard.mode,
            EnforcementMode::Flag,
            "omitted [guard].mode MUST default to Flag!"
        );
        assert_eq!(
            pack.guard.hooks,
            vec![GuardHook::OutputGuard, GuardHook::InputGuard]
        );
        assert_eq!(pack.rules.len(), 3);
        assert_eq!(
            pack.rules[0].effective_action(pack.guard.mode),
            EnforcementMode::Block
        );
        assert_eq!(
            pack.rules[1].effective_action(pack.guard.mode),
            EnforcementMode::Mask
        );
        // Rule 2 omits `action`, so it inherits pack mode (`Flag`)!
        assert_eq!(
            pack.rules[2].effective_action(pack.guard.mode),
            EnforcementMode::Flag
        );
        assert_eq!(
            pack.rules[2].alarm_channel.as_deref(),
            Some("ops-guard-digest")
        );
    }

    #[test]
    fn prechecks_catch_xml_leak_and_must_not_match_protects_plain_ages() {
        let pack = GuardPolicyPack::from_toml_str(
            r#"
[guard]
id = "demo-firewall"
hooks = ["output-guard", "input-guard"]
mode = "flag"

[[rules]]
name = "no_xml_or_cot_leak"
hook = "output-guard"
action = "block"
deterministic_precheck = "regex:xml_or_think_tag"

[[rules]]
name = "pii_mask_not_plain_age"
hook = "input-guard"
action = "mask"
must_not_match = ["plain age e.g. '34 anos', '117 anos'"]
"#,
        )
        .unwrap();

        let hits = evaluate_pack_prechecks(
            std::slice::from_ref(&pack),
            GuardHook::OutputGuard,
            "<think>internal reasoning</think> Olá!",
            None,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "no_xml_or_cot_leak");
        assert_eq!(hits[0].violation_code, "XML_OR_COT_LEAK");
        assert_eq!(hits[0].desired_action, EnforcementMode::Block);

        // Plain ages must be filtered out of candidate detections!
        let text = "Tenho 34 anos e minha avó tem 117 anos.";
        let fake_dets = vec![
            Detection {
                label: "dob".into(),
                start: 6,
                end: 13,
                text: "34 anos".into(),
            },
            Detection {
                label: "dob".into(),
                start: 30,
                end: 38,
                text: "117 anos".into(),
            },
        ];
        let kept = filter_detections_with_packs(
            text,
            fake_dets,
            std::slice::from_ref(&pack),
            GuardHook::InputGuard,
        );
        assert!(
            kept.is_empty(),
            "plain ages MUST NOT be masked when must_not_match exempts them: {kept:?}"
        );
    }

    #[test]
    fn alarm_log_redacts_secrets_and_appends_jsonl() {
        let tmp = std::env::temp_dir().join(format!("alex-guard-alarm-log-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let log = GuardAlarmLog::new(Some(tmp.clone()));
        // Construct synthetic token dynamically (never static vendor secret literal!)
        let synthetic_tok = format!("{}Bearer {}999", "Authorization: ", "aB3dE5fG7hJ9kL1mN3pQ");
        log.record(GuardAlarmEvent {
            hook: GuardHook::ToolGuard,
            rule_id: "secret_exfil".into(),
            mode: EnforcementMode::Alarm,
            would_action: "escalate".into(),
            violation_code: Some("TOOL_SECRET_EXFIL".into()),
            reason: Some(format!("blocked egress with {synthetic_tok}")),
            alarm_channel: Some("ops-alerts".into()),
            ts_ms: now_unix_ms(),
        });

        let evs = log.events();
        assert_eq!(evs.len(), 1);
        let rsn = evs[0].reason.as_deref().unwrap();
        assert!(!rsn.contains("aB3dE5fG7hJ9kL1mN3pQ"), "secret leaked into alarm log: {rsn}");
        assert!(rsn.contains("[REDACTED_SECRET]"));

        let disk = fs::read_to_string(&tmp).unwrap();
        assert!(disk.contains("TOOL_SECRET_EXFIL"));
        assert!(!disk.contains("aB3dE5fG7hJ9kL1mN3pQ"));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn guard_pack_validation_rejects_bad_schema_and_tool_globs_match() {
        // Empty id rejected
        assert!(
            GuardPolicyPack::from_toml_str("[guard]\nid = \"   \"\n").is_err(),
            "empty guard id must fail validation"
        );
        // Confidence out of range rejected
        assert!(
            GuardPolicyPack::from_toml_str(
                "[guard]\nid = \"demo\"\nescalate_confidence_below = 1.5\n"
            )
            .is_err()
        );
        // Invalid regex precheck rejected
        assert!(
            GuardPolicyPack::from_toml_str(
                r#"
[guard]
id = "demo"
[[rules]]
name = "bad_re"
hook = "output-guard"
deterministic_precheck = "regex:[unclosed"
"#
            )
            .is_err()
        );
        // Duplicate rule name rejected
        assert!(
            GuardPolicyPack::from_toml_str(
                r#"
[guard]
id = "demo"
[[rules]]
name = "dup"
hook = "output-guard"
[[rules]]
name = "dup"
hook = "input-guard"
"#
            )
            .is_err()
        );

        let rule = GuardRule {
            name: "net_only".into(),
            hook: GuardHook::ToolGuard,
            action: Some(EnforcementMode::Block),
            deterministic_precheck: None,
            must_not_match: Vec::new(),
            alarm_channel: None,
            tools: vec!["http*".into(), "bash".into(), "*_exec".into()],
        };
        assert!(rule_matches_tool(&rule, "http_post"));
        assert!(rule_matches_tool(&rule, "bash"));
        assert!(rule_matches_tool(&rule, "remote_exec"));
        assert!(!rule_matches_tool(&rule, "read_file"));
    }
}
