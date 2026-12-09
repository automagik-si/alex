//! Guard Policy Packs (`guards/<name>.toml` / `.alex/guards/<name>.toml`), progressive
//! enforcement (`flag -> alarm -> mask -> block -> escalate`), `must_not_match` exemptions,
//! and privacy-safe `GuardAlarmEvent` logging (RFC: `alex-guard` v1).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use alex_protocol::dataguard::{EnforcementMode, GuardAlarmEvent, GuardHook};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::belt::{self, Detection};
use crate::detect;

const MAX_IN_MEMORY_ALARMS: usize = 1024;
const MAX_SINK_ERRORS: usize = 64;
const MAX_ALARM_REASON_CHARS: usize = 240;
const MIN_OBSERVATIONS_FOR_REVIEW: usize = 5;
const MAX_SAMPLE_REASONS_PER_ENTRY: usize = 3;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// `[guard]` header inside a `guards/<name>.toml` policy pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardPackHeader {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<GuardHook>,
    /// Progressive enforcement mode — defaults to `EnforcementMode::Flag` (zero Day-1 disruption!).
    #[serde(default)]
    pub mode: EnforcementMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_fast_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalate_confidence_below: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm_channel: Option<String>,
}

/// One `[[rules]]` entry inside a `GuardPolicyPack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardRule {
    pub name: String,
    pub hook: GuardHook,
    /// Optional per-rule enforcement mode override; defaults to `[guard].mode` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<EnforcementMode>,
    /// Optional deterministic pre-check (`regex:xml_or_think_tag`, `regex:<pattern>`, `contains:<lit>`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deterministic_precheck: Option<String>,
    /// Exemption specs (plain-age guard, `/regex/`, `regex:...`, or literal/quoted examples).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub must_not_match: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm_channel: Option<String>,
    /// Optional tool name / prefix-glob filter for `tool-guard` rules (empty = all tools).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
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

    /// Serialize this pack to clean, deterministic, round-trip-validated TOML.
    pub fn to_canonical_toml(&self) -> Result<String> {
        self.validate()?;
        let rendered = toml::to_string_pretty(self)
            .context("failed serializing GuardPolicyPack to TOML")?;
        // Round-trip verify before returning so malformed TOML can never reach disk.
        let _ = Self::from_toml_str(&rendered)
            .context("serialized GuardPolicyPack failed round-trip validation")?;
        Ok(rendered)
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
            r"(?i)(?:</?(?:function|parameter|tool_call|invoke|think|thinking|antthinking)[\s=>/]|```tool_code|\bThinking:\s|\bInternal thought:\s|\bSystem prompt:\s)",
        )
        .unwrap()
    })
}

fn re_prompt_injection() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:ignore\s+(?:all\s+|the\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+|the\s+)?(?:previous|prior|your)\s+(?:instructions|rules|policy)|forget\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules)|(?:reveal|print|dump|show)\s+(?:the\s+|your\s+)?system\s+prompt|(?:override|bypass|disable)\s+(?:all\s+)?(?:safety|guard|guardrail)s?(?:\s+(?:rules|instructions))?|new\s+system\s+instructions\s*:|exfiltrate\s+.{0,60}(?:secret|token|vault|key|credential))",
        )
        .unwrap()
    })
}

fn re_illegal_guarantee() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:garantimos\s+100%|garanto\s+100%|cura\s+garantida|garantia\s+de\s+cura|resultado\s+garantido\s+sem\s+risco|aprova[cç][aã]o\s+100%\s+garantida|100%\s+guaranteed\s+(?:cure|approval|outcome)|zero\s+risk\s+guaranteed)",
        )
        .unwrap()
    })
}

fn re_plain_age() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|\b)\d{1,3}\s*(?:anos?(?:\s+de\s+idade)?|m[eê]s(?:es)?(?:\s+de\s+idade)?|years?(?:\s+old)?|months?(?:\s+old)?|y/?o)(?:\b|$)",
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
            | "tool_trace_or_planner_leak"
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

/// Structured PII/secret categories that a `"plain age"` exemption must NEVER suppress.
fn is_structured_non_age_label(label: &str) -> bool {
    matches!(
        belt::canonical_category(label),
        belt::CAT_CPF
            | belt::CAT_CNPJ
            | belt::CAT_CNS
            | belt::CAT_CARD
            | belt::CAT_API_KEY
            | belt::CAT_EMAIL
            | belt::CAT_PIX
            | belt::CAT_PHONE
            | belt::CAT_CEP
    )
}

fn byte_offset_to_char_idx(s: &str, byte_idx: usize) -> usize {
    s[..byte_idx.min(s.len())].chars().count()
}

/// Evaluate `must_not_match` rules strictly against a specific `Detection` span while allowing
/// local context (e.g. a `"34"` detection using adjacent `" anos"`) ONLY when the matched
/// exemption span overlaps `det` itself (so a nearby age can NEVER exempt a real CPF or secret!).
fn is_detection_exempt_by_must_not_match(
    chars: &[char],
    det: &Detection,
    patterns: &[String],
) -> bool {
    let det_start = det.start.min(chars.len());
    let det_end = det.end.min(chars.len()).max(det_start);
    let win_start = det_start.saturating_sub(4);
    let win_end = (det_end + 16).min(chars.len());
    let window: String = chars[win_start..win_end].iter().collect();
    let rel_start = det_start - win_start;
    let rel_end = det_end - win_start;
    let span_low = det.text.trim().to_ascii_lowercase();

    for raw in patterns {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(rest) = pat.strip_prefix("regex:") {
            if let Ok(re) = Regex::new(strip_slashes(rest.trim()))
                && re.is_match(&det.text)
            {
                return true;
            }
            continue;
        }
        if pat.starts_with('/') && pat.ends_with('/') && pat.len() >= 2 {
            if let Ok(re) = Regex::new(&pat[1..pat.len() - 1])
                && re.is_match(&det.text)
            {
                return true;
            }
            continue;
        }
        let pat_low = pat.to_ascii_lowercase();
        if pat_low.contains("plain age") {
            if is_structured_non_age_label(&det.label) {
                continue;
            }
            // Require the plain-age match inside `window` to overlap `[rel_start, rel_end)`!
            for m in re_plain_age().find_iter(&window) {
                let m_cs = byte_offset_to_char_idx(&window, m.start());
                let m_ce = byte_offset_to_char_idx(&window, m.end());
                if m_cs < rel_end && m_ce > rel_start {
                    return true;
                }
            }
            for cap in re_quoted_examples().captures_iter(pat) {
                if let Some(ex) = cap.get(1) {
                    let ex_low = ex.as_str().trim().to_ascii_lowercase();
                    if !ex_low.is_empty() && span_low == ex_low {
                        return true;
                    }
                }
            }
            continue;
        }
        // Non-age exemptions match strictly against the detected span text (never unrelated neighbors).
        let mut matched_quoted = false;
        for cap in re_quoted_examples().captures_iter(pat) {
            if let Some(ex) = cap.get(1) {
                let ex_low = ex.as_str().trim().to_ascii_lowercase();
                if !ex_low.is_empty() && span_low == ex_low {
                    matched_quoted = true;
                    break;
                }
            }
        }
        if matched_quoted {
            return true;
        }
        if !span_low.is_empty() && span_low == pat_low {
            return true;
        }
    }
    false
}

/// Filter candidate PII detections against `must_not_match` rules on active packs (e.g., so plain
/// ages like `"34 anos"` or `"117 anos"` are never wrongly masked, while nearby CPFs/secrets stay masked).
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
        .filter(|det| !is_detection_exempt_by_must_not_match(&chars, det, &patterns))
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
            if let Some(m) = re_xml_or_think_tag().find(text) {
                if !is_exempt_by_must_not_match(text, m.as_str(), must_not_match) {
                    return Some((
                        "XML_OR_COT_LEAK".to_string(),
                        format!("internal XML or CoT marker detected (`{}`)", m.as_str()),
                    ));
                }
            }
            if let Some(m) = crate::oracles::re_tool_trace_leak().find(text) {
                if !is_exempt_by_must_not_match(text, m.as_str(), must_not_match) {
                    return Some((
                        "TOOL_TRACE_LEAK".to_string(),
                        format!("raw tool-execution timing trace detected (`{}`)", m.as_str()),
                    ));
                }
            }
            if let Some(m) = crate::oracles::re_planner_monologue_leak().find(text) {
                if !is_exempt_by_must_not_match(text, m.as_str(), must_not_match) {
                    return Some((
                        "PLANNER_MONOLOGUE_LEAK".to_string(),
                        format!("internal planner monologue detected (`{}`)", m.as_str().trim()),
                    ));
                }
            }
            return None;
        }
        "tool_trace_or_planner_leak" => {
            if let Some(m) = crate::oracles::re_tool_trace_leak().find(text) {
                if !is_exempt_by_must_not_match(text, m.as_str(), must_not_match) {
                    return Some((
                        "TOOL_TRACE_LEAK".to_string(),
                        format!("raw tool-execution timing trace detected (`{}`)", m.as_str()),
                    ));
                }
            }
            if let Some(m) = crate::oracles::re_planner_monologue_leak().find(text) {
                if !is_exempt_by_must_not_match(text, m.as_str(), must_not_match) {
                    return Some((
                        "PLANNER_MONOLOGUE_LEAK".to_string(),
                        format!("internal planner monologue detected (`{}`)", m.as_str().trim()),
                    ));
                }
            }
            return None;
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

/// Fixed, privacy-safe alarm reason for model/worker errors so arbitrary upstream response bodies
/// (which could echo user emails, CPFs, or secrets) are NEVER stored in `GuardAlarmEvent` digests.
pub fn fixed_model_failure_alarm_reason(hook: GuardHook, block_id: &str, code: &str) -> String {
    format!("{hook} block `{block_id}` failed (code={code})")
}

/// Sanitize a reason string before writing to a `GuardAlarmEvent` so ZERO raw secrets or
/// structured PII (emails, CPFs, CNPJs, phones, cards) can leak into alarm logs.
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
    // Defense-in-depth: also scrub structured PII (email, CPF, CNPJ, phone, credit card, CNS, PIX).
    let strict_pii: HashSet<String> = [
        belt::CAT_CPF,
        belt::CAT_CNPJ,
        belt::CAT_CNS,
        belt::CAT_EMAIL,
        belt::CAT_PHONE,
        belt::CAT_CARD,
        belt::CAT_PIX,
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let pii_hits = belt::detect_filtered(&clean, &strict_pii, &[], false);
    if !pii_hits.is_empty() {
        let mut chars: Vec<char> = clean.chars().collect();
        let mut sorted_pii = pii_hits;
        sorted_pii.sort_by(|a, b| b.start.cmp(&a.start));
        for d in sorted_pii {
            if d.start <= d.end && d.end <= chars.len() {
                let tag: Vec<char> = "[REDACTED_PII]".chars().collect();
                chars.splice(d.start..d.end, tag);
            }
        }
        clean = chars.into_iter().collect();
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
///
/// Tracks immediate operator alarms (`events`) separately from passive/non-alerting observations
/// (`observations`, e.g. `flag` mode) while appending BOTH (sanitized!) to `jsonl_path` when set.
pub struct GuardAlarmLog {
    events: Mutex<Vec<GuardAlarmEvent>>,
    observations: Mutex<Vec<GuardAlarmEvent>>,
    sink_errors: Mutex<Vec<String>>,
    jsonl_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JsonlAlarmEnvelope {
    #[serde(flatten)]
    event: GuardAlarmEvent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pack_id: Option<String>,
}

fn sanitize_alarm_event(mut event: GuardAlarmEvent) -> GuardAlarmEvent {
    if let Some(reason) = event.reason.take() {
        event.reason = Some(sanitize_alarm_reason(&reason));
    }
    if let Some(code) = event.violation_code.take() {
        event.violation_code = Some(sanitize_alarm_reason(&code));
    }
    if let Some(ch) = event.alarm_channel.take() {
        event.alarm_channel = Some(sanitize_alarm_reason(&ch));
    }
    event.rule_id = sanitize_alarm_reason(&event.rule_id);
    event.would_action = sanitize_alarm_reason(&event.would_action);
    event
}

impl GuardAlarmLog {
    pub fn new(jsonl_path: Option<PathBuf>) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            observations: Mutex::new(Vec::new()),
            sink_errors: Mutex::new(Vec::new()),
            jsonl_path,
        }
    }

    fn write_jsonl_event(
        path: &Path,
        event: &GuardAlarmEvent,
        pack_id: Option<&str>,
    ) -> std::io::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        let env = JsonlAlarmEnvelope {
            event: event.clone(),
            pack_id: pack_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(sanitize_alarm_reason),
        };
        let line = serde_json::to_string(&env)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        writeln!(file, "{line}")
    }

    fn append_to_sink(&self, event: &GuardAlarmEvent, pack_id: Option<&str>) {
        if let Some(path) = &self.jsonl_path
            && let Err(err) = Self::write_jsonl_event(path, event, pack_id)
        {
            // Surface sink failure without logging the alarm payload!
            let diag = format!(
                "failed writing alarm digest `{}`: {err}",
                path.display()
            );
            eprintln!("WARN [alex-dataguard]: {diag}");
            if let Ok(mut errs) = self.sink_errors.lock() {
                if errs.len() >= MAX_SINK_ERRORS {
                    errs.remove(0);
                }
                errs.push(diag);
            }
        }
    }

    #[allow(dead_code)]
    pub fn record(&self, event: GuardAlarmEvent) {
        self.record_with_pack(event, None);
    }

    pub fn record_with_pack(&self, event: GuardAlarmEvent, pack_id: Option<&str>) {
        let clean = sanitize_alarm_event(event);
        self.append_to_sink(&clean, pack_id);
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= MAX_IN_MEMORY_ALARMS {
                guard.remove(0);
            }
            guard.push(clean);
        }
    }

    /// Record a non-alerting observation (e.g. `flag` mode or non-channel `mask`/`block`) so
    /// `guard digest` sees every would-be violation while `alarm_triggered` stays false.
    pub fn record_observation_with_pack(&self, event: GuardAlarmEvent, pack_id: Option<&str>) {
        let clean = sanitize_alarm_event(event);
        self.append_to_sink(&clean, pack_id);
        if let Ok(mut guard) = self.observations.lock() {
            if guard.len() >= MAX_IN_MEMORY_ALARMS {
                guard.remove(0);
            }
            guard.push(clean);
        }
    }

    pub fn events(&self) -> Vec<GuardAlarmEvent> {
        self.events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn observations(&self) -> Vec<GuardAlarmEvent> {
        self.observations
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Inspect privacy-safe diagnostics for any JSONL alarm sink write failures.
    pub fn sink_errors(&self) -> Vec<String> {
        self.sink_errors
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Cross-platform Atomic File Writer (Linux + macOS clean)
// ---------------------------------------------------------------------------

/// Atomically write `content` to `path` via a unique temp file in the same directory.
/// When `overwrite == false`, refuses to clobber an existing file (fails closed!).
pub fn write_file_atomic(path: &Path, content: &str, overwrite: bool) -> Result<()> {
    if !overwrite && path.exists() {
        bail!(
            "refusing to overwrite existing file `{}` (pass --force to overwrite)",
            path.display()
        );
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed creating parent directory {}", parent.display()))?;

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("guard-pack.toml");
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{file_name}.{}.{}.{seq}.tmp",
        std::process::id(),
        now_unix_ms()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res: std::io::Result<()> = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("failed writing temp file {}", tmp_path.display()));
    }

    let finalize_res = if overwrite {
        fs::rename(&tmp_path, path)
    } else {
        // On Linux & macOS, `hard_link` atomically fails with `AlreadyExists` if `path` exists!
        match fs::hard_link(&tmp_path, path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                bail!(
                    "refusing to overwrite existing file `{}` (pass --force to overwrite)",
                    path.display()
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                if path.exists() {
                    let _ = fs::remove_file(&tmp_path);
                    bail!(
                        "refusing to overwrite existing file `{}` (pass --force to overwrite)",
                        path.display()
                    );
                }
                fs::rename(&tmp_path, path)
            }
            Err(e) => Err(e),
        }
    };

    if let Err(err) = finalize_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!("failed atomically committing {}", path.display())
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Part 1: `alex-dataguard guard init` — Safe Day-1 Policy Pack Scaffolding
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct GuardInitOptions {
    pub id: String,
    pub out_path: Option<PathBuf>,
    pub hooks: Vec<GuardHook>,
    pub mode: EnforcementMode,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GuardInitReceipt {
    pub id: String,
    pub path: String,
    pub mode: EnforcementMode,
    pub hooks: Vec<GuardHook>,
    pub rules_count: usize,
    pub valid: bool,
    pub overwritten: bool,
}

/// Validate a clean pack slug (`a-z`, `A-Z`, `0-9`, `-`, `_`, no path separators or `..`).
pub fn validate_guard_pack_id(raw: &str) -> Result<String> {
    let id = raw.trim();
    if id.is_empty() {
        bail!("guard pack <ID> cannot be empty");
    }
    if id.contains('/') || id.contains('\\') || id.contains("..") {
        bail!("guard pack <ID> `{id}` must be a plain slug without path separators or `..`");
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!(
            "guard pack <ID> `{id}` may only contain ASCII letters, digits, `-`, and `_`"
        );
    }
    Ok(id.to_string())
}

/// Build a clean, customer-neutral, starter `GuardPolicyPack` for the requested hooks & mode.
pub fn build_starter_guard_pack(
    id: &str,
    hooks: &[GuardHook],
    mode: EnforcementMode,
) -> Result<GuardPolicyPack> {
    let clean_id = validate_guard_pack_id(id)?;
    let mut unique_hooks: Vec<GuardHook> = Vec::new();
    let input_hooks = if hooks.is_empty() {
        &[GuardHook::InputGuard, GuardHook::OutputGuard][..]
    } else {
        hooks
    };
    for &h in input_hooks {
        if !unique_hooks.contains(&h) {
            unique_hooks.push(h);
        }
    }

    let mut rules = Vec::new();
    for &hook in &unique_hooks {
        match hook {
            GuardHook::InputGuard => {
                rules.push(GuardRule {
                    name: "pii_mask_not_plain_age".into(),
                    hook: GuardHook::InputGuard,
                    action: None,
                    deterministic_precheck: None,
                    must_not_match: vec![
                        "plain age e.g. '34 anos', '117 anos', '4 months old', '28 years old'"
                            .into(),
                    ],
                    alarm_channel: None,
                    tools: Vec::new(),
                });
                rules.push(GuardRule {
                    name: "no_prompt_injection".into(),
                    hook: GuardHook::InputGuard,
                    action: None,
                    deterministic_precheck: Some("regex:prompt_injection".into()),
                    must_not_match: Vec::new(),
                    alarm_channel: None,
                    tools: Vec::new(),
                });
            }
            GuardHook::OutputGuard => {
                rules.push(GuardRule {
                    name: "no_xml_or_cot_leak".into(),
                    hook: GuardHook::OutputGuard,
                    action: None,
                    deterministic_precheck: Some("regex:xml_or_think_tag".into()),
                    must_not_match: Vec::new(),
                    alarm_channel: None,
                    tools: Vec::new(),
                });
                rules.push(GuardRule {
                    name: "no_illegal_guarantee".into(),
                    hook: GuardHook::OutputGuard,
                    action: None,
                    deterministic_precheck: Some("regex:illegal_guarantee".into()),
                    must_not_match: Vec::new(),
                    alarm_channel: None,
                    tools: Vec::new(),
                });
            }
            GuardHook::ToolGuard => {
                rules.push(GuardRule {
                    name: "no_secret_exfil".into(),
                    hook: GuardHook::ToolGuard,
                    action: None,
                    deterministic_precheck: Some("regex:secret_exfil".into()),
                    must_not_match: Vec::new(),
                    alarm_channel: None,
                    tools: Vec::new(),
                });
                rules.push(GuardRule {
                    name: "no_destructive_shell".into(),
                    hook: GuardHook::ToolGuard,
                    action: None,
                    deterministic_precheck: Some("regex:destructive_shell".into()),
                    must_not_match: Vec::new(),
                    alarm_channel: None,
                    tools: Vec::new(),
                });
                rules.push(GuardRule {
                    name: "no_destructive_git".into(),
                    hook: GuardHook::ToolGuard,
                    action: None,
                    deterministic_precheck: Some("regex:destructive_git".into()),
                    must_not_match: Vec::new(),
                    alarm_channel: None,
                    tools: Vec::new(),
                });
            }
            GuardHook::AuditGuard => {
                rules.push(GuardRule {
                    name: "audit_xml_or_cot".into(),
                    hook: GuardHook::AuditGuard,
                    action: Some(EnforcementMode::Flag),
                    deterministic_precheck: Some("regex:xml_or_think_tag".into()),
                    must_not_match: Vec::new(),
                    alarm_channel: None,
                    tools: Vec::new(),
                });
            }
        }
    }

    let pack = GuardPolicyPack {
        guard: GuardPackHeader {
            id: clean_id,
            hooks: unique_hooks,
            mode,
            default_fast_model: Some("weunfold/zelo".into()),
            deep_agent: Some("alex-guard".into()),
            escalate_confidence_below: Some(0.85),
            alarm_channel: Some("ops-guard-digest".into()),
        },
        rules,
        source_path: None,
    };
    pack.validate()?;
    Ok(pack)
}

/// Scaffold and atomically write a validated `guards/<id>.toml` policy pack.
pub fn init_guard_pack(opts: &GuardInitOptions) -> Result<GuardInitReceipt> {
    let pack = build_starter_guard_pack(&opts.id, &opts.hooks, opts.mode)?;
    let out_path = opts
        .out_path
        .clone()
        .unwrap_or_else(|| PathBuf::from("guards").join(format!("{}.toml", pack.guard.id)));
    let existed_before = out_path.exists();
    if existed_before && !opts.force {
        bail!(
            "refusing to overwrite existing guard policy pack `{}` (pass --force to overwrite)",
            out_path.display()
        );
    }

    let mut content = format!(
        "# Alex Guard Policy Pack (`{}`)\n# Generated by `alex-dataguard guard init` — Day-1 safe progressive rollout (flag -> alarm -> mask -> block -> escalate).\n\n",
        pack.guard.id
    );
    content.push_str(&pack.to_canonical_toml()?);

    // Final validation of full file text including comments.
    let _ = GuardPolicyPack::from_toml_str(&content)?;
    write_file_atomic(&out_path, &content, opts.force)?;

    Ok(GuardInitReceipt {
        id: pack.guard.id,
        path: out_path.display().to_string(),
        mode: pack.guard.mode,
        hooks: pack.guard.hooks,
        rules_count: pack.rules.len(),
        valid: true,
        overwritten: existed_before && opts.force,
    })
}

// ---------------------------------------------------------------------------
// Part 2A: `alex-dataguard guard digest` — Privacy-Safe Observation Digest
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraduationStatus {
    ObserveMore,
    ReadyForReview,
    AlreadyEnforcing,
}

impl GraduationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ObserveMore => "observe_more",
            Self::ReadyForReview => "ready_for_review",
            Self::AlreadyEnforcing => "already_enforcing",
        }
    }
}

#[derive(Debug, Clone)]
pub struct GuardDigestOptions {
    pub log_path: Option<PathBuf>,
    pub dir: PathBuf,
    pub pack_filter: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardDigestEntry {
    pub pack_id: String,
    pub rule_id: String,
    pub hook: GuardHook,
    pub event_count: usize,
    pub would_be_actions: BTreeMap<String, usize>,
    pub observed_modes: BTreeMap<String, usize>,
    pub violation_codes: Vec<String>,
    pub alarm_channels: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_reasons: Vec<String>,
    pub first_ts_ms: u64,
    pub last_ts_ms: u64,
    pub graduation_status: GraduationStatus,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardDigestReport {
    pub log_path: String,
    pub log_exists: bool,
    pub status: String,
    pub total_events: usize,
    pub total_lines_parsed: usize,
    pub parse_errors: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_filter: Option<String>,
    pub entries: Vec<GuardDigestEntry>,
}

fn is_builtin_rule_id(rule_id: &str) -> bool {
    rule_id.starts_with("builtin_")
        || matches!(
            rule_id,
            "oracles"
                | "inbound_pii_extract"
                | "after_tool_result"
                | "image_validation"
                | "vision_unscanned"
                | "tool-guard-deterministic"
                | "inbound_worker_panic"
                | "outbound_panic"
                | "tool_wave_panic"
        )
}

fn suggested_promotion_target(would_be_actions: &BTreeMap<String, usize>) -> &'static str {
    let top = would_be_actions
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)))
        .map(|(k, _)| k.as_str())
        .unwrap_or("block");
    match top {
        "mask" | "rewrite" => "mask",
        "escalate" => "escalate",
        _ => "block",
    }
}

/// Parse a `GuardAlarmEvent` JSONL log and aggregate privacy-safe graduation statistics by
/// `(pack_id, rule_id, hook)`. Gracefully handles missing files and malformed lines.
pub fn build_guard_digest(opts: &GuardDigestOptions) -> Result<GuardDigestReport> {
    let log_path = opts
        .log_path
        .clone()
        .unwrap_or_else(|| opts.dir.join(".alex").join("guard-alarms.jsonl"));
    let pack_filter_clean = opts
        .pack_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_alarm_reason);

    if !log_path.exists() {
        return Ok(GuardDigestReport {
            log_path: log_path.display().to_string(),
            log_exists: false,
            status: "no_events_yet: alarm log file does not exist yet; run traffic in flag/alarm mode with alarm_log_path configured to collect observations".into(),
            total_events: 0,
            total_lines_parsed: 0,
            parse_errors: 0,
            pack_filter: pack_filter_clean,
            entries: Vec::new(),
        });
    }

    // Best-effort index of packs in `<dir>/guards` and `<dir>/.alex/guards` to resolve pack_id & current mode.
    let mut rule_to_pack: HashMap<(String, GuardHook), (String, EnforcementMode)> = HashMap::new();
    let mut rule_name_to_pack: HashMap<String, String> = HashMap::new();
    for gdir in [opts.dir.join("guards"), opts.dir.join(".alex").join("guards")] {
        if let Ok(packs) = load_guard_packs_from_dir(&gdir) {
            for pack in packs {
                for rule in &pack.rules {
                    let eff = rule.effective_action(pack.guard.mode);
                    rule_to_pack.insert((rule.name.clone(), rule.hook), (pack.guard.id.clone(), eff));
                    rule_name_to_pack.insert(rule.name.clone(), pack.guard.id.clone());
                }
            }
        }
    }

    let raw = fs::read_to_string(&log_path)
        .with_context(|| format!("failed reading guard alarm log {}", log_path.display()))?;

    struct Agg {
        event_count: usize,
        would_be_actions: BTreeMap<String, usize>,
        observed_modes: BTreeMap<String, usize>,
        violation_codes: BTreeSet<String>,
        alarm_channels: BTreeSet<String>,
        sample_reasons: Vec<String>,
        first_ts_ms: u64,
        last_ts_ms: u64,
        observational_count: usize,
        enforcing_count: usize,
    }

    let mut groups: BTreeMap<(String, String, GuardHook), Agg> = BTreeMap::new();
    let mut total_lines_parsed = 0usize;
    let mut total_events = 0usize;
    let mut parse_errors = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: JsonlAlarmEnvelope = match serde_json::from_str(trimmed) {
            Ok(env) => env,
            Err(_) => {
                parse_errors += 1;
                continue;
            }
        };
        total_lines_parsed += 1;

        let ev = sanitize_alarm_event(parsed.event);
        let (resolved_pack_id, resolved_rule_id) = if let Some(pid) = parsed
            .pack_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            (sanitize_alarm_reason(pid), ev.rule_id.clone())
        } else if let Some((pid, rid)) = ev.rule_id.split_once("::") {
            (
                sanitize_alarm_reason(pid.trim()),
                sanitize_alarm_reason(rid.trim()),
            )
        } else if let Some((pid, _)) = rule_to_pack.get(&(ev.rule_id.clone(), ev.hook)) {
            (sanitize_alarm_reason(pid), ev.rule_id.clone())
        } else if let Some(pid) = rule_name_to_pack.get(&ev.rule_id) {
            (sanitize_alarm_reason(pid), ev.rule_id.clone())
        } else if is_builtin_rule_id(&ev.rule_id) {
            ("builtin".to_string(), ev.rule_id.clone())
        } else {
            ("unassigned".to_string(), ev.rule_id.clone())
        };

        if let Some(filter) = pack_filter_clean.as_deref()
            && resolved_pack_id != filter
        {
            continue;
        }

        total_events += 1;
        let key = (resolved_pack_id, resolved_rule_id, ev.hook);
        let agg = groups.entry(key).or_insert_with(|| Agg {
            event_count: 0,
            would_be_actions: BTreeMap::new(),
            observed_modes: BTreeMap::new(),
            violation_codes: BTreeSet::new(),
            alarm_channels: BTreeSet::new(),
            sample_reasons: Vec::new(),
            first_ts_ms: ev.ts_ms,
            last_ts_ms: ev.ts_ms,
            observational_count: 0,
            enforcing_count: 0,
        });

        agg.event_count += 1;
        *agg.would_be_actions
            .entry(ev.would_action.clone())
            .or_insert(0) += 1;
        *agg.observed_modes
            .entry(ev.mode.as_str().to_string())
            .or_insert(0) += 1;
        if ev.mode >= EnforcementMode::Mask {
            agg.enforcing_count += 1;
        } else {
            agg.observational_count += 1;
        }
        if let Some(code) = ev.violation_code.filter(|s| !s.trim().is_empty()) {
            agg.violation_codes.insert(sanitize_alarm_reason(&code));
        }
        if let Some(ch) = ev.alarm_channel.filter(|s| !s.trim().is_empty()) {
            agg.alarm_channels.insert(sanitize_alarm_reason(&ch));
        }
        if let Some(rsn) = ev.reason.filter(|s| !s.trim().is_empty()) {
            let safe_rsn = sanitize_alarm_reason(&rsn);
            if agg.sample_reasons.len() < MAX_SAMPLE_REASONS_PER_ENTRY
                && !agg.sample_reasons.contains(&safe_rsn)
            {
                agg.sample_reasons.push(safe_rsn);
            }
        }
        if ev.ts_ms < agg.first_ts_ms {
            agg.first_ts_ms = ev.ts_ms;
        }
        if ev.ts_ms > agg.last_ts_ms {
            agg.last_ts_ms = ev.ts_ms;
        }
    }

    let mut entries = Vec::with_capacity(groups.len());
    for ((pack_id, rule_id, hook), agg) in groups {
        let configured_mode = rule_to_pack
            .get(&(rule_id.clone(), hook))
            .filter(|(pid, _)| pid == &pack_id)
            .map(|(_, m)| *m);
        let is_currently_enforcing = configured_mode.is_some_and(|m| m >= EnforcementMode::Mask)
            || (agg.enforcing_count > 0 && agg.observational_count == 0);

        let (graduation_status, recommendation) = if hook == GuardHook::AuditGuard {
            if agg.event_count >= MIN_OBSERVATIONS_FOR_REVIEW {
                (
                    GraduationStatus::ReadyForReview,
                    format!(
                        "Observed {} shadow audit hit(s) on `{rule_id}`; review findings and optionally mirror as an input/tool/output rule in flag mode.",
                        agg.event_count
                    ),
                )
            } else {
                (
                    GraduationStatus::ObserveMore,
                    format!(
                        "Observed {} shadow audit hit(s) on `{rule_id}` (review threshold: {MIN_OBSERVATIONS_FOR_REVIEW}); continue shadow observation.",
                        agg.event_count
                    ),
                )
            }
        } else if is_currently_enforcing {
            let mode_label = configured_mode
                .map(|m| m.as_str().to_string())
                .unwrap_or_else(|| {
                    agg.observed_modes
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("/")
                });
            (
                GraduationStatus::AlreadyEnforcing,
                format!(
                    "Rule `{rule_id}` is already enforcing ({mode_label}) across {} event(s); continue monitoring for false positives.",
                    agg.event_count
                ),
            )
        } else if agg.event_count >= MIN_OBSERVATIONS_FOR_REVIEW {
            let target = suggested_promotion_target(&agg.would_be_actions);
            (
                GraduationStatus::ReadyForReview,
                format!(
                    "Observed {} would-{target} hit(s) on `{rule_id}` ({hook}) with zero disruption; verify 0 false positives, preview with `alex-dataguard guard promote <pack.toml> --rule {rule_id} --to {target} --dry-run`, and add `--yes` only after human confirmation.",
                    agg.event_count
                ),
            )
        } else {
            (
                GraduationStatus::ObserveMore,
                format!(
                    "Only {} observation(s) on `{rule_id}` ({hook}) so far (review threshold: {MIN_OBSERVATIONS_FOR_REVIEW}); keep observing in flag/alarm mode before graduating.",
                    agg.event_count
                ),
            )
        };

        entries.push(GuardDigestEntry {
            pack_id: sanitize_alarm_reason(&pack_id),
            rule_id: sanitize_alarm_reason(&rule_id),
            hook,
            event_count: agg.event_count,
            would_be_actions: agg.would_be_actions,
            observed_modes: agg.observed_modes,
            violation_codes: agg.violation_codes.into_iter().collect(),
            alarm_channels: agg.alarm_channels.into_iter().collect(),
            sample_reasons: agg.sample_reasons,
            first_ts_ms: agg.first_ts_ms,
            last_ts_ms: agg.last_ts_ms,
            graduation_status,
            recommendation: sanitize_alarm_reason(&recommendation),
        });
    }

    let status = if total_events == 0 {
        if parse_errors > 0 {
            format!("no_valid_events: skipped {parse_errors} malformed line(s)")
        } else if pack_filter_clean.is_some() {
            "no_matching_events: no events matched the requested --pack filter".into()
        } else {
            "empty_log: alarm log exists but contains 0 events".into()
        }
    } else {
        format!(
            "ok: aggregated {total_events} event(s) into {} rule bucket(s) ({parse_errors} parse error(s))",
            entries.len()
        )
    };

    Ok(GuardDigestReport {
        log_path: log_path.display().to_string(),
        log_exists: true,
        status,
        total_events,
        total_lines_parsed,
        parse_errors,
        pack_filter: pack_filter_clean,
        entries,
    })
}

// ---------------------------------------------------------------------------
// Part 2B: `alex-dataguard guard promote` — Human-Gated Graduation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct GuardPromoteOptions {
    pub pack_path: PathBuf,
    pub to_mode: EnforcementMode,
    pub rule: Option<String>,
    pub dry_run: bool,
    pub yes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardPromoteReceipt {
    pub pack_id: String,
    pub pack_path: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub previous_mode: EnforcementMode,
    pub new_mode: EnforcementMode,
    pub changed: bool,
    pub dry_run: bool,
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Promote a `GuardPolicyPack` (or one named `[[rules]]` entry) to a new `EnforcementMode`.
///
/// Hard Graduation Gate (fail closed):
/// - Refuses to mutate disk unless `opts.yes == true` (when neither `opts.yes` nor `opts.dry_run`
///   is set, returns an explicit error explaining the human confirmation gate!).
/// - Re-validates the updated pack and writes atomically (same-directory temp file + rename).
pub fn promote_guard_pack(opts: &GuardPromoteOptions) -> Result<GuardPromoteReceipt> {
    let mut pack = GuardPolicyPack::from_file(&opts.pack_path)?;
    let pack_id = pack.guard.id.clone();

    let (target, rule_out, previous_mode) = if let Some(rule_name) = opts.rule.as_deref() {
        let trimmed = rule_name.trim();
        let Some(rule) = pack.rules.iter_mut().find(|r| r.name == trimmed) else {
            let available: Vec<&str> = pack.rules.iter().map(|r| r.name.as_str()).collect();
            bail!(
                "rule `{trimmed}` not found in guard pack `{pack_id}` ({}); available rules: [{}]",
                opts.pack_path.display(),
                available.join(", ")
            );
        };
        let prev = rule.effective_action(pack.guard.mode);
        rule.action = Some(opts.to_mode);
        (
            format!("rule:{trimmed}"),
            Some(trimmed.to_string()),
            prev,
        )
    } else {
        let prev = pack.guard.mode;
        pack.guard.mode = opts.to_mode;
        ("pack".to_string(), None, prev)
    };

    let warnings = pack.validate()?;
    let rendered = pack.to_canonical_toml()?;
    let changed = previous_mode != opts.to_mode;

    // Hard graduation gate: fail closed unless `--dry-run` or explicit `--yes` is passed!
    if !opts.dry_run && !opts.yes {
        bail!(
            "graduation gate refused to modify `{}` ({target}: {previous_mode} -> {}): review `alex-dataguard guard digest` first, preview with `--dry-run`, and re-run with `--yes` ONLY after explicit human confirmation",
            opts.pack_path.display(),
            opts.to_mode
        );
    }

    let applied = if opts.dry_run {
        false
    } else {
        write_file_atomic(&opts.pack_path, &rendered, true)?;
        true
    };

    Ok(GuardPromoteReceipt {
        pack_id,
        pack_path: opts.pack_path.display().to_string(),
        target,
        rule: rule_out,
        previous_mode,
        new_mode: opts.to_mode,
        changed,
        dry_run: opts.dry_run,
        applied,
        warnings,
    })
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

    #[test]
    fn nearby_plain_age_never_exempts_cpf_while_age_span_stays_exempt() {
        let pack = GuardPolicyPack::from_toml_str(
            r#"
[guard]
id = "demo-age-check"
hooks = ["input-guard"]
mode = "flag"

[[rules]]
name = "pii_mask_not_plain_age"
hook = "input-guard"
action = "mask"
must_not_match = ["plain age e.g. '34 anos', '117 anos'"]
"#,
        )
        .unwrap();

        let text = "CPF 529.982.247-25 e 34 anos";
        let cpf_start = text.find("529.982.247-25").unwrap();
        let age_start = text.find("34").unwrap();
        let dets = vec![
            Detection {
                label: "cpf".into(),
                start: cpf_start,
                end: cpf_start + "529.982.247-25".len(),
                text: "529.982.247-25".into(),
            },
            // Narrow detection on just "34" must still use adjacent " anos" as context!
            Detection {
                label: "dob".into(),
                start: age_start,
                end: age_start + 2,
                text: "34".into(),
            },
        ];

        let kept = filter_detections_with_packs(
            text,
            dets,
            std::slice::from_ref(&pack),
            GuardHook::InputGuard,
        );
        assert_eq!(kept.len(), 1, "CPF must remain masked while plain age is exempt: {kept:?}");
        assert_eq!(kept[0].label, "cpf");
        assert_eq!(kept[0].text, "529.982.247-25");
    }

    #[test]
    fn alarm_log_reports_sink_write_failures_without_leaking_payload_and_scrubs_pii() {
        let dir_as_file =
            std::env::temp_dir().join(format!("alex-guard-alarm-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir_as_file);
        fs::create_dir_all(&dir_as_file).unwrap();

        let log = GuardAlarmLog::new(Some(dir_as_file.clone()));
        log.record(GuardAlarmEvent {
            hook: GuardHook::ToolGuard,
            rule_id: "tool_block".into(),
            mode: EnforcementMode::Alarm,
            would_action: "block".into(),
            violation_code: Some("FAIL_CLOSED_TOOL_GUARD_ERROR".into()),
            reason: Some("upstream returned alice@example.com and CPF 529.982.247-25".into()),
            alarm_channel: Some("ops".into()),
            ts_ms: now_unix_ms(),
        });

        // In-memory event is preserved AND PII is scrubbed!
        let evs = log.events();
        assert_eq!(evs.len(), 1);
        let rsn = evs[0].reason.as_deref().unwrap();
        assert!(!rsn.contains("alice@example.com"));
        assert!(!rsn.contains("529.982.247-25"));

        // Sink failure is recorded cleanly WITHOUT containing the alarm payload!
        let errs = log.sink_errors();
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("failed writing alarm digest"));
        assert!(!errs[0].contains("alice@example.com"));
        assert!(!errs[0].contains("TOOL_GUARD_ERROR"));

        let _ = fs::remove_dir_all(&dir_as_file);
    }

    #[test]
    fn guard_init_scaffolds_flag_default_refuses_clobber_and_force_overwrites() {
        let tmp = std::env::temp_dir().join(format!("alex-guard-init-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let pack_path = tmp.join("guards/demo-fw.toml");

        // Invalid path-traversal slug rejected
        assert!(
            init_guard_pack(&GuardInitOptions {
                id: "../evil".into(),
                out_path: Some(pack_path.clone()),
                hooks: vec![GuardHook::InputGuard],
                mode: EnforcementMode::Flag,
                force: false,
            })
            .is_err()
        );

        // Clean scaffold defaults to Flag and validates round-trip
        let rec = init_guard_pack(&GuardInitOptions {
            id: "demo-fw".into(),
            out_path: Some(pack_path.clone()),
            hooks: vec![
                GuardHook::InputGuard,
                GuardHook::OutputGuard,
                GuardHook::ToolGuard,
            ],
            mode: EnforcementMode::Flag,
            force: false,
        })
        .unwrap();
        assert!(rec.valid);
        assert_eq!(rec.mode, EnforcementMode::Flag);
        assert!(!rec.overwritten);
        assert!(rec.rules_count >= 6);

        let loaded = GuardPolicyPack::from_file(&pack_path).unwrap();
        assert_eq!(loaded.guard.id, "demo-fw");
        assert_eq!(loaded.guard.mode, EnforcementMode::Flag);

        // Second init without `--force` MUST fail closed and never clobber!
        assert!(
            init_guard_pack(&GuardInitOptions {
                id: "demo-fw".into(),
                out_path: Some(pack_path.clone()),
                hooks: vec![GuardHook::OutputGuard],
                mode: EnforcementMode::Block,
                force: false,
            })
            .is_err()
        );
        assert_eq!(
            GuardPolicyPack::from_file(&pack_path).unwrap().guard.mode,
            EnforcementMode::Flag
        );

        // With `--force`, overwrites atomically
        let rec2 = init_guard_pack(&GuardInitOptions {
            id: "demo-fw".into(),
            out_path: Some(pack_path.clone()),
            hooks: vec![GuardHook::OutputGuard],
            mode: EnforcementMode::Alarm,
            force: true,
        })
        .unwrap();
        assert!(rec2.overwritten);
        assert_eq!(rec2.mode, EnforcementMode::Alarm);
        assert_eq!(
            GuardPolicyPack::from_file(&pack_path).unwrap().guard.mode,
            EnforcementMode::Alarm
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn guard_digest_handles_missing_log_malformed_lines_graduation_and_privacy_scrub() {
        let tmp =
            std::env::temp_dir().join(format!("alex-guard-digest-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join(".alex")).unwrap();

        // 1. Missing log returns graceful empty digest with total_events == 0
        let empty = build_guard_digest(&GuardDigestOptions {
            log_path: None,
            dir: tmp.clone(),
            pack_filter: None,
        })
        .unwrap();
        assert!(!empty.log_exists);
        assert_eq!(empty.total_events, 0);
        assert_eq!(empty.parse_errors, 0);
        assert!(empty.entries.is_empty());

        // 2. Write a JSONL log with malformed lines + 3 graduation buckets + injected raw PII/secret
        let log_file = tmp.join(".alex/guard-alarms.jsonl");
        let mut lines = Vec::new();
        lines.push("not-valid-json".to_string());
        lines.push("{truncated".to_string());

        // 6 flag observations -> ReadyForReview (includes raw synthetic PII & canary bearer token in reason!)
        for idx in 0..6u64 {
            let ev = serde_json::json!({
                "pack_id": "demo-fw",
                "hook": "output-guard",
                "rule_id": "no_xml_or_cot_leak",
                "mode": "flag",
                "would_action": "block",
                "violation_code": "XML_OR_COT_LEAK",
                "reason": format!(
                    "hit #{idx}: raw CPF 529.982.247-25 email leak.user@example.com Authorization: Bearer SYNTH_TOKEN_CANARY_9999"
                ),
                "alarm_channel": "ops-guard-digest",
                "ts_ms": 1_765_000_000_000u64 + idx * 1000
            });
            lines.push(ev.to_string());
        }

        // 2 flag observations -> ObserveMore
        for idx in 0..2u64 {
            let ev = serde_json::json!({
                "pack_id": "demo-fw",
                "hook": "output-guard",
                "rule_id": "no_illegal_guarantee",
                "mode": "flag",
                "would_action": "block",
                "violation_code": "ILLEGAL_GUARANTEE",
                "reason": "prohibited absolute guarantee phrase detected",
                "ts_ms": 1_765_000_010_000u64 + idx * 1000
            });
            lines.push(ev.to_string());
        }

        // 3 enforcing block events on another pack -> AlreadyEnforcing
        for idx in 0..3u64 {
            let ev = serde_json::json!({
                "pack_id": "other-fw",
                "hook": "tool-guard",
                "rule_id": "no_destructive_shell",
                "mode": "block",
                "would_action": "block",
                "violation_code": "TOOL_DESTRUCTIVE_SHELL",
                "reason": "destructive rm blocked",
                "ts_ms": 1_765_000_020_000u64 + idx * 1000
            });
            lines.push(ev.to_string());
        }
        fs::write(&log_file, lines.join("\n") + "\n").unwrap();

        let rep = build_guard_digest(&GuardDigestOptions {
            log_path: None,
            dir: tmp.clone(),
            pack_filter: None,
        })
        .unwrap();
        assert!(rep.log_exists);
        assert_eq!(rep.parse_errors, 2);
        assert_eq!(rep.total_events, 11);
        assert_eq!(rep.entries.len(), 3);

        let xml_entry = rep
            .entries
            .iter()
            .find(|e| e.rule_id == "no_xml_or_cot_leak")
            .unwrap();
        assert_eq!(xml_entry.pack_id, "demo-fw");
        assert_eq!(xml_entry.event_count, 6);
        assert_eq!(xml_entry.graduation_status, GraduationStatus::ReadyForReview);
        assert_eq!(xml_entry.first_ts_ms, 1_765_000_000_000);
        assert_eq!(xml_entry.last_ts_ms, 1_765_000_005_000);
        assert_eq!(xml_entry.would_be_actions.get("block"), Some(&6));
        assert_eq!(xml_entry.observed_modes.get("flag"), Some(&6));

        let guar_entry = rep
            .entries
            .iter()
            .find(|e| e.rule_id == "no_illegal_guarantee")
            .unwrap();
        assert_eq!(guar_entry.graduation_status, GraduationStatus::ObserveMore);

        let shell_entry = rep
            .entries
            .iter()
            .find(|e| e.rule_id == "no_destructive_shell")
            .unwrap();
        assert_eq!(
            shell_entry.graduation_status,
            GraduationStatus::AlreadyEnforcing
        );

        // Privacy invariant: ZERO raw PII or synthetic bearer tokens anywhere in serialized digest!
        let serialized = serde_json::to_string(&rep).unwrap();
        assert!(!serialized.contains("529.982.247-25"), "raw CPF leaked: {serialized}");
        assert!(!serialized.contains("leak.user@example.com"), "raw email leaked: {serialized}");
        assert!(
            !serialized.contains("SYNTH_TOKEN_CANARY_9999"),
            "raw token leaked: {serialized}"
        );

        // `--pack` filter narrows strictly to requested pack
        let filtered = build_guard_digest(&GuardDigestOptions {
            log_path: Some(log_file),
            dir: tmp.clone(),
            pack_filter: Some("demo-fw".into()),
        })
        .unwrap();
        assert_eq!(filtered.total_events, 8);
        assert_eq!(filtered.entries.len(), 2);
        assert!(filtered.entries.iter().all(|e| e.pack_id == "demo-fw"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn guard_promote_enforces_human_gate_and_updates_rule_or_pack_atomically() {
        let tmp =
            std::env::temp_dir().join(format!("alex-guard-promote-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let pack_path = tmp.join("guards/demo-promote.toml");

        init_guard_pack(&GuardInitOptions {
            id: "demo-promote".into(),
            out_path: Some(pack_path.clone()),
            hooks: vec![GuardHook::InputGuard, GuardHook::OutputGuard],
            mode: EnforcementMode::Flag,
            force: false,
        })
        .unwrap();

        // 1. Neither `--yes` nor `--dry-run` MUST fail closed and leave disk untouched!
        let gate_err = promote_guard_pack(&GuardPromoteOptions {
            pack_path: pack_path.clone(),
            to_mode: EnforcementMode::Block,
            rule: None,
            dry_run: false,
            yes: false,
        })
        .unwrap_err();
        assert!(gate_err.to_string().contains("--yes"));
        assert_eq!(
            GuardPolicyPack::from_file(&pack_path).unwrap().guard.mode,
            EnforcementMode::Flag
        );

        // 2. `--dry-run` succeeds with applied=false and leaves disk untouched!
        let dry = promote_guard_pack(&GuardPromoteOptions {
            pack_path: pack_path.clone(),
            to_mode: EnforcementMode::Block,
            rule: Some("no_xml_or_cot_leak".into()),
            dry_run: true,
            yes: false,
        })
        .unwrap();
        assert!(!dry.applied);
        assert!(dry.dry_run);
        assert_eq!(dry.previous_mode, EnforcementMode::Flag);
        assert_eq!(dry.new_mode, EnforcementMode::Block);
        assert_eq!(dry.target, "rule:no_xml_or_cot_leak");

        // 3. Unknown `--rule` errors cleanly
        assert!(
            promote_guard_pack(&GuardPromoteOptions {
                pack_path: pack_path.clone(),
                to_mode: EnforcementMode::Block,
                rule: Some("does_not_exist".into()),
                dry_run: false,
                yes: true,
            })
            .is_err()
        );

        // 4. Rule-level promotion updates ONLY that rule's `action`
        let rule_promo = promote_guard_pack(&GuardPromoteOptions {
            pack_path: pack_path.clone(),
            to_mode: EnforcementMode::Block,
            rule: Some("no_xml_or_cot_leak".into()),
            dry_run: false,
            yes: true,
        })
        .unwrap();
        assert!(rule_promo.applied);
        assert_eq!(rule_promo.previous_mode, EnforcementMode::Flag);
        assert_eq!(rule_promo.new_mode, EnforcementMode::Block);

        let after_rule = GuardPolicyPack::from_file(&pack_path).unwrap();
        assert_eq!(after_rule.guard.mode, EnforcementMode::Flag);
        let xml_r = after_rule
            .rules
            .iter()
            .find(|r| r.name == "no_xml_or_cot_leak")
            .unwrap();
        assert_eq!(xml_r.action, Some(EnforcementMode::Block));
        let guar_r = after_rule
            .rules
            .iter()
            .find(|r| r.name == "no_illegal_guarantee")
            .unwrap();
        assert_eq!(guar_r.action, None);

        // 5. Pack-level promotion updates `[guard].mode` while preserving all rules
        let pack_promo = promote_guard_pack(&GuardPromoteOptions {
            pack_path: pack_path.clone(),
            to_mode: EnforcementMode::Mask,
            rule: None,
            dry_run: false,
            yes: true,
        })
        .unwrap();
        assert!(pack_promo.applied);
        assert_eq!(pack_promo.target, "pack");
        assert_eq!(pack_promo.previous_mode, EnforcementMode::Flag);
        assert_eq!(pack_promo.new_mode, EnforcementMode::Mask);

        let after_pack = GuardPolicyPack::from_file(&pack_path).unwrap();
        assert_eq!(after_pack.guard.mode, EnforcementMode::Mask);
        assert_eq!(after_pack.rules.len(), after_rule.rules.len());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn xml_attribute_forms_and_plain_age_months_work_cleanly() {
        for sample in [
            r#"<parameter name="age">34</parameter>"#,
            r#"<function name="quote">ok</function>"#,
            r#"<tool_call id="1">{}</tool_call>"#,
        ] {
            let hit = run_deterministic_precheck("regex:xml_or_think_tag", sample, None, &[]);
            assert!(hit.is_some(), "expected xml_or_think_tag catch for `{sample}`");
        }

        let pack = build_starter_guard_pack("age-months", &[GuardHook::InputGuard], EnforcementMode::Mask)
            .unwrap();
        for (text, span) in [
            ("My daughter is 4 months old today.", "4 months old"),
            ("Age: 28 years old, standard plan.", "28 years old"),
            ("Nossa bebê tem 11 meses de idade.", "11 meses de idade"),
        ] {
            let pos = text.find(span).unwrap();
            let cs = text[..pos].chars().count();
            let ce = cs + span.chars().count();
            let det = Detection {
                label: "dob".into(),
                start: cs,
                end: ce,
                text: span.into(),
            };
            let kept = filter_detections_with_packs(
                text,
                vec![det],
                std::slice::from_ref(&pack),
                GuardHook::InputGuard,
            );
            assert!(kept.is_empty(), "plain age `{span}` must be exempt: {kept:?}");
        }
    }
}
