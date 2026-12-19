//! Dynamic Settings Ontology Repository (`alex.setting.v1`).
//!
//! Follows Alex's Dynamic Ontology two-ring architecture with 0 B Core bloat:
//! - Inner Ring (frozen safety floor): WCAG 2.2 AA contrast validation on color pairs,
//!   strict `deny_unknown_fields` schemas, `O_NOFOLLOW` FD-anchored confinement, zero
//!   arbitrary JS/HTML/CSS injection, and Owner-only mutations.
//! - Outer Ring (evolvable repo-backed settings):
//!   - Definitions live in `<alex_dir>/repo/.alex/settings/<id>.json` (`alex.setting.v1`)
//!   - Active values live in `<alex_dir>/repo/.alex/settings/values.json` (`alex.settings.values.v1`)
//!   - Built-in standard settings merge cleanly with repo overrides and newly forged settings.
//!   - Every mutation commits via `IdentityRepo`'s isolated-index Git transaction and
//!     broadcasts a live SSE event (`/_alex/settings/events`) for zero-rebuild hot reload.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::broadcast;

use crate::identity_repo::{
    IdentityError, IdentityRepo, WCAG_AA_CONTROL_RATIO, WCAG_AA_TEXT_RATIO, contrast_ratio,
    fstat_fd, open_confined_subdir, parse_hex_rgb, read_confined_regular_optional,
};

pub const SETTING_SCHEMA_V1: &str = "alex.setting.v1";
pub const SETTINGS_SNAPSHOT_SCHEMA_V1: &str = "alex.settings.v1";
pub const SETTINGS_VALUES_SCHEMA_V1: &str = "alex.settings.values.v1";

pub const MAX_SETTING_BYTES: usize = 16 * 1024;
pub const MAX_VALUES_BYTES: usize = 128 * 1024;
pub const MAX_SETTING_ID_LEN: usize = 64;
pub const MAX_REPO_SETTINGS: usize = 128;
pub const MAX_FIELDS_PER_SETTING: usize = 16;
pub const MAX_OPTIONS_PER_FIELD: usize = 24;
pub const MAX_BINDINGS_PER_SETTING: usize = 16;

const SETTINGS_COMMIT_TRAILER: &str = "Alex-Managed-Settings: v1";
const VALUES_REL_PATH: &str = ".alex/settings/values.json";

const FORBIDDEN_PATTERNS: &[&str] = &[
    "<script",
    "</script",
    "javascript:",
    "vbscript:",
    "data:text/html",
    "onerror=",
    "onload=",
    "expression(",
    "@import",
    "url(",
];

/// Typed error for `/_alex/settings*` operations so HTTP handlers return exact status codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsError {
    InvalidInput(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

impl SettingsError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::Internal(_) => 500,
        }
    }
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) | Self::NotFound(m) | Self::Conflict(m) | Self::Internal(m) => {
                f.write_str(m)
            }
        }
    }
}

impl std::error::Error for SettingsError {}

impl From<IdentityError> for SettingsError {
    fn from(err: IdentityError) -> Self {
        match err {
            IdentityError::InvalidInput(m) => Self::InvalidInput(m),
            IdentityError::Conflict(m) => Self::Conflict(m),
            IdentityError::Internal(m) => Self::Internal(m),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SettingSource {
    Builtin,
    Repo,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SettingScope {
    #[default]
    Owner,
    Session,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingOption {
    pub value: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SettingFieldControl {
    Boolean {
        key: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    Enum {
        key: String,
        label: String,
        options: Vec<SettingOption>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    Range {
        key: String,
        label: String,
        min: f64,
        max: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    Color {
        key: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contrast_against: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_ratio: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    Text {
        key: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_len: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        placeholder: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
}

impl SettingFieldControl {
    pub fn key(&self) -> &str {
        match self {
            Self::Boolean { key, .. }
            | Self::Enum { key, .. }
            | Self::Range { key, .. }
            | Self::Color { key, .. }
            | Self::Text { key, .. } => key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SettingControl {
    Boolean,
    Enum {
        options: Vec<SettingOption>,
    },
    Range {
        min: f64,
        max: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        step: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unit: Option<String>,
    },
    Color {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contrast_against_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_ratio: Option<f64>,
    },
    Text {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_len: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        placeholder: Option<String>,
    },
    Compound {
        fields: Vec<SettingFieldControl>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case", deny_unknown_fields)]
pub enum SettingBinding {
    CssVar {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        template: Option<String>,
    },
    DomAttr {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    RuntimeKnob {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    PromptContext {
        template: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingDefinition {
    pub schema: String,
    pub id: String,
    pub category: String,
    pub label: String,
    pub description: String,
    #[serde(default)]
    pub scope: SettingScope,
    pub control: SettingControl,
    pub default: Value,
    #[serde(default)]
    pub bindings: Vec<SettingBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingEntry {
    pub source: SettingSource,
    pub overrides_builtin: bool,
    pub definition: SettingDefinition,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsSnapshot {
    pub schema: String,
    pub seq: u64,
    pub head_sha: Option<String>,
    pub commit_count: u64,
    pub settings: Vec<SettingEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsEvent {
    pub seq: u64,
    pub kind: String,
    pub setting_id: String,
    pub snapshot: SettingsSnapshot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValuesFileDoc {
    schema: String,
    #[serde(default)]
    values: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertSettingRequest {
    pub definition: SettingDefinition,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub commit_message: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchSettingValueRequest {
    pub value: Value,
    #[serde(default)]
    pub commit_message: Option<String>,
}

/// Validate a setting ID (safe relative filename stem, zero traversal, cannot collide with `values`).
pub fn validate_setting_id(id: &str) -> Result<(), SettingsError> {
    if id.is_empty() || id.len() > MAX_SETTING_ID_LEN {
        return Err(SettingsError::InvalidInput(format!(
            "setting id must be 1..={MAX_SETTING_ID_LEN} characters"
        )));
    }
    if id == "values" {
        return Err(SettingsError::InvalidInput(
            "setting id `values` is reserved for values.json".into(),
        ));
    }
    if id.contains("..") || id.starts_with('.') || id.ends_with('.') {
        return Err(SettingsError::InvalidInput(format!(
            "invalid setting id `{id}`: cannot start/end with `.` or contain `..`"
        )));
    }
    let bytes = id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(SettingsError::InvalidInput(format!(
            "invalid setting id `{id}`: must start with lowercase ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'-' | b'_'))
    {
        return Err(SettingsError::InvalidInput(format!(
            "invalid setting id `{id}`: only [a-z0-9._-] allowed"
        )));
    }
    Ok(())
}

fn check_no_forbidden_patterns(field: &str, text: &str) -> Result<(), SettingsError> {
    let lower = text.to_ascii_lowercase();
    for pat in FORBIDDEN_PATTERNS {
        if lower.contains(pat) {
            return Err(SettingsError::InvalidInput(format!(
                "{field} contains forbidden pattern `{pat}`"
            )));
        }
    }
    Ok(())
}

fn validate_key_ident(field: &str, key: &str) -> Result<(), SettingsError> {
    if key.is_empty() || key.len() > 48 {
        return Err(SettingsError::InvalidInput(format!(
            "{field} key must be 1..=48 characters"
        )));
    }
    if matches!(key, "__proto__" | "constructor" | "prototype") {
        return Err(SettingsError::InvalidInput(format!(
            "{field} key `{key}` is forbidden"
        )));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(SettingsError::InvalidInput(format!(
            "{field} key `{key}` must match [a-z0-9_-]+"
        )));
    }
    Ok(())
}

fn validate_css_var_name(name: &str) -> Result<(), SettingsError> {
    let Some(rest) = name.strip_prefix("--") else {
        return Err(SettingsError::InvalidInput(format!(
            "css_var name `{name}` must start with `--`"
        )));
    };
    if rest.is_empty() || rest.len() > 48 {
        return Err(SettingsError::InvalidInput(format!(
            "css_var name `{name}` length out of bounds"
        )));
    }
    if !rest
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(SettingsError::InvalidInput(format!(
            "css_var name `{name}` must match --[a-z0-9-]+"
        )));
    }
    Ok(())
}

fn validate_dom_attr_name(name: &str) -> Result<(), SettingsError> {
    let allowed_exact = matches!(name, "data-theme" | "data-telemetry" | "data-motion");
    let allowed_prefix = name.starts_with("data-alex-") || name.starts_with("data-stream-");
    if !(allowed_exact || allowed_prefix) || name.len() > 48 {
        return Err(SettingsError::InvalidInput(format!(
            "dom_attr `{name}` must be data-theme, data-telemetry, data-motion, data-stream-*, or data-alex-*"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(SettingsError::InvalidInput(format!(
            "dom_attr `{name}` contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_runtime_knob_key(key: &str) -> Result<(), SettingsError> {
    if key.is_empty() || key.len() > 64 {
        return Err(SettingsError::InvalidInput(
            "runtime_knob key must be 1..=64 characters".into(),
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SettingsError::InvalidInput(format!(
            "runtime_knob key `{key}` contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_options(options: &[SettingOption]) -> Result<(), SettingsError> {
    if options.is_empty() || options.len() > MAX_OPTIONS_PER_FIELD {
        return Err(SettingsError::InvalidInput(format!(
            "enum options must contain 1..={MAX_OPTIONS_PER_FIELD} entries"
        )));
    }
    let mut seen = HashSet::new();
    for opt in options {
        if opt.value.trim().is_empty() || opt.value.len() > 64 {
            return Err(SettingsError::InvalidInput(
                "enum option value must be 1..=64 chars".into(),
            ));
        }
        if opt.label.trim().is_empty() || opt.label.len() > 100 {
            return Err(SettingsError::InvalidInput(
                "enum option label must be 1..=100 chars".into(),
            ));
        }
        check_no_forbidden_patterns("option.value", &opt.value)?;
        check_no_forbidden_patterns("option.label", &opt.label)?;
        if let Some(h) = &opt.hint {
            check_no_forbidden_patterns("option.hint", h)?;
        }
        if !seen.insert(opt.value.clone()) {
            return Err(SettingsError::InvalidInput(format!(
                "duplicate enum option value `{}`",
                opt.value
            )));
        }
    }
    Ok(())
}

fn validate_range_spec(min: f64, max: f64, step: Option<f64>) -> Result<(), SettingsError> {
    if !min.is_finite() || !max.is_finite() || min >= max {
        return Err(SettingsError::InvalidInput(
            "range requires finite min < max".into(),
        ));
    }
    if let Some(s) = step {
        if !s.is_finite() || s <= 0.0 {
            return Err(SettingsError::InvalidInput(
                "range step must be finite and > 0".into(),
            ));
        }
    }
    Ok(())
}

/// Inner Ring validator for a `SettingDefinition` (schema, bounds, bindings, and default value).
pub fn validate_definition(def: &SettingDefinition) -> Result<(), SettingsError> {
    if def.schema != SETTING_SCHEMA_V1 {
        return Err(SettingsError::InvalidInput(format!(
            "unsupported setting schema `{}` (expected `{SETTING_SCHEMA_V1}`)",
            def.schema
        )));
    }
    validate_setting_id(&def.id)?;
    if def.category.trim().is_empty() || def.category.len() > 32 {
        return Err(SettingsError::InvalidInput(
            "category must be 1..=32 chars".into(),
        ));
    }
    check_no_forbidden_patterns("category", &def.category)?;
    if def.label.trim().is_empty() || def.label.chars().count() > 80 {
        return Err(SettingsError::InvalidInput(
            "label must be 1..=80 chars".into(),
        ));
    }
    check_no_forbidden_patterns("label", &def.label)?;
    if def.description.trim().is_empty() || def.description.chars().count() > 280 {
        return Err(SettingsError::InvalidInput(
            "description must be 1..=280 chars".into(),
        ));
    }
    check_no_forbidden_patterns("description", &def.description)?;

    if let Some(card_id) = &def.card_id {
        validate_key_ident("card_id", card_id)?;
    }

    let mut compound_keys = HashSet::new();
    match &def.control {
        SettingControl::Boolean => {}
        SettingControl::Enum { options } => validate_options(options)?,
        SettingControl::Range { min, max, step, unit } => {
            validate_range_spec(*min, *max, *step)?;
            if let Some(u) = unit {
                check_no_forbidden_patterns("range.unit", u)?;
            }
        }
        SettingControl::Color {
            contrast_against_hex,
            min_ratio,
        } => {
            if let Some(hex) = contrast_against_hex {
                parse_hex_rgb(hex).map_err(|e| SettingsError::InvalidInput(format!("contrast_against_hex: {e}")))?;
            }
            if let Some(r) = min_ratio {
                if !r.is_finite() || *r < 1.0 || *r > 21.0 {
                    return Err(SettingsError::InvalidInput("min_ratio must be in 1.0..=21.0".into()));
                }
            }
        }
        SettingControl::Text { max_len, placeholder } => {
            if let Some(n) = max_len {
                if *n == 0 || *n > 1024 {
                    return Err(SettingsError::InvalidInput("text max_len must be 1..=1024".into()));
                }
            }
            if let Some(p) = placeholder {
                check_no_forbidden_patterns("text.placeholder", p)?;
            }
        }
        SettingControl::Compound { fields } => {
            if fields.is_empty() || fields.len() > MAX_FIELDS_PER_SETTING {
                return Err(SettingsError::InvalidInput(format!(
                    "compound setting must have 1..={MAX_FIELDS_PER_SETTING} fields"
                )));
            }
            for f in fields {
                validate_key_ident("field", f.key())?;
                if !compound_keys.insert(f.key().to_string()) {
                    return Err(SettingsError::InvalidInput(format!(
                        "duplicate compound field key `{}`",
                        f.key()
                    )));
                }
                match f {
                    SettingFieldControl::Boolean { label, hint, .. } => {
                        check_no_forbidden_patterns("field.label", label)?;
                        if let Some(h) = hint {
                            check_no_forbidden_patterns("field.hint", h)?;
                        }
                    }
                    SettingFieldControl::Enum {
                        label,
                        options,
                        hint,
                        ..
                    } => {
                        check_no_forbidden_patterns("field.label", label)?;
                        validate_options(options)?;
                        if let Some(h) = hint {
                            check_no_forbidden_patterns("field.hint", h)?;
                        }
                    }
                    SettingFieldControl::Range {
                        label,
                        min,
                        max,
                        step,
                        unit,
                        hint,
                        ..
                    } => {
                        check_no_forbidden_patterns("field.label", label)?;
                        validate_range_spec(*min, *max, *step)?;
                        if let Some(u) = unit {
                            check_no_forbidden_patterns("field.unit", u)?;
                        }
                        if let Some(h) = hint {
                            check_no_forbidden_patterns("field.hint", h)?;
                        }
                    }
                    SettingFieldControl::Color {
                        label,
                        contrast_against,
                        min_ratio,
                        hint,
                        ..
                    } => {
                        check_no_forbidden_patterns("field.label", label)?;
                        if let Some(other) = contrast_against {
                            validate_key_ident("contrast_against", other)?;
                        }
                        if let Some(r) = min_ratio {
                            if !r.is_finite() || *r < 1.0 || *r > 21.0 {
                                return Err(SettingsError::InvalidInput("min_ratio must be in 1.0..=21.0".into()));
                            }
                        }
                        if let Some(h) = hint {
                            check_no_forbidden_patterns("field.hint", h)?;
                        }
                    }
                    SettingFieldControl::Text {
                        label,
                        max_len,
                        placeholder,
                        hint,
                        ..
                    } => {
                        check_no_forbidden_patterns("field.label", label)?;
                        if let Some(n) = max_len {
                            if *n == 0 || *n > 1024 {
                                return Err(SettingsError::InvalidInput("text max_len must be 1..=1024".into()));
                            }
                        }
                        if let Some(p) = placeholder {
                            check_no_forbidden_patterns("field.placeholder", p)?;
                        }
                        if let Some(h) = hint {
                            check_no_forbidden_patterns("field.hint", h)?;
                        }
                    }
                }
            }
        }
    }

    if def.bindings.len() > MAX_BINDINGS_PER_SETTING {
        return Err(SettingsError::InvalidInput(format!(
            "at most {MAX_BINDINGS_PER_SETTING} bindings allowed per setting"
        )));
    }
    for b in &def.bindings {
        match b {
            SettingBinding::CssVar { name, from, template } => {
                validate_css_var_name(name)?;
                if let Some(k) = from {
                    validate_key_ident("binding.from", k)?;
                    if !compound_keys.is_empty() && !compound_keys.contains(k) {
                        return Err(SettingsError::InvalidInput(format!(
                            "binding references unknown field `{k}`"
                        )));
                    }
                }
                if let Some(tpl) = template {
                    if tpl.len() > 160 {
                        return Err(SettingsError::InvalidInput("css_var template too long".into()));
                    }
                    check_no_forbidden_patterns("binding.template", tpl)?;
                    // Strip valid `{{ident}}` mustache tokens before rejecting raw CSS braces/semicolons.
                    let mut stripped = tpl.to_string();
                    while let Some(start) = stripped.find("{{") {
                        let Some(rel_end) = stripped[start + 2..].find("}}") else {
                            return Err(SettingsError::InvalidInput(
                                "css_var template has unclosed `{{` placeholder".into(),
                            ));
                        };
                        let key = stripped[start + 2..start + 2 + rel_end].trim().to_string();
                        validate_key_ident("css_var.placeholder", &key)?;
                        stripped.replace_range(start..start + 2 + rel_end + 2, "");
                    }
                    if stripped.contains(';') || stripped.contains('{') || stripped.contains('}') {
                        return Err(SettingsError::InvalidInput(
                            "css_var template cannot contain `;`, `{`, or `}` outside `{{key}}`".into(),
                        ));
                    }
                }
            }
            SettingBinding::DomAttr { name, from } => {
                validate_dom_attr_name(name)?;
                if let Some(k) = from {
                    validate_key_ident("binding.from", k)?;
                }
            }
            SettingBinding::RuntimeKnob { key, from } => {
                validate_runtime_knob_key(key)?;
                if let Some(k) = from {
                    validate_key_ident("binding.from", k)?;
                }
            }
            SettingBinding::PromptContext { template } => {
                if template.trim().is_empty() || template.len() > 400 {
                    return Err(SettingsError::InvalidInput(
                        "prompt_context template must be 1..=400 chars".into(),
                    ));
                }
                check_no_forbidden_patterns("prompt_context.template", template)?;
            }
        }
    }

    // Default value MUST satisfy its own schema + WCAG guards.
    validate_value_for_definition(def, &def.default)?;
    Ok(())
}

/// Validate a value against its `SettingDefinition`, including WCAG 2.2 AA contrast ratios.
pub fn validate_value_for_definition(def: &SettingDefinition, value: &Value) -> Result<(), SettingsError> {
    match &def.control {
        SettingControl::Boolean => {
            if !value.is_boolean() {
                return Err(SettingsError::InvalidInput(format!(
                    "setting `{}` expects a boolean value",
                    def.id
                )));
            }
        }
        SettingControl::Enum { options } => {
            let Some(s) = value.as_str() else {
                return Err(SettingsError::InvalidInput(format!(
                    "setting `{}` expects a string enum value",
                    def.id
                )));
            };
            if !options.iter().any(|o| o.value == s) {
                return Err(SettingsError::InvalidInput(format!(
                    "setting `{}` rejected unsupported option `{s}`",
                    def.id
                )));
            }
        }
        SettingControl::Range { min, max, .. } => {
            let Some(n) = value.as_f64() else {
                return Err(SettingsError::InvalidInput(format!(
                    "setting `{}` expects a finite number",
                    def.id
                )));
            };
            if !n.is_finite() || n < *min || n > *max {
                return Err(SettingsError::InvalidInput(format!(
                    "setting `{}` value {n} out of bounds [{min}, {max}]",
                    def.id
                )));
            }
        }
        SettingControl::Color {
            contrast_against_hex,
            min_ratio,
        } => {
            let Some(hex) = value.as_str() else {
                return Err(SettingsError::InvalidInput(format!(
                    "setting `{}` expects a #RRGGBB color string",
                    def.id
                )));
            };
            let rgb = parse_hex_rgb(hex)
                .map_err(|e| SettingsError::InvalidInput(format!("setting `{}` invalid hex color: {e}", def.id)))?;
            if let Some(bg_hex) = contrast_against_hex {
                let bg = parse_hex_rgb(bg_hex).map_err(|e| SettingsError::Internal(e.to_string()))?;
                let ratio = contrast_ratio(rgb, bg);
                let required = min_ratio.unwrap_or(WCAG_AA_TEXT_RATIO);
                if ratio < required {
                    return Err(SettingsError::InvalidInput(format!(
                        "setting `{}` fails WCAG 2.2 AA contrast ({ratio:.2}:1 < {required:.1}:1)",
                        def.id
                    )));
                }
            }
        }
        SettingControl::Text { max_len, .. } => {
            let Some(s) = value.as_str() else {
                return Err(SettingsError::InvalidInput(format!(
                    "setting `{}` expects a string value",
                    def.id
                )));
            };
            let limit = max_len.unwrap_or(256);
            if s.chars().count() > limit {
                return Err(SettingsError::InvalidInput(format!(
                    "setting `{}` exceeds max length {limit}",
                    def.id
                )));
            }
            check_no_forbidden_patterns(&def.id, s)?;
        }
        SettingControl::Compound { fields } => {
            let Some(obj) = value.as_object() else {
                return Err(SettingsError::InvalidInput(format!(
                    "setting `{}` expects a JSON object",
                    def.id
                )));
            };
            let allowed: HashSet<&str> = fields.iter().map(|f| f.key()).collect();
            for k in obj.keys() {
                if !allowed.contains(k.as_str()) {
                    return Err(SettingsError::InvalidInput(format!(
                        "setting `{}` received unknown field `{k}`",
                        def.id
                    )));
                }
            }
            for f in fields {
                let Some(fv) = obj.get(f.key()) else {
                    return Err(SettingsError::InvalidInput(format!(
                        "setting `{}` missing required field `{}`",
                        def.id,
                        f.key()
                    )));
                };
                validate_compound_field(&def.id, f, fv, obj)?;
            }
        }
    }
    Ok(())
}

fn validate_compound_field(
    setting_id: &str,
    field: &SettingFieldControl,
    value: &Value,
    obj: &Map<String, Value>,
) -> Result<(), SettingsError> {
    match field {
        SettingFieldControl::Boolean { key, .. } => {
            if !value.is_boolean() {
                return Err(SettingsError::InvalidInput(format!(
                    "{setting_id}.{key} expects boolean"
                )));
            }
        }
        SettingFieldControl::Enum { key, options, .. } => {
            let Some(s) = value.as_str() else {
                return Err(SettingsError::InvalidInput(format!(
                    "{setting_id}.{key} expects string enum"
                )));
            };
            if !options.iter().any(|o| o.value == s) {
                return Err(SettingsError::InvalidInput(format!(
                    "{setting_id}.{key} rejected unsupported option `{s}`"
                )));
            }
        }
        SettingFieldControl::Range { key, min, max, .. } => {
            let Some(n) = value.as_f64() else {
                return Err(SettingsError::InvalidInput(format!(
                    "{setting_id}.{key} expects finite number"
                )));
            };
            if !n.is_finite() || n < *min || n > *max {
                return Err(SettingsError::InvalidInput(format!(
                    "{setting_id}.{key} value {n} out of bounds [{min}, {max}]"
                )));
            }
        }
        SettingFieldControl::Color {
            key,
            contrast_against,
            min_ratio,
            ..
        } => {
            let Some(hex) = value.as_str() else {
                return Err(SettingsError::InvalidInput(format!(
                    "{setting_id}.{key} expects #RRGGBB color"
                )));
            };
            let rgb = parse_hex_rgb(hex)
                .map_err(|e| SettingsError::InvalidInput(format!("{setting_id}.{key} invalid color: {e}")))?;
            if let Some(bg_key) = contrast_against {
                if let Some(bg_hex) = obj.get(bg_key).and_then(Value::as_str) {
                    let bg_rgb = parse_hex_rgb(bg_hex)
                        .map_err(|e| SettingsError::InvalidInput(format!("{setting_id}.{bg_key} invalid color: {e}")))?;
                    let ratio = contrast_ratio(rgb, bg_rgb);
                    let required = min_ratio.unwrap_or(WCAG_AA_TEXT_RATIO);
                    if ratio < required {
                        return Err(SettingsError::InvalidInput(format!(
                            "{setting_id}.{key} vs {bg_key} fails WCAG 2.2 AA contrast ({ratio:.2}:1 < {required:.1}:1)"
                        )));
                    }
                }
            }
        }
        SettingFieldControl::Text { key, max_len, .. } => {
            let Some(s) = value.as_str() else {
                return Err(SettingsError::InvalidInput(format!(
                    "{setting_id}.{key} expects string"
                )));
            };
            let limit = max_len.unwrap_or(256);
            if s.chars().count() > limit {
                return Err(SettingsError::InvalidInput(format!(
                    "{setting_id}.{key} exceeds max length {limit}"
                )));
            }
            check_no_forbidden_patterns(key, s)?;
        }
    }
    Ok(())
}

/// Built-in standard Alex settings ontology (Outer Ring defaults shipped with `alex-serve`).
pub fn builtin_settings() -> Vec<SettingDefinition> {
    vec![
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "appearance.theme".into(),
            category: "appearance".into(),
            label: "Tema (Noite / Dia)".into(),
            description: "Alterna a atmosfera principal entre Noite (obsidiana) e Dia (travertino).".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Enum {
                options: vec![
                    SettingOption {
                        value: "night".into(),
                        label: "Noite".into(),
                        hint: Some("Obsidiana quente e ouro antigo".into()),
                    },
                    SettingOption {
                        value: "day".into(),
                        label: "Dia".into(),
                        hint: Some("Travertino claro e tinta sépia".into()),
                    },
                ],
            },
            default: json!("night"),
            bindings: vec![
                SettingBinding::DomAttr {
                    name: "data-theme".into(),
                    from: None,
                },
                SettingBinding::RuntimeKnob {
                    key: "appearance.theme".into(),
                    from: None,
                },
            ],
            card_id: None,
        },
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "appearance.colors".into(),
            category: "appearance".into(),
            label: "Cores personalizadas".into(),
            description: "Sobrepõe fundo, texto e destaque em tempo real mantendo contraste WCAG 2.2 AA.".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Compound {
                fields: vec![
                    SettingFieldControl::Boolean {
                        key: "enabled".into(),
                        label: "Ativar cores personalizadas".into(),
                        hint: Some("Desative para voltar ao tema padrão Noite/Dia".into()),
                    },
                    SettingFieldControl::Color {
                        key: "ground".into(),
                        label: "Fundo".into(),
                        contrast_against: None,
                        min_ratio: None,
                        hint: None,
                    },
                    SettingFieldControl::Color {
                        key: "text".into(),
                        label: "Texto".into(),
                        contrast_against: Some("ground".into()),
                        min_ratio: Some(WCAG_AA_TEXT_RATIO),
                        hint: Some("Contraste mínimo 4.5:1".into()),
                    },
                    SettingFieldControl::Color {
                        key: "accent".into(),
                        label: "Destaque".into(),
                        contrast_against: Some("ground".into()),
                        min_ratio: Some(WCAG_AA_CONTROL_RATIO),
                        hint: Some("Contraste mínimo 3.0:1".into()),
                    },
                ],
            },
            default: json!({
                "enabled": false,
                "ground": "#0f0d0c",
                "text": "#ebe6da",
                "accent": "#d9b45a"
            }),
            bindings: vec![SettingBinding::RuntimeKnob {
                key: "appearance.colors".into(),
                from: None,
            }],
            card_id: None,
        },
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "experience.stream-animation".into(),
            category: "experience".into(),
            label: "Animação de streaming".into(),
            description: "Controla como as respostas do Alex fluem na tela: instantâneo, fade, palavra, sílaba ou velocidade limitada.".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Compound {
                fields: vec![
                    SettingFieldControl::Enum {
                        key: "mode".into(),
                        label: "Modo de ritmo".into(),
                        options: vec![
                            SettingOption {
                                value: "instant".into(),
                                label: "Instantâneo".into(),
                                hint: Some("Tão rápido quanto o token chega".into()),
                            },
                            SettingOption {
                                value: "fade".into(),
                                label: "Fade suave".into(),
                                hint: Some("Cada trecho surge com transição suave".into()),
                            },
                            SettingOption {
                                value: "word".into(),
                                label: "Palavra por palavra".into(),
                                hint: Some("Cadência limpa por palavra".into()),
                            },
                            SettingOption {
                                value: "syllable".into(),
                                label: "Sílaba por sílaba".into(),
                                hint: Some("Fluxo orgânico por sílaba (PT-BR & EN)".into()),
                            },
                            SettingOption {
                                value: "typewriter".into(),
                                label: "Caractere por caractere".into(),
                                hint: Some("Ritmo preciso de máquina de escrever".into()),
                            },
                        ],
                        hint: None,
                    },
                    SettingFieldControl::Boolean {
                        key: "fade".into(),
                        label: "Suavizar entrada (fade)".into(),
                        hint: Some("Aplica leve transição de opacidade no trecho recém-chegado".into()),
                    },
                    SettingFieldControl::Boolean {
                        key: "speed_limit".into(),
                        label: "Limitar velocidade".into(),
                        hint: Some("Controla o máximo de unidades exibidas por segundo".into()),
                    },
                    SettingFieldControl::Range {
                        key: "units_per_sec".into(),
                        label: "Velocidade".into(),
                        min: 6.0,
                        max: 180.0,
                        step: Some(2.0),
                        unit: Some("un/s".into()),
                        hint: None,
                    },
                    SettingFieldControl::Range {
                        key: "fade_ms".into(),
                        label: "Duração do fade".into(),
                        min: 40.0,
                        max: 420.0,
                        step: Some(20.0),
                        unit: Some("ms".into()),
                        hint: None,
                    },
                ],
            },
            default: json!({
                "mode": "word",
                "fade": true,
                "speed_limit": true,
                "units_per_sec": 48,
                "fade_ms": 180
            }),
            bindings: vec![
                SettingBinding::RuntimeKnob {
                    key: "stream.mode".into(),
                    from: Some("mode".into()),
                },
                SettingBinding::RuntimeKnob {
                    key: "stream.fade".into(),
                    from: Some("fade".into()),
                },
                SettingBinding::RuntimeKnob {
                    key: "stream.speedLimit".into(),
                    from: Some("speed_limit".into()),
                },
                SettingBinding::RuntimeKnob {
                    key: "stream.unitsPerSec".into(),
                    from: Some("units_per_sec".into()),
                },
                SettingBinding::CssVar {
                    name: "--stream-fade-ms".into(),
                    from: Some("fade_ms".into()),
                    template: Some("{{value}}ms".into()),
                },
                SettingBinding::DomAttr {
                    name: "data-stream-anim".into(),
                    from: Some("mode".into()),
                },
                SettingBinding::DomAttr {
                    name: "data-stream-fade".into(),
                    from: Some("fade".into()),
                },
            ],
            card_id: None,
        },
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "observability.tool-calls".into(),
            category: "observability".into(),
            label: "Chamadas de ferramentas".into(),
            description: "Mostra e permite clicar em cada ferramenta que o Alex executa durante a resposta.".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Compound {
                fields: vec![
                    SettingFieldControl::Boolean {
                        key: "visible".into(),
                        label: "Mostrar chamadas de ferramentas".into(),
                        hint: Some("Exibe pílulas clicáveis de ferramentas em cada turno".into()),
                    },
                    SettingFieldControl::Boolean {
                        key: "expand_by_default".into(),
                        label: "Abrir detalhes automaticamente".into(),
                        hint: Some("Mostra argumentos e saída já expandidos".into()),
                    },
                    SettingFieldControl::Boolean {
                        key: "show_args".into(),
                        label: "Mostrar argumentos (redigidos)".into(),
                        hint: None,
                    },
                    SettingFieldControl::Boolean {
                        key: "show_output".into(),
                        label: "Mostrar prévia do resultado".into(),
                        hint: None,
                    },
                ],
            },
            default: json!({
                "visible": true,
                "expand_by_default": false,
                "show_args": true,
                "show_output": true
            }),
            bindings: vec![
                SettingBinding::RuntimeKnob {
                    key: "observability.toolCalls.visible".into(),
                    from: Some("visible".into()),
                },
                SettingBinding::RuntimeKnob {
                    key: "observability.toolCalls.expandByDefault".into(),
                    from: Some("expand_by_default".into()),
                },
                SettingBinding::RuntimeKnob {
                    key: "observability.toolCalls.showArgs".into(),
                    from: Some("show_args".into()),
                },
                SettingBinding::RuntimeKnob {
                    key: "observability.toolCalls.showOutput".into(),
                    from: Some("show_output".into()),
                },
            ],
            card_id: None,
        },
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "observability.spawned-children".into(),
            category: "observability".into(),
            label: "Filhos paralelos (Meeseeks)".into(),
            description: "Torna visíveis e clicáveis os subagentes, tarefas paralelas e slots de desktop criados pelo Alex.".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Compound {
                fields: vec![
                    SettingFieldControl::Boolean {
                        key: "visible".into(),
                        label: "Mostrar filhos paralelos".into(),
                        hint: Some("Exibe cartões clicáveis para cada sub-Alex / Meeseeks em execução".into()),
                    },
                    SettingFieldControl::Boolean {
                        key: "expand_by_default".into(),
                        label: "Expandir ações dos filhos".into(),
                        hint: Some("Abre automaticamente o detalhe das decisões do filho".into()),
                    },
                    SettingFieldControl::Boolean {
                        key: "show_child_tools".into(),
                        label: "Mostrar ferramentas do filho".into(),
                        hint: None,
                    },
                ],
            },
            default: json!({
                "visible": true,
                "expand_by_default": false,
                "show_child_tools": true
            }),
            bindings: vec![
                SettingBinding::RuntimeKnob {
                    key: "observability.spawnedChildren.visible".into(),
                    from: Some("visible".into()),
                },
                SettingBinding::RuntimeKnob {
                    key: "observability.spawnedChildren.expandByDefault".into(),
                    from: Some("expand_by_default".into()),
                },
                SettingBinding::RuntimeKnob {
                    key: "observability.spawnedChildren.showChildTools".into(),
                    from: Some("show_child_tools".into()),
                },
            ],
            card_id: None,
        },
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "experience.telemetry-strip".into(),
            category: "experience".into(),
            label: "Faixa de telemetria e energia".into(),
            description: "Mostra ou oculta velocidade, latência e consumo Wh/token abaixo de cada resposta.".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Enum {
                options: vec![
                    SettingOption { value: "show".into(), label: "Completa".into(), hint: None },
                    SettingOption { value: "compact".into(), label: "Compacta".into(), hint: None },
                    SettingOption { value: "hide".into(), label: "Oculta".into(), hint: None },
                ],
            },
            default: json!("show"),
            bindings: vec![
                SettingBinding::DomAttr {
                    name: "data-telemetry".into(),
                    from: None,
                },
                SettingBinding::RuntimeKnob {
                    key: "ui.telemetryStrip".into(),
                    from: None,
                },
            ],
            card_id: None,
        },
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "experience.motion".into(),
            category: "experience".into(),
            label: "Movimento da interface".into(),
            description: "Controla transições e animações respeitando acessibilidade do sistema.".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Enum {
                options: vec![
                    SettingOption { value: "auto".into(), label: "Automático (SO)".into(), hint: None },
                    SettingOption { value: "full".into(), label: "Completo".into(), hint: None },
                    SettingOption { value: "reduced".into(), label: "Reduzido".into(), hint: None },
                ],
            },
            default: json!("auto"),
            bindings: vec![
                SettingBinding::DomAttr {
                    name: "data-motion".into(),
                    from: None,
                },
                SettingBinding::RuntimeKnob {
                    key: "experience.motion".into(),
                    from: None,
                },
            ],
            card_id: None,
        },
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "runtime.model".into(),
            category: "runtime".into(),
            label: "Rota de modelo".into(),
            description: "Define a rota padrão do motor (automático, conversa rápida, código ou baixo consumo).".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Enum {
                options: vec![
                    SettingOption { value: "alex".into(), label: "alex".into(), hint: Some("Roteamento automático".into()) },
                    SettingOption { value: "alex-talk".into(), label: "alex-talk".into(), hint: Some("Conversa rápida".into()) },
                    SettingOption { value: "alex-code".into(), label: "alex-code".into(), hint: Some("Código e ferramentas".into()) },
                    SettingOption { value: "alex-eco".into(), label: "alex-eco".into(), hint: Some("Baixo consumo".into()) },
                ],
            },
            default: json!("alex"),
            bindings: vec![SettingBinding::RuntimeKnob {
                key: "runtime.model".into(),
                from: None,
            }],
            card_id: None,
        },
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "dev.json-stream".into(),
            category: "observability".into(),
            label: "Fluxo JSON lateral".into(),
            description: "Abre ou fecha o painel técnico de patches RFC 6902 ao vivo.".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Boolean,
            default: json!(false),
            bindings: vec![SettingBinding::RuntimeKnob {
                key: "ui.streamOpen".into(),
                from: None,
            }],
            card_id: None,
        },
        SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "supervision.training-xray".into(),
            category: "observability".into(),
            label: "Raio-X de supervisão".into(),
            description: "Exibe metadados internos de treino nas conversas supervisionadas (quando autorizado).".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Boolean,
            default: json!(false),
            bindings: vec![SettingBinding::RuntimeKnob {
                key: "supervision.xray".into(),
                from: None,
            }],
            card_id: None,
        },
    ]
}

/// Git-backed repository + live SSE broadcast hub for `.alex/settings/`.
pub struct SettingsRepo {
    identity: Arc<IdentityRepo>,
    seq: AtomicU64,
    tx: broadcast::Sender<SettingsEvent>,
}

impl SettingsRepo {
    pub fn new(identity: Arc<IdentityRepo>) -> Self {
        let (tx, _) = broadcast::channel(64);
        Self {
            identity,
            seq: AtomicU64::new(1),
            tx,
        }
    }

    pub async fn snapshot(&self) -> Result<SettingsSnapshot, SettingsError> {
        let guard = self.identity.lock_repo().await;
        self.read_snapshot_locked(&guard)
    }

    pub async fn subscribe_with_snapshot(
        &self,
    ) -> Result<(u64, SettingsSnapshot, broadcast::Receiver<SettingsEvent>), SettingsError> {
        let guard = self.identity.lock_repo().await;
        let rx = self.tx.subscribe();
        let snap = self.read_snapshot_locked(&guard)?;
        Ok((snap.seq, snap, rx))
    }

    pub async fn upsert_definition(
        &self,
        id: &str,
        req: UpsertSettingRequest,
    ) -> Result<SettingsSnapshot, SettingsError> {
        validate_setting_id(id)?;
        if req.definition.id != id {
            return Err(SettingsError::InvalidInput(format!(
                "path setting id `{id}` does not match body definition.id `{}`",
                req.definition.id
            )));
        }
        validate_definition(&req.definition)?;
        if let Some(ref v) = req.value {
            validate_value_for_definition(&req.definition, v)?;
        }

        let mut def_bytes = serde_json::to_string_pretty(&req.definition)
            .map_err(|e| SettingsError::Internal(format!("serializing setting: {e}")))?;
        def_bytes.push('\n');
        if def_bytes.len() > MAX_SETTING_BYTES {
            return Err(SettingsError::InvalidInput(format!(
                "setting definition exceeds max size ({MAX_SETTING_BYTES} bytes)"
            )));
        }

        let guard = self.identity.lock_repo().await;
        let existing_defs = self.load_repo_definitions_locked(&guard)?;
        if !existing_defs.contains_key(id) && existing_defs.len() >= MAX_REPO_SETTINGS {
            return Err(SettingsError::Conflict(format!(
                "repo settings limit ({MAX_REPO_SETTINGS}) reached"
            )));
        }

        let rel_def_path = format!(".alex/settings/{id}.json");
        let mut changes: Vec<(String, Option<Vec<u8>>)> = vec![(rel_def_path, Some(def_bytes.into_bytes()))];

        if let Some(val) = req.value {
            let mut values_doc = self.load_values_doc_locked(&guard)?;
            values_doc.schema = SETTINGS_VALUES_SCHEMA_V1.into();
            values_doc.values.insert(id.to_string(), val);
            let val_bytes = serialize_values_doc(&values_doc)?;
            changes.push((VALUES_REL_PATH.to_string(), Some(val_bytes)));
        }

        let commit_msg = req
            .commit_message
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("settings: upsert {id}"));

        let change_refs: Vec<(&str, Option<Vec<u8>>)> =
            changes.iter().map(|(p, b)| (p.as_str(), b.clone())).collect();
        self.identity
            .commit_scoped_changes_locked(&guard, &change_refs, &commit_msg, SETTINGS_COMMIT_TRAILER)?;

        let next_seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let snap = self.read_snapshot_with_seq_locked(&guard, next_seq)?;
        let _ = self.tx.send(SettingsEvent {
            seq: next_seq,
            kind: "definition_changed".into(),
            setting_id: id.to_string(),
            snapshot: snap.clone(),
        });
        Ok(snap)
    }

    pub async fn set_value(
        &self,
        id: &str,
        req: PatchSettingValueRequest,
    ) -> Result<SettingsSnapshot, SettingsError> {
        validate_setting_id(id)?;
        let guard = self.identity.lock_repo().await;
        let merged = self.merged_definitions_locked(&guard)?;
        let Some((_source, _overrides, def)) = merged.get(id) else {
            return Err(SettingsError::NotFound(format!("unknown setting `{id}`")));
        };
        validate_value_for_definition(def, &req.value)?;

        let mut values_doc = self.load_values_doc_locked(&guard)?;
        values_doc.schema = SETTINGS_VALUES_SCHEMA_V1.into();
        values_doc.values.insert(id.to_string(), req.value);
        let val_bytes = serialize_values_doc(&values_doc)?;

        let commit_msg = req
            .commit_message
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("settings: update {id}"));

        let changes = [(VALUES_REL_PATH, Some(val_bytes))];
        self.identity
            .commit_scoped_changes_locked(&guard, &changes, &commit_msg, SETTINGS_COMMIT_TRAILER)?;

        let next_seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let snap = self.read_snapshot_with_seq_locked(&guard, next_seq)?;
        let _ = self.tx.send(SettingsEvent {
            seq: next_seq,
            kind: "value_changed".into(),
            setting_id: id.to_string(),
            snapshot: snap.clone(),
        });
        Ok(snap)
    }

    pub async fn delete_definition(&self, id: &str) -> Result<SettingsSnapshot, SettingsError> {
        validate_setting_id(id)?;
        let guard = self.identity.lock_repo().await;
        let repo_defs = self.load_repo_definitions_locked(&guard)?;
        let mut values_doc = self.load_values_doc_locked(&guard)?;
        let has_repo_def = repo_defs.contains_key(id);
        let has_value = values_doc.values.contains_key(id);
        if !has_repo_def && !has_value {
            return Err(SettingsError::NotFound(format!(
                "setting `{id}` has no repo definition or override to remove"
            )));
        }

        let mut changes: Vec<(String, Option<Vec<u8>>)> = Vec::new();
        if has_repo_def {
            changes.push((format!(".alex/settings/{id}.json"), None));
        }
        if has_value {
            values_doc.schema = SETTINGS_VALUES_SCHEMA_V1.into();
            values_doc.values.remove(id);
            let val_bytes = serialize_values_doc(&values_doc)?;
            changes.push((VALUES_REL_PATH.to_string(), Some(val_bytes)));
        }

        let change_refs: Vec<(&str, Option<Vec<u8>>)> =
            changes.iter().map(|(p, b)| (p.as_str(), b.clone())).collect();
        self.identity.commit_scoped_changes_locked(
            &guard,
            &change_refs,
            &format!("settings: remove {id}"),
            SETTINGS_COMMIT_TRAILER,
        )?;

        let next_seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let snap = self.read_snapshot_with_seq_locked(&guard, next_seq)?;
        let _ = self.tx.send(SettingsEvent {
            seq: next_seq,
            kind: "deleted".into(),
            setting_id: id.to_string(),
            snapshot: snap.clone(),
        });
        Ok(snap)
    }

    fn read_snapshot_locked(
        &self,
        guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<SettingsSnapshot, SettingsError> {
        let cur_seq = self.seq.load(Ordering::SeqCst);
        self.read_snapshot_with_seq_locked(guard, cur_seq)
    }

    fn read_snapshot_with_seq_locked(
        &self,
        guard: &tokio::sync::MutexGuard<'_, ()>,
        seq: u64,
    ) -> Result<SettingsSnapshot, SettingsError> {
        let merged = self.merged_definitions_locked(guard)?;
        let values_doc = self.load_values_doc_locked(guard)?;
        let (head_sha, commit_count) = self.identity.head_info_locked(guard);

        let mut settings = Vec::with_capacity(merged.len());
        for (id, (source, overrides_builtin, definition)) in merged {
            let value = values_doc
                .values
                .get(&id)
                .filter(|v| validate_value_for_definition(&definition, v).is_ok())
                .cloned()
                .unwrap_or_else(|| definition.default.clone());
            settings.push(SettingEntry {
                source,
                overrides_builtin,
                definition,
                value,
            });
        }

        Ok(SettingsSnapshot {
            schema: SETTINGS_SNAPSHOT_SCHEMA_V1.into(),
            seq,
            head_sha,
            commit_count,
            settings,
        })
    }

    fn merged_definitions_locked(
        &self,
        guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<BTreeMap<String, (SettingSource, bool, SettingDefinition)>, SettingsError> {
        let mut out: BTreeMap<String, (SettingSource, bool, SettingDefinition)> = BTreeMap::new();
        let mut builtin_ids = HashSet::new();
        for def in builtin_settings() {
            builtin_ids.insert(def.id.clone());
            out.insert(def.id.clone(), (SettingSource::Builtin, false, def));
        }
        for (id, def) in self.load_repo_definitions_locked(guard)? {
            let overrides = builtin_ids.contains(&id);
            out.insert(id, (SettingSource::Repo, overrides, def));
        }
        Ok(out)
    }

    fn load_values_doc_locked(
        &self,
        _guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<ValuesFileDoc, SettingsError> {
        let repo_dir = &self.identity.layout().repo_dir;
        let Some(bytes) = read_confined_regular_optional(repo_dir, VALUES_REL_PATH)
            .map_err(|e| SettingsError::Internal(format!("reading settings values: {e:#}")))?
        else {
            return Ok(ValuesFileDoc {
                schema: SETTINGS_VALUES_SCHEMA_V1.into(),
                values: BTreeMap::new(),
            });
        };
        if bytes.len() > MAX_VALUES_BYTES {
            return Err(SettingsError::Internal(
                "settings values.json exceeds size limit".into(),
            ));
        }
        let parsed: ValuesFileDoc = serde_json::from_slice(&bytes)
            .map_err(|e| SettingsError::Internal(format!("invalid settings values.json: {e}")))?;
        Ok(parsed)
    }

    fn load_repo_definitions_locked(
        &self,
        _guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<BTreeMap<String, SettingDefinition>, SettingsError> {
        let repo_dir = &self.identity.layout().repo_dir;
        let mut out = BTreeMap::new();
        let settings_dir = self.identity.layout().settings_dir();
        if !settings_dir.exists() {
            return Ok(out);
        }
        #[cfg(unix)]
        {
            let dir_fd = match open_confined_subdir(repo_dir, &[".alex", "settings"]) {
                Ok(fd) => fd,
                Err(_) => return Ok(out),
            };
            let entries = std::fs::read_dir(&settings_dir)
                .map_err(|e| SettingsError::Internal(format!("reading .alex/settings: {e}")))?;
            for entry in entries {
                let entry = entry
                    .map_err(|e| SettingsError::Internal(format!("iterating .alex/settings: {e}")))?;
                let file_name = entry.file_name();
                let Some(name_str) = file_name.to_str() else {
                    continue;
                };
                if name_str == "values.json" || !name_str.ends_with(".json") {
                    continue;
                }
                let stem = &name_str[..name_str.len() - ".json".len()];
                if validate_setting_id(stem).is_err() {
                    continue;
                }
                let bytes = read_confined_file_in_dir(&dir_fd, Path::new(name_str), MAX_SETTING_BYTES)?;
                if let Ok(def) = serde_json::from_slice::<SettingDefinition>(&bytes) {
                    if def.id == stem && validate_definition(&def).is_ok() {
                        out.insert(stem.to_string(), def);
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = repo_dir;
        }
        Ok(out)
    }
}

fn serialize_values_doc(doc: &ValuesFileDoc) -> Result<Vec<u8>, SettingsError> {
    let mut s = serde_json::to_string_pretty(doc)
        .map_err(|e| SettingsError::Internal(format!("serializing values.json: {e}")))?;
    s.push('\n');
    if s.len() > MAX_VALUES_BYTES {
        return Err(SettingsError::InvalidInput(format!(
            "settings values exceed max size ({MAX_VALUES_BYTES} bytes)"
        )));
    }
    Ok(s.into_bytes())
}

#[cfg(unix)]
fn read_confined_file_in_dir(
    dir_fd: &OwnedFd,
    name: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, SettingsError> {
    let c_name = std::ffi::CString::new(name.as_os_str().as_bytes())
        .map_err(|_| SettingsError::InvalidInput("invalid filename".into()))?;
    let raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(SettingsError::Internal(format!(
            "openat({}) failed: {}",
            name.display(),
            std::io::Error::last_os_error()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let st = fstat_fd(fd.as_raw_fd())
        .map_err(|e| SettingsError::Internal(format!("fstat failed: {e:#}")))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SettingsError::InvalidInput(format!(
            "setting file `{}` is not a regular file",
            name.display()
        )));
    }
    if st.st_size as usize > max_bytes {
        return Err(SettingsError::InvalidInput(format!(
            "setting file `{}` exceeds {max_bytes} bytes",
            name.display()
        )));
    }
    let mut file = File::from(fd);
    let mut buf = Vec::with_capacity((st.st_size as usize).min(max_bytes));
    file.by_ref()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| SettingsError::Internal(format!("reading setting file: {e}")))?;
    if buf.len() > max_bytes {
        return Err(SettingsError::InvalidInput("setting file too large".into()));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_repo::AlexVolumeLayout;

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("alex-settings-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).expect("create test tempdir");
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_repo() -> (TestDir, Arc<SettingsRepo>) {
        let tmp = TestDir::new();
        let layout = AlexVolumeLayout::new(tmp.path().to_path_buf());
        let id_repo = Arc::new(IdentityRepo::open_or_init(layout).expect("init identity repo"));
        (tmp, Arc::new(SettingsRepo::new(id_repo)))
    }

    #[test]
    fn all_builtin_settings_pass_strict_inner_ring_validation() {
        let builtins = builtin_settings();
        assert!(builtins.len() >= 10);
        for def in &builtins {
            validate_definition(def).unwrap_or_else(|e| panic!("builtin `{}` invalid: {e}", def.id));
        }
    }

    #[tokio::test]
    async fn forge_custom_setting_update_value_and_broadcast_sse() {
        let (_tmp, repo) = test_repo();
        let (seq0, snap0, mut rx) = repo.subscribe_with_snapshot().await.expect("subscribe");
        assert!(snap0.settings.iter().any(|s| s.definition.id == "experience.stream-animation"));
        assert!(snap0.settings.iter().any(|s| s.definition.id == "observability.tool-calls"));
        assert!(snap0.settings.iter().any(|s| s.definition.id == "observability.spawned-children"));

        // 1. Forge a brand-new declarative typography setting in .alex/settings/
        let custom_def = SettingDefinition {
            schema: SETTING_SCHEMA_V1.into(),
            id: "appearance.font-scale".into(),
            category: "appearance".into(),
            label: "Escala de fonte".into(),
            description: "Ajusta o tamanho da leitura na conversa.".into(),
            scope: SettingScope::Owner,
            control: SettingControl::Range {
                min: 0.85,
                max: 1.35,
                step: Some(0.05),
                unit: Some("x".into()),
            },
            default: json!(1.0),
            bindings: vec![SettingBinding::CssVar {
                name: "--alex-font-scale".into(),
                from: None,
                template: Some("{{value}}".into()),
            }],
            card_id: None,
        };
        let snap1 = repo
            .upsert_definition(
                "appearance.font-scale",
                UpsertSettingRequest {
                    definition: custom_def,
                    value: Some(json!(1.15)),
                    commit_message: None,
                },
            )
            .await
            .expect("upsert custom setting");
        assert!(snap1.seq > seq0);
        let forged = snap1
            .settings
            .iter()
            .find(|s| s.definition.id == "appearance.font-scale")
            .expect("forged setting present");
        assert_eq!(forged.source, SettingSource::Repo);
        assert_eq!(forged.value, json!(1.15));

        // SSE received the live definition change!
        let ev1 = rx.try_recv().expect("sse event for upsert");
        assert_eq!(ev1.kind, "definition_changed");
        assert_eq!(ev1.setting_id, "appearance.font-scale");

        // 2. Patch built-in stream-animation value cleanly
        let snap2 = repo
            .set_value(
                "experience.stream-animation",
                PatchSettingValueRequest {
                    value: json!({
                        "mode": "syllable",
                        "fade": true,
                        "speed_limit": true,
                        "units_per_sec": 28,
                        "fade_ms": 220
                    }),
                    commit_message: None,
                },
            )
            .await
            .expect("patch stream-animation");
        let stream_entry = snap2
            .settings
            .iter()
            .find(|s| s.definition.id == "experience.stream-animation")
            .unwrap();
        assert_eq!(stream_entry.value["mode"], json!("syllable"));
        assert_eq!(stream_entry.value["units_per_sec"], json!(28));

        let ev2 = rx.try_recv().expect("sse event for value change");
        assert_eq!(ev2.kind, "value_changed");
        assert_eq!(ev2.setting_id, "experience.stream-animation");

        // 3. Reject WCAG-failing custom color contrast (Inner Ring guard!)
        let bad_color = repo
            .set_value(
                "appearance.colors",
                PatchSettingValueRequest {
                    value: json!({
                        "enabled": true,
                        "ground": "#1a1a1a",
                        "text": "#2a2a2a",
                        "accent": "#222222"
                    }),
                    commit_message: None,
                },
            )
            .await;
        assert!(matches!(bad_color, Err(SettingsError::InvalidInput(_))));

        // 4. Reject path traversal IDs and reserved `values`
        assert!(matches!(validate_setting_id("../evil"), Err(SettingsError::InvalidInput(_))));
        assert!(matches!(validate_setting_id("values"), Err(SettingsError::InvalidInput(_))));

        // 5. Delete custom forged setting cleanly
        let snap3 = repo
            .delete_definition("appearance.font-scale")
            .await
            .expect("delete custom setting");
        assert!(!snap3.settings.iter().any(|s| s.definition.id == "appearance.font-scale"));
    }
}
