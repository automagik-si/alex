//! Declarative repo-backed Generative UI Cards plugin (`alex.card.v1`).
//!
//! Unifies custom Generative UI cards under `<alex_dir>/repo/.alex/cards/<id>.json`:
//! - Strict declarative schema (`alex.card.v1`, `deny_unknown_fields`, zero arbitrary JS/HTML).
//! - Built-in default card templates (`decision-desk`, `training-receipt`, `desktop-slot`,
//!   `status-summary`) merged with custom repo templates.
//! - Strict FD-anchored `O_NOFOLLOW` path confinement, max 32 KiB per card, and serialized
//!   isolated-index Git commits via `IdentityRepo`'s repo lock.
//! - Zero bloat added to `crates/alex-harness` or `crates/alex-agentd`.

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

use serde::{Deserialize, Serialize};

use crate::identity_repo::{IdentityError, IdentityRepo, fstat_fd, open_confined_subdir};

pub const CARD_SCHEMA_V1: &str = "alex.card.v1";
pub const CARDS_SNAPSHOT_SCHEMA_V1: &str = "alex.cards.v1";
pub const MAX_CARD_BYTES: usize = 32 * 1024;
pub const MAX_CARD_ID_LEN: usize = 48;
pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_DESCRIPTION_CHARS: usize = 400;
pub const MAX_LAYOUT_BLOCKS: usize = 24;
pub const MAX_BLOCK_ITEMS: usize = 32;
pub const MAX_METRIC_ITEMS: usize = 16;
pub const MAX_TABLE_COLUMNS: usize = 12;
pub const MAX_TABLE_ROWS: usize = 64;
pub const MAX_BADGE_ITEMS: usize = 24;
pub const MAX_ACTIONS: usize = 8;
pub const MAX_REPO_CARDS: usize = 128;

const CARDS_COMMIT_TRAILER: &str = "Alex-Managed-Cards: v1";
const FORBIDDEN_PLACEHOLDER_SEGMENTS: &[&str] = &["__proto__", "constructor", "prototype"];
const FORBIDDEN_TEMPLATE_PATTERNS: &[&str] = &[
    "<script",
    "</script",
    "javascript:",
    "vbscript:",
    "data:text/html",
    "onerror=",
    "onload=",
];

/// Typed error for `/_alex/cards*` operations so HTTP handlers return exact status codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardsError {
    InvalidInput(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

impl CardsError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::Internal(_) => 500,
        }
    }
}

impl fmt::Display for CardsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) | Self::NotFound(m) | Self::Conflict(m) | Self::Internal(m) => {
                f.write_str(m)
            }
        }
    }
}

impl std::error::Error for CardsError {}

impl From<IdentityError> for CardsError {
    fn from(err: IdentityError) -> Self {
        match err {
            IdentityError::InvalidInput(m) => Self::InvalidInput(m),
            IdentityError::Conflict(m) => Self::Conflict(m),
            IdentityError::Internal(m) => Self::Internal(m),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CardTone {
    #[default]
    Neutral,
    Info,
    Success,
    Warning,
    Danger,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TableAlign {
    #[default]
    Left,
    Center,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CardSource {
    Builtin,
    Repo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardFieldItem {
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub mono: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardMetricItem {
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<String>,
    #[serde(default)]
    pub tone: CardTone,
}

/// Static boolean or `{{field}}` template evaluating to checked/unchecked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CardChecklistState {
    Bool(bool),
    Template(String),
}

impl Default for CardChecklistState {
    fn default() -> Self {
        Self::Bool(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardChecklistItem {
    pub label: String,
    #[serde(default)]
    pub checked: CardChecklistState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardTableColumn {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub align: TableAlign,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardBadgeItem {
    pub label: String,
    #[serde(default)]
    pub tone: CardTone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardAction {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    #[serde(default)]
    pub tone: CardTone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CardLayoutBlock {
    Fields {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        items: Vec<CardFieldItem>,
    },
    Metrics {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        items: Vec<CardMetricItem>,
    },
    Checklist {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        items: Vec<CardChecklistItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        items_key: Option<String>,
    },
    Table {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        columns: Vec<CardTableColumn>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rows_key: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rows: Vec<BTreeMap<String, String>>,
    },
    Badges {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        items: Vec<CardBadgeItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        items_key: Option<String>,
    },
    Actions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        items: Vec<CardAction>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardTemplate {
    pub schema: String,
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tone: CardTone,
    pub layout: Vec<CardLayoutBlock>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<CardAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardEntry {
    pub source: CardSource,
    pub overrides_builtin: bool,
    pub template: CardTemplate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardsSnapshot {
    pub schema: String,
    pub cards: Vec<CardEntry>,
    pub head_sha: Option<String>,
    pub commit_count: u64,
}

/// Request body for `PUT /_alex/cards/<id>`: accepts either a direct `CardTemplate`
/// or a `{ template, commit_message }` envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PutCardRequest {
    Envelope(PutCardEnvelope),
    Direct(CardTemplate),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutCardEnvelope {
    pub template: CardTemplate,
    #[serde(default)]
    pub commit_message: Option<String>,
}

impl PutCardRequest {
    pub fn into_parts(self) -> (CardTemplate, Option<String>) {
        match self {
            Self::Envelope(env) => (env.template, env.commit_message),
            Self::Direct(tpl) => (tpl, None),
        }
    }
}

/// Validate a card slug against `^[a-z0-9][a-z0-9_-]{0,47}$`.
pub fn validate_card_id(id: &str) -> Result<(), CardsError> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CARD_ID_LEN {
        return Err(CardsError::InvalidInput(format!(
            "card id `{id}` must be 1..={MAX_CARD_ID_LEN} characters matching [a-z0-9][a-z0-9_-]{{0,47}}"
        )));
    }
    let first = bytes[0];
    if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
        return Err(CardsError::InvalidInput(format!(
            "card id `{id}` must start with lowercase ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(CardsError::InvalidInput(format!(
            "card id `{id}` contains invalid characters; allowed: [a-z0-9_-]"
        )));
    }
    Ok(())
}

/// Validate a safe dot/underscore/hyphen data key path (blocks prototype-pollution segments).
pub fn validate_data_key(key: &str, field: &str) -> Result<(), CardsError> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CardsError::InvalidInput(format!(
            "{field} data key `{key}` must be 1..=64 characters"
        )));
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') || trimmed.contains("..") {
        return Err(CardsError::InvalidInput(format!(
            "{field} data key `{key}` has invalid dot path"
        )));
    }
    for seg in trimmed.split('.') {
        if seg.is_empty()
            || !seg
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-'))
        {
            return Err(CardsError::InvalidInput(format!(
                "{field} data key `{key}` contains invalid segment `{seg}`"
            )));
        }
        if FORBIDDEN_PLACEHOLDER_SEGMENTS.contains(&seg) {
            return Err(CardsError::InvalidInput(format!(
                "{field} data key `{key}` uses forbidden segment `{seg}`"
            )));
        }
    }
    Ok(())
}

fn validate_template_text(
    raw: &str,
    field: &str,
    min_chars: usize,
    max_chars: usize,
    allow_newlines: bool,
) -> Result<(), CardsError> {
    let char_count = raw.chars().count();
    if raw.trim().chars().count() < min_chars || char_count > max_chars {
        return Err(CardsError::InvalidInput(format!(
            "{field} must be between {min_chars} and {max_chars} characters"
        )));
    }
    for ch in raw.chars() {
        let disallowed = if allow_newlines {
            ch.is_control() && ch != '\n' && ch != '\t'
        } else {
            ch.is_control()
        };
        if disallowed {
            return Err(CardsError::InvalidInput(format!(
                "{field} must not contain control characters"
            )));
        }
    }
    let lower = raw.to_ascii_lowercase();
    for pat in FORBIDDEN_TEMPLATE_PATTERNS {
        if lower.contains(pat) {
            return Err(CardsError::InvalidInput(format!(
                "{field} contains forbidden script/HTML pattern `{pat}`"
            )));
        }
    }
    if raw.contains("{{{") || raw.contains("}}}") {
        return Err(CardsError::InvalidInput(format!(
            "{field} must not use triple-brace unescaped mustache interpolation"
        )));
    }
    // Validate every `{{...}}` placeholder expression.
    let mut rest = raw;
    while let Some(start) = rest.find("{{") {
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(CardsError::InvalidInput(format!(
                "{field} contains an unclosed `{{{{` interpolation placeholder"
            )));
        };
        let expr = &after_open[..end];
        if expr.contains('{') || expr.contains('}') {
            return Err(CardsError::InvalidInput(format!(
                "{field} contains nested braces in interpolation placeholder"
            )));
        }
        validate_data_key(expr, field)?;
        rest = &after_open[end + 2..];
    }
    Ok(())
}

fn validate_action(action: &CardAction, field: &str) -> Result<(), CardsError> {
    validate_template_text(&action.label, &format!("{field}.label"), 1, 80, false)?;
    let has_prompt = action
        .prompt
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_intent = action
        .intent
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_prompt && !has_intent {
        return Err(CardsError::InvalidInput(format!(
            "{field} must define a non-empty `prompt` or `intent`"
        )));
    }
    if let Some(ref prompt) = action.prompt {
        validate_template_text(prompt, &format!("{field}.prompt"), 1, 500, true)?;
    }
    if let Some(ref intent) = action.intent {
        validate_template_text(intent, &format!("{field}.intent"), 1, 120, false)?;
    }
    Ok(())
}

impl CardTemplate {
    pub fn validate(&self) -> Result<(), CardsError> {
        if self.schema != CARD_SCHEMA_V1 {
            return Err(CardsError::InvalidInput(format!(
                "unsupported card schema `{}`; expected `{CARD_SCHEMA_V1}`",
                self.schema
            )));
        }
        validate_card_id(&self.id)?;
        validate_template_text(&self.title, "title", 1, MAX_TITLE_CHARS, false)?;
        validate_template_text(&self.description, "description", 0, MAX_DESCRIPTION_CHARS, true)?;

        if self.layout.is_empty() || self.layout.len() > MAX_LAYOUT_BLOCKS {
            return Err(CardsError::InvalidInput(format!(
                "layout must contain between 1 and {MAX_LAYOUT_BLOCKS} blocks"
            )));
        }

        for (idx, block) in self.layout.iter().enumerate() {
            let prefix = format!("layout[{idx}]");
            match block {
                CardLayoutBlock::Fields { title, items } => {
                    if let Some(t) = title {
                        validate_template_text(t, &format!("{prefix}.title"), 1, 80, false)?;
                    }
                    if items.is_empty() || items.len() > MAX_BLOCK_ITEMS {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix}.items must contain 1..={MAX_BLOCK_ITEMS} fields"
                        )));
                    }
                    for (j, item) in items.iter().enumerate() {
                        validate_template_text(
                            &item.label,
                            &format!("{prefix}.items[{j}].label"),
                            1,
                            80,
                            false,
                        )?;
                        validate_template_text(
                            &item.value,
                            &format!("{prefix}.items[{j}].value"),
                            1,
                            400,
                            true,
                        )?;
                    }
                }
                CardLayoutBlock::Metrics { title, items } => {
                    if let Some(t) = title {
                        validate_template_text(t, &format!("{prefix}.title"), 1, 80, false)?;
                    }
                    if items.is_empty() || items.len() > MAX_METRIC_ITEMS {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix}.items must contain 1..={MAX_METRIC_ITEMS} metrics"
                        )));
                    }
                    for (j, item) in items.iter().enumerate() {
                        validate_template_text(
                            &item.label,
                            &format!("{prefix}.items[{j}].label"),
                            1,
                            64,
                            false,
                        )?;
                        validate_template_text(
                            &item.value,
                            &format!("{prefix}.items[{j}].value"),
                            1,
                            80,
                            false,
                        )?;
                        if let Some(ref unit) = item.unit {
                            validate_template_text(
                                unit,
                                &format!("{prefix}.items[{j}].unit"),
                                1,
                                24,
                                false,
                            )?;
                        }
                        if let Some(ref delta) = item.delta {
                            validate_template_text(
                                delta,
                                &format!("{prefix}.items[{j}].delta"),
                                1,
                                48,
                                false,
                            )?;
                        }
                    }
                }
                CardLayoutBlock::Checklist {
                    title,
                    items,
                    items_key,
                } => {
                    if let Some(t) = title {
                        validate_template_text(t, &format!("{prefix}.title"), 1, 80, false)?;
                    }
                    if let Some(k) = items_key {
                        validate_data_key(k, &format!("{prefix}.items_key"))?;
                    }
                    if items.is_empty() && items_key.is_none() {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix} checklist must define static `items` or dynamic `items_key`"
                        )));
                    }
                    if items.len() > MAX_BLOCK_ITEMS {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix}.items exceeds {MAX_BLOCK_ITEMS} checklist items"
                        )));
                    }
                    for (j, item) in items.iter().enumerate() {
                        validate_template_text(
                            &item.label,
                            &format!("{prefix}.items[{j}].label"),
                            1,
                            160,
                            false,
                        )?;
                        if let CardChecklistState::Template(ref tpl) = item.checked {
                            validate_template_text(
                                tpl,
                                &format!("{prefix}.items[{j}].checked"),
                                1,
                                80,
                                false,
                            )?;
                        }
                        if let Some(ref detail) = item.detail {
                            validate_template_text(
                                detail,
                                &format!("{prefix}.items[{j}].detail"),
                                1,
                                240,
                                false,
                            )?;
                        }
                    }
                }
                CardLayoutBlock::Table {
                    title,
                    columns,
                    rows_key,
                    rows,
                } => {
                    if let Some(t) = title {
                        validate_template_text(t, &format!("{prefix}.title"), 1, 80, false)?;
                    }
                    if columns.is_empty() || columns.len() > MAX_TABLE_COLUMNS {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix}.columns must contain 1..={MAX_TABLE_COLUMNS} columns"
                        )));
                    }
                    let mut seen_cols = HashSet::new();
                    for (j, col) in columns.iter().enumerate() {
                        validate_data_key(&col.key, &format!("{prefix}.columns[{j}].key"))?;
                        if !seen_cols.insert(col.key.as_str()) {
                            return Err(CardsError::InvalidInput(format!(
                                "{prefix}.columns contains duplicate key `{}`",
                                col.key
                            )));
                        }
                        validate_template_text(
                            &col.label,
                            &format!("{prefix}.columns[{j}].label"),
                            1,
                            64,
                            false,
                        )?;
                    }
                    if let Some(k) = rows_key {
                        validate_data_key(k, &format!("{prefix}.rows_key"))?;
                    }
                    if rows.is_empty() && rows_key.is_none() {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix} table must define static `rows` or dynamic `rows_key`"
                        )));
                    }
                    if rows.len() > MAX_TABLE_ROWS {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix}.rows exceeds {MAX_TABLE_ROWS} static rows"
                        )));
                    }
                    for (r_idx, row) in rows.iter().enumerate() {
                        if row.len() > MAX_TABLE_COLUMNS {
                            return Err(CardsError::InvalidInput(format!(
                                "{prefix}.rows[{r_idx}] exceeds {MAX_TABLE_COLUMNS} cells"
                            )));
                        }
                        for (cell_k, cell_v) in row {
                            validate_data_key(cell_k, &format!("{prefix}.rows[{r_idx}].key"))?;
                            validate_template_text(
                                cell_v,
                                &format!("{prefix}.rows[{r_idx}].{cell_k}"),
                                0,
                                240,
                                false,
                            )?;
                        }
                    }
                }
                CardLayoutBlock::Badges {
                    title,
                    items,
                    items_key,
                } => {
                    if let Some(t) = title {
                        validate_template_text(t, &format!("{prefix}.title"), 1, 80, false)?;
                    }
                    if let Some(k) = items_key {
                        validate_data_key(k, &format!("{prefix}.items_key"))?;
                    }
                    if items.is_empty() && items_key.is_none() {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix} badges must define static `items` or dynamic `items_key`"
                        )));
                    }
                    if items.len() > MAX_BADGE_ITEMS {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix}.items exceeds {MAX_BADGE_ITEMS} badges"
                        )));
                    }
                    for (j, item) in items.iter().enumerate() {
                        validate_template_text(
                            &item.label,
                            &format!("{prefix}.items[{j}].label"),
                            1,
                            64,
                            false,
                        )?;
                    }
                }
                CardLayoutBlock::Actions { title, items } => {
                    if let Some(t) = title {
                        validate_template_text(t, &format!("{prefix}.title"), 1, 80, false)?;
                    }
                    if items.is_empty() || items.len() > MAX_ACTIONS {
                        return Err(CardsError::InvalidInput(format!(
                            "{prefix}.items must contain 1..={MAX_ACTIONS} actions"
                        )));
                    }
                    for (j, action) in items.iter().enumerate() {
                        validate_action(action, &format!("{prefix}.items[{j}]"))?;
                    }
                }
            }
        }

        if self.actions.len() > MAX_ACTIONS {
            return Err(CardsError::InvalidInput(format!(
                "actions exceeds {MAX_ACTIONS} items"
            )));
        }
        for (idx, action) in self.actions.iter().enumerate() {
            validate_action(action, &format!("actions[{idx}]"))?;
        }

        let serialized = self.to_pretty_json_bytes()?;
        if serialized.len() > MAX_CARD_BYTES {
            return Err(CardsError::InvalidInput(format!(
                "card template `{}` exceeds {MAX_CARD_BYTES} byte limit ({} bytes)",
                self.id,
                serialized.len()
            )));
        }
        Ok(())
    }

    pub fn to_pretty_json_bytes(&self) -> Result<Vec<u8>, CardsError> {
        let mut body = serde_json::to_string_pretty(self)
            .map_err(|e| CardsError::Internal(format!("serializing card `{}`: {e}", self.id)))?;
        body.push('\n');
        Ok(body.into_bytes())
    }
}

/// Built-in default Alex card templates shipped out-of-the-box.
pub fn builtin_card_templates() -> Vec<CardTemplate> {
    vec![
        CardTemplate {
            schema: CARD_SCHEMA_V1.to_string(),
            id: "decision-desk".to_string(),
            title: "{{title}}".to_string(),
            description: "{{summary}}".to_string(),
            tone: CardTone::Info,
            layout: vec![
                CardLayoutBlock::Badges {
                    title: None,
                    items: vec![
                        CardBadgeItem {
                            label: "{{status}}".to_string(),
                            tone: CardTone::Info,
                        },
                        CardBadgeItem {
                            label: "{{priority}}".to_string(),
                            tone: CardTone::Warning,
                        },
                    ],
                    items_key: Some("tags".to_string()),
                },
                CardLayoutBlock::Fields {
                    title: Some("Decision brief".to_string()),
                    items: vec![
                        CardFieldItem {
                            label: "Recommendation".to_string(),
                            value: "{{recommendation}}".to_string(),
                            mono: false,
                        },
                        CardFieldItem {
                            label: "Owner".to_string(),
                            value: "{{owner}}".to_string(),
                            mono: false,
                        },
                        CardFieldItem {
                            label: "Impact".to_string(),
                            value: "{{impact}}".to_string(),
                            mono: false,
                        },
                    ],
                },
                CardLayoutBlock::Checklist {
                    title: Some("Criteria".to_string()),
                    items: Vec::new(),
                    items_key: Some("criteria".to_string()),
                },
            ],
            actions: vec![
                CardAction {
                    label: "Approve".to_string(),
                    prompt: Some("Approve decision {{id}}: {{title}}".to_string()),
                    intent: Some("decision.approve".to_string()),
                    tone: CardTone::Success,
                },
                CardAction {
                    label: "Request changes".to_string(),
                    prompt: Some("Request revisions on decision {{id}}: {{title}}".to_string()),
                    intent: Some("decision.revise".to_string()),
                    tone: CardTone::Warning,
                },
            ],
        },
        CardTemplate {
            schema: CARD_SCHEMA_V1.to_string(),
            id: "training-receipt".to_string(),
            title: "{{title}}".to_string(),
            description: "{{summary}}".to_string(),
            tone: CardTone::Success,
            layout: vec![
                CardLayoutBlock::Metrics {
                    title: Some("Training metrics".to_string()),
                    items: vec![
                        CardMetricItem {
                            label: "Loss".to_string(),
                            value: "{{loss}}".to_string(),
                            unit: None,
                            delta: Some("{{loss_delta}}".to_string()),
                            tone: CardTone::Success,
                        },
                        CardMetricItem {
                            label: "Steps".to_string(),
                            value: "{{steps}}".to_string(),
                            unit: None,
                            delta: None,
                            tone: CardTone::Neutral,
                        },
                        CardMetricItem {
                            label: "Duration".to_string(),
                            value: "{{duration}}".to_string(),
                            unit: None,
                            delta: None,
                            tone: CardTone::Info,
                        },
                    ],
                },
                CardLayoutBlock::Fields {
                    title: Some("Artifact provenance".to_string()),
                    items: vec![
                        CardFieldItem {
                            label: "Model".to_string(),
                            value: "{{model}}".to_string(),
                            mono: true,
                        },
                        CardFieldItem {
                            label: "Adapter SHA".to_string(),
                            value: "{{adapter_sha}}".to_string(),
                            mono: true,
                        },
                        CardFieldItem {
                            label: "Dataset".to_string(),
                            value: "{{dataset}}".to_string(),
                            mono: false,
                        },
                    ],
                },
                CardLayoutBlock::Badges {
                    title: None,
                    items: Vec::new(),
                    items_key: Some("tags".to_string()),
                },
            ],
            actions: vec![
                CardAction {
                    label: "Run evaluation".to_string(),
                    prompt: Some("Run evaluation suite for adapter {{adapter_sha}}".to_string()),
                    intent: Some("training.evaluate".to_string()),
                    tone: CardTone::Info,
                },
                CardAction {
                    label: "Promote adapter".to_string(),
                    prompt: Some("Promote verified adapter {{adapter_sha}} to active profile".to_string()),
                    intent: Some("training.promote".to_string()),
                    tone: CardTone::Success,
                },
            ],
        },
        CardTemplate {
            schema: CARD_SCHEMA_V1.to_string(),
            id: "desktop-slot".to_string(),
            title: "{{title}}".to_string(),
            description: "{{summary}}".to_string(),
            tone: CardTone::Neutral,
            layout: vec![
                CardLayoutBlock::Metrics {
                    title: Some("Slot telemetry".to_string()),
                    items: vec![
                        CardMetricItem {
                            label: "Status".to_string(),
                            value: "{{status}}".to_string(),
                            unit: None,
                            delta: None,
                            tone: CardTone::Info,
                        },
                        CardMetricItem {
                            label: "Latency".to_string(),
                            value: "{{latency_ms}}".to_string(),
                            unit: Some("ms".to_string()),
                            delta: None,
                            tone: CardTone::Neutral,
                        },
                    ],
                },
                CardLayoutBlock::Fields {
                    title: Some("Desktop target".to_string()),
                    items: vec![
                        CardFieldItem {
                            label: "Slot".to_string(),
                            value: "{{slot}}".to_string(),
                            mono: true,
                        },
                        CardFieldItem {
                            label: "Host".to_string(),
                            value: "{{host}}".to_string(),
                            mono: true,
                        },
                        CardFieldItem {
                            label: "Surface".to_string(),
                            value: "{{surface}}".to_string(),
                            mono: false,
                        },
                    ],
                },
                CardLayoutBlock::Checklist {
                    title: Some("Readiness checks".to_string()),
                    items: Vec::new(),
                    items_key: Some("checks".to_string()),
                },
            ],
            actions: vec![
                CardAction {
                    label: "Inspect state".to_string(),
                    prompt: Some("Inspect live accessibility state of desktop slot {{slot}}".to_string()),
                    intent: Some("desktop.inspect".to_string()),
                    tone: CardTone::Info,
                },
            ],
        },
        CardTemplate {
            schema: CARD_SCHEMA_V1.to_string(),
            id: "status-summary".to_string(),
            title: "{{title}}".to_string(),
            description: "{{summary}}".to_string(),
            tone: CardTone::Neutral,
            layout: vec![
                CardLayoutBlock::Metrics {
                    title: Some("Snapshot".to_string()),
                    items: vec![
                        CardMetricItem {
                            label: "Health".to_string(),
                            value: "{{health}}".to_string(),
                            unit: None,
                            delta: None,
                            tone: CardTone::Success,
                        },
                        CardMetricItem {
                            label: "Uptime".to_string(),
                            value: "{{uptime}}".to_string(),
                            unit: None,
                            delta: None,
                            tone: CardTone::Neutral,
                        },
                        CardMetricItem {
                            label: "Active jobs".to_string(),
                            value: "{{active_jobs}}".to_string(),
                            unit: None,
                            delta: None,
                            tone: CardTone::Info,
                        },
                    ],
                },
                CardLayoutBlock::Fields {
                    title: Some("Runtime".to_string()),
                    items: vec![
                        CardFieldItem {
                            label: "Environment".to_string(),
                            value: "{{environment}}".to_string(),
                            mono: false,
                        },
                        CardFieldItem {
                            label: "Commit".to_string(),
                            value: "{{commit}}".to_string(),
                            mono: true,
                        },
                    ],
                },
                CardLayoutBlock::Table {
                    title: Some("Services".to_string()),
                    columns: vec![
                        CardTableColumn {
                            key: "service".to_string(),
                            label: "Service".to_string(),
                            align: TableAlign::Left,
                        },
                        CardTableColumn {
                            key: "status".to_string(),
                            label: "Status".to_string(),
                            align: TableAlign::Left,
                        },
                        CardTableColumn {
                            key: "latency".to_string(),
                            label: "Latency".to_string(),
                            align: TableAlign::Right,
                        },
                    ],
                    rows_key: Some("services".to_string()),
                    rows: Vec::new(),
                },
                CardLayoutBlock::Badges {
                    title: None,
                    items: Vec::new(),
                    items_key: Some("badges".to_string()),
                },
            ],
            actions: vec![
                CardAction {
                    label: "Refresh status".to_string(),
                    prompt: Some("Refresh status summary for {{environment}}".to_string()),
                    intent: Some("status.refresh".to_string()),
                    tone: CardTone::Neutral,
                },
            ],
        },
    ]
}

pub fn is_builtin_card_id(id: &str) -> bool {
    builtin_card_templates().iter().any(|c| c.id == id)
}

/// Repo-backed declarative cards manager sharing `IdentityRepo`'s volume layout and Git lock.
pub struct CardsRepo {
    identity_repo: Arc<IdentityRepo>,
}

impl CardsRepo {
    pub fn new(identity_repo: Arc<IdentityRepo>) -> Self {
        Self { identity_repo }
    }

    pub async fn snapshot(&self) -> Result<CardsSnapshot, CardsError> {
        let guard = self.identity_repo.lock_repo().await;
        let (head_sha, commit_count) = self.identity_repo.head_info_locked(&guard);
        let repo_cards = self.load_repo_cards_from_head_locked(&guard)?;
        Ok(merge_cards_snapshot(repo_cards, head_sha, commit_count))
    }

    pub async fn put_card(
        &self,
        path_id: &str,
        req: PutCardRequest,
    ) -> Result<CardsSnapshot, CardsError> {
        validate_card_id(path_id)?;
        let (template, commit_msg_opt) = req.into_parts();
        template.validate()?;
        if template.id != path_id {
            return Err(CardsError::InvalidInput(format!(
                "path card id `{path_id}` does not match template.id `{}`",
                template.id
            )));
        }
        let body_bytes = template.to_pretty_json_bytes()?;
        if body_bytes.len() > MAX_CARD_BYTES {
            return Err(CardsError::InvalidInput(format!(
                "card template `{path_id}` exceeds {MAX_CARD_BYTES} byte limit"
            )));
        }

        let rel_path = format!(".alex/cards/{path_id}.json");
        let commit_msg = sanitize_card_commit_message(
            commit_msg_opt.as_deref(),
            &format!("chore(cards): upsert {path_id}"),
        );

        let guard = self.identity_repo.lock_repo().await;
        // Enforce MAX_REPO_CARDS cap against committed HEAD before adding a brand-new repo card.
        let existing = self.load_repo_cards_from_head_locked(&guard)?;
        if !existing.contains_key(path_id) && existing.len() >= MAX_REPO_CARDS {
            return Err(CardsError::InvalidInput(format!(
                "repository card limit ({MAX_REPO_CARDS}) reached"
            )));
        }

        let changes = [(rel_path.as_str(), Some(body_bytes))];
        self.identity_repo.commit_scoped_changes_locked(
            &guard,
            &changes,
            &commit_msg,
            CARDS_COMMIT_TRAILER,
        )?;
        let (head_sha, commit_count) = self.identity_repo.head_info_locked(&guard);
        let updated = self.load_repo_cards_from_head_locked(&guard)?;
        Ok(merge_cards_snapshot(updated, head_sha, commit_count))
    }

    pub async fn delete_card(&self, path_id: &str) -> Result<CardsSnapshot, CardsError> {
        validate_card_id(path_id)?;
        let guard = self.identity_repo.lock_repo().await;
        let existing = self.load_repo_cards_from_head_locked(&guard)?;
        if !existing.contains_key(path_id) {
            if is_builtin_card_id(path_id) {
                return Err(CardsError::Conflict(format!(
                    "refusing to delete built-in card template `{path_id}`"
                )));
            }
            return Err(CardsError::NotFound(format!(
                "card template `{path_id}` not found"
            )));
        }

        let rel_path = format!(".alex/cards/{path_id}.json");
        let commit_msg = format!("chore(cards): delete {path_id}");
        let changes = [(rel_path.as_str(), None)];
        self.identity_repo.commit_scoped_changes_locked(
            &guard,
            &changes,
            &commit_msg,
            CARDS_COMMIT_TRAILER,
        )?;
        let (head_sha, commit_count) = self.identity_repo.head_info_locked(&guard);
        let updated = self.load_repo_cards_from_head_locked(&guard)?;
        Ok(merge_cards_snapshot(updated, head_sha, commit_count))
    }

    /// Read and validate all `.alex/cards/<id>.json` blobs strictly from committed `HEAD`
    /// (matching `IdentityRepo::snapshot` — never serving uncommitted working-tree edits or
    /// following symlinks).
    fn load_repo_cards_from_head_locked(
        &self,
        guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<BTreeMap<String, CardTemplate>, CardsError> {
        let entries = self
            .identity_repo
            .read_committed_prefix_locked(guard, ".alex/cards")?;
        let mut out = BTreeMap::new();
        for (rel_path, bytes) in entries {
            let Some(file_name) = rel_path.strip_prefix(".alex/cards/") else {
                continue;
            };
            if file_name.contains('/') || file_name.starts_with('.') {
                continue;
            }
            let Some(stem) = file_name.strip_suffix(".json") else {
                continue;
            };
            validate_card_id(stem)?;
            if bytes.len() > MAX_CARD_BYTES {
                return Err(CardsError::InvalidInput(format!(
                    "card `{rel_path}` exceeds {MAX_CARD_BYTES} byte limit"
                )));
            }
            let template: CardTemplate = serde_json::from_slice(&bytes).map_err(|e| {
                CardsError::InvalidInput(format!("invalid card JSON in `{rel_path}`: {e}"))
            })?;
            template.validate()?;
            if template.id != stem {
                return Err(CardsError::InvalidInput(format!(
                    "card filename `{rel_path}` does not match template.id `{}`",
                    template.id
                )));
            }
            if out.len() >= MAX_REPO_CARDS {
                return Err(CardsError::InvalidInput(format!(
                    "repository exceeds maximum of {MAX_REPO_CARDS} custom cards"
                )));
            }
            out.insert(template.id.clone(), template);
        }
        Ok(out)
    }
}

fn merge_cards_snapshot(
    mut repo_cards: BTreeMap<String, CardTemplate>,
    head_sha: Option<String>,
    commit_count: u64,
) -> CardsSnapshot {
    let mut cards = Vec::new();
    for builtin in builtin_card_templates() {
        if let Some(custom) = repo_cards.remove(&builtin.id) {
            cards.push(CardEntry {
                source: CardSource::Repo,
                overrides_builtin: true,
                template: custom,
            });
        } else {
            cards.push(CardEntry {
                source: CardSource::Builtin,
                overrides_builtin: false,
                template: builtin,
            });
        }
    }
    for (_id, custom) in repo_cards {
        cards.push(CardEntry {
            source: CardSource::Repo,
            overrides_builtin: false,
            template: custom,
        });
    }
    CardsSnapshot {
        schema: CARDS_SNAPSHOT_SCHEMA_V1.to_string(),
        cards,
        head_sha,
        commit_count,
    }
}

fn sanitize_card_commit_message(raw: Option<&str>, fallback: &str) -> String {
    let Some(s) = raw else {
        return fallback.to_string();
    };
    let clean: String = s
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Strictly read and validate all `<repo_dir>/.alex/cards/<id>.json` files using
/// FD-anchored `O_NOFOLLOW` traversal (never following symlinks, rejecting non-regular files
/// and files over 32 KiB).
pub fn load_repo_cards_confined(repo_dir: &Path) -> Result<BTreeMap<String, CardTemplate>, CardsError> {
    #[cfg(unix)]
    {
        let dir_fd = match open_confined_subdir(repo_dir, &[".alex", "cards"]) {
            Ok(fd) => fd,
            Err(err) => {
                if let Some(ioe) = err.downcast_ref::<std::io::Error>()
                    && ioe.kind() == std::io::ErrorKind::NotFound
                {
                    return Ok(BTreeMap::new());
                }
                return Err(CardsError::Internal(format!(
                    "refusing confined open of `.alex/cards`: {err:#}"
                )));
            }
        };

        let mut names = list_dir_entries_from_fd(&dir_fd)?;
        names.sort();

        let mut out = BTreeMap::new();
        for name in names {
            if name == "." || name == ".." || name.starts_with('.') {
                continue;
            }
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            validate_card_id(stem)?;
            let bytes = read_regular_file_at_fd_bounded(&dir_fd, &name, MAX_CARD_BYTES)?;
            let template: CardTemplate = serde_json::from_slice(&bytes).map_err(|e| {
                CardsError::InvalidInput(format!("invalid card JSON in `.alex/cards/{name}`: {e}"))
            })?;
            template.validate()?;
            if template.id != stem {
                return Err(CardsError::InvalidInput(format!(
                    "card filename `.alex/cards/{name}` does not match template.id `{}`",
                    template.id
                )));
            }
            if out.len() >= MAX_REPO_CARDS {
                return Err(CardsError::InvalidInput(format!(
                    "repository exceeds maximum of {MAX_REPO_CARDS} custom cards"
                )));
            }
            out.insert(template.id.clone(), template);
        }
        Ok(out)
    }

    #[cfg(not(unix))]
    {
        let cards_dir = repo_dir.join(".alex").join("cards");
        if !cards_dir.exists() {
            return Ok(BTreeMap::new());
        }
        let mut out = BTreeMap::new();
        for entry in std::fs::read_dir(&cards_dir)
            .map_err(|e| CardsError::Internal(format!("reading {}: {e}", cards_dir.display())))?
        {
            let entry = entry.map_err(|e| CardsError::Internal(format!("reading dir entry: {e}")))?;
            let ft = entry
                .file_type()
                .map_err(|e| CardsError::Internal(format!("file type error: {e}")))?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            if ft.is_symlink() || !ft.is_file() {
                return Err(CardsError::Internal(format!(
                    "refusing non-regular card file `.alex/cards/{name}`"
                )));
            }
            validate_card_id(stem)?;
            let file = File::open(entry.path())
                .map_err(|e| CardsError::Internal(format!("opening `{name}`: {e}")))?;
            let mut buf = Vec::new();
            file.take((MAX_CARD_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| CardsError::Internal(format!("reading `{name}`: {e}")))?;
            if buf.len() > MAX_CARD_BYTES {
                return Err(CardsError::InvalidInput(format!(
                    "card `.alex/cards/{name}` exceeds {MAX_CARD_BYTES} byte limit"
                )));
            }
            let template: CardTemplate = serde_json::from_slice(&buf).map_err(|e| {
                CardsError::InvalidInput(format!("invalid card JSON in `.alex/cards/{name}`: {e}"))
            })?;
            template.validate()?;
            if template.id != stem {
                return Err(CardsError::InvalidInput(format!(
                    "card filename `.alex/cards/{name}` does not match template.id `{}`",
                    template.id
                )));
            }
            out.insert(template.id.clone(), template);
        }
        Ok(out)
    }
}

#[cfg(unix)]
fn list_dir_entries_from_fd(dir_fd: &OwnedFd) -> Result<Vec<String>, CardsError> {
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(CardsError::Internal(format!(
            "dup directory fd failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(CardsError::Internal(format!("fdopendir failed: {err}")));
    }

    let mut names = Vec::new();
    let mut read_err: Option<std::io::Error> = None;
    loop {
        // Clear errno before readdir so EOF (NULL + errno==0) is distinguished from error.
        unsafe {
            #[cfg(target_os = "linux")]
            {
                *libc::__errno_location() = 0;
            }
            #[cfg(target_os = "macos")]
            {
                *libc::__error() = 0;
            }
        }
        let ent = unsafe { libc::readdir(dir_ptr) };
        if ent.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                read_err = Some(err);
            }
            break;
        }
        let cstr = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let os_str = std::ffi::OsStr::from_bytes(cstr.to_bytes());
        match os_str.to_str() {
            Some(s) => names.push(s.to_string()),
            None => {
                unsafe {
                    libc::closedir(dir_ptr);
                }
                return Err(CardsError::InvalidInput(
                    "non-UTF-8 filename in `.alex/cards`".to_string(),
                ));
            }
        }
    }
    unsafe {
        libc::closedir(dir_ptr);
    }
    if let Some(err) = read_err {
        return Err(CardsError::Internal(format!("readdir failed: {err}")));
    }
    Ok(names)
}

#[cfg(unix)]
fn read_regular_file_at_fd_bounded(
    dir_fd: &OwnedFd,
    file_name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, CardsError> {
    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\0')
    {
        return Err(CardsError::InvalidInput(format!(
            "invalid card filename `{file_name}`"
        )));
    }
    let c_name = std::ffi::CString::new(file_name.as_bytes())
        .map_err(|_| CardsError::InvalidInput("card filename contains NUL".to_string()))?;
    let raw_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(CardsError::Internal(format!(
            "refusing to open `.alex/cards/{file_name}` with O_NOFOLLOW: {}",
            std::io::Error::last_os_error()
        )));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let st = fstat_fd(owned.as_raw_fd())
        .map_err(|e| CardsError::Internal(format!("fstat `.alex/cards/{file_name}`: {e:#}")))?;
    #[allow(clippy::unnecessary_cast)]
    if (st.st_mode as u32 & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
        return Err(CardsError::Internal(format!(
            "refusing non-regular file `.alex/cards/{file_name}`"
        )));
    }
    let file = File::from(owned);
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| CardsError::Internal(format!("reading `.alex/cards/{file_name}`: {e}")))?;
    if buf.len() > max_bytes {
        return Err(CardsError::InvalidInput(format!(
            "card `.alex/cards/{file_name}` exceeds {max_bytes} byte limit"
        )));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_repo::AlexVolumeLayout;
    use std::process::Command;

    fn sample_custom_card(id: &str) -> CardTemplate {
        CardTemplate {
            schema: CARD_SCHEMA_V1.to_string(),
            id: id.to_string(),
            title: "Deploy {{service}}".to_string(),
            description: "Rollout summary for {{env}}".to_string(),
            tone: CardTone::Success,
            layout: vec![
                CardLayoutBlock::Metrics {
                    title: Some("SLO".to_string()),
                    items: vec![CardMetricItem {
                        label: "P95".to_string(),
                        value: "{{p95}}".to_string(),
                        unit: Some("ms".to_string()),
                        delta: Some("-12%".to_string()),
                        tone: CardTone::Success,
                    }],
                },
                CardLayoutBlock::Fields {
                    title: Some("Release".to_string()),
                    items: vec![CardFieldItem {
                        label: "Commit".to_string(),
                        value: "{{sha}}".to_string(),
                        mono: true,
                    }],
                },
            ],
            actions: vec![CardAction {
                label: "Verify rollout".to_string(),
                prompt: Some("Verify {{service}} rollout on {{env}}".to_string()),
                intent: Some("deploy.verify".to_string()),
                tone: CardTone::Info,
            }],
        }
    }

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("alex-cards-repo-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("create test dir");
            Self(dir)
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

    fn open_test_cards_repo() -> (TestDir, Arc<IdentityRepo>, CardsRepo) {
        let tmp = TestDir::new();
        let layout = AlexVolumeLayout::new(tmp.path().join("alex"));
        let id_repo = Arc::new(IdentityRepo::open_or_init(layout).expect("init identity repo"));
        let cards = CardsRepo::new(Arc::clone(&id_repo));
        (tmp, id_repo, cards)
    }

    #[test]
    fn builtin_templates_all_validate_and_include_core_four() {
        let builtins = builtin_card_templates();
        let ids: Vec<&str> = builtins.iter().map(|c| c.id.as_str()).collect();
        assert!(ids.contains(&"decision-desk"));
        assert!(ids.contains(&"training-receipt"));
        assert!(ids.contains(&"desktop-slot"));
        assert!(ids.contains(&"status-summary"));
        for tpl in builtins {
            tpl.validate()
                .unwrap_or_else(|e| panic!("builtin `{}` invalid: {e}", tpl.id));
        }
    }

    #[test]
    fn schema_validation_rejects_bad_ids_xss_triple_braces_proto_and_oversize() {
        // Traversal and invalid slugs rejected
        for bad_id in [
            "",
            "../etc/passwd",
            "foo/bar",
            "-leading-dash",
            "_leading_underscore",
            "UpperCase",
            "has space",
            "dot.in.id",
            &"a".repeat(49),
        ] {
            assert!(
                validate_card_id(bad_id).is_err(),
                "expected `{bad_id}` to be rejected"
            );
        }
        assert!(validate_card_id("release-gate_1").is_ok());

        // Wrong schema version
        let mut bad_schema = sample_custom_card("bad-schema");
        bad_schema.schema = "alex.card.v2".to_string();
        assert!(bad_schema.validate().is_err());

        // Script injection / javascript: URI rejected
        let mut xss_card = sample_custom_card("xss-card");
        xss_card.title = "<script>alert(1)</script>".to_string();
        assert!(xss_card.validate().is_err());

        let mut js_uri = sample_custom_card("js-uri");
        js_uri.actions[0].prompt = Some("javascript:alert(1)".to_string());
        assert!(js_uri.validate().is_err());

        // Triple mustache (raw HTML) rejected
        let mut triple = sample_custom_card("triple-brace");
        triple.description = "Raw {{{html}}}".to_string();
        assert!(triple.validate().is_err());

        // Prototype pollution placeholder rejected
        let mut proto = sample_custom_card("proto-key");
        proto.title = "Leak {{__proto__.polluted}}".to_string();
        assert!(proto.validate().is_err());

        // Unknown fields rejected by serde(deny_unknown_fields)
        let unknown_json = r#"{
            "schema": "alex.card.v1",
            "id": "evil-card",
            "title": "Hi",
            "eval": "alert(1)",
            "layout": [{"type": "badges", "items": [{"label": "ok"}]}]
        }"#;
        assert!(serde_json::from_str::<CardTemplate>(unknown_json).is_err());

        // Exceeds 32 KiB limit rejected
        let mut huge = sample_custom_card("huge-card");
        huge.layout = (0..MAX_LAYOUT_BLOCKS)
            .map(|i| CardLayoutBlock::Fields {
                title: Some(format!("Section {i}")),
                items: (0..MAX_BLOCK_ITEMS)
                    .map(|j| CardFieldItem {
                        label: format!("Field {j}"),
                        value: "x".repeat(380),
                        mono: false,
                    })
                    .collect(),
            })
            .collect();
        let err = huge.validate().expect_err("expected >32KiB card rejection");
        assert!(err.to_string().contains("byte limit"), "unexpected err: {err}");
    }

    #[tokio::test]
    async fn put_merge_git_commit_and_delete_lifecycle() {
        let (_tmp, id_repo, cards) = open_test_cards_repo();

        // Initial snapshot returns all built-ins with source = builtin
        let snap0 = cards.snapshot().await.expect("initial snapshot");
        assert_eq!(snap0.schema, CARDS_SNAPSHOT_SCHEMA_V1);
        assert!(snap0.cards.iter().all(|c| c.source == CardSource::Builtin));
        let initial_commits = snap0.commit_count;

        // PUT custom card writes .alex/cards/release-gate.json and git-commits it cleanly
        let custom = sample_custom_card("release-gate");
        let snap1 = cards
            .put_card("release-gate", PutCardRequest::Direct(custom.clone()))
            .await
            .expect("put custom card");
        assert_eq!(snap1.commit_count, initial_commits + 1);
        let entry = snap1
            .cards
            .iter()
            .find(|c| c.template.id == "release-gate")
            .expect("custom card present");
        assert_eq!(entry.source, CardSource::Repo);
        assert!(!entry.overrides_builtin);
        assert!(
            id_repo
                .layout()
                .cards_dir()
                .join("release-gate.json")
                .is_file()
        );

        // Verify Git commit message & trailer in repo history
        let log_out = Command::new("git")
            .arg("-C")
            .arg(&id_repo.layout().repo_dir)
            .args(["log", "-n", "1", "--format=%B"])
            .output()
            .expect("git log");
        let log_text = String::from_utf8_lossy(&log_out.stdout);
        assert!(log_text.contains("chore(cards): upsert release-gate"));
        assert!(log_text.contains(CARDS_COMMIT_TRAILER));

        // Path id mismatch rejected
        let mismatch = cards
            .put_card("other-id", PutCardRequest::Direct(custom.clone()))
            .await
            .expect_err("path id mismatch must fail");
        assert_eq!(mismatch.http_status(), 400);

        // Refuses deleting built-in default card
        let del_builtin = cards
            .delete_card("decision-desk")
            .await
            .expect_err("deleting builtin must fail");
        assert_eq!(del_builtin.http_status(), 409);

        // Refuses deleting unknown card
        let del_missing = cards
            .delete_card("does-not-exist")
            .await
            .expect_err("deleting unknown must return 404");
        assert_eq!(del_missing.http_status(), 404);

        // Override a built-in via PUT -> source becomes Repo & overrides_builtin = true
        let mut custom_status = sample_custom_card("status-summary");
        custom_status.title = "Custom Status {{env}}".to_string();
        let snap2 = cards
            .put_card("status-summary", PutCardRequest::Direct(custom_status))
            .await
            .expect("override builtin");
        let status_entry = snap2
            .cards
            .iter()
            .find(|c| c.template.id == "status-summary")
            .expect("status-summary present");
        assert_eq!(status_entry.source, CardSource::Repo);
        assert!(status_entry.overrides_builtin);
        assert_eq!(status_entry.template.title, "Custom Status {{env}}");

        // Deleting the override restores the built-in default cleanly
        let snap3 = cards
            .delete_card("status-summary")
            .await
            .expect("delete override");
        let restored = snap3
            .cards
            .iter()
            .find(|c| c.template.id == "status-summary")
            .expect("builtin restored");
        assert_eq!(restored.source, CardSource::Builtin);
        assert!(!restored.overrides_builtin);

        // DELETE custom card removes file and commits cleanly
        let snap4 = cards
            .delete_card("release-gate")
            .await
            .expect("delete custom card");
        assert!(snap4.cards.iter().all(|c| c.template.id != "release-gate"));
        assert!(!id_repo.layout().cards_dir().join("release-gate.json").exists());
    }

    #[tokio::test]
    async fn cards_snapshot_reads_strictly_from_committed_head_and_tracks_reverts() {
        let (_tmp, id_repo, cards) = open_test_cards_repo();
        let snap0 = cards.snapshot().await.expect("initial snapshot");
        let rev0 = snap0.head_sha.clone().expect("head0");

        // 1. Uncommitted working-tree card file is NEVER served by snapshot().
        let cards_dir = id_repo.layout().cards_dir();
        std::fs::create_dir_all(&cards_dir).expect("mkdir cards");
        let draft = sample_custom_card("uncommitted-draft");
        std::fs::write(
            cards_dir.join("uncommitted-draft.json"),
            draft.to_pretty_json_bytes().unwrap(),
        )
        .unwrap();
        let snap_ignored = cards.snapshot().await.expect("snapshot ignores uncommitted");
        assert!(
            snap_ignored
                .cards
                .iter()
                .all(|c| c.template.id != "uncommitted-draft"),
            "uncommitted working-tree card must not leak into snapshot"
        );

        // 2. Committed card IS served even if working-tree file is tampered with.
        let committed = sample_custom_card("committed-card");
        let snap1 = cards
            .put_card("committed-card", PutCardRequest::Direct(committed))
            .await
            .expect("commit card");
        assert!(snap1.cards.iter().any(|c| c.template.id == "committed-card"));
        std::fs::write(cards_dir.join("committed-card.json"), b"{corrupt working tree").unwrap();
        let snap_still_clean = cards.snapshot().await.expect("snapshot reads committed HEAD");
        assert!(snap_still_clean.cards.iter().any(|c| c.template.id == "committed-card"));

        // 3. Reverting via IdentityRepo::revert_to_rev(rev0) removes committed-card from snapshot().
        id_repo
            .revert_to_rev(&rev0, crate::identity_repo::RepoCommitMeta::default())
            .await
            .expect("revert to rev0");
        let snap_reverted = cards.snapshot().await.expect("snapshot after revert");
        assert!(snap_reverted.cards.iter().all(|c| c.template.id != "committed-card"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_file_and_symlink_dir_are_strictly_rejected() {
        use std::os::unix::fs::symlink;

        let (tmp, id_repo, cards) = open_test_cards_repo();
        let outside = tmp.path().join("outside-secret.json");
        let valid_json = sample_custom_card("evil-link")
            .to_pretty_json_bytes()
            .expect("serialize");
        std::fs::write(&outside, &valid_json).expect("write outside");

        // 1. Symlinked card file in working tree is rejected by load_repo_cards_confined & put_card.
        let cards_dir = id_repo.layout().cards_dir();
        std::fs::create_dir_all(&cards_dir).expect("mkdir");
        symlink(&outside, cards_dir.join("evil-link.json")).expect("symlink card");

        let read_err = load_repo_cards_confined(&id_repo.layout().repo_dir)
            .expect_err("working-tree symlinked card file must be rejected");
        assert!(
            read_err.to_string().contains("O_NOFOLLOW"),
            "unexpected error: {read_err}"
        );

        let put_err = cards
            .put_card(
                "evil-link",
                PutCardRequest::Direct(sample_custom_card("evil-link")),
            )
            .await
            .expect_err("PUT over symlinked card file must be rejected");
        assert_eq!(put_err.http_status(), 500);

        // 2. A symlink (mode 120000) committed in Git HEAD is strictly rejected fail-closed by snapshot()!
        let add_sym = Command::new("git")
            .arg("-C")
            .arg(&id_repo.layout().repo_dir)
            .args([
                "-c",
                "user.name=Alex",
                "-c",
                "user.email=alex@local",
                "-c",
                "commit.gpgsign=false",
                "add",
                ".alex/cards/evil-link.json",
            ])
            .output()
            .expect("git add symlink");
        assert!(add_sym.status.success());
        let commit_sym = Command::new("git")
            .arg("-C")
            .arg(&id_repo.layout().repo_dir)
            .args([
                "-c",
                "user.name=Alex",
                "-c",
                "user.email=alex@local",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                "commit symlink card",
            ])
            .output()
            .expect("git commit symlink");
        assert!(commit_sym.status.success());
        let head_sym_err = cards
            .snapshot()
            .await
            .expect_err("committed 120000 symlink in HEAD must be rejected");
        assert!(
            head_sym_err.to_string().contains("non-regular file mode"),
            "unexpected head symlink error: {head_sym_err}"
        );

        // Clean up file symlink and test symlinked .alex/cards directory in load_repo_cards_confined.
        std::fs::remove_file(cards_dir.join("evil-link.json")).unwrap();
        std::fs::remove_dir(&cards_dir).unwrap();
        let outside_dir = tmp.path().join("outside-cards-dir");
        std::fs::create_dir_all(&outside_dir).unwrap();
        symlink(&outside_dir, &cards_dir).expect("symlink dir");

        let dir_err = load_repo_cards_confined(&id_repo.layout().repo_dir)
            .expect_err("symlinked .alex/cards directory must be rejected");
        assert!(
            dir_err.to_string().contains(".alex/cards"),
            "unexpected dir err: {dir_err}"
        );
    }
}
