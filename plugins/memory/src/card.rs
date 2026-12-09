//! Memory Card data model and strict front-matter subset parser/writer (zero YAML crate).

use crate::time::{Instant, Interval, parse_timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

pub type CardId = String;
pub type EntityId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardKind {
    Fact,
    Event,
    Preference,
    Session,
}

impl CardKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fact => "fact",
            Self::Event => "event",
            Self::Preference => "preference",
            Self::Session => "session",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "fact" => Some(Self::Fact),
            "event" => Some(Self::Event),
            "preference" => Some(Self::Preference),
            "session" => Some(Self::Session),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CardStatus {
    Active,
    SupersededBy(CardId),
}

impl CardStatus {
    pub fn to_frontmatter_value(&self) -> String {
        match self {
            Self::Active => "active".to_string(),
            Self::SupersededBy(id) => format!("superseded_by:{id}"),
        }
    }

    pub fn parse(s: &str) -> Result<Self, CardParseError> {
        let t = s.trim();
        if t == "active" {
            return Ok(Self::Active);
        }
        if let Some(target) = t.strip_prefix("superseded_by:") {
            let id = target.trim();
            validate_card_id(id)?;
            return Ok(Self::SupersededBy(id.to_string()));
        }
        Err(CardParseError::InvalidValue {
            key: "status".to_string(),
            detail: format!("expected `active` or `superseded_by:<id>`, got `{t}`"),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Polarity {
    Like,
    Dislike,
    Neutral,
}

impl Polarity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Like => "like",
            Self::Dislike => "dislike",
            Self::Neutral => "neutral",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "like" => Some(Self::Like),
            "dislike" => Some(Self::Dislike),
            "neutral" => Some(Self::Neutral),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub id: CardId,
    pub kind: CardKind,
    pub status: CardStatus,
    pub supersedes: Vec<CardId>,
    pub session_id: Option<String>,
    pub observed_at: Instant,
    pub valid_from: Instant,
    pub valid_to: Option<Instant>,
    pub entities: Vec<EntityId>,
    pub about: Vec<EntityId>,
    pub follows: Vec<CardId>,
    pub derived_from: Vec<CardId>,
    pub polarity: Option<Polarity>,
    pub title: Option<String>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardParseError {
    MissingOpeningDelimiter,
    MissingClosingDelimiter,
    MalformedLine { line: usize, content: String },
    UnknownKey(String),
    DuplicateKey(String),
    MissingRequiredKey(&'static str),
    InvalidValue { key: String, detail: String },
}

impl fmt::Display for CardParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOpeningDelimiter => f.write_str("card must begin with `---` front-matter"),
            Self::MissingClosingDelimiter => f.write_str("unterminated `---` front-matter"),
            Self::MalformedLine { line, content } => {
                write!(f, "malformed front-matter line {line}: `{content}`")
            }
            Self::UnknownKey(k) => write!(f, "unknown front-matter key `{k}`"),
            Self::DuplicateKey(k) => write!(f, "duplicate front-matter key `{k}`"),
            Self::MissingRequiredKey(k) => write!(f, "missing required front-matter key `{k}`"),
            Self::InvalidValue { key, detail } => {
                write!(f, "invalid front-matter value for `{key}`: {detail}")
            }
        }
    }
}

impl std::error::Error for CardParseError {}

/// Validate filesystem-safe card identifiers (no empty string, leading dot, path separators, `..`, or control chars).
pub fn validate_card_id(id: &str) -> Result<(), CardParseError> {
    if id.is_empty()
        || id.starts_with('.')
        || id == ".."
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
        || id.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CardParseError::InvalidValue {
            key: "id".to_string(),
            detail: format!("unsafe or empty card id `{id}`"),
        });
    }
    Ok(())
}

/// Deterministic `brain-docid` SHA-256 content hash over UTF-16 boundary.
pub fn content_hash_str(text: &str) -> String {
    let utf16: Vec<u16> = text.encode_utf16().collect();
    brain_docid::content_hash(&utf16)
}

/// Deterministic 6-hex `brain-docid` short docid over UTF-16 boundary.
pub fn short_docid_str(text: &str) -> String {
    let utf16: Vec<u16> = text.encode_utf16().collect();
    brain_docid::generate_docid(&utf16)
}

/// Normalize a docid via vendored `brain-docid::normalize_docid` across UTF-16 boundary.
pub fn normalize_docid_str(raw: &str) -> String {
    let utf16: Vec<u16> = raw.encode_utf16().collect();
    let norm = brain_docid::normalize_docid(&utf16);
    String::from_utf16_lossy(&norm)
}

impl Card {
    /// Generate a deterministic card ID using `brain-docid::content_hash` over
    /// `session_id + observed_at + body` (so recurring statements in different sessions don't collide).
    pub fn generate_id(session_id: Option<&str>, observed_at: Instant, body: &str) -> CardId {
        let mut preimage = String::with_capacity(body.len() + 64);
        if let Some(sid) = session_id {
            preimage.push_str(sid);
        }
        preimage.push('\0');
        preimage.push_str(&observed_at.format_iso_utc());
        preimage.push('\0');
        preimage.push_str(body);
        let hash = content_hash_str(&preimage);
        format!("c-{}", &hash[..12])
    }

    /// Generate a deterministic chunk card ID anchored to its parent session card and chunk index.
    pub fn generate_chunk_id(
        session_id: &str,
        observed_at: Instant,
        chunk_index: usize,
        chunk_body: &str,
    ) -> CardId {
        let preimage = format!(
            "{session_id}\0{}\0chunk:{chunk_index}\0{chunk_body}",
            observed_at.format_iso_utc()
        );
        let hash = content_hash_str(&preimage);
        format!("c-{}", &hash[..12])
    }

    /// Validity interval for temporal queries:
    /// - `Fact` / `Preference`: `[valid_from, valid_to)` (open-ended when `valid_to` is `None`).
    /// - `Session` / `Event`: `[valid_from, valid_to)` when `valid_to` is `Some`, otherwise
    ///   the UTC calendar day containing `valid_from` so point events don't falsely overlap future dates.
    pub fn temporal_interval(&self) -> Interval {
        match (self.kind, self.valid_to) {
            (_, Some(end)) => Interval::new(self.valid_from, Some(end)),
            (CardKind::Fact | CardKind::Preference, None) => Interval::new(self.valid_from, None),
            (CardKind::Session | CardKind::Event, None) => Interval::day(self.valid_from),
        }
    }

    /// Extract a display/search title: explicit `title`, first Markdown `#` heading in `body`, or `session_id`.
    pub fn effective_title(&self) -> String {
        if let Some(t) = &self.title
            && !t.trim().is_empty()
        {
            return t.clone();
        }
        for line in self.body.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix('#') {
                let heading = rest.trim_start_matches('#').trim();
                if !heading.is_empty() {
                    return heading.to_string();
                }
            }
        }
        self.session_id.clone().unwrap_or_else(|| self.id.clone())
    }

    /// Serialize card to Markdown with the strict front-matter subset (no YAML crate).
    pub fn to_markdown(&self) -> String {
        let mut out = String::with_capacity(self.body.len() + 256);
        out.push_str("---\n");
        out.push_str("id: ");
        write_scalar(&mut out, &self.id);
        out.push('\n');

        out.push_str("kind: ");
        out.push_str(self.kind.as_str());
        out.push('\n');

        out.push_str("status: ");
        write_scalar(&mut out, &self.status.to_frontmatter_value());
        out.push('\n');

        out.push_str("supersedes: ");
        write_list(&mut out, &self.supersedes);
        out.push('\n');

        out.push_str("session_id:");
        if let Some(sid) = &self.session_id {
            out.push(' ');
            write_scalar(&mut out, sid);
        }
        out.push('\n');

        out.push_str("observed_at: ");
        out.push_str(&self.observed_at.format_iso_utc());
        out.push('\n');

        out.push_str("valid_from: ");
        out.push_str(&self.valid_from.format_iso_compact());
        out.push('\n');

        out.push_str("valid_to:");
        if let Some(vt) = self.valid_to {
            out.push(' ');
            out.push_str(&vt.format_iso_compact());
        }
        out.push('\n');

        out.push_str("entities: ");
        write_list(&mut out, &self.entities);
        out.push('\n');

        out.push_str("about: ");
        write_list(&mut out, &self.about);
        out.push('\n');

        out.push_str("follows: ");
        write_list(&mut out, &self.follows);
        out.push('\n');

        out.push_str("derived_from: ");
        write_list(&mut out, &self.derived_from);
        out.push('\n');

        if let Some(pol) = self.polarity {
            out.push_str("polarity: ");
            out.push_str(pol.as_str());
            out.push('\n');
        }

        if let Some(title) = &self.title {
            out.push_str("title: ");
            write_scalar(&mut out, title);
            out.push('\n');
        }

        out.push_str("---\n");
        out.push_str(&self.body);
        out
    }

    /// Parse a card from Markdown with strict front-matter subset validation.
    ///
    /// Unknown keys, duplicate keys, missing required keys, or malformed lists fail closed.
    pub fn parse_markdown(raw: &str) -> Result<Self, CardParseError> {
        let rest = if let Some(r) = raw.strip_prefix("---\n") {
            r
        } else if let Some(r) = raw.strip_prefix("---\r\n") {
            r
        } else {
            return Err(CardParseError::MissingOpeningDelimiter);
        };

        // Locate the closing `---` on its own line.
        let (header, body) = split_frontmatter_and_body(rest)?;

        let mut seen_keys = BTreeSet::new();
        let mut id: Option<CardId> = None;
        let mut kind: Option<CardKind> = None;
        let mut status: Option<CardStatus> = None;
        let mut supersedes: Vec<CardId> = Vec::new();
        let mut session_id: Option<String> = None;
        let mut observed_at: Option<Instant> = None;
        let mut valid_from: Option<Instant> = None;
        let mut valid_to: Option<Instant> = None;
        let mut entities: Vec<EntityId> = Vec::new();
        let mut about: Vec<EntityId> = Vec::new();
        let mut follows: Vec<CardId> = Vec::new();
        let mut derived_from: Vec<CardId> = Vec::new();
        let mut polarity: Option<Polarity> = None;
        let mut title: Option<String> = None;

        for (idx, raw_line) in header.lines().enumerate() {
            let line = raw_line.trim_end_matches('\r');
            if line.trim().is_empty() {
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once(':') else {
                return Err(CardParseError::MalformedLine {
                    line: idx + 2,
                    content: line.to_string(),
                });
            };
            let key = raw_key.trim();
            let val = raw_val.trim();
            if !seen_keys.insert(key.to_string()) {
                return Err(CardParseError::DuplicateKey(key.to_string()));
            }

            match key {
                "id" => {
                    let parsed = parse_scalar(val, "id")?;
                    validate_card_id(&parsed)?;
                    id = Some(parsed);
                }
                "kind" => {
                    let parsed = parse_scalar(val, "kind")?;
                    kind = Some(CardKind::parse(&parsed).ok_or_else(|| {
                        CardParseError::InvalidValue {
                            key: "kind".to_string(),
                            detail: format!("unknown card kind `{parsed}`"),
                        }
                    })?);
                }
                "status" => {
                    let parsed = parse_scalar(val, "status")?;
                    status = Some(CardStatus::parse(&parsed)?);
                }
                "supersedes" => {
                    let list = parse_list(val, "supersedes")?;
                    for item in &list {
                        validate_card_id(item)?;
                    }
                    supersedes = list;
                }
                "session_id" => {
                    if !val.is_empty() {
                        session_id = Some(parse_scalar(val, "session_id")?);
                    }
                }
                "observed_at" => {
                    let s = parse_scalar(val, "observed_at")?;
                    observed_at =
                        Some(
                            parse_timestamp(&s).map_err(|e| CardParseError::InvalidValue {
                                key: "observed_at".to_string(),
                                detail: e.to_string(),
                            })?,
                        );
                }
                "valid_from" => {
                    let s = parse_scalar(val, "valid_from")?;
                    valid_from =
                        Some(
                            parse_timestamp(&s).map_err(|e| CardParseError::InvalidValue {
                                key: "valid_from".to_string(),
                                detail: e.to_string(),
                            })?,
                        );
                }
                "valid_to" => {
                    if !val.is_empty() {
                        let s = parse_scalar(val, "valid_to")?;
                        valid_to = Some(parse_timestamp(&s).map_err(|e| {
                            CardParseError::InvalidValue {
                                key: "valid_to".to_string(),
                                detail: e.to_string(),
                            }
                        })?);
                    }
                }
                "entities" => entities = parse_list(val, "entities")?,
                "about" => about = parse_list(val, "about")?,
                "follows" => {
                    let list = parse_list(val, "follows")?;
                    for item in &list {
                        validate_card_id(item)?;
                    }
                    follows = list;
                }
                "derived_from" => {
                    let list = parse_list(val, "derived_from")?;
                    for item in &list {
                        validate_card_id(item)?;
                    }
                    derived_from = list;
                }
                "polarity" => {
                    if !val.is_empty() {
                        let s = parse_scalar(val, "polarity")?;
                        polarity = Some(Polarity::parse(&s).ok_or_else(|| {
                            CardParseError::InvalidValue {
                                key: "polarity".to_string(),
                                detail: format!("unknown polarity `{s}`"),
                            }
                        })?);
                    }
                }
                "title" => {
                    if !val.is_empty() {
                        title = Some(parse_scalar(val, "title")?);
                    }
                }
                other => return Err(CardParseError::UnknownKey(other.to_string())),
            }
        }

        let card = Self {
            id: id.ok_or(CardParseError::MissingRequiredKey("id"))?,
            kind: kind.ok_or(CardParseError::MissingRequiredKey("kind"))?,
            status: status.ok_or(CardParseError::MissingRequiredKey("status"))?,
            supersedes,
            session_id,
            observed_at: observed_at.ok_or(CardParseError::MissingRequiredKey("observed_at"))?,
            valid_from: valid_from.ok_or(CardParseError::MissingRequiredKey("valid_from"))?,
            valid_to,
            entities,
            about,
            follows,
            derived_from,
            polarity,
            title,
            body: body.to_string(),
        };

        card.validate()?;

        Ok(card)
    }

    /// Enforce every loader constraint before writing a card to disk so `MemoryStore` never
    /// persists a card that `Card::parse_markdown` / `open_read_only` would reject.
    pub fn validate(&self) -> Result<(), CardParseError> {
        validate_card_id(&self.id)?;
        if let CardStatus::SupersededBy(ref target) = self.status {
            validate_card_id(target)?;
        }
        for item in &self.supersedes {
            validate_card_id(item)?;
        }
        for item in &self.follows {
            validate_card_id(item)?;
        }
        for item in &self.derived_from {
            validate_card_id(item)?;
        }
        for (key, ts) in [
            ("observed_at", self.observed_at),
            ("valid_from", self.valid_from),
        ] {
            let (y, _, _, _, _, _) = ts.to_ymd_hms();
            if !(1..=9999).contains(&y) {
                return Err(CardParseError::InvalidValue {
                    key: key.to_string(),
                    detail: format!("year {y} out of supported 4-digit range (0001..=9999)"),
                });
            }
        }
        if let Some(vt) = self.valid_to {
            let (y, _, _, _, _, _) = vt.to_ymd_hms();
            if !(1..=9999).contains(&y) {
                return Err(CardParseError::InvalidValue {
                    key: "valid_to".to_string(),
                    detail: format!("year {y} out of supported 4-digit range (0001..=9999)"),
                });
            }
            if vt < self.valid_from {
                return Err(CardParseError::InvalidValue {
                    key: "valid_to".to_string(),
                    detail: "valid_to precedes valid_from".to_string(),
                });
            }
        }
        Ok(())
    }
}

fn split_frontmatter_and_body(rest: &str) -> Result<(&str, &str), CardParseError> {
    let mut offset = 0usize;
    let bytes = rest.as_bytes();
    while offset <= bytes.len() {
        let line_end = rest[offset..]
            .find('\n')
            .map(|i| offset + i)
            .unwrap_or(bytes.len());
        let line = rest[offset..line_end].trim_end_matches('\r');
        if line == "---" {
            let header = &rest[..offset];
            let body = if line_end < bytes.len() {
                &rest[line_end + 1..]
            } else {
                ""
            };
            return Ok((header, body));
        }
        if line_end == bytes.len() {
            break;
        }
        offset = line_end + 1;
    }
    Err(CardParseError::MissingClosingDelimiter)
}

fn is_bare_safe(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'@')
        })
}

fn write_scalar(out: &mut String, s: &str) {
    if is_bare_safe(s) {
        out.push_str(s);
    } else {
        write_quoted(out, s);
    }
}

fn write_quoted(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_scalar(out, item);
    }
    out.push(']');
}

fn parse_scalar(raw: &str, key: &str) -> Result<String, CardParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CardParseError::InvalidValue {
            key: key.to_string(),
            detail: "empty scalar value".to_string(),
        });
    }
    if trimmed.starts_with('"') {
        let (val, rest) = parse_quoted_prefix(trimmed, key)?;
        if !rest.trim().is_empty() {
            return Err(CardParseError::InvalidValue {
                key: key.to_string(),
                detail: format!("trailing characters after quoted scalar: `{rest}`"),
            });
        }
        return Ok(val);
    }
    if trimmed.starts_with('[') {
        return Err(CardParseError::InvalidValue {
            key: key.to_string(),
            detail: "expected scalar, got list".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn parse_list(raw: &str, key: &str) -> Result<Vec<String>, CardParseError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(CardParseError::InvalidValue {
            key: key.to_string(),
            detail: format!("expected `[...]` list, got `{trimmed}`"),
        });
    };
    let mut rest = inner.trim();
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Err(CardParseError::InvalidValue {
                key: key.to_string(),
                detail: "trailing comma in list".to_string(),
            });
        }
        let (item, after) = if rest.starts_with('"') {
            parse_quoted_prefix(rest, key)?
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            let token = rest[..end].trim();
            if token.is_empty() || token.contains('[') || token.contains(']') || token.contains('"')
            {
                return Err(CardParseError::InvalidValue {
                    key: key.to_string(),
                    detail: format!("malformed bare list item `{token}`"),
                });
            }
            (token.to_string(), &rest[end..])
        };
        out.push(item);
        let after = after.trim_start();
        if after.is_empty() {
            break;
        }
        let Some(next) = after.strip_prefix(',') else {
            return Err(CardParseError::InvalidValue {
                key: key.to_string(),
                detail: format!("expected `,` between list items, got `{after}`"),
            });
        };
        rest = next;
    }
    Ok(out)
}

fn parse_quoted_prefix<'a>(s: &'a str, key: &str) -> Result<(String, &'a str), CardParseError> {
    let mut chars = s.char_indices();
    let Some((_, '"')) = chars.next() else {
        return Err(CardParseError::InvalidValue {
            key: key.to_string(),
            detail: "expected opening quote".to_string(),
        });
    };
    let mut out = String::new();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, &s[idx + 1..])),
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(CardParseError::InvalidValue {
                        key: key.to_string(),
                        detail: "unterminated escape sequence".to_string(),
                    });
                };
                match esc {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            let Some((_, h)) = chars.next() else {
                                return Err(CardParseError::InvalidValue {
                                    key: key.to_string(),
                                    detail: "short \\uXXXX escape".to_string(),
                                });
                            };
                            hex.push(h);
                        }
                        let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                            CardParseError::InvalidValue {
                                key: key.to_string(),
                                detail: format!("invalid \\u{hex} escape"),
                            }
                        })?;
                        let decoded =
                            char::from_u32(code).ok_or_else(|| CardParseError::InvalidValue {
                                key: key.to_string(),
                                detail: format!("invalid Unicode scalar U+{code:04X}"),
                            })?;
                        out.push(decoded);
                    }
                    other => {
                        return Err(CardParseError::InvalidValue {
                            key: key.to_string(),
                            detail: format!("unknown escape `\\{other}`"),
                        });
                    }
                }
            }
            c => out.push(c),
        }
    }
    Err(CardParseError::InvalidValue {
        key: key.to_string(),
        detail: "unterminated quoted string".to_string(),
    })
}
