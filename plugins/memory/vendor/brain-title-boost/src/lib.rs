//! Standalone title TEXT helpers. No title bonus, path weights or callbacks.
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const MAX_TEXT_UNITS: usize = 65_536;
pub const MAX_FRAME_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    InvalidRequest,
    Limit,
}
impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Limit => "limit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Helpers {
    pub normalized: String,
    pub tokens: Vec<String>,
    pub stem: String,
}

fn projection() -> &'static [(u32, String)] {
    static TABLE: OnceLock<Vec<(u32, String)>> = OnceLock::new();
    TABLE.get_or_init(|| {
        serde_json::from_str(include_str!("../data/projection.json"))
            .expect("pinned compiled projection must be valid")
    })
}

fn normalize(text: &[u16]) -> String {
    let table = projection();
    let mut output = String::new();
    let mut separator = false;
    for decoded in char::decode_utf16(text.iter().copied()) {
        let cp = match decoded {
            Ok(c) => u32::from(c),
            Err(e) => u32::from(e.unpaired_surrogate()),
        };
        let fragment = table
            .binary_search_by_key(&cp, |entry| entry.0)
            .map(|i| table[i].1.as_str())
            .unwrap_or(" ");
        for byte in fragment.bytes() {
            if byte == b' ' {
                separator = true;
            } else {
                if separator && !output.is_empty() {
                    output.push(' ');
                }
                output.push(char::from(byte));
                separator = false;
            }
        }
    }
    output
}

pub fn normalize_for_title_match(text: &[u16]) -> Result<String, Refusal> {
    if text.len() > MAX_TEXT_UNITS {
        return Err(Refusal::Limit);
    }
    Ok(normalize(text))
}

fn tokens(normalized: &str) -> Vec<String> {
    // The full TS stopword set; most short entries are removed by length first.
    const STOP: &[&str] = &[
        "de", "da", "do", "das", "dos", "em", "na", "no", "nas", "nos", "para", "por", "com",
        "sem", "sob", "sobre", "e", "ou", "mas", "que", "como", "quando", "onde", "the", "and",
        "for", "with",
    ];
    normalized
        .split(' ')
        .filter(|t| t.len() >= 4 && !STOP.contains(t))
        .map(str::to_owned)
        .collect()
}

pub fn tokenize_query(text: &[u16]) -> Result<Vec<String>, Refusal> {
    Ok(tokens(&normalize_for_title_match(text)?))
}

pub fn filename_stem(text: &[u16]) -> Result<String, Refusal> {
    if text.len() > MAX_TEXT_UNITS {
        return Err(Refusal::Limit);
    }
    let base = &text[text.iter().rposition(|u| *u == 47).map_or(0, |i| i + 1)..];
    let end = base
        .iter()
        .rposition(|u| *u == 46)
        .filter(|i| *i > 0)
        .unwrap_or(base.len());
    Ok(normalize(&base[..end]))
}

pub fn helpers(text: &[u16]) -> Result<Helpers, Refusal> {
    let normalized = normalize_for_title_match(text)?;
    Ok(Helpers {
        tokens: tokens(&normalized),
        normalized,
        stem: filename_stem(text)?,
    })
}
