//! Deterministic HMAC-SHA256 tagging, readable token mode, and tolerant unscrubbing.
//!
//! Adapted under Apache-2.0 from `sigil-pii-core/src/tag.rs` using `aws_lc_rs::hmac::HMAC_SHA256`
//! (zero extra crypto crates, 100% static musl clean):
//! - `TokenStyle::Hmac`: `[PII_<CAT>_<12hex>]` keyed by per-session CSPRNG pepper
//! - `TokenStyle::Tokens`: `[<CAT>_1]`, `[<CAT>_2]` consistent within session
//! - `translate_back()`: case- and whitespace-tolerant restoration + orphan-tag reporting

use std::collections::HashMap;
use std::sync::OnceLock;

use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use regex::Regex;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::belt::Detection;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenStyle {
    /// Deterministic peppered HMAC tag: `[PII_CPF_A1B2C3D4E5F6]`.
    #[default]
    Hmac,
    /// Human-readable sequential token: `[CPF_1]`, `[PERSON_NAME_1]`.
    Tokens,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagRecord {
    pub tag: String,
    pub category: String,
    pub value: String,
    pub start: usize,
    pub end: usize,
}

/// Ephemeral in-RAM per-session vault mapping placeholders <-> raw values.
#[derive(Debug, Clone)]
pub struct SessionVault {
    pepper: [u8; 32],
    style: TokenStyle,
    /// Canonical tag -> (original value, category)
    tag_to_value: HashMap<String, (String, String)>,
    /// (category, normalized_value) -> emitted tag (for stable TokenStyle::Tokens reuse)
    norm_to_tag: HashMap<(String, String), String>,
    /// Per-category sequential counter for TokenStyle::Tokens
    counters: HashMap<String, usize>,
}

impl SessionVault {
    pub fn new_ephemeral(style: TokenStyle) -> Self {
        let mut pepper = [0u8; 32];
        let rng = SystemRandom::new();
        rng.fill(&mut pepper).expect("OS CSPRNG available");
        Self {
            pepper,
            style,
            tag_to_value: HashMap::new(),
            norm_to_tag: HashMap::new(),
            counters: HashMap::new(),
        }
    }

    #[allow(dead_code)]
    pub fn with_pepper(pepper: [u8; 32], style: TokenStyle) -> Self {
        Self {
            pepper,
            style,
            tag_to_value: HashMap::new(),
            norm_to_tag: HashMap::new(),
            counters: HashMap::new(),
        }
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.tag_to_value.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.tag_to_value.is_empty()
    }

    pub fn make_tag(&mut self, category: &str, value: &str) -> String {
        let cat_upper = category.to_ascii_uppercase();
        let norm = normalize(category, value);
        match self.style {
            TokenStyle::Hmac => {
                let key = hmac::Key::new(hmac::HMAC_SHA256, &self.pepper);
                let mut ctx = hmac::Context::with_key(&key);
                ctx.update(category.as_bytes());
                ctx.update(b":");
                ctx.update(norm.as_bytes());
                let sig = ctx.sign();
                let bytes = sig.as_ref();
                let mut hex12 = String::with_capacity(12);
                for b in &bytes[..6] {
                    hex12.push_str(&format!("{b:02X}"));
                }
                format!("[PII_{cat_upper}_{hex12}]")
            }
            TokenStyle::Tokens => {
                let lookup = (cat_upper.clone(), norm);
                if let Some(existing) = self.norm_to_tag.get(&lookup) {
                    return existing.clone();
                }
                let next = self.counters.entry(cat_upper.clone()).or_insert(0);
                *next += 1;
                let tag = format!("[{cat_upper}_{next}]");
                self.norm_to_tag.insert(lookup, tag.clone());
                tag
            }
        }
    }

    pub fn scrub_detections(&mut self, text: &str, detections: &[Detection]) -> (String, Vec<TagRecord>) {
        let mut dets: Vec<&Detection> = detections.iter().collect();
        dets.sort_by_key(|d| d.start);

        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut records = Vec::with_capacity(dets.len());
        let mut cursor = 0usize;

        for d in dets {
            if d.start < cursor || d.end > chars.len() || d.start >= d.end {
                continue;
            }
            out.extend(chars[cursor..d.start].iter());
            let value: String = chars[d.start..d.end].iter().collect();
            let tag = self.make_tag(&d.label, &value);
            out.push_str(&tag);
            self.tag_to_value
                .entry(canon(&tag))
                .or_insert_with(|| (value.clone(), d.label.clone()));
            records.push(TagRecord {
                tag,
                category: d.label.clone(),
                value,
                start: d.start,
                end: d.end,
            });
            cursor = d.end;
        }
        out.extend(chars[cursor..].iter());
        (out, records)
    }

    /// Restore original values from tags in `text`. Tolerant to LLM case-folding & stray spaces.
    /// Returns `(restored_text, orphan_tags)`.
    pub fn translate_back(&self, text: &str) -> (String, Vec<String>) {
        let re = token_regex();
        let mut out = String::with_capacity(text.len());
        let mut unmatched = Vec::new();
        let mut last = 0usize;
        for m in re.find_iter(text) {
            out.push_str(&text[last..m.start()]);
            let key = canon(m.as_str());
            if let Some((value, _)) = self.tag_to_value.get(&key) {
                out.push_str(value);
            } else {
                out.push_str(m.as_str());
                unmatched.push(key);
            }
            last = m.end();
        }
        out.push_str(&text[last..]);
        (out, unmatched)
    }
}

pub(crate) fn canon(tag: &str) -> String {
    tag.chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(|c| c.to_uppercase())
        .collect()
}

enum Norm {
    FreeText,
    Digits,
    Lower,
    AsIs,
}

fn norm_kind(category: &str) -> Norm {
    match category {
        "person_name" | "private_person" | "address" | "health_condition" => Norm::FreeText,
        "cpf" | "cnpj" | "cns" | "phone" | "cep" | "credit_card" | "card" | "id_number" => Norm::Digits,
        "email" => Norm::Lower,
        "pix" | "api_key" => Norm::AsIs,
        _ => Norm::FreeText,
    }
}

pub(crate) fn normalize(category: &str, value: &str) -> String {
    match norm_kind(category) {
        Norm::FreeText => {
            let nfc: String = value.nfc().collect();
            nfc.split_whitespace().collect::<Vec<_>>().join(" ")
        }
        Norm::Digits => value.chars().filter(|c| c.is_ascii_digit()).collect(),
        Norm::Lower => value.to_lowercase(),
        Norm::AsIs => value.to_string(),
    }
}

fn token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\[\s*(?:PII_[A-Z0-9_]+_[0-9A-F]{12}|[A-Z][A-Z0-9_]*_[0-9]+)\s*\]").unwrap()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::belt::detect_filtered;
    use crate::combine::combine;
    use std::collections::HashSet;

    #[test]
    fn hmac_tag_is_stable_across_formatting_and_roundtrips() {
        let mut vault = SessionVault::with_pepper([7u8; 32], TokenStyle::Hmac);
        let guard: HashSet<String> = ["cpf", "email"].into_iter().map(String::from).collect();

        let text1 = "Cliente CPF 529.982.247-25 e email Maria@Exemplo.com";
        let dets1 = combine(vec![], detect_filtered(text1, &guard, &[], false));
        let (scrub1, recs1) = vault.scrub_detections(text1, &dets1);
        assert_eq!(recs1.len(), 2);
        assert!(!scrub1.contains("529.982.247-25"));
        assert!(!scrub1.contains("Maria@Exemplo.com"));

        // Different formatting of same CPF yields the exact same HMAC tag!
        let text2 = "Repetindo 52998224725";
        let dets2 = combine(vec![], detect_filtered(text2, &guard, &[], false));
        let (scrub2, recs2) = vault.scrub_detections(text2, &dets2);
        assert_eq!(recs1[0].tag, recs2[0].tag);
        assert!(scrub2.contains(&recs1[0].tag));

        // Case/whitespace-mangled tag still restores cleanly
        let mangled = format!("Olá {}, seu email é {}", recs1[0].tag.to_lowercase(), recs1[1].tag);
        let (restored, orphans) = vault.translate_back(&mangled);
        assert!(orphans.is_empty());
        assert_eq!(restored, "Olá 529.982.247-25, seu email é Maria@Exemplo.com");
    }

    #[test]
    fn readable_tokens_mode_roundtrips_and_detects_orphans() {
        let mut vault = SessionVault::new_ephemeral(TokenStyle::Tokens);
        let guard: HashSet<String> = ["cpf"].into_iter().map(String::from).collect();
        let text = "CPF 529.982.247-25";
        let dets = combine(vec![], detect_filtered(text, &guard, &[], false));
        let (scrub, _) = vault.scrub_detections(text, &dets);
        assert_eq!(scrub, "CPF [CPF_1]");
        let (restored, orphans) = vault.translate_back("Confirmando [cpf_1] e [CPF_99]");
        assert_eq!(restored, "Confirmando 529.982.247-25 e [CPF_99]");
        assert_eq!(orphans, vec!["[CPF_99]".to_string()]);
    }
}
