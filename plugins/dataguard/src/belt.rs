//! Deterministic Apache-2.0 Brazilian structured PII belt & custom pattern matcher.
//!
//! Adapted under Apache-2.0 from `sigil-pii-core/src/belt.rs`:
//! - Check-digit validated `CPF` (mod-11), `CNPJ` (mod-11), `CNS` (mod-11), `credit_card` (Luhn 13-19)
//! - Validated BR `phone` (`to_e164`), `CEP`, `email`, `PIX` EVP UUID
//! - Custom exact words or `/regex/` patterns from `.alex/dataguard.toml`
//! - Opt-in `heuristic_names` backstop (off by default when a Tier-2 semantic model handles names)

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::util::{byte_to_char_map, char_slice};

pub const CAT_CPF: &str = "cpf";
pub const CAT_CNPJ: &str = "cnpj";
pub const CAT_CNS: &str = "cns";
pub const CAT_CEP: &str = "cep";
pub const CAT_PHONE: &str = "phone";
pub const CAT_EMAIL: &str = "email";
pub const CAT_PIX: &str = "pix";
pub const CAT_CARD: &str = "credit_card";
pub const CAT_PERSON: &str = "person_name";
pub const CAT_API_KEY: &str = "api_key";
pub const CAT_CUSTOM: &str = "custom";

/// One detected PII/secret span in **character** offsets over the source text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub label: String,
    pub start: usize,
    pub end: usize,
    pub text: String,
}

fn digits(s: &str) -> Vec<u8> {
    s.bytes().filter(|b| b.is_ascii_digit()).map(|b| b - b'0').collect()
}

fn all_equal(d: &[u8]) -> bool {
    d.windows(2).all(|w| w[0] == w[1])
}

/// CPF mod-11 (two check digits). Rejects repeated-digit sequences.
pub fn valid_cpf(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 11 || all_equal(&d) {
        return false;
    }
    let dv = |upto: usize| -> u8 {
        let mut sum = 0u32;
        for (i, &digit) in d[..upto].iter().enumerate() {
            sum += digit as u32 * (upto as u32 + 1 - i as u32);
        }
        let r = (sum * 10) % 11;
        if r == 10 { 0 } else { r as u8 }
    };
    dv(9) == d[9] && dv(10) == d[10]
}

/// CNPJ mod-11 with standard weight vectors.
pub fn valid_cnpj(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 14 || all_equal(&d) {
        return false;
    }
    let w1 = [5u32, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    let w2 = [6u32, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    let dv = |weights: &[u32], upto: usize| -> u8 {
        let mut sum = 0u32;
        for i in 0..upto {
            sum += d[i] as u32 * weights[i];
        }
        let r = sum % 11;
        if r < 2 { 0 } else { (11 - r) as u8 }
    };
    dv(&w1, 12) == d[12] && dv(&w2, 13) == d[13]
}

/// CNS (Cartão Nacional de Saúde) mod-11 weighted sum.
pub fn valid_cns(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 15 || !matches!(d[0], 1 | 2 | 7 | 8 | 9) {
        return false;
    }
    let sum: u32 = d.iter().enumerate().map(|(i, &x)| x as u32 * (15 - i as u32)).sum();
    sum.is_multiple_of(11)
}

/// Luhn (mod-10) check for 13–19 digit payment cards.
pub fn valid_luhn(s: &str) -> bool {
    let d = digits(s);
    if d.len() < 13 || d.len() > 19 || all_equal(&d) {
        return false;
    }
    let mut sum = 0u32;
    let mut dbl = false;
    for &x in d.iter().rev() {
        let mut v = x as u32;
        if dbl {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        dbl = !dbl;
    }
    sum.is_multiple_of(10)
}

/// Normalize a BR phone candidate to E.164 (`+55DDDNNNNNNNN[N]`), rejecting 0800/SAC toll-free numbers.
pub fn to_e164(s: &str) -> Option<String> {
    let mut d = digits(s);
    if d.len() == 12 || d.len() == 13 {
        if d[0] == 5 && d[1] == 5 {
            d.drain(0..2);
        } else {
            return None;
        }
    }
    if d.len() != 10 && d.len() != 11 {
        return None;
    }
    let ddd = d[0] * 10 + d[1];
    if !(11..=99).contains(&ddd) {
        return None;
    }
    // Reject toll-free 0800 / 0300 / 4004 style numbers
    if d[0] == 0 {
        return None;
    }
    if d.len() == 11 && d[2] != 9 {
        return None;
    }
    let body: String = d.iter().map(|x| (b'0' + x) as char).collect();
    Some(format!("+55{body}"))
}

fn re_cnpj() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b").unwrap())
}

fn re_cpf() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b").unwrap())
}

fn re_cns() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{3}[ ]?\d{4}[ ]?\d{4}[ ]?\d{4}\b").unwrap())
}

fn re_cep() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{5}-\d{3}\b").unwrap())
}

fn re_phone() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:\+?55[ -]?)?(?:\(?\d{2}\)?[ -]?)?9?\d{4}[ -]?\d{4}").unwrap())
}

fn re_email() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap())
}

fn re_card() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").unwrap())
}

fn re_pix_evp() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
            .unwrap()
    })
}

/// Normalize canonical category aliases (`card` -> `credit_card`, `private_person` -> `person_name`).
pub fn canonical_category(raw: &str) -> &str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "card" | "credit_card" | "credit_debit_card" => CAT_CARD,
        "person" | "person_name" | "private_person" | "patient_name" | "nome" => CAT_PERSON,
        "cpf" => CAT_CPF,
        "cnpj" => CAT_CNPJ,
        "cns" => CAT_CNS,
        "cep" => CAT_CEP,
        "phone" | "private_phone" | "telefone" => CAT_PHONE,
        "email" | "private_email" => CAT_EMAIL,
        "pix" => CAT_PIX,
        "api_key" | "secret" => CAT_API_KEY,
        _ => raw.trim(),
    }
}

fn push(
    out: &mut Vec<Detection>,
    text: &str,
    map: &[usize],
    label: &str,
    bstart: usize,
    bend: usize,
) {
    let (s, e) = (map[bstart], map[bend]);
    out.push(Detection {
        label: label.to_string(),
        start: s,
        end: e,
        text: char_slice(text, s, e),
    });
}

/// Run deterministic Tier-1 detection restricted strictly to `guard` categories + `custom` patterns.
pub fn detect_filtered(
    text: &str,
    guard: &HashSet<String>,
    custom_patterns: &[String],
    heuristic_names: bool,
) -> Vec<Detection> {
    let map = byte_to_char_map(text);
    let mut out = Vec::new();
    let allow = |cat: &str| guard.is_empty() || guard.contains(cat);

    if allow(CAT_CNPJ) {
        for m in re_cnpj().find_iter(text) {
            if valid_cnpj(m.as_str()) {
                push(&mut out, text, &map, CAT_CNPJ, m.start(), m.end());
            }
        }
    }
    if allow(CAT_CPF) {
        for m in re_cpf().find_iter(text) {
            if valid_cpf(m.as_str()) {
                push(&mut out, text, &map, CAT_CPF, m.start(), m.end());
            }
        }
    }
    if allow(CAT_CNS) {
        for m in re_cns().find_iter(text) {
            if valid_cns(m.as_str()) {
                push(&mut out, text, &map, CAT_CNS, m.start(), m.end());
            }
        }
    }
    if allow(CAT_CEP) {
        for m in re_cep().find_iter(text) {
            push(&mut out, text, &map, CAT_CEP, m.start(), m.end());
        }
    }
    if allow(CAT_EMAIL) {
        for m in re_email().find_iter(text) {
            push(&mut out, text, &map, CAT_EMAIL, m.start(), m.end());
        }
    }
    if allow(CAT_PIX) {
        for m in re_pix_evp().find_iter(text) {
            push(&mut out, text, &map, CAT_PIX, m.start(), m.end());
        }
    }
    if allow(CAT_CARD) {
        for m in re_card().find_iter(text) {
            if valid_luhn(m.as_str()) {
                push(&mut out, text, &map, CAT_CARD, m.start(), m.end());
            }
        }
    }
    if allow(CAT_PHONE) {
        for m in re_phone().find_iter(text) {
            if to_e164(m.as_str()).is_some() {
                push(&mut out, text, &map, CAT_PHONE, m.start(), m.end());
            }
        }
    }
    if allow(CAT_API_KEY) {
        for sec in crate::detect::scan(text) {
            push(&mut out, text, &map, CAT_API_KEY, sec.start, sec.end);
        }
    }

    // Custom user words or `/regex/` patterns from `.alex/dataguard.toml`
    for entry in custom_patterns {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() >= 2 && trimmed.starts_with('/') && trimmed.ends_with('/') {
            if let Ok(re) = Regex::new(&trimmed[1..trimmed.len() - 1]) {
                for m in re.find_iter(text) {
                    if m.start() < m.end() {
                        push(&mut out, text, &map, CAT_CUSTOM, m.start(), m.end());
                    }
                }
            }
        } else {
            let mut from = 0usize;
            while let Some(pos) = text[from..].find(trimmed) {
                let bs = from + pos;
                let be = bs + trimmed.len();
                push(&mut out, text, &map, CAT_CUSTOM, bs, be);
                from = be;
            }
        }
    }

    if heuristic_names && allow(CAT_PERSON) {
        out.extend(detect_names(text));
    }

    out
}

const CONNECTORS: &[&str] = &["de", "da", "do", "das", "dos", "e", "di", "del", "van", "von", "la"];
const STOPWORDS: &[&str] = &[
    "O", "A", "Os", "As", "Um", "Uma", "Meu", "Minha", "Seu", "Sua", "Ola", "Olá", "Oi",
    "Contato", "Sao", "São", "Rua", "Av", "Avenida", "Cep", "Cpf", "Cnpj", "Tel", "Email",
    "Hospital", "Clinica", "Clínica", "Plano", "Decreto", "Lei", "Artigo", "No", "My", "The",
];

fn is_titlecase(w: &str) -> bool {
    let mut chars = w.chars();
    match chars.next() {
        Some(c) if c.is_uppercase() => chars.clone().count() >= 1 && chars.all(|c| c.is_lowercase()),
        _ => false,
    }
}

fn detect_names(text: &str) -> Vec<Detection> {
    let mut tokens: Vec<(usize, usize, String)> = Vec::new();
    let mut start: Option<usize> = None;
    let mut buf = String::new();
    for (ci, ch) in text.chars().enumerate() {
        let is_word = ch.is_alphabetic() || ch == '\'' || ch == '\u{2019}';
        if is_word {
            if start.is_none() {
                start = Some(ci);
            }
            buf.push(ch);
        } else if let Some(s) = start.take() {
            tokens.push((s, ci, std::mem::take(&mut buf)));
        }
    }
    if let Some(s) = start.take() {
        tokens.push((s, text.chars().count(), std::mem::take(&mut buf)));
    }

    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if !is_titlecase(&tokens[i].2) || STOPWORDS.contains(&tokens[i].2.as_str()) {
            i += 1;
            continue;
        }
        let run_start = tokens[i].0;
        let mut last_title_end = tokens[i].1;
        let mut title_count = 1;
        let mut j = i + 1;
        while j < tokens.len() {
            let w = &tokens[j].2;
            if is_titlecase(w) && !STOPWORDS.contains(&w.as_str()) {
                last_title_end = tokens[j].1;
                title_count += 1;
                j += 1;
            } else if CONNECTORS.contains(&w.to_lowercase().as_str()) {
                j += 1;
            } else {
                break;
            }
        }
        if title_count >= 2 {
            out.push(Detection {
                label: CAT_PERSON.to_string(),
                start: run_start,
                end: last_title_end,
                text: char_slice(text, run_start, last_title_end),
            });
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_digit_validators_reject_invalid_numbers() {
        assert!(valid_cpf("529.982.247-25"));
        assert!(!valid_cpf("111.111.111-11"));
        assert!(!valid_cpf("529.982.247-00"));

        assert!(valid_cnpj("11.222.333/0001-81"));
        assert!(!valid_cnpj("11.222.333/0001-99"));

        assert!(valid_luhn("4532 0151 1283 0366"));
        assert!(!valid_luhn("4532 0151 1283 0367"));

        assert_eq!(to_e164("(11) 98765-4321").as_deref(), Some("+5511987654321"));
        assert_eq!(to_e164("0800 722 4004"), None);
    }

    #[test]
    fn detect_filtered_honors_guard_list_and_custom_rules() {
        let mut guard = HashSet::new();
        guard.insert("cpf".into());
        let text = "CPF 529.982.247-25 email joao@example.com Project Phoenix";
        let dets = detect_filtered(text, &guard, &["Project Phoenix".into()], false);
        let labels: Vec<&str> = dets.iter().map(|d| d.label.as_str()).collect();
        assert!(labels.contains(&"cpf"));
        assert!(labels.contains(&"custom"));
        assert!(!labels.contains(&"email"), "email not in guard list");
    }
}
