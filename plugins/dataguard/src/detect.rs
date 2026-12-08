//! Fast Apache-2.0 secret scanner for the prompt / tool-call hot path.
//!
//! Adapted under Apache-2.0 from `sigil-detect`:
//! 1. Literal-prefix-optimized `RegexSet` single-pass presence check (O(n), zero alloc on clean text).
//! 2. Per-kind span recovery only when the presence check fires.
//! 3. Value-capturing regexes (`KEY=...`, `Authorization: Bearer ...`).
//! 4. Conservative Shannon-entropy pass (`>= 3.5` bits/char, skipping pure hex/UUIDs).

use std::sync::OnceLock;

use regex::{Regex, RegexSet};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// A detected secret span (byte offsets into the scanned `&str`).
#[derive(Debug, Clone, Serialize)]
pub struct SecretDetection {
    pub kind: &'static str,
    pub start: usize,
    pub end: usize,
    pub confidence: Confidence,
    pub inferred_dest: Option<&'static str>,
}

impl SecretDetection {
    #[allow(dead_code)]
    pub fn value<'a>(&self, text: &'a str) -> &'a str {
        &text[self.start..self.end]
    }
}

struct Pat {
    kind: &'static str,
    re: &'static str,
    conf: Confidence,
    dest: Option<&'static str>,
    rank: u8,
}

static PATS: &[Pat] = &[
    Pat { kind: "openrouter_key",     re: r"sk-or-v1-[A-Za-z0-9_-]{16,}",                       conf: Confidence::High,   dest: Some("openrouter.ai"),        rank: 9 },
    Pat { kind: "anthropic_key",      re: r"sk-ant-[A-Za-z0-9_-]{16,}",                         conf: Confidence::High,   dest: Some("api.anthropic.com"),    rank: 9 },
    Pat { kind: "openai_key",         re: r"sk-[A-Za-z0-9]{20,}",                               conf: Confidence::Medium, dest: None,                         rank: 3 },
    Pat { kind: "stripe_live_secret", re: r"sk_live_[A-Za-z0-9]{10,}",                          conf: Confidence::High,   dest: Some("api.stripe.com"),       rank: 8 },
    Pat { kind: "stripe_test_secret", re: r"sk_test_[A-Za-z0-9]{10,}",                          conf: Confidence::High,   dest: Some("api.stripe.com"),       rank: 8 },
    Pat { kind: "stripe_restricted",  re: r"rk_live_[A-Za-z0-9]{10,}",                          conf: Confidence::High,   dest: Some("api.stripe.com"),       rank: 8 },
    Pat { kind: "github_pat",         re: r"ghp_[A-Za-z0-9]{20,}",                              conf: Confidence::High,   dest: Some("api.github.com"),       rank: 8 },
    Pat { kind: "github_pat_fg",      re: r"github_pat_[A-Za-z0-9_]{20,}",                      conf: Confidence::High,   dest: Some("api.github.com"),       rank: 8 },
    Pat { kind: "github_oauth",       re: r"gh[ousr]_[A-Za-z0-9]{20,}",                         conf: Confidence::High,   dest: Some("api.github.com"),       rank: 8 },
    Pat { kind: "slack_token",        re: r"xox[baprs]-[A-Za-z0-9-]{10,}",                      conf: Confidence::High,   dest: Some("slack.com"),            rank: 8 },
    Pat { kind: "google_api_key",     re: r"AIza[A-Za-z0-9_-]{30,}",                            conf: Confidence::High,   dest: Some("googleapis.com"),       rank: 8 },
    Pat { kind: "aws_access_key_id",  re: r"AKIA[A-Z0-9]{16}",                                  conf: Confidence::High,   dest: Some("amazonaws.com"),        rank: 8 },
    Pat { kind: "sendgrid_key",       re: r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",        conf: Confidence::High,   dest: Some("api.sendgrid.com"),     rank: 8 },
    Pat { kind: "huggingface_token",  re: r"hf_[A-Za-z0-9]{20,}",                               conf: Confidence::High,   dest: Some("huggingface.co"),       rank: 8 },
    Pat { kind: "replicate_token",    re: r"r8_[A-Za-z0-9]{20,}",                               conf: Confidence::High,   dest: Some("api.replicate.com"),    rank: 7 },
    Pat { kind: "npm_token",          re: r"npm_[A-Za-z0-9]{20,}",                              conf: Confidence::High,   dest: Some("registry.npmjs.org"),   rank: 7 },
    Pat { kind: "pypi_token",         re: r"pypi-[A-Za-z0-9_-]{20,}",                           conf: Confidence::High,   dest: Some("upload.pypi.org"),      rank: 7 },
    Pat { kind: "digitalocean_pat",   re: r"do[op]_v1_[A-Za-z0-9]{20,}",                        conf: Confidence::High,   dest: Some("api.digitalocean.com"), rank: 7 },
    Pat { kind: "groq_key",           re: r"gsk_[A-Za-z0-9]{20,}",                              conf: Confidence::High,   dest: Some("api.groq.com"),         rank: 7 },
    Pat { kind: "xai_key",            re: r"xai-[A-Za-z0-9]{20,}",                              conf: Confidence::High,   dest: Some("api.x.ai"),             rank: 7 },
    Pat { kind: "perplexity_key",     re: r"pplx-[A-Za-z0-9]{20,}",                             conf: Confidence::High,   dest: Some("api.perplexity.ai"),    rank: 7 },
    Pat { kind: "tavily_key",         re: r"tvly-[A-Za-z0-9]{16,}",                             conf: Confidence::High,   dest: Some("api.tavily.com"),       rank: 7 },
    Pat { kind: "firecrawl_key",      re: r"fc-[A-Za-z0-9]{20,}",                               conf: Confidence::Medium, dest: Some("api.firecrawl.dev"),    rank: 6 },
    Pat { kind: "jwt",                re: r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", conf: Confidence::Medium, dest: None, rank: 6 },
    Pat { kind: "pem_private_key",    re: r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",       conf: Confidence::High,   dest: None, rank: 9 },
];

fn preset() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| RegexSet::new(PATS.iter().map(|p| p.re)).unwrap())
}

fn compiled() -> &'static [Regex] {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    RE.get_or_init(|| PATS.iter().map(|p| Regex::new(p.re).unwrap()).collect())
}

struct ValuePat {
    kind: &'static str,
    re: &'static str,
    grp: usize,
    conf: Confidence,
    rank: u8,
}

static VALUE_PATS: &[ValuePat] = &[
    ValuePat {
        kind: "env_assignment",
        re: r#"(?i)[A-Z0-9_]{0,40}(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)[A-Z0-9_]{0,40}\s*[=:]\s*['"]?([^\s'"]{6,})"#,
        grp: 1,
        conf: Confidence::Medium,
        rank: 4,
    },
    ValuePat {
        kind: "bearer_token",
        re: r"(?i)authorization:\s*bearer\s+([A-Za-z0-9._~+/=-]{12,})",
        grp: 1,
        conf: Confidence::Medium,
        rank: 5,
    },
];

fn value_compiled() -> &'static [Regex] {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    RE.get_or_init(|| VALUE_PATS.iter().map(|p| Regex::new(p.re).unwrap()).collect())
}

fn entropy_cand() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_-]{24,}").unwrap())
}

#[derive(Clone, Copy)]
struct Raw {
    start: usize,
    end: usize,
    kind: &'static str,
    conf: Confidence,
    dest: Option<&'static str>,
    rank: u8,
}

/// Scan `text` for secrets. Returns non-overlapping byte-offset detections, left to right.
pub fn scan(text: &str) -> Vec<SecretDetection> {
    let mut raw: Vec<Raw> = Vec::new();

    if preset().is_match(text) {
        let pats = compiled();
        for i in preset().matches(text).into_iter() {
            let p = &PATS[i];
            for m in pats[i].find_iter(text) {
                raw.push(Raw {
                    start: m.start(),
                    end: m.end(),
                    kind: p.kind,
                    conf: p.conf,
                    dest: p.dest,
                    rank: p.rank,
                });
            }
        }
    }

    for (i, vp) in VALUE_PATS.iter().enumerate() {
        for caps in value_compiled()[i].captures_iter(text) {
            if let Some(g) = caps.get(vp.grp) {
                raw.push(Raw {
                    start: g.start(),
                    end: g.end(),
                    kind: vp.kind,
                    conf: vp.conf,
                    dest: None,
                    rank: vp.rank,
                });
            }
        }
    }

    entropy_scan(text, &mut raw);
    resolve_overlaps(raw)
}

fn entropy_scan(text: &str, raw: &mut Vec<Raw>) {
    for m in entropy_cand().find_iter(text) {
        let t = m.as_str();
        // Skip already-tagged placeholders (`PII_CPF_...`), pure hex hashes, UUIDs, or single-class prose.
        if t.starts_with("PII_") || is_pure_hex(t) || is_uuid(t) || !has_mixed_classes(t) {
            continue;
        }
        if shannon_bits_per_char(t) >= 3.5 {
            raw.push(Raw {
                start: m.start(),
                end: m.end(),
                kind: "generic_high_entropy",
                conf: Confidence::Low,
                dest: None,
                rank: 1,
            });
        }
    }
}

fn resolve_overlaps(mut raw: Vec<Raw>) -> Vec<SecretDetection> {
    raw.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(b.rank.cmp(&a.rank))
    });
    let mut out = Vec::new();
    let mut last_end = 0usize;
    let mut first = true;
    for r in raw {
        if first || r.start >= last_end {
            out.push(SecretDetection {
                kind: r.kind,
                start: r.start,
                end: r.end,
                confidence: r.conf,
                inferred_dest: r.dest,
            });
            last_end = r.end;
            first = false;
        }
    }
    out
}

fn shannon_bits_per_char(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    let mut h = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

fn is_pure_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    s.len() == 36
        && bytes.iter().enumerate().all(|(i, &b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn has_mixed_classes(s: &str) -> bool {
    let (mut lower, mut upper, mut digit) = (false, false, false);
    for b in s.bytes() {
        match b {
            b'a'..=b'z' => lower = true,
            b'A'..=b'Z' => upper = true,
            b'0'..=b'9' => digit = true,
            _ => {}
        }
    }
    (lower as u8 + upper as u8 + digit as u8) >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<&'static str> {
        scan(text).into_iter().map(|d| d.kind).collect()
    }

    #[test]
    fn detects_vendor_keys_jwt_and_env() {
        assert!(kinds("key sk-or-v1-abcdefghijklmnop0123456789 done").contains(&"openrouter_key"));
        assert!(kinds("sk-ant-api03-aaaaaaaaaaaaaaaaaaaa").contains(&"anthropic_key"));
        assert!(kinds("use sk_live_abcdEFGH12345678 now").contains(&"stripe_live_secret"));
        assert!(kinds("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123").contains(&"github_pat"));
        assert!(kinds("AKIAIOSFODNN7EXAMPLE here").contains(&"aws_access_key_id"));
        assert!(kinds("MY_API_KEY=swordfish_supersecret_value").contains(&"env_assignment"));
        assert!(kinds("Authorization: Bearer abcdef0123456789ABCDEF").contains(&"bearer_token"));
    }

    #[test]
    fn no_false_positive_on_benign_or_tags() {
        let benign = "commit 9f1c2e4a7b3d5e6f8a0b1c2d3e4f5061728394ab merged. \
            id 550e8400-e29b-41d4-a716-446655440000. [PII_CPF_A1B2C3D4E5F6]";
        assert!(scan(benign).is_empty(), "flagged: {:?}", kinds(benign));
    }

    #[test]
    fn specific_vendor_beats_generic_sk() {
        let k = kinds("sk-ant-api03-aaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(k, vec!["anthropic_key"]);
    }
}
