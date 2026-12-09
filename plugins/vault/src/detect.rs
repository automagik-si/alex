//! Hot-path secret scanner & `.env` / connection bundle parser for `alex-vault`.
//!
//! Upgraded from Sigil's `sigil-detect` (Aho-Corasick `RegexSet` presence fast-path +
//! vendor tokens + value shapes + Shannon entropy) with:
//! - DSN password extraction (`postgres://`, `nats://`, `redis://`, `mysql://`, `mongodb://`, `amqp://`)
//!   with **automatic destination host inference** from the URL itself.
//! - NATS NKey seeds (`SU...`) and Bitwarden `bws` access tokens (`0.<uuid>.<tok>`).
//! - Smart `.env` bundle parser pairing `*_URL` / `*_HOST` lines with `*_KEY` / `*_TOKEN` secrets.

use regex::{Regex, RegexSet};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// A detected secret span inside scanned text. Never copies secret bytes by default.
#[derive(Debug, Clone, Serialize)]
pub struct Detection {
    pub kind: String,
    pub start: usize,
    pub end: usize,
    pub confidence: Confidence,
    /// Inferred destination host (e.g. `api.github.com`, `db.internal`), if known.
    /// `None` means un-inferrable -> requires explicit host binding before resolve.
    pub inferred_dest: Option<String>,
}

impl Detection {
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
    Pat { kind: "openrouter_key",     re: r"sk-or-v1-[A-Za-z0-9_-]{16,}",                          conf: Confidence::High,   dest: Some("openrouter.ai"),          rank: 9 },
    Pat { kind: "anthropic_key",      re: r"sk-ant-[A-Za-z0-9_-]{16,}",                            conf: Confidence::High,   dest: Some("api.anthropic.com"),      rank: 9 },
    Pat { kind: "openai_key",         re: r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}",                      conf: Confidence::Medium, dest: None,                           rank: 3 },
    Pat { kind: "stripe_live_secret", re: r"sk_live_[A-Za-z0-9]{10,}",                             conf: Confidence::High,   dest: Some("api.stripe.com"),         rank: 8 },
    Pat { kind: "stripe_test_secret", re: r"sk_test_[A-Za-z0-9]{10,}",                             conf: Confidence::High,   dest: Some("api.stripe.com"),         rank: 8 },
    Pat { kind: "stripe_restricted",  re: r"rk_live_[A-Za-z0-9]{10,}",                             conf: Confidence::High,   dest: Some("api.stripe.com"),         rank: 8 },
    Pat { kind: "github_pat",         re: r"ghp_[A-Za-z0-9]{20,}",                                 conf: Confidence::High,   dest: Some("api.github.com"),         rank: 8 },
    Pat { kind: "github_pat_fg",      re: r"github_pat_[A-Za-z0-9_]{20,}",                         conf: Confidence::High,   dest: Some("api.github.com"),         rank: 8 },
    Pat { kind: "github_oauth",       re: r"gh[ousr]_[A-Za-z0-9]{20,}",                            conf: Confidence::High,   dest: Some("api.github.com"),         rank: 8 },
    Pat { kind: "slack_token",        re: r"xox[baprs]-[A-Za-z0-9-]{10,}",                         conf: Confidence::High,   dest: Some("slack.com"),              rank: 8 },
    Pat { kind: "google_api_key",     re: r"AIza[A-Za-z0-9_-]{30,}",                               conf: Confidence::High,   dest: Some("googleapis.com"),         rank: 8 },
    Pat { kind: "aws_access_key_id",  re: r"AKIA[A-Z0-9]{16}",                                     conf: Confidence::High,   dest: Some("amazonaws.com"),          rank: 8 },
    Pat { kind: "sendgrid_key",       re: r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",           conf: Confidence::High,   dest: Some("api.sendgrid.com"),       rank: 8 },
    Pat { kind: "huggingface_token",  re: r"hf_[A-Za-z0-9]{20,}",                                  conf: Confidence::High,   dest: Some("huggingface.co"),         rank: 8 },
    Pat { kind: "replicate_token",    re: r"r8_[A-Za-z0-9]{20,}",                                  conf: Confidence::High,   dest: Some("api.replicate.com"),      rank: 7 },
    Pat { kind: "npm_token",          re: r"npm_[A-Za-z0-9]{20,}",                                 conf: Confidence::High,   dest: Some("registry.npmjs.org"),     rank: 7 },
    Pat { kind: "pypi_token",         re: r"pypi-[A-Za-z0-9_-]{20,}",                              conf: Confidence::High,   dest: Some("upload.pypi.org"),        rank: 7 },
    Pat { kind: "digitalocean_pat",   re: r"do[op]_v1_[A-Za-z0-9]{20,}",                           conf: Confidence::High,   dest: Some("api.digitalocean.com"),   rank: 7 },
    Pat { kind: "groq_key",           re: r"gsk_[A-Za-z0-9]{20,}",                                 conf: Confidence::High,   dest: Some("api.groq.com"),           rank: 7 },
    Pat { kind: "xai_key",            re: r"xai-[A-Za-z0-9]{20,}",                                 conf: Confidence::High,   dest: Some("api.x.ai"),               rank: 7 },
    Pat { kind: "perplexity_key",     re: r"pplx-[A-Za-z0-9]{20,}",                                conf: Confidence::High,   dest: Some("api.perplexity.ai"),      rank: 7 },
    Pat { kind: "tavily_key",         re: r"tvly-[A-Za-z0-9]{16,}",                                conf: Confidence::High,   dest: Some("api.tavily.com"),         rank: 7 },
    Pat { kind: "nats_nkey_seed",     re: r"\bS[UOA][A-Z2-7]{54}\b",                               conf: Confidence::High,   dest: None,                           rank: 9 },
    Pat { kind: "bws_access_token",   re: r"\b0\.[0-9a-fA-F-]{36}\.[A-Za-z0-9_-]{20,}(?::[A-Za-z0-9+/=_-]+)?", conf: Confidence::High, dest: Some("api.bitwarden.com"), rank: 9 },
    Pat { kind: "jwt",                re: r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", conf: Confidence::Medium, dest: None, rank: 6 },
    Pat { kind: "pem_private_key",    re: r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----", conf: Confidence::High, dest: None, rank: 9 },
];

static PRESET: LazyLock<RegexSet> =
    LazyLock::new(|| RegexSet::new(PATS.iter().map(|p| p.re)).expect("valid regex set"));
static COMPILED: LazyLock<Vec<Regex>> =
    LazyLock::new(|| PATS.iter().map(|p| Regex::new(p.re).expect("valid regex")).collect());

/// Infrastructure DSNs with embedded credentials: captures password (grp 2) AND infers host (grp 3).
/// Greedy password class handles passwords containing `@` by anchoring on the final `@host`.
static DSN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(postgres(?:ql)?|mysql|redis|rediss|nats|tls|mongodb(?:\+srv)?|amqps?)://[^:@\s/]+:([^\s/]+)@([A-Za-z0-9._-]+)")
        .expect("valid dsn regex")
});

static ENV_ASSIGN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b([A-Z0-9_]{0,40}(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE_?KEY|DSN)[A-Z0-9_]{0,40})\s*[=:]\s*['"]?([^\s'"]{6,})"#)
        .expect("valid env regex")
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)authorization:\s*bearer\s+([A-Za-z0-9._~+/=-]{12,})").expect("valid bearer regex")
});

static CAND_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/_-]{24,}").expect("valid cand regex"));
static URL_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[a-z][a-z0-9+.-]*://(?:[^\s/]+@)?([A-Za-z0-9._-]+)").expect("valid url host"));

struct Raw {
    start: usize,
    end: usize,
    kind: String,
    conf: Confidence,
    dest: Option<String>,
    rank: u8,
}

/// Scan `text` for secrets. Returns non-overlapping detections left to right.
pub fn scan(text: &str) -> Vec<Detection> {
    let mut raw: Vec<Raw> = Vec::new();

    if PRESET.is_match(text) {
        for i in PRESET.matches(text).into_iter() {
            let p = &PATS[i];
            for m in COMPILED[i].find_iter(text) {
                raw.push(Raw {
                    start: m.start(),
                    end: m.end(),
                    kind: p.kind.to_string(),
                    conf: p.conf,
                    dest: p.dest.map(str::to_string),
                    rank: p.rank,
                });
            }
        }
    }

    // Infrastructure DSN credentials (auto-infers destination host from DSN!)
    for caps in DSN_RE.captures_iter(text) {
        if let (Some(scheme), Some(pass), Some(host)) = (caps.get(1), caps.get(2), caps.get(3)) {
            let s = scheme.as_str().to_lowercase();
            let kind = format!("{s}_dsn_password");
            raw.push(Raw {
                start: pass.start(),
                end: pass.end(),
                kind,
                conf: Confidence::High,
                dest: Some(host.as_str().to_lowercase()),
                rank: 9,
            });
        }
    }

    // Value-capturing env assignments & Bearer headers
    for caps in ENV_ASSIGN_RE.captures_iter(text) {
        if let (Some(k), Some(g)) = (caps.get(1), caps.get(2)) {
            let key_lower = k.as_str().to_ascii_lowercase();
            let val = g.as_str();
            let val_lower = val.to_ascii_lowercase();
            // Skip HTTP Authorization header scheme words (handled by BEARER_RE), vault refs, and DSNs
            if key_lower == "authorization"
                || matches!(val_lower.as_str(), "bearer" | "basic" | "digest" | "token")
                || val.starts_with("vault:")
                || val.contains("://")
            {
                continue;
            }
            raw.push(Raw {
                start: g.start(),
                end: g.end(),
                kind: "env_assignment".into(),
                conf: Confidence::Medium,
                dest: None,
                rank: 4,
            });
        }
    }
    for caps in BEARER_RE.captures_iter(text) {
        if let Some(g) = caps.get(1) {
            if g.as_str().starts_with("vault:") {
                continue;
            }
            raw.push(Raw {
                start: g.start(),
                end: g.end(),
                kind: "bearer_token".into(),
                conf: Confidence::Medium,
                dest: None,
                rank: 5,
            });
        }
    }

    // Conservative Shannon-entropy fallback for prefixless high-entropy secrets
    for m in CAND_RE.find_iter(text) {
        let tok = m.as_str();
        if tok.starts_with("vault:") || looks_like_path_or_hash(text, m.start(), tok) {
            continue;
        }
        if shannon_entropy(tok) >= 4.2 && has_three_char_classes(tok) {
            raw.push(Raw {
                start: m.start(),
                end: m.end(),
                kind: "high_entropy_secret".into(),
                conf: Confidence::Low,
                dest: None,
                rank: 1,
            });
        }
    }

    // Resolve overlaps: earliest start, then higher rank, then longer span.
    raw.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.rank.cmp(&a.rank))
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
    });

    let mut out: Vec<Detection> = Vec::new();
    for r in raw {
        if let Some(last) = out.last()
            && r.start < last.end
        {
            continue;
        }
        out.push(Detection {
            kind: r.kind,
            start: r.start,
            end: r.end,
            confidence: r.conf,
            inferred_dest: r.dest,
        });
    }
    out
}

/// Redact every detected secret in `text` without needing vault unlock.
pub fn scrub(text: &str) -> (String, usize) {
    let hits = scan(text);
    if hits.is_empty() {
        return (text.to_string(), 0);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for d in &hits {
        out.push_str(&text[cursor..d.start]);
        out.push_str(&format!("[REDACTED:{}]", d.kind));
        cursor = d.end;
    }
    out.push_str(&text[cursor..]);
    (out, hits.len())
}

/// Extract hostname from a URL (`https://api.example.com/v1` -> `api.example.com`).
pub fn extract_url_host(url: &str) -> Option<String> {
    URL_HOST_RE
        .captures(url.trim())
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_lowercase())
}

/// A parsed secret entry ready for one-paste `.env` import into the PQ vault.
#[derive(Debug, Clone)]
pub struct ParsedEnvSecret {
    pub env_key: String,
    pub value: String,
    pub kind: String,
    pub inferred_dest: Option<String>,
}

/// Result of parsing a pasted `.env` / connection bundle.
#[derive(Debug, Clone)]
pub struct EnvBundleParse {
    /// Non-secret config endpoints (URLs, hostnames, ports, instance names) safe to display.
    pub config: BTreeMap<String, String>,
    /// Secret entries to seal in the PQ vault (paired with inferred destination hosts).
    pub secrets: Vec<ParsedEnvSecret>,
}

/// Parse a pasted `.env` or `KEY=VALUE` block into non-secret endpoints vs secrets,
/// automatically binding each secret to its paired service host (e.g. `OMNI_API_KEY` -> host of `OMNI_URL`).
pub fn parse_env_bundle(text: &str) -> EnvBundleParse {
    let mut raw_pairs: Vec<(String, String)> = Vec::new();
    let mut prefix_hosts: BTreeMap<String, String> = BTreeMap::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((k, v)) = cleaned.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        if key.is_empty() {
            continue;
        }
        let val = unquote(v.trim());
        if val.is_empty() {
            continue;
        }
        if let Some(host) = extract_url_host(&val) {
            let service_prefix = service_prefix_of(&key);
            if !service_prefix.is_empty() {
                prefix_hosts.entry(service_prefix).or_insert(host);
            }
        } else if key.to_ascii_uppercase().ends_with("_HOST") {
            let service_prefix = service_prefix_of(&key);
            if !service_prefix.is_empty() {
                prefix_hosts.entry(service_prefix).or_insert_with(|| val.to_lowercase());
            }
        }
        raw_pairs.push((key, val));
    }

    let mut config = BTreeMap::new();
    let mut secrets = Vec::new();

    for (key, val) in raw_pairs {
        let upper = key.to_ascii_uppercase();
        let has_dsn_cred = DSN_RE.is_match(&val);
        let hits = scan(&val);
        let key_looks_secret = upper.contains("SECRET")
            || upper.contains("TOKEN")
            || upper.contains("API_KEY")
            || upper.contains("APIKEY")
            || upper.contains("PASSWORD")
            || upper.contains("PASSWD")
            || upper.contains("CREDENTIAL")
            || upper.contains("PRIVATE_KEY")
            || upper.ends_with("_KEY")
            || upper.ends_with("_AUTH");

        if has_dsn_cred || key_looks_secret || !hits.is_empty() {
            let kind = if has_dsn_cred {
                "dsn".to_string()
            } else if let Some(first) = hits.first() {
                first.kind.clone()
            } else {
                "env_secret".to_string()
            };
            let inferred_dest = extract_url_host(&val)
                .or_else(|| hits.first().and_then(|h| h.inferred_dest.clone()))
                .or_else(|| prefix_hosts.get(&service_prefix_of(&key)).cloned());
            secrets.push(ParsedEnvSecret {
                env_key: key,
                value: val,
                kind,
                inferred_dest,
            });
        } else {
            config.insert(key, val);
        }
    }

    EnvBundleParse { config, secrets }
}

fn service_prefix_of(env_key: &str) -> String {
    env_key
        .split('_')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn unquote(s: &str) -> String {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Mask a secret into a safe display preview (`•••4f9a`), never leaking prefixes or body.
pub fn masked_preview(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 6 {
        return "••••".into();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("•••{tail}")
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn has_three_char_classes(s: &str) -> bool {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut sym = false;
    for b in s.bytes() {
        match b {
            b'a'..=b'z' => lower = true,
            b'A'..=b'Z' => upper = true,
            b'0'..=b'9' => digit = true,
            _ => sym = true,
        }
    }
    usize::from(lower) + usize::from(upper) + usize::from(digit) + usize::from(sym) >= 3
}

fn looks_like_path_or_hash(text: &str, start: usize, tok: &str) -> bool {
    if tok.contains('/') && (start > 0 && text.as_bytes()[start - 1] == b'/' || tok.matches('/').count() >= 2) {
        return true;
    }
    // Pure lowercase hex (like git commit SHAs / sha256 digests)
    tok.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_dsn_and_infers_destination_host() {
        let txt = "DATABASE_URL=postgres://readonly:S3cr3tP@ss99@db.example.internal:5432/prod";
        let hits = scan(txt);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, "postgres_dsn_password");
        assert_eq!(hits[0].inferred_dest.as_deref(), Some("db.example.internal"));
    }

    #[test]
    fn env_bundle_pairs_service_url_host_with_secret() {
        let bundle = parse_env_bundle(
            "OMNI_URL=https://omni.example.internal\nOMNI_API_KEY=omni_live_9876543210abcdef\nNATS_URL=nats://reader:nPass12345@nats.example.internal:4222\n",
        );
        assert_eq!(bundle.config.get("OMNI_URL").map(String::as_str), Some("https://omni.example.internal"));
        assert_eq!(bundle.secrets.len(), 2);
        assert_eq!(bundle.secrets[0].env_key, "OMNI_API_KEY");
        assert_eq!(bundle.secrets[0].inferred_dest.as_deref(), Some("omni.example.internal"));
        assert_eq!(bundle.secrets[1].env_key, "NATS_URL");
        assert_eq!(bundle.secrets[1].inferred_dest.as_deref(), Some("nats.example.internal"));
    }
}
