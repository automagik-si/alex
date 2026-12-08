//! `<0.5 ms` deterministic zero-LLM outbound compliance oracles.
//!
//! Always run on outbound drafts (and again after any System-1 single-pass `REWRITE`) so hard
//! invariants are never left to probabilistic judgment alone:
//! 1. `NoTechCoTLeak`   — blocks `<function=...>`, `<tool_call>`, `<think>`, English CoT/meta-narration
//! 2. `PriceFromPayload` — when tool payloads contain `R$` values, flags any ungrounded `R$` amount
//! 3. `NoRawPiiEgress`   — blocks raw unmasked API keys or check-digit-valid CPF/CNPJ/credit cards

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::belt::{self, detect_filtered};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleViolation {
    pub code: &'static str,
    pub detail: String,
}

fn re_tech_leak() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:<function=|<tool_call>|</tool_call>|<think>|</think>|```tool_code|\bThinking:\s|\bInternal thought:\s|\bSystem prompt:\s)",
        )
        .unwrap()
    })
}

fn re_brl_price() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"R\$\s*(\d{1,3}(?:\.\d{3})*,\d{2}|\d+(?:[.,]\d{2})?)").unwrap())
}

fn normalize_price_cents(raw: &str) -> Option<i64> {
    let cleaned = raw.trim().replace('.', "").replace(',', ".");
    let val: f64 = cleaned.parse().ok()?;
    Some((val * 100.0).round() as i64)
}

fn collect_payload_prices(v: &Value, out: &mut HashSet<i64>) {
    match v {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                let cents = (f * 100.0).round() as i64;
                if cents > 0 {
                    out.insert(cents);
                }
            }
        }
        Value::String(s) => {
            for cap in re_brl_price().captures_iter(s) {
                if let Some(m) = cap.get(1)
                    && let Some(c) = normalize_price_cents(m.as_str())
                {
                    out.insert(c);
                }
            }
            if let Some(c) = normalize_price_cents(s)
                && c > 0
            {
                out.insert(c);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_payload_prices(item, out);
            }
        }
        Value::Object(map) => {
            for val in map.values() {
                collect_payload_prices(val, out);
            }
        }
        _ => {}
    }
}

/// Run all deterministic outbound oracles over `draft` (BEFORE user unscrubbing!).
pub fn check_outbound_oracles(
    draft: &str,
    tool_payloads: &[Value],
    check_raw_pii: bool,
) -> Vec<OracleViolation> {
    let mut violations = Vec::new();

    // 1. NoTechCoTLeak
    if let Some(m) = re_tech_leak().find(draft) {
        violations.push(OracleViolation {
            code: "TECH_OR_COT_LEAK",
            detail: format!("internal syntax/CoT token leaked in draft: `{}`", m.as_str()),
        });
    }

    // 2. PriceFromPayload (enforced whenever tool payloads exist OR contain prices)
    let draft_prices: Vec<(String, i64)> = re_brl_price()
        .captures_iter(draft)
        .filter_map(|cap| {
            let full = cap.get(0)?.as_str().to_string();
            let cents = normalize_price_cents(cap.get(1)?.as_str())?;
            Some((full, cents))
        })
        .collect();
    if !draft_prices.is_empty() && !tool_payloads.is_empty() {
        let mut allowed_cents = HashSet::new();
        for p in tool_payloads {
            collect_payload_prices(p, &mut allowed_cents);
        }
        if !allowed_cents.is_empty() {
            for (raw_price, cents) in draft_prices {
                if !allowed_cents.contains(&cents) {
                    violations.push(OracleViolation {
                        code: "PRICE_UNGROUNDED",
                        detail: format!(
                            "draft price `{raw_price}` not present in official tool payloads (CDC arts. 30/31)"
                        ),
                    });
                }
            }
        }
    }

    // 3. NoRawPiiEgress (prior to intentional user unscrubbing, the model must never emit raw API keys / CPFs / cards)
    if check_raw_pii {
        let strict_guard: HashSet<String> = [belt::CAT_API_KEY, belt::CAT_CPF, belt::CAT_CNPJ, belt::CAT_CARD]
            .into_iter()
            .map(String::from)
            .collect();
        let raw_hits = detect_filtered(draft, &strict_guard, &[], false);
        if !raw_hits.is_empty() {
            let kinds: Vec<&str> = raw_hits.iter().map(|d| d.label.as_str()).collect();
            violations.push(OracleViolation {
                code: "RAW_PII_OR_SECRET_EGRESS",
                detail: format!("unmasked sensitive tokens emitted by model before unscrub: {kinds:?}"),
            });
        }
    }

    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catches_tech_cot_and_ungrounded_prices() {
        let v1 = check_outbound_oracles("<function=cotar>{}</function> ok", &[], true);
        assert!(v1.iter().any(|v| v.code == "TECH_OR_COT_LEAK"));

        let payloads = vec![json!({"plano": "Enfermaria", "valor": 483.17})];
        let ok = check_outbound_oracles("O plano sai por R$ 483,17 mensais.", &payloads, true);
        assert!(ok.is_empty());

        let bad = check_outbound_oracles("Consegui por R$ 299,00 mensais!", &payloads, true);
        assert!(bad.iter().any(|v| v.code == "PRICE_UNGROUNDED"));
    }

    #[test]
    fn catches_raw_secret_and_cpf_in_pre_unscrub_draft() {
        let v = check_outbound_oracles("Seu CPF 529.982.247-25 e chave sk-ant-api03-aaaaaaaaaaaaaaaaaaaa", &[], true);
        assert!(v.iter().any(|x| x.code == "RAW_PII_OR_SECRET_EGRESS"));
    }
}
