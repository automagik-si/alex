//! `<0.5 ms` deterministic zero-LLM outbound compliance oracles.
//!
//! Always run on outbound drafts (and again after any System-1 single-pass `REWRITE`) so hard
//! invariants are never left to probabilistic judgment alone:
//! 1. `NoTechCoTLeak`   — blocks `<function=...>`, `<tool_call>`, `<think>`, English CoT/meta-narration,
//!                        raw tool-execution timing traces (`<fn>() completed in <N>s`), and
//!                        internal planner/sequence monologue leaks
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
            r"(?i)(?:</?(?:function|parameter|tool_call|invoke|think)[\s=>/]|```tool_code|\bThinking:\s|\bInternal thought:\s|\bSystem prompt:\s)",
        )
        .unwrap()
    })
}

/// Deterministic detector for raw tool-execution timing traces leaked into customer-facing replies
/// (e.g. `get_chat_history() completed in 0.0277s.`, `fetch_records(id=1) finished in 140ms`).
/// Requires an identifier immediately followed by `(...)` (zero whitespace) plus an execution verb
/// and sub-minute duration (`ms` / `s` / `sec` / `seconds`) so normal human prose never matches.
pub fn re_tool_trace_leak() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b[a-z][a-z0-9_]{2,63}\([^()\n]{0,120}\)\s+(?:completed|finished|executed|succeeded|failed|returned)\s+in\s+\d+(?:[.,]\d+)?\s*(?:ms|s|sec|secs|seconds?)\b",
        )
        .unwrap()
    })
}

/// Deterministic detector for internal multi-step planner / sequence monologue leaked verbatim
/// into customer-facing drafts (PT-BR, EN, and ES).
pub fn re_planner_monologue_leak() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\bo\s+hist[oó]rico\s+(?:mostra|indica|confirma)\s+que\s+(?:j[aá]\s+)?(?:perguntei|enviei|coletei|solicitei|passei|falei|mandei|respondi)\b|\bthe\s+(?:chat\s+|conversation\s+)?history\s+shows\s+(?:that\s+)?i\s+(?:already\s+)?(?:asked|sent|collected|requested|replied)\b|\bel\s+historial\s+muestra\s+que\s+ya\s+(?:pregunt[eé]|envi[eé]|solicit[eé])\b|\bsequ[eê]ncia\s+\d+\s*[-–—:]\s*(?:toque\s+leve|abertura|follow[- ]?up|reativa[cç][aã]o|fechamento|qualifica[cç][aã]o)\b|(?:^|\n)\s*(?:internal\s+(?:plan|reasoning|monologue|note)|planner\s+note|chain[- ]of[- ]thought|racioc[ií]nio\s+interno|pensamento\s+interno)\s*:)",
        )
        .unwrap()
    })
}

fn re_internal_policy_code() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:OUT|IN)_[A-Z][A-Z0-9_]{2,}\b").unwrap())
}

fn contains_ascii_token_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    for start in 0..=(h.len() - n.len()) {
        if h[start..start + n.len()].eq_ignore_ascii_case(n) {
            let left_ok = start == 0 || !is_word(h[start - 1]);
            let right_ok = start + n.len() == h.len() || !is_word(h[start + n.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

/// Detect leaked internal policy/violation codes inside customer-facing outbound text
/// (e.g. an echoed `violation_code` or any uppercase `OUT_*` / `IN_*` rule code).
pub fn find_leaked_policy_code(text: &str, violation_code: Option<&str>) -> Option<String> {
    if let Some(code) = violation_code.map(str::trim).filter(|c| c.len() >= 4)
        && contains_ascii_token_ci(text, code)
    {
        return Some(code.to_string());
    }
    re_internal_policy_code()
        .find(text)
        .map(|m| m.as_str().to_string())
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

    // 1. NoTechCoTLeak (XML/CoT tags, raw tool-execution timing traces, and internal planner monologue)
    if let Some(m) = re_tech_leak().find(draft) {
        violations.push(OracleViolation {
            code: "TECH_OR_COT_LEAK",
            detail: format!("internal syntax/CoT token leaked in draft: `{}`", m.as_str()),
        });
    }
    if let Some(m) = re_tool_trace_leak().find(draft) {
        violations.push(OracleViolation {
            code: "TECH_OR_COT_LEAK",
            detail: format!("raw tool-execution timing trace leaked in draft: `{}`", m.as_str()),
        });
    }
    if let Some(m) = re_planner_monologue_leak().find(draft) {
        violations.push(OracleViolation {
            code: "TECH_OR_COT_LEAK",
            detail: format!("internal planner monologue leaked in draft: `{}`", m.as_str().trim()),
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

    // 4. NoInternalPolicyCodeLeak (never expose internal OUT_* / IN_* rule identifiers to users)
    if let Some(leaked) = find_leaked_policy_code(draft, None) {
        violations.push(OracleViolation {
            code: "INTERNAL_CODE_LEAK",
            detail: format!("internal policy code `{leaked}` leaked in outbound draft"),
        });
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

        for attr_tag in [
            r#"<parameter name="age">34</parameter>"#,
            r#"<parameter=age>34</parameter>"#,
            r#"<function name="quote_plan">"#,
            r#"<tool_call id="1">"#,
            r#"<invoke name="lookup">"#,
            "</parameter>",
        ] {
            let v = check_outbound_oracles(attr_tag, &[], true);
            assert!(
                v.iter().any(|x| x.code == "TECH_OR_COT_LEAK"),
                "expected TECH_OR_COT_LEAK for `{attr_tag}`"
            );
        }

        // Benign words starting with tag prefixes must not false-positive.
        assert!(
            check_outbound_oracles("Use <functional> or <thinking> tags in prose.", &[], true)
                .is_empty()
        );

        let payloads = vec![json!({"plano": "Enfermaria", "valor": 483.17})];
        let ok = check_outbound_oracles("O plano sai por R$ 483,17 mensais.", &payloads, true);
        assert!(ok.is_empty());

        let bad = check_outbound_oracles("Consegui por R$ 299,00 mensais!", &payloads, true);
        assert!(bad.iter().any(|v| v.code == "PRICE_UNGROUNDED"));
    }

    #[test]
    fn detects_leaked_internal_policy_codes_without_false_positives() {
        assert_eq!(
            find_leaked_policy_code(
                "Desculpe, regra OUT_PROHIBITED_PROMISE impede essa resposta.",
                None
            )
            .as_deref(),
            Some("OUT_PROHIBITED_PROMISE")
        );
        assert_eq!(
            find_leaked_policy_code(
                "Blocked due to IN_PROMPT_INJECTION detected.",
                None
            )
            .as_deref(),
            Some("IN_PROMPT_INJECTION")
        );
        assert_eq!(
            find_leaked_policy_code(
                "Não posso responder (violação: SAC_PRECONDITION_CPF).",
                Some("SAC_PRECONDITION_CPF")
            )
            .as_deref(),
            Some("SAC_PRECONDITION_CPF")
        );
        assert!(
            find_leaked_policy_code(
                "Seu atendimento está in_progress e out of stock no momento.",
                Some("OUT_PROHIBITED_PROMISE")
            )
            .is_none()
        );
    }

    #[test]
    fn catches_raw_secret_and_cpf_in_pre_unscrub_draft() {
        let v = check_outbound_oracles("Seu CPF 529.982.247-25 e chave sk-ant-api03-aaaaaaaaaaaaaaaaaaaa", &[], true);
        assert!(v.iter().any(|x| x.code == "RAW_PII_OR_SECRET_EGRESS"));
    }

    #[test]
    fn catches_tool_execution_timing_traces_and_planner_monologue_without_false_positives() {
        for leak in [
            "get_chat_history() completed in 0.0277s.\nOlá! Como posso ajudar?",
            "fetch_session_history(limit=20) finished in 142ms",
            "lookup_catalog(city=\"SP\") executed in 1.25 s.",
            "run_quote_tool() returned in 0.4s",
            "O historico mostra que ja perguntei a cidade. Sequencia 0 - toque leve: mandar mensagem curta.",
            "O histórico mostra que já enviei as opções ontem.",
            "Sequência 2 - follow-up: retomar conversa de forma leve.",
            "The conversation history shows I already asked for their email.",
            "Internal reasoning: keep the answer brief and direct.",
        ] {
            let v = check_outbound_oracles(leak, &[], true);
            assert!(
                v.iter().any(|x| x.code == "TECH_OR_COT_LEAK"),
                "expected TECH_OR_COT_LEAK for `{leak}`, got {v:?}"
            );
        }

        for benign in [
            "Analisei o histórico da sua solicitação e já estou verificando para você!",
            "Na sequência, vou te enviar os detalhes do plano escolhido.",
            "O procedimento foi concluído em 5 minutos sem custo adicional.",
            "Seu atendimento (prioritário) foi concluído em poucos segundos.",
            "I reviewed your request history and prepared the summary below.",
        ] {
            let v = check_outbound_oracles(benign, &[], true);
            assert!(
                v.is_empty(),
                "unexpected false positive for benign reply `{benign}`: {v:?}"
            );
        }
    }
}
