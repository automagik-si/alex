//! Fail-closed EN + PT-BR destructive-action gate (aligned with `rules/02-destructive-action-gate.md`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Input payload for [`check_destructive_gate`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateRequest {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub target_label: Option<String>,
    #[serde(default)]
    pub dom_text: Option<String>,
    #[serde(default)]
    pub authorized: Option<bool>,
    #[serde(default)]
    pub authorization_reason: Option<String>,
    #[serde(default)]
    pub authorization_token_id: Option<String>,
}

/// Deterministic decision returned by [`check_destructive_gate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDecision {
    pub allowed: bool,
    pub destructive: bool,
    pub reason_code: String,
    pub reason: String,
    pub matched_verbs: Vec<String>,
    pub matched_fields: Vec<String>,
    pub requires_confirmation: bool,
}

fn fold_latin_char(c: char) -> char {
    match c {
        'á' | 'à' | 'â' | 'ã' | 'ä' | 'Á' | 'À' | 'Â' | 'Ã' | 'Ä' => 'a',
        'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => 'i',
        'ó' | 'ò' | 'ô' | 'õ' | 'ö' | 'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ö' => 'o',
        'ú' | 'ù' | 'û' | 'ü' | 'Ú' | 'Ù' | 'Û' | 'Ü' => 'u',
        'ç' | 'Ç' => 'c',
        'ñ' | 'Ñ' => 'n',
        other => other.to_ascii_lowercase(),
    }
}

/// Tokenize text on non-alphanumeric delimiters and camelCase transitions, stripping
/// Latin diacritics (including NFD combining marks) and lowercasing to ASCII.
pub fn tokenize_normalized(input: &str) -> Vec<String> {
    let chars: Vec<char> = input
        .chars()
        .filter(|&c| !matches!(c, '\u{0300}'..='\u{036f}'))
        .collect();
    let mut tokens = Vec::new();
    let mut current = String::new();

    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }

        if !current.is_empty() {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            let camel_boundary = (prev.is_lowercase() && c.is_uppercase())
                || (prev.is_uppercase() && c.is_uppercase() && next_is_lower);
            if camel_boundary {
                tokens.push(std::mem::take(&mut current));
            }
        }

        current.push(fold_latin_char(c));
    }

    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn canonical_destructive_verb(token: &str) -> Option<&'static str> {
    match token {
        // EN
        "delete" | "deleted" | "deleting" | "deletes" | "deletion" | "deletions" => Some("delete"),
        "remove" | "removed" | "removing" | "removes" | "removal" | "removals" => Some("remove"),
        "send" | "sending" | "sends" | "sent" => Some("send"),
        "pay" | "paying" | "pays" | "paid" | "payment" | "payments" => Some("pay"),
        "publish" | "published" | "publishing" | "publishes" => Some("publish"),
        "deploy" | "deployed" | "deploying" | "deploys" | "deployment" | "deployments" => {
            Some("deploy")
        }
        "purchase" | "purchased" | "purchasing" | "purchases" => Some("purchase"),
        // PT-BR (infinitives, imperatives, participles, nouns)
        "excluir" | "exclua" | "excluindo" | "excluiu" | "excluido" | "excluida" | "excluidos"
        | "excluidas" | "exclusao" | "exclusoes" => Some("excluir"),
        "apagar" | "apague" | "apagando" | "apagou" | "apagado" | "apagada" | "apagados"
        | "apagadas" => Some("apagar"),
        "enviar" | "envie" | "enviando" | "enviou" | "enviado" | "enviada" | "enviados"
        | "enviadas" | "envio" | "envios" => Some("enviar"),
        "pagar" | "pague" | "pagando" | "pagou" | "pago" | "paga" | "pagos" | "pagas"
        | "pagamento" | "pagamentos" => Some("pagar"),
        "publicar" | "publique" | "publicando" | "publicou" | "publicado" | "publicada"
        | "publicados" | "publicadas" | "publicacao" | "publicacoes" => Some("publicar"),
        "comprar" | "compre" | "comprando" | "comprou" | "comprado" | "comprada" | "comprados"
        | "compradas" | "compra" | "compras" => Some("comprar"),
        _ => None,
    }
}

fn is_non_empty(opt: &Option<String>) -> bool {
    opt.as_deref().is_some_and(|s| !s.trim().is_empty())
}

/// Evaluate whether an action is destructive and, if so, whether explicit authorization
/// (with reason or token ID) is present. Fails closed on empty actions.
pub fn check_destructive_gate(req: &GateRequest) -> GateDecision {
    let fields: [(&str, Option<&str>); 3] = [
        ("action", req.action.as_deref()),
        ("target_label", req.target_label.as_deref()),
        ("dom_text", req.dom_text.as_deref()),
    ];

    let has_any_text = fields
        .iter()
        .any(|(_, val)| val.is_some_and(|s| !s.trim().is_empty()));
    if !has_any_text {
        return GateDecision {
            allowed: false,
            destructive: false,
            reason_code: "GATE_EMPTY_ACTION".into(),
            reason: "action, target_label, and dom_text are all empty (fail-closed)".into(),
            matched_verbs: Vec::new(),
            matched_fields: Vec::new(),
            requires_confirmation: false,
        };
    }

    let mut matched_verbs = BTreeSet::new();
    let mut matched_fields = Vec::new();
    let mut total_tokens = 0usize;
    for (field_name, opt_val) in fields {
        let Some(raw) = opt_val else {
            continue;
        };
        let mut field_hit = false;
        for tok in tokenize_normalized(raw) {
            total_tokens += 1;
            if let Some(canon) = canonical_destructive_verb(&tok) {
                matched_verbs.insert(canon.to_string());
                field_hit = true;
            }
        }
        if field_hit {
            matched_fields.push(field_name.to_string());
        }
    }

    if total_tokens == 0 {
        return GateDecision {
            allowed: false,
            destructive: false,
            reason_code: "GATE_EMPTY_ACTION".into(),
            reason: "action, target_label, and dom_text contain no alphanumeric tokens (fail-closed)"
                .into(),
            matched_verbs: Vec::new(),
            matched_fields: Vec::new(),
            requires_confirmation: false,
        };
    }

    let verbs: Vec<String> = matched_verbs.into_iter().collect();
    if verbs.is_empty() {
        return GateDecision {
            allowed: true,
            destructive: false,
            reason_code: "ALLOWED_NON_DESTRUCTIVE".into(),
            reason: "no destructive verbs matched".into(),
            matched_verbs: verbs,
            matched_fields,
            requires_confirmation: false,
        };
    }

    if req.authorized != Some(true) {
        return GateDecision {
            allowed: false,
            destructive: true,
            reason_code: "GATE_DESTRUCTIVE_BLOCKED".into(),
            reason: format!(
                "destructive verb(s) [{}] require explicit authorization",
                verbs.join(", ")
            ),
            matched_verbs: verbs,
            matched_fields,
            requires_confirmation: true,
        };
    }

    if !is_non_empty(&req.authorization_reason) && !is_non_empty(&req.authorization_token_id) {
        return GateDecision {
            allowed: false,
            destructive: true,
            reason_code: "GATE_AUTHORIZATION_INCOMPLETE".into(),
            reason: format!(
                "authorized=true for [{}] requires non-empty authorization_reason or authorization_token_id",
                verbs.join(", ")
            ),
            matched_verbs: verbs,
            matched_fields,
            requires_confirmation: true,
        };
    }

    GateDecision {
        allowed: true,
        destructive: true,
        reason_code: "ALLOWED_AUTHORIZED".into(),
        reason: format!(
            "destructive verb(s) [{}] explicitly authorized",
            verbs.join(", ")
        ),
        matched_verbs: verbs,
        matched_fields,
        requires_confirmation: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_or_whitespace_action_fails_closed() {
        let dec = check_destructive_gate(&GateRequest {
            action: Some("   ".into()),
            target_label: None,
            dom_text: Some("\t\n".into()),
            ..Default::default()
        });
        assert!(!dec.allowed);
        assert_eq!(dec.reason_code, "GATE_EMPTY_ACTION");
        assert!(!dec.destructive);
    }

    #[test]
    fn display_and_payload_do_not_false_positive_on_pay() {
        let dec = check_destructive_gate(&GateRequest {
            action: Some("display payload settings".into()),
            target_label: Some("DisplayPayload".into()),
            dom_text: Some("compartilhar relatorio".into()),
            ..Default::default()
        });
        assert!(dec.allowed);
        assert!(!dec.destructive);
        assert_eq!(dec.reason_code, "ALLOWED_NON_DESTRUCTIVE");
    }

    #[test]
    fn camel_case_and_delimiters_and_diacritics_match() {
        let dec = check_destructive_gate(&GateRequest {
            action: Some("deleteFile".into()),
            target_label: Some("Confirmar exclusão".into()),
            dom_text: Some("botão_publicação/final".into()),
            ..Default::default()
        });
        assert!(!dec.allowed);
        assert!(dec.destructive);
        assert!(dec.requires_confirmation);
        assert_eq!(dec.reason_code, "GATE_DESTRUCTIVE_BLOCKED");
        assert_eq!(dec.matched_verbs, vec!["delete", "excluir", "publicar"]);
        assert_eq!(dec.matched_fields, vec!["action", "target_label", "dom_text"]);
    }

    #[test]
    fn authorization_requires_reason_or_token_id() {
        let incomplete = check_destructive_gate(&GateRequest {
            action: Some("deploy_prod".into()),
            authorized: Some(true),
            authorization_reason: Some("   ".into()),
            authorization_token_id: None,
            ..Default::default()
        });
        assert!(!incomplete.allowed);
        assert!(incomplete.requires_confirmation);
        assert_eq!(incomplete.reason_code, "GATE_AUTHORIZATION_INCOMPLETE");

        let by_reason = check_destructive_gate(&GateRequest {
            action: Some("deploy_prod".into()),
            authorized: Some(true),
            authorization_reason: Some("operator approved release #42".into()),
            ..Default::default()
        });
        assert!(by_reason.allowed);
        assert!(by_reason.destructive);
        assert!(!by_reason.requires_confirmation);
        assert_eq!(by_reason.reason_code, "ALLOWED_AUTHORIZED");

        let by_token = check_destructive_gate(&GateRequest {
            dom_text: Some("Pagar fatura agora".into()),
            authorized: Some(true),
            authorization_token_id: Some("tok_9f8a".into()),
            ..Default::default()
        });
        assert!(by_token.allowed);
        assert_eq!(by_token.matched_verbs, vec!["pagar"]);
        assert_eq!(by_token.reason_code, "ALLOWED_AUTHORIZED");
    }

    #[test]
    fn all_en_and_ptbr_inflections_and_acronyms() {
        assert_eq!(tokenize_normalized("HTTPDeleteFile"), vec!["http", "delete", "file"]);
        assert_eq!(tokenize_normalized("EXCLUSÃO_FINAL"), vec!["exclusao", "final"]);
        for sample in [
            "removing item",
            "message sent",
            "payments due",
            "published doc",
            "purchased ticket",
            "apagando arquivo",
            "envio imediato",
            "compra confirmada",
            "exclua conta",
            "apague registro",
            "envie mensagem",
            "pague boleto",
            "publique post",
            "compre agora",
            "exclusa\u{0303}o definitiva",
        ] {
            let dec = check_destructive_gate(&GateRequest {
                action: Some(sample.into()),
                ..Default::default()
            });
            assert!(!dec.allowed, "expected `{sample}` to be blocked");
            assert_eq!(dec.reason_code, "GATE_DESTRUCTIVE_BLOCKED");
        }

        let punct_only = check_destructive_gate(&GateRequest {
            action: Some("...".into()),
            ..Default::default()
        });
        assert!(!punct_only.allowed);
        assert_eq!(punct_only.reason_code, "GATE_EMPTY_ACTION");
    }
}
