//! Union combiner merging Tier-2 semantic detections with Tier-1 Brazilian belt detections.
//!
//! Adapted under Apache-2.0 from `sigil-pii-core/src/combine.rs`:
//! - Structured ID promotion (`id_number`/`account_number` -> `cpf`/`cnpj`/`cns` if check digits pass)
//! - Longest-span-wins with priority tie-break (`api_key` > structured IDs > contact > semantic)

use crate::belt::{
    self, Detection, valid_cnpj, valid_cns, valid_cpf,
};

fn priority(label: &str) -> u8 {
    match label {
        belt::CAT_API_KEY => 10,
        belt::CAT_CPF | belt::CAT_CNPJ | belt::CAT_CNS => 9,
        belt::CAT_CEP | belt::CAT_EMAIL | belt::CAT_PIX | belt::CAT_CUSTOM => 8,
        belt::CAT_CARD => 7,
        belt::CAT_PHONE => 6,
        belt::CAT_PERSON => 5,
        "address" | "dob" | "health_condition" | "id_number" => 4,
        _ => 3,
    }
}

fn promote(mut d: Detection) -> Detection {
    if matches!(d.label.as_str(), "id_number" | "account_number") {
        if valid_cpf(&d.text) {
            d.label = belt::CAT_CPF.to_string();
        } else if valid_cnpj(&d.text) {
            d.label = belt::CAT_CNPJ.to_string();
        } else if valid_cns(&d.text) {
            d.label = belt::CAT_CNS.to_string();
        }
    }
    d
}

fn overlaps(a_s: usize, a_e: usize, b_s: usize, b_e: usize) -> bool {
    a_s < b_e && b_s < a_e
}

/// Merge Tier-2 model detections and Tier-1 belt detections into a sorted, non-overlapping list.
pub fn combine(model: Vec<Detection>, belt_dets: Vec<Detection>) -> Vec<Detection> {
    let mut cands: Vec<Detection> = model.into_iter().map(promote).chain(belt_dets).collect();

    cands.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(priority(&b.label).cmp(&priority(&a.label)))
    });

    let mut kept: Vec<Detection> = Vec::new();
    for c in cands {
        if c.start >= c.end {
            continue;
        }
        if kept.iter().any(|k| overlaps(k.start, k.end, c.start, c.end)) {
            continue;
        }
        kept.push(c);
    }
    kept.sort_by_key(|d| d.start);
    kept
}
