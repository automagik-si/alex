//! Active-head preference card resolution.

use crate::card::{CardId, CardKind, EntityId};
use crate::store::MemoryStore;
use std::collections::BTreeSet;

fn normalize_entity(e: &str) -> String {
    let lower = e.trim().to_ascii_lowercase();
    lower.strip_prefix("e-").unwrap_or(&lower).to_string()
}

/// Return active-head `CardKind::Preference` card IDs matching `entities`.
///
/// - Only active heads (never superseded preference cards) are returned.
/// - When `entities` is empty, returns all active-head preference cards.
/// - Matches normalized entity names against both `card.entities` and `card.about`
///   (treating `e-coffee` and `coffee` as equivalent).
/// - Sorted deterministically by `observed_at` descending, then `id` ascending.
pub fn preferences_for<M>(store: &MemoryStore<M>, entities: &[EntityId]) -> Vec<CardId> {
    let wanted: BTreeSet<String> = entities
        .iter()
        .map(|e| normalize_entity(e))
        .filter(|e| !e.is_empty())
        .collect();

    let mut matched: Vec<(i64, CardId)> = store
        .active_cards()
        .filter(|card| card.kind == CardKind::Preference)
        .filter(|card| {
            if wanted.is_empty() {
                return true;
            }
            card.entities
                .iter()
                .chain(card.about.iter())
                .any(|e| wanted.contains(&normalize_entity(e)))
        })
        .map(|card| (card.observed_at.unix_secs(), card.id.clone()))
        .collect();

    matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    matched.into_iter().map(|(_, id)| id).collect()
}
