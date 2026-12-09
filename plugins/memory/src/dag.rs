//! Typed DAG edge index, invariant checks (acyclicity via Kahn's algorithm,
//! no supersession forks, single active head per chain, materialized status match),
//! bounded `two_hop` traversal, and `aggregate_by_entity`.

use crate::card::{Card, CardId, CardStatus, EntityId};
use crate::store::MemoryStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Supersedes,
    About,
    Follows,
    DerivedFrom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DagIssue {
    /// Cycle detected by Kahn's algorithm over card edges (`supersedes`, `follows`, `derived_from`).
    Cycle { involved_cards: Vec<CardId> },
    /// Two or more distinct cards supersede the same target card (fork).
    SupersessionFork {
        target: CardId,
        contenders: Vec<CardId>,
    },
    /// A supersession component does not have exactly one active head.
    InvalidActiveHeadCount {
        component: Vec<CardId>,
        active_heads: Vec<CardId>,
    },
    /// Card lists a missing card ID in `supersedes`.
    DanglingSupersedes {
        card_id: CardId,
        missing_target: CardId,
    },
    /// Card references a missing card ID via `follows` or `derived_from`.
    DanglingEdge {
        card_id: CardId,
        edge: EdgeKind,
        missing_target: CardId,
    },
    /// Materialized `status` on disk disagrees with `supersedes` source of truth (repairable).
    StatusMismatch {
        card_id: CardId,
        disk_status: CardStatus,
        expected_status: CardStatus,
    },
}

impl DagIssue {
    /// True iff `fsck --repair` can deterministically converge this issue.
    pub fn is_repairable(&self) -> bool {
        matches!(self, Self::StatusMismatch { .. })
    }

    /// True iff this issue breaks fundamental graph invariants and must fail load.
    pub fn is_fatal_structural(&self) -> bool {
        matches!(
            self,
            Self::Cycle { .. }
                | Self::SupersessionFork { .. }
                | Self::InvalidActiveHeadCount { .. }
                | Self::DanglingSupersedes { .. }
        )
    }
}

impl fmt::Display for DagIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cycle { involved_cards } => {
                write!(
                    f,
                    "DAG cycle involving {} card(s): {:?}",
                    involved_cards.len(),
                    involved_cards
                )
            }
            Self::SupersessionFork { target, contenders } => {
                write!(f, "supersession fork on `{target}` by {:?}", contenders)
            }
            Self::InvalidActiveHeadCount {
                component,
                active_heads,
            } => write!(
                f,
                "supersession chain {:?} has {} active heads (expected 1): {:?}",
                component,
                active_heads.len(),
                active_heads
            ),
            Self::DanglingSupersedes {
                card_id,
                missing_target,
            } => write!(
                f,
                "card `{card_id}` supersedes missing card `{missing_target}`"
            ),
            Self::DanglingEdge {
                card_id,
                edge,
                missing_target,
            } => write!(
                f,
                "card `{card_id}` has dangling {:?} edge to missing card `{missing_target}`",
                edge
            ),
            Self::StatusMismatch {
                card_id,
                disk_status,
                expected_status,
            } => write!(
                f,
                "card `{card_id}` status drift: disk=`{}` expected=`{}`",
                disk_status.to_frontmatter_value(),
                expected_status.to_frontmatter_value()
            ),
        }
    }
}

/// Deterministic in-memory adjacency index over all typed edges.
#[derive(Debug, Clone, Default)]
pub struct DagIndex {
    /// newer -> older
    pub supersedes_out: BTreeMap<CardId, Vec<CardId>>,
    /// older -> newer (at most 1 in a valid DAG)
    pub supersedes_in: BTreeMap<CardId, Vec<CardId>>,
    /// card -> entity nodes (`card.about`)
    pub about_out: BTreeMap<CardId, Vec<EntityId>>,
    /// entity node -> cards pointing to it via `about`
    pub about_in: BTreeMap<EntityId, Vec<CardId>>,
    /// card -> followed cards
    pub follows_out: BTreeMap<CardId, Vec<CardId>>,
    /// card -> cards that follow it
    pub follows_in: BTreeMap<CardId, Vec<CardId>>,
    /// card -> source cards (`derived_from`)
    pub derived_out: BTreeMap<CardId, Vec<CardId>>,
    /// source card -> derived cards
    pub derived_in: BTreeMap<CardId, Vec<CardId>>,
}

/// Build the typed DAG index, derive authoritative effective statuses from `supersedes`,
/// and validate all DAG invariants.
pub fn build_and_audit(
    cards: &BTreeMap<CardId, Card>,
) -> (DagIndex, BTreeMap<CardId, CardStatus>, Vec<DagIssue>) {
    let mut dag = DagIndex::default();
    let mut issues = Vec::new();

    for (id, card) in cards {
        if !card.supersedes.is_empty() {
            let mut targets = Vec::new();
            let mut seen = BTreeSet::new();
            for target in &card.supersedes {
                if !seen.insert(target.clone()) {
                    continue;
                }
                if !cards.contains_key(target) {
                    issues.push(DagIssue::DanglingSupersedes {
                        card_id: id.clone(),
                        missing_target: target.clone(),
                    });
                    continue;
                }
                targets.push(target.clone());
                dag.supersedes_in
                    .entry(target.clone())
                    .or_default()
                    .push(id.clone());
            }
            if !targets.is_empty() {
                dag.supersedes_out.insert(id.clone(), targets);
            }
        }

        if !card.about.is_empty() {
            let mut ents = Vec::new();
            let mut seen = BTreeSet::new();
            for ent in &card.about {
                if !seen.insert(ent.clone()) {
                    continue;
                }
                ents.push(ent.clone());
                dag.about_in
                    .entry(ent.clone())
                    .or_default()
                    .push(id.clone());
            }
            if !ents.is_empty() {
                dag.about_out.insert(id.clone(), ents);
            }
        }

        if !card.follows.is_empty() {
            let mut targets = Vec::new();
            let mut seen = BTreeSet::new();
            for target in &card.follows {
                if !seen.insert(target.clone()) {
                    continue;
                }
                if !cards.contains_key(target) {
                    issues.push(DagIssue::DanglingEdge {
                        card_id: id.clone(),
                        edge: EdgeKind::Follows,
                        missing_target: target.clone(),
                    });
                    continue;
                }
                targets.push(target.clone());
                dag.follows_in
                    .entry(target.clone())
                    .or_default()
                    .push(id.clone());
            }
            if !targets.is_empty() {
                dag.follows_out.insert(id.clone(), targets);
            }
        }

        if !card.derived_from.is_empty() {
            let mut targets = Vec::new();
            let mut seen = BTreeSet::new();
            for target in &card.derived_from {
                if !seen.insert(target.clone()) {
                    continue;
                }
                if !cards.contains_key(target) {
                    issues.push(DagIssue::DanglingEdge {
                        card_id: id.clone(),
                        edge: EdgeKind::DerivedFrom,
                        missing_target: target.clone(),
                    });
                    continue;
                }
                targets.push(target.clone());
                dag.derived_in
                    .entry(target.clone())
                    .or_default()
                    .push(id.clone());
            }
            if !targets.is_empty() {
                dag.derived_out.insert(id.clone(), targets);
            }
        }
    }

    // Invariant 1: Acyclicity via Kahn's algorithm across all directed card-to-card edges.
    if let Some(cycle_cards) = detect_cycle_kahn(cards, &dag) {
        issues.push(DagIssue::Cycle {
            involved_cards: cycle_cards,
        });
    }

    // Invariant 2a: No supersession forks (no card superseded by >= 2 distinct cards).
    for (target, contenders) in &dag.supersedes_in {
        if contenders.len() > 1 {
            issues.push(DagIssue::SupersessionFork {
                target: target.clone(),
                contenders: contenders.clone(),
            });
        }
    }

    // Derive authoritative effective status from `supersedes` (source of truth).
    let mut effective_status: BTreeMap<CardId, CardStatus> = BTreeMap::new();
    for id in cards.keys() {
        let eff = match dag.supersedes_in.get(id).and_then(|v| v.first()) {
            Some(newer) => CardStatus::SupersededBy(newer.clone()),
            None => CardStatus::Active,
        };
        effective_status.insert(id.clone(), eff);
    }

    // Invariant 2b: Every supersession connected component has exactly one active head.
    let mut visited_comp: BTreeSet<CardId> = BTreeSet::new();
    for id in cards.keys() {
        let has_sup = dag.supersedes_out.contains_key(id) || dag.supersedes_in.contains_key(id);
        if !has_sup || visited_comp.contains(id) {
            continue;
        }
        let mut comp = Vec::new();
        let mut q = VecDeque::new();
        visited_comp.insert(id.clone());
        q.push_back(id.clone());
        while let Some(cur) = q.pop_front() {
            comp.push(cur.clone());
            if let Some(outs) = dag.supersedes_out.get(&cur) {
                for nxt in outs {
                    if visited_comp.insert(nxt.clone()) {
                        q.push_back(nxt.clone());
                    }
                }
            }
            if let Some(ins) = dag.supersedes_in.get(&cur) {
                for nxt in ins {
                    if visited_comp.insert(nxt.clone()) {
                        q.push_back(nxt.clone());
                    }
                }
            }
        }
        comp.sort();
        let active_heads: Vec<CardId> = comp
            .iter()
            .filter(|cid| effective_status.get(*cid) == Some(&CardStatus::Active))
            .cloned()
            .collect();
        if active_heads.len() != 1 {
            issues.push(DagIssue::InvalidActiveHeadCount {
                component: comp,
                active_heads,
            });
        }
    }

    // Invariant 3: Materialized `status` matches `supersedes` source of truth.
    for (id, card) in cards {
        let expected = effective_status
            .get(id)
            .cloned()
            .unwrap_or(CardStatus::Active);
        if card.status != expected {
            issues.push(DagIssue::StatusMismatch {
                card_id: id.clone(),
                disk_status: card.status.clone(),
                expected_status: expected,
            });
        }
    }

    (dag, effective_status, issues)
}

/// Kahn's topological sort over all directed card edges (`supersedes`, `follows`, `derived_from`).
/// Returns `Some(remaining_cards)` iff the graph contains a cycle.
fn detect_cycle_kahn(cards: &BTreeMap<CardId, Card>, dag: &DagIndex) -> Option<Vec<CardId>> {
    let mut in_degree: BTreeMap<&str, usize> = cards.keys().map(|k| (k.as_str(), 0usize)).collect();
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for edge_map in [&dag.supersedes_out, &dag.follows_out, &dag.derived_out] {
        for (src, dsts) in edge_map {
            for dst in dsts {
                if let Some(deg) = in_degree.get_mut(dst.as_str()) {
                    *deg += 1;
                    adj.entry(src.as_str()).or_default().push(dst.as_str());
                }
            }
        }
    }

    let mut ready: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();
    let mut visited = 0usize;

    while let Some(u) = ready.pop_first() {
        visited += 1;
        if let Some(neighbors) = adj.get(u) {
            for &v in neighbors {
                if let Some(deg) = in_degree.get_mut(v) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(v);
                    }
                }
            }
        }
    }

    if visited == cards.len() {
        None
    } else {
        let involved: Vec<CardId> = in_degree
            .into_iter()
            .filter(|&(_, deg)| deg > 0)
            .map(|(id, _)| id.to_string())
            .collect();
        Some(involved)
    }
}

/// Bounded 2-hop graph expansion over the selected `EdgeKind`s starting from `seeds`.
///
/// Traversal semantics:
/// - `EdgeKind::About`: bipartite 2-hop `Card --about--> Entity <--about-- Card` discovers
///   related cards sharing an entity node.
/// - `EdgeKind::Follows`, `EdgeKind::DerivedFrom`, `EdgeKind::Supersedes`: undirected
///   card-to-card hops up to distance 2.
///
/// Returns up to `max_cards` newly discovered cards (excluding `seeds` themselves).
/// Superseded cards are filtered out unless `EdgeKind::Supersedes` is explicitly included in `edges`.
pub fn two_hop<M>(
    store: &MemoryStore<M>,
    seeds: &[CardId],
    edges: &[EdgeKind],
    max_cards: usize,
) -> Vec<CardId> {
    if max_cards == 0 || seeds.is_empty() || edges.is_empty() {
        return Vec::new();
    }

    let allow_about = edges.contains(&EdgeKind::About);
    let allow_follows = edges.contains(&EdgeKind::Follows);
    let allow_derived = edges.contains(&EdgeKind::DerivedFrom);
    let allow_supersedes = edges.contains(&EdgeKind::Supersedes);

    let dag = store.dag();
    let seed_set: BTreeSet<&str> = seeds.iter().map(String::as_str).collect();
    let mut visited_cards: BTreeSet<String> = seeds.iter().cloned().collect();
    let mut visited_entities: BTreeSet<String> = BTreeSet::new();
    let mut discovered: Vec<CardId> = Vec::new();

    #[derive(Clone)]
    enum Node {
        Card(String),
        Entity(String),
    }

    let mut queue: VecDeque<(Node, u8)> = VecDeque::new();
    for seed in seeds {
        if store.get(seed).is_some() {
            queue.push_back((Node::Card(seed.clone()), 0));
        }
    }

    while let Some((node, depth)) = queue.pop_front() {
        if depth >= 2 || discovered.len() >= max_cards {
            continue;
        }
        match node {
            Node::Card(cid) => {
                // Card -> Entity (hop 1) via About
                if allow_about && let Some(ents) = dag.about_out.get(&cid) {
                    for ent in ents {
                        if visited_entities.insert(ent.clone()) {
                            queue.push_back((Node::Entity(ent.clone()), depth + 1));
                        }
                    }
                }

                // Card -> Card neighbors
                let mut next_cards: BTreeSet<&str> = BTreeSet::new();
                if allow_follows {
                    if let Some(outs) = dag.follows_out.get(&cid) {
                        next_cards.extend(outs.iter().map(String::as_str));
                    }
                    if let Some(ins) = dag.follows_in.get(&cid) {
                        next_cards.extend(ins.iter().map(String::as_str));
                    }
                }
                if allow_derived {
                    if let Some(outs) = dag.derived_out.get(&cid) {
                        next_cards.extend(outs.iter().map(String::as_str));
                    }
                    if let Some(ins) = dag.derived_in.get(&cid) {
                        next_cards.extend(ins.iter().map(String::as_str));
                    }
                }
                if allow_supersedes {
                    if let Some(outs) = dag.supersedes_out.get(&cid) {
                        next_cards.extend(outs.iter().map(String::as_str));
                    }
                    if let Some(ins) = dag.supersedes_in.get(&cid) {
                        next_cards.extend(ins.iter().map(String::as_str));
                    }
                }

                for nxt in next_cards {
                    if !visited_cards.insert(nxt.to_string()) {
                        continue;
                    }
                    if !allow_supersedes && !store.is_active(nxt) {
                        continue;
                    }
                    if !seed_set.contains(nxt) {
                        discovered.push(nxt.to_string());
                        if discovered.len() >= max_cards {
                            break;
                        }
                    }
                    if depth + 1 < 2 {
                        queue.push_back((Node::Card(nxt.to_string()), depth + 1));
                    }
                }
            }
            Node::Entity(ent) => {
                // Entity -> Card (hop 2) via reverse About
                if allow_about && let Some(cards) = dag.about_in.get(&ent) {
                    for nxt in cards {
                        if !visited_cards.insert(nxt.clone()) {
                            continue;
                        }
                        if !allow_supersedes && !store.is_active(nxt) {
                            continue;
                        }
                        if !seed_set.contains(nxt.as_str()) {
                            discovered.push(nxt.clone());
                            if discovered.len() >= max_cards {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    discovered
}

/// Group the provided `cards` by entity for aggregation ("how many / which") questions.
///
/// Uses each card's `entities` list, falling back to `about` when `entities` is empty.
/// Returns deterministic `(EntityId, Vec<CardId>)` groups sorted by `EntityId`.
pub fn aggregate_by_entity<M>(
    store: &MemoryStore<M>,
    cards: &[CardId],
) -> Vec<(EntityId, Vec<CardId>)> {
    let mut grouped: BTreeMap<EntityId, Vec<CardId>> = BTreeMap::new();
    let mut seen_input: BTreeSet<&str> = BTreeSet::new();

    for cid in cards {
        if !seen_input.insert(cid.as_str()) {
            continue;
        }
        let Some(card) = store.get(cid) else {
            continue;
        };
        let keys: &[EntityId] = if !card.entities.is_empty() {
            &card.entities
        } else {
            &card.about
        };
        let mut seen_ent: BTreeSet<&str> = BTreeSet::new();
        for ent in keys {
            if seen_ent.insert(ent.as_str()) {
                grouped.entry(ent.clone()).or_default().push(cid.clone());
            }
        }
    }

    grouped.into_iter().collect()
}
