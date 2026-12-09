//! Full offline retrieval pipeline:
//! lexical lists (`brain-title-boost` + Okapi BM25-lite + bigram/user-turn lists)
//! -> RRF (`brain-ranking::fuse`)
//! -> `two_hop` over `About | Follows`
//! -> temporal filter (`TimeQuery` + `resolve_relative`)
//! -> always attach `preferences_for`
//! -> dedupe by `brain-docid`
//! -> truncate snippets via `brain-previews::truncate_snippet`
//! -> top-`k` `Retrieved { card_ids, session_ids, context_md }`.

use crate::card::{Card, CardId, CardKind, content_hash_str, normalize_docid_str};
use crate::dag::{EdgeKind, two_hop};
use crate::prefs::preferences_for;
use crate::store::MemoryStore;
use crate::time::{Instant, Order, TimeQuery, extract_time_query};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retrieved {
    pub card_ids: Vec<String>,
    pub session_ids: Vec<String>,
    pub context_md: String,
}

/// Run the full zero-Postgres retrieval pipeline over `store` for `question` as of `question_date`.
pub fn retrieve<M>(
    store: &MemoryStore<M>,
    question: &str,
    question_date: Instant,
    k: usize,
) -> Retrieved {
    let inferred_tq = extract_time_query(question, question_date);
    retrieve_inner(store, question, question_date, inferred_tq, false, k)
}

/// Run retrieval with an explicit strict [`TimeQuery`] constraint.
pub fn retrieve_with_time_query<M>(
    store: &MemoryStore<M>,
    question: &str,
    question_date: Instant,
    time_query: TimeQuery,
    k: usize,
) -> Retrieved {
    retrieve_inner(store, question, question_date, Some(time_query), true, k)
}

fn retrieve_inner<M>(
    store: &MemoryStore<M>,
    question: &str,
    _question_date: Instant,
    time_query: Option<TimeQuery>,
    strict_time_filter: bool,
    k: usize,
) -> Retrieved {
    if k == 0 || store.card_count() == 0 {
        return Retrieved {
            card_ids: Vec::new(),
            session_ids: Vec::new(),
            context_md: String::new(),
        };
    }

    let active: Vec<&Card> = store.active_cards().collect();
    if active.is_empty() {
        return Retrieved {
            card_ids: Vec::new(),
            session_ids: Vec::new(),
            context_md: String::new(),
        };
    }

    // 1. Query tokenization across UTF-16 boundary (`brain-title-boost`) + BM25-lite terms.
    let q_utf16: Vec<u16> = question.encode_utf16().collect();
    let title_query_tokens = brain_title_boost::tokenize_query(&q_utf16).unwrap_or_default();
    let raw_terms = tokenize_bm25_raw(question);
    let stem_terms: Vec<String> = raw_terms.iter().map(|t| light_stem(t)).collect();
    let bigrams = extract_bigrams(&raw_terms);

    let lane_limit = (k * 12).clamp(40, 250);

    // Lane 1: Title / Heading / Entity / Session-stem match via vendored `brain-title-boost`.
    let title_lane = rank_title_lane(&active, &title_query_tokens, lane_limit);

    // Lane 2: Full body + metadata BM25-lite over light-stemmed tokens.
    let body_bm25_lane = rank_bm25_lane(
        &active,
        &stem_terms,
        |card| {
            let mut toks = tokenize_bm25_raw(&card.body)
                .into_iter()
                .map(|t| light_stem(&t))
                .collect::<Vec<_>>();
            for e in card.entities.iter().chain(card.about.iter()) {
                for t in tokenize_bm25_raw(e) {
                    toks.push(light_stem(&t));
                }
            }
            if let Some(title) = &card.title {
                for t in tokenize_bm25_raw(title) {
                    toks.push(light_stem(&t));
                }
            }
            toks
        },
        lane_limit,
    );

    // Lane 3: Exact tokens + bigrams BM25-lite (rewards exact names & multi-word phrases).
    let exact_query: Vec<String> = raw_terms.iter().cloned().chain(bigrams).collect();
    let exact_lane = rank_bm25_lane(
        &active,
        &exact_query,
        |card| {
            let r = tokenize_bm25_raw(&card.body);
            let bg = extract_bigrams(&r);
            let mut combined = r;
            combined.extend(bg);
            combined
        },
        lane_limit,
    );

    // Lane 4: User-turn focused BM25-lite (for LongMemEval session transcripts where verbose
    // assistant essays dilute term density in full-session BM25).
    let user_turn_lane = rank_bm25_lane(
        &active,
        &stem_terms,
        |card| {
            let user_text = extract_user_turns(&card.body);
            if user_text.is_empty() {
                Vec::new()
            } else {
                tokenize_bm25_raw(&user_text)
                    .into_iter()
                    .map(|t| light_stem(&t))
                    .collect()
            }
        },
        lane_limit,
    );

    // 2. Reciprocal Rank Fusion via vendored `brain-ranking::fuse` (UTF-16 boundary).
    let mut lists_ids: Vec<Vec<CardId>> = Vec::new();
    let mut weights: Vec<f64> = Vec::new();
    for (lane, weight) in [
        (title_lane, 1.2),
        (body_bm25_lane, 2.0),
        (exact_lane, 1.5),
        (user_turn_lane, 1.4),
    ] {
        if !lane.is_empty() {
            lists_ids.push(lane);
            weights.push(weight);
        }
    }

    let mut ranked_candidates: Vec<(CardId, f64)> = if !lists_ids.is_empty() {
        let mut flat_ids: Vec<CardId> = Vec::new();
        let lists_u16: Vec<Vec<brain_ranking::Path>> = lists_ids
            .iter()
            .map(|lane| {
                lane.iter()
                    .map(|cid| {
                        flat_ids.push(cid.clone());
                        cid.encode_utf16().collect()
                    })
                    .collect()
            })
            .collect();

        match brain_ranking::fuse(&lists_u16, &weights, &brain_ranking::Options::default()) {
            Ok(fused) => fused
                .into_iter()
                .filter_map(|r| {
                    flat_ids
                        .get(r.first_occurrence)
                        .map(|id| (id.clone(), r.score))
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    } else {
        Vec::new()
    };

    // If strict temporal query has zero lexical matches (e.g. "What happened last week?" with
    // mostly stopwords), seed from active cards so temporal filtering still finds matching events.
    if ranked_candidates.is_empty() && time_query.is_some() {
        let mut fallback: Vec<(CardId, f64)> =
            active.iter().map(|c| (c.id.clone(), 0.001)).collect();
        fallback.sort_by(|a, b| {
            let ta = store
                .get(&a.0)
                .map(|c| c.observed_at.unix_secs())
                .unwrap_or(0);
            let tb = store
                .get(&b.0)
                .map(|c| c.observed_at.unix_secs())
                .unwrap_or(0);
            tb.cmp(&ta).then_with(|| a.0.cmp(&b.0))
        });
        ranked_candidates = fallback;
    }

    // 3. Two-hop DAG expansion over `About | Follows`.
    let seed_count = k.clamp(4, 10).min(ranked_candidates.len());
    let seeds: Vec<CardId> = ranked_candidates
        .iter()
        .take(seed_count)
        .map(|(id, _)| id.clone())
        .collect();
    let expanded = two_hop(
        store,
        &seeds,
        &[EdgeKind::About, EdgeKind::Follows],
        (k * 2).max(10),
    );
    if !expanded.is_empty() {
        let base_score = ranked_candidates
            .get(seed_count.saturating_sub(1))
            .map(|(_, s)| *s * 0.85)
            .unwrap_or(0.01);
        let mut existing: HashMap<CardId, usize> = ranked_candidates
            .iter()
            .enumerate()
            .map(|(idx, (id, _))| (id.clone(), idx))
            .collect();
        for (offset, cid) in expanded.into_iter().enumerate() {
            let bonus = base_score * (1.0 / (1.0 + 0.05 * offset as f64));
            if let Some(&idx) = existing.get(&cid) {
                ranked_candidates[idx].1 += bonus * 0.25;
            } else {
                existing.insert(cid.clone(), ranked_candidates.len());
                ranked_candidates.push((cid, bonus));
            }
        }
        ranked_candidates.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
    }

    // 4. Temporal filter (`TimeQuery`).
    if let Some(tq) = time_query {
        if !tq.is_unconstrained() {
            let filtered: Vec<(CardId, f64)> = ranked_candidates
                .iter()
                .filter(|(cid, _)| {
                    store
                        .get(cid)
                        .is_some_and(|card| tq.matches(card.temporal_interval()))
                })
                .cloned()
                .collect();

            if strict_time_filter {
                // Also inspect active cards not yet in lexical candidates if lexical set was small.
                if filtered.is_empty() {
                    let mut temporal_all: Vec<(CardId, f64)> = active
                        .iter()
                        .filter(|card| tq.matches(card.temporal_interval()))
                        .map(|card| (card.id.clone(), 0.001))
                        .collect();
                    temporal_all.sort_by(|a, b| a.0.cmp(&b.0));
                    ranked_candidates = temporal_all;
                } else {
                    ranked_candidates = filtered;
                }
            } else if !filtered.is_empty() {
                // Soft prioritization for natural-language extracted temporal hints:
                // keep temporal matches first, followed by remaining lexical hits so we never
                // drop non-matching multi-session context when a query has an incidental date.
                let matched_set: BTreeSet<String> =
                    filtered.iter().map(|(id, _)| id.clone()).collect();
                let mut reordered = filtered;
                for item in ranked_candidates {
                    if !matched_set.contains(&item.0) {
                        reordered.push(item);
                    }
                }
                ranked_candidates = reordered;
            }
        }

        match tq.order {
            Order::Relevance => {}
            Order::Chronological | Order::ReverseChronological => {
                // Sort the eligible matching candidates chronologically BEFORE choosing the
                // top-`k` cutoff (so e.g. `k = 1` for "most recent orchard" can promote a newer
                // matching session ranked behind an older higher-TF match), while keeping a
                // relevance floor so weak single-token haystack distractors cannot drown out
                // genuinely relevant matches.
                let eligible_len = if ranked_candidates.is_empty() {
                    0
                } else {
                    let top_score = ranked_candidates[0].1;
                    let ratio = if strict_time_filter { 0.50 } else { 0.70 };
                    let cap = if strict_time_filter {
                        ranked_candidates.len()
                    } else {
                        (k * 2).max(4).min(ranked_candidates.len())
                    };
                    let mut n = if top_score <= 0.002 {
                        cap
                    } else {
                        ranked_candidates
                            .iter()
                            .take(cap)
                            .take_while(|(_, s)| *s >= top_score * ratio)
                            .count()
                    };
                    if n < 2 && ranked_candidates.len() >= 2 && top_score > 0.0 {
                        // Ensure a second close lexical match (e.g. two matching sessions with
                        // k = 1) is still eligible when its score is within 50% of top_score.
                        if ranked_candidates[1].1 >= top_score * 0.50 {
                            n = 2;
                        }
                    }
                    n
                };
                if eligible_len > 1 {
                    let rev = tq.order == Order::ReverseChronological;
                    ranked_candidates[..eligible_len].sort_by(|a, b| {
                        let ta = store
                            .get(&a.0)
                            .map(|c| c.observed_at.unix_secs())
                            .unwrap_or(0);
                        let tb = store
                            .get(&b.0)
                            .map(|c| c.observed_at.unix_secs())
                            .unwrap_or(0);
                        let cmp = if rev { tb.cmp(&ta) } else { ta.cmp(&tb) };
                        cmp.then_with(|| a.0.cmp(&b.0))
                    });
                }
            }
        }
    }

    // 5. Always attach active-head preferences via `preferences_for`.
    let mut query_entities: Vec<String> = Vec::new();
    for (cid, _) in ranked_candidates.iter().take(k) {
        if let Some(card) = store.get(cid) {
            query_entities.extend(card.entities.iter().cloned());
            query_entities.extend(card.about.iter().cloned());
        }
    }
    query_entities.extend(raw_terms.iter().cloned());
    let mut attached_prefs = preferences_for(store, &query_entities);
    if attached_prefs.is_empty() {
        // Fallback: attach active user-level preferences even when entities aren't explicitly named.
        attached_prefs = preferences_for(store, &[]);
    }
    // Respect strict time filter if caller explicitly requested one.
    if strict_time_filter
        && let Some(tq) = time_query
        && !tq.is_unconstrained()
    {
        attached_prefs.retain(|pid| {
            store
                .get(pid)
                .is_some_and(|c| tq.matches(c.temporal_interval()))
        });
    }

    // 6. Dedupe by `brain-docid` (`normalize_docid` + `content_hash`) and apply session-chunk
    //    diversity for `CardKind::Session`, while reserving room for attached preferences.
    let mut seen_norm_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_body_hashes: BTreeSet<String> = BTreeSet::new();
    let mut seen_session_cards: BTreeSet<String> = BTreeSet::new();

    // Determine how many attached preferences to guarantee in the top-k result.
    let pref_cap = attached_prefs.len().min(k.div_ceil(2).max(1));
    let mut pref_to_inject: Vec<CardId> = Vec::new();
    let already_in_top_k: BTreeSet<String> = ranked_candidates
        .iter()
        .take(k)
        .map(|(id, _)| id.clone())
        .collect();
    for pid in attached_prefs.into_iter().take(pref_cap) {
        if !already_in_top_k.contains(&pid) {
            pref_to_inject.push(pid);
        }
    }

    let primary_slots = k.saturating_sub(pref_to_inject.len());
    let mut selected_ids: Vec<CardId> = Vec::with_capacity(k);

    for (cid, _) in &ranked_candidates {
        if selected_ids.len() >= primary_slots {
            break;
        }
        let Some(card) = store.get(cid) else {
            continue;
        };
        if !store.is_active(cid) {
            continue;
        }
        if try_select_card(
            card,
            &mut seen_norm_ids,
            &mut seen_body_hashes,
            &mut seen_session_cards,
            true,
        ) {
            selected_ids.push(cid.clone());
        }
    }

    for pid in pref_to_inject {
        if selected_ids.len() >= k {
            break;
        }
        let Some(card) = store.get(&pid) else {
            continue;
        };
        if try_select_card(
            card,
            &mut seen_norm_ids,
            &mut seen_body_hashes,
            &mut seen_session_cards,
            false,
        ) {
            selected_ids.push(pid);
        }
    }

    // If preferences didn't fill all reserved slots (e.g. deduped), backfill from ranked list.
    if selected_ids.len() < k {
        for (cid, _) in &ranked_candidates {
            if selected_ids.len() >= k {
                break;
            }
            let Some(card) = store.get(cid) else {
                continue;
            };
            if !store.is_active(cid) {
                continue;
            }
            if try_select_card(
                card,
                &mut seen_norm_ids,
                &mut seen_body_hashes,
                &mut seen_session_cards,
                true,
            ) {
                selected_ids.push(cid.clone());
            }
        }
    }

    // 7. Collect distinct `session_ids` in rank order and build `context_md` with
    //    `brain-previews::truncate_snippet` across the UTF-16 boundary.
    let mut session_ids: Vec<String> = Vec::new();
    let mut seen_sids: BTreeSet<String> = BTreeSet::new();
    let mut context_md = String::new();

    for (idx, cid) in selected_ids.iter().enumerate() {
        let Some(card) = store.get(cid) else {
            continue;
        };
        if let Some(sid) = &card.session_id
            && !sid.is_empty()
            && seen_sids.insert(sid.clone())
        {
            session_ids.push(sid.clone());
        }
        let body_u16: Vec<u16> = card.body.encode_utf16().collect();
        let preview_u16 = brain_previews::truncate_snippet(&body_u16);
        let snippet = String::from_utf16_lossy(&preview_u16);

        if idx > 0 {
            context_md.push('\n');
        }
        context_md.push_str("### [");
        context_md.push_str(&card.id);
        context_md.push_str("] (");
        context_md.push_str(card.kind.as_str());
        context_md.push_str(", ");
        context_md.push_str(&card.observed_at.format_iso_utc());
        if let Some(sid) = &card.session_id {
            context_md.push_str(", session: ");
            context_md.push_str(sid);
        }
        context_md.push_str(")\n");
        context_md.push_str(&snippet);
        context_md.push('\n');
    }

    Retrieved {
        card_ids: selected_ids,
        session_ids,
        context_md,
    }
}

/// Atomically test all three deduplication keys (`normalize_docid`, `content_hash`, and optional
/// per-session diversity for `CardKind::Session`) before mutating any seen set.
fn try_select_card(
    card: &Card,
    seen_norm_ids: &mut BTreeSet<String>,
    seen_body_hashes: &mut BTreeSet<String>,
    seen_session_cards: &mut BTreeSet<String>,
    enforce_session_dedupe: bool,
) -> bool {
    let norm_id = normalize_docid_str(&card.id);
    let body_hash = content_hash_str(&card.body);
    let session_key = if enforce_session_dedupe && card.kind == CardKind::Session {
        card.session_id.as_deref()
    } else {
        None
    };
    if seen_norm_ids.contains(&norm_id)
        || seen_body_hashes.contains(&body_hash)
        || session_key.is_some_and(|sid| seen_session_cards.contains(sid))
    {
        return false;
    }
    seen_norm_ids.insert(norm_id);
    seen_body_hashes.insert(body_hash);
    if let Some(sid) = session_key {
        seen_session_cards.insert(sid.to_string());
    }
    true
}

/// Rank active cards by title / heading / entity / session-stem match using `brain-title-boost`.
fn rank_title_lane(active: &[&Card], query_tokens: &[String], limit: usize) -> Vec<CardId> {
    if query_tokens.is_empty() {
        return Vec::new();
    }
    let unique_q: BTreeSet<&str> = query_tokens.iter().map(String::as_str).collect();
    let mut scored: Vec<(f64, &str)> = Vec::new();

    for card in active {
        let title_str = card.effective_title();
        let title_u16: Vec<u16> = title_str.encode_utf16().collect();
        let norm_title =
            brain_title_boost::normalize_for_title_match(&title_u16).unwrap_or_default();
        let stem = brain_title_boost::filename_stem(&title_u16).unwrap_or_default();

        let mut entity_norm = String::new();
        for e in card.entities.iter().chain(card.about.iter()) {
            let e_u16: Vec<u16> = e.encode_utf16().collect();
            if let Ok(ne) = brain_title_boost::normalize_for_title_match(&e_u16) {
                entity_norm.push(' ');
                entity_norm.push_str(&ne);
            }
        }

        let mut score = 0.0f64;
        for &tok in &unique_q {
            if norm_title.contains(tok) || stem.contains(tok) {
                score += 1.0;
            }
            if entity_norm.contains(tok) {
                score += 1.5;
            }
        }
        if score > 0.0 {
            scored.push((score, card.id.as_str()));
        }
    }

    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(b.1))
    });
    scored
        .into_iter()
        .take(limit)
        .map(|(_, id)| id.to_string())
        .collect()
}

/// Clean Okapi BM25-lite scorer (`k1 = 1.2`, `b = 0.75`) over active cards.
fn rank_bm25_lane<F>(
    active: &[&Card],
    query_terms: &[String],
    doc_terms_fn: F,
    limit: usize,
) -> Vec<CardId>
where
    F: Fn(&Card) -> Vec<String>,
{
    if query_terms.is_empty() || active.is_empty() {
        return Vec::new();
    }

    let mut q_tf: BTreeMap<&str, usize> = BTreeMap::new();
    for term in query_terms {
        *q_tf.entry(term.as_str()).or_default() += 1;
    }

    let n = active.len() as f64;
    let mut df: HashMap<&str, usize> = HashMap::with_capacity(q_tf.len());
    let mut doc_stats: Vec<(usize, HashMap<&str, usize>)> = Vec::with_capacity(active.len());
    let mut total_len = 0usize;

    for card in active {
        let terms = doc_terms_fn(card);
        let dl = terms.len();
        total_len += dl;
        let mut tf: HashMap<&str, usize> = HashMap::new();
        for tok in &terms {
            if let Some((&q_key, _)) = q_tf.get_key_value(tok.as_str()) {
                *tf.entry(q_key).or_default() += 1;
            }
        }
        for &matched_term in tf.keys() {
            *df.entry(matched_term).or_default() += 1;
        }
        doc_stats.push((dl, tf));
    }

    if df.is_empty() {
        return Vec::new();
    }

    let avgdl = (total_len as f64 / n).max(1.0);
    const K1: f64 = 1.2;
    const B: f64 = 0.75;

    let mut scored: Vec<(f64, &str)> = Vec::new();
    for (card, (dl, tf)) in active.iter().zip(doc_stats.iter()) {
        if tf.is_empty() {
            continue;
        }
        let dl_f = *dl as f64;
        let mut score = 0.0f64;
        for (&term, &doc_count) in tf {
            let doc_freq = df.get(term).copied().unwrap_or(0) as f64;
            let idf = ((n - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
            let tf_f = doc_count as f64;
            let q_boost = 1.0 + ((*q_tf.get(term).unwrap_or(&1) as f64) - 1.0) * 0.25;
            let num = tf_f * (K1 + 1.0);
            let den = tf_f + K1 * (1.0 - B + B * (dl_f / avgdl));
            score += q_boost * idf * (num / den);
        }
        if score > 0.0 {
            scored.push((score, card.id.as_str()));
        }
    }

    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(b.1))
    });
    scored
        .into_iter()
        .take(limit)
        .map(|(_, id)| id.to_string())
        .collect()
}

fn extract_user_turns(body: &str) -> String {
    let mut out = String::new();
    let mut in_user = false;
    for line in body.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("**user:**") {
            in_user = true;
            out.push_str(rest);
            out.push('\n');
        } else if trimmed.starts_with("**assistant:**") || trimmed.starts_with("**system:**") {
            in_user = false;
        } else if in_user {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "a" | "an"
            | "the"
            | "and"
            | "or"
            | "but"
            | "if"
            | "so"
            | "of"
            | "to"
            | "in"
            | "on"
            | "at"
            | "by"
            | "for"
            | "with"
            | "from"
            | "about"
            | "into"
            | "over"
            | "after"
            | "before"
            | "is"
            | "am"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "being"
            | "do"
            | "does"
            | "did"
            | "done"
            | "have"
            | "has"
            | "had"
            | "having"
            | "can"
            | "could"
            | "will"
            | "would"
            | "shall"
            | "should"
            | "may"
            | "might"
            | "must"
            | "i"
            | "me"
            | "my"
            | "mine"
            | "myself"
            | "you"
            | "your"
            | "yours"
            | "we"
            | "our"
            | "us"
            | "he"
            | "him"
            | "his"
            | "she"
            | "her"
            | "it"
            | "its"
            | "they"
            | "them"
            | "their"
            | "this"
            | "that"
            | "these"
            | "those"
            | "what"
            | "which"
            | "who"
            | "whom"
            | "whose"
            | "when"
            | "where"
            | "why"
            | "how"
            | "not"
            | "no"
            | "yes"
            | "there"
            | "here"
            | "then"
            | "than"
            | "just"
            | "very"
            | "also"
            | "only"
            | "some"
            | "any"
            | "all"
            | "more"
            | "most"
            | "other"
            | "such"
            | "own"
            | "same"
            | "too"
            | "as"
            | "up"
            | "down"
            | "out"
            | "off"
            | "back"
            | "again"
            | "tell"
            | "remember"
            | "know"
            | "please"
            | "previously"
            | "earlier"
            | "mentioned"
            | "said"
            | "talked"
            | "user"
            | "assistant"
    )
}

fn tokenize_bm25_raw(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            if (current.len() >= 2 || current.bytes().all(|b| b.is_ascii_digit()))
                && !is_stopword(&current)
            {
                out.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if !current.is_empty()
        && (current.len() >= 2 || current.bytes().all(|b| b.is_ascii_digit()))
        && !is_stopword(&current)
    {
        out.push(current);
    }
    out
}

fn extract_bigrams(tokens: &[String]) -> Vec<String> {
    tokens
        .windows(2)
        .map(|w| format!("{}_{}", w[0], w[1]))
        .collect()
}

/// Lightweight deterministic English suffix stemmer (pure Rust, zero dependencies).
fn light_stem(word: &str) -> String {
    if word.len() < 4 || !word.is_ascii() {
        return word.to_string();
    }
    let mut s = word.to_string();
    if (s.len() >= 6 && s.ends_with("ies")) || (s.len() >= 5 && s.ends_with("ied")) {
        s.truncate(s.len() - 3);
        s.push('y');
    } else if s.len() >= 6 && s.ends_with("ing") {
        s.truncate(s.len() - 3);
        dedupe_trailing_consonant(&mut s);
    } else if s.len() >= 5 && s.ends_with("ed") {
        s.truncate(s.len() - 2);
        dedupe_trailing_consonant(&mut s);
    } else if s.len() >= 5
        && (s.ends_with("shes")
            || s.ends_with("ches")
            || s.ends_with("xes")
            || s.ends_with("zes")
            || s.ends_with("ses"))
    {
        s.truncate(s.len() - 2);
    } else if s.len() >= 4
        && s.ends_with('s')
        && !s.ends_with("ss")
        && !s.ends_with("us")
        && !s.ends_with("is")
    {
        s.pop();
    }
    if s.len() >= 5 && s.ends_with('e') {
        s.pop();
    }
    s
}

fn dedupe_trailing_consonant(s: &mut String) {
    let bytes = s.as_bytes();
    if bytes.len() >= 3 {
        let a = bytes[bytes.len() - 1];
        let b = bytes[bytes.len() - 2];
        if a == b
            && a.is_ascii_alphabetic()
            && !matches!(a, b'a' | b'e' | b'i' | b'o' | b'u' | b'l' | b's')
        {
            s.pop();
        }
    }
}
