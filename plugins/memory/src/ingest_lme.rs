//! Deterministic LongMemEval haystack ingester (zero LLM, zero network).
//!
//! Emits one `kind: session` card per haystack session plus deterministic chunk cards
//! via vendored `brain-chunking::chunk_document` (UTF-16 boundary) when a session spans
//! multiple chunks, linking each chunk via `derived_from: [session_card_id]`.

use crate::card::{Card, CardKind, CardStatus};
use crate::store::{MemoryStore, ReadWrite};
use crate::time::parse_timestamp;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct LmeTurn {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LmeItem {
    #[serde(default)]
    pub question_id: String,
    #[serde(default)]
    pub question_type: String,
    #[serde(default)]
    pub question: String,
    #[serde(default)]
    pub question_date: String,
    #[serde(default)]
    pub answer_session_ids: Vec<String>,
    pub haystack_session_ids: Vec<String>,
    pub haystack_dates: Vec<String>,
    pub haystack_sessions: Vec<Vec<LmeTurn>>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct IngestOptions {
    pub chunk_options: brain_chunking::Options,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestSummary {
    pub items_processed: usize,
    pub sessions_ingested: usize,
    pub session_cards_written: usize,
    pub chunk_cards_written: usize,
    pub duplicate_sessions_skipped: usize,
}

/// Load a LongMemEval JSON file (either a single item object or a JSON array of items),
/// optionally filtered to a single `question_id`, and deterministically ingest into `out_dir`.
pub fn ingest_lme_file(
    haystack_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
    question_id_filter: Option<&str>,
    options: IngestOptions,
) -> Result<IngestSummary> {
    let path = haystack_path.as_ref();
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading LongMemEval haystack {}", path.display()))?;
    let trimmed = raw.trim_start();
    let items: Vec<LmeItem> = if trimmed.starts_with('[') {
        serde_json::from_str(&raw)
            .with_context(|| format!("parsing LongMemEval array {}", path.display()))?
    } else {
        let single: LmeItem = serde_json::from_str(&raw)
            .with_context(|| format!("parsing LongMemEval item {}", path.display()))?;
        vec![single]
    };

    let selected: Vec<&LmeItem> = match question_id_filter {
        Some(qid) => {
            let hits: Vec<&LmeItem> = items.iter().filter(|it| it.question_id == qid).collect();
            if hits.is_empty() {
                bail!("question_id `{qid}` not found in {}", path.display());
            }
            hits
        }
        None => items.iter().collect(),
    };

    let mut store = MemoryStore::open_rw(out_dir)?;
    ingest_lme_items(&mut store, &selected, options)
}

/// Ingest one or more parsed LongMemEval items into an open read-write [`MemoryStore`].
pub fn ingest_lme_items(
    store: &mut MemoryStore<ReadWrite>,
    items: &[&LmeItem],
    options: IngestOptions,
) -> Result<IngestSummary> {
    let mut summary = IngestSummary::default();
    let mut seen_sessions: BTreeSet<(String, String)> = BTreeSet::new();

    for item in items {
        if item.haystack_session_ids.len() != item.haystack_dates.len()
            || item.haystack_session_ids.len() != item.haystack_sessions.len()
        {
            bail!(
                "LongMemEval item `{}` has mismatched haystack array lengths (ids={}, dates={}, sessions={})",
                item.question_id,
                item.haystack_session_ids.len(),
                item.haystack_dates.len(),
                item.haystack_sessions.len()
            );
        }
        summary.items_processed += 1;

        for ((sid, raw_date), turns) in item
            .haystack_session_ids
            .iter()
            .zip(item.haystack_dates.iter())
            .zip(item.haystack_sessions.iter())
        {
            if !seen_sessions.insert((sid.clone(), raw_date.clone())) {
                summary.duplicate_sessions_skipped += 1;
                continue;
            }
            let observed_at = parse_timestamp(raw_date).with_context(|| {
                format!(
                    "parsing haystack date `{raw_date}` for session `{sid}` in item `{}`",
                    item.question_id
                )
            })?;
            let body = format_session_markdown(sid, raw_date, turns);
            let session_card_id = Card::generate_id(Some(sid), observed_at, &body);

            let session_card = Card {
                id: session_card_id.clone(),
                kind: CardKind::Session,
                status: CardStatus::Active,
                supersedes: Vec::new(),
                session_id: Some(sid.clone()),
                observed_at,
                valid_from: observed_at,
                valid_to: None,
                entities: Vec::new(),
                about: Vec::new(),
                follows: Vec::new(),
                derived_from: Vec::new(),
                polarity: None,
                title: Some(format!("Session {sid} ({raw_date})")),
                body: body.clone(),
            };

            store.put_card(session_card)?;
            summary.sessions_ingested += 1;
            summary.session_cards_written += 1;

            // Chunk via vendored `brain-chunking` across the UTF-16 boundary.
            let body_u16: Vec<u16> = body.encode_utf16().collect();
            let chunks = brain_chunking::chunk_document(&body_u16, options.chunk_options)
                .with_context(|| format!("chunking session `{sid}`"))?;
            if chunks.len() > 1 {
                for chunk in chunks {
                    let chunk_text = String::from_utf16_lossy(&chunk.text);
                    let chunk_heading = chunk
                        .heading
                        .as_deref()
                        .map(String::from_utf16_lossy)
                        .filter(|h| !h.trim().is_empty());
                    let chunk_id =
                        Card::generate_chunk_id(sid, observed_at, chunk.chunk_index, &chunk_text);
                    let chunk_card = Card {
                        id: chunk_id,
                        kind: CardKind::Session,
                        status: CardStatus::Active,
                        supersedes: Vec::new(),
                        session_id: Some(sid.clone()),
                        observed_at,
                        valid_from: observed_at,
                        valid_to: None,
                        entities: Vec::new(),
                        about: Vec::new(),
                        follows: Vec::new(),
                        derived_from: vec![session_card_id.clone()],
                        polarity: None,
                        title: chunk_heading
                            .or_else(|| Some(format!("Session {sid} chunk {}", chunk.chunk_index))),
                        body: chunk_text,
                    };
                    store.put_card(chunk_card)?;
                    summary.chunk_cards_written += 1;
                }
            }
        }
    }

    Ok(summary)
}

fn format_session_markdown(session_id: &str, raw_date: &str, turns: &[LmeTurn]) -> String {
    let mut out = String::new();
    out.push_str("# Session ");
    out.push_str(session_id);
    out.push_str(" (");
    out.push_str(raw_date);
    out.push_str(")\n\n");
    for (idx, turn) in turns.iter().enumerate() {
        if idx > 0 {
            out.push_str("\n\n");
        }
        out.push_str("**");
        out.push_str(turn.role.trim());
        out.push_str(":** ");
        out.push_str(turn.content.trim());
    }
    out.push('\n');
    out
}
