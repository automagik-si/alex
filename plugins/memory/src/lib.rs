//! `alex-memory`: Zero-Postgres local knowledge & episodic memory plugin.
//!
//! Architecture invariants:
//! - 0 B Core bloat: no `alex-*` core crate depends on `alex-memory`.
//! - Zero Postgres crates, zero `ring`, zero network calls, zero YAML crate, zero date crate.
//! - Vendored pure-Rust UTF-16 `brain-*` helpers (`brain-chunking`, `brain-docid`,
//!   `brain-ranking`, `brain-title-boost`, `brain-previews`), relicensed Apache-2.0.
//! - Compile-time read-only seal: [`MemoryStore<ReadOnly>`] exposes no write path.

pub mod card;
pub mod dag;
pub mod ingest_lme;
pub mod prefs;
pub mod query;
pub mod store;
pub mod time;
pub mod vector;

pub use card::{
    Card, CardId, CardKind, CardParseError, CardStatus, EntityId, Polarity, content_hash_str,
    normalize_docid_str, short_docid_str, validate_card_id,
};
pub use dag::{DagIndex, DagIssue, EdgeKind, aggregate_by_entity, two_hop};
pub use ingest_lme::{
    IngestOptions, IngestSummary, LmeItem, LmeTurn, ingest_lme_file, ingest_lme_items,
};
pub use prefs::preferences_for;
pub use query::{Retrieved, retrieve, retrieve_with_time_query};
pub use store::{
    FileParseError, FsckReport, MemoryStore, ReadOnly, ReadWrite, SupersedeFault, atomic_write,
    fsck_dir,
};
pub use time::{
    Instant, Interval, Order, Rel, TimeQuery, Weekday, civil_from_days, days_from_civil,
    days_in_month, delta_days, extract_time_query, is_leap_year, parse_timestamp, resolve_relative,
};
pub use vector::{
    AXMK_HEADER_BYTES, AXMK_MAGIC, AXMK_ROW_ALIGN, AXMK_VERSION, BruteF16, DTYPE_BIT, DTYPE_F16,
    DTYPE_I8, NullIndex, VectorIndex, f16_to_f32, f32_to_f16, parse_model_digest_hex,
    write_axmk_f16, write_axmk_f16_raw,
};
