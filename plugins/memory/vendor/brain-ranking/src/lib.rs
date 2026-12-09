//! Standalone baseline RRF prototype; no path/title scoring or runtime wiring.
use std::collections::HashMap;

pub const MAX_LISTS: usize = 128;
pub const MAX_HITS: usize = 100_000;
pub const MAX_PATH_UNITS: usize = 65_536;
pub const MAX_TOTAL_PATH_UNITS: usize = 1_048_576;

/// UTF-16 code units, including unpaired surrogates. Never normalize keys.
pub type Path = Vec<u16>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Limit,
    NonFiniteInput,
    InvalidK,
    NonFiniteArithmetic,
}

impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::Limit => "limit",
            Self::NonFiniteInput => "non_finite_input",
            Self::InvalidK => "invalid_k",
            Self::NonFiniteArithmetic => "non_finite_arithmetic",
        }
    }
}

#[derive(Default)]
pub struct Options {
    pub k: Option<f64>,
    pub top_rank_bonus0: Option<f64>,
    pub top_rank_bonus2: Option<f64>,
}

/// The caller retains payloads and selects the first flattened occurrence.
/// `score` is a binary64 value; serialization must preserve its bits.
#[derive(Clone, Copy, Debug)]
pub struct Ranked {
    pub first_occurrence: usize,
    pub score: f64,
}

struct Entry {
    ranked: Ranked,
    best_rank: usize,
}

/// Match the dense-array TS fallback, without callbacks or native dispatch.
/// Refuse invalid inputs/overflow atomically; never return a partial ranking.
pub fn fuse(lists: &[Vec<Path>], weights: &[f64], options: &Options) -> Result<Vec<Ranked>, Error> {
    if lists.len() > MAX_LISTS || weights.len() > MAX_LISTS {
        return Err(Error::Limit);
    }
    let mut hits = 0;
    let mut units = 0;
    for list in lists {
        for path in list {
            hits += 1;
            units += path.len();
            if hits > MAX_HITS || path.len() > MAX_PATH_UNITS || units > MAX_TOTAL_PATH_UNITS {
                return Err(Error::Limit);
            }
        }
    }
    let k = options.k.unwrap_or(60.0);
    let bonus0 = options.top_rank_bonus0.unwrap_or(0.05);
    let bonus2 = options.top_rank_bonus2.unwrap_or(0.02);
    if !k.is_finite()
        || !bonus0.is_finite()
        || !bonus2.is_finite()
        || weights.iter().any(|weight| !weight.is_finite())
    {
        return Err(Error::NonFiniteInput);
    }
    if k <= -1.0 {
        return Err(Error::InvalidK);
    }

    let mut indices: HashMap<&[u16], usize> = HashMap::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut occurrence = 0;
    for (lane, list) in lists.iter().enumerate() {
        let weight = weights.get(lane).copied().unwrap_or(1.0);
        for (rank, path) in list.iter().enumerate() {
            // Keep JS's left-associative k + rank + 1 and accumulation order.
            let contribution = weight / (k + rank as f64 + 1.0);
            if !contribution.is_finite() {
                return Err(Error::NonFiniteArithmetic);
            }
            if let Some(index) = indices.get(path.as_slice()) {
                let entry = &mut entries[*index];
                entry.ranked.score += contribution;
                if !entry.ranked.score.is_finite() {
                    return Err(Error::NonFiniteArithmetic);
                }
                entry.best_rank = entry.best_rank.min(rank);
            } else {
                indices.insert(path.as_slice(), entries.len());
                entries.push(Entry {
                    ranked: Ranked {
                        first_occurrence: occurrence,
                        score: contribution,
                    },
                    best_rank: rank,
                });
            }
            occurrence += 1;
        }
    }
    for entry in &mut entries {
        // Do NOT add +0 for ranks > 2: doing so can destroy negative zero.
        if entry.best_rank == 0 {
            entry.ranked.score += bonus0;
        } else if entry.best_rank <= 2 {
            entry.ranked.score += bonus2;
        }
        if !entry.ranked.score.is_finite() {
            return Err(Error::NonFiniteArithmetic);
        }
    }
    entries.sort_by(|a, b| {
        // Scores are finite. Compare numerically: JS ties +0 and -0, unlike total_cmp.
        b.ranked
            .score
            .partial_cmp(&a.ranked.score)
            .unwrap()
            .then_with(|| a.ranked.first_occurrence.cmp(&b.ranked.first_occurrence))
    });
    Ok(entries.into_iter().map(|entry| entry.ranked).collect())
}
