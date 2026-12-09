//! Standalone candidate for the current TS chunker, operating on UTF-16 units.
//! Output slices may contain lone surrogates; never convert them through UTF-8.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Options {
    pub max_chars: usize,
    pub overlap_chars: usize,
    pub window_chars: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_chars: 3600,
            overlap_chars: 540,
            window_chars: 800,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Chunk {
    pub text: Vec<u16>,
    pub pos: usize,
    pub heading: Option<Vec<u16>>,
    pub chunk_index: usize,
    pub token_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    InvalidOptions,
    LoneSurrogateInput,
}

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidOptions => {
                "options require positive safe integers max/window and 0 <= overlap < max"
            }
            Self::LoneSurrogateInput => {
                "lone-surrogate input is outside the agreed valid-Unicode input scope"
            }
        })
    }
}
impl std::error::Error for InputError {}

/// Preserve actual TS behavior, including its fast path, UTF-16 slicing, fence
/// fallback, greedy heading whitespace and overlap progress rule.
pub fn chunk_document(text: &[u16], options: Options) -> Result<Vec<Chunk>, InputError> {
    if options.max_chars == 0
        || options.window_chars == 0
        || options.max_chars as u64 > MAX_SAFE_INTEGER
        || options.window_chars as u64 > MAX_SAFE_INTEGER
        || options.overlap_chars >= options.max_chars
    {
        return Err(InputError::InvalidOptions);
    }
    if char::decode_utf16(text.iter().copied()).any(|unit| unit.is_err()) {
        return Err(InputError::LoneSurrogateInput);
    }
    if text.len() <= options.max_chars {
        return Ok(vec![make_chunk(text, 0, 0)]);
    }
    let breaks = break_points(text);
    let fences = code_fences(text);
    let mut chunks = Vec::new();
    let mut pos = 0;
    while pos < text.len() {
        let target = pos.saturating_add(options.max_chars).min(text.len());
        let mut end = target;
        if end < text.len() {
            let cut = best_cutoff(&breaks, target, options.window_chars, &fences);
            if cut > pos && cut <= target {
                end = cut;
            }
        }
        if end <= pos {
            end = target;
        }
        chunks.push(make_chunk(&text[pos..end], pos, chunks.len()));
        if end >= text.len() {
            break;
        }
        let next = end.saturating_sub(options.overlap_chars);
        pos = if next <= pos { end } else { next };
    }
    Ok(chunks)
}

fn make_chunk(text: &[u16], pos: usize, index: usize) -> Chunk {
    Chunk {
        text: text.to_vec(),
        pos,
        heading: extract_heading(text),
        chunk_index: index,
        token_count: text.len().div_ceil(4),
    }
}

fn insert(breaks: &mut BTreeMap<usize, u32>, pos: usize, score: u32) {
    let old = breaks.entry(pos).or_default();
    if score > *old {
        *old = score;
    }
}

fn literal_matches(text: &[u16], pattern: &[u16]) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut i = 0;
    while i + pattern.len() <= text.len() {
        if text[i..].starts_with(pattern) {
            positions.push(i);
            i += pattern.len(); // JS global regex matches are non-overlapping.
        } else {
            i += 1;
        }
    }
    positions
}

fn break_points(text: &[u16]) -> Vec<(usize, u32)> {
    let mut seen = BTreeMap::new();
    for (hashes, score) in [(1, 100), (2, 90), (3, 80), (4, 70)] {
        let mut pattern = vec![10];
        pattern.extend(std::iter::repeat_n(35, hashes));
        for pos in literal_matches(text, &pattern) {
            // Every scored heading pattern rejects an additional hash.
            if text.get(pos + hashes + 1) != Some(&35) {
                insert(&mut seen, pos, score);
            }
        }
    }
    for (pattern, score) in [
        (&[10, 96, 96, 96][..], 80),
        (&[10, 10, 45, 45, 45, 10][..], 75),
        (&[10, 10][..], 60),
    ] {
        for pos in literal_matches(text, pattern) {
            insert(&mut seen, pos, score);
        }
    }
    seen.into_iter().collect()
}

fn code_fences(text: &[u16]) -> Vec<(usize, usize)> {
    let mut regions = Vec::new();
    let mut start = None;
    for pos in literal_matches(text, &[10, 96, 96, 96]) {
        if let Some(open) = start.take() {
            regions.push((open, pos + 4));
        } else {
            start = Some(pos);
        }
    }
    if let Some(open) = start {
        regions.push((open, text.len()));
    }
    regions
}

fn best_cutoff(
    breaks: &[(usize, u32)],
    target: usize,
    window: usize,
    fences: &[(usize, usize)],
) -> usize {
    let start = target.saturating_sub(window);
    let mut best_score = -1.0;
    let mut best = target;
    for &(pos, score) in breaks {
        if pos < start {
            continue;
        }
        if pos > target {
            break;
        }
        if fences.iter().any(|&(a, b)| pos > a && pos < b) {
            continue;
        }
        let normalized = (target - pos) as f64 / window as f64;
        let multiplier = 1.0 - normalized * normalized * 0.7;
        let final_score = score as f64 * multiplier;
        if final_score > best_score {
            best_score = final_score;
            best = pos;
        }
    }
    best
}

fn line_terminator(unit: u16) -> bool {
    matches!(unit, 10 | 13 | 0x2028 | 0x2029)
}

// ECMAScript WhiteSpace + LineTerminator, not Rust's different Unicode class.
fn whitespace(unit: u16) -> bool {
    matches!(unit, 9..=13 | 0x20 | 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000 | 0xfeff)
}

fn extract_heading(text: &[u16]) -> Option<Vec<u16>> {
    for start in 0..text.len() {
        if (start != 0 && !line_terminator(text[start - 1])) || text[start] != 35 {
            continue;
        }
        let mut after_hash = start;
        while after_hash < text.len() && text[after_hash] == 35 {
            after_hash += 1;
        }
        if after_hash - start > 6 || !text.get(after_hash).is_some_and(|u| whitespace(*u)) {
            continue;
        }
        let mut capture = after_hash;
        while capture < text.len() && whitespace(text[capture]) {
            capture += 1;
        }
        // Greedy \s+ may cross newlines. If it consumed the whole remainder,
        // backtrack for .+ while still leaving at least one whitespace unit.
        if capture == text.len() {
            let Some(backtrack) = (after_hash + 1..capture)
                .rev()
                .find(|i| !line_terminator(text[*i]))
            else {
                continue;
            };
            capture = backtrack;
        }
        let end = (capture..text.len())
            .find(|i| line_terminator(text[*i]))
            .unwrap_or(text.len());
        let mut left = capture;
        let mut right = end;
        while left < right && whitespace(text[left]) {
            left += 1;
        }
        while right > left && whitespace(text[right - 1]) {
            right -= 1;
        }
        return Some(text[left..right].to_vec());
    }
    None
}
