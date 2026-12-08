//! Character-offset helpers shared across `belt`, `detect`, `combine`, and `tag`.
//!
//! All detections inside `alex-dataguard` use **character offsets** (`0..=chars().count()`) so
//! Tier-1 regex spans and Tier-2 model verbatim spans compose cleanly on multi-byte PT-BR UTF-8.

/// Map every byte index `0..=text.len()` to its character index.
pub fn byte_to_char_map(text: &str) -> Vec<usize> {
    let mut map = vec![0usize; text.len() + 1];
    let mut ci = 0usize;
    for (bi, ch) in text.char_indices() {
        let next = bi + ch.len_utf8();
        for slot in &mut map[bi..next] {
            *slot = ci;
        }
        ci += 1;
    }
    map[text.len()] = ci;
    map
}

/// Slice `text` by `[cs..ce)` character offsets.
pub fn char_slice(text: &str, cs: usize, ce: usize) -> String {
    text.chars().skip(cs).take(ce.saturating_sub(cs)).collect()
}

/// Find all exact non-overlapping occurrences of `needle` inside `text`, returned as character spans.
pub fn find_verbatim_char_spans(text: &str, needle: &str) -> Vec<(usize, usize)> {
    if needle.is_empty() {
        return Vec::new();
    }
    let map = byte_to_char_map(text);
    let mut spans = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find(needle) {
        let bs = search_from + rel;
        let be = bs + needle.len();
        spans.push((map[bs], map[be]));
        search_from = be;
    }
    spans
}
