//! Pure standalone candidate for src/lib/docid.ts, taking JS UTF-16 code units.
//! No product attachment, I/O, Unicode normalization or collision-safety claim.
use sha2::{Digest, Sha256};

/// Full lowercase SHA-256 of the original JS string's UTF-8 representation.
/// Each unpaired surrogate is encoded as U+FFFD, as with createHash.update(str).
pub fn content_hash(content: &[u16]) -> String {
    let mut hash = Sha256::new();
    let mut buffer = [0; 4];
    for decoded in char::decode_utf16(content.iter().copied()) {
        let scalar = decoded.unwrap_or(char::REPLACEMENT_CHARACTER);
        hash.update(scalar.encode_utf8(&mut buffer).as_bytes());
    }
    format!("{:x}", hash.finalize())
}

/// First six lowercase hex characters of content_hash, with no input changes.
/// This truncation is TS behavior, not a uniqueness or collision guarantee.
pub fn generate_docid(content: &[u16]) -> String {
    content_hash(content)[..6].to_owned()
}

// ECMAScript WhiteSpace + LineTerminator, not Rust's Unicode whitespace class.
fn js_whitespace(unit: u16) -> bool {
    matches!(unit, 9..=13 | 0x20 | 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000 | 0xfeff)
}

/// Trim once, remove one matching ASCII quote pair, then one leading ASCII #.
/// Preserve remaining code units, including whitespace and unpaired surrogates.
pub fn normalize_docid(input: &[u16]) -> Vec<u16> {
    let start = input
        .iter()
        .position(|unit| !js_whitespace(*unit))
        .unwrap_or(input.len());
    let end = input
        .iter()
        .rposition(|unit| !js_whitespace(*unit))
        .map_or(start, |i| i + 1);
    let mut normalized = &input[start..end];
    if let (Some(first), Some(last)) = (normalized.first(), normalized.last())
        && matches!(*first, 34 | 39)
        && first == last
    {
        // JS slice(1, -1) also returns empty for a single quote code unit.
        normalized = if normalized.len() == 1 {
            &[]
        } else {
            &normalized[1..normalized.len() - 1]
        };
    }
    if normalized.first() == Some(&35) {
        normalized = &normalized[1..];
    }
    normalized.to_vec()
}
