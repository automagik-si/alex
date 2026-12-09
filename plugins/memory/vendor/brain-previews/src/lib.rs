//! Standalone UTF-16 preview helpers; no shipped integration.

mod sample;

pub use sample::printable_sample;

pub const SNIPPET_MAX_UNITS: usize = 280;
pub const MAX_INPUT_UNITS: usize = 65_536;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Match recall.ts's private truncateSnippet without repairing split surrogates.
pub fn truncate_snippet(content: &[u16]) -> Vec<u16> {
    let mut preview = content[..content.len().min(SNIPPET_MAX_UNITS)].to_vec();
    if content.len() > SNIPPET_MAX_UNITS {
        preview.push(0x2026);
    }
    preview
}
