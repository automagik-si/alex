//! Deterministic canonical binary framing (`canon(x)`) and domain-separated SHA3-256 Merkle trees.
//!
//! Every signed payload, hash input, AEAD AAD, and SP 800-56C `FixedInfo` is framed as a
//! tagged length-prefixed binary sequence (`u16be tag || u32be len || bytes`) — eliminating all
//! ambiguity from JSON whitespace, field order, or serializer drift (Lab Job 44 L1 / L10).

use sha3::{Digest, Sha3_256};

/// Deterministic tagged binary encoder (`u16be tag || u32be len || payload`).
#[derive(Default)]
pub struct CanonEncoder {
    buf: Vec<u8>,
}

impl CanonEncoder {
    pub fn new(domain: &str) -> Self {
        let mut enc = Self {
            buf: Vec::with_capacity(128),
        };
        enc.field_str(0x0000, domain);
        enc
    }

    pub fn field_bytes(&mut self, tag: u16, bytes: &[u8]) {
        self.buf.extend_from_slice(&tag.to_be_bytes());
        let len: u32 = bytes
            .len()
            .try_into()
            .expect("canonical field exceeds u32::MAX");
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(bytes);
    }

    pub fn field_str(&mut self, tag: u16, s: &str) {
        self.field_bytes(tag, s.as_bytes());
    }

    pub fn field_opt_str(&mut self, tag: u16, opt: Option<&str>) {
        match opt {
            Some(s) => {
                let mut payload = Vec::with_capacity(1 + s.len());
                payload.push(1);
                payload.extend_from_slice(s.as_bytes());
                self.field_bytes(tag, &payload);
            }
            None => self.field_bytes(tag, &[0]),
        }
    }

    pub fn field_u64(&mut self, tag: u16, v: u64) {
        self.field_bytes(tag, &v.to_be_bytes());
    }

    pub fn field_u32(&mut self, tag: u16, v: u32) {
        self.field_bytes(tag, &v.to_be_bytes());
    }

    pub fn field_bool(&mut self, tag: u16, v: bool) {
        self.field_bytes(tag, &[u8::from(v)]);
    }

    pub fn field_str_list(&mut self, tag: u16, items: &[String]) {
        let mut inner = Vec::new();
        let count: u32 = items.len().try_into().expect("list exceeds u32::MAX");
        inner.extend_from_slice(&count.to_be_bytes());
        for item in items {
            let b = item.as_bytes();
            let len: u32 = b.len().try_into().expect("item exceeds u32::MAX");
            inner.extend_from_slice(&len.to_be_bytes());
            inner.extend_from_slice(b);
        }
        self.field_bytes(tag, &inner);
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Compute a 32-byte `SHA3-256` digest.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

/// Compute a domain-separated `SHA3-256` Merkle root over an ordered slice of 32-byte leaf digests.
///
/// - Empty set: `SHA3-256(b"alex-vault.merkle.empty.v1")`
/// - Leaf node: `SHA3-256(0x00 || leaf_digest)`
/// - Inner node: `SHA3-256(0x01 || left || right)` (odd trailing node is promoted directly,
///   avoiding duplicate-sibling malleability).
pub fn merkle_root_sha3_256(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return sha3_256(b"alex-vault.merkle.empty.v1");
    }
    let mut level: Vec<[u8; 32]> = leaves
        .iter()
        .map(|leaf| {
            let mut h = Sha3_256::new();
            h.update([0x00]);
            h.update(leaf);
            h.finalize().into()
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                let mut h = Sha3_256::new();
                h.update([0x01]);
                h.update(level[i]);
                h.update(level[i + 1]);
                next.push(h.finalize().into());
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canon_framing_is_injective_across_field_boundaries() {
        let mut a = CanonEncoder::new("test");
        a.field_str(1, "ab");
        a.field_str(2, "c");

        let mut b = CanonEncoder::new("test");
        b.field_str(1, "a");
        b.field_str(2, "bc");

        assert_ne!(a.into_bytes(), b.into_bytes());
    }

    #[test]
    fn merkle_root_detects_any_modification_addition_or_deletion() {
        let l1 = sha3_256(b"entry-1");
        let l2 = sha3_256(b"entry-2");
        let l3 = sha3_256(b"entry-3");
        let r12 = merkle_root_sha3_256(&[l1, l2]);
        let r123 = merkle_root_sha3_256(&[l1, l2, l3]);
        let r1 = merkle_root_sha3_256(&[l1]);
        assert_ne!(r12, r123);
        assert_ne!(r12, r1);
        assert_ne!(r1, merkle_root_sha3_256(&[]));
    }
}
