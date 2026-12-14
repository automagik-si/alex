//! Streaming `StemKey-256` Spin-Loop Detector for `<think>` reasoning early-exit.
//!
//! Uses a deterministic 256-dimensional FNV-1a token + character-trigram hash embedding
//! (`StemKey256`, L2-normalized) over fixed-size reasoning windows. When a completed reasoning
//! window repeats an earlier window in the same turn with cosine similarity `>= cosine_threshold`
//! (default `0.94`) for `consecutive_hits` consecutive windows (default `2`) once
//! `total_think_chars >= min_think_chars`, the detector signals an immediate early-exit so the
//! router drops the runaway upstream SSE stream and finalizes concisely.

use crate::config::SpinLoopConfig;

fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;
    let mut h = OFFSET_BASIS;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

/// 256-dimensional L2-normalized token + char-trigram embedding (`StemKey-256`).
#[derive(Debug, Clone, PartialEq)]
pub struct StemKey256 {
    pub bins: [f64; 256],
}

impl StemKey256 {
    pub fn from_text(raw: &str) -> Self {
        let lower = raw.to_lowercase();
        let mut bins = [0.0f64; 256];
        let mut prev_tok: Option<&str> = None;

        for tok in lower
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|t| !t.is_empty())
        {
            let h = fnv1a_64(tok.as_bytes());
            bins[(h as usize) & 255] += 2.0;

            // Character 3-grams capture paraphrased / near-identical reasoning loops cleanly
            // across ASCII and non-ASCII Unicode tokens without splitting UTF-8 codepoints.
            let char_bounds: Vec<usize> = tok
                .char_indices()
                .map(|(idx, _)| idx)
                .chain(std::iter::once(tok.len()))
                .collect();
            if char_bounds.len() >= 4 {
                for w in char_bounds.windows(4) {
                    let trigram = &tok[w[0]..w[3]];
                    let th = fnv1a_64(trigram.as_bytes());
                    bins[(th as usize) & 255] += 0.5;
                }
            }
            // Adjacent token bigrams distinguish distinct algebraic steps sharing vocabulary.
            if let Some(prev) = prev_tok {
                let mut pair = Vec::with_capacity(prev.len() + 1 + tok.len());
                pair.extend_from_slice(prev.as_bytes());
                pair.push(0x1f);
                pair.extend_from_slice(tok.as_bytes());
                let bh = fnv1a_64(&pair);
                bins[(bh as usize) & 255] += 1.25;
            }
            prev_tok = Some(tok);
        }

        let norm = bins.iter().map(|v| v * v).sum::<f64>().sqrt();
        if norm > 0.0 {
            for v in &mut bins {
                *v /= norm;
            }
        }
        Self { bins }
    }

    pub fn cosine(&self, other: &Self) -> f64 {
        let mut dot = 0.0f64;
        for i in 0..256 {
            dot += self.bins[i] * other.bins[i];
        }
        dot.clamp(-1.0, 1.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SpinLoopDecision {
    Continue,
    Abort {
        max_cosine: f64,
        windows_seen: usize,
        think_chars: usize,
    },
}

/// Stateful per-stream `<think>` spin-loop detector supporting both explicit
/// `reasoning_content` deltas and inline `<think>...</think>` tags in `content`.
#[derive(Debug, Clone)]
pub struct SpinLoopDetector {
    cfg: SpinLoopConfig,
    in_inline_think: bool,
    tag_carry: String,
    window_buf: String,
    history: Vec<StemKey256>,
    consecutive_loop_windows: usize,
    total_think_chars: usize,
    max_cosine_seen: f64,
    aborted: bool,
}

impl SpinLoopDetector {
    pub fn new(cfg: SpinLoopConfig) -> Self {
        Self {
            cfg,
            in_inline_think: false,
            tag_carry: String::new(),
            window_buf: String::new(),
            history: Vec::new(),
            consecutive_loop_windows: 0,
            total_think_chars: 0,
            max_cosine_seen: 0.0,
            aborted: false,
        }
    }

    pub fn max_cosine_seen(&self) -> f64 {
        self.max_cosine_seen
    }

    pub fn total_think_chars(&self) -> usize {
        self.total_think_chars
    }

    pub fn windows_seen(&self) -> usize {
        self.history.len()
    }

    pub fn aborted(&self) -> bool {
        self.aborted
    }

    /// Observe a dedicated reasoning delta (e.g. SGLang / OpenAI `delta.reasoning_content`).
    pub fn push_reasoning_delta(&mut self, delta: &str) -> SpinLoopDecision {
        if !self.cfg.enabled || self.aborted || delta.is_empty() {
            return SpinLoopDecision::Continue;
        }
        self.ingest_think_text(delta)
    }

    /// Observe a standard `delta.content` chunk, extracting only text inside `<think>...</think>`.
    pub fn push_content_delta(&mut self, delta: &str) -> SpinLoopDecision {
        if !self.cfg.enabled || self.aborted || delta.is_empty() {
            return SpinLoopDecision::Continue;
        }
        let mut combined = String::with_capacity(self.tag_carry.len() + delta.len());
        combined.push_str(&self.tag_carry);
        combined.push_str(delta);
        self.tag_carry.clear();

        let mut rest = combined.as_str();
        while !rest.is_empty() {
            if self.in_inline_think {
                if let Some(end_idx) = rest.find("</think>") {
                    let think_slice = &rest[..end_idx];
                    if let SpinLoopDecision::Abort { .. } = self.ingest_think_text(think_slice) {
                        return SpinLoopDecision::Abort {
                            max_cosine: self.max_cosine_seen,
                            windows_seen: self.history.len(),
                            think_chars: self.total_think_chars,
                        };
                    }
                    self.in_inline_think = false;
                    rest = &rest[end_idx + "</think>".len()..];
                } else {
                    // Hold back at most 7 trailing bytes in case `</think>` splits across chunks.
                    let hold = partial_tag_suffix_len(rest, "</think>");
                    let emit_len = rest.len() - hold;
                    if emit_len > 0 {
                        let decision = self.ingest_think_text(&rest[..emit_len]);
                        if matches!(decision, SpinLoopDecision::Abort { .. }) {
                            return decision;
                        }
                    }
                    self.tag_carry.push_str(&rest[emit_len..]);
                    break;
                }
            } else if let Some(start_idx) = rest.find("<think>") {
                self.in_inline_think = true;
                rest = &rest[start_idx + "<think>".len()..];
            } else {
                let hold = partial_tag_suffix_len(rest, "<think>");
                if hold > 0 {
                    self.tag_carry.push_str(&rest[rest.len() - hold..]);
                }
                break;
            }
        }
        SpinLoopDecision::Continue
    }

    fn ingest_think_text(&mut self, text: &str) -> SpinLoopDecision {
        for ch in text.chars() {
            self.window_buf.push(ch);
            self.total_think_chars += 1;
            let buf_chars = self.window_buf.chars().count();
            if buf_chars >= self.cfg.window_chars
                && (ch.is_whitespace() || buf_chars >= self.cfg.window_chars + 32)
            {
                let key = StemKey256::from_text(&self.window_buf);
                self.window_buf.clear();

                let best_cos = self
                    .history
                    .iter()
                    .map(|prev| key.cosine(prev))
                    .fold(0.0f64, f64::max);
                if best_cos > self.max_cosine_seen {
                    self.max_cosine_seen = best_cos;
                }

                if self.total_think_chars >= self.cfg.min_think_chars
                    && best_cos >= self.cfg.cosine_threshold
                {
                    self.consecutive_loop_windows += 1;
                } else {
                    self.consecutive_loop_windows = 0;
                }
                self.history.push(key);

                if self.consecutive_loop_windows >= self.cfg.consecutive_hits {
                    self.aborted = true;
                    return SpinLoopDecision::Abort {
                        max_cosine: self.max_cosine_seen,
                        windows_seen: self.history.len(),
                        think_chars: self.total_think_chars,
                    };
                }
            }
        }
        SpinLoopDecision::Continue
    }
}

fn partial_tag_suffix_len(haystack: &str, tag: &str) -> usize {
    let max_check = (tag.len() - 1).min(haystack.len());
    for len in (1..=max_check).rev() {
        if haystack.is_char_boundary(haystack.len() - len)
            && haystack.ends_with(&tag[..len])
        {
            return len;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_repetitive_think_spin_loop_within_two_windows() {
        let mut det = SpinLoopDetector::new(SpinLoopConfig {
            enabled: true,
            window_chars: 120,
            min_think_chars: 240,
            cosine_threshold: 0.94,
            consecutive_hits: 2,
            action: "cut_and_finalize".into(),
            finalize_max_tokens: 512,
        });

        let loop_unit = "Wait, let me double check the modulo arithmetic for k=7 again because maybe I miscounted the remainder when dividing by 13. ";
        let mut aborted = false;
        // Feed via split inline `<think>` chunks to verify cross-chunk tag handling too.
        assert_eq!(det.push_content_delta("<thi"), SpinLoopDecision::Continue);
        assert_eq!(det.push_content_delta("nk>"), SpinLoopDecision::Continue);
        for _ in 0..10 {
            if let SpinLoopDecision::Abort { max_cosine, .. } = det.push_content_delta(loop_unit) {
                assert!(max_cosine >= 0.94, "expected cos >= 0.94, got {max_cosine}");
                aborted = true;
                break;
            }
        }
        assert!(aborted, "spin loop must abort early");
        assert!(
            det.windows_seen() <= 4,
            "must catch within <=2 repeated windows, saw {}",
            det.windows_seen()
        );
    }

    #[test]
    fn zero_false_positives_on_long_progressive_reasoning() {
        let mut det = SpinLoopDetector::new(SpinLoopConfig {
            enabled: true,
            window_chars: 140,
            min_think_chars: 280,
            cosine_threshold: 0.94,
            consecutive_hits: 2,
            action: "cut_and_finalize".into(),
            finalize_max_tokens: 512,
        });

        let progressive_steps = [
            "Step 1: Parse the input graph adjacency matrix and verify symmetry across all undirected edges before initializing Dijkstra distances. ",
            "Step 2: Push source vertex zero with cost zero onto a binary min-heap and allocate a parent pointer vector for shortest path reconstruction. ",
            "Step 3: During relaxation, ignore stale heap entries whose popped distance exceeds the recorded optimum in the distance array. ",
            "Step 4: Handle disconnected components gracefully by returning negative one when the target vertex remains at sentinel infinity. ",
            "Step 5: Verify integer overflow safety by switching edge weight accumulation from 32-bit signed integers to 64-bit unsigned accumulators. ",
            "Step 6: Write boundary tests covering self-loops, parallel multi-edges with distinct weights, single-node trivial paths, and dense cliques. ",
        ];
        for step in progressive_steps {
            assert_eq!(
                det.push_reasoning_delta(step),
                SpinLoopDecision::Continue,
                "progressive reasoning must NEVER false-trigger spin loop (max_cos={})",
                det.max_cosine_seen()
            );
        }
        assert!(!det.aborted());
    }

    #[test]
    fn preserves_single_char_math_vars_digits_and_unicode_tokens() {
        // Distinct single-letter variables & single-digit numbers must remain distinguishable!
        let step_a = StemKey256::from_text("Check x = 1, y = 2, z = 3 so a + b = 5 and k = 7.");
        let step_b = StemKey256::from_text("Check p = 4, q = 6, r = 8 so m + n = 9 and t = 0.");
        let cos_ab = step_a.cosine(&step_b);
        assert!(
            cos_ab < 0.75,
            "single-char variables/digits must keep distinct math steps well separated, got cos={cos_ab}"
        );

        // Non-ASCII Unicode (Greek math symbols & CJK) must produce non-zero, distinct embeddings.
        let greek_a = StemKey256::from_text("设 α = 1, β = 2, 计算 π + θ 的余数");
        let greek_b = StemKey256::from_text("设 γ = 3, δ = 4, 证明 λ × ω 的下界");
        assert!(
            greek_a.cosine(&greek_a) > 0.99,
            "non-ASCII Unicode text must produce non-zero normalized embedding"
        );
        let cos_greek = greek_a.cosine(&greek_b);
        assert!(
            cos_greek < 0.75,
            "distinct Unicode reasoning steps must stay distinguishable, got cos={cos_greek}"
        );

        // Repetitive Unicode reasoning loop must still be caught cleanly.
        let mut det = SpinLoopDetector::new(SpinLoopConfig {
            enabled: true,
            window_chars: 60,
            min_think_chars: 120,
            cosine_threshold: 0.94,
            consecutive_hits: 2,
            action: "cut_and_finalize".into(),
            finalize_max_tokens: 256,
        });
        let unicode_loop = "等等，让我重新检查 α 与 β 在模 7 下的余数计算结果是否正确。 ";
        let mut aborted = false;
        for _ in 0..10 {
            if matches!(det.push_reasoning_delta(unicode_loop), SpinLoopDecision::Abort { .. }) {
                aborted = true;
                break;
            }
        }
        assert!(aborted, "repetitive Unicode spin loop must still abort");
    }
}
