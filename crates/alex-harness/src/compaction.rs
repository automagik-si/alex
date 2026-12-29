//! Continuous-context, KV-prefix-safe compaction (Lab Job 37 P0-4/P0-5 + LangWatch 287k-call study):
//! - **Append-only until compaction (`P0-4`):** Images are NEVER folded mid-run between compactions;
//!   older PNGs are folded strictly inside compaction events so RadixAttention stays 99-100% warm.
//! - **Stage 2 FIRST with 30K–60K Verbatim Tail (`P0-5` + Continuous Context Feel):** On the first
//!   compaction trigger (78% window or HTTP 400 overflow), ask the model (with `ThinkingLevel::Off`,
//!   `temp=0.0`, no tools) for `<analysis>` (stripped!) + dense 9-tag `<state_snapshot>` XML while
//!   keeping a token-budgeted verbatim recent tail (30K–60K tokens on 128K–256K+ windows, avoiding
//!   the 2.37x post-compaction correction spike of digest-only compaction while landing at b ≈ 0.30
//!   with R ≈ 0.63 prefill efficiency vs R ≈ 5.0 for Stage-1-first).
//! - **Stage 1 Fallback ONLY (`stage1_prune_p_t4`):** Invoked only when Stage 2 cannot fold (too few
//!   messages) or cannot reduce below target budget. Tool truncation slices strictly by UTF-8 byte
//!   budgets so multibyte CJK/emoji outputs are 100% idempotent (`U7`).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use alex_agentd::alex_llm::{
    AlexLlmClient, ChatMessage, ContentPart, RequestOverrides, StreamTurnOpts, ThinkingLevel, ToolDef,
    estimate_messages_tokens,
};
use serde_json::Value;

use crate::prompt::REATTACH_BOUNDARY;

const MAX_LIVE_PNGS: usize = 8;
const KEEP_PNGS_ON_CAP: usize = 3;
const MAX_SNAPSHOT_CHARS: usize = 12_000;
const MIN_SNAPSHOT_CHARS: usize = 40;
const MAX_COMPRESSION_INPUT_CHARS: usize = 24_000;
const STAGE1_TOOL_TRIGGER_BYTES: usize = 1_200;
const STAGE1_TOOL_HEAD_BYTES: usize = 500;
const STAGE1_TOOL_TAIL_BYTES: usize = 400;

/// Calibrated Radix-Native Compaction constants (grounded in live `pro6000-br1:8000` 262K
/// FP4 KV calibration, `automagik-si/alexandria#46`):
/// - Warm Radix prefix (`>=90%` hit) + low GPU KV pressure (`<0.50`): defer up to 90% of W
///   (`~236K` @ 262K, where measured accuracy is 100%, warm hit 99.3%, TTFT 0.58s, cost flat).
/// - Warm Radix prefix (`>=90%` hit) without gateway pressure header: defer conservatively to 85%.
/// - Standard middle band / unknown hit: 78% of W (existing proactive baseline).
/// - Already evicted / cold prefix (`<30%` hit) OR high GPU KV pressure (`>=0.70`): compact early
///   at 60% of W (no warm prefix left to protect, or cooperatively releasing Radix blocks).
/// - Pre-warm trigger: spawn async background warm-fork + `max_tokens=1` Radix pre-warm at 80%
///   of the active threshold so post-compaction turn 1 lands warm with zero wall-clock stall.
pub const RADIX_WARM_HIT_PCT: f64 = 90.0;
pub const RADIX_COLD_EVICTED_HIT_PCT: f64 = 30.0;
pub const RADIX_LOW_KV_PRESSURE: f64 = 0.50;
pub const RADIX_HIGH_KV_PRESSURE: f64 = 0.70;
pub const RADIX_DEFER_LOW_PRESSURE_PCT: u64 = 90;
pub const RADIX_DEFER_NO_PRESSURE_PCT: u64 = 85;
pub const RADIX_STANDARD_PCT: u64 = 78;
pub const RADIX_EARLY_RELIEF_PCT: u64 = 60;
pub const RADIX_PREWARM_RATIO_PCT: u64 = 80;
/// Minimum allowed explicit `--compact-at-tokens` ceiling so misconfiguration cannot thrash.
pub const COMPACTION_MIN_CAP_TOKENS: u64 = 16_384;
const WARM_FORK_HEADROOM_TOKENS: u64 = 2_800;

/// Operating zone chosen by [`decide_radix_compaction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadixCompactionZone {
    WarmDeferred,
    Standard,
    ColdEvicted,
    HighKvPressure,
}

impl RadixCompactionZone {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WarmDeferred => "warm_deferred",
            Self::Standard => "standard",
            Self::ColdEvicted => "cold_evicted",
            Self::HighKvPressure => "high_kv_pressure",
        }
    }
}

/// Live telemetry input for Radix-native compaction decisions.
#[derive(Debug, Clone, Copy, Default)]
pub struct RadixCompactionInput {
    pub est_tokens: u64,
    pub context_window: u32,
    pub message_count: usize,
    /// Last turn's observed Radix KV cache hit percentage (`0.0..=100.0`), if measured.
    pub last_kv_hit_pct: Option<f64>,
    /// Last turn's gateway `x-alex-kv-pressure` (`0.0..=1.0`), if advertised.
    pub last_kv_pressure: Option<f64>,
}

/// Actionable decision produced by [`decide_radix_compaction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadixCompactionDecision {
    pub should_compact: bool,
    pub should_prewarm: bool,
    /// When `true`, summarize via warm-prefix fork (`tools` byte-identical, `tool_choice="auto"`)
    /// so SGLang RadixAttention hits ~99% instead of paying cold prefill. When `false` (prefix
    /// already evicted/cold), skip full-history prefill and use the compact isolated summarizer.
    pub prefer_warm_fork: bool,
    pub zone: RadixCompactionZone,
    pub threshold_pct: u64,
    pub threshold_tokens: u64,
}

impl RadixCompactionDecision {
    pub fn reason_label(&self) -> &'static str {
        match self.zone {
            RadixCompactionZone::WarmDeferred => "radix warm-deferred ceiling",
            RadixCompactionZone::Standard => "proactive 78% threshold",
            RadixCompactionZone::ColdEvicted => "radix cold-evicted early compact",
            RadixCompactionZone::HighKvPressure => "radix high-kv-pressure cooperative compact",
        }
    }
}

/// Pure, calibrated 3-zone Radix-native compaction trigger (`automagik-si/alexandria#46`).
pub fn decide_radix_compaction(obs: &RadixCompactionInput) -> RadixCompactionDecision {
    decide_radix_compaction_with_cap(obs, None)
}

/// Same calibrated 3-zone trigger as [`decide_radix_compaction`], with an optional explicit
/// `--compact-at-tokens` ceiling so 262K windows can proactively compact at e.g. 100K–120K.
pub fn decide_radix_compaction_with_cap(
    obs: &RadixCompactionInput,
    compact_at_tokens: Option<u64>,
) -> RadixCompactionDecision {
    let w = obs.context_window as u64;
    let high_pressure = obs.last_kv_pressure.is_some_and(|p| p >= RADIX_HIGH_KV_PRESSURE);
    let cold_evicted = obs.last_kv_hit_pct.is_some_and(|h| h < RADIX_COLD_EVICTED_HIT_PCT);
    let warm_hit = obs.last_kv_hit_pct.is_some_and(|h| h >= RADIX_WARM_HIT_PCT);
    let low_pressure = obs.last_kv_pressure.is_some_and(|p| p < RADIX_LOW_KV_PRESSURE);

    let (zone, threshold_pct, prefer_warm_fork) = if high_pressure {
        (RadixCompactionZone::HighKvPressure, RADIX_EARLY_RELIEF_PCT, !cold_evicted)
    } else if cold_evicted {
        (RadixCompactionZone::ColdEvicted, RADIX_EARLY_RELIEF_PCT, false)
    } else if warm_hit && low_pressure {
        (RadixCompactionZone::WarmDeferred, RADIX_DEFER_LOW_PRESSURE_PCT, true)
    } else if warm_hit && obs.last_kv_pressure.is_none() {
        (RadixCompactionZone::WarmDeferred, RADIX_DEFER_NO_PRESSURE_PCT, true)
    } else {
        (RadixCompactionZone::Standard, RADIX_STANDARD_PCT, true)
    };

    let mut threshold_tokens = (w.saturating_mul(threshold_pct)) / 100;
    if let Some(cap) = compact_at_tokens
        && cap > 0
    {
        threshold_tokens = threshold_tokens.min(cap.max(COMPACTION_MIN_CAP_TOKENS));
    }
    let prewarm_tokens = (threshold_tokens.saturating_mul(RADIX_PREWARM_RATIO_PCT)) / 100;
    let enough_msgs = obs.message_count > 6;
    let should_compact = enough_msgs && obs.est_tokens >= threshold_tokens && threshold_tokens > 0;
    let should_prewarm =
        enough_msgs && !should_compact && obs.est_tokens >= prewarm_tokens && prewarm_tokens > 0;

    RadixCompactionDecision {
        should_compact,
        should_prewarm,
        prefer_warm_fork,
        zone,
        threshold_pct,
        threshold_tokens,
    }
}

/// Optional Radix-native hints passed into [`compact_messages_radix_async`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RadixCompactOpts<'a> {
    /// Session identifier (`X-Alex-Session-ID`) pinning warm-fork summarization to the live replica.
    pub session_id: Option<&'a str>,
    /// Whether to try warm-prefix fork summarization before falling back to isolated summarization.
    pub prefer_warm_fork: bool,
}

/// Pre-summarized and Radix-pre-warmed compaction snapshot ready to splice in `0 ms` wall time.
#[derive(Debug, Clone)]
pub struct PrewarmedCompaction {
    pub prefix_len: usize,
    pub tail_start: usize,
    pub built_at_msg_len: usize,
    pub summary_messages: Vec<ChatMessage>,
    pub stage_label: &'static str,
}

/// Compute the verbatim recent-tail token budget retained across Stage-2 compaction (Lab Job 38):
/// - Proactive compaction on >=100K windows keeps ~23% of W clamped to `[30_000, 60_000]`
///   (`~30K` at 131K -> R ≈ 0.56, `~45K` at 196K -> R ≈ 0.50, `60K` at 262K -> R ≈ 0.48),
///   giving a continuous context feel without compaction-ratio thrash.
/// - Proactive compaction on smaller windows keeps 23% of W.
/// - Emergency HTTP 400 overflow recovery (`force_fold`) keeps 15% of W (capped at 24K).
pub fn compute_verbatim_tail_budget(context_window: u32, force_fold: bool) -> u64 {
    let w = context_window as u64;
    if force_fold {
        ((w * 15) / 100).min(24_000)
    } else if w >= 100_000 {
        ((w * 23) / 100).clamp(30_000, 60_000)
    } else {
        (w * 23) / 100
    }
}

fn slice_utf8_prefix_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let cut = s.floor_char_boundary(max_bytes);
    &s[..cut]
}

fn slice_utf8_suffix_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

/// Enforce the live image working-set cap: if >8 PNG parts OR estimated PNG tokens > 20% of
/// `context_window`, keep the 3 newest PNG parts intact and fold older PNGs into compact stubs.
pub fn enforce_image_working_set(messages: &mut [ChatMessage], context_window: u32) -> usize {
    let mut locations: Vec<(usize, usize, u64)> = Vec::new();
    let mut total_png_tokens = 0u64;
    for (mi, msg) in messages.iter().enumerate() {
        if let ChatMessage::User { parts } = msg {
            for (pi, part) in parts.iter().enumerate() {
                if let ContentPart::ImagePng { width, height, .. } = part {
                    let toks = ((*width as u64).div_ceil(32) * (*height as u64).div_ceil(32)).clamp(64, 4_096);
                    total_png_tokens = total_png_tokens.saturating_add(toks);
                    locations.push((mi, pi, toks));
                }
            }
        }
    }

    let token_budget = (context_window as u64 * 20) / 100;
    if locations.len() <= MAX_LIVE_PNGS && total_png_tokens <= token_budget {
        return 0;
    }
    if locations.len() <= KEEP_PNGS_ON_CAP {
        return 0;
    }

    let drop_count = locations.len() - KEEP_PNGS_ON_CAP;
    let mut folded = 0usize;
    for (mi, pi, _) in locations.into_iter().take(drop_count) {
        if let ChatMessage::User { parts } = &mut messages[mi]
            && let Some(ContentPart::ImagePng { sha256, width, height, .. }) = parts.get_mut(pi)
        {
            let short = &sha256[..sha256.len().min(12)];
            *parts.get_mut(pi).unwrap() = ContentPart::Text(format!(
                "[earlier PNG checkpoint ({width}x{height}, sha256={short}) folded to stay within image working-set cap; re-open with view_image or zoom_image if needed]"
            ));
            folded += 1;
        }
    }
    folded
}

/// Normalize a workspace file path lexically using native `std::path::Path` components
/// (matching `tools.rs` path resolution), collapsing `.`, redundant separators, and `dir/..`
/// while strictly preserving native filename distinctions (such as spaces and, on Unix,
/// literal backslashes).
fn normalize_read_path(raw: &str) -> PathBuf {
    let mut out = PathBuf::new();
    let mut has_root = false;
    let mut normal_depth = 0usize;
    for comp in Path::new(raw).components() {
        match comp {
            Component::Prefix(p) => {
                out.push(p.as_os_str());
                has_root = true;
            }
            Component::RootDir => {
                out.push(comp.as_os_str());
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if normal_depth > 0 {
                    out.pop();
                    normal_depth -= 1;
                } else if !has_root {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(s) => {
                out.push(s);
                normal_depth += 1;
            }
        }
    }
    out
}

/// Parse a `tool_read` text header line: `File: <raw_path> (lines <start>-<end> of <total>)`.
/// Returns `(raw_path, optional_1based_range, is_full_file)`.
/// Returns `None` for non-text outputs (PNG JSON, errors, or already-deduplicated stubs).
#[allow(clippy::type_complexity)]
fn parse_read_header(content: &str) -> Option<(&str, Option<(usize, usize)>, bool)> {
    let first_line = content.lines().next()?;
    let rest = first_line.strip_prefix("File: ")?;
    let idx = rest.rfind(" (lines ")?;
    let raw_path = &rest[..idx];
    if raw_path.is_empty() {
        return None;
    }
    let meta = rest[idx + " (lines ".len()..].strip_suffix(')')?;
    let (span_part, total_part) = meta.split_once(" of ")?;
    let (s_str, e_str) = span_part.split_once('-')?;
    let start: usize = s_str.parse().ok()?;
    let end: usize = e_str.parse().ok()?;
    let total: usize = total_part.parse().ok()?;
    let range = (start > 0 && end >= start).then_some((start, end));
    let is_full_file = total == 0 || (start == 1 && end == total);
    Some((raw_path, range, is_full_file))
}

fn parse_mutation_fallback_path<'a>(tool_name: &str, content: &'a str) -> Option<&'a str> {
    let first_line = content.lines().next()?;
    let prefix = match tool_name {
        "write" => "Wrote ",
        "edit" => "Edited ",
        _ => return None,
    };
    let rest = first_line.strip_prefix(prefix)?;
    let idx = rest.rfind(" (")?;
    let raw_path = &rest[..idx];
    (!raw_path.is_empty()).then_some(raw_path)
}

/// Deduplicate strictly superseded earlier `read` tool outputs during compaction (zero-loss):
/// - Replaces an earlier `read` of path `P` when a later successful `read` of `P` covers its
///   entire line range (`start2 <= start1 && end2 >= end1`), OR when a later successful `write`
///   of `P` completely overwrote the file.
/// - Disjoint paginated slices of the same file (`lines 1-200` followed by `lines 201-400`) are
///   NEVER dropped, and failed tool outputs (`ERROR: ...`) NEVER supersede prior reads.
/// - Strictly idempotent: once replaced with `[superseded read of ...]`, subsequent passes are no-ops.
pub fn deduplicate_superseded_reads(messages: &mut [ChatMessage]) -> usize {
    deduplicate_superseded_reads_inner(messages, 0)
}

/// Internal helper supporting an optional `edit_supersede_cutoff`:
/// - For all messages (`0..messages.len()`), later covering `read` and later full-file `write`
///   supersede earlier reads with zero information loss.
/// - Strictly before `edit_supersede_cutoff` (older history already being pruned in Stage 1),
///   a later successful `edit` also supersedes stale pre-edit reads instead of keeping 900B
///   head+tail clutter from an outdated file version.
fn deduplicate_superseded_reads_inner(
    messages: &mut [ChatMessage],
    edit_supersede_cutoff: usize,
) -> usize {
    struct ReadEntry {
        msg_idx: usize,
        norm_path: PathBuf,
        display_path: String,
        range: Option<(usize, usize)>,
    }
    struct Event {
        msg_idx: usize,
        norm_path: PathBuf,
        kind: &'static str, // "read" | "write" | "edit"
        range: Option<(usize, usize)>,
        is_full_file: bool,
    }

    // Map tool_call_id -> (tool_name, optional normalized path from arguments).
    let mut call_paths: HashMap<String, (String, Option<PathBuf>)> = HashMap::new();
    for msg in messages.iter() {
        if let ChatMessage::Assistant { tool_calls, .. } = msg {
            for tc in tool_calls {
                if matches!(tc.name.as_str(), "read" | "write" | "edit") {
                    let norm = serde_json::from_str::<Value>(&tc.arguments)
                        .ok()
                        .and_then(|v| {
                            v.get("path")
                                .or_else(|| v.get("file_path"))
                                .and_then(Value::as_str)
                                .map(normalize_read_path)
                        });
                    call_paths.insert(tc.id.clone(), (tc.name.clone(), norm));
                }
            }
        }
    }

    let mut reads: Vec<ReadEntry> = Vec::new();
    let mut events: Vec<Event> = Vec::new();

    for (idx, msg) in messages.iter().enumerate() {
        let ChatMessage::Tool { tool_call_id, name, content } = msg else {
            continue;
        };
        if content.starts_with("ERROR:") {
            continue;
        }
        let call_meta = call_paths.get(tool_call_id);
        let effective_name = if !name.is_empty() {
            name.as_str()
        } else if let Some((cn, _)) = call_meta {
            cn.as_str()
        } else {
            continue;
        };

        match effective_name {
            "read" => {
                if let Some((raw_path, range, is_full_file)) = parse_read_header(content) {
                    let norm_path = call_meta
                        .and_then(|(_, p)| p.clone())
                        .unwrap_or_else(|| normalize_read_path(raw_path));
                    reads.push(ReadEntry {
                        msg_idx: idx,
                        norm_path: norm_path.clone(),
                        display_path: raw_path.to_string(),
                        range,
                    });
                    events.push(Event {
                        msg_idx: idx,
                        norm_path,
                        kind: "read",
                        range,
                        is_full_file,
                    });
                }
            }
            "write" | "edit" => {
                let norm_path = call_meta
                    .and_then(|(_, p)| p.clone())
                    .or_else(|| parse_mutation_fallback_path(effective_name, content).map(normalize_read_path));
                if let Some(norm_path) = norm_path {
                    events.push(Event {
                        msg_idx: idx,
                        norm_path,
                        kind: if effective_name == "write" { "write" } else { "edit" },
                        range: None,
                        is_full_file: false,
                    });
                }
            }
            _ => {}
        }
    }

    let mut replacements: Vec<(usize, String)> = Vec::new();
    for r in &reads {
        let mut superseded_by: Option<&'static str> = None;
        for ev in events.iter().filter(|e| e.msg_idx > r.msg_idx && e.norm_path == r.norm_path) {
            match ev.kind {
                "write" => {
                    superseded_by = Some("write");
                    break;
                }
                "read" => {
                    let covers_range = ev.is_full_file
                        || matches!((r.range, ev.range), (Some((s1, e1)), Some((s2, e2))) if s2 <= s1 && e2 >= e1);
                    if covers_range {
                        superseded_by = Some("read");
                        break;
                    }
                }
                "edit" if r.msg_idx < edit_supersede_cutoff => {
                    superseded_by = Some("edit");
                    break;
                }
                _ => {}
            }
        }
        if let Some(reason) = superseded_by {
            let stub = match r.range {
                Some((s, e)) => format!(
                    "[superseded read of {} (lines {s}-{e}); newer {reason} later in conversation]",
                    r.display_path
                ),
                None => format!(
                    "[superseded read of {}; newer {reason} later in conversation]",
                    r.display_path
                ),
            };
            replacements.push((r.msg_idx, stub));
        }
    }

    let count = replacements.len();
    for (idx, stub) in replacements {
        if let ChatMessage::Tool { content, .. } = &mut messages[idx] {
            *content = stub;
        }
    }
    count
}

/// Stage 1 compaction (`P-T4`):
/// - Keeps at most the 2 newest PNG user messages intact
/// - Deduplicates superseded older `read` outputs of the same file into 1-line stubs
/// - Truncates remaining oversized older tool outputs (> 1200 bytes)
/// - Trims old `reasoning_content` on assistant turns strictly older than `keep_recent_msgs`
///   (leaving recent turns' `reasoning_content` 100% verbatim for Full-Think continuity!).
pub fn stage1_prune_and_trim_reasoning(messages: &mut [ChatMessage], keep_recent_msgs: usize) -> usize {
    let cutoff = messages.len().saturating_sub(keep_recent_msgs);

    // 0. Deduplicate superseded `read` outputs first so obsolete file reads become tiny 1-line
    //    stubs instead of 900B head+tail fragments (and duplicate reads inside the recent window
    //    are also collapsed cleanly with zero information loss).
    let _ = deduplicate_superseded_reads_inner(messages, cutoff);

    // 1. Keep at most the 2 most recent PNG user turns intact anywhere in history.
    let mut png_user_indices: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter_map(|(idx, m)| match m {
            ChatMessage::User { parts } if parts.iter().any(|p| matches!(p, ContentPart::ImagePng { .. })) => Some(idx),
            _ => None,
        })
        .collect();
    if png_user_indices.len() > 2 {
        png_user_indices.truncate(png_user_indices.len() - 2);
        for idx in png_user_indices {
            if let ChatMessage::User { parts } = &mut messages[idx] {
                for p in parts.iter_mut() {
                    if let ContentPart::ImagePng { sha256, width, height, .. } = p {
                        let short = &sha256[..sha256.len().min(12)];
                        *p = ContentPart::Text(format!(
                            "[earlier PNG checkpoint ({width}x{height}, sha256={short}) folded to save context; re-open with view_image or zoom_image if needed]"
                        ));
                    }
                }
            }
        }
    }

    // 2. Trim oversized older tool outputs (strict UTF-8 byte budget so multibyte CJK/emoji outputs
    //    never re-trigger >1,200 B on subsequent compactions — Lab Job 37 U7) AND H1 P-T4 old reasoning.
    let mut trimmed_reasoning = 0usize;
    for msg in messages.iter_mut().take(cutoff) {
        match msg {
            ChatMessage::Tool { content, .. } if content.len() > STAGE1_TOOL_TRIGGER_BYTES => {
                let head = slice_utf8_prefix_bytes(content, STAGE1_TOOL_HEAD_BYTES);
                let tail = slice_utf8_suffix_bytes(content, STAGE1_TOOL_TAIL_BYTES);
                let dropped = content.len().saturating_sub(head.len() + tail.len());
                *content = format!("{head}\n... [compacted {dropped} bytes of older tool output] ...\n{tail}");
            }
            ChatMessage::Assistant { reasoning_content, .. } if reasoning_content.is_some() => {
                *reasoning_content = None;
                trimmed_reasoning += 1;
            }
            _ => {}
        }
    }
    trimmed_reasoning
}

/// Advance `idx` forward to the first safe tail start index `>= idx` that never begins on a
/// `ChatMessage::Tool` or post-tool PNG attachment, guaranteeing valid `assistant(tool_calls) -> tool` pairing.
fn advance_to_safe_tail_boundary(messages: &[ChatMessage], mut idx: usize) -> usize {
    while idx < messages.len() {
        let is_tool = matches!(messages[idx], ChatMessage::Tool { .. });
        let is_post_tool_png = matches!(&messages[idx], ChatMessage::User { parts } if parts.iter().any(|p| matches!(p, ContentPart::ImagePng { .. })))
            && idx > 0
            && matches!(messages[idx - 1], ChatMessage::Tool { .. });
        if !is_tool && !is_post_tool_png {
            break;
        }
        idx += 1;
    }
    idx
}

/// Find a safe tail start index `>= min_start` targeting `target_tail` recent messages.
pub fn safe_tail_start(messages: &[ChatMessage], min_start: usize, target_tail: usize) -> usize {
    let idx = messages.len().saturating_sub(target_tail).max(min_start);
    advance_to_safe_tail_boundary(messages, idx)
}

/// Find a safe tail start index `>= min_start` retaining up to `target_tail_tokens` of verbatim
/// recent turns (Lab Job 37 P0-5 + LangWatch 30K–60K continuous context feel), while guaranteeing
/// the older middle is actually folded whenever enough messages exist.
pub fn safe_tail_start_by_tokens(
    messages: &[ChatMessage],
    min_start: usize,
    target_tail_tokens: u64,
    force_fold: bool,
) -> usize {
    if messages.len() <= min_start + 1 {
        return messages.len();
    }
    let non_prefix_tokens = estimate_messages_tokens(&messages[min_start..], &[]);
    // Never retain >60% (or >50% on emergency overflow) of the foldable history so every compaction
    // frees real room even on compact synthetic sessions.
    let cap_pct = if force_fold { 50 } else { 60 };
    let effective_budget = target_tail_tokens.min((non_prefix_tokens * cap_pct) / 100);
    let min_tail_msgs = if force_fold { 2 } else { 4 };

    let mut acc_tokens = 0u64;
    let mut start = messages.len();
    for (kept_msgs, i) in (min_start + 1..messages.len()).rev().enumerate() {
        let msg_tokens = estimate_messages_tokens(std::slice::from_ref(&messages[i]), &[]);
        if kept_msgs >= min_tail_msgs && acc_tokens.saturating_add(msg_tokens) > effective_budget {
            break;
        }
        acc_tokens = acc_tokens.saturating_add(msg_tokens);
        start = i;
    }

    let mut safe = advance_to_safe_tail_boundary(messages, start.max(min_start + 1));
    // If token-based walk kept nearly everything on a forced overflow fold, fold at least the older half.
    if force_fold && safe <= min_start + 1 && messages.len() > min_start + 2 {
        let half_tail = ((messages.len() - min_start) / 2).max(2);
        safe = safe_tail_start(messages, min_start + 1, half_tail);
    }
    safe
}

/// Strip `<analysis>...</analysis>` scratchpad and extract `<state_snapshot>...</state_snapshot>`.
pub fn extract_state_snapshot(raw: &str) -> Option<String> {
    let cleaned = strip_tag_block(raw, "<analysis>", "</analysis>");
    let start = cleaned.find("<state_snapshot>")?;
    let end = cleaned.rfind("</state_snapshot>")?;
    if end <= start {
        return None;
    }
    let slice = cleaned[start..end + "</state_snapshot>".len()].trim();
    if slice.len() < MIN_SNAPSHOT_CHARS || slice.len() > MAX_SNAPSHOT_CHARS {
        return None;
    }
    Some(slice.to_string())
}

fn strip_tag_block(raw: &str, open: &str, close: &str) -> String {
    let mut out = raw.to_string();
    while let Some(s) = out.find(open) {
        if let Some(rel_e) = out[s..].find(close) {
            let e = s + rel_e + close.len();
            out.replace_range(s..e, "");
        } else {
            // Unclosed analysis tag -> drop from open to start of <state_snapshot> if present.
            if let Some(rel_snap) = out[s..].find("<state_snapshot>") {
                out.replace_range(s..s + rel_snap, "");
            } else {
                out.truncate(s);
            }
            break;
        }
    }
    out
}

/// Continuous-context tiered async compaction (Lab Job 37 P0-4/P0-5 + LangWatch 30K–60K tail).
/// Preserved for existing callers without session-level Radix hints; delegates to
/// [`compact_messages_radix_async`] with isolated Stage-2 summarization.
pub async fn compact_messages_tiered_async(
    client: &AlexLlmClient,
    messages: &mut Vec<ChatMessage>,
    tools: &[ToolDef],
    context_window: u32,
    force_fold: bool,
    session_log_path: &Path,
) -> &'static str {
    compact_messages_radix_async(
        client,
        messages,
        tools,
        context_window,
        force_fold,
        session_log_path,
        RadixCompactOpts::default(),
    )
    .await
}

/// Radix-native tiered async compaction:
/// 1. **Stage 2 FIRST (`stage2_warm_fork_snapshot` / `stage2_model_snapshot` / `stage2_fold_fallback`):**
///    When `radix_opts.prefer_warm_fork` is true and the live prefix has headroom, forks off the
///    exact live warm Radix prefix (`tools` byte-identical, `tool_choice="auto"`, pinned
///    `X-Alex-Session-ID`) for ~99% Radix hit and lossless history visibility, falling back
///    cleanly to the isolated summarizer if `tool_calls` is emitted or headroom is tight.
/// 2. **Stage 1 Fallback ONLY (`stage1_prune_p_t4`):** Runs only if Stage 2 could not fold (too
///    few messages) or if the post-snapshot context is still >=68%.
pub async fn compact_messages_radix_async(
    client: &AlexLlmClient,
    messages: &mut Vec<ChatMessage>,
    tools: &[ToolDef],
    context_window: u32,
    force_fold: bool,
    session_log_path: &Path,
    radix_opts: RadixCompactOpts<'_>,
) -> &'static str {
    let target_tokens = (context_window as u64 * 68) / 100;
    if let Some(stage2_label) = fold_middle_with_model_snapshot(
        client,
        messages,
        tools,
        context_window,
        force_fold,
        session_log_path,
        radix_opts,
    )
    .await
    {
        // Fold excess PNGs and collapse strictly superseded duplicate reads inside the retained
        // verbatim tail ONLY during this compaction event (zero mid-run prefix mutation).
        let _ = enforce_image_working_set(messages, context_window);
        let _ = deduplicate_superseded_reads(messages);
        let after_stage2 = estimate_messages_tokens(messages, tools);
        if after_stage2 < target_tokens {
            return stage2_label;
        }
        // Retained tail itself still exceeds target (e.g. a single massive tool output) -> prune fallback.
        stage1_prune_and_trim_reasoning(messages, 4);
        return stage2_label;
    }

    // Fallback when history has too few messages to fold a middle slice.
    let _ = enforce_image_working_set(messages, context_window);
    stage1_prune_and_trim_reasoning(messages, 4);
    "stage1_prune_p_t4"
}

fn assemble_summary_messages(
    snapshot_body: &str,
    files_touched: &[String],
    reattach_pngs: Vec<(String, ContentPart)>,
    session_log_path: &Path,
    tail_first_is_assistant: bool,
) -> Vec<ChatMessage> {
    let mut summary_text = format!(
        "[Compacted session history — earlier turns summarized into a structured state snapshot]\n\
         {snapshot_body}\n\n\
         <post_compact_restore>\n\
         session_jsonl: {}\n",
        session_log_path.display()
    );
    if !files_touched.is_empty() {
        summary_text.push_str(&format!("files_modified: {}\n", files_touched.join(", ")));
    }
    summary_text.push_str(
        "Continue from the live workspace files on disk and the verbatim recent turns below.\n</post_compact_restore>",
    );

    let mut summary_parts = vec![ContentPart::Text(summary_text)];
    if !reattach_pngs.is_empty() {
        summary_parts.push(ContentPart::Text(REATTACH_BOUNDARY.to_string()));
        for (caption, png_part) in reattach_pngs {
            summary_parts.push(ContentPart::Text(caption));
            summary_parts.push(png_part);
        }
    }

    if tail_first_is_assistant {
        vec![
            ChatMessage::Assistant {
                content: Some("Checkpoint reached; summarizing earlier work before continuing.".into()),
                reasoning_content: None,
                tool_calls: vec![],
            },
            ChatMessage::User { parts: summary_parts },
        ]
    } else if summary_parts.len() > 1 {
        vec![
            ChatMessage::Assistant {
                content: Some("Checkpoint reached; restoring compacted state snapshot and recent PNGs.".into()),
                reasoning_content: None,
                tool_calls: vec![],
            },
            ChatMessage::User { parts: summary_parts },
        ]
    } else {
        let only_text = match summary_parts.into_iter().next() {
            Some(ContentPart::Text(t)) => t,
            _ => String::new(),
        };
        vec![ChatMessage::Assistant {
            content: Some(only_text),
            reasoning_content: None,
            tool_calls: vec![],
        }]
    }
}

/// Build a Stage-2 compaction snapshot in the background and pre-warm SGLang RadixAttention
/// (`max_tokens=1`, `x-alex-turn-kind: prewarm`, byte-identical `tools`, pinned `session_id`)
/// so the subsequent compaction splice takes `0 ms` wall time and hits warm Radix on turn 1.
pub async fn build_prewarmed_compaction(
    client: AlexLlmClient,
    snapshot_messages: Vec<ChatMessage>,
    tools: Vec<ToolDef>,
    context_window: u32,
    session_log_path: PathBuf,
    session_id: String,
    prefer_warm_fork: bool,
) -> Option<PrewarmedCompaction> {
    let prefix_len = if snapshot_messages.first().is_some_and(|m| matches!(m, ChatMessage::System(_))) {
        2.min(snapshot_messages.len())
    } else {
        1.min(snapshot_messages.len())
    };
    if snapshot_messages.len() <= prefix_len + 2 {
        return None;
    }
    let tail_budget = compute_verbatim_tail_budget(context_window, false);
    let tail_start = safe_tail_start_by_tokens(&snapshot_messages, prefix_len, tail_budget, false);
    if tail_start <= prefix_len + 1 || tail_start >= snapshot_messages.len() {
        return None;
    }

    let middle = &snapshot_messages[prefix_len..tail_start];
    let (transcript, files_touched, fallback_digest, mut reattach_pngs) = summarize_middle_slice(middle);
    let tail_has_png = snapshot_messages[tail_start..].iter().any(|m| match m {
        ChatMessage::User { parts } => parts.iter().any(|p| matches!(p, ContentPart::ImagePng { .. })),
        _ => false,
    });
    if tail_has_png {
        reattach_pngs.clear();
    } else if reattach_pngs.len() > 2 {
        let keep_from = reattach_pngs.len() - 2;
        reattach_pngs.drain(..keep_from);
    }

    let est_live = estimate_messages_tokens(&snapshot_messages, &tools);
    let can_warm_fork = prefer_warm_fork
        && est_live.saturating_add(WARM_FORK_HEADROOM_TOKENS) < context_window as u64;

    let snapshot_body = if can_warm_fork {
        match request_warm_fork_state_snapshot(&client, &snapshot_messages, &tools, Some(&session_id)).await {
            Some(s) => s,
            None => request_model_state_snapshot(&client, &transcript)
                .await
                .unwrap_or(fallback_digest),
        }
    } else {
        request_model_state_snapshot(&client, &transcript)
            .await
            .unwrap_or(fallback_digest)
    };

    let tail_first_is_assistant = matches!(snapshot_messages[tail_start], ChatMessage::Assistant { .. });
    let summary_messages = assemble_summary_messages(
        &snapshot_body,
        &files_touched,
        reattach_pngs,
        &session_log_path,
        tail_first_is_assistant,
    );

    // Assemble the exact post-compaction prefix and pre-warm SGLang RadixAttention (`max_tokens=1`)
    // keeping `tools` byte-identical (`disable_tools: false`) so Block 0 stays 100% shared.
    let mut prewarm_prefix =
        Vec::with_capacity(prefix_len + summary_messages.len() + (snapshot_messages.len() - tail_start));
    prewarm_prefix.extend(snapshot_messages[..prefix_len].iter().cloned());
    prewarm_prefix.extend(summary_messages.iter().cloned());
    prewarm_prefix.extend(snapshot_messages[tail_start..].iter().cloned());
    let _ = enforce_image_working_set(&mut prewarm_prefix, context_window);
    let _ = deduplicate_superseded_reads(&mut prewarm_prefix);

    let prewarm_opts = StreamTurnOpts {
        overrides: RequestOverrides {
            thinking_override: Some(ThinkingLevel::Off),
            temperature_override: Some(0.0),
            max_tokens_override: Some(1),
            disable_tools: false,
        },
        session_id: Some(session_id),
        alex_turn_kind: Some("prewarm"),
        replay_after_deltas: false,
        max_transient_attempts: 1,
        ..StreamTurnOpts::default()
    };
    let _ = client
        .stream_turn_with_opts(&prewarm_prefix, &tools, prewarm_opts, |_| {})
        .await;

    Some(PrewarmedCompaction {
        prefix_len,
        tail_start,
        built_at_msg_len: snapshot_messages.len(),
        summary_messages,
        stage_label: "stage2_prewarm_radix",
    })
}

/// Splice a completed [`PrewarmedCompaction`] into the live append-only `messages` vector in
/// `0 ms` wall time while preserving every turn appended since the background pre-warm began.
pub fn apply_prewarmed_compaction(
    messages: &mut Vec<ChatMessage>,
    tools: &[ToolDef],
    context_window: u32,
    prewarm: PrewarmedCompaction,
) -> Option<&'static str> {
    if prewarm.prefix_len == 0
        || prewarm.tail_start <= prewarm.prefix_len + 1
        || prewarm.tail_start >= messages.len()
        || prewarm.built_at_msg_len > messages.len()
    {
        return None;
    }

    let mut next = Vec::with_capacity(
        prewarm.prefix_len + prewarm.summary_messages.len() + (messages.len() - prewarm.tail_start),
    );
    next.extend(messages[..prewarm.prefix_len].iter().cloned());
    next.extend(prewarm.summary_messages);
    next.extend(messages[prewarm.tail_start..].iter().cloned());
    *messages = next;

    let _ = enforce_image_working_set(messages, context_window);
    let _ = deduplicate_superseded_reads(messages);
    let target_tokens = (context_window as u64 * 68) / 100;
    if estimate_messages_tokens(messages, tools) >= target_tokens {
        stage1_prune_and_trim_reasoning(messages, 4);
    }
    Some(prewarm.stage_label)
}

async fn fold_middle_with_model_snapshot(
    client: &AlexLlmClient,
    messages: &mut Vec<ChatMessage>,
    tools: &[ToolDef],
    context_window: u32,
    force_fold: bool,
    session_log_path: &Path,
    radix_opts: RadixCompactOpts<'_>,
) -> Option<&'static str> {
    let prefix_len = if messages.first().is_some_and(|m| matches!(m, ChatMessage::System(_))) {
        2.min(messages.len())
    } else {
        1.min(messages.len())
    };
    if messages.len() <= prefix_len + 2 {
        return None;
    }
    let tail_budget = compute_verbatim_tail_budget(context_window, force_fold);
    let tail_start = safe_tail_start_by_tokens(messages, prefix_len, tail_budget, force_fold);
    if tail_start <= prefix_len + 1 || tail_start >= messages.len() {
        return None;
    }

    let middle = &messages[prefix_len..tail_start];
    let (transcript, files_touched, fallback_digest, mut reattach_pngs) = summarize_middle_slice(middle);

    // Only reattach PNGs from the folded middle if the retained tail has NO live PNGs already.
    let tail_has_png = messages[tail_start..].iter().any(|m| match m {
        ChatMessage::User { parts } => parts.iter().any(|p| matches!(p, ContentPart::ImagePng { .. })),
        _ => false,
    });
    if tail_has_png {
        reattach_pngs.clear();
    } else if reattach_pngs.len() > 2 {
        let keep_from = reattach_pngs.len() - 2;
        reattach_pngs.drain(..keep_from);
    }

    let est_live = estimate_messages_tokens(messages, tools);
    let can_warm_fork = !force_fold
        && radix_opts.prefer_warm_fork
        && radix_opts.session_id.is_some()
        && est_live.saturating_add(WARM_FORK_HEADROOM_TOKENS) < context_window as u64;

    let (snapshot_body, stage_label) = if can_warm_fork {
        if let Some(snap) =
            request_warm_fork_state_snapshot(client, messages, tools, radix_opts.session_id).await
        {
            (snap, "stage2_warm_fork_snapshot")
        } else {
            match request_model_state_snapshot(client, &transcript).await {
                Some(snap) => (snap, "stage2_model_snapshot"),
                None => (fallback_digest, "stage2_fold_fallback"),
            }
        }
    } else {
        match request_model_state_snapshot(client, &transcript).await {
            Some(snap) => (snap, "stage2_model_snapshot"),
            None => (fallback_digest, "stage2_fold_fallback"),
        }
    };

    let tail_first_is_assistant =
        tail_start < messages.len() && matches!(messages[tail_start], ChatMessage::Assistant { .. });
    let summary_messages = assemble_summary_messages(
        &snapshot_body,
        &files_touched,
        reattach_pngs,
        session_log_path,
        tail_first_is_assistant,
    );

    let mut next = Vec::with_capacity(prefix_len + summary_messages.len() + (messages.len() - tail_start));
    next.extend(messages[..prefix_len].iter().cloned());
    next.extend(summary_messages);
    next.extend(messages[tail_start..].iter().cloned());
    *messages = next;
    Some(stage_label)
}

/// Warm-prefix fork summarizer: appends ONE compaction instruction onto the byte-identical live
/// conversation + byte-identical `tools` (NEVER `tool_choice="none"` or `disable_tools=true`,
/// which strips `<tools>` in SGLang and drops Radix hit to 0.00%). Falls back cleanly if the
/// model emits any tool calls or fails `<state_snapshot>` parsing.
async fn request_warm_fork_state_snapshot(
    client: &AlexLlmClient,
    live_messages: &[ChatMessage],
    tools: &[ToolDef],
    session_id: Option<&str>,
) -> Option<String> {
    let mut fork_msgs = Vec::with_capacity(live_messages.len() + 1);
    fork_msgs.extend(live_messages.iter().cloned());
    // Never fork off an unpaired trailing assistant(tool_calls) turn (invalid OpenAI role order).
    while matches!(fork_msgs.last(), Some(ChatMessage::Assistant { tool_calls, .. }) if !tool_calls.is_empty()) {
        fork_msgs.pop();
    }
    fork_msgs.push(ChatMessage::user_text(
        "CHECKPOINT COMPACTION REQUEST — Do NOT invoke any tools.\n\
         First write a brief <analysis> scratchpad (which will be stripped), then emit ONE dense, factual \
         <state_snapshot> XML block containing exactly these 9 child tags:\n\
         <overall_goal>, <scene_state>, <files_modified>, <visual_findings>, <checks_and_errors>, \
         <active_constraints>, <current_plan>, <next_step>, <open_risks>.\n\
         Summarize all earlier session work so the next turn can resume seamlessly alongside the recent verbatim turns. \
         Preserve concrete file paths, line numbers, decisions, constraints, and check results (<1500 words). \
         Do NOT call any tools; output only <analysis>...</analysis> followed by <state_snapshot>...</state_snapshot>.",
    ));
    let opts = StreamTurnOpts {
        overrides: RequestOverrides {
            thinking_override: Some(ThinkingLevel::Off),
            temperature_override: Some(0.0),
            max_tokens_override: Some(2_048),
            disable_tools: false,
        },
        session_id: session_id.map(str::to_string),
        alex_turn_kind: Some("snapshot"),
        replay_after_deltas: false,
        max_transient_attempts: 1,
        ..StreamTurnOpts::default()
    };
    let turn = client.stream_turn_with_opts(&fork_msgs, tools, opts, |_| {}).await.ok()?;
    if !turn.tool_calls.is_empty() {
        return None;
    }
    extract_state_snapshot(&turn.content)
}

async fn request_model_state_snapshot(client: &AlexLlmClient, transcript: &str) -> Option<String> {
    let sys = "You are a precise session compactor. First write a brief <analysis> scratchpad (which will be stripped), then emit ONE dense, factual <state_snapshot> XML block containing exactly these 9 child tags:\n\
        <overall_goal>, <scene_state>, <files_modified>, <visual_findings>, <checks_and_errors>, <active_constraints>, <current_plan>, <next_step>, <open_risks>.\n\
        Preserve concrete file paths, line numbers, shader uniforms, visual artifact diagnoses, and check results. Be concise (<1500 words).";
    let msgs = vec![
        ChatMessage::System(sys.to_string()),
        ChatMessage::user_text(format!(
            "Compact the following earlier session turns into <analysis>...</analysis> followed by <state_snapshot>...</state_snapshot>:\n\n{transcript}"
        )),
    ];
    let opts = StreamTurnOpts {
        overrides: RequestOverrides {
            thinking_override: Some(ThinkingLevel::Off),
            temperature_override: Some(0.0),
            max_tokens_override: Some(2_048),
            disable_tools: true,
        },
        alex_turn_kind: Some("snapshot"),
        replay_after_deltas: false,
        max_transient_attempts: 1,
        ..StreamTurnOpts::default()
    };
    let turn = client.stream_turn_with_opts(&msgs, &[], opts, |_| {}).await.ok()?;
    extract_state_snapshot(&turn.content)
}

fn summarize_middle_slice(middle: &[ChatMessage]) -> (String, Vec<String>, String, Vec<(String, ContentPart)>) {
    let mut transcript = String::new();
    let mut files_touched: Vec<String> = Vec::new();
    let mut cmds_run: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut reattach_pngs: Vec<(String, ContentPart)> = Vec::new();
    let mut folded_turns = 0usize;

    for m in middle {
        match m {
            ChatMessage::Assistant { content, tool_calls, .. } => {
                folded_turns += 1;
                if let Some(c) = content
                    && !c.trim().is_empty()
                {
                    let snip: String = c.trim().chars().take(400).collect();
                    if notes.len() < 12 {
                        notes.push(snip.clone());
                    }
                    push_bounded(&mut transcript, &format!("ASSISTANT: {snip}\n"), MAX_COMPRESSION_INPUT_CHARS);
                }
                for tc in tool_calls {
                    let arg_snip: String = tc.arguments.chars().take(240).collect();
                    push_bounded(
                        &mut transcript,
                        &format!("TOOL_CALL {}({arg_snip})\n", tc.name),
                        MAX_COMPRESSION_INPUT_CHARS,
                    );
                    if let Ok(v) = serde_json::from_str::<Value>(&tc.arguments) {
                        if matches!(tc.name.as_str(), "write" | "edit")
                            && let Some(p) = v.get("path").or_else(|| v.get("file_path")).and_then(Value::as_str)
                            && !files_touched.iter().any(|x| x == p)
                        {
                            files_touched.push(p.to_string());
                        }
                        if tc.name == "bash"
                            && let Some(c) = v.get("command").or_else(|| v.get("cmd")).and_then(Value::as_str)
                        {
                            let short: String = c.chars().take(80).collect();
                            cmds_run.push(short.replace('\n', " "));
                        }
                    }
                }
            }
            ChatMessage::Tool { name, content, .. } => {
                let snip: String = content.trim().chars().take(300).collect();
                push_bounded(&mut transcript, &format!("TOOL_RESULT({name}): {snip}\n"), MAX_COMPRESSION_INPUT_CHARS);
            }
            ChatMessage::User { parts } => {
                let mut last_caption = String::from("Reattached PNG checkpoint from earlier turn:");
                for p in parts {
                    match p {
                        ContentPart::Text(t) => {
                            if t != REATTACH_BOUNDARY {
                                let snip: String = t.trim().chars().take(240).collect();
                                if snip.contains("PNG checkpoint") {
                                    last_caption = snip.clone();
                                }
                                push_bounded(&mut transcript, &format!("USER: {snip}\n"), MAX_COMPRESSION_INPUT_CHARS);
                            }
                        }
                        ContentPart::ImagePng { .. } => {
                            reattach_pngs.push((last_caption.clone(), p.clone()));
                        }
                        ContentPart::ImageUrl { .. } => {
                            push_bounded(&mut transcript, "USER: [attached image]\n", MAX_COMPRESSION_INPUT_CHARS);
                        }
                        ContentPart::InputAudio { format, .. } => {
                            push_bounded(&mut transcript, &format!("USER: [attached audio ({format})]\n"), MAX_COMPRESSION_INPUT_CHARS);
                        }
                        ContentPart::MediaFile { mime_type, filename, .. } => {
                            let label = filename.as_deref().unwrap_or(mime_type.as_str());
                            push_bounded(&mut transcript, &format!("USER: [attached media {label}]\n"), MAX_COMPRESSION_INPUT_CHARS);
                        }
                    }
                }
            }
            ChatMessage::System(_) => {}
        }
    }

    let mut fallback = String::from("<state_snapshot>\n");
    fallback.push_str(&format!("<folded_turns>{folded_turns}</folded_turns>\n"));
    if !files_touched.is_empty() {
        fallback.push_str(&format!("<files_modified>{}</files_modified>\n", files_touched.join(", ")));
    }
    if !cmds_run.is_empty() {
        let last_cmds = &cmds_run[cmds_run.len().saturating_sub(6)..];
        fallback.push_str(&format!("<checks_and_errors>{}</checks_and_errors>\n", last_cmds.join(" | ")));
    }
    if !notes.is_empty() {
        fallback.push_str(&format!("<visual_findings>{}</visual_findings>\n", notes.join(" // ")));
    }
    fallback.push_str("</state_snapshot>");

    (transcript, files_touched, fallback, reattach_pngs)
}

fn push_bounded(dst: &mut String, s: &str, max_chars: usize) {
    if dst.len() >= max_chars {
        return;
    }
    let avail = max_chars - dst.len();
    if s.len() <= avail {
        dst.push_str(s);
    } else {
        let cut = s.floor_char_boundary(avail);
        dst.push_str(&s[..cut]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::alex_llm::{AlexLlmConfig, ThinkingLevel};
    use alex_agentd::media::StoredPng;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_png(w: u32, h: u32) -> StoredPng {
        let mut raw = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        raw.extend_from_slice(&13u32.to_be_bytes());
        raw.extend_from_slice(b"IHDR");
        raw.extend_from_slice(&w.to_be_bytes());
        raw.extend_from_slice(&h.to_be_bytes());
        raw.extend_from_slice(&[8, 2, 0, 0, 0]);
        raw.extend_from_slice(&0u32.to_be_bytes());
        StoredPng::from_bytes(raw).unwrap()
    }

    #[test]
    fn extract_state_snapshot_strips_analysis_and_rejects_malformed() {
        let raw = "<analysis>Internal scratchpad reasoning that must never enter history.</analysis>\n\
                   <state_snapshot>\n<overall_goal>Fix rain window glass shader</overall_goal>\n<next_step>Run check</next_step>\n</state_snapshot>";
        let snap = extract_state_snapshot(raw).expect("valid snapshot");
        assert!(!snap.contains("<analysis>"));
        assert!(!snap.contains("scratchpad"));
        assert!(snap.starts_with("<state_snapshot>") && snap.ends_with("</state_snapshot>"));

        assert!(extract_state_snapshot("<state_snapshot>unclosed").is_none());
        assert!(extract_state_snapshot("").is_none());
    }

    #[test]
    fn stage1_trims_old_reasoning_content_while_preserving_recent_turns() {
        let mut msgs = vec![
            ChatMessage::System("sys".into()),
            ChatMessage::user_text("task"),
            ChatMessage::Assistant {
                content: Some("old1".into()),
                reasoning_content: Some("very long old thinking".repeat(100)),
                tool_calls: vec![],
            },
            ChatMessage::user_text("u2"),
            ChatMessage::Assistant {
                content: Some("old2".into()),
                reasoning_content: Some("old thinking 2".into()),
                tool_calls: vec![],
            },
            ChatMessage::user_text("u3"),
            ChatMessage::Assistant {
                content: Some("recent".into()),
                reasoning_content: Some("KEEP ME VERBATIM".into()),
                tool_calls: vec![],
            },
            ChatMessage::user_text("u4"),
        ];
        let trimmed = stage1_prune_and_trim_reasoning(&mut msgs, 3);
        assert_eq!(trimmed, 2);
        match &msgs[2] {
            ChatMessage::Assistant { reasoning_content, .. } => assert!(reasoning_content.is_none()),
            _ => panic!("expected assistant"),
        }
        match &msgs[6] {
            ChatMessage::Assistant { reasoning_content, .. } => {
                assert_eq!(reasoning_content.as_deref(), Some("KEEP ME VERBATIM"));
            }
            _ => panic!("expected assistant"),
        }
    }

    #[test]
    fn image_working_set_cap_keeps_3_newest_pngs_above_8() {
        let png = sample_png(1280, 720);
        let mut msgs: Vec<ChatMessage> = (0..10)
            .map(|i| ChatMessage::user_png(format!("shot {i}"), &png))
            .collect();
        let folded = enforce_image_working_set(&mut msgs, 131_072);
        assert_eq!(folded, 7);
        let remaining_pngs: usize = msgs
            .iter()
            .filter(|m| matches!(m, ChatMessage::User { parts } if parts.iter().any(|p| matches!(p, ContentPart::ImagePng { .. }))))
            .count();
        assert_eq!(remaining_pngs, 3);
    }

    #[tokio::test]
    async fn stage2_uses_model_snapshot_strips_analysis_and_reattaches_png_behind_boundary() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16384];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("\"enable_thinking\":false"), "compaction must run thinking=off: {req}");
            let body = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"<analysis>secret scratch</analysis><state_snapshot><overall_goal>Rain scene</overall_goal><visual_findings>Fixed dark DOF pass</visual_findings></state_snapshot>\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        cfg.api_key = Some("test".into());
        let client = AlexLlmClient::new(cfg).unwrap();
        let png = sample_png(1280, 720);
        let mut msgs = vec![
            ChatMessage::System("sys".into()),
            ChatMessage::user_text("Build rain scene"),
            ChatMessage::Assistant { content: Some("Step 1".into()), reasoning_content: Some("r1".into()), tool_calls: vec![] },
            ChatMessage::user_png("Lossless native PNG checkpoint `shot1.png`", &png),
            ChatMessage::Assistant { content: Some("Step 2".into()), reasoning_content: Some("r2".into()), tool_calls: vec![] },
            ChatMessage::user_text("Continue"),
            ChatMessage::Assistant { content: Some("Step 3".into()), reasoning_content: Some("r3".into()), tool_calls: vec![] },
            ChatMessage::user_text("Latest"),
        ];
        let stage = compact_messages_tiered_async(&client, &mut msgs, &[], 131_072, true, Path::new("/tmp/s.jsonl")).await;
        server.await.unwrap();
        assert_eq!(stage, "stage2_model_snapshot");
        let serialized = serde_json::to_string(&msgs.iter().map(ChatMessage::to_wire_json).collect::<Vec<_>>()).unwrap();
        assert!(serialized.contains("<state_snapshot>"), "{serialized}");
        assert!(serialized.contains("Fixed dark DOF pass"), "{serialized}");
        assert!(!serialized.contains("secret scratch"), "must strip <analysis>: {serialized}");
        assert!(serialized.contains(REATTACH_BOUNDARY), "must reattach PNG behind boundary: {serialized}");
        assert!(serialized.contains("data:image/png;base64,"), "must reattach PNG: {serialized}");
    }

    #[test]
    fn stage1_multibyte_cjk_truncation_is_strictly_idempotent() {
        // Lab Job 37 U7: 3-byte UTF-8 CJK characters previously stayed >1,200 B after char slicing,
        // causing every compaction event to re-truncate and invalidate the prefix!
        let cjk_blob = "你好世界测试数据".repeat(200); // 1600 chars = 4800 bytes
        assert!(cjk_blob.len() > 4_000);
        let mut msgs = vec![
            ChatMessage::System("sys".into()),
            ChatMessage::user_text("task"),
            ChatMessage::Tool {
                tool_call_id: "t1".into(),
                name: "bash".into(),
                content: cjk_blob,
            },
            ChatMessage::user_text("recent 1"),
            ChatMessage::user_text("recent 2"),
        ];

        stage1_prune_and_trim_reasoning(&mut msgs, 2);
        let pass1 = match &msgs[2] {
            ChatMessage::Tool { content, .. } => content.clone(),
            _ => panic!("expected tool"),
        };
        assert!(
            pass1.len() <= STAGE1_TOOL_TRIGGER_BYTES,
            "pass 1 must stay <= {STAGE1_TOOL_TRIGGER_BYTES} bytes, got {}",
            pass1.len()
        );
        assert!(pass1.contains("[compacted "), "{pass1}");

        // Running Stage 1 a second time MUST be a strict no-op (byte-identical)!
        stage1_prune_and_trim_reasoning(&mut msgs, 2);
        let pass2 = match &msgs[2] {
            ChatMessage::Tool { content, .. } => content.clone(),
            _ => panic!("expected tool"),
        };
        assert_eq!(pass1, pass2, "U7: multibyte Stage-1 compaction must be strictly idempotent");
    }

    #[test]
    fn continuous_context_tail_budget_matches_langwatch_sweet_spot() {
        // Lab Job 38 Qwen4-35B-A3B profiles: T ≈ 0.23W holds R ≈ 0.50 across all windows!
        // 131K -> ~30.1K (R=0.56), 196K -> ~45.2K (R=0.50), 262K -> 60K (R=0.48).
        let b_128k = compute_verbatim_tail_budget(131_072, false);
        assert!((30_000..=32_000).contains(&b_128k), "got {b_128k}");
        let b_192k = compute_verbatim_tail_budget(196_608, false);
        assert!((44_000..=46_000).contains(&b_192k), "got {b_192k}");
        // 256K window -> capped at 60K verbatim tail
        assert_eq!(compute_verbatim_tail_budget(262_144, false), 60_000);
        // Emergency overflow -> 15% capped at 24K
        assert_eq!(compute_verbatim_tail_budget(131_072, true), 19_660);
        assert_eq!(compute_verbatim_tail_budget(262_144, true), 24_000);
    }

    #[tokio::test]
    async fn stage2_fires_on_first_proactive_trigger_keeping_verbatim_token_tail() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 32768];
            let _ = s.read(&mut buf).await.unwrap();
            let body = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"<state_snapshot><overall_goal>Long coding session</overall_goal><next_step>Continue cleanly</next_step></state_snapshot>\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        cfg.api_key = Some("test".into());
        let client = AlexLlmClient::new(cfg).unwrap();

        let mut msgs = vec![
            ChatMessage::System("sys".into()),
            ChatMessage::user_text("initial task"),
        ];
        // Build 20 turns (~20K chars ~ 5K tokens) on a 6K window so Stage 2 triggers proactively
        // WITHOUT running Stage 1 first, retaining the recent turns verbatim!
        for i in 0..10 {
            msgs.push(ChatMessage::Assistant {
                content: Some(format!("turn {i}: {}", "a".repeat(800))),
                reasoning_content: Some(format!("reasoning {i}: KEEP_TAIL_MARKER_{i}")),
                tool_calls: vec![],
            });
            msgs.push(ChatMessage::user_text(format!("follow up {i}: {}", "b".repeat(800))));
        }

        let stage = compact_messages_tiered_async(&client, &mut msgs, &[], 6_000, false, Path::new("/tmp/s.jsonl")).await;
        server.await.unwrap();
        assert_eq!(stage, "stage2_model_snapshot", "P0-5: Stage 2 must fire on FIRST proactive trigger");
        let serialized = serde_json::to_string(&msgs.iter().map(ChatMessage::to_wire_json).collect::<Vec<_>>()).unwrap();
        assert!(serialized.contains("<state_snapshot>"), "{serialized}");
        // Newest turn's verbatim reasoning & content survived untouched!
        assert!(serialized.contains("KEEP_TAIL_MARKER_9"), "recent verbatim tail must survive: {serialized}");
        // Oldest folded turn was replaced by snapshot!
        assert!(!serialized.contains("KEEP_TAIL_MARKER_0"), "older middle must be folded: {serialized}");
    }

    #[test]
    fn stage1_deduplicates_superseded_reads_while_preserving_disjoint_slices_and_failed_edits() {
        use alex_agentd::alex_llm::ToolCall;

        let big_body = "    let x = 1;\n".repeat(120); // > 1800 bytes
        let mut msgs = vec![
            ChatMessage::System("sys".into()),
            ChatMessage::user_text("refactor solver"),
            // Turn 1: read ./src/solver.rs lines 1-200 (will be superseded by later covering read!)
            ChatMessage::Assistant {
                content: None,
                reasoning_content: None,
                tool_calls: vec![ToolCall {
                    id: "c1".into(),
                    name: "read".into(),
                    arguments: r#"{"path":"./src/solver.rs","offset":1,"limit":200}"#.into(),
                }],
            },
            ChatMessage::Tool {
                tool_call_id: "c1".into(),
                name: "read".into(),
                content: format!("File: ./src/solver.rs (lines 1-200 of 400)\n{big_body}"),
            },
            // Turn 2: read src/solver.rs lines 201-400 (DISJOINT slice — must NOT be superseded by lines 1-200!)
            ChatMessage::Assistant {
                content: None,
                reasoning_content: None,
                tool_calls: vec![ToolCall {
                    id: "c2".into(),
                    name: "read".into(),
                    arguments: r#"{"path":"src/solver.rs","offset":201,"limit":200}"#.into(),
                }],
            },
            ChatMessage::Tool {
                tool_call_id: "c2".into(),
                name: "read".into(),
                content: "File: src/solver.rs (lines 201-400 of 400)\n  201: fn second_half() {}\n".into(),
            },
            // Turn 3: read keep.rs + FAILED edit on keep.rs -> read MUST stay intact!
            ChatMessage::Assistant {
                content: None,
                reasoning_content: None,
                tool_calls: vec![
                    ToolCall {
                        id: "c3".into(),
                        name: "read".into(),
                        arguments: r#"{"path":"keep.rs"}"#.into(),
                    },
                    ToolCall {
                        id: "c4".into(),
                        name: "edit".into(),
                        arguments: r#"{"path":"keep.rs","old_text":"missing","new_text":"ok"}"#.into(),
                    },
                ],
            },
            ChatMessage::Tool {
                tool_call_id: "c3".into(),
                name: "read".into(),
                content: "File: keep.rs (lines 1-10 of 10)\n    1: fn keep() {}\n".into(),
            },
            ChatMessage::Tool {
                tool_call_id: "c4".into(),
                name: "edit".into(),
                content: "ERROR: old_text not found in keep.rs".into(),
            },
            // Turn 4: old read of mutated.rs before cutoff, followed by successful edit -> superseded in Stage 1!
            ChatMessage::Assistant {
                content: None,
                reasoning_content: None,
                tool_calls: vec![ToolCall {
                    id: "c5".into(),
                    name: "read".into(),
                    arguments: r#"{"path":"mutated.rs"}"#.into(),
                }],
            },
            ChatMessage::Tool {
                tool_call_id: "c5".into(),
                name: "read".into(),
                content: format!("File: mutated.rs (lines 1-80 of 80)\n{big_body}"),
            },
            // Turn 5 (inside recent window): re-read src/solver.rs lines 1-200 + edit mutated.rs + write wiped.rs
            ChatMessage::Assistant {
                content: None,
                reasoning_content: None,
                tool_calls: vec![
                    ToolCall {
                        id: "c6".into(),
                        name: "read".into(),
                        arguments: r#"{"path":"src/solver.rs","offset":1,"limit":200}"#.into(),
                    },
                    ToolCall {
                        id: "c7".into(),
                        name: "edit".into(),
                        arguments: r#"{"path":"mutated.rs","old_text":"a","new_text":"b"}"#.into(),
                    },
                ],
            },
            ChatMessage::Tool {
                tool_call_id: "c6".into(),
                name: "read".into(),
                content: "File: src/solver.rs (lines 1-200 of 400)\n    1: // fresh snapshot\n".into(),
            },
            ChatMessage::Tool {
                tool_call_id: "c7".into(),
                name: "edit".into(),
                content: "Edited mutated.rs (1 replacement, exact match, 200 bytes)".into(),
            },
        ];

        // Turn 5 is indices 11..14 (3 messages), so keep_recent_msgs = 3 places c5 (idx 10) before cutoff!
        stage1_prune_and_trim_reasoning(&mut msgs, 3);

        // c1 (./src/solver.rs 1-200) was superseded by c6 (src/solver.rs 1-200)!
        match &msgs[3] {
            ChatMessage::Tool { content, .. } => {
                assert_eq!(
                    content,
                    "[superseded read of ./src/solver.rs (lines 1-200); newer read later in conversation]"
                );
            }
            _ => panic!("expected tool"),
        }
        // c2 (src/solver.rs 201-400) is a disjoint slice -> MUST remain intact!
        match &msgs[5] {
            ChatMessage::Tool { content, .. } => {
                assert!(content.contains("fn second_half()"), "disjoint slice lost: {content}");
            }
            _ => panic!("expected tool"),
        }
        // c3 (keep.rs) had only a FAILED edit -> MUST remain intact!
        match &msgs[7] {
            ChatMessage::Tool { content, .. } => {
                assert!(content.contains("fn keep()"), "failed edit must not supersede read: {content}");
            }
            _ => panic!("expected tool"),
        }
        // c5 (mutated.rs before cutoff) was superseded by successful edit c7!
        match &msgs[10] {
            ChatMessage::Tool { content, .. } => {
                assert_eq!(
                    content,
                    "[superseded read of mutated.rs (lines 1-80); newer edit later in conversation]"
                );
            }
            _ => panic!("expected tool"),
        }
        // c6 (latest read of src/solver.rs) MUST stay verbatim!
        match &msgs[12] {
            ChatMessage::Tool { content, .. } => {
                assert!(content.contains("// fresh snapshot"), "latest read altered: {content}");
            }
            _ => panic!("expected tool"),
        }

        // Strict idempotency check: second pass changes zero messages!
        let snapshot = msgs.clone();
        assert_eq!(deduplicate_superseded_reads(&mut msgs), 0);
        stage1_prune_and_trim_reasoning(&mut msgs, 3);
        assert_eq!(msgs, snapshot, "superseded read deduplication must be strictly idempotent");
    }

    #[test]
    fn zero_loss_dedupe_collapses_shrunken_file_when_later_read_covers_entire_file() {
        let mut msgs = vec![
            ChatMessage::Tool {
                tool_call_id: "r1".into(),
                name: "read".into(),
                content: "File: shrink.py (lines 1-200 of 200)\n    1: old_v1\n".into(),
            },
            ChatMessage::Tool {
                tool_call_id: "e1".into(),
                name: "edit".into(),
                content: "Edited shrink.py (1 replacement, exact match, 500 bytes)".into(),
            },
            ChatMessage::Tool {
                tool_call_id: "r2".into(),
                name: "read".into(),
                content: "File: shrink.py (lines 1-150 of 150)\n    1: fresh_v2\n".into(),
            },
        ];
        assert_eq!(deduplicate_superseded_reads(&mut msgs), 1);
        match &msgs[0] {
            ChatMessage::Tool { content, .. } => {
                assert_eq!(
                    content,
                    "[superseded read of shrink.py (lines 1-200); newer read later in conversation]"
                );
            }
            _ => panic!("expected tool"),
        }
        match &msgs[2] {
            ChatMessage::Tool { content, .. } => assert!(content.contains("fresh_v2")),
            _ => panic!("expected tool"),
        }
    }

    #[test]
    fn path_normalization_preserves_native_filename_distinctions() {
        assert_eq!(normalize_read_path("./src/lib.rs"), normalize_read_path("src/lib.rs"));
        assert_eq!(normalize_read_path("src//a/../lib.rs"), normalize_read_path("src/lib.rs"));
        // Leading/trailing spaces are distinct filenames on native filesystems.
        assert_ne!(normalize_read_path(" file.rs "), normalize_read_path("file.rs"));
        #[cfg(unix)]
        {
            // On Unix, backslash is a literal filename character, NOT a path separator!
            assert_ne!(normalize_read_path(r"src\lib.rs"), normalize_read_path("src/lib.rs"));
            let mut msgs = vec![
                ChatMessage::Tool {
                    tool_call_id: "r1".into(),
                    name: "read".into(),
                    content: "File: src\\lib.rs (lines 1-10 of 10)\n    1: backslash_file\n".into(),
                },
                ChatMessage::Tool {
                    tool_call_id: "r2".into(),
                    name: "read".into(),
                    content: "File: src/lib.rs (lines 1-10 of 10)\n    1: slash_file\n".into(),
                },
            ];
            assert_eq!(deduplicate_superseded_reads(&mut msgs), 0);
            match &msgs[0] {
                ChatMessage::Tool { content, .. } => assert!(content.contains("backslash_file")),
                _ => panic!("expected tool"),
            }
        }
    }

    #[test]
    fn zero_loss_dedupe_collapses_written_file_reads_but_keeps_recent_edited_file_reads() {
        use alex_agentd::alex_llm::ToolCall;

        let mut msgs = vec![
            ChatMessage::Assistant {
                content: None,
                reasoning_content: None,
                tool_calls: vec![
                    ToolCall { id: "r1".into(), name: "read".into(), arguments: r#"{"path":"full.rs"}"#.into() },
                    ToolCall { id: "r2".into(), name: "read".into(), arguments: r#"{"path":"partial.rs"}"#.into() },
                ],
            },
            ChatMessage::Tool {
                tool_call_id: "r1".into(),
                name: "read".into(),
                content: "File: full.rs (lines 1-50 of 50)\n    1: old\n".into(),
            },
            ChatMessage::Tool {
                tool_call_id: "r2".into(),
                name: "read".into(),
                content: "File: partial.rs (lines 1-50 of 50)\n    1: surround\n".into(),
            },
            ChatMessage::Assistant {
                content: None,
                reasoning_content: None,
                tool_calls: vec![
                    ToolCall { id: "w1".into(), name: "write".into(), arguments: r#"{"path":"full.rs","content":"new"}"#.into() },
                    ToolCall { id: "e1".into(), name: "edit".into(), arguments: r#"{"path":"partial.rs","old_text":"x","new_text":"y"}"#.into() },
                ],
            },
            ChatMessage::Tool {
                tool_call_id: "w1".into(),
                name: "write".into(),
                content: "Wrote full.rs (3 bytes, 1 lines)".into(),
            },
            ChatMessage::Tool {
                tool_call_id: "e1".into(),
                name: "edit".into(),
                content: "Edited partial.rs (1 replacement, exact match, 20 bytes)".into(),
            },
        ];

        // Zero-loss dedupe (used on Stage-2 retained verbatim tail): full-file `write` supersedes
        // r1, while partial `edit` does NOT wipe r2 until a newer read or Stage-1 age-out!
        assert_eq!(deduplicate_superseded_reads(&mut msgs), 1);
        match &msgs[1] {
            ChatMessage::Tool { content, .. } => {
                assert!(content.contains("[superseded read of full.rs (lines 1-50); newer write"), "{content}");
            }
            _ => panic!("expected tool"),
        }
        match &msgs[2] {
            ChatMessage::Tool { content, .. } => {
                assert!(content.contains("1: surround"), "recent read before single edit must stay: {content}");
            }
            _ => panic!("expected tool"),
        }
    }

    #[test]
    fn radix_3zone_policy_matches_langwatch_calibrated_thresholds() {
        let w = 262_144;
        // 1. Warm (>=90% hit) + low GPU KV pressure (<0.50): defer up to 90% (~235.9K), pre-warm at 80% of that (~188.7K)
        let warm_hold = decide_radix_compaction(&RadixCompactionInput {
            est_tokens: 210_000,
            context_window: w,
            message_count: 20,
            last_kv_hit_pct: Some(98.8),
            last_kv_pressure: Some(0.32),
        });
        assert_eq!(warm_hold.zone, RadixCompactionZone::WarmDeferred);
        assert_eq!(warm_hold.threshold_pct, 90);
        assert!(!warm_hold.should_compact, "must defer compaction at 210K when warm + low pressure");
        assert!(warm_hold.should_prewarm, "must trigger background pre-warm above ~189K");
        assert!(warm_hold.prefer_warm_fork);

        let warm_ceiling = decide_radix_compaction(&RadixCompactionInput {
            est_tokens: 237_000,
            context_window: w,
            message_count: 20,
            last_kv_hit_pct: Some(99.3),
            last_kv_pressure: Some(0.32),
        });
        assert!(warm_ceiling.should_compact);
        assert!(!warm_ceiling.should_prewarm);
        assert!(warm_ceiling.prefer_warm_fork);

        // 2. Warm (>=90% hit) without gateway pressure header: conservative 85% deferral (~222.8K)
        let warm_no_pressure = decide_radix_compaction(&RadixCompactionInput {
            est_tokens: 215_000,
            context_window: w,
            message_count: 20,
            last_kv_hit_pct: Some(96.0),
            last_kv_pressure: None,
        });
        assert_eq!(warm_no_pressure.zone, RadixCompactionZone::WarmDeferred);
        assert_eq!(warm_no_pressure.threshold_pct, 85);
        assert!(!warm_no_pressure.should_compact);
        assert!(warm_no_pressure.should_prewarm);

        // 3. Cold / evicted (<30% hit) past 60% (~157K): compact IMMEDIATELY via isolated summarizer (prefer_warm_fork=false!)
        let cold = decide_radix_compaction(&RadixCompactionInput {
            est_tokens: 162_000,
            context_window: w,
            message_count: 20,
            last_kv_hit_pct: Some(12.0),
            last_kv_pressure: Some(0.25),
        });
        assert_eq!(cold.zone, RadixCompactionZone::ColdEvicted);
        assert_eq!(cold.threshold_pct, 60);
        assert!(cold.should_compact);
        assert!(!cold.prefer_warm_fork, "evicted cold prefix must NOT pay cold full-history fork prefill");

        // 4. High GPU KV pressure (>=0.70) past 60%: cooperative early compact (keeps warm fork when prefix is warm!)
        let pressured = decide_radix_compaction(&RadixCompactionInput {
            est_tokens: 162_000,
            context_window: w,
            message_count: 20,
            last_kv_hit_pct: Some(95.0),
            last_kv_pressure: Some(0.76),
        });
        assert_eq!(pressured.zone, RadixCompactionZone::HighKvPressure);
        assert_eq!(pressured.threshold_pct, 60);
        assert!(pressured.should_compact);
        assert!(pressured.prefer_warm_fork);

        // 5. Standard fallback when telemetry is unknown: exact 78% baseline
        let std_hold = decide_radix_compaction(&RadixCompactionInput {
            est_tokens: 190_000,
            context_window: w,
            message_count: 20,
            last_kv_hit_pct: None,
            last_kv_pressure: None,
        });
        assert_eq!(std_hold.zone, RadixCompactionZone::Standard);
        assert_eq!(std_hold.threshold_pct, 78);
        assert!(!std_hold.should_compact);
        assert!(std_hold.should_prewarm);
    }

    #[tokio::test]
    async fn warm_fork_preserves_tools_and_session_and_falls_back_when_tool_calls_emitted() {
        let sample_tools = vec![ToolDef {
            name: "read".into(),
            description: "Read a file".into(),
            parameters: serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
        }];

        // Case A: Warm-fork succeeds — server asserts byte-identical `tools`, NO `tool_choice:"none"`,
        // pinned `x-alex-session-id`, and full live history preserved.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_a = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                    let cl: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if raw.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&raw);
            let req_low = req.to_ascii_lowercase();
            assert!(req_low.contains("x-alex-session-id: radix-sess-1"), "{req}");
            assert!(req_low.contains("x-alex-turn-kind: snapshot"), "{req}");
            assert!(req.contains("\"tools\":[{"), "warm fork MUST keep byte-identical tools: {req}");
            assert!(!req.contains("\"tool_choice\":\"none\""), "MUST NEVER send tool_choice=none (0% Radix hit!): {req}");
            assert!(req.contains("LIVE_HISTORY_MARKER_0"), "warm fork must carry live prefix: {req}");
            assert!(req.contains("\"enable_thinking\":false"), "{req}");

            let body = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"<analysis>ok</analysis><state_snapshot><overall_goal>Radix warm fork</overall_goal></state_snapshot>\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::High);
        cfg.api_key = Some("test".into());
        let client = AlexLlmClient::new(cfg).unwrap();
        let mut msgs = vec![ChatMessage::System("sys".into()), ChatMessage::user_text("task")];
        for i in 0..8 {
            msgs.push(ChatMessage::Assistant {
                content: Some(format!("LIVE_HISTORY_MARKER_{i} {}", "x".repeat(400))),
                reasoning_content: None,
                tool_calls: vec![],
            });
            msgs.push(ChatMessage::user_text(format!("u{i} {}", "y".repeat(400))));
        }

        let stage = compact_messages_radix_async(
            &client,
            &mut msgs,
            &sample_tools,
            262_144,
            false,
            Path::new("/tmp/s.jsonl"),
            RadixCompactOpts {
                session_id: Some("radix-sess-1"),
                prefer_warm_fork: true,
            },
        )
        .await;
        srv_a.await.unwrap();
        assert_eq!(stage, "stage2_warm_fork_snapshot");

        // Case B: Warm-fork emits unwanted `tool_calls` -> cleanly falls back to isolated summarizer!
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let srv_b = tokio::spawn(async move {
            for req_idx in 0..2 {
                let (mut s, _) = listener_b.accept().await.unwrap();
                let mut buf = vec![0u8; 32768];
                let _ = s.read(&mut buf).await.unwrap();
                let body = if req_idx == 0 {
                    concat!(
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tc1\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                        "data: [DONE]\n\n"
                    )
                } else {
                    concat!(
                        "data: {\"choices\":[{\"delta\":{\"content\":\"<state_snapshot><overall_goal>Fallback isolated snapshot</overall_goal></state_snapshot>\"},\"finish_reason\":\"stop\"}]}\n\n",
                        "data: [DONE]\n\n"
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let mut cfg_b = AlexLlmConfig::new(format!("http://{addr_b}/v1"), "alex", ThinkingLevel::High);
        cfg_b.api_key = Some("test".into());
        let client_b = AlexLlmClient::new(cfg_b).unwrap();
        let mut msgs_b = vec![ChatMessage::System("sys".into()), ChatMessage::user_text("task")];
        for i in 0..8 {
            msgs_b.push(ChatMessage::Assistant {
                content: Some(format!("turn {i} {}", "x".repeat(400))),
                reasoning_content: None,
                tool_calls: vec![],
            });
            msgs_b.push(ChatMessage::user_text(format!("u{i} {}", "y".repeat(400))));
        }
        let stage_b = compact_messages_radix_async(
            &client_b,
            &mut msgs_b,
            &sample_tools,
            262_144,
            false,
            Path::new("/tmp/s.jsonl"),
            RadixCompactOpts {
                session_id: Some("radix-sess-2"),
                prefer_warm_fork: true,
            },
        )
        .await;
        srv_b.await.unwrap();
        assert_eq!(stage_b, "stage2_model_snapshot");
    }

    #[tokio::test]
    async fn async_prewarm_compaction_sends_max_tokens_1_prewarm_and_preserves_appended_turns() {
        let sample_tools = vec![ToolDef {
            name: "bash".into(),
            description: "Run shell".into(),
            parameters: serde_json::json!({"type": "object", "properties": {"command": {"type": "string"}}}),
        }];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                        let cl: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if raw.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&raw);
                let req_low = req.to_ascii_lowercase();
                if idx == 0 {
                    assert!(req_low.contains("x-alex-turn-kind: snapshot"), "{req}");
                    assert!(req.contains("\"tools\":[{"), "{req}");
                } else {
                    assert!(req_low.contains("x-alex-turn-kind: prewarm"), "{req}");
                    assert!(req_low.contains("x-alex-session-id: prewarm-sess"), "{req}");
                    assert!(req.contains("\"max_tokens\":1"), "prewarm must request 1 token: {req}");
                    assert!(req.contains("\"tools\":[{"), "prewarm must keep byte-identical tools: {req}");
                    assert!(req.contains("<state_snapshot>"), "prewarm must warm compacted digest prefix: {req}");
                }
                let body = if idx == 0 {
                    concat!(
                        "data: {\"choices\":[{\"delta\":{\"content\":\"<state_snapshot><overall_goal>Prewarmed goal</overall_goal></state_snapshot>\"},\"finish_reason\":\"stop\"}]}\n\n",
                        "data: [DONE]\n\n"
                    )
                } else {
                    "data: {\"choices\":[{\"delta\":{\"content\":\"\"},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex", ThinkingLevel::High);
        cfg.api_key = Some("test".into());
        let client = AlexLlmClient::new(cfg).unwrap();

        let mut msgs = vec![ChatMessage::System("sys".into()), ChatMessage::user_text("task")];
        for i in 0..10 {
            msgs.push(ChatMessage::Assistant {
                content: Some(format!("OLD_TURN_{i} {}", "a".repeat(600))),
                reasoning_content: None,
                tool_calls: vec![],
            });
            msgs.push(ChatMessage::user_text(format!("u{i} {}", "b".repeat(600))));
        }

        let prewarm = build_prewarmed_compaction(
            client,
            msgs.clone(),
            sample_tools.clone(),
            12_000,
            PathBuf::from("/tmp/s.jsonl"),
            "prewarm-sess".into(),
            true,
        )
        .await
        .expect("prewarm must succeed");
        server.await.unwrap();

        // Simulate new turns appended while background pre-warm ran!
        msgs.push(ChatMessage::Assistant {
            content: Some("NEW_TURN_APPENDED_DURING_PREWARM".into()),
            reasoning_content: None,
            tool_calls: vec![],
        });
        msgs.push(ChatMessage::user_text("LATEST_USER_TURN_AFTER_PREWARM"));

        let stage = apply_prewarmed_compaction(&mut msgs, &sample_tools, 12_000, prewarm)
            .expect("splice must succeed");
        assert_eq!(stage, "stage2_prewarm_radix");
        let serialized = serde_json::to_string(&msgs.iter().map(ChatMessage::to_wire_json).collect::<Vec<_>>()).unwrap();
        assert!(serialized.contains("Prewarmed goal"), "{serialized}");
        assert!(serialized.contains("NEW_TURN_APPENDED_DURING_PREWARM"), "{serialized}");
        assert!(serialized.contains("LATEST_USER_TURN_AFTER_PREWARM"), "{serialized}");
        assert!(!serialized.contains("OLD_TURN_0"), "older middle must be folded: {serialized}");
    }

    #[test]
    fn compact_at_tokens_caps_262k_proactive_compaction_and_prewarm() {
        let obs = RadixCompactionInput {
            est_tokens: 112_000,
            context_window: 262_144,
            message_count: 20,
            last_kv_hit_pct: None,
            last_kv_pressure: None,
        };
        let uncapped = decide_radix_compaction_with_cap(&obs, None);
        assert!(!uncapped.should_compact);
        assert_eq!(uncapped.threshold_tokens, (262_144 * 78) / 100);

        let capped = decide_radix_compaction_with_cap(&obs, Some(110_000));
        assert!(capped.should_compact);
        assert_eq!(capped.threshold_tokens, 110_000);

        let prewarm_obs = RadixCompactionInput { est_tokens: 90_000, ..obs };
        let prewarm = decide_radix_compaction_with_cap(&prewarm_obs, Some(110_000));
        assert!(!prewarm.should_compact);
        assert!(prewarm.should_prewarm);

        let min_clamped = decide_radix_compaction_with_cap(&obs, Some(1_000));
        assert_eq!(min_clamped.threshold_tokens, COMPACTION_MIN_CAP_TOKENS);
    }
}
