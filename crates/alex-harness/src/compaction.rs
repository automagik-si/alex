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

use std::path::Path;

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

/// Compute the verbatim recent-tail token budget retained across Stage-2 compaction:
/// - Proactive compaction on >=100K windows keeps 30K–60K tokens verbatim (~28% of W, clamped
///   to `[30_000, 60_000]` -> ~36.7K on 131K Qwen4, 60K on 256K), giving a continuous context feel
///   that preserves 85%+ of repeat file touches while resetting occupancy to ~30–35% of W.
/// - Proactive compaction on smaller windows keeps 25% of W.
/// - Emergency HTTP 400 overflow recovery (`force_fold`) keeps 15% of W (capped at 24K).
pub fn compute_verbatim_tail_budget(context_window: u32, force_fold: bool) -> u64 {
    let w = context_window as u64;
    if force_fold {
        ((w * 15) / 100).min(24_000)
    } else if w >= 100_000 {
        ((w * 28) / 100).clamp(30_000, 60_000)
    } else {
        (w * 25) / 100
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

/// Stage 1 compaction (`P-T4`):
/// - Keeps at most the 2 newest PNG user messages intact
/// - Truncates oversized older tool outputs (> 1200 bytes)
/// - Trims old `reasoning_content` on assistant turns strictly older than `keep_recent_msgs`
///   (leaving recent turns' `reasoning_content` 100% verbatim for Full-Think continuity!).
pub fn stage1_prune_and_trim_reasoning(messages: &mut [ChatMessage], keep_recent_msgs: usize) -> usize {
    let cutoff = messages.len().saturating_sub(keep_recent_msgs);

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
    let mut kept_msgs = 0usize;
    let mut start = messages.len();
    for i in (min_start + 1..messages.len()).rev() {
        let msg_tokens = estimate_messages_tokens(std::slice::from_ref(&messages[i]), &[]);
        if kept_msgs >= min_tail_msgs && acc_tokens.saturating_add(msg_tokens) > effective_budget {
            break;
        }
        acc_tokens = acc_tokens.saturating_add(msg_tokens);
        kept_msgs += 1;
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

/// Continuous-context tiered async compaction (Lab Job 37 P0-4/P0-5 + LangWatch 30K–60K tail):
/// 1. **Stage 2 FIRST (`stage2_model_snapshot` / `stage2_fold_fallback`):** Fires immediately on
///    the first trigger with a token-budgeted verbatim tail (`compute_verbatim_tail_budget`),
///    folding the older middle into a dense 9-tag `<state_snapshot>` (thinking OFF, temp 0.0,
///    no tools, `<analysis>` stripped) and enforcing the image working-set cap ONLY during the
///    compaction event.
/// 2. **Stage 1 Fallback ONLY (`stage1_prune_p_t4`):** Runs only if Stage 2 could not fold (too
///    few messages) or if the post-snapshot context is still >=68% (e.g. giant single tail tool output).
pub async fn compact_messages_tiered_async(
    client: &AlexLlmClient,
    messages: &mut Vec<ChatMessage>,
    tools: &[ToolDef],
    context_window: u32,
    force_fold: bool,
    session_log_path: &Path,
) -> &'static str {
    let target_tokens = (context_window as u64 * 68) / 100;
    if let Some(stage2_label) =
        fold_middle_with_model_snapshot(client, messages, context_window, force_fold, session_log_path).await
    {
        // Fold excess PNGs inside the retained tail ONLY during this compaction event (P0-4).
        let _ = enforce_image_working_set(messages, context_window);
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

async fn fold_middle_with_model_snapshot(
    client: &AlexLlmClient,
    messages: &mut Vec<ChatMessage>,
    context_window: u32,
    force_fold: bool,
    session_log_path: &Path,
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

    let (snapshot_body, stage_label) = match request_model_state_snapshot(client, &transcript).await {
        Some(snap) => (snap, "stage2_model_snapshot"),
        None => (fallback_digest, "stage2_fold_fallback"),
    };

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
    summary_text.push_str("Continue from the live workspace files on disk and the verbatim recent turns below.\n</post_compact_restore>");

    let mut summary_parts = vec![ContentPart::Text(summary_text)];
    if !reattach_pngs.is_empty() {
        summary_parts.push(ContentPart::Text(REATTACH_BOUNDARY.to_string()));
        for (caption, png_part) in reattach_pngs {
            summary_parts.push(ContentPart::Text(caption));
            summary_parts.push(png_part);
        }
    }

    let mut next = Vec::with_capacity(prefix_len + 2 + (messages.len() - tail_start));
    next.extend(messages[..prefix_len].iter().cloned());
    if tail_start < messages.len() && matches!(messages[tail_start], ChatMessage::Assistant { .. }) {
        next.push(ChatMessage::Assistant {
            content: Some("Checkpoint reached; summarizing earlier work before continuing.".into()),
            reasoning_content: None,
            tool_calls: vec![],
        });
        next.push(ChatMessage::User { parts: summary_parts });
    } else if summary_parts.len() > 1 {
        // Need a user message to carry reattached PNGs cleanly without breaking role alternation.
        next.push(ChatMessage::Assistant {
            content: Some("Checkpoint reached; restoring compacted state snapshot and recent PNGs.".into()),
            reasoning_content: None,
            tool_calls: vec![],
        });
        next.push(ChatMessage::User { parts: summary_parts });
    } else {
        let only_text = match summary_parts.into_iter().next() {
            Some(ContentPart::Text(t)) => t,
            _ => String::new(),
        };
        next.push(ChatMessage::Assistant {
            content: Some(only_text),
            reasoning_content: None,
            tool_calls: vec![],
        });
    }
    next.extend(messages[tail_start..].iter().cloned());
    *messages = next;
    Some(stage_label)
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
        // 131K Qwen4 Pure BF16 KV window -> ~36.7K verbatim tail (in 30K-60K sweet spot!)
        let b_128k = compute_verbatim_tail_budget(131_072, false);
        assert!((30_000..=60_000).contains(&b_128k), "got {b_128k}");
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
}
