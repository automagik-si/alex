//! Composable System-1 Lego Wave Pipeline Engine:
//! - Parallel *within* each wave (`tokio::task::JoinSet`) -> wall-clock = max(blocks), not sum!
//! - Sequential *across* waves -> strict privacy boundaries (Wave 2 only sees scrubbed text!).
//! - Supports `extract`, `decide`, `write`, `rewrite`, and deterministic `<0.5 ms` `oracle` blocks.
//! - Ephemeral in-RAM per-session `SessionVault` + strict `fail_closed` semantics.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use alex_protocol::dataguard::{
    DataGuardRpcRequest, DataGuardRpcResponse, DisclosedCard, ImageAttachment, InboundAction,
    OutboundAction, RedactionSummary, WaveMetric,
};
use anyhow::{Result, anyhow};
use reqwest::Client;
use serde_json::Value;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::belt::Detection;
use crate::clients::{BlockOutcome, build_http_client, run_block, validate_images};
use crate::combine::combine;
use crate::config::{BlockKind, ResolvedConfig};
use crate::oracles::{check_outbound_oracles, find_leaked_policy_code};
use crate::tag::SessionVault;

pub struct PipelineEngine {
    cfg: Arc<ResolvedConfig>,
    http: Arc<Client>,
    sessions: Mutex<HashMap<String, SessionVault>>,
}

impl PipelineEngine {
    pub fn new(cfg: ResolvedConfig) -> Result<Self> {
        let http = build_http_client()?;
        Ok(Self {
            cfg: Arc::new(cfg),
            http: Arc::new(http),
            sessions: Mutex::new(HashMap::new()),
        })
    }

    pub fn config(&self) -> &ResolvedConfig {
        &self.cfg
    }

    async fn with_session_vault<F, R>(&self, session_id: &str, f: F) -> R
    where
        F: FnOnce(&mut SessionVault) -> R,
    {
        let mut map = self.sessions.lock().await;
        let style = self.cfg.dataguard.token_style;
        let vault = map
            .entry(session_id.to_string())
            .or_insert_with(|| SessionVault::new_ephemeral(style));
        f(vault)
    }

    pub async fn handle_rpc(&self, req: DataGuardRpcRequest) -> DataGuardRpcResponse {
        match req {
            DataGuardRpcRequest::Health => {
                let active_sessions = self.sessions.lock().await.len();
                DataGuardRpcResponse::Health {
                    version: alex_protocol::dataguard::DATAGUARD_RPC_VERSION,
                    enabled: self.cfg.is_active(),
                    fail_closed: self.cfg.fail_closed(),
                    inbound_waves: self.cfg.pipeline.inbound.wave.len(),
                    outbound_waves: self.cfg.pipeline.outbound.wave.len(),
                    active_sessions,
                }
            }
            DataGuardRpcRequest::CloseSession { session_id } => {
                self.sessions.lock().await.remove(&session_id);
                DataGuardRpcResponse::Ok
            }
            DataGuardRpcRequest::Unscrub { session_id, text } => {
                let (restored, orphan_tags) = self
                    .with_session_vault(&session_id, |v| v.translate_back(&text))
                    .await;
                DataGuardRpcResponse::UnscrubResult {
                    text: restored,
                    orphan_tags,
                }
            }
            DataGuardRpcRequest::BeforeToolCall {
                session_id,
                tool_name,
                args_json,
            } => {
                if !self.cfg.dataguard.allows_unscrub_tool(&tool_name) {
                    return DataGuardRpcResponse::ToolResult {
                        text: args_json,
                        modified: false,
                        blocked: false,
                        reason: None,
                        tag_count: 0,
                    };
                }
                let (restored, orphans) = self
                    .with_session_vault(&session_id, |v| v.translate_back(&args_json))
                    .await;
                let modified = restored != args_json;
                DataGuardRpcResponse::ToolResult {
                    text: restored,
                    modified,
                    blocked: false,
                    reason: (!orphans.is_empty()).then(|| format!("orphan tags: {orphans:?}")),
                    tag_count: 0,
                }
            }
            DataGuardRpcRequest::AfterToolResult {
                session_id,
                tool_name,
                result_text,
            } => {
                self.eval_after_tool_result(&session_id, &tool_name, &result_text)
                    .await
            }
            DataGuardRpcRequest::Inbound {
                session_id,
                text,
                context,
                images,
            } => {
                self.eval_inbound(&session_id, &text, context.as_deref(), &images)
                    .await
            }
            DataGuardRpcRequest::Outbound {
                session_id,
                draft,
                context,
                tool_payloads,
                unscrub_for_user,
                images,
            } => {
                self.eval_outbound(
                    &session_id,
                    &draft,
                    context.as_deref(),
                    &tool_payloads,
                    unscrub_for_user,
                    &images,
                )
                .await
            }
        }
    }

    /// Scrub a tool result through Tier-1 AND any configured Wave-1 Tier-2 `extract` models
    /// before feeding it into the Main Brain's context.
    async fn eval_after_tool_result(
        &self,
        session_id: &str,
        tool_name: &str,
        result_text: &str,
    ) -> DataGuardRpcResponse {
        let guard = self.cfg.dataguard.canonical_guard_set();
        let mut belt_dets = crate::belt::detect_filtered(
            result_text,
            &guard,
            &self.cfg.dataguard.custom,
            self.cfg.dataguard.heuristic_names,
        );
        let mut model_dets: Vec<Detection> = Vec::new();

        // Run any configured Wave-1 Tier-2 `extract` blocks in parallel!
        if let Some(wave1) = self.cfg.pipeline.inbound.wave.first() {
            let mut join_set = JoinSet::new();
            for blk in &wave1.blocks {
                if blk.kind != BlockKind::Extract {
                    continue;
                }
                let alias = blk
                    .model
                    .clone()
                    .unwrap_or_else(|| "tier1_rust".to_string());
                let Some(spec) = self.cfg.models.models.get(&alias) else {
                    continue;
                };
                if spec.provider == crate::config::ModelProvider::BuiltinTier1 {
                    continue;
                }
                let blk_cloned = blk.clone();
                let cfg_arc = Arc::clone(&self.cfg);
                let http_arc = Arc::clone(&self.http);
                let txt = result_text.to_string();
                let ctx = format!("tool_result:{tool_name}");
                join_set.spawn(async move {
                    let spec = cfg_arc.models.models.get(&alias).expect("verified present");
                    let prompt_override =
                        cfg_arc.block_prompts.get(&blk_cloned.id).map(String::as_str);
                    let res = run_block(
                        http_arc,
                        &blk_cloned,
                        spec,
                        &cfg_arc.dataguard,
                        "tool_result",
                        &txt,
                        Some(&ctx),
                        prompt_override,
                        &[],
                    )
                    .await;
                    (blk_cloned, res)
                });
            }

            while let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok((blk, Ok(BlockOutcome::Extract {
                        detections,
                        action,
                        violation_code,
                        reason,
                        ..
                    }))) => {
                        model_dets.extend(detections);
                        if action != InboundAction::Allow {
                            let fail_closed = blk.fail_closed.unwrap_or(self.cfg.fail_closed());
                            if fail_closed {
                                return DataGuardRpcResponse::ToolResult {
                                    text: String::new(),
                                    modified: true,
                                    blocked: true,
                                    reason: Some(format!(
                                        "tool_result blocked by `{}` ({:?}: {})",
                                        blk.id,
                                        violation_code.unwrap_or_else(|| format!("{action:?}")),
                                        reason.unwrap_or_default()
                                    )),
                                    tag_count: 0,
                                };
                            }
                        }
                    }
                    Ok((blk, Err(err))) => {
                        let fail_closed = blk.fail_closed.unwrap_or(self.cfg.fail_closed());
                        if fail_closed {
                            return DataGuardRpcResponse::ToolResult {
                                text: String::new(),
                                modified: true,
                                blocked: true,
                                reason: Some(format!(
                                    "Wave-1 Tier-2 extractor `{}` failed on tool_result (fail_closed=true): {err}",
                                    blk.id
                                )),
                                tag_count: 0,
                            };
                        }
                    }
                    Err(e) => {
                        if self.cfg.fail_closed() {
                            return DataGuardRpcResponse::ToolResult {
                                text: String::new(),
                                modified: true,
                                blocked: true,
                                reason: Some(format!("tool_result extractor panicked: {e}")),
                                tag_count: 0,
                            };
                        }
                    }
                    Ok((_, Ok(_))) => {}
                }
            }
        }

        let combined = combine(model_dets, std::mem::take(&mut belt_dets));
        let (scrubbed, recs) = self
            .with_session_vault(session_id, |v| v.scrub_detections(result_text, &combined))
            .await;
        let modified = scrubbed != result_text;
        DataGuardRpcResponse::ToolResult {
            text: scrubbed,
            modified,
            blocked: false,
            reason: None,
            tag_count: recs.len(),
        }
    }

    pub async fn eval_inbound(
        &self,
        session_id: &str,
        raw_text: &str,
        context: Option<&str>,
        images: &[ImageAttachment],
    ) -> DataGuardRpcResponse {
        let mut current_text = raw_text.to_string();
        let mut all_redactions: Vec<RedactionSummary> = Vec::new();
        let mut unlocked_tools: Vec<String> = Vec::new();
        let mut card_ids: Vec<String> = Vec::new();
        let mut hints: Vec<String> = Vec::new();
        let mut metrics: Vec<WaveMetric> = Vec::new();

        // CRITICAL multimodal fail-closed checks:
        // 1. Validate MIME allowlist, base64 integrity, decoded size <= 8 MiB, count <= 4 (zero SSRF).
        // 2. If images are present and NO active Wave-1 extract/decide block has `supports_vision = true`,
        //    fail closed (`VISION_UNSCANNED`) rather than letting unscanned document/ID images bypass DataGuard!
        if !images.is_empty() {
            if let Err(err) = validate_images(images) {
                return DataGuardRpcResponse::InboundResult {
                    action: InboundAction::Block,
                    scrubbed_text: String::new(),
                    safe_reply: None,
                    violation_code: Some("INVALID_IMAGE_ATTACHMENT".into()),
                    reason: Some(err.to_string()),
                    unlocked_tools,
                    disclosed_cards: Vec::new(),
                    smart_hint: None,
                    tag_count: 0,
                    redactions: all_redactions,
                    wave_metrics: metrics,
                };
            }
            let wave1_supports_vision = self
                .cfg
                .pipeline
                .inbound
                .wave
                .first()
                .is_some_and(|w| {
                    w.blocks.iter().any(|b| {
                        matches!(b.kind, BlockKind::Extract | BlockKind::Decide)
                            && b.model
                                .as_deref()
                                .and_then(|alias| self.cfg.models.models.get(alias))
                                .is_some_and(|spec| spec.supports_vision)
                    })
                });
            if !wave1_supports_vision && self.cfg.fail_closed() {
                return DataGuardRpcResponse::InboundResult {
                    action: InboundAction::Block,
                    scrubbed_text: String::new(),
                    safe_reply: None,
                    violation_code: Some("VISION_UNSCANNED".into()),
                    reason: Some(
                        "inbound turn includes image attachment(s) but no active Wave-1 extract/decide model has supports_vision = true (fail_closed=true)".into(),
                    ),
                    unlocked_tools,
                    disclosed_cards: Vec::new(),
                    smart_hint: None,
                    tag_count: 0,
                    redactions: all_redactions,
                    wave_metrics: metrics,
                };
            }
        }

        for (wave_idx, wave) in self.cfg.pipeline.inbound.wave.iter().enumerate() {
            let mut join_set = JoinSet::new();
            let snapshot_text = current_text.clone();

            for blk in &wave.blocks {
                let blk_cloned = blk.clone();
                let wave_name = wave.name.clone();
                let cfg_arc = Arc::clone(&self.cfg);
                let http_arc = Arc::clone(&self.http);
                let txt = snapshot_text.clone();
                let ctx = context.map(String::from);
                let imgs = images.to_vec();

                join_set.spawn(async move {
                    let t0 = Instant::now();
                    let alias = blk_cloned
                        .model
                        .clone()
                        .unwrap_or_else(|| "tier1_rust".to_string());
                    let Some(spec) = cfg_arc.models.models.get(&alias) else {
                        let elapsed_ms = t0.elapsed().as_millis() as u64;
                        return (
                            wave_name,
                            blk_cloned,
                            elapsed_ms,
                            Err(anyhow!("missing model `{alias}`")),
                        );
                    };
                    let prompt_override = cfg_arc.block_prompts.get(&blk_cloned.id).map(String::as_str);
                    let res = run_block(
                        http_arc,
                        &blk_cloned,
                        spec,
                        &cfg_arc.dataguard,
                        "inbound",
                        &txt,
                        ctx.as_deref(),
                        prompt_override,
                        &imgs,
                    )
                    .await;
                    let elapsed_ms = t0.elapsed().as_millis() as u64;
                    (wave_name, blk_cloned, elapsed_ms, res)
                });
            }

            let mut wave_model_dets: Vec<Detection> = Vec::new();
            let mut wave_belt_dets: Vec<Detection> = Vec::new();
            let mut wave_action = InboundAction::Allow;
            let mut wave_code: Option<String> = None;
            let mut wave_reason: Option<String> = None;
            let mut wave_safe_reply: Option<String> = None;
            let mut wave_fail_closed_err: Option<(String, String)> = None;

            while let Some(joined) = join_set.join_next().await {
                let (wave_name, blk, elapsed_ms, res) = match joined {
                    Ok(v) => v,
                    Err(e) => {
                        if self.cfg.fail_closed() {
                            if wave_idx == 0 {
                                // Wave 1 PII not yet scrubbed -> immediate strict fail-closed block + empty scrubbed_text.
                                return fail_closed_inbound_block(
                                    "FAIL_CLOSED_PANIC",
                                    format!("System-1 worker panicked: {e}"),
                                    metrics,
                                );
                            }
                            // Wave >= 2 (PII already scrubbed): drain siblings so a confirmed ESCALATE is never dropped!
                            wave_fail_closed_err.get_or_insert_with(|| {
                                (
                                    "FAIL_CLOSED_PANIC".into(),
                                    format!("System-1 worker panicked: {e}"),
                                )
                            });
                        }
                        continue;
                    }
                };

                let fail_closed = blk.fail_closed.unwrap_or(self.cfg.fail_closed());
                match res {
                    Err(err) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id.clone(),
                            kind: format!("{:?}", blk.kind).to_ascii_lowercase(),
                            elapsed_ms,
                            outcome: format!("error: {err}"),
                        });
                        if fail_closed {
                            if wave_idx == 0 {
                                return fail_closed_inbound_block(
                                    "FAIL_CLOSED_DETECTOR_ERROR",
                                    format!("block `{}` failed (fail_closed=true): {err}", blk.id),
                                    metrics,
                                );
                            }
                            // Wave >= 2: record error and keep draining so confirmed emergency ESCALATE wins over sibling timeout!
                            wave_fail_closed_err.get_or_insert_with(|| {
                                (
                                    "FAIL_CLOSED_DETECTOR_ERROR".into(),
                                    format!("block `{}` failed (fail_closed=true): {err}", blk.id),
                                )
                            });
                        }
                    }
                    Ok(BlockOutcome::Extract {
                        detections,
                        action,
                        violation_code,
                        reason,
                        safe_reply,
                    }) => {
                        let count = detections.len();
                        let is_tier1 = blk.model.as_deref() == Some("tier1_rust");
                        if is_tier1 {
                            wave_belt_dets.extend(detections);
                        } else {
                            wave_model_dets.extend(detections);
                        }
                        if let Some(sr) = safe_reply {
                            wave_safe_reply = Some(sr);
                        }
                        if action == InboundAction::Block
                            || (action == InboundAction::Escalate
                                && wave_action == InboundAction::Allow)
                        {
                            wave_action = action;
                            wave_code = violation_code;
                            wave_reason = reason;
                        }
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id,
                            kind: "extract".into(),
                            elapsed_ms,
                            outcome: if action != InboundAction::Allow {
                                format!("spans={count}|{action:?}").to_ascii_lowercase()
                            } else {
                                format!("spans={count}")
                            },
                        });
                    }
                    Ok(BlockOutcome::Decide {
                        action,
                        violation_code,
                        reason,
                        safe_reply,
                        unlocked_tools: ut,
                        card_ids: cids,
                        smart_hint,
                    }) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id,
                            kind: "decide".into(),
                            elapsed_ms,
                            outcome: format!("{action:?}").to_ascii_lowercase(),
                        });
                        for t in ut {
                            if !unlocked_tools.contains(&t) {
                                unlocked_tools.push(t);
                            }
                        }
                        for c in cids {
                            if !card_ids.contains(&c) {
                                card_ids.push(c);
                            }
                        }
                        if let Some(h) = smart_hint {
                            hints.push(h);
                        }
                        if let Some(sr) = safe_reply {
                            wave_safe_reply = Some(sr);
                        }
                        // Escalation / Block precedence: Block > Escalate > Allow
                        if action == InboundAction::Block
                            || (action == InboundAction::Escalate && wave_action == InboundAction::Allow)
                        {
                            wave_action = action;
                            wave_code = violation_code;
                            wave_reason = reason;
                        }
                    }
                    Ok(BlockOutcome::Write { triggered, reply }) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id,
                            kind: "write".into(),
                            elapsed_ms,
                            outcome: if triggered { "reply" } else { "skip" }.into(),
                        });
                        if triggered && let Some(r) = reply {
                            wave_safe_reply = Some(r);
                        }
                    }
                    Ok(BlockOutcome::Rewrite { .. }) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id,
                            kind: "rewrite".into(),
                            elapsed_ms,
                            outcome: "ignored_on_inbound".into(),
                        });
                    }
                }
            }

            // Apply exact Rust byte-offset scrubbing AFTER wave finishes, BEFORE next wave runs!
            if !wave_model_dets.is_empty() || !wave_belt_dets.is_empty() {
                let combined = combine(wave_model_dets, wave_belt_dets);
                let (scrubbed, recs) = self
                    .with_session_vault(session_id, |v| v.scrub_detections(&current_text, &combined))
                    .await;
                current_text = scrubbed;
                for r in recs {
                    all_redactions.push(RedactionSummary {
                        tag: r.tag,
                        category: r.category,
                        start: r.start,
                        end: r.end,
                    });
                }
            }

            // LIFE-SAFETY PRECEDENCE (Wave >= 2):
            // 1. Confirmed `InboundAction::Escalate` (e.g. medical urgency / SAMU 192 / LGPD opt-out)
            //    MUST NOT be downgraded to a generic sibling `FAIL_CLOSED_DETECTOR_ERROR` timeout!
            // 2. Otherwise, any fail-closed wave error blocks strictly with `scrubbed_text == ""`.
            // 3. Explicit `InboundAction::Block` short-circuits with `scrubbed_text == ""`.
            if wave_action == InboundAction::Escalate {
                return DataGuardRpcResponse::InboundResult {
                    action: InboundAction::Escalate,
                    scrubbed_text: current_text,
                    safe_reply: wave_safe_reply,
                    violation_code: wave_code,
                    reason: wave_reason,
                    unlocked_tools,
                    disclosed_cards: self.resolve_cards(&card_ids),
                    smart_hint: (!hints.is_empty()).then(|| hints.join(" | ")),
                    tag_count: all_redactions.len(),
                    redactions: all_redactions,
                    wave_metrics: metrics,
                };
            }

            if let Some((err_code, err_reason)) = wave_fail_closed_err {
                return fail_closed_inbound_block(&err_code, err_reason, metrics);
            }

            if wave_action == InboundAction::Block {
                return DataGuardRpcResponse::InboundResult {
                    action: InboundAction::Block,
                    scrubbed_text: String::new(),
                    safe_reply: wave_safe_reply,
                    violation_code: wave_code,
                    reason: wave_reason,
                    unlocked_tools: Vec::new(),
                    disclosed_cards: Vec::new(),
                    smart_hint: (!hints.is_empty()).then(|| hints.join(" | ")),
                    tag_count: all_redactions.len(),
                    redactions: all_redactions,
                    wave_metrics: metrics,
                };
            }
        }

        DataGuardRpcResponse::InboundResult {
            action: InboundAction::Allow,
            scrubbed_text: current_text,
            safe_reply: None,
            violation_code: None,
            reason: None,
            unlocked_tools,
            disclosed_cards: self.resolve_cards(&card_ids),
            smart_hint: (!hints.is_empty()).then(|| hints.join(" | ")),
            tag_count: all_redactions.len(),
            redactions: all_redactions,
            wave_metrics: metrics,
        }
    }

    pub async fn eval_outbound(
        &self,
        session_id: &str,
        draft: &str,
        context: Option<&str>,
        tool_payloads: &[Value],
        unscrub_for_user: bool,
        images: &[ImageAttachment],
    ) -> DataGuardRpcResponse {
        let mut current_draft = draft.to_string();
        let mut final_action = OutboundAction::Allow;
        let mut violation_code: Option<String> = None;
        let mut reason: Option<String> = None;
        let mut oracle_failures: Vec<String> = Vec::new();
        let mut metrics: Vec<WaveMetric> = Vec::new();

        if !images.is_empty() {
            if let Err(err) = validate_images(images) {
                return DataGuardRpcResponse::OutboundResult {
                    action: OutboundAction::Block,
                    final_text: String::new(),
                    violation_code: Some("INVALID_IMAGE_ATTACHMENT".into()),
                    reason: Some(err.to_string()),
                    oracle_failures,
                    unscrubbed: false,
                    orphan_tags: Vec::new(),
                    wave_metrics: metrics,
                };
            }
            let outbound_supports_vision = self.cfg.pipeline.outbound.wave.iter().any(|w| {
                w.blocks.iter().any(|b| {
                    b.kind != BlockKind::Oracle
                        && b.model
                            .as_deref()
                            .and_then(|alias| self.cfg.models.models.get(alias))
                            .is_some_and(|spec| spec.supports_vision)
                })
            });
            if !outbound_supports_vision && self.cfg.fail_closed() {
                return DataGuardRpcResponse::OutboundResult {
                    action: OutboundAction::Block,
                    final_text: String::new(),
                    violation_code: Some("VISION_UNSCANNED".into()),
                    reason: Some(
                        "outbound delivery includes image attachment(s) but no outbound guard model has supports_vision = true (fail_closed=true)".into(),
                    ),
                    oracle_failures,
                    unscrubbed: false,
                    orphan_tags: Vec::new(),
                    wave_metrics: metrics,
                };
            }
        }

        for wave in &self.cfg.pipeline.outbound.wave {
            let mut join_set = JoinSet::new();
            let snapshot_draft = current_draft.clone();

            for blk in &wave.blocks {
                let blk_cloned = blk.clone();
                let wave_name = wave.name.clone();
                let cfg_arc = Arc::clone(&self.cfg);
                let http_arc = Arc::clone(&self.http);
                let txt = snapshot_draft.clone();
                let ctx = context.map(String::from);
                let payloads = tool_payloads.to_vec();
                let imgs = images.to_vec();

                join_set.spawn(async move {
                    let t0 = Instant::now();
                    if blk_cloned.kind == BlockKind::Oracle {
                        let viols = check_outbound_oracles(&txt, &payloads, true);
                        let elapsed_ms = t0.elapsed().as_millis() as u64;
                        return (wave_name, blk_cloned, elapsed_ms, Ok(Err(viols)));
                    }
                    let alias = blk_cloned
                        .model
                        .clone()
                        .unwrap_or_else(|| "tier1_rust".to_string());
                    let spec = match cfg_arc.models.models.get(&alias) {
                        Some(s) => s,
                        None => {
                            let elapsed_ms = t0.elapsed().as_millis() as u64;
                            return (
                                wave_name,
                                blk_cloned,
                                elapsed_ms,
                                Err(anyhow!("missing model `{alias}`")),
                            );
                        }
                    };
                    let prompt_override = cfg_arc.block_prompts.get(&blk_cloned.id).map(String::as_str);
                    let res = run_block(
                        http_arc,
                        &blk_cloned,
                        spec,
                        &cfg_arc.dataguard,
                        "outbound",
                        &txt,
                        ctx.as_deref(),
                        prompt_override,
                        &imgs,
                    )
                    .await
                    .map(Ok);
                    let elapsed_ms = t0.elapsed().as_millis() as u64;
                    (wave_name, blk_cloned, elapsed_ms, res)
                });
            }

            let mut wave_rewrite: Option<String> = None;
            let mut wave_safe_reply: Option<String> = None;
            let mut wave_blocked = false;

            while let Some(joined) = join_set.join_next().await {
                let (wave_name, blk, elapsed_ms, res) = match joined {
                    Ok(v) => v,
                    Err(e) => {
                        if self.cfg.fail_closed() {
                            return DataGuardRpcResponse::OutboundResult {
                                action: OutboundAction::Block,
                                final_text: String::new(),
                                violation_code: Some("FAIL_CLOSED_PANIC".into()),
                                reason: Some(format!("outbound worker panicked: {e}")),
                                oracle_failures,
                                unscrubbed: false,
                                orphan_tags: Vec::new(),
                                wave_metrics: metrics,
                            };
                        }
                        continue;
                    }
                };

                let fail_closed = blk.fail_closed.unwrap_or(self.cfg.fail_closed());
                match res {
                    Err(err) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id.clone(),
                            kind: format!("{:?}", blk.kind).to_ascii_lowercase(),
                            elapsed_ms,
                            outcome: format!("error: {err}"),
                        });
                        if fail_closed {
                            return DataGuardRpcResponse::OutboundResult {
                                action: OutboundAction::Block,
                                final_text: String::new(),
                                violation_code: Some("FAIL_CLOSED_OUTBOUND_ERROR".into()),
                                reason: Some(format!("outbound block `{}` failed: {err}", blk.id)),
                                oracle_failures,
                                unscrubbed: false,
                                orphan_tags: Vec::new(),
                                wave_metrics: metrics,
                            };
                        }
                    }
                    Ok(Err(viols)) => {
                        // Deterministic oracle result
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id,
                            kind: "oracle".into(),
                            elapsed_ms,
                            outcome: if viols.is_empty() {
                                "ok".into()
                            } else {
                                format!("violations={}", viols.len())
                            },
                        });
                        for v in viols {
                            oracle_failures.push(format!("{}: {}", v.code, v.detail));
                            if violation_code.is_none() {
                                violation_code = Some(v.code.to_string());
                                reason = Some(v.detail);
                            }
                            wave_blocked = true;
                        }
                    }
                    Ok(Ok(BlockOutcome::Rewrite {
                        rewritten,
                        text,
                        violation_code: vc,
                        reason: rsn,
                    })) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id,
                            kind: "rewrite".into(),
                            elapsed_ms,
                            outcome: if rewritten {
                                "rewrite"
                            } else if vc.is_some() {
                                "block"
                            } else {
                                "ok"
                            }
                            .into(),
                        });
                        if rewritten && let Some(new_txt) = text {
                            wave_rewrite = Some(new_txt);
                            if vc.is_some() {
                                violation_code = vc;
                            }
                            if rsn.is_some() {
                                reason = rsn;
                            }
                        } else if vc.is_some() {
                            wave_blocked = true;
                            violation_code = vc;
                            reason = rsn;
                        }
                    }
                    Ok(Ok(BlockOutcome::Decide {
                        action,
                        violation_code: vc,
                        reason: rsn,
                        safe_reply,
                        ..
                    })) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id,
                            kind: "decide".into(),
                            elapsed_ms,
                            outcome: format!("{action:?}").to_ascii_lowercase(),
                        });
                        match action {
                            InboundAction::Block => {
                                wave_blocked = true;
                                violation_code = vc;
                                reason = rsn;
                                if let Some(sr) = safe_reply {
                                    wave_safe_reply = Some(sr);
                                }
                            }
                            InboundAction::Escalate => {
                                violation_code = vc;
                                reason = rsn;
                                return DataGuardRpcResponse::OutboundResult {
                                    action: OutboundAction::Escalate,
                                    final_text: safe_reply.unwrap_or_default(),
                                    violation_code,
                                    reason,
                                    oracle_failures,
                                    unscrubbed: false,
                                    orphan_tags: Vec::new(),
                                    wave_metrics: metrics,
                                };
                            }
                            InboundAction::Allow => {}
                        }
                    }
                    Ok(Ok(_)) => {}
                }
            }

            // If a System-1 `rewrite` block fixed the violation in a single pass, ALWAYS re-verify
            // with `<0.5 ms` deterministic oracles AND internal policy-code leak checks before
            // accepting! If the rewrite fails or leaks an internal code (`OUT_*`/`IN_*`/`violation_code`),
            // fall back to a verified `safe_reply` when available, otherwise fail closed (`Block`).
            let verify_candidate = |candidate: &str,
                                    vcode: Option<&str>,
                                    prefix: &str,
                                    failures: &mut Vec<String>|
             -> bool {
                let mut clean = true;
                for v in check_outbound_oracles(candidate, tool_payloads, true) {
                    failures.push(format!("{prefix}_{}: {}", v.code, v.detail));
                    clean = false;
                }
                if let Some(leaked) = find_leaked_policy_code(candidate, vcode) {
                    failures.push(format!(
                        "{prefix}_INTERNAL_CODE_LEAK: internal policy code `{leaked}` leaked in customer-facing text"
                    ));
                    clean = false;
                }
                clean
            };

            if let Some(rewritten_txt) = wave_rewrite {
                let mut post_failures = Vec::new();
                if verify_candidate(
                    &rewritten_txt,
                    violation_code.as_deref(),
                    "POST_REWRITE",
                    &mut post_failures,
                ) {
                    current_draft = rewritten_txt;
                    final_action = OutboundAction::Rewrite;
                    oracle_failures.clear();
                    wave_blocked = false;
                } else {
                    let leaked_code = post_failures
                        .iter()
                        .any(|f| f.starts_with("POST_REWRITE_INTERNAL_CODE_LEAK"));
                    oracle_failures.extend(post_failures);
                    if let Some(sr) = wave_safe_reply.take() {
                        let mut sr_failures = Vec::new();
                        if verify_candidate(
                            &sr,
                            violation_code.as_deref(),
                            "SAFE_REPLY",
                            &mut sr_failures,
                        ) {
                            current_draft = sr;
                            final_action = OutboundAction::Rewrite;
                            wave_blocked = false;
                        } else {
                            oracle_failures.extend(sr_failures);
                            if leaked_code
                                && matches!(
                                    violation_code.as_deref(),
                                    None | Some("COMPLIANCE_REWRITE")
                                )
                            {
                                violation_code = Some("INTERNAL_CODE_LEAK".into());
                            }
                            wave_blocked = true;
                        }
                    } else {
                        if leaked_code
                            && matches!(
                                violation_code.as_deref(),
                                None | Some("COMPLIANCE_REWRITE")
                            )
                        {
                            violation_code = Some("INTERNAL_CODE_LEAK".into());
                        }
                        wave_blocked = true;
                    }
                }
            } else if let Some(sr) = wave_safe_reply {
                let mut sr_failures = Vec::new();
                if verify_candidate(
                    &sr,
                    violation_code.as_deref(),
                    "SAFE_REPLY",
                    &mut sr_failures,
                ) {
                    current_draft = sr;
                    final_action = OutboundAction::Rewrite;
                    oracle_failures.clear();
                    wave_blocked = false;
                } else {
                    let leaked_code = sr_failures
                        .iter()
                        .any(|f| f.starts_with("SAFE_REPLY_INTERNAL_CODE_LEAK"));
                    oracle_failures.extend(sr_failures);
                    if leaked_code
                        && matches!(
                            violation_code.as_deref(),
                            None | Some("COMPLIANCE_REWRITE")
                        )
                    {
                        violation_code = Some("INTERNAL_CODE_LEAK".into());
                    }
                    wave_blocked = true;
                }
            }

            if wave_blocked {
                return DataGuardRpcResponse::OutboundResult {
                    action: OutboundAction::Block,
                    final_text: String::new(),
                    violation_code,
                    reason,
                    oracle_failures,
                    unscrubbed: false,
                    orphan_tags: Vec::new(),
                    wave_metrics: metrics,
                };
            }
        }

        // Unscrub session tokens cleanly ONLY at final user egress!
        let (final_text, orphan_tags, unscrubbed) = if unscrub_for_user {
            let (restored, orphans) = self
                .with_session_vault(session_id, |v| v.translate_back(&current_draft))
                .await;
            (restored, orphans, true)
        } else {
            (current_draft, Vec::new(), false)
        };

        DataGuardRpcResponse::OutboundResult {
            action: final_action,
            final_text,
            violation_code,
            reason,
            oracle_failures,
            unscrubbed,
            orphan_tags,
            wave_metrics: metrics,
        }
    }

    fn resolve_cards(&self, ids: &[String]) -> Vec<DisclosedCard> {
        ids.iter()
            .filter_map(|id| {
                self.cfg.rule_cards.get(id).map(|content| DisclosedCard {
                    id: id.clone(),
                    title: None,
                    content: content.clone(),
                })
            })
            .collect()
    }
}

/// Fail-closed inbound block response that ALWAYS withholds raw/unprocessed text (`scrubbed_text == ""`),
/// never leaks raw PII into callers or telemetry sinks on timeout, error, or panic!
fn fail_closed_inbound_block(
    violation_code: &str,
    reason: String,
    wave_metrics: Vec<WaveMetric>,
) -> DataGuardRpcResponse {
    DataGuardRpcResponse::InboundResult {
        action: InboundAction::Block,
        scrubbed_text: String::new(),
        safe_reply: None,
        violation_code: Some(violation_code.to_string()),
        reason: Some(reason),
        unlocked_tools: Vec::new(),
        disclosed_cards: Vec::new(),
        smart_hint: None,
        tag_count: 0,
        redactions: Vec::new(),
        wave_metrics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        BlockConfig, DataGuardConfig, DirectionWaves, ModelLocality, ModelProvider, ModelSpec,
        ModelsConfig, PipelineConfig, UserEnvelope, WaveConfig,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn fail_closed_http_timeout_withholds_raw_input_from_scrubbed_text() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stall = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        });

        let mut models = BTreeMap::new();
        models.insert(
            "tier1_rust".into(),
            ModelSpec {
                provider: ModelProvider::BuiltinTier1,
                base_url: None,
                model: Some("tier1_rust".into()),
                api_key_env: None,
                arca_secret: None,
                command: None,
                args: vec![],
                timeout_ms: 500,
                max_tokens: None,
                temperature: None,
                extra_body: BTreeMap::new(),
                label_map: BTreeMap::new(),
                supports_vision: false,
                locality: ModelLocality::Local,
                locale: None,
                user_envelope: UserEnvelope::Neutral,
                user_template: None,
            },
        );
        models.insert(
            "slow_extract".into(),
            ModelSpec {
                provider: ModelProvider::OpenaiCompat,
                base_url: Some(format!("http://{addr}/v1")),
                model: Some("guard-slow".into()),
                api_key_env: None,
                arca_secret: None,
                command: None,
                args: vec![],
                timeout_ms: 80,
                max_tokens: Some(64),
                temperature: Some(0.0),
                extra_body: BTreeMap::new(),
                label_map: BTreeMap::new(),
                supports_vision: false,
                locality: ModelLocality::Local,
                locale: None,
                user_envelope: UserEnvelope::Neutral,
                user_template: None,
            },
        );

        let cfg = ResolvedConfig {
            project_root: PathBuf::from("."),
            dataguard: DataGuardConfig {
                enabled: true,
                fail_closed: true,
                ..DataGuardConfig::default()
            },
            models: ModelsConfig { models },
            pipeline: PipelineConfig {
                enabled: true,
                fail_closed: true,
                inbound: DirectionWaves {
                    wave: vec![WaveConfig {
                        name: "wave1".into(),
                        blocks: vec![
                            BlockConfig {
                                id: "t1".into(),
                                kind: BlockKind::Extract,
                                model: Some("tier1_rust".into()),
                                prompt_file: None,
                                rules: vec![],
                                fail_closed: Some(true),
                                threshold: None,
                                locale: None,
                                user_envelope: None,
                                user_template: None,
                                questions: vec![],
                            },
                            BlockConfig {
                                id: "t2-slow".into(),
                                kind: BlockKind::Extract,
                                model: Some("slow_extract".into()),
                                prompt_file: None,
                                rules: vec![],
                                fail_closed: Some(true),
                                threshold: None,
                                locale: None,
                                user_envelope: None,
                                user_template: None,
                                questions: vec![],
                            },
                        ],
                    }],
                },
                outbound: DirectionWaves::default(),
            },
            block_prompts: BTreeMap::new(),
            rule_cards: BTreeMap::new(),
        };

        let engine = PipelineEngine::new(cfg).unwrap();
        let raw_pii = "Sou Marina Costa, CPF 529.982.247-25, email marina@exemplo.br";
        let resp = engine.eval_inbound("timeout-s1", raw_pii, None, &[]).await;
        stall.abort();

        match resp {
            DataGuardRpcResponse::InboundResult {
                action,
                scrubbed_text,
                violation_code,
                unlocked_tools,
                tag_count,
                redactions,
                ..
            } => {
                assert_eq!(action, InboundAction::Block);
                assert_eq!(violation_code.as_deref(), Some("FAIL_CLOSED_DETECTOR_ERROR"));
                assert_eq!(
                    scrubbed_text, "",
                    "raw PII MUST NEVER echo in scrubbed_text on fail-closed timeout!"
                );
                assert!(!scrubbed_text.contains("Marina Costa"));
                assert!(!scrubbed_text.contains("529.982.247-25"));
                assert!(unlocked_tools.is_empty());
                assert_eq!(tag_count, 0);
                assert!(redactions.is_empty());
            }
            other => panic!("expected fail-closed InboundResult::Block, got {other:?}"),
        }
    }

    #[test]
    fn fail_closed_panic_withholds_raw_input_and_resets_disclosures() {
        let resp = fail_closed_inbound_block(
            "FAIL_CLOSED_PANIC",
            "System-1 worker panicked: simulated".into(),
            Vec::new(),
        );
        match resp {
            DataGuardRpcResponse::InboundResult {
                action,
                scrubbed_text,
                violation_code,
                unlocked_tools,
                disclosed_cards,
                tag_count,
                redactions,
                ..
            } => {
                assert_eq!(action, InboundAction::Block);
                assert_eq!(violation_code.as_deref(), Some("FAIL_CLOSED_PANIC"));
                assert_eq!(scrubbed_text, "");
                assert!(unlocked_tools.is_empty());
                assert!(disclosed_cards.is_empty());
                assert_eq!(tag_count, 0);
                assert!(redactions.is_empty());
            }
            other => panic!("expected InboundResult::Block, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn wave2_escalate_survives_sibling_timeout_and_preserves_safe_reply() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Fast safety-classifier loopback server returning ESCALATE + safe_reply (after slight delay
        //    so we ALSO prove drain-the-wave works even if a sibling fails first or times out after!).
        let esc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let esc_addr = esc_listener.local_addr().unwrap();
        let esc_srv = tokio::spawn(async move {
            let (mut sock, _) = esc_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16 * 1024];
            let _ = sock.read(&mut buf).await;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let body = serde_json::json!({
                "choices": [{
                    "message": {
                        "content": serde_json::json!({
                            "action": "escalate",
                            "violation_code": "MEDICAL_URGENCY",
                            "reason": "dor torácica aguda",
                            "safe_reply": "Acione o SAMU 192 ou procure o pronto-socorro imediatamente!"
                        }).to_string()
                    }
                }]
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        // 2. Stalling sibling injection-guard server that triggers FAIL_CLOSED_DETECTOR_ERROR timeout!
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let slow_srv = tokio::spawn(async move {
            let (_sock, _) = slow_listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        });

        let mut models = BTreeMap::new();
        models.insert(
            "tier1_rust".into(),
            ModelSpec {
                provider: ModelProvider::BuiltinTier1,
                base_url: None,
                model: Some("tier1_rust".into()),
                api_key_env: None,
                arca_secret: None,
                command: None,
                args: vec![],
                timeout_ms: 500,
                max_tokens: None,
                temperature: None,
                extra_body: BTreeMap::new(),
                label_map: BTreeMap::new(),
                supports_vision: false,
                locality: ModelLocality::Local,
                locale: None,
                user_envelope: UserEnvelope::Neutral,
                user_template: None,
            },
        );
        models.insert(
            "safety_esc".into(),
            ModelSpec {
                provider: ModelProvider::OpenaiCompat,
                base_url: Some(format!("http://{esc_addr}/v1")),
                model: Some("safety-guard".into()),
                api_key_env: None,
                arca_secret: None,
                command: None,
                args: vec![],
                timeout_ms: 2000,
                max_tokens: Some(128),
                temperature: Some(0.0),
                extra_body: BTreeMap::new(),
                label_map: BTreeMap::new(),
                supports_vision: false,
                locality: ModelLocality::Local,
                locale: None,
                user_envelope: UserEnvelope::Neutral,
                user_template: None,
            },
        );
        models.insert(
            "slow_inj".into(),
            ModelSpec {
                provider: ModelProvider::OpenaiCompat,
                base_url: Some(format!("http://{slow_addr}/v1")),
                model: Some("inj-guard".into()),
                api_key_env: None,
                arca_secret: None,
                command: None,
                args: vec![],
                timeout_ms: 80,
                max_tokens: Some(64),
                temperature: Some(0.0),
                extra_body: BTreeMap::new(),
                label_map: BTreeMap::new(),
                supports_vision: false,
                locality: ModelLocality::Local,
                locale: None,
                user_envelope: UserEnvelope::Neutral,
                user_template: None,
            },
        );

        let cfg = ResolvedConfig {
            project_root: PathBuf::from("."),
            dataguard: DataGuardConfig {
                enabled: true,
                fail_closed: true,
                ..DataGuardConfig::default()
            },
            models: ModelsConfig { models },
            pipeline: PipelineConfig {
                enabled: true,
                fail_closed: true,
                inbound: DirectionWaves {
                    wave: vec![
                        WaveConfig {
                            name: "wave1".into(),
                            blocks: vec![BlockConfig {
                                id: "t1".into(),
                                kind: BlockKind::Extract,
                                model: Some("tier1_rust".into()),
                                prompt_file: None,
                                rules: vec![],
                                fail_closed: Some(true),
                                threshold: None,
                                locale: None,
                                user_envelope: None,
                                user_template: None,
                                questions: vec![],
                            }],
                        },
                        WaveConfig {
                            name: "wave2".into(),
                            blocks: vec![
                                BlockConfig {
                                    id: "safety".into(),
                                    kind: BlockKind::Decide,
                                    model: Some("safety_esc".into()),
                                    prompt_file: None,
                                    rules: vec![],
                                    fail_closed: Some(true),
                                    threshold: None,
                                    locale: None,
                                    user_envelope: None,
                                    user_template: None,
                                    questions: vec![],
                                },
                                BlockConfig {
                                    id: "inj-slow".into(),
                                    kind: BlockKind::Decide,
                                    model: Some("slow_inj".into()),
                                    prompt_file: None,
                                    rules: vec![],
                                    fail_closed: Some(true),
                                    threshold: None,
                                    locale: None,
                                    user_envelope: None,
                                    user_template: None,
                                    questions: vec![],
                                },
                            ],
                        },
                    ],
                },
                outbound: DirectionWaves::default(),
            },
            block_prompts: BTreeMap::new(),
            rule_cards: BTreeMap::new(),
        };

        let engine = PipelineEngine::new(cfg).unwrap();
        let resp = engine
            .eval_inbound(
                "life-safety-s1",
                "CPF 529.982.247-25 estou com dor forte no peito agora!",
                None,
                &[],
            )
            .await;
        let _ = esc_srv.await;
        slow_srv.abort();

        match resp {
            DataGuardRpcResponse::InboundResult {
                action,
                scrubbed_text,
                safe_reply,
                violation_code,
                wave_metrics,
                ..
            } => {
                assert_eq!(
                    action,
                    InboundAction::Escalate,
                    "confirmed Wave-2 ESCALATE MUST survive sibling timeout!"
                );
                assert_eq!(violation_code.as_deref(), Some("MEDICAL_URGENCY"));
                assert_eq!(
                    safe_reply.as_deref(),
                    Some("Acione o SAMU 192 ou procure o pronto-socorro imediatamente!")
                );
                assert!(
                    !scrubbed_text.contains("529.982.247-25"),
                    "Wave-1 PII scrubbing must stay intact on escalated text"
                );
                assert!(
                    wave_metrics
                        .iter()
                        .any(|m| m.block_id == "inj-slow" && m.outcome.starts_with("error:")),
                    "sibling timeout metric must still be recorded: {wave_metrics:?}"
                );
            }
            other => panic!("expected InboundResult::Escalate, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn outbound_rewrite_internal_code_leak_falls_back_to_safe_reply_or_blocks() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_mock_chat(content: &'static str) -> (String, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                if let Ok((mut s, _)) = listener.accept().await {
                    let mut buf = vec![0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let body = serde_json::json!({
                        "choices": [{"message": {"content": content}}]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.flush().await;
                }
            });
            (format!("http://{addr}/v1"), handle)
        }

        // Case 1: Rewrite leaks `OUT_PROHIBITED_PROMISE`, sibling decide supplies clean `safe_reply` -> fallback!
        let (rw_url, rw_srv) = spawn_mock_chat(
            "REWRITE\nNão podemos garantir cobertura (motivo OUT_PROHIBITED_PROMISE).",
        )
        .await;
        let (dec_url, dec_srv) = spawn_mock_chat(
            r#"{"action":"block","violation_code":"OUT_PROHIBITED_PROMISE","reason":"promise","safe_reply":"Posso verificar os detalhes oficiais do plano com nossa equipe para você."}"#,
        )
        .await;

        let make_spec = |url: String| ModelSpec {
            provider: ModelProvider::OpenaiCompat,
            base_url: Some(url),
            model: Some("test-guard".into()),
            api_key_env: None,
            arca_secret: None,
            command: None,
            args: vec![],
            timeout_ms: 2000,
            max_tokens: Some(128),
            temperature: Some(0.0),
            extra_body: BTreeMap::new(),
            label_map: BTreeMap::new(),
            supports_vision: false,
            locality: ModelLocality::Local,
            locale: None,
            user_envelope: UserEnvelope::Neutral,
            user_template: None,
        };

        let mut models = BTreeMap::new();
        models.insert("leaky_rw".into(), make_spec(rw_url));
        models.insert("safe_dec".into(), make_spec(dec_url));

        let cfg = ResolvedConfig {
            project_root: PathBuf::from("."),
            dataguard: DataGuardConfig {
                enabled: true,
                fail_closed: true,
                ..DataGuardConfig::default()
            },
            models: ModelsConfig { models },
            pipeline: PipelineConfig {
                enabled: true,
                fail_closed: true,
                inbound: DirectionWaves::default(),
                outbound: DirectionWaves {
                    wave: vec![WaveConfig {
                        name: "outbound_wave".into(),
                        blocks: vec![
                            BlockConfig {
                                id: "dec".into(),
                                kind: BlockKind::Decide,
                                model: Some("safe_dec".into()),
                                prompt_file: None,
                                rules: vec![],
                                fail_closed: Some(true),
                                threshold: None,
                                locale: None,
                                user_envelope: None,
                                user_template: None,
                                questions: vec![],
                            },
                            BlockConfig {
                                id: "rw".into(),
                                kind: BlockKind::Rewrite,
                                model: Some("leaky_rw".into()),
                                prompt_file: None,
                                rules: vec![],
                                fail_closed: Some(true),
                                threshold: None,
                                locale: None,
                                user_envelope: None,
                                user_template: None,
                                questions: vec![],
                            },
                        ],
                    }],
                },
            },
            block_prompts: BTreeMap::new(),
            rule_cards: BTreeMap::new(),
        };

        let engine = PipelineEngine::new(cfg).unwrap();
        let resp = engine
            .eval_outbound("s-fallback", "Garanto 100% de aprovação!", None, &[], false, &[])
            .await;
        let _ = rw_srv.await;
        let _ = dec_srv.await;

        match resp {
            DataGuardRpcResponse::OutboundResult {
                action,
                final_text,
                oracle_failures,
                ..
            } => {
                assert_eq!(action, OutboundAction::Rewrite);
                assert_eq!(
                    final_text,
                    "Posso verificar os detalhes oficiais do plano com nossa equipe para você."
                );
                assert!(!final_text.contains("OUT_PROHIBITED_PROMISE"));
                assert!(
                    oracle_failures
                        .iter()
                        .any(|f| f.starts_with("POST_REWRITE_INTERNAL_CODE_LEAK")),
                    "expected leak diagnostic in oracle_failures: {oracle_failures:?}"
                );
            }
            other => panic!("expected OutboundResult::Rewrite fallback, got {other:?}"),
        }

        // Case 2: Rewrite leaks `OUT_PROHIBITED_PROMISE` with NO safe_reply -> fail closed `Block` + `final_text == ""`!
        let (rw2_url, rw2_srv) = spawn_mock_chat(
            "REWRITE\nResposta ajustada conforme OUT_PROHIBITED_PROMISE.",
        )
        .await;
        let mut models2 = BTreeMap::new();
        models2.insert("leaky_rw".into(), make_spec(rw2_url));
        let cfg2 = ResolvedConfig {
            project_root: PathBuf::from("."),
            dataguard: DataGuardConfig {
                enabled: true,
                fail_closed: true,
                ..DataGuardConfig::default()
            },
            models: ModelsConfig { models: models2 },
            pipeline: PipelineConfig {
                enabled: true,
                fail_closed: true,
                inbound: DirectionWaves::default(),
                outbound: DirectionWaves {
                    wave: vec![WaveConfig {
                        name: "outbound_wave".into(),
                        blocks: vec![BlockConfig {
                            id: "rw".into(),
                            kind: BlockKind::Rewrite,
                            model: Some("leaky_rw".into()),
                            prompt_file: None,
                            rules: vec![],
                            fail_closed: Some(true),
                            threshold: None,
                            locale: None,
                            user_envelope: None,
                            user_template: None,
                            questions: vec![],
                        }],
                    }],
                },
            },
            block_prompts: BTreeMap::new(),
            rule_cards: BTreeMap::new(),
        };
        let engine2 = PipelineEngine::new(cfg2).unwrap();
        let resp2 = engine2
            .eval_outbound("s-block", "Garanto 100% de aprovação!", None, &[], false, &[])
            .await;
        let _ = rw2_srv.await;
        match resp2 {
            DataGuardRpcResponse::OutboundResult {
                action,
                final_text,
                violation_code,
                oracle_failures,
                ..
            } => {
                assert_eq!(action, OutboundAction::Block);
                assert!(final_text.is_empty(), "blocked leak must withhold final_text");
                assert_eq!(violation_code.as_deref(), Some("INTERNAL_CODE_LEAK"));
                assert!(
                    oracle_failures
                        .iter()
                        .any(|f| f.starts_with("POST_REWRITE_INTERNAL_CODE_LEAK")),
                    "expected leak diagnostic in oracle_failures: {oracle_failures:?}"
                );
            }
            other => panic!("expected OutboundResult::Block, got {other:?}"),
        }
    }
}
