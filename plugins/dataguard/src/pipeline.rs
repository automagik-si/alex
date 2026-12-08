//! Composable System-1 Lego Wave Pipeline Engine:
//! - Parallel *within* each wave (`tokio::task::JoinSet`) -> wall-clock = max(blocks), not sum!
//! - Sequential *across* waves -> strict privacy boundaries (Wave 2 only sees scrubbed text!).
//! - Supports `extract`, `decide`, `write`, `rewrite`, and deterministic `<0.5 ms` `oracle` blocks.
//! - Ephemeral in-RAM per-session `SessionVault` + strict `fail_closed` semantics.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use alex_protocol::dataguard::{
    DataGuardRpcRequest, DataGuardRpcResponse, DisclosedCard, InboundAction, OutboundAction,
    RedactionSummary, WaveMetric,
};
use anyhow::{Result, anyhow};
use reqwest::Client;
use serde_json::Value;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::belt::Detection;
use crate::clients::{BlockOutcome, build_http_client, run_block};
use crate::combine::combine;
use crate::config::{BlockKind, ResolvedConfig};
use crate::oracles::check_outbound_oracles;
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
                tool_name: _,
                result_text,
            } => {
                // Scrub tool results through inbound extract blocks (Tier-1 + optional Tier-2) before Main Brain sees them!
                let guard = self.cfg.dataguard.canonical_guard_set();
                let belt_dets = crate::belt::detect_filtered(
                    &result_text,
                    &guard,
                    &self.cfg.dataguard.custom,
                    self.cfg.dataguard.heuristic_names,
                );
                let combined = combine(Vec::new(), belt_dets);
                let (scrubbed, recs) = self
                    .with_session_vault(&session_id, |v| v.scrub_detections(&result_text, &combined))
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
            DataGuardRpcRequest::Inbound {
                session_id,
                text,
                context,
            } => self.eval_inbound(&session_id, &text, context.as_deref()).await,
            DataGuardRpcRequest::Outbound {
                session_id,
                draft,
                context,
                tool_payloads,
                unscrub_for_user,
            } => {
                self.eval_outbound(
                    &session_id,
                    &draft,
                    context.as_deref(),
                    &tool_payloads,
                    unscrub_for_user,
                )
                .await
            }
        }
    }

    pub async fn eval_inbound(
        &self,
        session_id: &str,
        raw_text: &str,
        context: Option<&str>,
    ) -> DataGuardRpcResponse {
        let mut current_text = raw_text.to_string();
        let mut all_redactions: Vec<RedactionSummary> = Vec::new();
        let mut unlocked_tools: Vec<String> = Vec::new();
        let mut card_ids: Vec<String> = Vec::new();
        let mut hints: Vec<String> = Vec::new();
        let mut metrics: Vec<WaveMetric> = Vec::new();

        for wave in &self.cfg.pipeline.inbound.wave {
            let mut join_set = JoinSet::new();
            let snapshot_text = current_text.clone();

            for blk in &wave.blocks {
                let blk_cloned = blk.clone();
                let wave_name = wave.name.clone();
                let cfg_arc = Arc::clone(&self.cfg);
                let http_arc = Arc::clone(&self.http);
                let txt = snapshot_text.clone();
                let ctx = context.map(String::from);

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

            while let Some(joined) = join_set.join_next().await {
                let (wave_name, blk, elapsed_ms, res) = match joined {
                    Ok(v) => v,
                    Err(e) => {
                        if self.cfg.fail_closed() {
                            return DataGuardRpcResponse::InboundResult {
                                action: InboundAction::Block,
                                scrubbed_text: current_text,
                                safe_reply: None,
                                violation_code: Some("FAIL_CLOSED_PANIC".into()),
                                reason: Some(format!("System-1 worker panicked: {e}")),
                                unlocked_tools,
                                disclosed_cards: Vec::new(),
                                smart_hint: None,
                                tag_count: all_redactions.len(),
                                redactions: all_redactions,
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
                            return DataGuardRpcResponse::InboundResult {
                                action: InboundAction::Block,
                                scrubbed_text: current_text,
                                safe_reply: None,
                                violation_code: Some("FAIL_CLOSED_DETECTOR_ERROR".into()),
                                reason: Some(format!("block `{}` failed (fail_closed=true): {err}", blk.id)),
                                unlocked_tools,
                                disclosed_cards: Vec::new(),
                                smart_hint: None,
                                tag_count: all_redactions.len(),
                                redactions: all_redactions,
                                wave_metrics: metrics,
                            };
                        }
                    }
                    Ok(BlockOutcome::Extract { detections }) => {
                        let count = detections.len();
                        let is_tier1 = blk.model.as_deref() == Some("tier1_rust");
                        if is_tier1 {
                            wave_belt_dets.extend(detections);
                        } else {
                            wave_model_dets.extend(detections);
                        }
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id,
                            kind: "extract".into(),
                            elapsed_ms,
                            outcome: format!("spans={count}"),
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

            // Short-circuit immediately on BLOCK or hard ESCALATE — next waves & Main Brain never run!
            if wave_action != InboundAction::Allow {
                return DataGuardRpcResponse::InboundResult {
                    action: wave_action,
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
    ) -> DataGuardRpcResponse {
        let mut current_draft = draft.to_string();
        let mut final_action = OutboundAction::Allow;
        let mut violation_code: Option<String> = None;
        let mut reason: Option<String> = None;
        let mut oracle_failures: Vec<String> = Vec::new();
        let mut metrics: Vec<WaveMetric> = Vec::new();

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
                    )
                    .await
                    .map(Ok);
                    let elapsed_ms = t0.elapsed().as_millis() as u64;
                    (wave_name, blk_cloned, elapsed_ms, res)
                });
            }

            let mut wave_rewrite: Option<String> = None;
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
                                    wave_rewrite = Some(sr);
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
            // with `<0.5 ms` deterministic oracles before accepting!
            if let Some(rewritten_txt) = wave_rewrite {
                let post_viols = check_outbound_oracles(&rewritten_txt, tool_payloads, true);
                if post_viols.is_empty() {
                    current_draft = rewritten_txt;
                    final_action = OutboundAction::Rewrite;
                    oracle_failures.clear();
                    wave_blocked = false;
                } else {
                    for v in post_viols {
                        oracle_failures.push(format!("POST_REWRITE_{}: {}", v.code, v.detail));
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
