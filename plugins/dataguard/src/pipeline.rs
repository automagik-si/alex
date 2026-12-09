//! Composable System-1 Lego Wave Pipeline Engine:
//! - Parallel *within* each wave (`tokio::task::JoinSet`) -> wall-clock = max(blocks), not sum!
//! - Sequential *across* waves -> strict privacy boundaries (Wave 2 only sees scrubbed text!).
//! - Supports `extract`, `decide`, `write`, `rewrite`, and deterministic `<0.5 ms` `oracle` blocks.
//! - Ephemeral in-RAM per-session `SessionVault` + strict `fail_closed` semantics.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use alex_protocol::dataguard::{
    DataGuardRpcRequest, DataGuardRpcResponse, DisclosedCard, EnforcementMode, GuardAlarmEvent,
    GuardHook, ImageAttachment, InboundAction, OutboundAction, RedactionSummary, WaveMetric,
};
use anyhow::{Result, anyhow};
use reqwest::Client;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::belt::Detection;
use crate::clients::{BlockOutcome, build_http_client, run_block, validate_images};
use crate::combine::combine;
use crate::config::{BlockKind, ResolvedConfig};
use crate::detect;
use crate::guard_pack::{
    GuardAlarmLog, evaluate_pack_prechecks, filter_detections_with_packs, now_unix_ms,
};
use crate::oracles::{check_outbound_oracles, find_leaked_policy_code};
use crate::tag::SessionVault;
use crate::tool_guard::evaluate_tool_guard;

/// Shadow-only audit report emitted by `GuardHook::AuditGuard` (ALWAYS 0 disruption).
#[derive(Debug, Clone, Serialize)]
pub struct AuditGuardReport {
    pub hook: GuardHook,
    pub enforcement_mode: EnforcementMode,
    pub disrupted: bool,
    pub flagged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub would_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub violation_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub findings: Vec<String>,
    pub elapsed_ms: u64,
}

pub struct PipelineEngine {
    cfg: Arc<ResolvedConfig>,
    http: Arc<Client>,
    sessions: Mutex<HashMap<String, SessionVault>>,
    alarms: Arc<GuardAlarmLog>,
}

impl PipelineEngine {
    pub fn new(cfg: ResolvedConfig) -> Result<Self> {
        let http = build_http_client()?;
        let alarms = Arc::new(GuardAlarmLog::new(cfg.resolved_alarm_log_path()));
        Ok(Self {
            cfg: Arc::new(cfg),
            http: Arc::new(http),
            sessions: Mutex::new(HashMap::new()),
            alarms,
        })
    }

    pub fn config(&self) -> &ResolvedConfig {
        &self.cfg
    }

    /// Inspect privacy-safe `GuardAlarmEvent`s recorded in memory during this session.
    pub fn alarm_events(&self) -> Vec<GuardAlarmEvent> {
        self.alarms.events()
    }

    fn reported_mode_for_hook(&self, hook: GuardHook) -> Option<EnforcementMode> {
        if hook == GuardHook::AuditGuard {
            return Some(EnforcementMode::Flag);
        }
        if self.cfg.dataguard.enforcement.is_some() {
            return self.cfg.dataguard.enforcement;
        }
        self.cfg
            .guard_packs
            .iter()
            .filter(|p| p.covers_hook(hook))
            .map(|p| p.guard.mode)
            .max()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_alarm_if_needed(
        &self,
        hook: GuardHook,
        effective_mode: EnforcementMode,
        rule_id: &str,
        would_action: &str,
        violation_code: Option<&str>,
        reason: Option<&str>,
        explicit_channel: Option<&str>,
    ) -> (bool, Option<String>) {
        let resolved_channel = explicit_channel
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .or_else(|| self.cfg.default_alarm_channel_for_hook(hook));
        let should_fire = match effective_mode {
            EnforcementMode::Alarm => true,
            EnforcementMode::Block | EnforcementMode::Escalate => resolved_channel.is_some(),
            EnforcementMode::Flag | EnforcementMode::Mask => false,
        };
        if !should_fire {
            return (false, None);
        }
        let channel = resolved_channel.unwrap_or_else(|| "guard-alarm".to_string());
        self.alarms.record(GuardAlarmEvent {
            hook,
            rule_id: rule_id.to_string(),
            mode: effective_mode,
            would_action: would_action.to_string(),
            violation_code: violation_code.map(String::from),
            reason: reason.map(String::from),
            alarm_channel: Some(channel.clone()),
            ts_ms: now_unix_ms(),
        });
        (true, Some(channel))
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
                    tool_waves: self.cfg.pipeline.tool.wave.len(),
                    active_sessions,
                    enforcement_mode: self.cfg.explicit_enforcement_mode(),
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
                self.eval_tool_guard(&session_id, &tool_name, &args_json, None)
                    .await
            }
            DataGuardRpcRequest::ToolGuard {
                session_id,
                tool_name,
                args_json,
                context,
            } => {
                self.eval_tool_guard(&session_id, &tool_name, &args_json, context.as_deref())
                    .await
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

    /// Evaluate the `tool-guard` hook (deterministic `<0.5 ms` pre-checks + `[[tool.wave]]`
    /// System-1 blocks + `allow_unscrub_tools` unscrub logic, governed by `EnforcementMode`).
    pub async fn eval_tool_guard(
        &self,
        session_id: &str,
        tool_name: &str,
        args_json: &str,
        context: Option<&str>,
    ) -> DataGuardRpcResponse {
        let hook = GuardHook::ToolGuard;
        let hook_ceiling = self.cfg.effective_mode_for_hook(hook);
        let reported_mode = self.reported_mode_for_hook(hook);
        let mut metrics: Vec<WaveMetric> = Vec::new();

        // Track strongest trigger across deterministic pre-checks and `[[tool.wave]]`.
        struct ToolTrigger {
            desired: EnforcementMode,
            effective: EnforcementMode,
            rule_id: String,
            violation_code: Option<String>,
            reason: Option<String>,
            alarm_channel: Option<String>,
        }
        let mut best_trigger: Option<ToolTrigger> = None;
        let mut consider_trigger = |cand: ToolTrigger| {
            let replace = match &best_trigger {
                None => true,
                Some(cur) => {
                    cand.effective > cur.effective
                        || (cand.effective == cur.effective && cand.desired > cur.desired)
                }
            };
            if replace {
                best_trigger = Some(cand);
            }
        };

        // 1. `<0.5 ms` deterministic `tool-guard` pre-checks (built-in + custom pack rules).
        let det_eval = evaluate_tool_guard(
            tool_name,
            args_json,
            &self.cfg.guard_packs,
            &self.cfg.dataguard.allow_unscrub_tools,
        );
        metrics.push(WaveMetric {
            wave: "tool_precheck".into(),
            block_id: "tool-guard-deterministic".into(),
            kind: "oracle".into(),
            elapsed_ms: det_eval.elapsed_ms,
            outcome: det_eval
                .hit
                .as_ref()
                .map(|h| h.violation_code.to_ascii_lowercase())
                .unwrap_or_else(|| "ok".into()),
        });
        if let Some(hit) = det_eval.hit {
            let effective = if hit.rule_id.starts_with("builtin_") {
                hook_ceiling.min(hit.desired_action)
            } else {
                self.cfg.effective_mode_for_rule(hook, hit.desired_action)
            };
            consider_trigger(ToolTrigger {
                desired: hit.desired_action,
                effective,
                rule_id: hit.rule_id,
                violation_code: Some(hit.violation_code),
                reason: Some(hit.reason),
                alarm_channel: hit.alarm_channel,
            });
        }

        // 2. Run any configured `[[tool.wave]]` System-1 blocks (parallel within wave, sequential across waves).
        let tool_ctx = match context {
            Some(c) if !c.trim().is_empty() => format!("tool:{tool_name} | {}", c.trim()),
            _ => format!("tool:{tool_name}"),
        };
        for wave in &self.cfg.pipeline.tool.wave {
            let mut join_set = JoinSet::new();
            for blk in &wave.blocks {
                let blk_cloned = blk.clone();
                let wave_name = wave.name.clone();
                let cfg_arc = Arc::clone(&self.cfg);
                let http_arc = Arc::clone(&self.http);
                let txt = args_json.to_string();
                let tname = tool_name.to_string();
                let ctx = tool_ctx.clone();

                join_set.spawn(async move {
                    let t0 = Instant::now();
                    if blk_cloned.kind == BlockKind::Oracle {
                        let ev = evaluate_tool_guard(
                            &tname,
                            &txt,
                            &cfg_arc.guard_packs,
                            &cfg_arc.dataguard.allow_unscrub_tools,
                        );
                        let elapsed_ms = t0.elapsed().as_millis() as u64;
                        return (wave_name, blk_cloned, elapsed_ms, Ok(Err(ev.hit)));
                    }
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
                    let prompt_override =
                        cfg_arc.block_prompts.get(&blk_cloned.id).map(String::as_str);
                    let res = run_block(
                        http_arc,
                        &blk_cloned,
                        spec,
                        &cfg_arc.dataguard,
                        "tool_guard",
                        &txt,
                        Some(&ctx),
                        prompt_override,
                        &[],
                    )
                    .await
                    .map(Ok);
                    let elapsed_ms = t0.elapsed().as_millis() as u64;
                    (wave_name, blk_cloned, elapsed_ms, res)
                });
            }

            while let Some(joined) = join_set.join_next().await {
                let (wave_name, blk, elapsed_ms, res) = match joined {
                    Ok(v) => v,
                    Err(e) => {
                        if self.cfg.fail_closed() {
                            consider_trigger(ToolTrigger {
                                desired: EnforcementMode::Block,
                                effective: hook_ceiling.min(EnforcementMode::Block),
                                rule_id: "tool_wave_panic".into(),
                                violation_code: Some("FAIL_CLOSED_PANIC".into()),
                                reason: Some(format!("tool-guard worker panicked: {e}")),
                                alarm_channel: None,
                            });
                        }
                        continue;
                    }
                };

                let fail_closed = blk.fail_closed.unwrap_or(self.cfg.fail_closed());
                let blk_ceiling = blk
                    .enforcement
                    .map(|m| hook_ceiling.min(m))
                    .unwrap_or(hook_ceiling);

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
                            consider_trigger(ToolTrigger {
                                desired: EnforcementMode::Block,
                                effective: blk_ceiling.min(EnforcementMode::Block),
                                rule_id: blk.id.clone(),
                                violation_code: Some("FAIL_CLOSED_TOOL_GUARD_ERROR".into()),
                                reason: Some(format!(
                                    "tool-guard block `{}` failed (fail_closed=true): {err}",
                                    blk.id
                                )),
                                alarm_channel: None,
                            });
                        }
                    }
                    Ok(Err(maybe_hit)) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id.clone(),
                            kind: "oracle".into(),
                            elapsed_ms,
                            outcome: maybe_hit
                                .as_ref()
                                .map(|h| h.violation_code.to_ascii_lowercase())
                                .unwrap_or_else(|| "ok".into()),
                        });
                        if let Some(hit) = maybe_hit {
                            consider_trigger(ToolTrigger {
                                desired: hit.desired_action,
                                effective: blk_ceiling.min(hit.desired_action),
                                rule_id: hit.rule_id,
                                violation_code: Some(hit.violation_code),
                                reason: Some(hit.reason),
                                alarm_channel: hit.alarm_channel,
                            });
                        }
                    }
                    Ok(Ok(BlockOutcome::Decide {
                        action,
                        violation_code,
                        reason,
                        ..
                    }))
                    | Ok(Ok(BlockOutcome::Extract {
                        action,
                        violation_code,
                        reason,
                        ..
                    })) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id.clone(),
                            kind: format!("{:?}", blk.kind).to_ascii_lowercase(),
                            elapsed_ms,
                            outcome: format!("{action:?}").to_ascii_lowercase(),
                        });
                        match action {
                            InboundAction::Block => consider_trigger(ToolTrigger {
                                desired: EnforcementMode::Block,
                                effective: blk_ceiling.min(EnforcementMode::Block),
                                rule_id: blk.id,
                                violation_code: violation_code
                                    .or_else(|| Some("TOOL_GUARD_BLOCK".into())),
                                reason,
                                alarm_channel: None,
                            }),
                            InboundAction::Escalate => consider_trigger(ToolTrigger {
                                desired: EnforcementMode::Escalate,
                                effective: blk_ceiling.min(EnforcementMode::Escalate),
                                rule_id: blk.id,
                                violation_code: violation_code
                                    .or_else(|| Some("TOOL_GUARD_ESCALATE".into())),
                                reason,
                                alarm_channel: None,
                            }),
                            InboundAction::Allow => {}
                        }
                    }
                    Ok(Ok(_)) => {
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id,
                            kind: format!("{:?}", blk.kind).to_ascii_lowercase(),
                            elapsed_ms,
                            outcome: "ok".into(),
                        });
                    }
                }
            }
        }

        // 3. Apply progressive enforcement mode when a trigger fired!
        if let Some(trig) = best_trigger {
            let would_action_str = match trig.desired {
                EnforcementMode::Flag | EnforcementMode::Alarm => "block",
                other => other.as_str(),
            };
            let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                hook,
                trig.effective,
                &trig.rule_id,
                would_action_str,
                trig.violation_code.as_deref(),
                trig.reason.as_deref(),
                trig.alarm_channel.as_deref(),
            );
            let out_mode = reported_mode.or(Some(trig.effective));

            match trig.effective {
                EnforcementMode::Flag | EnforcementMode::Alarm => {
                    return DataGuardRpcResponse::ToolResult {
                        text: args_json.to_string(),
                        modified: false,
                        blocked: false,
                        reason: trig.reason,
                        tag_count: 0,
                        violation_code: trig.violation_code,
                        escalated: false,
                        enforcement_mode: out_mode,
                        flagged: true,
                        would_action: Some(would_action_str.to_string()),
                        alarm_triggered,
                        alarm_channel,
                        wave_metrics: metrics,
                    };
                }
                EnforcementMode::Mask => {
                    // Mask inline raw secrets if present, NEVER hard-block or escalate!
                    let (masked_text, masked_count) = mask_raw_secrets_inline(args_json);
                    let modified = masked_text != args_json;
                    return DataGuardRpcResponse::ToolResult {
                        text: masked_text,
                        modified,
                        blocked: false,
                        reason: trig.reason,
                        tag_count: masked_count,
                        violation_code: trig.violation_code,
                        escalated: false,
                        enforcement_mode: out_mode,
                        flagged: true,
                        would_action: Some(would_action_str.to_string()),
                        alarm_triggered,
                        alarm_channel,
                        wave_metrics: metrics,
                    };
                }
                EnforcementMode::Block => {
                    return DataGuardRpcResponse::ToolResult {
                        text: String::new(),
                        modified: true,
                        blocked: true,
                        reason: trig.reason,
                        tag_count: 0,
                        violation_code: trig.violation_code,
                        escalated: false,
                        enforcement_mode: reported_mode,
                        flagged: true,
                        would_action: Some(would_action_str.to_string()),
                        alarm_triggered,
                        alarm_channel,
                        wave_metrics: metrics,
                    };
                }
                EnforcementMode::Escalate => {
                    let escalated = trig.desired == EnforcementMode::Escalate;
                    return DataGuardRpcResponse::ToolResult {
                        text: String::new(),
                        modified: true,
                        blocked: true,
                        reason: trig.reason,
                        tag_count: 0,
                        violation_code: trig.violation_code,
                        escalated,
                        enforcement_mode: reported_mode,
                        flagged: true,
                        would_action: Some(would_action_str.to_string()),
                        alarm_triggered,
                        alarm_channel,
                        wave_metrics: metrics,
                    };
                }
            }
        }

        // 4. Clean tool call -> preserve exact existing `allow_unscrub_tools` unscrub logic!
        if !self.cfg.dataguard.allows_unscrub_tool(tool_name) {
            return DataGuardRpcResponse::ToolResult {
                text: args_json.to_string(),
                modified: false,
                blocked: false,
                reason: None,
                tag_count: 0,
                violation_code: None,
                escalated: false,
                enforcement_mode: reported_mode,
                flagged: false,
                would_action: None,
                alarm_triggered: false,
                alarm_channel: None,
                wave_metrics: metrics,
            };
        }
        let (restored, orphans) = self
            .with_session_vault(session_id, |v| v.translate_back(args_json))
            .await;
        let modified = restored != args_json;
        DataGuardRpcResponse::ToolResult {
            text: restored,
            modified,
            blocked: false,
            reason: (!orphans.is_empty()).then(|| format!("orphan tags: {orphans:?}")),
            tag_count: 0,
            violation_code: None,
            escalated: false,
            enforcement_mode: reported_mode,
            flagged: false,
            would_action: None,
            alarm_triggered: false,
            alarm_channel: None,
            wave_metrics: metrics,
        }
    }

    /// Shadow-only `audit-guard` evaluation (ALWAYS 0 disruption; observes & records findings).
    pub async fn eval_audit(
        &self,
        _session_id: &str,
        text: &str,
        tool_name: Option<&str>,
    ) -> AuditGuardReport {
        let t0 = Instant::now();
        let mut findings = Vec::new();
        let mut would_action: Option<String> = None;
        let mut violation_code: Option<String> = None;
        let mut reason: Option<String> = None;

        // 1. Check Tier-1 PII (respecting pack must_not_match rules)
        let guard = self.cfg.dataguard.canonical_guard_set();
        let raw_dets = crate::belt::detect_filtered(
            text,
            &guard,
            &self.cfg.dataguard.custom,
            self.cfg.dataguard.heuristic_names,
        );
        let filtered_dets =
            filter_detections_with_packs(text, raw_dets, &self.cfg.guard_packs, GuardHook::InputGuard);
        if !filtered_dets.is_empty() {
            findings.push(format!("pii_spans:{}", filtered_dets.len()));
            would_action.get_or_insert_with(|| "mask".into());
            violation_code.get_or_insert_with(|| "AUDIT_PII_DETECTED".into());
            reason.get_or_insert_with(|| {
                format!("audit observed {} PII/secret span(s)", filtered_dets.len())
            });
        }

        // 2. Check deterministic outbound oracles
        let oracles = check_outbound_oracles(text, &[], true);
        for v in oracles {
            findings.push(format!("oracle:{}", v.code));
            would_action = Some("block".into());
            violation_code = Some(v.code.to_string());
            reason = Some(v.detail);
        }

        // 3. Check deterministic tool-guard checks if a tool name was given
        if let Some(tn) = tool_name {
            let tg = evaluate_tool_guard(
                tn,
                text,
                &self.cfg.guard_packs,
                &self.cfg.dataguard.allow_unscrub_tools,
            );
            if let Some(hit) = tg.hit {
                findings.push(format!("tool_guard:{}", hit.violation_code));
                would_action = Some(hit.desired_action.as_str().to_string());
                violation_code = Some(hit.violation_code);
                reason = Some(hit.reason);
            }
        }

        // 4. Check GuardPolicyPack `audit-guard` rules
        for hit in evaluate_pack_prechecks(&self.cfg.guard_packs, GuardHook::AuditGuard, text, tool_name)
        {
            findings.push(format!("pack_rule:{}", hit.rule_id));
            let wa = match hit.desired_action {
                EnforcementMode::Flag | EnforcementMode::Alarm => "block",
                other => other.as_str(),
            };
            would_action = Some(wa.to_string());
            violation_code = Some(hit.violation_code);
            reason = Some(hit.reason);
        }

        AuditGuardReport {
            hook: GuardHook::AuditGuard,
            enforcement_mode: EnforcementMode::Flag,
            disrupted: false,
            flagged: !findings.is_empty(),
            would_action,
            violation_code,
            reason,
            findings,
            elapsed_ms: t0.elapsed().as_millis() as u64,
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
                                let hook_ceiling =
                                    self.cfg.effective_mode_for_hook(GuardHook::InputGuard);
                                let reported_mode =
                                    self.reported_mode_for_hook(GuardHook::InputGuard);
                                let desired = if action == InboundAction::Escalate {
                                    EnforcementMode::Escalate
                                } else {
                                    EnforcementMode::Block
                                };
                                let vc = violation_code
                                    .clone()
                                    .unwrap_or_else(|| format!("{action:?}"));
                                let msg = format!(
                                    "tool_result blocked by `{}` ({vc}: {})",
                                    blk.id,
                                    reason.unwrap_or_default()
                                );
                                if hook_ceiling >= EnforcementMode::Block {
                                    let escalated = hook_ceiling == EnforcementMode::Escalate
                                        && desired == EnforcementMode::Escalate;
                                    return DataGuardRpcResponse::ToolResult {
                                        text: String::new(),
                                        modified: true,
                                        blocked: true,
                                        reason: Some(msg),
                                        tag_count: 0,
                                        violation_code: Some(vc),
                                        escalated,
                                        enforcement_mode: reported_mode,
                                        flagged: true,
                                        would_action: Some(desired.as_str().to_string()),
                                        alarm_triggered: false,
                                        alarm_channel: None,
                                        wave_metrics: Vec::new(),
                                    };
                                }
                            }
                        }
                    }
                    Ok((blk, Err(err))) => {
                        let fail_closed = blk.fail_closed.unwrap_or(self.cfg.fail_closed());
                        if fail_closed {
                            let hook_ceiling =
                                self.cfg.effective_mode_for_hook(GuardHook::InputGuard);
                            let reported_mode =
                                self.reported_mode_for_hook(GuardHook::InputGuard);
                            if hook_ceiling >= EnforcementMode::Block {
                                return DataGuardRpcResponse::ToolResult {
                                    text: String::new(),
                                    modified: true,
                                    blocked: true,
                                    reason: Some(format!(
                                        "Wave-1 Tier-2 extractor `{}` failed on tool_result (fail_closed=true): {err}",
                                        blk.id
                                    )),
                                    tag_count: 0,
                                    violation_code: Some("FAIL_CLOSED_DETECTOR_ERROR".into()),
                                    escalated: false,
                                    enforcement_mode: reported_mode,
                                    flagged: true,
                                    would_action: Some("block".into()),
                                    alarm_triggered: false,
                                    alarm_channel: None,
                                    wave_metrics: Vec::new(),
                                };
                            }
                        }
                    }
                    Err(e) => {
                        if self.cfg.fail_closed()
                            && self.cfg.effective_mode_for_hook(GuardHook::InputGuard)
                                >= EnforcementMode::Block
                        {
                            return DataGuardRpcResponse::ToolResult {
                                text: String::new(),
                                modified: true,
                                blocked: true,
                                reason: Some(format!("tool_result extractor panicked: {e}")),
                                tag_count: 0,
                                violation_code: Some("FAIL_CLOSED_PANIC".into()),
                                escalated: false,
                                enforcement_mode: self
                                    .reported_mode_for_hook(GuardHook::InputGuard),
                                flagged: true,
                                would_action: Some("block".into()),
                                alarm_triggered: false,
                                alarm_channel: None,
                                wave_metrics: Vec::new(),
                            };
                        }
                    }
                    Ok((_, Ok(_))) => {}
                }
            }
        }

        let combined = filter_detections_with_packs(
            result_text,
            combine(model_dets, std::mem::take(&mut belt_dets)),
            &self.cfg.guard_packs,
            GuardHook::InputGuard,
        );
        let hook_ceiling = self.cfg.effective_mode_for_hook(GuardHook::InputGuard);
        let reported_mode = self.reported_mode_for_hook(GuardHook::InputGuard);
        if hook_ceiling < EnforcementMode::Mask {
            let flagged = !combined.is_empty();
            let (alarm_triggered, alarm_channel) = if flagged {
                self.record_alarm_if_needed(
                    GuardHook::InputGuard,
                    hook_ceiling,
                    "after_tool_result",
                    "mask",
                    Some("PII_MASK_WOULD_APPLY"),
                    Some(&format!("would mask {} span(s) in tool_result", combined.len())),
                    None,
                )
            } else {
                (false, None)
            };
            return DataGuardRpcResponse::ToolResult {
                text: result_text.to_string(),
                modified: false,
                blocked: false,
                reason: flagged
                    .then(|| format!("would mask {} span(s) in tool_result", combined.len())),
                tag_count: 0,
                violation_code: flagged.then(|| "PII_MASK_WOULD_APPLY".into()),
                escalated: false,
                enforcement_mode: reported_mode,
                flagged,
                would_action: flagged.then(|| "mask".into()),
                alarm_triggered,
                alarm_channel,
                wave_metrics: Vec::new(),
            };
        }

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
            violation_code: None,
            escalated: false,
            enforcement_mode: reported_mode,
            flagged: false,
            would_action: None,
            alarm_triggered: false,
            alarm_channel: None,
            wave_metrics: Vec::new(),
        }
    }

    pub async fn eval_inbound(
        &self,
        session_id: &str,
        raw_text: &str,
        context: Option<&str>,
        images: &[ImageAttachment],
    ) -> DataGuardRpcResponse {
        let hook = GuardHook::InputGuard;
        let hook_ceiling = self.cfg.effective_mode_for_hook(hook);
        let reported_mode = self.reported_mode_for_hook(hook);

        let mut current_text = raw_text.to_string();
        let mut shadow_vault = (hook_ceiling < EnforcementMode::Mask)
            .then(|| SessionVault::new_ephemeral(self.cfg.dataguard.token_style));
        let mut would_mask_count = 0usize;
        let mut all_redactions: Vec<RedactionSummary> = Vec::new();
        let mut unlocked_tools: Vec<String> = Vec::new();
        let mut card_ids: Vec<String> = Vec::new();
        let mut hints: Vec<String> = Vec::new();
        let mut metrics: Vec<WaveMetric> = Vec::new();

        // Downgraded observation tracking when `Mask` / `Flag` / `Alarm` prevents hard blocking.
        struct InboundTrigger {
            desired: EnforcementMode,
            effective: EnforcementMode,
            rule_id: String,
            violation_code: Option<String>,
            reason: Option<String>,
            safe_reply: Option<String>,
            alarm_channel: Option<String>,
            fail_closed_withhold: bool,
        }
        let mut observed_trigger: Option<InboundTrigger> = None;
        let mut consider_inbound = |cand: InboundTrigger| {
            let replace = match &observed_trigger {
                None => true,
                Some(cur) => {
                    cand.effective > cur.effective
                        || (cand.effective == cur.effective && cand.desired > cur.desired)
                }
            };
            if replace {
                observed_trigger = Some(cand);
            }
        };

        // 0. GuardPolicyPack deterministic `input-guard` prechecks (if any loaded).
        let pack_t0 = Instant::now();
        let pack_hits =
            evaluate_pack_prechecks(&self.cfg.guard_packs, hook, raw_text, None);
        if !pack_hits.is_empty() {
            metrics.push(WaveMetric {
                wave: "guard_pack".into(),
                block_id: "input-guard-pack".into(),
                kind: "oracle".into(),
                elapsed_ms: pack_t0.elapsed().as_millis() as u64,
                outcome: format!("hits={}", pack_hits.len()),
            });
            for h in pack_hits {
                let effective = self.cfg.effective_mode_for_rule(hook, h.desired_action);
                consider_inbound(InboundTrigger {
                    desired: h.desired_action,
                    effective,
                    rule_id: h.rule_id,
                    violation_code: Some(h.violation_code),
                    reason: Some(h.reason),
                    safe_reply: None,
                    alarm_channel: h.alarm_channel,
                    fail_closed_withhold: false,
                });
            }
        }

        // CRITICAL multimodal fail-closed checks:
        // 1. Validate MIME allowlist, base64 integrity, decoded size <= 8 MiB, count <= 4 (zero SSRF).
        // 2. If images are present and NO active Wave-1 extract/decide block has `supports_vision = true`,
        //    fail closed (`VISION_UNSCANNED`) rather than letting unscanned document/ID images bypass DataGuard!
        if !images.is_empty() {
            if let Err(err) = validate_images(images) {
                let effective = hook_ceiling.min(EnforcementMode::Block);
                if effective >= EnforcementMode::Block {
                    let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                        hook,
                        effective,
                        "image_validation",
                        "block",
                        Some("INVALID_IMAGE_ATTACHMENT"),
                        Some(&err.to_string()),
                        None,
                    );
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
                        enforcement_mode: reported_mode,
                        flagged: true,
                        would_action: Some("block".into()),
                        alarm_triggered,
                        alarm_channel,
                    };
                }
                consider_inbound(InboundTrigger {
                    desired: EnforcementMode::Block,
                    effective,
                    rule_id: "image_validation".into(),
                    violation_code: Some("INVALID_IMAGE_ATTACHMENT".into()),
                    reason: Some(err.to_string()),
                    safe_reply: None,
                    alarm_channel: None,
                    fail_closed_withhold: true,
                });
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
                let effective = hook_ceiling.min(EnforcementMode::Block);
                let msg = "inbound turn includes image attachment(s) but no active Wave-1 extract/decide model has supports_vision = true (fail_closed=true)";
                if effective >= EnforcementMode::Block {
                    let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                        hook,
                        effective,
                        "vision_unscanned",
                        "block",
                        Some("VISION_UNSCANNED"),
                        Some(msg),
                        None,
                    );
                    return DataGuardRpcResponse::InboundResult {
                        action: InboundAction::Block,
                        scrubbed_text: String::new(),
                        safe_reply: None,
                        violation_code: Some("VISION_UNSCANNED".into()),
                        reason: Some(msg.into()),
                        unlocked_tools,
                        disclosed_cards: Vec::new(),
                        smart_hint: None,
                        tag_count: 0,
                        redactions: all_redactions,
                        wave_metrics: metrics,
                        enforcement_mode: reported_mode,
                        flagged: true,
                        would_action: Some("block".into()),
                        alarm_triggered,
                        alarm_channel,
                    };
                }
                consider_inbound(InboundTrigger {
                    desired: EnforcementMode::Block,
                    effective,
                    rule_id: "vision_unscanned".into(),
                    violation_code: Some("VISION_UNSCANNED".into()),
                    reason: Some(msg.into()),
                    safe_reply: None,
                    alarm_channel: None,
                    fail_closed_withhold: true,
                });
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
            let mut wave_rule_id: Option<String> = None;
            let mut wave_blk_ceiling: Option<EnforcementMode> = None;
            let mut wave_fail_closed_err: Option<(String, String, EnforcementMode)> = None;

            while let Some(joined) = join_set.join_next().await {
                let (wave_name, blk, elapsed_ms, res) = match joined {
                    Ok(v) => v,
                    Err(e) => {
                        if self.cfg.fail_closed() {
                            if wave_idx == 0 && hook_ceiling >= EnforcementMode::Block {
                                // Wave 1 PII not yet scrubbed -> immediate strict fail-closed block + empty scrubbed_text.
                                return fail_closed_inbound_block(
                                    "FAIL_CLOSED_PANIC",
                                    format!("System-1 worker panicked: {e}"),
                                    metrics,
                                    reported_mode,
                                );
                            }
                            // Wave >= 2 (or non-blocking rollout mode): drain siblings so confirmed ESCALATE is never dropped!
                            wave_fail_closed_err.get_or_insert_with(|| {
                                (
                                    "FAIL_CLOSED_PANIC".into(),
                                    format!("System-1 worker panicked: {e}"),
                                    hook_ceiling,
                                )
                            });
                        }
                        continue;
                    }
                };

                let fail_closed = blk.fail_closed.unwrap_or(self.cfg.fail_closed());
                let blk_ceiling = blk
                    .enforcement
                    .map(|m| hook_ceiling.min(m))
                    .unwrap_or(hook_ceiling);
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
                            if wave_idx == 0 && blk_ceiling >= EnforcementMode::Block {
                                return fail_closed_inbound_block(
                                    "FAIL_CLOSED_DETECTOR_ERROR",
                                    format!("block `{}` failed (fail_closed=true): {err}", blk.id),
                                    metrics,
                                    reported_mode,
                                );
                            }
                            // Wave >= 2: record error and keep draining so confirmed emergency ESCALATE wins over sibling timeout!
                            wave_fail_closed_err.get_or_insert_with(|| {
                                (
                                    "FAIL_CLOSED_DETECTOR_ERROR".into(),
                                    format!("block `{}` failed (fail_closed=true): {err}", blk.id),
                                    blk_ceiling,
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
                            wave_rule_id = Some(blk.id.clone());
                            wave_blk_ceiling = Some(blk_ceiling);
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
                            block_id: blk.id.clone(),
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
                            wave_rule_id = Some(blk.id);
                            wave_blk_ceiling = Some(blk_ceiling);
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
                let combined = filter_detections_with_packs(
                    &current_text,
                    combine(wave_model_dets, wave_belt_dets),
                    &self.cfg.guard_packs,
                    hook,
                );
                if !combined.is_empty() {
                    if let Some(sv) = shadow_vault.as_mut() {
                        // Flag / Alarm mode: keep Wave-2 PII isolation via throwaway shadow vault,
                        // NEVER pollute the real session vault or mutate caller output!
                        let (scrubbed, recs) = sv.scrub_detections(&current_text, &combined);
                        current_text = scrubbed;
                        would_mask_count += recs.len();
                    } else {
                        let (scrubbed, recs) = self
                            .with_session_vault(session_id, |v| {
                                v.scrub_detections(&current_text, &combined)
                            })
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
                }
            }

            // LIFE-SAFETY PRECEDENCE (Wave >= 2):
            // 1. Confirmed `InboundAction::Escalate` (e.g. medical urgency / SAMU 192 / LGPD opt-out)
            //    MUST NOT be downgraded to a generic sibling `FAIL_CLOSED_DETECTOR_ERROR` timeout!
            // 2. Otherwise, any fail-closed wave error blocks strictly with `scrubbed_text == ""`.
            // 3. Explicit `InboundAction::Block` short-circuits with `scrubbed_text == ""`.
            if wave_action == InboundAction::Escalate {
                let ceil = wave_blk_ceiling.unwrap_or(hook_ceiling);
                let effective = ceil.min(EnforcementMode::Escalate);
                let rid = wave_rule_id.unwrap_or_else(|| "inbound_escalate".into());
                if effective == EnforcementMode::Escalate {
                    let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                        hook,
                        effective,
                        &rid,
                        "escalate",
                        wave_code.as_deref(),
                        wave_reason.as_deref(),
                        None,
                    );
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
                        enforcement_mode: reported_mode,
                        flagged: true,
                        would_action: Some("escalate".into()),
                        alarm_triggered,
                        alarm_channel,
                    };
                }
                if effective == EnforcementMode::Block {
                    let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                        hook,
                        effective,
                        &rid,
                        "escalate",
                        wave_code.as_deref(),
                        wave_reason.as_deref(),
                        None,
                    );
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
                        enforcement_mode: reported_mode,
                        flagged: true,
                        would_action: Some("escalate".into()),
                        alarm_triggered,
                        alarm_channel,
                    };
                }
                consider_inbound(InboundTrigger {
                    desired: EnforcementMode::Escalate,
                    effective,
                    rule_id: rid,
                    violation_code: wave_code,
                    reason: wave_reason,
                    safe_reply: wave_safe_reply,
                    alarm_channel: None,
                    fail_closed_withhold: false,
                });
                continue;
            }

            if let Some((err_code, err_reason, err_ceil)) = wave_fail_closed_err {
                let effective = err_ceil.min(EnforcementMode::Block);
                if effective >= EnforcementMode::Block {
                    return fail_closed_inbound_block(&err_code, err_reason, metrics, reported_mode);
                }
                consider_inbound(InboundTrigger {
                    desired: EnforcementMode::Block,
                    effective,
                    rule_id: "fail_closed_wave".into(),
                    violation_code: Some(err_code),
                    reason: Some(err_reason),
                    safe_reply: None,
                    alarm_channel: None,
                    fail_closed_withhold: true,
                });
                continue;
            }

            if wave_action == InboundAction::Block {
                let ceil = wave_blk_ceiling.unwrap_or(hook_ceiling);
                let effective = ceil.min(EnforcementMode::Block);
                let rid = wave_rule_id.unwrap_or_else(|| "inbound_block".into());
                if effective >= EnforcementMode::Block {
                    let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                        hook,
                        effective,
                        &rid,
                        "block",
                        wave_code.as_deref(),
                        wave_reason.as_deref(),
                        None,
                    );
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
                        enforcement_mode: reported_mode,
                        flagged: true,
                        would_action: Some("block".into()),
                        alarm_triggered,
                        alarm_channel,
                    };
                }
                consider_inbound(InboundTrigger {
                    desired: EnforcementMode::Block,
                    effective,
                    rule_id: rid,
                    violation_code: wave_code,
                    reason: wave_reason,
                    safe_reply: wave_safe_reply,
                    alarm_channel: None,
                    fail_closed_withhold: false,
                });
            }
        }

        // Apply any GuardPolicyPack or downgraded wave trigger cleanly according to progressive ceiling.
        if let Some(trig) = observed_trigger {
            let would_action_str = match trig.desired {
                EnforcementMode::Flag | EnforcementMode::Alarm => "block",
                other => other.as_str(),
            };
            let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                hook,
                trig.effective,
                &trig.rule_id,
                would_action_str,
                trig.violation_code.as_deref(),
                trig.reason.as_deref(),
                trig.alarm_channel.as_deref(),
            );
            let out_mode = reported_mode.or(Some(trig.effective));
            if trig.effective == EnforcementMode::Escalate {
                return DataGuardRpcResponse::InboundResult {
                    action: InboundAction::Escalate,
                    scrubbed_text: current_text,
                    safe_reply: trig.safe_reply,
                    violation_code: trig.violation_code,
                    reason: trig.reason,
                    unlocked_tools,
                    disclosed_cards: self.resolve_cards(&card_ids),
                    smart_hint: (!hints.is_empty()).then(|| hints.join(" | ")),
                    tag_count: all_redactions.len(),
                    redactions: all_redactions,
                    wave_metrics: metrics,
                    enforcement_mode: out_mode,
                    flagged: true,
                    would_action: Some(would_action_str.to_string()),
                    alarm_triggered,
                    alarm_channel,
                };
            }
            if trig.effective == EnforcementMode::Block {
                return DataGuardRpcResponse::InboundResult {
                    action: InboundAction::Block,
                    scrubbed_text: String::new(),
                    safe_reply: trig.safe_reply,
                    violation_code: trig.violation_code,
                    reason: trig.reason,
                    unlocked_tools: Vec::new(),
                    disclosed_cards: Vec::new(),
                    smart_hint: (!hints.is_empty()).then(|| hints.join(" | ")),
                    tag_count: if trig.fail_closed_withhold {
                        0
                    } else {
                        all_redactions.len()
                    },
                    redactions: if trig.fail_closed_withhold {
                        Vec::new()
                    } else {
                        all_redactions
                    },
                    wave_metrics: metrics,
                    enforcement_mode: out_mode,
                    flagged: true,
                    would_action: Some(would_action_str.to_string()),
                    alarm_triggered,
                    alarm_channel,
                };
            }
            // Flag / Alarm / Mask -> NEVER hard-blocks or escalates!
            let final_text = if hook_ceiling < EnforcementMode::Mask {
                raw_text.to_string()
            } else {
                current_text
            };
            let (tag_count, redactions) = if hook_ceiling < EnforcementMode::Mask {
                (0, Vec::new())
            } else {
                (all_redactions.len(), all_redactions)
            };
            return DataGuardRpcResponse::InboundResult {
                action: InboundAction::Allow,
                scrubbed_text: final_text,
                safe_reply: None,
                violation_code: trig.violation_code,
                reason: trig.reason,
                unlocked_tools,
                disclosed_cards: self.resolve_cards(&card_ids),
                smart_hint: (!hints.is_empty()).then(|| hints.join(" | ")),
                tag_count,
                redactions,
                wave_metrics: metrics,
                enforcement_mode: out_mode,
                flagged: true,
                would_action: Some(would_action_str.to_string()),
                alarm_triggered,
                alarm_channel,
            };
        }

        // Flag / Alarm mode where PII spans were observed (ZERO disruption: return raw_text unmodified!)
        if hook_ceiling < EnforcementMode::Mask {
            let flagged = would_mask_count > 0;
            let rsn = flagged.then(|| format!("would mask {would_mask_count} sensitive span(s)"));
            let vc = flagged.then(|| "PII_MASK_WOULD_APPLY".to_string());
            let (alarm_triggered, alarm_channel) = if flagged {
                self.record_alarm_if_needed(
                    hook,
                    hook_ceiling,
                    "inbound_pii_extract",
                    "mask",
                    vc.as_deref(),
                    rsn.as_deref(),
                    None,
                )
            } else {
                (false, None)
            };
            return DataGuardRpcResponse::InboundResult {
                action: InboundAction::Allow,
                scrubbed_text: raw_text.to_string(),
                safe_reply: None,
                violation_code: vc,
                reason: rsn,
                unlocked_tools,
                disclosed_cards: self.resolve_cards(&card_ids),
                smart_hint: (!hints.is_empty()).then(|| hints.join(" | ")),
                tag_count: 0,
                redactions: Vec::new(),
                wave_metrics: metrics,
                enforcement_mode: reported_mode,
                flagged,
                would_action: flagged.then(|| "mask".into()),
                alarm_triggered,
                alarm_channel,
            };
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
            enforcement_mode: reported_mode,
            flagged: false,
            would_action: None,
            alarm_triggered: false,
            alarm_channel: None,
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
        let hook = GuardHook::OutputGuard;
        let hook_ceiling = self.cfg.effective_mode_for_hook(hook);
        let reported_mode = self.reported_mode_for_hook(hook);

        let mut current_draft = draft.to_string();
        let mut final_action = OutboundAction::Allow;
        let mut violation_code: Option<String> = None;
        let mut reason: Option<String> = None;
        let mut oracle_failures: Vec<String> = Vec::new();
        let mut metrics: Vec<WaveMetric> = Vec::new();

        struct OutboundTrigger {
            desired: EnforcementMode,
            effective: EnforcementMode,
            rule_id: String,
            violation_code: Option<String>,
            reason: Option<String>,
            safe_reply: Option<String>,
            alarm_channel: Option<String>,
            would_rewrite: bool,
        }
        let mut best_trigger: Option<OutboundTrigger> = None;
        fn consider_outbound(slot: &mut Option<OutboundTrigger>, cand: OutboundTrigger) {
            let replace = match slot {
                None => true,
                Some(cur) => {
                    cand.effective > cur.effective
                        || (cand.effective == cur.effective && cand.desired > cur.desired)
                }
            };
            if replace {
                *slot = Some(cand);
            }
        }

        // 0. GuardPolicyPack deterministic `output-guard` prechecks (respecting per-rule promotion & ceiling).
        let pack_t0 = Instant::now();
        let pack_hits = evaluate_pack_prechecks(&self.cfg.guard_packs, hook, draft, None);
        if !pack_hits.is_empty() {
            metrics.push(WaveMetric {
                wave: "guard_pack".into(),
                block_id: "output-guard-pack".into(),
                kind: "oracle".into(),
                elapsed_ms: pack_t0.elapsed().as_millis() as u64,
                outcome: format!("hits={}", pack_hits.len()),
            });
            for h in pack_hits {
                let effective = self.cfg.effective_mode_for_rule(hook, h.desired_action);
                if violation_code.is_none() {
                    violation_code = Some(h.violation_code.clone());
                    reason = Some(h.reason.clone());
                }
                oracle_failures.push(format!("{}: {}", h.violation_code, h.reason));
                consider_outbound(&mut best_trigger, OutboundTrigger {
                    desired: h.desired_action,
                    effective,
                    rule_id: h.rule_id,
                    violation_code: Some(h.violation_code),
                    reason: Some(h.reason),
                    safe_reply: None,
                    alarm_channel: h.alarm_channel,
                    would_rewrite: false,
                });
            }
        }

        if !images.is_empty() {
            if let Err(err) = validate_images(images) {
                let effective = hook_ceiling.min(EnforcementMode::Block);
                if effective >= EnforcementMode::Block {
                    let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                        hook,
                        effective,
                        "image_validation",
                        "block",
                        Some("INVALID_IMAGE_ATTACHMENT"),
                        Some(&err.to_string()),
                        None,
                    );
                    return DataGuardRpcResponse::OutboundResult {
                        action: OutboundAction::Block,
                        final_text: String::new(),
                        violation_code: Some("INVALID_IMAGE_ATTACHMENT".into()),
                        reason: Some(err.to_string()),
                        oracle_failures,
                        unscrubbed: false,
                        orphan_tags: Vec::new(),
                        wave_metrics: metrics,
                        enforcement_mode: reported_mode,
                        flagged: true,
                        would_action: Some("block".into()),
                        alarm_triggered,
                        alarm_channel,
                    };
                }
                consider_outbound(&mut best_trigger, OutboundTrigger {
                    desired: EnforcementMode::Block,
                    effective,
                    rule_id: "image_validation".into(),
                    violation_code: Some("INVALID_IMAGE_ATTACHMENT".into()),
                    reason: Some(err.to_string()),
                    safe_reply: None,
                    alarm_channel: None,
                    would_rewrite: false,
                });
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
                let effective = hook_ceiling.min(EnforcementMode::Block);
                let msg = "outbound delivery includes image attachment(s) but no outbound guard model has supports_vision = true (fail_closed=true)";
                if effective >= EnforcementMode::Block {
                    let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                        hook,
                        effective,
                        "vision_unscanned",
                        "block",
                        Some("VISION_UNSCANNED"),
                        Some(msg),
                        None,
                    );
                    return DataGuardRpcResponse::OutboundResult {
                        action: OutboundAction::Block,
                        final_text: String::new(),
                        violation_code: Some("VISION_UNSCANNED".into()),
                        reason: Some(msg.into()),
                        oracle_failures,
                        unscrubbed: false,
                        orphan_tags: Vec::new(),
                        wave_metrics: metrics,
                        enforcement_mode: reported_mode,
                        flagged: true,
                        would_action: Some("block".into()),
                        alarm_triggered,
                        alarm_channel,
                    };
                }
                consider_outbound(&mut best_trigger, OutboundTrigger {
                    desired: EnforcementMode::Block,
                    effective,
                    rule_id: "vision_unscanned".into(),
                    violation_code: Some("VISION_UNSCANNED".into()),
                    reason: Some(msg.into()),
                    safe_reply: None,
                    alarm_channel: None,
                    would_rewrite: false,
                });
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
            let mut wave_block_ceiling = hook_ceiling;
            let mut wave_block_rule_id = "outbound_oracle".to_string();

            while let Some(joined) = join_set.join_next().await {
                let (wave_name, blk, elapsed_ms, res) = match joined {
                    Ok(v) => v,
                    Err(e) => {
                        if self.cfg.fail_closed() {
                            let effective = hook_ceiling.min(EnforcementMode::Block);
                            if effective >= EnforcementMode::Block {
                                return DataGuardRpcResponse::OutboundResult {
                                    action: OutboundAction::Block,
                                    final_text: String::new(),
                                    violation_code: Some("FAIL_CLOSED_PANIC".into()),
                                    reason: Some(format!("outbound worker panicked: {e}")),
                                    oracle_failures,
                                    unscrubbed: false,
                                    orphan_tags: Vec::new(),
                                    wave_metrics: metrics,
                                    enforcement_mode: reported_mode,
                                    flagged: true,
                                    would_action: Some("block".into()),
                                    alarm_triggered: false,
                                    alarm_channel: None,
                                };
                            }
                            consider_outbound(&mut best_trigger, OutboundTrigger {
                                desired: EnforcementMode::Block,
                                effective,
                                rule_id: "outbound_panic".into(),
                                violation_code: Some("FAIL_CLOSED_PANIC".into()),
                                reason: Some(format!("outbound worker panicked: {e}")),
                                safe_reply: None,
                                alarm_channel: None,
                                would_rewrite: false,
                            });
                        }
                        continue;
                    }
                };

                let fail_closed = blk.fail_closed.unwrap_or(self.cfg.fail_closed());
                let blk_ceiling = blk
                    .enforcement
                    .map(|m| hook_ceiling.min(m))
                    .unwrap_or(hook_ceiling);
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
                            let effective = blk_ceiling.min(EnforcementMode::Block);
                            let msg = format!("outbound block `{}` failed: {err}", blk.id);
                            if effective >= EnforcementMode::Block {
                                return DataGuardRpcResponse::OutboundResult {
                                    action: OutboundAction::Block,
                                    final_text: String::new(),
                                    violation_code: Some("FAIL_CLOSED_OUTBOUND_ERROR".into()),
                                    reason: Some(msg),
                                    oracle_failures,
                                    unscrubbed: false,
                                    orphan_tags: Vec::new(),
                                    wave_metrics: metrics,
                                    enforcement_mode: reported_mode,
                                    flagged: true,
                                    would_action: Some("block".into()),
                                    alarm_triggered: false,
                                    alarm_channel: None,
                                };
                            }
                            consider_outbound(&mut best_trigger, OutboundTrigger {
                                desired: EnforcementMode::Block,
                                effective,
                                rule_id: blk.id.clone(),
                                violation_code: Some("FAIL_CLOSED_OUTBOUND_ERROR".into()),
                                reason: Some(msg),
                                safe_reply: None,
                                alarm_channel: None,
                                would_rewrite: false,
                            });
                        }
                    }
                    Ok(Err(viols)) => {
                        // Deterministic oracle result
                        metrics.push(WaveMetric {
                            wave: wave_name,
                            block_id: blk.id.clone(),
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
                            wave_block_ceiling = blk_ceiling;
                            wave_block_rule_id = blk.id.clone();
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
                            block_id: blk.id.clone(),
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
                            wave_block_ceiling = blk_ceiling;
                            wave_block_rule_id = blk.id;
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
                            block_id: blk.id.clone(),
                            kind: "decide".into(),
                            elapsed_ms,
                            outcome: format!("{action:?}").to_ascii_lowercase(),
                        });
                        match action {
                            InboundAction::Block => {
                                wave_blocked = true;
                                wave_block_ceiling = blk_ceiling;
                                wave_block_rule_id = blk.id;
                                violation_code = vc;
                                reason = rsn;
                                if let Some(sr) = safe_reply {
                                    wave_safe_reply = Some(sr);
                                }
                            }
                            InboundAction::Escalate => {
                                violation_code = vc.clone();
                                reason = rsn.clone();
                                let effective = blk_ceiling.min(EnforcementMode::Escalate);
                                if effective == EnforcementMode::Escalate {
                                    let (alarm_triggered, alarm_channel) = self
                                        .record_alarm_if_needed(
                                            hook,
                                            effective,
                                            &blk.id,
                                            "escalate",
                                            vc.as_deref(),
                                            rsn.as_deref(),
                                            None,
                                        );
                                    return DataGuardRpcResponse::OutboundResult {
                                        action: OutboundAction::Escalate,
                                        final_text: safe_reply.unwrap_or_default(),
                                        violation_code,
                                        reason,
                                        oracle_failures,
                                        unscrubbed: false,
                                        orphan_tags: Vec::new(),
                                        wave_metrics: metrics,
                                        enforcement_mode: reported_mode,
                                        flagged: true,
                                        would_action: Some("escalate".into()),
                                        alarm_triggered,
                                        alarm_channel,
                                    };
                                }
                                if effective == EnforcementMode::Block {
                                    let (alarm_triggered, alarm_channel) = self
                                        .record_alarm_if_needed(
                                            hook,
                                            effective,
                                            &blk.id,
                                            "escalate",
                                            vc.as_deref(),
                                            rsn.as_deref(),
                                            None,
                                        );
                                    return DataGuardRpcResponse::OutboundResult {
                                        action: OutboundAction::Block,
                                        final_text: String::new(),
                                        violation_code,
                                        reason,
                                        oracle_failures,
                                        unscrubbed: false,
                                        orphan_tags: Vec::new(),
                                        wave_metrics: metrics,
                                        enforcement_mode: reported_mode,
                                        flagged: true,
                                        would_action: Some("escalate".into()),
                                        alarm_triggered,
                                        alarm_channel,
                                    };
                                }
                                consider_outbound(&mut best_trigger, OutboundTrigger {
                                    desired: EnforcementMode::Escalate,
                                    effective,
                                    rule_id: blk.id,
                                    violation_code: vc,
                                    reason: rsn,
                                    safe_reply,
                                    alarm_channel: None,
                                    would_rewrite: false,
                                });
                            }
                            InboundAction::Allow => {}
                        }
                    }
                    Ok(Ok(_)) => {}
                }
            }

            // If a System-1 `rewrite` block fixed the violation in a single pass, ALWAYS re-verify
            // with `<0.5 ms` deterministic oracles, guard-pack prechecks, AND internal policy-code
            // leak checks before accepting! If the rewrite fails or leaks an internal code
            // (`OUT_*`/`IN_*`/`violation_code`), fall back to a verified `safe_reply` when
            // available, otherwise fail closed (`Block`, governed by `hook_ceiling`).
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
                for h in evaluate_pack_prechecks(&self.cfg.guard_packs, hook, candidate, None) {
                    failures.push(format!("{prefix}_{}: {}", h.violation_code, h.reason));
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
                    if hook_ceiling >= EnforcementMode::Mask {
                        current_draft = rewritten_txt;
                        final_action = OutboundAction::Rewrite;
                        oracle_failures.clear();
                        best_trigger = None;
                        wave_blocked = false;
                    } else {
                        // Flag / Alarm mode: ZERO disruption! Keep original draft and observe would_action="rewrite".
                        wave_blocked = false;
                        consider_outbound(&mut best_trigger, OutboundTrigger {
                            desired: EnforcementMode::Mask,
                            effective: hook_ceiling,
                            rule_id: "outbound_rewrite".into(),
                            violation_code: violation_code.clone(),
                            reason: reason.clone(),
                            safe_reply: None,
                            alarm_channel: None,
                            would_rewrite: true,
                        });
                    }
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
                            if hook_ceiling >= EnforcementMode::Mask {
                                current_draft = sr;
                                final_action = OutboundAction::Rewrite;
                                best_trigger = None;
                                wave_blocked = false;
                            } else {
                                wave_blocked = false;
                                consider_outbound(&mut best_trigger, OutboundTrigger {
                                    desired: EnforcementMode::Mask,
                                    effective: hook_ceiling,
                                    rule_id: "outbound_safe_reply".into(),
                                    violation_code: violation_code.clone(),
                                    reason: reason.clone(),
                                    safe_reply: None,
                                    alarm_channel: None,
                                    would_rewrite: true,
                                });
                            }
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
                    if hook_ceiling >= EnforcementMode::Mask {
                        current_draft = sr;
                        final_action = OutboundAction::Rewrite;
                        oracle_failures.clear();
                        best_trigger = None;
                        wave_blocked = false;
                    } else {
                        wave_blocked = false;
                        consider_outbound(&mut best_trigger, OutboundTrigger {
                            desired: EnforcementMode::Mask,
                            effective: hook_ceiling,
                            rule_id: "outbound_safe_reply".into(),
                            violation_code: violation_code.clone(),
                            reason: reason.clone(),
                            safe_reply: None,
                            alarm_channel: None,
                            would_rewrite: true,
                        });
                    }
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
                let effective = wave_block_ceiling.min(EnforcementMode::Block);
                consider_outbound(&mut best_trigger, OutboundTrigger {
                    desired: EnforcementMode::Block,
                    effective,
                    rule_id: wave_block_rule_id,
                    violation_code: violation_code.clone(),
                    reason: reason.clone(),
                    safe_reply: None,
                    alarm_channel: None,
                    would_rewrite: false,
                });
                if effective >= EnforcementMode::Block {
                    break;
                }
            }
        }

        // Apply strongest trigger from GuardPolicyPack rules + outbound waves!
        if let Some(trig) = best_trigger {
            let would_action_str = if trig.would_rewrite {
                "rewrite"
            } else {
                match trig.desired {
                    EnforcementMode::Flag | EnforcementMode::Alarm => "block",
                    other => other.as_str(),
                }
            };
            let (alarm_triggered, alarm_channel) = self.record_alarm_if_needed(
                hook,
                trig.effective,
                &trig.rule_id,
                would_action_str,
                trig.violation_code.as_deref().or(violation_code.as_deref()),
                trig.reason.as_deref().or(reason.as_deref()),
                trig.alarm_channel.as_deref(),
            );
            let out_mode = reported_mode.or(Some(trig.effective));
            if trig.effective == EnforcementMode::Escalate {
                return DataGuardRpcResponse::OutboundResult {
                    action: OutboundAction::Escalate,
                    final_text: trig.safe_reply.unwrap_or_default(),
                    violation_code: trig.violation_code.or(violation_code),
                    reason: trig.reason.or(reason),
                    oracle_failures,
                    unscrubbed: false,
                    orphan_tags: Vec::new(),
                    wave_metrics: metrics,
                    enforcement_mode: out_mode,
                    flagged: true,
                    would_action: Some(would_action_str.to_string()),
                    alarm_triggered,
                    alarm_channel,
                };
            }
            if trig.effective == EnforcementMode::Block {
                return DataGuardRpcResponse::OutboundResult {
                    action: OutboundAction::Block,
                    final_text: String::new(),
                    violation_code: trig.violation_code.or(violation_code),
                    reason: trig.reason.or(reason),
                    oracle_failures,
                    unscrubbed: false,
                    orphan_tags: Vec::new(),
                    wave_metrics: metrics,
                    enforcement_mode: out_mode,
                    flagged: true,
                    would_action: Some(would_action_str.to_string()),
                    alarm_triggered,
                    alarm_channel,
                };
            }
            // Flag / Alarm / Mask -> NEVER hard-blocks or escalates!
            let (final_text, orphan_tags, unscrubbed) = if unscrub_for_user {
                let (restored, orphans) = self
                    .with_session_vault(session_id, |v| v.translate_back(&current_draft))
                    .await;
                (restored, orphans, true)
            } else {
                (current_draft, Vec::new(), false)
            };
            return DataGuardRpcResponse::OutboundResult {
                action: final_action,
                final_text,
                violation_code: trig.violation_code.or(violation_code),
                reason: trig.reason.or(reason),
                oracle_failures,
                unscrubbed,
                orphan_tags,
                wave_metrics: metrics,
                enforcement_mode: out_mode,
                flagged: true,
                would_action: Some(would_action_str.to_string()),
                alarm_triggered,
                alarm_channel,
            };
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
            enforcement_mode: reported_mode,
            flagged: false,
            would_action: None,
            alarm_triggered: false,
            alarm_channel: None,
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

/// Mask raw secret detections inline for `EnforcementMode::Mask` on `tool-guard` without blocking.
fn mask_raw_secrets_inline(input: &str) -> (String, usize) {
    let mut hits = detect::scan(input);
    if hits.is_empty() {
        return (input.to_string(), 0);
    }
    hits.sort_by(|a, b| b.start.cmp(&a.start));
    let mut out = input.to_string();
    let mut count = 0usize;
    for h in hits {
        if h.start <= h.end && h.end <= out.len() {
            out.replace_range(h.start..h.end, "[REDACTED_SECRET]");
            count += 1;
        }
    }
    (out, count)
}

/// Fail-closed inbound block response that ALWAYS withholds raw/unprocessed text (`scrubbed_text == ""`),
/// never leaks raw PII into callers or telemetry sinks on timeout, error, or panic!
fn fail_closed_inbound_block(
    violation_code: &str,
    reason: String,
    wave_metrics: Vec<WaveMetric>,
    enforcement_mode: Option<EnforcementMode>,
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
        enforcement_mode,
        flagged: true,
        would_action: Some("block".into()),
        alarm_triggered: false,
        alarm_channel: None,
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
                                enforcement: None,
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
                                enforcement: None,
                            },
                        ],
                    }],
                },
                outbound: DirectionWaves::default(),
                tool: DirectionWaves::default(),
            },
            block_prompts: BTreeMap::new(),
            rule_cards: BTreeMap::new(),
            guard_packs: Vec::new(),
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
            None,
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
                                enforcement: None,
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
                                    enforcement: None,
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
                                    enforcement: None,
                                },
                            ],
                        },
                    ],
                },
                outbound: DirectionWaves::default(),
                tool: DirectionWaves::default(),
            },
            block_prompts: BTreeMap::new(),
            rule_cards: BTreeMap::new(),
            guard_packs: Vec::new(),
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
                tool: DirectionWaves::default(),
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
                                enforcement: None,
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
                                enforcement: None,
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
            guard_packs: Vec::new(),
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
                tool: DirectionWaves::default(),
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
                            enforcement: None,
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
            guard_packs: Vec::new(),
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

    #[tokio::test]
    async fn progressive_enforcement_modes_govern_inbound_tool_outbound_and_audit() {
        let mk_engine = |mode: EnforcementMode| -> PipelineEngine {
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
            let cfg = ResolvedConfig {
                project_root: PathBuf::from("."),
                dataguard: DataGuardConfig {
                    enabled: true,
                    fail_closed: true,
                    guard: vec!["cpf".into(), "email".into()],
                    enforcement: Some(mode),
                    alarm_channel: Some("ops-guard-digest".into()),
                    ..DataGuardConfig::default()
                },
                models: ModelsConfig { models },
                pipeline: PipelineConfig {
                    enabled: true,
                    fail_closed: true,
                    inbound: DirectionWaves {
                        wave: vec![WaveConfig {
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
                                enforcement: None,
                            }],
                        }],
                    },
                    outbound: DirectionWaves {
                        wave: vec![WaveConfig {
                            name: "post".into(),
                            blocks: vec![BlockConfig {
                                id: "oracles".into(),
                                kind: BlockKind::Oracle,
                                model: None,
                                prompt_file: None,
                                rules: vec![],
                                fail_closed: Some(true),
                                threshold: None,
                                locale: None,
                                user_envelope: None,
                                user_template: None,
                                questions: vec![],
                                enforcement: None,
                            }],
                        }],
                    },
                    tool: DirectionWaves::default(),
                },
                block_prompts: BTreeMap::new(),
                rule_cards: BTreeMap::new(),
                guard_packs: Vec::new(),
            };
            PipelineEngine::new(cfg).unwrap()
        };

        let raw_in = "Meu CPF 529.982.247-25";
        let bad_out = "<think>cot</think> Texto final";
        let exfil_tool = r#"{"path":"/run/arca-secrets/provider_key"}"#;

        // 1. FLAG: zero disruption everywhere; records flagged + would_action; zero alarms!
        let flag_eng = mk_engine(EnforcementMode::Flag);
        match flag_eng.eval_inbound("s-flag", raw_in, None, &[]).await {
            DataGuardRpcResponse::InboundResult {
                action,
                scrubbed_text,
                flagged,
                would_action,
                alarm_triggered,
                enforcement_mode,
                ..
            } => {
                assert_eq!(action, InboundAction::Allow);
                assert_eq!(scrubbed_text, raw_in, "flag mode must NOT mutate user text");
                assert!(flagged);
                assert_eq!(would_action.as_deref(), Some("mask"));
                assert!(!alarm_triggered);
                assert_eq!(enforcement_mode, Some(EnforcementMode::Flag));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match flag_eng
            .eval_outbound("s-flag", bad_out, None, &[], true, &[])
            .await
        {
            DataGuardRpcResponse::OutboundResult {
                action,
                final_text,
                flagged,
                would_action,
                alarm_triggered,
                ..
            } => {
                assert_eq!(action, OutboundAction::Allow);
                assert_eq!(final_text, bad_out, "flag mode must NOT mutate outbound draft");
                assert!(flagged);
                assert_eq!(would_action.as_deref(), Some("block"));
                assert!(!alarm_triggered);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match flag_eng
            .eval_tool_guard("s-flag", "read_file", exfil_tool, None)
            .await
        {
            DataGuardRpcResponse::ToolResult {
                blocked,
                modified,
                text,
                flagged,
                would_action,
                alarm_triggered,
                ..
            } => {
                assert!(!blocked);
                assert!(!modified);
                assert_eq!(text, exfil_tool);
                assert!(flagged);
                assert_eq!(would_action.as_deref(), Some("escalate"));
                assert!(!alarm_triggered);
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert!(flag_eng.alarm_events().is_empty());

        // 2. ALARM: zero disruption + fires privacy-safe GuardAlarmEvent on configured channel!
        let alarm_eng = mk_engine(EnforcementMode::Alarm);
        match alarm_eng
            .eval_tool_guard("s-alarm", "read_file", exfil_tool, None)
            .await
        {
            DataGuardRpcResponse::ToolResult {
                blocked,
                flagged,
                alarm_triggered,
                alarm_channel,
                ..
            } => {
                assert!(!blocked);
                assert!(flagged);
                assert!(alarm_triggered);
                assert_eq!(alarm_channel.as_deref(), Some("ops-guard-digest"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(alarm_eng.alarm_events().len(), 1);
        assert_eq!(alarm_eng.alarm_events()[0].hook, GuardHook::ToolGuard);

        // 3. MASK: masks inbound PII, never hard-blocks outbound/tool triggers!
        let mask_eng = mk_engine(EnforcementMode::Mask);
        match mask_eng.eval_inbound("s-mask", raw_in, None, &[]).await {
            DataGuardRpcResponse::InboundResult {
                action,
                scrubbed_text,
                tag_count,
                ..
            } => {
                assert_eq!(action, InboundAction::Allow);
                assert_eq!(tag_count, 1);
                assert!(!scrubbed_text.contains("529.982.247-25"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match mask_eng
            .eval_outbound("s-mask", bad_out, None, &[], true, &[])
            .await
        {
            DataGuardRpcResponse::OutboundResult {
                action,
                final_text,
                flagged,
                would_action,
                ..
            } => {
                assert_eq!(action, OutboundAction::Allow);
                assert_eq!(final_text, bad_out);
                assert!(flagged);
                assert_eq!(would_action.as_deref(), Some("block"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match mask_eng
            .eval_tool_guard("s-mask", "read_file", exfil_tool, None)
            .await
        {
            DataGuardRpcResponse::ToolResult {
                blocked,
                escalated,
                flagged,
                would_action,
                ..
            } => {
                assert!(!blocked);
                assert!(!escalated);
                assert!(flagged);
                assert_eq!(would_action.as_deref(), Some("escalate"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 4. BLOCK: blocks tool call & caps Escalate -> Block (escalated=false)!
        let block_eng = mk_engine(EnforcementMode::Block);
        match block_eng
            .eval_tool_guard("s-block", "read_file", exfil_tool, None)
            .await
        {
            DataGuardRpcResponse::ToolResult {
                blocked,
                escalated,
                violation_code,
                ..
            } => {
                assert!(blocked);
                assert!(!escalated, "block ceiling must cap escalate to block");
                assert_eq!(violation_code.as_deref(), Some("TOOL_SECRET_EXFIL"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 5. ESCALATE: full enforcement sets blocked=true AND escalated=true!
        let esc_eng = mk_engine(EnforcementMode::Escalate);
        match esc_eng
            .eval_tool_guard("s-esc", "read_file", exfil_tool, None)
            .await
        {
            DataGuardRpcResponse::ToolResult {
                blocked,
                escalated,
                violation_code,
                ..
            } => {
                assert!(blocked);
                assert!(escalated);
                assert_eq!(violation_code.as_deref(), Some("TOOL_SECRET_EXFIL"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 6. AUDIT-GUARD: always shadow-only (0 disruption) even on an Escalate-mode engine!
        let audit = esc_eng
            .eval_audit("s-audit", exfil_tool, Some("read_file"))
            .await;
        assert_eq!(audit.hook, GuardHook::AuditGuard);
        assert_eq!(audit.enforcement_mode, EnforcementMode::Flag);
        assert!(!audit.disrupted);
        assert!(audit.flagged);
        assert_eq!(audit.violation_code.as_deref(), Some("TOOL_SECRET_EXFIL"));
    }

    #[tokio::test]
    async fn guard_pack_and_tool_wave_load_from_project_and_enforce_mixed_rule_modes() {
        let tmp = std::env::temp_dir().join(format!("alex-guard-pack-wave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join(".alex/guards")).unwrap();

        let mock_tool_s1 = tmp.join("mock_tool_s1.py");
        std::fs::write(
            &mock_tool_s1,
            r#"#!/usr/bin/env python3
import json, sys
req = json.load(sys.stdin)
txt = req["text"]
if "DROP TABLE" in txt:
    print(json.dumps({"action": "block", "violation_code": "SQL_DROP_BLOCKED", "reason": "destructive SQL blocked by tool wave"}))
else:
    print(json.dumps({"action": "allow"}))
"#,
        )
        .unwrap();

        std::fs::write(
            tmp.join(".alex/dataguard.toml"),
            "enabled = true\nfail_closed = true\nguard = [\"cpf\"]\n",
        )
        .unwrap();
        std::fs::write(
            tmp.join(".alex/models.toml"),
            format!(
                "[models.tool_s1]\nprovider = \"local_cmd\"\ncommand = \"python3\"\nargs = [\"{}\"]\ntimeout_ms = 3000\n",
                mock_tool_s1.display()
            ),
        )
        .unwrap();
        std::fs::write(
            tmp.join(".alex/pipeline.toml"),
            r#"
enabled = true
fail_closed = true

[[inbound.wave]]
name = "w1"
[[inbound.wave.blocks]]
id = "pii"
kind = "extract"
model = "tier1_rust"

[[outbound.wave]]
name = "post"
[[outbound.wave.blocks]]
id = "oracles"
kind = "oracle"

[[tool.wave]]
name = "tool_s1_wave"
[[tool.wave.blocks]]
id = "sql-guard"
kind = "decide"
model = "tool_s1"
"#,
        )
        .unwrap();

        // RFC §3 mixed pack: default mode = flag, xml rule promoted to block, illegal_guarantee stays flag!
        std::fs::write(
            tmp.join(".alex/guards/demo-output-firewall.toml"),
            r#"
[guard]
id = "demo-output-firewall"
hooks = ["output-guard", "input-guard"]
mode = "flag"

[[rules]]
name = "no_xml_or_cot_leak"
hook = "output-guard"
action = "block"
deterministic_precheck = "regex:xml_or_think_tag"

[[rules]]
name = "pii_mask_not_plain_age"
hook = "input-guard"
action = "mask"
must_not_match = ["plain age e.g. '34 anos', '117 anos'"]

[[rules]]
name = "illegal_guarantee"
hook = "output-guard"
action = "flag"
alarm_channel = "ops-guard-digest"
deterministic_precheck = "regex:illegal_guarantee"
"#,
        )
        .unwrap();

        let cfg = ResolvedConfig::load(&tmp, None).unwrap();
        assert_eq!(cfg.guard_packs.len(), 1);
        assert_eq!(cfg.pipeline.tool.wave.len(), 1);
        let engine = PipelineEngine::new(cfg).unwrap();

        // Health reports tool_waves == 1 and enforcement_mode == Some(Flag)
        match engine.handle_rpc(DataGuardRpcRequest::Health).await {
            DataGuardRpcResponse::Health {
                tool_waves,
                enforcement_mode,
                ..
            } => {
                assert_eq!(tool_waves, 1);
                assert_eq!(enforcement_mode, Some(EnforcementMode::Flag));
            }
            other => panic!("unexpected health: {other:?}"),
        }

        // [[tool.wave]] blocks SQL DROP TABLE via ToolGuard RPC (tool-guard not restricted to flag by pack!)
        match engine
            .handle_rpc(DataGuardRpcRequest::ToolGuard {
                session_id: "s-tw".into(),
                tool_name: "db.query".into(),
                args_json: r#"{"sql":"DROP TABLE users;"}"#.into(),
                context: Some("env=prod".into()),
            })
            .await
        {
            DataGuardRpcResponse::ToolResult {
                blocked,
                violation_code,
                wave_metrics,
                ..
            } => {
                assert!(blocked);
                assert_eq!(violation_code.as_deref(), Some("SQL_DROP_BLOCKED"));
                assert!(wave_metrics.iter().any(|m| m.block_id == "sql-guard"));
            }
            other => panic!("unexpected tool result: {other:?}"),
        }

        // Promoted output rule (`no_xml_or_cot_leak`, action = block) hard-blocks XML leak!
        match engine
            .eval_outbound("s-tw", "<think>secret</think> Olá", None, &[], true, &[])
            .await
        {
            DataGuardRpcResponse::OutboundResult {
                action,
                violation_code,
                ..
            } => {
                assert_eq!(action, OutboundAction::Block);
                assert_eq!(violation_code.as_deref(), Some("XML_OR_COT_LEAK"));
            }
            other => panic!("unexpected outbound: {other:?}"),
        }

        // Unpromoted output rule (`illegal_guarantee`, action = flag) observes with 0 disruption!
        let guarantee = "Garantimos 100% de aprovação imediata!";
        match engine
            .eval_outbound("s-tw", guarantee, None, &[], true, &[])
            .await
        {
            DataGuardRpcResponse::OutboundResult {
                action,
                final_text,
                flagged,
                violation_code,
                ..
            } => {
                assert_eq!(action, OutboundAction::Allow);
                assert_eq!(final_text, guarantee);
                assert!(flagged);
                assert_eq!(violation_code.as_deref(), Some("ILLEGAL_GUARANTEE"));
            }
            other => panic!("unexpected outbound: {other:?}"),
        }

        // Input rule `pii_mask_not_plain_age` masks real CPF while sparing plain ages
        match engine
            .eval_inbound("s-tw", "Tenho 34 anos e CPF 529.982.247-25", None, &[])
            .await
        {
            DataGuardRpcResponse::InboundResult {
                action,
                scrubbed_text,
                tag_count,
                ..
            } => {
                assert_eq!(action, InboundAction::Allow);
                assert_eq!(tag_count, 1);
                assert!(scrubbed_text.contains("34 anos"));
                assert!(!scrubbed_text.contains("529.982.247-25"));
            }
            other => panic!("unexpected inbound: {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
