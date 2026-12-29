//! Streaming PQ-TLS upstream client, live `StemKey-256` Spin-Loop early-exit, deterministic
//! coding verifier cascade, shared-Radix hard-math `maj@3`, and hard-tail open-weight escalation.

use std::collections::{BTreeMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use futures_util::future::join_all;
use regex::Regex;
use rustls_platform_verifier::BuilderVerifierExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::classify::{
    RequestRouterHint, RouteDecision, apply_prompt_tail_effort, classify_request,
};
use crate::config::{
    DomainClass, EffortLevel, ROUTER_RECEIPT_SCHEMA_V1, RouterConfig,
};
use crate::spin_loop::{SpinLoopDecision, SpinLoopDetector};

pub const MAX_TOOL_CALL_SLOTS: usize = 128;
pub const MAX_CHOICE_SLOTS: usize = 16;
pub const ESCALATION_ROLLING_WINDOW_SIZE: usize = 100;

/// Validate the optional OpenAI `n` parameter (Alex Router v1 supports `n = 1` only;
/// multi-sample voting uses the built-in shared-Radix `maj@N` cascade).
pub fn validate_request_n(req: &Value) -> Result<()> {
    if let Some(n_val) = req.get("n")
        && !n_val.is_null()
    {
        match n_val.as_u64() {
            Some(1) => {}
            Some(other) => {
                bail!(
                    "alex-router only supports n=1 (got n={other}); use cascade/maj_n for multi-sample routing"
                );
            }
            None => {
                bail!("invalid `n` parameter `{n_val}` (expected integer 1)");
            }
        }
    }
    Ok(())
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct EscalationWindow {
    recent: VecDeque<bool>,
    escalated_count: usize,
    capacity: usize,
}

impl EscalationWindow {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            recent: VecDeque::with_capacity(cap),
            escalated_count: 0,
            capacity: cap,
        }
    }

    fn record_local(&mut self) {
        if self.recent.len() == self.capacity && self.recent.pop_front() == Some(true) {
            self.escalated_count = self.escalated_count.saturating_sub(1);
        }
        self.recent.push_back(false);
    }

    fn try_reserve_escalation(&mut self, cap_pct: f64) -> bool {
        if cap_pct <= 0.0 {
            self.record_local();
            return false;
        }
        let max_allowed = if cap_pct >= 100.0 {
            self.capacity
        } else {
            ((self.capacity as f64) * (cap_pct / 100.0)).floor() as usize
        };
        let evicted_was_escalated =
            self.recent.len() == self.capacity && self.recent.front() == Some(&true);
        let projected_count = self
            .escalated_count
            .saturating_sub(usize::from(evicted_was_escalated))
            + 1;
        if projected_count <= max_allowed {
            if self.recent.len() == self.capacity && self.recent.pop_front() == Some(true) {
                self.escalated_count = self.escalated_count.saturating_sub(1);
            }
            self.recent.push_back(true);
            self.escalated_count += 1;
            true
        } else {
            self.record_local();
            false
        }
    }
}

/// Install `aws-lc-rs` PQ TLS 1.3 default provider prioritizing `X25519MLKEM768` (`0x11EC`).
pub fn install_pq_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let installed = rustls::crypto::CryptoProvider::get_default()
        .expect("rustls default CryptoProvider must be installed");
    assert_eq!(
        installed.kx_groups.first().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "alex-router rustls provider must prioritize X25519MLKEM768 (0x11EC)"
    );
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterReceipt {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    pub arm: String,
    pub arm_id: String,
    pub router_config_sha256: String,
    pub config_sha256: String,
    pub domain: DomainClass,
    pub effort_tier: EffortLevel,
    pub initial_effort: EffortLevel,
    pub final_effort: EffortLevel,
    pub backend: String,
    pub radix_prefix_preserved: bool,
    pub grammar_constrained: bool,
    pub spin_loop_cut: bool,
    pub spin_loop_max_cos: f64,
    pub cascade_attempts: u32,
    pub local_attempts: u32,
    pub heavy_attempts: u32,
    pub escalated: bool,
    pub escalation_reason: Option<String>,
    pub maj_votes: Vec<String>,
    pub maj_winner: Option<String>,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    /// True when at least one upstream pass (e.g., an aborted spin-loop first pass) did not report
    /// measured `usage`, distinguishing missing usage from a measured `0` token count.
    #[serde(default)]
    pub usage_incomplete: bool,
    /// True specifically when a spin-loop cut terminated the first pass before upstream sent usage.
    #[serde(default)]
    pub first_pass_usage_missing: bool,
    /// True when `completion_tokens` includes a character-based estimate for an unreported pass.
    #[serde(default)]
    pub usage_estimated: bool,
    pub ttft_ms: u64,
    pub wall_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractal_action_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractal_decision_effort: Option<EffortLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractal_voice_pass_executed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractal_voice_pass_tools_stripped: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractal_workflow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractal_decision_wall_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct RoutedCompletion {
    pub response_json: Value,
    pub receipt: RouterReceipt,
}

#[derive(Debug, Clone)]
pub(crate) struct UpstreamCallResult {
    pub(crate) response_json: Value,
    pub(crate) content: String,
    pub(crate) reasoning: String,
    pub(crate) prompt_tokens: u64,
    pub(crate) cached_tokens: u64,
    pub(crate) completion_tokens: u64,
    pub(crate) usage_reported: bool,
    pub(crate) first_pass_usage_missing: bool,
    pub(crate) usage_estimated: bool,
    pub(crate) ttft_ms: u64,
    pub(crate) spin_loop_cut: bool,
    pub(crate) spin_loop_max_cos: f64,
}

/// Thread-safe Alex Router v1 runtime sharing one PQ-TLS `reqwest::Client`, frozen config, and
/// optional JSONL receipt audit log.
pub struct AlexRouterRuntime {
    config: RouterConfig,
    config_sha256: String,
    allow_request_verifier_cmd: bool,
    client: reqwest::Client,
    receipt_log: Option<Arc<Mutex<std::fs::File>>>,
    receipt_log_failures: AtomicU64,
    escalation_window: Mutex<EscalationWindow>,
}

impl AlexRouterRuntime {
    pub fn new(
        config: RouterConfig,
        expected_sha256: Option<&str>,
        receipt_log_path: Option<PathBuf>,
        allow_request_verifier_cmd: bool,
    ) -> Result<Self> {
        install_pq_provider();
        config.validate()?;
        let config_sha256 = config.canonical_sha256()?;
        if let Some(expected) = expected_sha256 {
            let norm = expected.trim();
            if norm != config_sha256 {
                bail!(
                    "frozen router config SHA-256 mismatch: expected `{norm}`, actual `{config_sha256}` (fail-closed)"
                );
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .expect("installed above"),
        )
            .with_safe_default_protocol_versions()?
            .with_platform_verifier()
            .context("initializing rustls platform verifier")?
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building PQ HTTP client for alex-router")?;

        let receipt_log = if let Some(path) = receipt_log_path {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .with_context(|| format!("opening receipt log {}", path.display()))?;
            Some(Arc::new(Mutex::new(f)))
        } else {
            None
        };

        Ok(Self {
            config,
            config_sha256,
            allow_request_verifier_cmd,
            client,
            receipt_log,
            receipt_log_failures: AtomicU64::new(0),
            escalation_window: Mutex::new(EscalationWindow::new(ESCALATION_ROLLING_WINDOW_SIZE)),
        })
    }

    pub fn config(&self) -> &RouterConfig {
        &self.config
    }

    pub fn config_sha256(&self) -> &str {
        &self.config_sha256
    }

    pub fn allow_request_verifier_cmd(&self) -> bool {
        self.allow_request_verifier_cmd
    }

    pub fn receipt_log_failures(&self) -> u64 {
        self.receipt_log_failures.load(Ordering::Relaxed)
    }

    pub fn append_receipt(&self, receipt: &RouterReceipt) -> Result<()> {
        let Some(log) = &self.receipt_log else {
            return Ok(());
        };
        let res = (|| -> Result<()> {
            let mut f = log
                .lock()
                .map_err(|_| anyhow!("receipt log mutex poisoned"))?;
            let line = serde_json::to_string(receipt).context("serializing router receipt")?;
            writeln!(f, "{line}").context("writing router receipt line")?;
            f.flush().context("flushing router receipt log")?;
            Ok(())
        })();
        if res.is_err() {
            self.receipt_log_failures.fetch_add(1, Ordering::Relaxed);
        }
        res
    }

    fn record_local_window_slot(&self) {
        if let Ok(mut w) = self.escalation_window.lock() {
            w.record_local();
        }
    }

    fn try_reserve_heavy_escalation(&self) -> bool {
        let cap_pct = self.config.cascade.hard_tail_escalation_cap_pct;
        match self.escalation_window.lock() {
            Ok(mut w) => w.try_reserve_escalation(cap_pct),
            Err(_) => false,
        }
    }

    /// Execute one OpenAI `/v1/chat/completions` request through Alex Router v1.
    pub async fn route_chat_completion(
        &self,
        mut req: Value,
        header_domain: Option<&str>,
        header_effort: Option<&str>,
        header_item_id: Option<&str>,
    ) -> Result<RoutedCompletion> {
        let started = Instant::now();
        validate_request_n(&req)?;

        // Extract and strip optional `alex_router` control block before forwarding to SGLang.
        let hint: Option<RequestRouterHint> = req
            .as_object_mut()
            .and_then(|obj| obj.remove("alex_router"))
            .map(serde_json::from_value)
            .transpose()
            .context("parsing `alex_router` request hint")?;

        let item_id = header_item_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                hint.as_ref()
                    .and_then(|h| h.item_id.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
            });

        let decision: RouteDecision = classify_request(
            &req,
            header_domain,
            header_effort,
            hint.as_ref(),
            &self.config.effort_router,
        );

        let mut total_prompt_tokens = 0u64;
        let mut total_cached_tokens = 0u64;
        let mut total_completion_tokens = 0u64;
        let mut any_usage_incomplete = false;
        let mut any_first_pass_usage_missing = false;
        let mut any_usage_estimated = false;
        let mut first_ttft_ms = 0u64;
        let mut any_spin_cut = false;
        let mut max_spin_cos = 0.0f64;
        let mut local_attempts = 0u32;
        let mut heavy_attempts = 0u32;
        let mut final_effort = decision.effort;
        let mut backend = "primary".to_string();
        let mut escalated = false;
        let mut escalation_reason: Option<String> = None;
        let mut escalation_window_recorded = false;
        let mut maj_votes: Vec<String> = Vec::new();
        let mut maj_winner: Option<String> = None;
        let mut radix_prefix_preserved = true;

        let chosen_response: Value;

        let effective_verifier_cmd: Option<Vec<String>> = if self.allow_request_verifier_cmd {
            hint.as_ref()
                .and_then(|h| h.verifier_cmd.clone())
                .or_else(|| self.config.cascade.code_verifier_cmd.clone())
        } else {
            self.config.cascade.code_verifier_cmd.clone()
        };

        let effective_maj_n = hint
            .as_ref()
            .and_then(|h| h.maj_n)
            .unwrap_or(self.config.cascade.math_maj_n)
            .clamp(1, 7);

        if self.config.cascade.enabled && decision.domain == DomainClass::Coding {
            // Coding Cascade: local attempt 1 (high) -> deterministic verifier -> local attempt 2
            // (xhigh) on fail -> heavy open-weight escalation ONLY on 2nd fail!
            let (mut best_res, preserved1) = self
                .call_primary_with_spin_guard(&req, decision.effort, decision.grammar_constrained, None)
                .await?;
            radix_prefix_preserved &= preserved1;
            local_attempts += 1;
            total_prompt_tokens += best_res.prompt_tokens;
            total_cached_tokens += best_res.cached_tokens;
            total_completion_tokens += best_res.completion_tokens;
            any_usage_incomplete |= !best_res.usage_reported;
            any_first_pass_usage_missing |= best_res.first_pass_usage_missing;
            any_usage_estimated |= best_res.usage_estimated;
            first_ttft_ms = best_res.ttft_ms;
            any_spin_cut |= best_res.spin_loop_cut;
            max_spin_cos = max_spin_cos.max(best_res.spin_loop_max_cos);

            if let Some(ref verifier_cmd) = effective_verifier_cmd {
                let v1 = run_deterministic_verifier(
                    verifier_cmd,
                    &best_res.content,
                    Duration::from_secs(self.config.cascade.verifier_timeout_secs),
                )
                .await;
                if !v1.passed && self.config.cascade.max_local_attempts >= 2 {
                    // Attempt 2 on single locked primary engine at `effort=xhigh` with verifier feedback.
                    let retry_req = append_verifier_feedback(&req, &best_res.content, &v1.stderr);
                    final_effort = EffortLevel::Xhigh;
                    let (res2, preserved2) = self
                        .call_primary_with_spin_guard(&retry_req, EffortLevel::Xhigh, false, None)
                        .await?;
                    radix_prefix_preserved &= preserved2;
                    local_attempts += 1;
                    total_prompt_tokens += res2.prompt_tokens;
                    total_cached_tokens += res2.cached_tokens;
                    total_completion_tokens += res2.completion_tokens;
                    any_usage_incomplete |= !res2.usage_reported;
                    any_first_pass_usage_missing |= res2.first_pass_usage_missing;
                    any_usage_estimated |= res2.usage_estimated;
                    any_spin_cut |= res2.spin_loop_cut;
                    max_spin_cos = max_spin_cos.max(res2.spin_loop_max_cos);
                    best_res = res2;

                    let v2 = run_deterministic_verifier(
                        verifier_cmd,
                        &best_res.content,
                        Duration::from_secs(self.config.cascade.verifier_timeout_secs),
                    )
                    .await;
                    if !v2.passed
                        && self.config.cascade.max_heavy_attempts >= 1
                        && self.config.heavy_engine.is_some()
                    {
                        escalation_window_recorded = true;
                        if self.try_reserve_heavy_escalation() {
                            let heavy_req =
                                append_verifier_feedback(&req, &best_res.content, &v2.stderr);
                            let res_h = self.call_heavy(&heavy_req).await?;
                            heavy_attempts += 1;
                            total_prompt_tokens += res_h.prompt_tokens;
                            total_cached_tokens += res_h.cached_tokens;
                            total_completion_tokens += res_h.completion_tokens;
                            any_usage_incomplete |= !res_h.usage_reported;
                            any_first_pass_usage_missing |= res_h.first_pass_usage_missing;
                            any_usage_estimated |= res_h.usage_estimated;
                            backend = "heavy".into();
                            escalated = true;
                            escalation_reason = Some("code_verifier_failed_2x".into());
                            best_res = res_h;
                        } else {
                            escalation_reason = Some("hard_tail_escalation_cap_reached".into());
                        }
                    }
                }
            }
            chosen_response = best_res.response_json;
        } else if self.config.cascade.enabled
            && decision.domain == DomainClass::HardMath
            && effective_maj_n >= 2
        {
            // Hard Math/Reasoning Cascade: shared-Radix `maj@N` (N=3) on ONE locked SGLang engine,
            // escalating to heavy open-weight backend ONLY on `0/3` complete disagreement!
            let futs = (0..effective_maj_n).map(|idx| {
                let req_clone = req.clone();
                async move {
                    self.call_primary_with_spin_guard(
                        &req_clone,
                        decision.effort,
                        decision.grammar_constrained,
                        Some((idx as u64) + 1),
                    )
                    .await
                }
            });
            let results = join_all(futs).await;
            let mut samples: Vec<UpstreamCallResult> = Vec::with_capacity(effective_maj_n);
            for item in results {
                let (sample, preserved) = item?;
                radix_prefix_preserved &= preserved;
                if first_ttft_ms == 0 || (sample.ttft_ms > 0 && sample.ttft_ms < first_ttft_ms) {
                    first_ttft_ms = sample.ttft_ms;
                }
                total_prompt_tokens += sample.prompt_tokens;
                total_cached_tokens += sample.cached_tokens;
                total_completion_tokens += sample.completion_tokens;
                any_usage_incomplete |= !sample.usage_reported;
                any_first_pass_usage_missing |= sample.first_pass_usage_missing;
                any_usage_estimated |= sample.usage_estimated;
                any_spin_cut |= sample.spin_loop_cut;
                max_spin_cos = max_spin_cos.max(sample.spin_loop_max_cos);
                samples.push(sample);
            }
            local_attempts = 1; // One shared-Radix parallel maj@N batch.

            let mut counts: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for (idx, s) in samples.iter().enumerate() {
                let ans = extract_normalized_answer(&s.content);
                maj_votes.push(ans.clone());
                if !ans.is_empty() {
                    counts.entry(ans).or_default().push(idx);
                }
            }

            let best_cluster = counts
                .into_iter()
                .max_by_key(|(_, idxs)| idxs.len());

            if let Some((winner_ans, idxs)) = best_cluster
                && idxs.len() >= 2
            {
                maj_winner = Some(winner_ans);
                // Pick the most concise agreeing local response.
                let best_idx = idxs
                    .into_iter()
                    .min_by_key(|&i| samples[i].content.len())
                    .unwrap_or(0);
                chosen_response = samples.swap_remove(best_idx).response_json;
            } else if self.config.cascade.max_heavy_attempts >= 1
                && self.config.heavy_engine.is_some()
            {
                // 0/3 disagreement -> hard-tail open-weight escalation (max 1 heavy attempt),
                // subject to rolling `hard_tail_escalation_cap_pct` budget enforcement.
                escalation_window_recorded = true;
                if self.try_reserve_heavy_escalation() {
                    let res_h = self.call_heavy(&req).await?;
                    heavy_attempts += 1;
                    total_prompt_tokens += res_h.prompt_tokens;
                    total_cached_tokens += res_h.cached_tokens;
                    total_completion_tokens += res_h.completion_tokens;
                    any_usage_incomplete |= !res_h.usage_reported;
                    any_first_pass_usage_missing |= res_h.first_pass_usage_missing;
                    any_usage_estimated |= res_h.usage_estimated;
                    backend = "heavy".into();
                    escalated = true;
                    escalation_reason = Some("math_maj3_disagreement".into());
                    chosen_response = res_h.response_json;
                } else {
                    escalation_reason = Some("hard_tail_escalation_cap_reached".into());
                    chosen_response = samples.swap_remove(0).response_json;
                }
            } else {
                chosen_response = samples.swap_remove(0).response_json;
            }
        } else {
            // Single local attempt (R0/R1 fixed, R2 effort+spin-loop, or R3 Easy/ToolSchema).
            let (res, preserved) = self
                .call_primary_with_spin_guard(&req, decision.effort, decision.grammar_constrained, None)
                .await?;
            radix_prefix_preserved &= preserved;
            local_attempts += 1;
            total_prompt_tokens += res.prompt_tokens;
            total_cached_tokens += res.cached_tokens;
            total_completion_tokens += res.completion_tokens;
            any_usage_incomplete |= !res.usage_reported;
            any_first_pass_usage_missing |= res.first_pass_usage_missing;
            any_usage_estimated |= res.usage_estimated;
            first_ttft_ms = res.ttft_ms;
            any_spin_cut |= res.spin_loop_cut;
            max_spin_cos = max_spin_cos.max(res.spin_loop_max_cos);
            chosen_response = res.response_json;
        }

        if !escalation_window_recorded {
            self.record_local_window_slot();
        }

        let wall_ms = started.elapsed().as_millis() as u64;
        let cascade_attempts = local_attempts + heavy_attempts;
        let receipt = RouterReceipt {
            schema_version: ROUTER_RECEIPT_SCHEMA_V1.into(),
            item_id,
            arm: self.config.arm_id.clone(),
            arm_id: self.config.arm_id.clone(),
            router_config_sha256: self.config_sha256.clone(),
            config_sha256: self.config_sha256.clone(),
            domain: decision.domain,
            effort_tier: final_effort,
            initial_effort: decision.effort,
            final_effort,
            backend,
            radix_prefix_preserved,
            grammar_constrained: decision.grammar_constrained,
            spin_loop_cut: any_spin_cut,
            spin_loop_max_cos: (max_spin_cos * 10_000.0).round() / 10_000.0,
            cascade_attempts,
            local_attempts,
            heavy_attempts,
            escalated,
            escalation_reason,
            maj_votes,
            maj_winner,
            prompt_tokens: total_prompt_tokens,
            cached_tokens: total_cached_tokens,
            completion_tokens: total_completion_tokens,
            usage_incomplete: any_usage_incomplete,
            first_pass_usage_missing: any_first_pass_usage_missing,
            usage_estimated: any_usage_estimated,
            ttft_ms: first_ttft_ms,
            wall_ms,
            fractal_action_kind: None,
            fractal_decision_effort: None,
            fractal_voice_pass_executed: None,
            fractal_voice_pass_tools_stripped: None,
            fractal_workflow_id: None,
            fractal_decision_wall_ms: None,
        };

        let mut out_json = chosen_response;
        if let Some(obj) = out_json.as_object_mut() {
            // Ensure usage reflects honest cumulative tokens across cascade/finalization calls,
            // while distinguishing unreported usage (e.g. spin-loop abort) from measured 0 tokens.
            let mut usage_obj = json!({
                "prompt_tokens": total_prompt_tokens,
                "completion_tokens": total_completion_tokens,
                "total_tokens": total_prompt_tokens + total_completion_tokens,
                "prompt_tokens_details": {
                    "cached_tokens": total_cached_tokens,
                },
            });
            if any_usage_incomplete {
                usage_obj["usage_incomplete"] = json!(true);
            }
            if any_first_pass_usage_missing {
                usage_obj["first_pass_usage_missing"] = json!(true);
            }
            if any_usage_estimated {
                usage_obj["completion_tokens_estimated"] = json!(true);
            }
            obj.insert("usage".into(), usage_obj);
            obj.insert("alex_receipt".into(), serde_json::to_value(&receipt)?);
        }

        if let Err(err) = self.append_receipt(&receipt) {
            eprintln!("alex-router warning: failed to append receipt: {err:#}");
        }
        Ok(RoutedCompletion {
            response_json: out_json,
            receipt,
        })
    }

    pub(crate) async fn call_primary_raw_prepared(
        &self,
        mut payload: Value,
    ) -> Result<UpstreamCallResult> {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("model".into(), json!(self.config.primary_engine.model));
            crate::fractal::strip_all_tool_keys(obj);
        }
        if !crate::fractal::assert_zero_tool_keys(&payload) {
            bail!("internal invariant failure: Voice pass payload still contains forbidden keys");
        }
        let base_voice_req = payload.clone();
        let url = format!(
            "{}/v1/chat/completions",
            self.config.primary_engine.base_url.trim_end_matches('/')
        );
        let api_key = self
            .config
            .primary_engine
            .api_key_env
            .as_deref()
            .and_then(|k| std::env::var(k).ok())
            .filter(|v| !v.trim().is_empty());
        let timeout = Duration::from_secs(self.config.primary_engine.timeout_secs.max(5));
        let mut res = self
            .execute_upstream_streaming(
                &url,
                &self.config.primary_engine.model,
                api_key.as_deref(),
                payload,
                timeout,
                self.config.spin_loop.enabled,
            )
            .await?;

        if res.spin_loop_cut && self.config.spin_loop.action == "cut_and_finalize" {
            let mut fin_req = base_voice_req;
            if let Some(obj) = fin_req.as_object_mut() {
                obj.insert("model".into(), json!(self.config.primary_engine.model));
                obj.insert(
                    "max_tokens".into(),
                    json!(self.config.spin_loop.finalize_max_tokens),
                );
                if let Some(msgs) = obj.get_mut("messages").and_then(Value::as_array_mut) {
                    let raw_think = if !res.reasoning.is_empty() {
                        res.reasoning.as_str()
                    } else {
                        extract_inline_think(&res.content)
                    };
                    let partial_note = truncate_chars(raw_think, 1200);
                    msgs.push(json!({
                        "role": "assistant",
                        "content": format!("<think>\n{partial_note}\n[reasoning cut early: loop detected]\n</think>")
                    }));
                    msgs.push(json!({
                        "role": "user",
                        "content": "Speak the concise natural reply now without further internal repetition."
                    }));
                }
            }
            let _ = apply_prompt_tail_effort(
                &mut fin_req,
                EffortLevel::Off,
                false,
                &self.config.effort_router,
            );
            if let Some(obj) = fin_req.as_object_mut() {
                crate::fractal::strip_all_tool_keys(obj);
            }
            if !crate::fractal::assert_zero_tool_keys(&fin_req) {
                bail!("internal invariant failure: Voice finalization payload contains forbidden keys");
            }
            let pass1_usage_missing = !res.usage_reported;
            let fin_res = self
                .execute_upstream_streaming(
                    &url,
                    &self.config.primary_engine.model,
                    api_key.as_deref(),
                    fin_req,
                    timeout,
                    false,
                )
                .await?;
            res.content = fin_res.content;
            res.response_json = fin_res.response_json;
            res.prompt_tokens += fin_res.prompt_tokens;
            res.cached_tokens += fin_res.cached_tokens;
            res.completion_tokens += fin_res.completion_tokens;
            res.usage_reported = res.usage_reported && fin_res.usage_reported;
            res.first_pass_usage_missing = pass1_usage_missing;
            res.usage_estimated = res.usage_estimated || fin_res.usage_estimated;
        }
        Ok(res)
    }

    pub(crate) async fn call_primary_with_spin_guard(
        &self,
        base_req: &Value,
        effort: EffortLevel,
        grammar_constrained: bool,
        seed_override: Option<u64>,
    ) -> Result<(UpstreamCallResult, bool)> {
        let mut payload = base_req.clone();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("model".into(), json!(self.config.primary_engine.model));
            if let Some(seed) = seed_override {
                obj.insert("seed".into(), json!(seed));
                // Ensure mild non-zero sampling diversity for maj@N while keeping temp bounded.
                if obj.get("temperature").and_then(Value::as_f64).unwrap_or(0.0) < 0.2 {
                    obj.insert("temperature".into(), json!(0.6));
                }
            }
        }
        let preserved = apply_prompt_tail_effort(
            &mut payload,
            effort,
            grammar_constrained,
            &self.config.effort_router,
        );

        let url = format!(
            "{}/v1/chat/completions",
            self.config.primary_engine.base_url.trim_end_matches('/')
        );
        let api_key = self
            .config
            .primary_engine
            .api_key_env
            .as_deref()
            .and_then(|k| std::env::var(k).ok())
            .filter(|v| !v.trim().is_empty());
        let timeout = Duration::from_secs(self.config.primary_engine.timeout_secs.max(5));

        let mut res = self
            .execute_upstream_streaming(
                &url,
                &self.config.primary_engine.model,
                api_key.as_deref(),
                payload,
                timeout,
                self.config.spin_loop.enabled,
            )
            .await?;

        if res.spin_loop_cut && self.config.spin_loop.action == "cut_and_finalize" {
            // Issue a concise `effort=off` finalization pass anchored on the shared Radix prefix.
            let mut fin_req = base_req.clone();
            if let Some(obj) = fin_req.as_object_mut() {
                obj.insert("model".into(), json!(self.config.primary_engine.model));
                obj.insert(
                    "max_tokens".into(),
                    json!(self.config.spin_loop.finalize_max_tokens),
                );
                if let Some(msgs) = obj.get_mut("messages").and_then(Value::as_array_mut) {
                    let raw_think = if !res.reasoning.is_empty() {
                        res.reasoning.as_str()
                    } else {
                        extract_inline_think(&res.content)
                    };
                    let partial_note = truncate_chars(raw_think, 1200);
                    msgs.push(json!({
                        "role": "assistant",
                        "content": format!("<think>\n{partial_note}\n[reasoning cut early: loop detected]\n</think>")
                    }));
                    msgs.push(json!({
                        "role": "user",
                        "content": "Provide your concise final answer now without further internal repetition."
                    }));
                }
            }
            let _ = apply_prompt_tail_effort(
                &mut fin_req,
                EffortLevel::Off,
                grammar_constrained,
                &self.config.effort_router,
            );
            let pass1_usage_missing = !res.usage_reported;
            let fin_res = self
                .execute_upstream_streaming(
                    &url,
                    &self.config.primary_engine.model,
                    api_key.as_deref(),
                    fin_req,
                    timeout,
                    false,
                )
                .await?;
            res.prompt_tokens += fin_res.prompt_tokens;
            res.cached_tokens += fin_res.cached_tokens;
            res.completion_tokens += fin_res.completion_tokens;
            res.usage_reported = res.usage_reported && fin_res.usage_reported;
            res.first_pass_usage_missing = pass1_usage_missing;
            res.usage_estimated = res.usage_estimated || fin_res.usage_estimated;
            res.content = fin_res.content;
            res.response_json = fin_res.response_json;
        }

        Ok((res, preserved))
    }

    async fn call_heavy(&self, base_req: &Value) -> Result<UpstreamCallResult> {
        let heavy = self
            .config
            .heavy_engine
            .as_ref()
            .ok_or_else(|| anyhow!("heavy_engine not configured"))?;
        let mut payload = base_req.clone();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("model".into(), json!(heavy.model));
            obj.remove("stream");
        }
        let url = format!("{}/v1/chat/completions", heavy.base_url.trim_end_matches('/'));
        let api_key = heavy
            .api_key_env
            .as_deref()
            .and_then(|k| std::env::var(k).ok())
            .filter(|v| !v.trim().is_empty());
        let timeout = Duration::from_secs(heavy.timeout_secs.max(5));
        self.execute_upstream_streaming(
            &url,
            &heavy.model,
            api_key.as_deref(),
            payload,
            timeout,
            self.config.spin_loop.enabled,
        )
        .await
    }

    async fn execute_upstream_streaming(
        &self,
        url: &str,
        model: &str,
        api_key: Option<&str>,
        mut payload: Value,
        timeout: Duration,
        enable_spin_detector: bool,
    ) -> Result<UpstreamCallResult> {
        let started = Instant::now();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("stream".into(), json!(true));
            obj.insert("stream_options".into(), json!({"include_usage": true}));
        }

        let mut req_builder = self.client.post(url).timeout(timeout).json(&payload);
        if let Some(key) = api_key {
            req_builder = req_builder.bearer_auth(key);
        }
        let resp = req_builder
            .send()
            .await
            .with_context(|| format!("sending chat completion to {url}"))?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!(
                "upstream {url} returned HTTP {}: {}",
                status.as_u16(),
                truncate_chars(&body, 400)
            );
        }

        // Support non-streaming JSON responses transparently (e.g. backends ignoring `stream: true`).
        if content_type.contains("application/json") && !content_type.contains("event-stream") {
            let ttft_ms = started.elapsed().as_millis() as u64;
            let body: Value = resp.json().await.context("parsing upstream JSON response")?;
            let msg = &body["choices"][0]["message"];
            let content = msg
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let reasoning = msg
                .get("reasoning_content")
                .or_else(|| msg.get("reasoning"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut det = SpinLoopDetector::new(self.config.spin_loop.clone());
            let mut spin_cut = false;
            if enable_spin_detector
                && ((!reasoning.is_empty()
                    && matches!(
                        det.push_reasoning_delta(&reasoning),
                        SpinLoopDecision::Abort { .. }
                    ))
                    || matches!(
                        det.push_content_delta(&content),
                        SpinLoopDecision::Abort { .. }
                    ))
            {
                spin_cut = true;
            }
            let usage_opt = body.get("usage").filter(|u| u.is_object());
            let measured_prompt = usage_opt
                .and_then(|u| u.get("prompt_tokens"))
                .and_then(Value::as_u64);
            let measured_cached = usage_opt.and_then(extract_cached_tokens_opt);
            let measured_completion = usage_opt
                .and_then(|u| u.get("completion_tokens"))
                .and_then(Value::as_u64);
            let usage_reported =
                usage_opt.is_some() && measured_prompt.is_some() && measured_completion.is_some();
            let prompt_tokens = measured_prompt.unwrap_or(0);
            let cached_tokens = measured_cached.unwrap_or(0);
            let completion_tokens = measured_completion.unwrap_or(0);
            return Ok(UpstreamCallResult {
                response_json: body,
                content,
                reasoning,
                prompt_tokens,
                cached_tokens,
                completion_tokens,
                usage_reported,
                first_pass_usage_missing: spin_cut && !usage_reported,
                usage_estimated: false,
                ttft_ms,
                spin_loop_cut: spin_cut,
                spin_loop_max_cos: det.max_cosine_seen(),
            });
        }

        // Incremental byte-buffered SSE reader: splits on `b'\n'` BEFORE UTF-8 decoding so
        // multi-byte UTF-8 codepoints split across TCP chunks never corrupt to U+FFFD, accumulates
        // choices cleanly by `choice.index`, bounds tool-call slot allocation, rejects unmarked
        // EOF, and drops the HTTP stream immediately on `SpinLoopDecision::Abort`!
        let mut detector = SpinLoopDetector::new(self.config.spin_loop.clone());
        let mut stream = resp.bytes_stream();
        let mut sse_buf: Vec<u8> = Vec::new();
        let mut choices_acc: BTreeMap<usize, ChoiceAccumulator> = BTreeMap::new();
        let mut completion_id = "chatcmpl-alex-router".to_string();
        let mut created: Option<u64> = None;
        let mut saw_usage_object = false;
        let mut measured_prompt_tokens: Option<u64> = None;
        let mut measured_cached_tokens: Option<u64> = None;
        let mut measured_completion_tokens: Option<u64> = None;
        let mut ttft_ms: Option<u64> = None;
        let mut spin_cut = false;
        let mut saw_done = false;

        'stream_loop: while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.context("reading upstream SSE chunk")?;
            sse_buf.extend_from_slice(&chunk);

            while let Some(nl_pos) = sse_buf.iter().position(|&b| b == b'\n') {
                let mut line_bytes: Vec<u8> = sse_buf.drain(..=nl_pos).collect();
                if line_bytes.ends_with(b"\n") {
                    line_bytes.pop();
                }
                if line_bytes.ends_with(b"\r") {
                    line_bytes.pop();
                }
                match ingest_sse_line(
                    &line_bytes,
                    started,
                    enable_spin_detector,
                    &mut detector,
                    &mut choices_acc,
                    &mut completion_id,
                    &mut created,
                    &mut saw_usage_object,
                    &mut measured_prompt_tokens,
                    &mut measured_cached_tokens,
                    &mut measured_completion_tokens,
                    &mut ttft_ms,
                )? {
                    SseLineAction::Continue => {}
                    SseLineAction::Done => {
                        saw_done = true;
                        break 'stream_loop;
                    }
                    SseLineAction::SpinCut => {
                        spin_cut = true;
                        break 'stream_loop;
                    }
                }
            }
        }
        // Dropping `stream` immediately cancels any remaining runaway generation on the socket!
        drop(stream);

        // Process any trailing non-empty line left in the buffer without a final `\n`.
        if !spin_cut && !saw_done && !sse_buf.is_empty() {
            while sse_buf.ends_with(b"\r") {
                sse_buf.pop();
            }
            match ingest_sse_line(
                &sse_buf,
                started,
                enable_spin_detector,
                &mut detector,
                &mut choices_acc,
                &mut completion_id,
                &mut created,
                &mut saw_usage_object,
                &mut measured_prompt_tokens,
                &mut measured_cached_tokens,
                &mut measured_completion_tokens,
                &mut ttft_ms,
            )? {
                SseLineAction::Continue => {}
                SseLineAction::Done => saw_done = true,
                SseLineAction::SpinCut => spin_cut = true,
            }
        }

        // Reject unmarked upstream EOF (neither explicit `finish_reason` nor `[DONE]`, outside
        // intentional spin-loop cut) instead of synthesizing `finish_reason: "stop"`.
        let all_choices_finished = !choices_acc.is_empty()
            && choices_acc.values().all(|c| c.finish_reason.is_some());
        if !spin_cut && !saw_done && !all_choices_finished {
            bail!(
                "upstream SSE stream from {url} ended unexpectedly (EOF without finish_reason or [DONE])"
            );
        }

        let primary_choice = choices_acc.get(&0);
        let content_acc = primary_choice.map(|c| c.content.clone()).unwrap_or_default();
        let reasoning_acc = primary_choice
            .map(|c| c.reasoning.clone())
            .unwrap_or_default();

        let total_streamed_chars: usize = choices_acc
            .values()
            .map(|c| c.content.chars().count() + c.reasoning.chars().count())
            .sum();

        // Distinguish measured `0` tokens from missing usage (e.g. early stream abort on spin cut).
        let usage_reported = saw_usage_object
            && measured_prompt_tokens.is_some()
            && measured_completion_tokens.is_some();
        let (completion_tokens, usage_estimated) = match measured_completion_tokens {
            Some(ct) => (ct, false),
            None => (total_streamed_chars.div_ceil(4) as u64, true),
        };
        let prompt_tokens = measured_prompt_tokens.unwrap_or(0);
        let cached_tokens = measured_cached_tokens.unwrap_or(0);
        let first_pass_usage_missing = spin_cut && !usage_reported;

        let choices_json: Vec<Value> = if choices_acc.is_empty() {
            vec![json!({
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "",
                },
                "finish_reason": if spin_cut { "spin_loop_cut" } else { "stop" }
            })]
        } else {
            choices_acc
                .into_iter()
                .map(|(idx, acc)| {
                    let mut message = json!({
                        "role": "assistant",
                        "content": acc.content,
                    });
                    if !acc.reasoning.is_empty() {
                        message["reasoning_content"] = json!(acc.reasoning);
                    }
                    if !acc.tool_calls.is_empty() {
                        message["tool_calls"] = Value::Array(acc.tool_calls);
                    }
                    let fr = acc.finish_reason.unwrap_or_else(|| {
                        if spin_cut && idx == 0 {
                            "spin_loop_cut".to_string()
                        } else {
                            "stop".to_string()
                        }
                    });
                    json!({
                        "index": idx,
                        "message": message,
                        "finish_reason": fr
                    })
                })
                .collect()
        };

        let mut usage_json = json!({
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "prompt_tokens_details": {
                "cached_tokens": cached_tokens,
            }
        });
        if !usage_reported {
            usage_json["usage_incomplete"] = json!(true);
        }
        if first_pass_usage_missing {
            usage_json["first_pass_usage_missing"] = json!(true);
        }
        if usage_estimated {
            usage_json["completion_tokens_estimated"] = json!(true);
        }

        let response_json = json!({
            "id": completion_id,
            "object": "chat.completion",
            "created": created.unwrap_or_else(current_unix_timestamp),
            "model": model,
            "choices": choices_json,
            "usage": usage_json
        });

        Ok(UpstreamCallResult {
            response_json,
            content: content_acc,
            reasoning: reasoning_acc,
            prompt_tokens,
            cached_tokens,
            completion_tokens,
            usage_reported,
            first_pass_usage_missing,
            usage_estimated,
            ttft_ms: ttft_ms.unwrap_or_else(|| started.elapsed().as_millis() as u64),
            spin_loop_cut: spin_cut,
            spin_loop_max_cos: detector.max_cosine_seen(),
        })
    }
}

#[derive(Default)]
struct ChoiceAccumulator {
    content: String,
    reasoning: String,
    tool_calls: Vec<Value>,
    finish_reason: Option<String>,
}

enum SseLineAction {
    Continue,
    Done,
    SpinCut,
}

#[allow(clippy::too_many_arguments)]
fn ingest_sse_line(
    line_bytes: &[u8],
    started: Instant,
    enable_spin_detector: bool,
    detector: &mut SpinLoopDetector,
    choices_acc: &mut BTreeMap<usize, ChoiceAccumulator>,
    completion_id: &mut String,
    created: &mut Option<u64>,
    saw_usage_object: &mut bool,
    measured_prompt_tokens: &mut Option<u64>,
    measured_cached_tokens: &mut Option<u64>,
    measured_completion_tokens: &mut Option<u64>,
    ttft_ms: &mut Option<u64>,
) -> Result<SseLineAction> {
    let line = String::from_utf8_lossy(line_bytes);
    let Some(data) = line.strip_prefix("data:") else {
        return Ok(SseLineAction::Continue);
    };
    let data = data.trim();
    if data.is_empty() {
        return Ok(SseLineAction::Continue);
    }
    if data == "[DONE]" {
        return Ok(SseLineAction::Done);
    }
    let Ok(evt) = serde_json::from_str::<Value>(data) else {
        return Ok(SseLineAction::Continue);
    };
    if let Some(id) = evt.get("id").and_then(Value::as_str) {
        *completion_id = id.to_string();
    }
    if let Some(ts) = evt.get("created").and_then(Value::as_u64) {
        *created = Some(ts);
    }
    if let Some(usage) = evt.get("usage").filter(|u| u.is_object()) {
        *saw_usage_object = true;
        if let Some(pt) = usage.get("prompt_tokens").and_then(Value::as_u64) {
            *measured_prompt_tokens = Some(pt);
        }
        if let Some(ct_cached) = extract_cached_tokens_opt(usage) {
            *measured_cached_tokens = Some(ct_cached);
        }
        if let Some(ct) = usage.get("completion_tokens").and_then(Value::as_u64) {
            *measured_completion_tokens = Some(ct);
        }
    }
    if let Some(choices) = evt.get("choices").and_then(Value::as_array) {
        for choice in choices {
            let choice_idx = match choice.get("index") {
                None | Some(Value::Null) => 0usize,
                Some(v) => {
                    let raw = v.as_u64().ok_or_else(|| {
                        anyhow!(
                            "malformed upstream SSE choice.index `{v}` (expected non-negative integer)"
                        )
                    })?;
                    if raw >= MAX_CHOICE_SLOTS as u64 {
                        bail!(
                            "upstream SSE choice.index {raw} exceeds maximum allowed ({MAX_CHOICE_SLOTS})"
                        );
                    }
                    raw as usize
                }
            };
            let acc = choices_acc.entry(choice_idx).or_default();
            if let Some(fr) = choice
                .get("finish_reason")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                acc.finish_reason = Some(fr.to_string());
            }
            if let Some(delta) = choice.get("delta") {
                if let Some(r) = delta
                    .get("reasoning_content")
                    .or_else(|| delta.get("reasoning"))
                    .and_then(Value::as_str)
                    && !r.is_empty()
                {
                    if ttft_ms.is_none() {
                        *ttft_ms = Some(started.elapsed().as_millis() as u64);
                    }
                    acc.reasoning.push_str(r);
                    if choice_idx == 0
                        && enable_spin_detector
                        && matches!(
                            detector.push_reasoning_delta(r),
                            SpinLoopDecision::Abort { .. }
                        )
                    {
                        acc.finish_reason = Some("spin_loop_cut".into());
                        return Ok(SseLineAction::SpinCut);
                    }
                }
                if let Some(c) = delta.get("content").and_then(Value::as_str)
                    && !c.is_empty()
                {
                    if ttft_ms.is_none() {
                        *ttft_ms = Some(started.elapsed().as_millis() as u64);
                    }
                    acc.content.push_str(c);
                    if choice_idx == 0
                        && enable_spin_detector
                        && matches!(
                            detector.push_content_delta(c),
                            SpinLoopDecision::Abort { .. }
                        )
                    {
                        acc.finish_reason = Some("spin_loop_cut".into());
                        return Ok(SseLineAction::SpinCut);
                    }
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                    merge_tool_call_deltas(&mut acc.tool_calls, tcs)?;
                }
            }
        }
    }
    Ok(SseLineAction::Continue)
}

fn extract_cached_tokens_opt(usage: &Value) -> Option<u64> {
    usage
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
        .or_else(|| usage.get("cached_tokens").and_then(Value::as_u64))
}

fn merge_tool_call_deltas(acc: &mut Vec<Value>, deltas: &[Value]) -> Result<()> {
    for d in deltas {
        let idx_u64 = match d.get("index") {
            None | Some(Value::Null) => 0u64,
            Some(v) => v.as_u64().ok_or_else(|| {
                anyhow!("malformed upstream tool_calls[].index `{v}` (expected non-negative integer)")
            })?,
        };
        if idx_u64 >= MAX_TOOL_CALL_SLOTS as u64 {
            bail!(
                "upstream tool_calls[].index {idx_u64} exceeds maximum allowed ({MAX_TOOL_CALL_SLOTS})"
            );
        }
        let idx = idx_u64 as usize;
        while acc.len() <= idx {
            acc.push(json!({
                "id": "",
                "type": "function",
                "function": { "name": "", "arguments": "" }
            }));
        }
        if let Some(id) = d.get("id").and_then(Value::as_str)
            && !id.is_empty()
        {
            acc[idx]["id"] = json!(id);
        }
        if let Some(ty) = d.get("type").and_then(Value::as_str)
            && !ty.is_empty()
        {
            acc[idx]["type"] = json!(ty);
        }
        if let Some(f) = d.get("function") {
            if let Some(name) = f.get("name").and_then(Value::as_str)
                && !name.is_empty()
            {
                let cur = acc[idx]["function"]["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                acc[idx]["function"]["name"] = json!(format!("{cur}{name}"));
            }
            if let Some(args) = f.get("arguments").and_then(Value::as_str)
                && !args.is_empty()
            {
                let cur = acc[idx]["function"]["arguments"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                acc[idx]["function"]["arguments"] = json!(format!("{cur}{args}"));
            }
        }
    }
    Ok(())
}

struct VerifierOutcome {
    passed: bool,
    stderr: String,
}

async fn run_deterministic_verifier(
    cmd: &[String],
    candidate_output: &str,
    timeout: Duration,
) -> VerifierOutcome {
    if cmd.is_empty() {
        return VerifierOutcome {
            passed: true,
            stderr: String::new(),
        };
    }
    let mut child = match Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return VerifierOutcome {
                passed: false,
                stderr: format!("verifier spawn error: {e}"),
            };
        }
    };
    let stdin_opt = child.stdin.take();
    let payload_bytes = candidate_output.as_bytes().to_vec();
    let write_fut = async move {
        if let Some(mut stdin) = stdin_opt {
            if !payload_bytes.is_empty() {
                stdin.write_all(&payload_bytes).await?;
            }
            stdin.shutdown().await?;
        }
        Ok::<(), std::io::Error>(())
    };
    match tokio::time::timeout(timeout, async {
        tokio::join!(write_fut, child.wait_with_output())
    })
    .await
    {
        Ok((write_res, Ok(out))) => {
            let mut diag = String::from_utf8_lossy(&out.stderr).into_owned();
            if diag.trim().is_empty() && !out.status.success() {
                diag = String::from_utf8_lossy(&out.stdout).into_owned();
            }
            if let Err(write_err) = write_res {
                let write_msg = format!("verifier stdin write incomplete: {write_err}");
                let combined = if diag.trim().is_empty() {
                    write_msg
                } else {
                    format!("{write_msg}; {}", diag.trim())
                };
                return VerifierOutcome {
                    passed: false,
                    stderr: truncate_chars(&combined, 1200),
                };
            }
            VerifierOutcome {
                passed: out.status.success(),
                stderr: truncate_chars(diag.trim(), 1200),
            }
        }
        Ok((_, Err(e))) => VerifierOutcome {
            passed: false,
            stderr: format!("verifier IO error: {e}"),
        },
        Err(_) => VerifierOutcome {
            passed: false,
            stderr: format!("verifier timed out after {}s", timeout.as_secs()),
        },
    }
}

fn append_verifier_feedback(base_req: &Value, prev_answer: &str, verifier_err: &str) -> Value {
    let mut next = base_req.clone();
    if let Some(msgs) = next.get_mut("messages").and_then(Value::as_array_mut) {
        msgs.push(json!({
            "role": "assistant",
            "content": truncate_chars(prev_answer, 4000)
        }));
        msgs.push(json!({
            "role": "user",
            "content": format!(
                "The deterministic unit test/verifier failed with:\n```\n{}\n```\nFix the implementation so every check passes.",
                truncate_chars(verifier_err, 1000)
            )
        }));
    }
    next
}

/// Extract a canonical final answer string from a math/reasoning response for `maj@N` voting.
/// Strips `<think>...</think>`, prefers the last `\boxed{...}`, then `ANSWER:` / `Final Answer:`,
/// then the last non-empty line.
pub fn extract_normalized_answer(raw: &str) -> String {
    let stripped = strip_think_blocks(raw);
    if let Some(boxed) = extract_last_boxed(&stripped) {
        return normalize_answer_token(&boxed);
    }
    static ANSWER_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = ANSWER_RE.get_or_init(|| {
        Regex::new(r"(?im)^(?:final\s+answer|answer)\s*[:\-]\s*(.+?)\s*$").expect("answer regex")
    });
    if let Some(last_cap) = re.captures_iter(&stripped).last()
        && let Some(m) = last_cap.get(1)
    {
        return normalize_answer_token(m.as_str());
    }
    stripped
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(normalize_answer_token)
        .unwrap_or_default()
}

fn extract_inline_think(s: &str) -> &str {
    let Some(start) = s.find("<think>") else {
        return s;
    };
    let after = &s[start + "<think>".len()..];
    match after.find("</think>") {
        Some(end) => &after[..end],
        None => after,
    }
}

fn strip_think_blocks(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("<think>") {
        out.push_str(&rest[..start]);
        let after = &rest[start + "<think>".len()..];
        if let Some(end) = after.find("</think>") {
            rest = &after[end + "</think>".len()..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn extract_last_boxed(s: &str) -> Option<String> {
    let mut last: Option<String> = None;
    let mut offset = 0;
    while let Some(rel) = s[offset..].find("\\boxed{") {
        let content_start = offset + rel + "\\boxed{".len();
        let mut depth = 1usize;
        let mut end = None;
        for (i, ch) in s[content_start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(content_start + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(e) = end {
            last = Some(s[content_start..e].to_string());
            offset = e + 1;
        } else {
            break;
        }
    }
    last
}

fn normalize_answer_token(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_matches('$')
        .trim_end_matches('.')
        .trim();
    let collapsed = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() == 1 && collapsed.chars().all(|c| c.is_ascii_alphabetic()) {
        collapsed.to_ascii_uppercase()
    } else {
        collapsed
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_nested_boxed_and_answer_lines_cleanly() {
        assert_eq!(
            extract_normalized_answer("<think>\\boxed{999}</think>\nTherefore \\boxed{\\frac{3}{4}}."),
            "\\frac{3}{4}"
        );
        assert_eq!(extract_normalized_answer("Final Answer: b."), "B");
        assert_eq!(extract_normalized_answer("The answer is:\n42\n"), "42");
    }

    #[test]
    fn merge_tool_call_deltas_bounds_index_and_merges_valid_fragments() {
        let mut acc = Vec::new();
        // Out-of-bounds index must fail BEFORE allocating slots.
        let err = merge_tool_call_deltas(
            &mut acc,
            &[json!({"index": MAX_TOOL_CALL_SLOTS, "id": "bad"})],
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("exceeds maximum"));
        assert!(acc.is_empty(), "must not allocate slots on rejected index");

        let huge_err = merge_tool_call_deltas(
            &mut acc,
            &[json!({"index": 999_999_999u64, "id": "oom"})],
        )
        .unwrap_err();
        assert!(format!("{huge_err:#}").contains("exceeds maximum"));
        assert!(acc.is_empty());

        let neg_err = merge_tool_call_deltas(
            &mut acc,
            &[json!({"index": -1, "id": "neg"})],
        )
        .unwrap_err();
        assert!(format!("{neg_err:#}").contains("malformed"));
        assert!(acc.is_empty());

        // Valid fragmented deltas across indices 0 and 1 merge cleanly.
        merge_tool_call_deltas(
            &mut acc,
            &[
                json!({"index": 0, "id": "call_0", "function": {"name": "get_", "arguments": "{\"a\":"}}),
                json!({"index": 1, "id": "call_1", "function": {"name": "sum", "arguments": "[1,"}}),
            ],
        )
        .unwrap();
        merge_tool_call_deltas(
            &mut acc,
            &[
                json!({"index": 0, "function": {"name": "user", "arguments": "1}"}}),
                json!({"index": 1, "function": {"arguments": "2]"}}),
            ],
        )
        .unwrap();
        assert_eq!(acc.len(), 2);
        assert_eq!(acc[0]["id"], json!("call_0"));
        assert_eq!(acc[0]["function"]["name"], json!("get_user"));
        assert_eq!(acc[0]["function"]["arguments"], json!("{\"a\":1}"));
        assert_eq!(acc[1]["id"], json!("call_1"));
        assert_eq!(acc[1]["function"]["name"], json!("sum"));
        assert_eq!(acc[1]["function"]["arguments"], json!("[1,2]"));
    }

    #[test]
    fn validate_request_n_rejects_multi_choice_and_invalid_values() {
        assert!(validate_request_n(&json!({"messages": []})).is_ok());
        assert!(validate_request_n(&json!({"n": null})).is_ok());
        assert!(validate_request_n(&json!({"n": 1})).is_ok());
        assert!(validate_request_n(&json!({"n": 0})).is_err());
        assert!(validate_request_n(&json!({"n": 2})).is_err());
        assert!(validate_request_n(&json!({"n": -1})).is_err());
        assert!(validate_request_n(&json!({"n": "1"})).is_err());
    }

    #[test]
    fn escalation_rolling_window_enforces_cap_and_recovers_after_eviction() {
        let mut win = EscalationWindow::new(10);
        // 0% cap denies immediately.
        assert!(!win.try_reserve_escalation(0.0));

        // 20% of window=10 -> max 2 escalations per 10 requests.
        let mut win2 = EscalationWindow::new(10);
        assert!(win2.try_reserve_escalation(20.0));
        assert!(win2.try_reserve_escalation(20.0));
        assert!(!win2.try_reserve_escalation(20.0)); // 3rd blocked (records local slot 3)
        // Push 7 more local slots so window is full (slots 0,1 = true; slots 2..10 = false).
        for _ in 0..7 {
            win2.record_local();
        }
        // Next request evicts slot 0 (which was true), so 1 remaining + 1 new = 2 <= 2 -> allowed!
        assert!(win2.try_reserve_escalation(20.0));
    }

    #[test]
    fn receipt_log_append_failure_increments_counter_and_returns_error() {
        let tmp_path = std::env::temp_dir().join(format!(
            "alex-router-ro-receipt-{}.jsonl",
            std::process::id()
        ));
        std::fs::write(&tmp_path, b"").unwrap();
        let ro_file = std::fs::File::open(&tmp_path).unwrap();

        let cfg = RouterConfig::preset(
            "R2",
            "http://127.0.0.1:8000".into(),
            "qwen4-35b-a3b-nvfp4".into(),
            None,
            None,
        )
        .unwrap();
        let mut rt = AlexRouterRuntime::new(cfg, None, None, false).unwrap();
        rt.receipt_log = Some(Arc::new(Mutex::new(ro_file)));

        let dummy_receipt = RouterReceipt {
            schema_version: ROUTER_RECEIPT_SCHEMA_V1.into(),
            item_id: None,
            arm: "R2".into(),
            arm_id: "R2".into(),
            router_config_sha256: rt.config_sha256().to_string(),
            config_sha256: rt.config_sha256().to_string(),
            domain: DomainClass::Easy,
            effort_tier: EffortLevel::Low,
            initial_effort: EffortLevel::Low,
            final_effort: EffortLevel::Low,
            backend: "primary".into(),
            radix_prefix_preserved: true,
            grammar_constrained: false,
            spin_loop_cut: false,
            spin_loop_max_cos: 0.0,
            cascade_attempts: 1,
            local_attempts: 1,
            heavy_attempts: 0,
            escalated: false,
            escalation_reason: None,
            maj_votes: Vec::new(),
            maj_winner: None,
            prompt_tokens: 1,
            cached_tokens: 0,
            completion_tokens: 1,
            usage_incomplete: false,
            first_pass_usage_missing: false,
            usage_estimated: false,
            ttft_ms: 1,
            wall_ms: 1,
            fractal_action_kind: None,
            fractal_decision_effort: None,
            fractal_voice_pass_executed: None,
            fractal_voice_pass_tools_stripped: None,
            fractal_workflow_id: None,
            fractal_decision_wall_ms: None,
        };
        assert_eq!(rt.receipt_log_failures(), 0);
        assert!(rt.append_receipt(&dummy_receipt).is_err());
        assert_eq!(rt.receipt_log_failures(), 1);
        let _ = std::fs::remove_file(&tmp_path);
    }
}
