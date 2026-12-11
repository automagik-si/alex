//! Streaming PQ-TLS upstream client, live `StemKey-256` Spin-Loop early-exit, deterministic
//! coding verifier cascade, shared-Radix hard-math `maj@3`, and hard-tail open-weight escalation.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
    pub(crate) ttft_ms: u64,
    pub(crate) spin_loop_cut: bool,
    pub(crate) spin_loop_max_cos: f64,
}

/// Thread-safe Alex Router v1 runtime sharing one PQ-TLS `reqwest::Client`, frozen config, and
/// optional JSONL receipt audit log.
pub struct AlexRouterRuntime {
    pub config: RouterConfig,
    pub config_sha256: String,
    pub allow_request_verifier_cmd: bool,
    client: reqwest::Client,
    receipt_log: Option<Arc<Mutex<std::fs::File>>>,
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
        let tls = rustls::ClientConfig::builder()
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
        })
    }

    pub fn append_receipt(&self, receipt: &RouterReceipt) {
        if let Some(log) = &self.receipt_log
            && let Ok(mut f) = log.lock()
            && let Ok(line) = serde_json::to_string(receipt)
        {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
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
        let mut first_ttft_ms = 0u64;
        let mut any_spin_cut = false;
        let mut max_spin_cos = 0.0f64;
        let mut local_attempts = 0u32;
        let mut heavy_attempts = 0u32;
        let mut final_effort = decision.effort;
        let mut backend = "primary".to_string();
        let mut escalated = false;
        let mut escalation_reason: Option<String> = None;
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
                        let heavy_req = append_verifier_feedback(&req, &best_res.content, &v2.stderr);
                        let res_h = self.call_heavy(&heavy_req).await?;
                        heavy_attempts += 1;
                        total_prompt_tokens += res_h.prompt_tokens;
                        total_cached_tokens += res_h.cached_tokens;
                        total_completion_tokens += res_h.completion_tokens;
                        backend = "heavy".into();
                        escalated = true;
                        escalation_reason = Some("code_verifier_failed_2x".into());
                        best_res = res_h;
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
                // 0/3 disagreement -> hard-tail open-weight escalation (max 1 heavy attempt).
                let res_h = self.call_heavy(&req).await?;
                heavy_attempts += 1;
                total_prompt_tokens += res_h.prompt_tokens;
                total_cached_tokens += res_h.cached_tokens;
                total_completion_tokens += res_h.completion_tokens;
                backend = "heavy".into();
                escalated = true;
                escalation_reason = Some("math_maj3_disagreement".into());
                chosen_response = res_h.response_json;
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
            first_ttft_ms = res.ttft_ms;
            any_spin_cut |= res.spin_loop_cut;
            max_spin_cos = max_spin_cos.max(res.spin_loop_max_cos);
            chosen_response = res.response_json;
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
            // Ensure usage reflects honest cumulative tokens across cascade/finalization calls.
            obj.insert(
                "usage".into(),
                json!({
                    "prompt_tokens": total_prompt_tokens,
                    "completion_tokens": total_completion_tokens,
                    "total_tokens": total_prompt_tokens + total_completion_tokens,
                    "prompt_tokens_details": {
                        "cached_tokens": total_cached_tokens,
                    },
                }),
            );
            obj.insert("alex_receipt".into(), serde_json::to_value(&receipt)?);
        }

        self.append_receipt(&receipt);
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
            if enable_spin_detector {
                if !reasoning.is_empty()
                    && matches!(det.push_reasoning_delta(&reasoning), SpinLoopDecision::Abort { .. })
                {
                    spin_cut = true;
                } else if matches!(det.push_content_delta(&content), SpinLoopDecision::Abort { .. })
                {
                    spin_cut = true;
                }
            }
            let prompt_tokens = body["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
            let cached_tokens = extract_cached_tokens(&body["usage"]);
            let completion_tokens = body["usage"]["completion_tokens"].as_u64().unwrap_or(0);
            return Ok(UpstreamCallResult {
                response_json: body,
                content,
                reasoning,
                prompt_tokens,
                cached_tokens,
                completion_tokens,
                ttft_ms,
                spin_loop_cut: spin_cut,
                spin_loop_max_cos: det.max_cosine_seen(),
            });
        }

        // Incremental byte-buffered SSE reader: splits on `b'\n'` BEFORE UTF-8 decoding so
        // multi-byte UTF-8 codepoints split across TCP chunks never corrupt to U+FFFD, and drops
        // the HTTP stream immediately on `SpinLoopDecision::Abort`!
        let mut detector = SpinLoopDetector::new(self.config.spin_loop.clone());
        let mut stream = resp.bytes_stream();
        let mut sse_buf: Vec<u8> = Vec::new();
        let mut content_acc = String::new();
        let mut reasoning_acc = String::new();
        let mut tool_calls_acc: Vec<Value> = Vec::new();
        let mut finish_reason = "stop".to_string();
        let mut completion_id = "chatcmpl-alex-router".to_string();
        let mut prompt_tokens = 0u64;
        let mut cached_tokens = 0u64;
        let mut completion_tokens = 0u64;
        let mut ttft_ms: Option<u64> = None;
        let mut spin_cut = false;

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
                let line = String::from_utf8_lossy(&line_bytes);

                let Some(data) = line.strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data.is_empty() {
                    continue;
                }
                if data == "[DONE]" {
                    break 'stream_loop;
                }
                let Ok(evt) = serde_json::from_str::<Value>(data) else {
                    continue;
                };
                if let Some(id) = evt.get("id").and_then(Value::as_str) {
                    completion_id = id.to_string();
                }
                if let Some(usage) = evt.get("usage").filter(|u| u.is_object()) {
                    if let Some(pt) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                        prompt_tokens = pt;
                    }
                    let ct_cached = extract_cached_tokens(usage);
                    if ct_cached > 0 {
                        cached_tokens = ct_cached;
                    }
                    if let Some(ct) = usage.get("completion_tokens").and_then(Value::as_u64) {
                        completion_tokens = ct;
                    }
                }
                if let Some(choice) = evt.get("choices").and_then(|c| c.get(0)) {
                    if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
                        finish_reason = fr.to_string();
                    }
                    if let Some(delta) = choice.get("delta") {
                        if let Some(r) = delta
                            .get("reasoning_content")
                            .or_else(|| delta.get("reasoning"))
                            .and_then(Value::as_str)
                            && !r.is_empty()
                        {
                            if ttft_ms.is_none() {
                                ttft_ms = Some(started.elapsed().as_millis() as u64);
                            }
                            reasoning_acc.push_str(r);
                            if enable_spin_detector
                                && matches!(
                                    detector.push_reasoning_delta(r),
                                    SpinLoopDecision::Abort { .. }
                                )
                            {
                                spin_cut = true;
                                finish_reason = "spin_loop_cut".into();
                                break 'stream_loop;
                            }
                        }
                        if let Some(c) = delta.get("content").and_then(Value::as_str)
                            && !c.is_empty()
                        {
                            if ttft_ms.is_none() {
                                ttft_ms = Some(started.elapsed().as_millis() as u64);
                            }
                            content_acc.push_str(c);
                            if enable_spin_detector
                                && matches!(
                                    detector.push_content_delta(c),
                                    SpinLoopDecision::Abort { .. }
                                )
                            {
                                spin_cut = true;
                                finish_reason = "spin_loop_cut".into();
                                break 'stream_loop;
                            }
                        }
                        if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                            merge_tool_call_deltas(&mut tool_calls_acc, tcs);
                        }
                    }
                }
            }
        }
        // Dropping `stream` immediately cancels any remaining runaway generation on the socket!
        drop(stream);

        // Estimate completion tokens conservatively if upstream didn't send usage before abort.
        if completion_tokens == 0 {
            let chars = content_acc.chars().count() + reasoning_acc.chars().count();
            completion_tokens = ((chars + 3) / 4) as u64;
        }

        let mut message = json!({
            "role": "assistant",
            "content": content_acc,
        });
        if !reasoning_acc.is_empty() {
            message["reasoning_content"] = json!(reasoning_acc);
        }
        if !tool_calls_acc.is_empty() {
            message["tool_calls"] = Value::Array(tool_calls_acc);
        }
        let response_json = json!({
            "id": completion_id,
            "object": "chat.completion",
            "model": model,
            "choices": [{
                "index": 0,
                "message": message,
                "finish_reason": finish_reason
            }],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens
            }
        });

        Ok(UpstreamCallResult {
            response_json,
            content: content_acc,
            reasoning: reasoning_acc,
            prompt_tokens,
            cached_tokens,
            completion_tokens,
            ttft_ms: ttft_ms.unwrap_or_else(|| started.elapsed().as_millis() as u64),
            spin_loop_cut: spin_cut,
            spin_loop_max_cos: detector.max_cosine_seen(),
        })
    }
}

fn extract_cached_tokens(usage: &Value) -> u64 {
    usage
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
        .or_else(|| usage.get("cached_tokens").and_then(Value::as_u64))
        .unwrap_or(0)
}

fn merge_tool_call_deltas(acc: &mut Vec<Value>, deltas: &[Value]) {
    for d in deltas {
        let idx = d.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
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
            let _ = stdin.write_all(&payload_bytes).await;
            let _ = stdin.shutdown().await;
        }
    };
    match tokio::time::timeout(timeout, async {
        let (_, wait_res) = tokio::join!(write_fut, child.wait_with_output());
        wait_res
    })
    .await
    {
        Ok(Ok(out)) => {
            let mut diag = String::from_utf8_lossy(&out.stderr).into_owned();
            if diag.trim().is_empty() && !out.status.success() {
                diag = String::from_utf8_lossy(&out.stdout).into_owned();
            }
            VerifierOutcome {
                passed: out.status.success(),
                stderr: truncate_chars(diag.trim(), 1200),
            }
        }
        Ok(Err(e)) => VerifierOutcome {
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
}
