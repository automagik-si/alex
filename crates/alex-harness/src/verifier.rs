//! Fresh-context Visual Verifier (Item 9 — Wave 2 score-jump engine).
//!
//! Runs as a clean, bounded side query (`ThinkingLevel::Low`, `temperature=0.2`, `max_tokens=2048`,
//! `disable_tools=true`) right after the deterministic completion gate passes on `--visual-qc` runs.
//! Directly catches the exact severe defects that cost 10-20 points in Wave 7 (dark/blank frames,
//! double tone-mapping before `OutputPass`, broken glass/liquid physical transmission, crude
//! box-primitive backgrounds, geometry clipping, or active diagnostic bypasses) while preserving
//! physical optics (mirror reflections, depth parallax) and capping polish to a single round.

use alex_agentd::alex_llm::{
    AlexLlmClient, ChatMessage, ContentPart, RequestOverrides, StreamTurnOpts, ThinkingLevel,
};
use alex_agentd::media::StoredPng;
use serde::{Deserialize, Serialize};

use crate::prompt::REATTACH_BOUNDARY;

pub const DEFAULT_VERIFIER_MAX_REJECTS: u32 = 1;
pub const MAX_VERIFIER_PNGS: usize = 3;
pub const VERIFIER_TASK_SNIP_CHARS: usize = 6_000;
pub const MIN_VERIFIER_HEADROOM_TURNS: u64 = 20;

#[derive(Debug, Clone)]
pub struct VerifierConfig {
    pub enabled: bool,
    pub max_rejects: u32,
}

impl VerifierConfig {
    pub fn disabled() -> Self {
        Self { enabled: false, max_rejects: DEFAULT_VERIFIER_MAX_REJECTS }
    }

    pub fn for_visual_qc(visual_qc: bool, disable_verifier: bool) -> Self {
        Self {
            enabled: visual_qc && !disable_verifier,
            max_rejects: DEFAULT_VERIFIER_MAX_REJECTS,
        }
    }
}

/// Structured audit diagnostic recorded for each length-truncated or empty verifier attempt
/// so successful step-down retries never discard truncation telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierTruncatedAttempt {
    pub attempt: usize,
    pub finish_reason: String,
    pub effort: String,
    pub max_tokens: u32,
    pub completion_tokens: u64,
    pub reasoning_tokens: u64,
}

/// Structured audit record for one Visual Verifier evaluation round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierRound {
    pub turn: u64,
    pub decision: String,
    pub rejects: u64,
    pub prefill_tokens: u64,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated_attempts: Vec<VerifierTruncatedAttempt>,
}

#[derive(Debug, Clone)]
pub struct VerifierState {
    pub config: VerifierConfig,
    pub calls: u64,
    pub rejects: u64,
    pub prefill_tokens: u64,
    pub status: String,
    pub last_reason: Option<String>,
    pub history: Vec<VerifierRound>,
    pub latest_fresh_pngs: Vec<(String, StoredPng)>,
    pub last_truncated_attempts: Vec<VerifierTruncatedAttempt>,
}

impl VerifierState {
    pub fn new(config: VerifierConfig) -> Self {
        Self {
            config,
            calls: 0,
            rejects: 0,
            prefill_tokens: 0,
            status: "not_run".to_string(),
            last_reason: None,
            history: Vec::new(),
            latest_fresh_pngs: Vec::new(),
            last_truncated_attempts: Vec::new(),
        }
    }

    pub fn record_round(&mut self, turn: u64, decision: &str, prefill_tokens: u64, reason: &str) {
        self.record_round_with_meta(turn, decision, prefill_tokens, reason, None, None, None, None);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_round_with_meta(
        &mut self,
        turn: u64,
        decision: &str,
        prefill_tokens: u64,
        reason: &str,
        candidate_digest: Option<String>,
        model: Option<String>,
        effort: Option<String>,
        route: Option<String>,
    ) {
        self.last_reason = Some(reason.to_string());
        let truncated_attempts = std::mem::take(&mut self.last_truncated_attempts);
        self.history.push(VerifierRound {
            turn,
            decision: decision.to_string(),
            rejects: self.rejects,
            prefill_tokens,
            reason: reason.to_string(),
            candidate_digest,
            model,
            effort,
            route,
            truncated_attempts,
        });
    }

    pub fn record_png(&mut self, label: String, png: StoredPng) {
        // Never let tight `zoom_image` crops evict full-frame rendered checkpoints from the verifier.
        if label.contains("#zoom(") {
            return;
        }
        self.latest_fresh_pngs.retain(|(l, _)| l != &label);
        self.latest_fresh_pngs.push((label, png));
        if self.latest_fresh_pngs.len() > MAX_VERIFIER_PNGS {
            let drop_n = self.latest_fresh_pngs.len() - MAX_VERIFIER_PNGS;
            self.latest_fresh_pngs.drain(..drop_n);
        }
    }

    pub fn clear_stale_pngs(&mut self) {
        self.latest_fresh_pngs.clear();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifierDecision {
    Approve { reason: String },
    Reject { reason: String },
    Unverified { reason: String },
}

#[derive(Debug, Deserialize)]
struct WireDecision {
    decision: String,
    #[serde(default)]
    reason: String,
}

pub fn parse_verifier_decision(raw: &str) -> Option<VerifierDecision> {
    let trimmed = raw.trim();
    let candidate = extract_json_object(trimmed)?;
    let parsed: WireDecision = serde_json::from_str(candidate).ok()?;
    let reason = parsed.reason.trim().to_string();
    match parsed.decision.trim().to_ascii_lowercase().as_str() {
        "approve" | "approved" | "pass" => Some(VerifierDecision::Approve {
            reason: if reason.is_empty() { "visual quality verified".to_string() } else { reason },
        }),
        "reject" | "rejected" | "fail" => Some(VerifierDecision::Reject {
            reason: if reason.is_empty() {
                "visual defects detected in rendered checkpoint".to_string()
            } else {
                reason
            },
        }),
        _ => None,
    }
}

fn extract_json_object(s: &str) -> Option<&str> {
    let start = s.find('{')?;
    let end = s.rfind('}')?;
    (end > start).then_some(&s[start..=end])
}

/// Run the fresh-context Visual Verifier side query (`ThinkingLevel::Low`, `temp=0.2`,
/// `max_tokens=2048`, no tools) with 1 retry on malformed JSON or transport error before falling
/// open as `Unverified`.
pub async fn run_visual_verifier(
    client: &AlexLlmClient,
    state: &mut VerifierState,
    task_summary: &str,
    agent_final_answer: &str,
) -> VerifierDecision {
    run_visual_verifier_with_effort(client, state, task_summary, agent_final_answer, ThinkingLevel::Low).await
}

fn verifier_max_tokens_for_effort(effort: ThinkingLevel) -> u32 {
    match effort {
        ThinkingLevel::Off | ThinkingLevel::Low => 2_048,
        ThinkingLevel::Medium | ThinkingLevel::High => 16_384,
        ThinkingLevel::XHigh => 32_768,
    }
}

fn step_down_verifier_effort(effort: ThinkingLevel) -> ThinkingLevel {
    match effort {
        ThinkingLevel::XHigh => ThinkingLevel::High,
        ThinkingLevel::High | ThinkingLevel::Medium => ThinkingLevel::Low,
        ThinkingLevel::Low | ThinkingLevel::Off => ThinkingLevel::Off,
    }
}

/// Run the fresh-context Visual Verifier side query with an explicit `effort` level and client
/// (supporting independent cross-family verifier endpoints configured via `--roles-file` /
/// `--verifier-model` / `--verifier-effort`).
///
/// Output token budget scales with `effort` (`Off|Low`: 2048, `Medium|High`: 16384, `XHigh`:
/// 32768, bounded by `client.config.max_tokens`). If a response exhausts its reasoning budget
/// (`finish_reason == "length"` or empty `content`), retries immediately step down effective
/// thinking effort and preserve/expand output headroom (up to 3 bounded attempts) rather than
/// repeating the exact same truncated request and aborting the run as `unverified`.
pub async fn run_visual_verifier_with_effort(
    client: &AlexLlmClient,
    state: &mut VerifierState,
    task_summary: &str,
    agent_final_answer: &str,
    effort: ThinkingLevel,
) -> VerifierDecision {
    state.last_truncated_attempts.clear();
    if !state.config.enabled || state.latest_fresh_pngs.is_empty() {
        return VerifierDecision::Approve {
            reason: "verifier skipped (disabled or no fresh PNGs)".to_string(),
        };
    }

    let sys = "You are an independent, calibrated Visual QC Verifier reviewing fresh full-frame rendered PNG checkpoints from a 3D/graphics coding agent.\n\
        Read the full `<task>` visual and physical specification carefully before judging.\n\
        Approve visually coherent scenes that satisfy the task specification and are free of severe defects — do not reject for minor aesthetic preferences.\n\
        ONLY reject for unmistakable severe visual defects:\n\
        1. Blank, pitch-black, blown-out, or severely dark/muddy frames (including double tone-mapping artifacts from `#include <tonemapping_fragment>` / `<colorspace_fragment>` inside custom shaders feeding an `EffectComposer` with `OutputPass`).\n\
        2. Exploded, severely clipped, or broken geometry, heavy z-fighting, completely missing hero subject, or leftover diagnostic bypasses/debug overlays.\n\
        3. Solid opaque liquid/glass where physical transmission/refraction is required, or crude flat unlit untextured box primitives.\n\
        NEVER overrule physical optics:\n\
        - Mirror and glass reflections of interior signs/objects ARE horizontally flipped — that is physically correct.\n\
        - Background objects, doors, or lights visible behind foreground props or through glass are depth parallax, not opaque artifacts or defects.\n\
        Respond with ONLY a single JSON object and nothing else:\n\
        {\"decision\": \"approve\" | \"reject\", \"reason\": \"<concise, concrete pixel-level rationale>\"}";

    let task_snip: String = task_summary.chars().take(VERIFIER_TASK_SNIP_CHARS).collect();
    let answer_snip: String = agent_final_answer.chars().take(1_200).collect();

    let mut user_parts = vec![
        ContentPart::Text(format!(
            "<verifier_evidence>\n<task>\n{task_snip}\n</task>\n<agent_claim>\n{answer_snip}\n</agent_claim>\n</verifier_evidence>\n\
             Inspect the fresh full-frame rendered PNG checkpoint(s) below and return your calibrated JSON verdict."
        )),
        ContentPart::Text(REATTACH_BOUNDARY.to_string()),
    ];
    for (label, png) in state.latest_fresh_pngs.iter().take(MAX_VERIFIER_PNGS) {
        user_parts.push(ContentPart::Text(format!(
            "Fresh PNG checkpoint `{label}` ({}x{}, sha256={}):",
            png.width,
            png.height,
            &png.sha256[..png.sha256.len().min(12)]
        )));
        user_parts.push(ContentPart::from_png(png));
    }

    let messages = vec![
        ChatMessage::System(sys.to_string()),
        ChatMessage::User { parts: user_parts },
    ];
    let mut cur_effort = effort;
    let mut cur_max_tokens = client.config.max_tokens.min(verifier_max_tokens_for_effort(effort));
    let mut last_err = String::new();
    let mut attempt = 0usize;
    let mut max_attempts = 2usize;
    while attempt < max_attempts {
        attempt += 1;
        state.calls += 1;
        let opts = StreamTurnOpts {
            overrides: RequestOverrides {
                thinking_override: Some(cur_effort),
                temperature_override: Some(0.2),
                max_tokens_override: Some(cur_max_tokens),
                disable_tools: true,
            },
            alex_turn_kind: Some("verifier"),
            replay_after_deltas: false,
            max_transient_attempts: 1,
            ..StreamTurnOpts::default()
        };
        match client.stream_turn_with_opts(&messages, &[], opts, |_| {}).await {
            Ok(turn) => {
                state.prefill_tokens = state.prefill_tokens.saturating_add(turn.usage.prompt_tokens);
                let is_length_truncated = turn.finish_reason.as_deref() == Some("length");
                let is_empty = turn.content.trim().is_empty();
                // Check length truncation BEFORE accepting any parsed JSON so a cut-off response
                // that happens to contain `{...}` cannot bypass the required step-down retry.
                if !is_length_truncated
                    && !is_empty
                    && let Some(decision) = parse_verifier_decision(&turn.content)
                {
                    match &decision {
                        VerifierDecision::Approve { .. } => state.status = "approved".to_string(),
                        VerifierDecision::Reject { .. } => {
                            state.rejects += 1;
                            state.status = "rejected".to_string();
                        }
                        VerifierDecision::Unverified { .. } => state.status = "unverified".to_string(),
                    }
                    return decision;
                }
                if is_length_truncated || is_empty {
                    let finish_reason = turn.finish_reason.as_deref().unwrap_or("none").to_string();
                    state.last_truncated_attempts.push(VerifierTruncatedAttempt {
                        attempt,
                        finish_reason: finish_reason.clone(),
                        effort: cur_effort.as_str().to_string(),
                        max_tokens: cur_max_tokens,
                        completion_tokens: turn.usage.completion_tokens,
                        reasoning_tokens: turn.usage.reasoning_tokens,
                    });
                    last_err = format!(
                        "empty/truncated verifier response (finish_reason={finish_reason}, effort={}, max_tokens={}, completion_tokens={}, reasoning_tokens={})",
                        cur_effort.as_str(),
                        cur_max_tokens,
                        turn.usage.completion_tokens,
                        turn.usage.reasoning_tokens,
                    );
                    let next_effort = step_down_verifier_effort(cur_effort);
                    if next_effort != cur_effort {
                        if attempt == 2 {
                            max_attempts = 3;
                        }
                        cur_effort = next_effort;
                    }
                    cur_max_tokens = client
                        .config
                        .max_tokens
                        .min(cur_max_tokens.saturating_mul(2).clamp(4_096, 32_768));
                } else {
                    last_err = format!(
                        "malformed verifier JSON: {}",
                        turn.content.chars().take(160).collect::<String>()
                    );
                }
            }
            Err(e) => {
                last_err = format!("verifier request failed: {e:#}");
            }
        }
    }

    state.status = "unverified".to_string();
    VerifierDecision::Unverified { reason: last_err }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_agentd::alex_llm::AlexLlmConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_png() -> StoredPng {
        let mut raw = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        raw.extend_from_slice(&13u32.to_be_bytes());
        raw.extend_from_slice(b"IHDR");
        raw.extend_from_slice(&1280u32.to_be_bytes());
        raw.extend_from_slice(&720u32.to_be_bytes());
        raw.extend_from_slice(&[8, 2, 0, 0, 0]);
        raw.extend_from_slice(&0u32.to_be_bytes());
        StoredPng::from_bytes(raw).unwrap()
    }

    #[test]
    fn parses_strict_and_fenced_verifier_json() {
        assert_eq!(
            parse_verifier_decision(r#"{"decision":"approve","reason":"sharp droplets and clean exposure"}"#),
            Some(VerifierDecision::Approve { reason: "sharp droplets and clean exposure".into() })
        );
        assert_eq!(
            parse_verifier_decision("```json\n{\"decision\":\"reject\",\"reason\":\"double tonemapped dark glass\"}\n```"),
            Some(VerifierDecision::Reject { reason: "double tonemapped dark glass".into() })
        );
        assert_eq!(parse_verifier_decision("looks good to me"), None);
    }

    #[test]
    fn record_png_skips_zoom_crops_and_retains_three_full_frames() {
        let mut state = VerifierState::new(VerifierConfig::for_visual_qc(true, false));
        assert_eq!(state.config.max_rejects, 1);
        assert_eq!(MAX_VERIFIER_PNGS, 3);

        state.record_png("shot_t0.png".into(), sample_png());
        state.record_png("shot_t1.png".into(), sample_png());
        state.record_png("shot_t1.png#zoom(100,100,400,400,2x)".into(), sample_png());
        state.record_png("shot_t2.png".into(), sample_png());
        state.record_png("shot_t2.png#zoom(200,200,500,500,3x)".into(), sample_png());

        let labels: Vec<&str> = state.latest_fresh_pngs.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(labels, vec!["shot_t0.png", "shot_t1.png", "shot_t2.png"]);

        // Fourth full-frame shot evicts oldest full frame, keeping the 3 latest checkpoints.
        state.record_png("shot_t3.png".into(), sample_png());
        let labels2: Vec<&str> = state.latest_fresh_pngs.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(labels2, vec!["shot_t1.png", "shot_t2.png", "shot_t3.png"]);
    }

    #[tokio::test]
    async fn verifier_retries_malformed_once_then_fails_open_unverified() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let long_task = format!("{}MIRRORED_OPEN_SIGN_PHYSICS_SPEC", "x".repeat(3_200));
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 32768];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("\"enable_thinking\":true"), "verifier must run thinking=low");
                assert!(req.contains("\"reasoning_effort\":\"low\""), "verifier must set reasoning_effort=low");
                assert!(req.contains("\"temperature\":0.2"), "verifier must run temp=0.2");
                assert!(req.contains("\"max_tokens\":2048"), "verifier must set max_tokens=2048");
                assert!(
                    req.contains("MIRRORED_OPEN_SIGN_PHYSICS_SPEC"),
                    "verifier must preserve task specs beyond 1500 chars (up to 6000)"
                );
                let body = "data: {\"choices\":[{\"delta\":{\"content\":\"not json\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        cfg.api_key = Some("test".into());
        let client = AlexLlmClient::new(cfg).unwrap();
        let mut state = VerifierState::new(VerifierConfig::for_visual_qc(true, false));
        state.record_png("shot.png".into(), sample_png());

        let verdict = run_visual_verifier(&client, &mut state, &long_task, "Done").await;
        server.await.unwrap();
        assert!(matches!(verdict, VerifierDecision::Unverified { .. }));
        assert_eq!(state.calls, 2);
        assert_eq!(state.status, "unverified");
    }

    #[tokio::test]
    async fn verifier_high_effort_scales_max_tokens_and_steps_down_on_length_truncation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Attempt 1: high effort must get 16,384 output budget; simulate reasoning-only length cut.
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 32768];
            let n1 = s1.read(&mut buf).await.unwrap();
            let req1 = String::from_utf8_lossy(&buf[..n1]);
            assert!(req1.contains("\"reasoning_effort\":\"high\""), "attempt 1 must run high: {req1}");
            assert!(req1.contains("\"max_tokens\":16384"), "high effort verifier must scale max_tokens=16384: {req1}");
            let body1 = "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"deep visual analysis...\"},\"finish_reason\":\"length\"}]}\n\n\
                         data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1200,\"completion_tokens\":16384,\"completion_tokens_details\":{\"reasoning_tokens\":16384}}}\n\n\
                         data: [DONE]\n\n";
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body1}",
                body1.len()
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();

            // Attempt 2: MUST step down to low effort and expand max_tokens to 32,768 -> clean reject!
            let (mut s2, _) = listener.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(req2.contains("\"reasoning_effort\":\"low\""), "attempt 2 must step down to low: {req2}");
            assert!(req2.contains("\"max_tokens\":32768"), "attempt 2 must expand max_tokens=32768: {req2}");
            let body2 = "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"reject\\\",\\\"reason\\\":\\\"hull clips dock\\\"}\"},\"finish_reason\":\"stop\"}]}\n\n\
                         data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1200,\"completion_tokens\":24}}\n\n\
                         data: [DONE]\n\n";
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
                body2.len()
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        cfg.api_key = Some("test".into());
        cfg.max_tokens = 49_152;
        let client = AlexLlmClient::new(cfg).unwrap();
        let mut state = VerifierState::new(VerifierConfig::for_visual_qc(true, false));
        state.record_png("shot.png".into(), sample_png());

        let verdict = run_visual_verifier_with_effort(&client, &mut state, "Regatta scene", "Done", ThinkingLevel::High).await;
        server.await.unwrap();
        assert_eq!(
            verdict,
            VerifierDecision::Reject { reason: "hull clips dock".into() }
        );
        assert_eq!(state.calls, 2);
        assert_eq!(state.rejects, 1);
        assert_eq!(state.status, "rejected");
        // Structured truncation diagnostics MUST survive successful retry!
        assert_eq!(state.last_truncated_attempts.len(), 1);
        assert_eq!(state.last_truncated_attempts[0].attempt, 1);
        assert_eq!(state.last_truncated_attempts[0].finish_reason, "length");
        assert_eq!(state.last_truncated_attempts[0].effort, "high");
        assert_eq!(state.last_truncated_attempts[0].max_tokens, 16_384);
        assert_eq!(state.last_truncated_attempts[0].reasoning_tokens, 16_384);
    }

    #[tokio::test]
    async fn verifier_rejects_parseable_json_when_finish_reason_is_length_and_retries() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 32768];
            // Attempt 1: parseable JSON payload BUT finish_reason == "length" -> MUST NOT accept!
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = s1.read(&mut buf).await.unwrap();
            let body1 = "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"approve\\\",\\\"reason\\\":\\\"partial\\\"}\"},\"finish_reason\":\"length\"}]}\n\n\
                         data: {\"choices\":[],\"usage\":{\"prompt_tokens\":800,\"completion_tokens\":16384,\"completion_tokens_details\":{\"reasoning_tokens\":16370}}}\n\n\
                         data: [DONE]\n\n";
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body1}",
                body1.len()
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();

            // Attempt 2: clean stop verdict at stepped-down effort wins.
            let (mut s2, _) = listener.accept().await.unwrap();
            let n2 = s2.read(&mut buf).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(req2.contains("\"reasoning_effort\":\"low\""), "must step down on length-truncated JSON: {req2}");
            let body2 = "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"reject\\\",\\\"reason\\\":\\\"missing reflection\\\"}\"},\"finish_reason\":\"stop\"}]}\n\n\
                         data: {\"choices\":[],\"usage\":{\"prompt_tokens\":800,\"completion_tokens\":18}}\n\n\
                         data: [DONE]\n\n";
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
                body2.len()
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::High);
        cfg.api_key = Some("test".into());
        cfg.max_tokens = 49_152;
        let client = AlexLlmClient::new(cfg).unwrap();
        let mut state = VerifierState::new(VerifierConfig::for_visual_qc(true, false));
        state.record_png("shot.png".into(), sample_png());

        let verdict = run_visual_verifier_with_effort(&client, &mut state, "Scene", "Done", ThinkingLevel::High).await;
        server.await.unwrap();
        assert_eq!(verdict, VerifierDecision::Reject { reason: "missing reflection".into() });
        assert_eq!(state.calls, 2);
        assert_eq!(state.last_truncated_attempts.len(), 1);
        assert_eq!(state.last_truncated_attempts[0].finish_reason, "length");

        // Recording the round drains `last_truncated_attempts` into history so a subsequent
        // zero-call round (e.g. skipped_low_headroom) NEVER inherits prior truncation diagnostics!
        state.record_round(10, "reject", 800, "missing reflection");
        assert_eq!(state.history[0].truncated_attempts.len(), 1);
        assert!(state.last_truncated_attempts.is_empty());
        state.record_round(11, "skipped_low_headroom", 0, "auto-approved");
        assert!(state.history[1].truncated_attempts.is_empty());
    }

    #[tokio::test]
    async fn verifier_xhigh_scales_to_32k_and_allows_third_stepdown_attempt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 32768];
            for expected_effort in ["xhigh", "high", "low"] {
                let (mut s, _) = listener.accept().await.unwrap();
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.contains(&format!("\"reasoning_effort\":\"{expected_effort}\"")),
                    "expected reasoning_effort={expected_effort}, got: {req}"
                );
                assert!(req.contains("\"max_tokens\":32768"), "expected max_tokens=32768: {req}");
                let body = if expected_effort == "low" {
                    "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"decision\\\":\\\"approve\\\",\\\"reason\\\":\\\"clean dusk reflections\\\"}\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
                } else {
                    "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"still thinking...\"},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut cfg = AlexLlmConfig::new(format!("http://{addr}/v1"), "alex-swarm", ThinkingLevel::XHigh);
        cfg.api_key = Some("test".into());
        cfg.max_tokens = 65_536;
        let client = AlexLlmClient::new(cfg).unwrap();
        let mut state = VerifierState::new(VerifierConfig::for_visual_qc(true, false));
        state.record_png("shot.png".into(), sample_png());

        let verdict = run_visual_verifier_with_effort(&client, &mut state, "Regatta scene", "Done", ThinkingLevel::XHigh).await;
        server.await.unwrap();
        assert_eq!(
            verdict,
            VerifierDecision::Approve { reason: "clean dusk reflections".into() }
        );
        assert_eq!(state.calls, 3);
        assert_eq!(state.status, "approved");
    }
}
