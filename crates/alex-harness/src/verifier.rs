//! Fresh-context Visual Verifier (Item 9 — Wave 2 score-jump engine).
//!
//! Runs as a clean, bounded side query (`ThinkingLevel::Off`, `temperature=0.0`, `max_tokens=1024`,
//! `disable_tools=true`) right after the deterministic completion gate passes on `--visual-qc` runs.
//! Directly catches the exact defects that cost 10-20 points in Wave 7 (dark/blank frames, double
//! tone-mapping before `OutputPass`, broken glass/liquid physical transmission, crude box-primitive
//! backgrounds, geometry clipping, or active diagnostic bypasses).

use alex_agentd::alex_llm::{
    AlexLlmClient, ChatMessage, ContentPart, RequestOverrides, StreamTurnOpts, ThinkingLevel,
};
use alex_agentd::media::StoredPng;
use serde::Deserialize;

use crate::prompt::REATTACH_BOUNDARY;

pub const DEFAULT_VERIFIER_MAX_REJECTS: u32 = 3;
pub const MAX_VERIFIER_PNGS: usize = 2;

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

#[derive(Debug, Clone)]
pub struct VerifierState {
    pub config: VerifierConfig,
    pub calls: u64,
    pub rejects: u64,
    pub prefill_tokens: u64,
    pub status: String,
    pub latest_fresh_pngs: Vec<(String, StoredPng)>,
}

impl VerifierState {
    pub fn new(config: VerifierConfig) -> Self {
        Self {
            config,
            calls: 0,
            rejects: 0,
            prefill_tokens: 0,
            status: "not_run".to_string(),
            latest_fresh_pngs: Vec::new(),
        }
    }

    pub fn record_png(&mut self, label: String, png: StoredPng) {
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

/// Run the fresh-context Visual Verifier side query (`ThinkingLevel::Off`, `temp=0.0`, no tools)
/// with 1 retry on malformed JSON or transport error before falling open as `Unverified`.
pub async fn run_visual_verifier(
    client: &AlexLlmClient,
    state: &mut VerifierState,
    task_summary: &str,
    agent_final_answer: &str,
) -> VerifierDecision {
    if !state.config.enabled || state.latest_fresh_pngs.is_empty() {
        return VerifierDecision::Approve {
            reason: "verifier skipped (disabled or no fresh PNGs)".to_string(),
        };
    }

    let sys = "You are an independent, strict Visual QC Verifier reviewing fresh rendered PNG checkpoints from a 3D/graphics coding agent.\n\
        Inspect the ACTUAL pixels carefully for defects that degrade realism:\n\
        1. Blank, black, blown-out, or overly dark/muddy frames (including double tone-mapping artifacts from `#include <tonemapping_fragment>` / `<colorspace_fragment>` inside custom shaders feeding an `EffectComposer` with `OutputPass`).\n\
        2. Broken glass/liquid physical transmission, opaque fogged windows, missing reflections/refraction, or dead flat lighting.\n\
        3. Crude untextured box primitives in foreground/background, broken geometry, z-fighting, or leftover diagnostic bypasses/debug overlays.\n\
        Respond with ONLY a single JSON object and nothing else:\n\
        {\"decision\": \"approve\" | \"reject\", \"reason\": \"<concise, concrete pixel-level rationale>\"}";

    let task_snip: String = task_summary.chars().take(1_500).collect();
    let answer_snip: String = agent_final_answer.chars().take(1_200).collect();

    let mut user_parts = vec![
        ContentPart::Text(format!(
            "<verifier_evidence>\n<task>\n{task_snip}\n</task>\n<agent_claim>\n{answer_snip}\n</agent_claim>\n</verifier_evidence>\n\
             Inspect the fresh rendered PNG checkpoint(s) below and return your strict JSON verdict."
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
    let opts = StreamTurnOpts {
        overrides: RequestOverrides {
            thinking_override: Some(ThinkingLevel::Off),
            temperature_override: Some(0.0),
            max_tokens_override: Some(1_024),
            disable_tools: true,
        },
        replay_after_deltas: false,
        max_transient_attempts: 1,
        ..StreamTurnOpts::default()
    };

    let mut last_err = String::new();
    for _attempt in 0..2 {
        state.calls += 1;
        match client.stream_turn_with_opts(&messages, &[], opts.clone(), |_| {}).await {
            Ok(turn) => {
                state.prefill_tokens = state.prefill_tokens.saturating_add(turn.usage.prompt_tokens);
                if let Some(decision) = parse_verifier_decision(&turn.content) {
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
                last_err = format!("malformed verifier JSON: {}", turn.content.chars().take(160).collect::<String>());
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

    #[tokio::test]
    async fn verifier_retries_malformed_once_then_fails_open_unverified() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("\"enable_thinking\":false"), "verifier must run thinking=off");
                assert!(req.contains("\"temperature\":0.0"), "verifier must run temp=0.0");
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

        let verdict = run_visual_verifier(&client, &mut state, "Rain window", "Done").await;
        server.await.unwrap();
        assert!(matches!(verdict, VerifierDecision::Unverified { .. }));
        assert_eq!(state.calls, 2);
        assert_eq!(state.status, "unverified");
    }
}
