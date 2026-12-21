//! End-to-end tests for Tier 0–3 Audio Turn-Taking Gate (`alex.voice.audio_gate.v1`),
//! fail-closed permissive license enforcement, and Blind A/B Voice Profile Swapper
//! (`alex.voice.blind_ab.v1`).

use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alex_voice::gate::{FlatlineConfig, GateAction, LicenseClass};
use alex_voice::vad::tone;
use alex_voice_plugin::audio_gate::{
    BLIND_AB_SCHEMA_V1, BlindAbConfig, BlindAbSwapper, CascadedAudioGate, ModelLicensePolicy,
    VoiceGateProfile,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_sidecar(
    response_body: Value,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let body_bytes = serde_json::to_vec(&response_body).unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 64 * 1024];
            let _ = sock.read(&mut buf).await;
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(&body_bytes).await;
            let _ = sock.flush().await;
        }
    });
    (format!("http://{addr}/v1/audio/gate"), hits, handle)
}

#[tokio::test]
async fn tier0_flatline_skips_sidecar_and_backchannel_never_triggers_barge_in() {
    let (url, hits, handle) = spawn_mock_sidecar(json!({
        "schema": "alex.voice.audio_gate.v1",
        "decisions": [{
            "tier": 2,
            "action": "backchannel",
            "speech_prob": 0.72,
            "backchannel_prob": 0.91,
            "primary_speaker_prob": 0.88,
            "latency_us": 420,
            "model_id": "pipecat-ai/backchannel-detector",
            "license_class": "permissive"
        }]
    }))
    .await;

    let profile = VoiceGateProfile {
        profile_id: "ptbr-firered-backchannel".into(),
        gate_stack: "tier0+firered-vad+backchannel".into(),
        model_ids: vec![
            "istupakov/firered-vad-onnx".into(),
            "pipecat-ai/backchannel-detector".into(),
        ],
        sidecar_url: Some(url),
        sidecar_timeout_ms: 500,
        voice: Some("alex-ptbr".into()),
        flatline: FlatlineConfig::default(),
    };
    let mut gate = CascadedAudioGate::new(profile, ModelLicensePolicy::default()).unwrap();

    // 1. Flat-line digital silence MUST auto-mute at Tier 0 with ZERO allocations & ZERO sidecar HTTP hits!
    let silence = vec![1i16; 320 * 20];
    let d_silent = gate.evaluate_16k("s-1", &silence, true).await.unwrap();
    assert!(d_silent.is_empty(), "Tier 0 flatline returns empty Vec (zero alloc)");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "Tier 0 flatline must never wake sidecar");
    assert_eq!(gate.tier0_suppressed_chunks(), 1);

    // 2. Active speech hits sidecar; Backchannel MUST NOT flip speaking() or trigger barge-in!
    let speech = tone(250.0, -14.0, 100, 16_000);
    let d_bc = gate.evaluate_16k("s-1", &speech, true).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(d_bc[0].action, GateAction::Backchannel);
    assert!(!d_bc[0].action.triggers_barge_in());
    assert!(!gate.speaking());

    handle.abort();
}

#[tokio::test]
async fn sidecar_batch_validation_is_atomic_and_passive_suppresses_lower_tier_onset() {
    // 1. Atomic rejection: first decision is valid SpeechStart, second is forbidden ten-vad-onnx.
    //    Entire batch MUST fail closed WITHOUT leaving speaking() == true!
    let (bad_url, _hits, bad_handle) = spawn_mock_sidecar(json!({
        "schema": "alex.voice.audio_gate.v1",
        "decisions": [
            {
                "tier": 1,
                "action": "speech_start",
                "speech_prob": 0.9,
                "latency_us": 200,
                "model_id": "istupakov/firered-vad-onnx",
                "license_class": "permissive"
            },
            {
                "tier": 1,
                "action": "floor_take",
                "speech_prob": 0.95,
                "latency_us": 500,
                "model_id": "istupakov/ten-vad-onnx",
                "license_class": "permissive"
            }
        ]
    }))
    .await;

    let profile = VoiceGateProfile {
        profile_id: "marimba-ptbr".into(),
        gate_stack: "tier0+marimba".into(),
        model_ids: vec!["charcot-ai/marimba".into()],
        sidecar_url: Some(bad_url),
        sidecar_timeout_ms: 500,
        voice: Some("alex-ptbr".into()),
        flatline: FlatlineConfig::default(),
    };
    let mut gate = CascadedAudioGate::new(profile, ModelLicensePolicy::default()).unwrap();
    let speech = tone(260.0, -12.0, 100, 16_000);
    assert!(
        gate.evaluate_16k("s-2", &speech, false).await.is_err(),
        "sidecar returning ten-vad-onnx MUST fail closed under default permissive policy"
    );
    assert!(
        !gate.speaking(),
        "rejected sidecar batch MUST NOT mutate speaking state from earlier decisions"
    );
    bad_handle.abort();

    // 2. Cross-tier passive suppression: Tier 1 SpeechStart + Tier 2 Backchannel in same batch
    //    must suppress SpeechStart and keep speaking() == false!
    let (passive_url, _phits, passive_handle) = spawn_mock_sidecar(json!({
        "schema": "alex.voice.audio_gate.v1",
        "decisions": [
            {
                "tier": 1,
                "action": "speech_start",
                "speech_prob": 0.85,
                "latency_us": 150,
                "model_id": "istupakov/firered-vad-onnx",
                "license_class": "permissive"
            },
            {
                "tier": 2,
                "action": "backchannel",
                "speech_prob": 0.85,
                "backchannel_prob": 0.93,
                "latency_us": 350,
                "model_id": "pipecat-ai/backchannel-detector",
                "license_class": "permissive"
            }
        ]
    }))
    .await;
    let p_profile = VoiceGateProfile {
        profile_id: "firered-bc".into(),
        gate_stack: "tier0+firered+bc".into(),
        model_ids: vec![
            "istupakov/firered-vad-onnx".into(),
            "pipecat-ai/backchannel-detector".into(),
        ],
        sidecar_url: Some(passive_url),
        sidecar_timeout_ms: 500,
        voice: None,
        flatline: FlatlineConfig::default(),
    };
    let mut p_gate = CascadedAudioGate::new(p_profile, ModelLicensePolicy::default()).unwrap();
    let res = p_gate.evaluate_16k("s-3", &speech, true).await.unwrap();
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].action, GateAction::Backchannel);
    assert!(!p_gate.speaking());
    passive_handle.abort();
}

#[tokio::test]
async fn sidecar_outage_and_explicit_mute_close_open_utterance_cleanly() {
    // Sidecar responds SpeechStart on call #1, then returns HTTP 503 on calls #2+.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 64 * 1024];
            let _ = sock.read(&mut buf).await;
            let n = hits_bg.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                let body = serde_json::to_vec(&json!({
                    "schema": "alex.voice.audio_gate.v1",
                    "decisions": [{
                        "tier": 1,
                        "action": "speech_start",
                        "speech_prob": 0.95,
                        "latency_us": 200,
                        "model_id": "istupakov/firered-vad-onnx",
                        "license_class": "permissive"
                    }]
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            } else {
                let _ = sock
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
            let _ = sock.flush().await;
        }
    });

    let profile = VoiceGateProfile {
        profile_id: "firered-outage".into(),
        gate_stack: "tier0+firered".into(),
        model_ids: vec!["istupakov/firered-vad-onnx".into()],
        sidecar_url: Some(format!("http://{addr}/v1/audio/gate")),
        sidecar_timeout_ms: 500,
        voice: None,
        flatline: FlatlineConfig::default(),
    };
    let mut gate = CascadedAudioGate::new(profile, ModelLicensePolicy::default()).unwrap();
    let speech = tone(250.0, -12.0, 100, 16_000);
    let d1 = gate.evaluate_16k("s-out", &speech, false).await.unwrap();
    assert_eq!(d1[0].action, GateAction::SpeechStart);
    assert!(gate.speaking());

    // Sidecar now fails (503) during trailing silence -> fallback reconciles & emits SpeechEnd!
    let silence = vec![0i16; 320 * 20];
    let d2 = gate.evaluate_16k("s-out", &silence, false).await.unwrap();
    assert_eq!(d2.len(), 1);
    assert_eq!(d2[0].action, GateAction::SpeechEnd);
    assert!(!gate.speaking());
    assert!(gate.sidecar_fallback_count() >= 1);

    // Explicit mute during an open utterance MUST NOT call sidecar and MUST close cleanly.
    let (ok_url, ok_hits, ok_handle) = spawn_mock_sidecar(json!({
        "schema": "alex.voice.audio_gate.v1",
        "decisions": [{
            "tier": 1,
            "action": "speech_start",
            "speech_prob": 0.95,
            "latency_us": 200,
            "model_id": "istupakov/firered-vad-onnx",
            "license_class": "permissive"
        }]
    }))
    .await;
    let m_profile = VoiceGateProfile {
        profile_id: "firered-mute".into(),
        gate_stack: "tier0+firered".into(),
        model_ids: vec!["istupakov/firered-vad-onnx".into()],
        sidecar_url: Some(ok_url),
        sidecar_timeout_ms: 500,
        voice: None,
        flatline: FlatlineConfig::default(),
    };
    let mut m_gate = CascadedAudioGate::new(m_profile, ModelLicensePolicy::default()).unwrap();
    m_gate.evaluate_16k("s-m", &speech, false).await.unwrap();
    assert!(m_gate.speaking());
    assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

    let close = m_gate.set_explicit_muted(true).expect("explicit mute transition must immediately close open utterance");
    assert_eq!(close.action, GateAction::SpeechEnd);
    assert!(!m_gate.speaking());
    assert!(m_gate.evaluate_16k("s-m", &speech, false).await.unwrap().is_empty());
    assert_eq!(
        ok_hits.load(Ordering::SeqCst),
        1,
        "explicit mute MUST NEVER forward live microphone audio to sidecar"
    );

    handle.abort();
    ok_handle.abort();
}

#[test]
fn cli_gate_check_and_ab_report_e2e() {
    let bin = env!("CARGO_BIN_EXE_alex-voice");
    let dir = std::env::temp_dir().join(format!("alex-voice-cli-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Permissive models pass `gate-check`.
    let ok = Command::new(bin)
        .args([
            "gate-check",
            "--model",
            "istupakov/firered-vad-onnx",
            "--model",
            "charcot-ai/marimba",
            "--model",
            "abacusai/Smaug-Audio-Decisions-0.7B",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let parsed: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(parsed["ok"], json!(true));

    // 2. Non-permissive model fails closed without --allow-internal-bench-models.
    let denied = Command::new(bin)
        .args(["gate-check", "--model", "istupakov/ten-vad-onnx"])
        .output()
        .unwrap();
    assert!(!denied.status.success());

    // 3. Explicit --allow-internal-bench-models permits known internal bench model.
    let bench_ok = Command::new(bin)
        .args([
            "gate-check",
            "--model",
            "Qwen-Audio-3.1-Jev-Tiny",
            "--allow-internal-bench-models",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(bench_ok.status.success());
    let bench_json: Value = serde_json::from_slice(&bench_ok.stdout).unwrap();
    assert_eq!(
        bench_json["models"][0]["license_class"],
        json!(LicenseClass::InternalOnly.as_str())
    );

    // 4. Write Blind A/B receipts & verify `ab-report --log FILE --json`.
    let log_path = dir.join("blind_ab.jsonl");
    let swapper = BlindAbSwapper::new(
        BlindAbConfig {
            schema: BLIND_AB_SCHEMA_V1.into(),
            salt: "unit-fixture-nonce".into(),
            profiles: vec![
                VoiceGateProfile {
                    profile_id: "cpu-firered-turn1".into(),
                    gate_stack: "tier0+firered-vad+turn1".into(),
                    model_ids: vec![
                        "istupakov/firered-vad-onnx".into(),
                        "p99lab/turn-1-mini".into(),
                    ],
                    sidecar_url: None,
                    sidecar_timeout_ms: 250,
                    voice: Some("alex-ptbr".into()),
                    flatline: FlatlineConfig::default(),
                },
                VoiceGateProfile {
                    profile_id: "gpu-marimba-ptbr".into(),
                    gate_stack: "tier0+marimba".into(),
                    model_ids: vec!["charcot-ai/marimba".into()],
                    sidecar_url: None,
                    sidecar_timeout_ms: 250,
                    voice: Some("alex-ptbr".into()),
                    flatline: FlatlineConfig::default(),
                },
            ],
            policy: ModelLicensePolicy::default(),
        },
        Some(log_path.clone()),
    )
    .unwrap();
    let (op, prof) = swapper.assign("sess-e2e", "call-1");
    let rec = swapper.build_receipt(&op, &prof, Some(120), Some(80), 0, Some(op.arm_label.clone()));
    swapper.record_receipt(&rec).unwrap();

    let rep = Command::new(bin)
        .args(["ab-report", "--log", log_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(rep.status.success(), "{}", String::from_utf8_lossy(&rep.stderr));
    let rep_json: Value = serde_json::from_slice(&rep.stdout).unwrap();
    assert_eq!(rep_json["total_receipts"], json!(1));
    assert_eq!(rep_json["profiles"][0]["wins"], json!(1));

    let _ = fs::remove_dir_all(&dir);
}
