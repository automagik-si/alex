//! Integration tests verifying virtual-clock invariants **I2, I4, I6, I7**,
//! all 7 backpressure edge scenarios (§3.5), L0 CPU budget & overrun skip-and-halve (§3.3),
//! all 4 latency models + trace CDF loader, L1 wake modes, and determinism.

use alex_rth_sim::rth_core::event::{
    CpuFeature, EmergencyRuleFeature, FrameDiffFeature, SyntheticLoadFeature, VadFeature,
    check_l0_cpu_budget,
};
use alex_rth_sim::rth_core::gate::{GateConfig, GateController, GateTransition, MAX_FLIPS_PER_MIN};
use alex_rth_sim::sim::actors::SimEngine;
use alex_rth_sim::sim::latency::{LatencyModel, LatencySource};
use alex_rth_sim::sim::receipt::format_sweep_csv;
use alex_rth_sim::sim::rng::Xoshiro256StarStar;
use alex_rth_sim::sim::scenario::{L1WakeMode, Scenario};
use proptest::prelude::*;

#[test]
fn invariants_i2_i4_i6_hold_across_seeds_and_all_4_models() {
    let models = LatencyModel::all_parametric();
    for (idx, model) in models.into_iter().enumerate() {
        assert_eq!(model.source(), LatencySource::Assumed);
        for wake in [L1WakeMode::Event, L1WakeMode::Tick] {
            let sc = Scenario::nominal(2_500, 150.0, model.clone(), wake);
            let out = SimEngine::run(&sc, 100 + idx as u64);
            assert!(
                out.all_passed(),
                "failed invariants for {} ({}): {:?}",
                model.label(),
                wake.as_str(),
                out.invariants
            );
            assert_eq!(out.counters.goals_missing_first_response, 0);
            assert_eq!(out.counters.goals_duplicate_first_response, 0);
            assert_eq!(out.counters.deadline_violations, 0);
            assert!(out.counters.mailbox_high_water <= out.counters.mailbox_capacity);
            assert!(out.counters.escalations_high_water <= out.counters.escalation_cap);
            assert!(out.counters.l2_high_water <= out.counters.l2_slots);
            // Token-1 abort counts & tokens saved must be active on Silence/Escalate decisions.
            assert!(out.aborts > 0);
            assert!(out.tokens_saved > 0);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn prop_i2_i4_i6_hold_for_arbitrary_seeds(seed in 1u64..=100_000) {
        let sc = Scenario::nominal(
            1_000,
            150.0,
            LatencyModel::decision_token_default(),
            if (seed & 1) == 0 { L1WakeMode::Event } else { L1WakeMode::Tick },
        );
        let out = SimEngine::run(&sc, seed);
        prop_assert!(out.all_passed(), "invariants failed for seed {}: {:?}", seed, out.invariants);
    }
}

#[test]
fn backpressure_1_video_triple_buffer_skips_without_blocking() {
    let out = SimEngine::run(&Scenario::bp_video(), 42);
    assert!(out.all_passed(), "{:?}", out.invariants);
    assert!(out.counters.frames_published >= 1_200);
    assert!(out.counters.frames_consumed > 0);
    assert!(
        out.counters.frames_skipped > 400,
        "120 Hz vs 60 Hz should skip ~half the frames, got {}",
        out.counters.frames_skipped
    );
}

#[test]
fn backpressure_2_audio_ring_emits_gap_once_per_gap() {
    let out = SimEngine::run(&Scenario::bp_audio(), 42);
    assert!(out.all_passed(), "{:?}", out.invariants);
    assert_eq!(out.counters.audio_gaps_emitted, 1);
    assert_eq!(out.counters.audio_chunks_dropped, 30);
    assert!(out.counters.audio_chunks_accepted > 0);
}

#[test]
fn backpressure_3_l0_to_l1_mailbox_coalesces_within_capacity() {
    let out = SimEngine::run(&Scenario::bp_l0_to_l1(), 42);
    assert!(out.all_passed(), "{:?}", out.invariants);
    assert!(out.counters.mailbox_coalesced > 0);
    assert!(out.counters.mailbox_high_water <= out.counters.mailbox_capacity);
    assert!(out.counters.mailbox_consumed > 0);
}

#[test]
fn backpressure_4_escalation_caps_at_16_and_denies_rest_with_l0_reflex() {
    let out = SimEngine::run(&Scenario::bp_escalation(), 42);
    assert!(out.all_passed(), "{:?}", out.invariants);
    assert_eq!(out.counters.escalations_accepted, 16);
    assert_eq!(out.counters.escalations_denied, 34);
    assert_eq!(out.counters.l0_reflexes, 34);
    assert_eq!(out.counters.escalations_high_water, 16);
}

#[test]
fn backpressure_5_l1_to_l2_busy_hold_at_8_slots() {
    let out = SimEngine::run(&Scenario::bp_l1_to_l2(), 42);
    assert!(out.all_passed(), "{:?}", out.invariants);
    assert_eq!(out.counters.l2_acquired, 8);
    assert_eq!(out.counters.l2_busy, 12);
    assert_eq!(out.counters.l1_hold_responses, 12);
    assert_eq!(out.counters.l2_high_water, 8);
}

#[test]
fn backpressure_6_l2_to_l3_token_bucket_caps_rate() {
    let out = SimEngine::run(&Scenario::bp_l2_to_l3(), 42);
    assert!(out.all_passed(), "{:?}", out.invariants);
    assert!(out.counters.l3_throttled > 100);
    // Burst 4 + 2/s over 10s <= 24.
    assert!(out.counters.l3_allowed <= 24);
    assert!(out.counters.l3_allowed >= 20);
}

#[test]
fn backpressure_7_steering_drops_stale_epoch_and_expired_ttl() {
    let out = SimEngine::run(&Scenario::bp_steering(), 42);
    assert!(out.all_passed(), "{:?}", out.invariants);
    assert_eq!(out.counters.steering_stale_dropped, 40);
    assert_eq!(out.counters.steering_ttl_dropped, 40);
    assert_eq!(out.counters.steering_accepted, 40);
}

#[test]
fn invariant_i7_flapping_sensor_never_exceeds_6_flips_per_min() {
    for seed in 1..=8 {
        let out = SimEngine::run(&Scenario::flapping_gate(), seed);
        assert!(
            out.all_passed(),
            "seed {seed} failed I7: {:?}",
            out.invariants
        );
        assert!(out.counters.gate_max_flips_per_min <= MAX_FLIPS_PER_MIN);
        assert!(out.counters.gate_flips_suppressed > 0);
    }

    // Even with debounce = 0 and min_dwell = 0, hard 6/min cap must still enforce I7!
    let mut gate = GateController::new(
        false,
        GateConfig {
            debounce_ns: 0,
            min_dwell_ns: 0,
            max_flips_per_min: 6,
            ..GateConfig::default()
        },
    );
    let mut flips = Vec::new();
    for ms in 0..=180_000u64 {
        let desired = (ms % 2) == 0;
        if let GateTransition::Flipped { at_ns, .. } = gate.update_bool(desired, ms * 1_000_000) {
            flips.push(at_ns);
        }
    }
    let mut left = 0usize;
    for right in 0..flips.len() {
        while flips[right].saturating_sub(flips[left]) > 60_000_000_000 {
            left += 1;
        }
        let window_count = right - left + 1;
        assert!(
            window_count <= 6,
            "sliding 60s window exceeded 6 flips: {window_count}"
        );
    }
}

#[test]
fn l0_cpu_budget_assertion_and_overrun_skip_and_halve() {
    // Standard CPU-only feature set passes both 30 Hz and 60 Hz budgets with huge headroom.
    let standard_costs = [
        VadFeature::COST_NS_P99,
        FrameDiffFeature::COST_NS_P99,
        EmergencyRuleFeature::COST_NS_P99,
    ];
    assert!(check_l0_cpu_budget(&standard_costs, 30).is_ok());
    assert!(check_l0_cpu_budget(&standard_costs, 60).is_ok());

    // Over-budget synthetic feature (20 ms) fits 30 Hz (33.3 ms) but fails 60 Hz (16.67 ms)!
    let heavy_costs = [SyntheticLoadFeature::<20_000_000>::COST_NS_P99];
    assert!(check_l0_cpu_budget(&heavy_costs, 30).is_ok());
    assert!(check_l0_cpu_budget(&heavy_costs, 60).is_err());

    // Overrun scenario exercises skip-and-halve policy.
    let out = SimEngine::run(&Scenario::l0_overrun(), 42);
    assert!(out.all_passed(), "{:?}", out.invariants);
    assert!(out.counters.l0_overruns > 0);
    assert!(out.counters.l0_ticks_skipped > 0);
    assert!(out.counters.l0_rate_halvings > 0);
    assert!(out.counters.l0_effective_hz_min < 60);
}

#[test]
fn l1_wake_event_mode_beats_tick_mode_at_d150() {
    // With decision_token (p50=35ms, p95=70ms), tick mode at 5 Hz (200 ms period) adds huge
    // ingress->submit phase delay that blows D=150ms, whereas event wake keeps reflex rate low.
    let mut sc_event = Scenario::nominal(
        10_000,
        150.0,
        LatencyModel::decision_token_default(),
        L1WakeMode::Event,
    );
    sc_event.l1_hz = 5;
    let mut sc_tick = sc_event.clone();
    sc_tick.l1_wake = L1WakeMode::Tick;

    let out_event = SimEngine::run(&sc_event, 42);
    let out_tick = SimEngine::run(&sc_tick, 42);

    assert!(out_event.all_passed());
    assert!(out_tick.all_passed());
    assert!(
        out_tick.reflex_rate > out_event.reflex_rate + 0.15,
        "expected tick wake reflex_rate ({:.3}) >> event wake reflex_rate ({:.3})",
        out_tick.reflex_rate,
        out_event.reflex_rate
    );
}

#[test]
fn trace_cdf_loader_tags_measured_and_preserves_support() {
    let json = r#"{"ttft_ms": [31.5, 69.9, 114.6]}"#;
    let model = LatencyModel::from_trace_json("lab_35b.json", json).expect("valid trace JSON");
    assert_eq!(model.source(), LatencySource::Measured);
    assert_eq!(model.label(), "trace:lab_35b.json");

    let mut rng = Xoshiro256StarStar::seed_from_u64(7);
    for _ in 0..1_000 {
        let s = model.sample_ms(&mut rng);
        assert!(
            (31.5..=114.6).contains(&s),
            "sample out of trace support: {s}"
        );
    }

    let sc = Scenario::nominal(2_000, 150.0, model, L1WakeMode::Event);
    let out = SimEngine::run(&sc, 7);
    assert!(out.all_passed());
    let csv = format_sweep_csv(&[out.to_sweep_row()]);
    assert!(csv.starts_with(
        "D,model,l1_wake,reflex_rate,first_response_p99,corrections,aborts,tokens_saved,latency_source\n"
    ));
    assert!(csv.contains(",measured\n"));
}

#[test]
fn shared_gpu_contention_raises_reflex_rate_above_isolated_decision_token() {
    let sc_iso = Scenario::nominal(
        10_000,
        150.0,
        LatencyModel::decision_token_default(),
        L1WakeMode::Event,
    );
    let sc_shared = Scenario::nominal(
        10_000,
        150.0,
        LatencyModel::shared_gpu_default(),
        L1WakeMode::Event,
    );
    let out_iso = SimEngine::run(&sc_iso, 99);
    let out_shared = SimEngine::run(&sc_shared, 99);
    assert!(out_iso.all_passed());
    assert!(out_shared.all_passed());
    assert!(
        out_shared.reflex_rate > out_iso.reflex_rate + 0.15,
        "shared GPU contention ({:.3}) should significantly increase reflex rate over isolated ({:.3})",
        out_shared.reflex_rate,
        out_iso.reflex_rate
    );
}

#[test]
fn virtual_clock_simulation_is_bit_deterministic_for_same_seed() {
    let sc = Scenario::nominal(
        2_000,
        150.0,
        LatencyModel::lognormal_default(),
        L1WakeMode::Event,
    );
    let a = SimEngine::run(&sc, 12345);
    let b = SimEngine::run(&sc, 12345);
    assert_eq!(a.reflex_count, b.reflex_count);
    assert_eq!(a.corrections, b.corrections);
    assert_eq!(a.aborts, b.aborts);
    assert_eq!(a.tokens_saved, b.tokens_saved);
    assert_eq!(a.counters, b.counters);
    assert_eq!(
        a.first_response_latency.p99_ms.to_bits(),
        b.first_response_latency.p99_ms.to_bits()
    );
}

#[test]
fn inline_trace_validation_rejects_empty_and_negative_samples_and_sorts_valid() {
    let mut bad_empty = Scenario {
        latency: LatencyModel::TraceCdf {
            name: "empty".to_string(),
            sorted_ttft_ms: vec![],
        },
        ..Default::default()
    };
    assert!(bad_empty.validate_and_normalize().is_err());

    let mut bad_neg = Scenario {
        latency: LatencyModel::TraceCdf {
            name: "neg".to_string(),
            sorted_ttft_ms: vec![10.0, -25.0],
        },
        ..Default::default()
    };
    assert!(bad_neg.validate_and_normalize().is_err());

    let mut unsorted = Scenario {
        latency: LatencyModel::TraceCdf {
            name: "valid".to_string(),
            sorted_ttft_ms: vec![90.0, 20.0, 45.0],
        },
        ..Default::default()
    };
    unsorted
        .validate_and_normalize()
        .expect("valid inline trace should normalize cleanly");
    if let LatencyModel::TraceCdf { sorted_ttft_ms, .. } = unsorted.latency {
        assert_eq!(sorted_ttft_ms, vec![20.0, 45.0, 90.0]);
    } else {
        panic!("expected TraceCdf");
    }
}

#[test]
fn scenario_validation_rejects_conflicting_tick_zero_delay_and_extreme_l0_hz() {
    let mut conflict = Scenario::nominal(
        100,
        150.0,
        LatencyModel::uniform_default(),
        L1WakeMode::Tick,
    );
    conflict.zero_ingress_submit_delay = true;
    assert!(conflict.validate_and_normalize().is_err());

    let mut extreme_hz = Scenario::l0_overrun();
    extreme_hz.l0_hz = 1_000_000_001;
    assert!(extreme_hz.validate_and_normalize().is_err());

    // l0_hz == 0 falls back cleanly to 60 Hz without overflow in run_l0_overrun.
    let mut zero_hz = Scenario::l0_overrun();
    zero_hz.l0_hz = 0;
    zero_hz.validate_and_normalize().unwrap();
    let out = SimEngine::run(&zero_hz, 7);
    assert!(out.all_passed());
}
