//! Known-answer analytical verification (§3.4):
//! stops a simulator that grades itself by checking exact closed-form probabilities.
//!
//! With `ingress -> submit = 0` and `TTFT ~ Uniform(50, 300)` over `100,000` goals:
//! - At `D = 150 ms`: `P(TTFT > 150) = 150 / 250 = 60.0%` -> must fall in `59.5%..=60.5%`.
//! - At `D >= 300 ms`: `P(TTFT > D) = 0.0%` -> must be exact `0.0%`.
//! - At `D = 50 ms`: `P(TTFT > 50) = 100.0%` (since `U[50, 300)` has measure 0 at 50).
//! - At `D = 175 ms`: `P(TTFT > 175) = 50.0%` -> must fall in `49.5%..=50.5%`.

use alex_rth_sim::sim::actors::SimEngine;
use alex_rth_sim::sim::scenario::Scenario;

#[test]
fn known_answer_uniform_50_300_at_d150_is_60_percent_within_half_pp() {
    let sc = Scenario::known_answer(100_000, 150.0);
    let out = SimEngine::run(&sc, 42);
    assert!(out.all_passed(), "invariants failed: {:?}", out.invariants);
    assert_eq!(out.goals_total, 100_000);
    let pct = out.reflex_rate * 100.0;
    assert!(
        (59.5..=60.5).contains(&pct),
        "expected reflex_rate in 59.5%..=60.5% at D=150, got {pct:.4}% ({}/{})",
        out.reflex_count,
        out.goals_total
    );
}

#[test]
fn known_answer_uniform_50_300_at_d300_and_above_is_zero_percent() {
    for d in [300.0, 350.0] {
        let sc = Scenario::known_answer(100_000, d);
        let out = SimEngine::run(&sc, 42);
        assert!(
            out.all_passed(),
            "invariants failed at D={d}: {:?}",
            out.invariants
        );
        assert_eq!(
            out.reflex_count, 0,
            "expected 0 reflexes at D={d}, got {}",
            out.reflex_count
        );
        assert_eq!(out.reflex_rate, 0.0);
    }
}

#[test]
fn known_answer_uniform_50_300_midpoint_d175_and_floor_d50() {
    let sc_mid = Scenario::known_answer(100_000, 175.0);
    let out_mid = SimEngine::run(&sc_mid, 77);
    assert!(out_mid.all_passed());
    let pct_mid = out_mid.reflex_rate * 100.0;
    assert!(
        (49.5..=50.5).contains(&pct_mid),
        "expected ~50.0% at D=175, got {pct_mid:.4}%"
    );

    let sc_lo = Scenario::known_answer(10_000, 50.0);
    let out_lo = SimEngine::run(&sc_lo, 77);
    assert!(out_lo.all_passed());
    assert!(
        out_lo.reflex_rate >= 0.9999,
        "expected ~100% reflexes at D=50, got {:.4}%",
        out_lo.reflex_rate * 100.0
    );
}
