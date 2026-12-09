//! Real-thread zero-allocation smoke test (**I1** + **I8**) and positive guard canary.
//!
//! Runs fast (1 second, unloaded) so CI verifies I1 & I8 on both Linux and macOS without
//! stalling CI or violating the macOS no-stress-loop fleet rule.

use std::sync::Mutex;

use alex_rth_sim::rt::alloc_guard::{
    AllocGuardAllocator, AllocGuardScope, reset_violation_count, set_panic_on_alloc,
    verify_guard_installed, violation_count,
};
use alex_rth_sim::rt::threads::{RtSmokeConfig, run_rt_smoke};

#[global_allocator]
static ALLOC: AllocGuardAllocator = AllocGuardAllocator::new();

static GUARD_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn i1_alloc_guard_positive_canary_catches_heap_allocation() {
    let _lock = GUARD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert!(
        verify_guard_installed(),
        "AllocGuardAllocator must be installed as global allocator"
    );
    reset_violation_count();
    set_panic_on_alloc(true);

    // Spawn a separate thread so panic unwinding is cleanly isolated.
    let res = std::thread::spawn(|| {
        let _guard = AllocGuardScope::enter();
        // Deliberately allocate on a guarded thread — MUST panic!
        let v: Vec<u8> = Vec::with_capacity(64);
        std::hint::black_box(v);
    })
    .join();

    assert!(
        res.is_err(),
        "AllocGuardScope MUST panic when a guarded thread allocates on the heap!"
    );
    assert!(
        violation_count() >= 1,
        "expected violation_count >= 1, got {}",
        violation_count()
    );
    reset_violation_count();
}

#[test]
fn i1_i8_rt_smoke_1s_unloaded_zero_alloc_and_watchdog_bound() {
    let _lock = GUARD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_violation_count();
    let report = run_rt_smoke(RtSmokeConfig {
        secs: 1,
        load: false,
        watchdog_period_ms: 5,
        // Generous ceiling for noisy shared CI runners while still catching hung/broken timers.
        max_p999_lateness_ms: 50.0,
    })
    .expect("unloaded 1s rt-smoke must run on both Linux and macOS");

    assert!(report.guard_active_verified, "alloc guard must be active");
    assert_eq!(
        report.alloc_violations, 0,
        "I1 violation detected on RT thread"
    );
    assert!(report.l0_ticks > 0, "L0 thread did not execute");
    assert!(report.l1_polls > 0, "L1 thread did not execute");
    assert!(
        report.watchdog_samples >= 50,
        "too few watchdog samples: {}",
        report.watchdog_samples
    );
    assert_eq!(
        report.cas_duplicate_winners, 0,
        "duplicate CAS winners detected on real threads"
    );
    assert!(report.i1_passed, "I1 failed");
    assert!(
        report.i8_passed,
        "I8 failed: p99.9={:.3}ms > {:.3}ms",
        report.watchdog_lateness.p999_ms, report.max_p999_lateness_ms
    );
    assert!(report.all_passed);
}
