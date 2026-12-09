//! Best-effort real-time thread scheduling (`SCHED_FIFO` on Linux,
//! `THREAD_TIME_CONSTRAINT_POLICY` on macOS) and real-thread `rt-smoke` harness (**I1**, **I8**).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::rt::alloc_guard::{AllocGuardScope, verify_guard_installed, violation_count};
use crate::rth_core::event::{
    AudioChunk, CpuFeature, FrameDiffFeature, FrameView, GateMask, L0Ctx, VadFeature,
};
use crate::rth_core::gate::{GateConfig, GateController};
use crate::rth_core::mailbox::{KeyedMailbox, MailboxEntry};
use crate::rth_core::ticket::{FirstResponseWord, ResponseSource};
use crate::rth_core::triple::TripleBuffer;
use crate::sim::actors::LatencySummary;
use crate::sim::receipt::HostInfo;

/// Result of attempting to apply an OS real-time thread scheduling policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RtPolicyResult {
    pub os: String,
    pub applied: bool,
    pub policy: String,
}

/// Attempts to elevate the calling thread to real-time priority, honestly reporting
/// graceful fallback when running unprivileged.
pub fn try_set_realtime_priority(period_ns: u64) -> RtPolicyResult {
    #[cfg(target_os = "linux")]
    {
        let _ = period_ns;
        // Safety: `PR_SET_TIMERSLACK` is a standard unprivileged Linux prctl tightening
        // kernel hrtimer coalescing slack for the calling thread.
        unsafe {
            let _ = libc::prctl(libc::PR_SET_TIMERSLACK, 1 as libc::c_ulong, 0, 0, 0);
        }
        // Safety: standard POSIX `sched_get_priority_min`/`max` and `sched_setscheduler` on self (pid 0).
        unsafe {
            let min_p = libc::sched_get_priority_min(libc::SCHED_FIFO);
            let max_p = libc::sched_get_priority_max(libc::SCHED_FIFO);
            let prio = if min_p >= 0 && max_p >= min_p {
                20.clamp(min_p, max_p)
            } else {
                10
            };
            let param = libc::sched_param {
                sched_priority: prio,
            };
            let rc = libc::sched_setscheduler(0, libc::SCHED_FIFO, &param);
            if rc == 0 {
                RtPolicyResult {
                    os: "linux".to_string(),
                    applied: true,
                    policy: format!("SCHED_FIFO(prio={prio})"),
                }
            } else {
                let err = std::io::Error::last_os_error();
                RtPolicyResult {
                    os: "linux".to_string(),
                    applied: false,
                    policy: format!("SCHED_OTHER (SCHED_FIFO fallback: {err})"),
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct MachTimebaseInfo {
            numer: u32,
            denom: u32,
        }
        #[repr(C)]
        struct ThreadTimeConstraintPolicy {
            period: u32,
            computation: u32,
            constraint: u32,
            preemptible: i32,
        }
        const THREAD_TIME_CONSTRAINT_POLICY: u32 = 2;
        const THREAD_TIME_CONSTRAINT_POLICY_COUNT: u32 = 4;

        unsafe extern "C" {
            fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
            fn pthread_mach_thread_np(thread: libc::pthread_t) -> u32;
            fn thread_policy_set(
                thread: u32,
                flavor: u32,
                policy_info: *mut i32,
                count: u32,
            ) -> i32;
        }

        // Safety: Standard macOS Mach libSystem thread policy calls on the current thread.
        unsafe {
            let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
            let _ = mach_timebase_info(&mut tb);
            let numer = tb.numer.max(1) as u128;
            let denom = tb.denom.max(1) as u128;
            let period_ticks =
                (((period_ns as u128) * denom) / numer).clamp(1, u32::MAX as u128) as u32;
            let computation = (period_ticks / 10).max(1);
            let constraint = (period_ticks / 2).max(computation);
            let mut policy = ThreadTimeConstraintPolicy {
                period: period_ticks,
                computation,
                constraint,
                preemptible: 1,
            };
            let mach_thread = pthread_mach_thread_np(libc::pthread_self());
            let kr = thread_policy_set(
                mach_thread,
                THREAD_TIME_CONSTRAINT_POLICY,
                (&mut policy as *mut ThreadTimeConstraintPolicy).cast::<i32>(),
                THREAD_TIME_CONSTRAINT_POLICY_COUNT,
            );
            if kr == 0 {
                RtPolicyResult {
                    os: "macos".to_string(),
                    applied: true,
                    policy: "THREAD_TIME_CONSTRAINT_POLICY".to_string(),
                }
            } else {
                RtPolicyResult {
                    os: "macos".to_string(),
                    applied: false,
                    policy: format!("default (THREAD_TIME_CONSTRAINT_POLICY fallback: kr={kr})"),
                }
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = period_ns;
        RtPolicyResult {
            os: std::env::consts::OS.to_string(),
            applied: false,
            policy: "default".to_string(),
        }
    }
}

/// Configuration for the real-thread `rt-smoke` harness.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RtSmokeConfig {
    pub secs: u64,
    pub load: bool,
    pub watchdog_period_ms: u64,
    pub max_p999_lateness_ms: f64,
}

impl Default for RtSmokeConfig {
    fn default() -> Self {
        Self {
            secs: 5,
            load: false,
            watchdog_period_ms: 5,
            max_p999_lateness_ms: 25.0,
        }
    }
}

/// Complete telemetry report emitted by [`run_rt_smoke`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RtSmokeReport {
    pub host: HostInfo,
    pub secs: u64,
    pub load_enabled: bool,
    pub load_threads: usize,
    pub rt_policy_l0: RtPolicyResult,
    pub rt_policy_l1: RtPolicyResult,
    pub rt_policy_watchdog: RtPolicyResult,
    pub guard_active_verified: bool,
    pub alloc_violations: u64,
    pub l0_ticks: u64,
    pub l1_polls: u64,
    pub watchdog_samples: usize,
    pub cas_l1_wins: u64,
    pub cas_watchdog_wins: u64,
    pub cas_duplicate_winners: u64,
    pub watchdog_lateness: LatencySummary,
    pub max_p999_lateness_ms: f64,
    pub i1_passed: bool,
    pub i8_passed: bool,
    pub all_passed: bool,
}

/// Runs the real-thread `rt-smoke` harness verifying **I1** (zero heap allocations on
/// L0/L1/Watchdog threads) and **I8** (watchdog lateness p99.9 under optional load).
///
/// Refuses `--load` on macOS per fleet rules.
pub fn run_rt_smoke(config: RtSmokeConfig) -> Result<RtSmokeReport, String> {
    if cfg!(target_os = "macos") && config.load {
        return Err(
            "refusing --load on macOS per fleet rule (no stress loops on Mac); run unloaded without --load"
                .to_string(),
        );
    }

    let secs = config.secs.max(1);
    let wd_period_ms = config.watchdog_period_ms.clamp(1, 50);
    let wd_period_ns = wd_period_ms * 1_000_000;
    let host = HostInfo::collect();

    // Verify the counting global allocator is actually hooked before starting RT threads.
    let guard_active_verified = verify_guard_installed();
    let violations_before = violation_count();

    // Pre-allocate ALL shared structures BEFORE any thread enters `AllocGuardScope`.
    let stop = Arc::new(AtomicBool::new(false));
    let (mut frame_prod, mut frame_cons) = TripleBuffer::new(FrameView::default());
    let (mut audio_prod, mut audio_cons) = rtrb::RingBuffer::<AudioChunk>::new(64);
    let (mut mb_prod, mut mb_cons) = KeyedMailbox::new(32);

    // Fixed capacity sized with generous headroom for watchdog ticks during `secs`.
    let max_wd_samples = ((secs * 1000 / wd_period_ms) as usize + 512).max(256);
    let cas_word = Arc::new(FirstResponseWord::new(1));
    let active_epoch = Arc::new(AtomicU32::new(1));
    let epoch_wins: Arc<Box<[AtomicU8]>> = Arc::new(
        (0..max_wd_samples)
            .map(|_| AtomicU8::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );

    let l0_ticks_ctr = Arc::new(AtomicU64::new(0));
    let l1_polls_ctr = Arc::new(AtomicU64::new(0));
    let cas_l1_wins = Arc::new(AtomicU64::new(0));
    let cas_wd_wins = Arc::new(AtomicU64::new(0));

    // Spawn optional background CPU load threads on Linux only.
    let load_threads = if config.load {
        (host.cpus / 2).clamp(1, 4)
    } else {
        0
    };
    let mut load_handles = Vec::with_capacity(load_threads);
    for worker_id in 0..load_threads {
        let stop_flag = Arc::clone(&stop);
        load_handles.push(thread::spawn(move || {
            let mut acc = 0x9e37_79b9_7f4a_7c15u64.wrapping_add(worker_id as u64);
            while !stop_flag.load(Ordering::Relaxed) {
                for _ in 0..8_192 {
                    acc = acc.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    acc ^= acc >> 17;
                }
                std::hint::black_box(acc);
            }
        }));
    }

    // Spawn producer feeder (non-RT sensor input thread feeding triple buffer + audio ring).
    let feeder_stop = Arc::clone(&stop);
    let feeder_handle = thread::spawn(move || {
        let mut seq = 0u64;
        let t0 = Instant::now();
        while !feeder_stop.load(Ordering::Relaxed) {
            seq += 1;
            let now_ns = t0.elapsed().as_nanos() as u64;
            frame_prod.publish(FrameView {
                seq,
                ts_ns: now_ns,
                width: 640,
                height: 360,
                luma_hash: seq.wrapping_mul(0x517c_c1b7_2722_0a95),
                motion_energy: (seq % 500) as u32,
            });
            let _ = audio_prod.push(AudioChunk {
                seq,
                ts_ns: now_ns,
                rms_q15: ((seq % 10_000) + 1_000) as u16,
                vad_active: seq.is_multiple_of(4),
                sample_count: 160,
            });
            thread::sleep(Duration::from_millis(8));
        }
    });

    // Thread 1: L0 real-time CPU-only thread (60 Hz = 16.67 ms period, zero-alloc guarded!).
    let l0_stop = Arc::clone(&stop);
    let l0_ticks = Arc::clone(&l0_ticks_ctr);
    let l0_active_epoch = Arc::clone(&active_epoch);
    let l0_handle = thread::spawn(move || {
        let rt_policy = try_set_realtime_priority(16_666_666);
        let mut vad = VadFeature::new(4_000);
        let mut frame_diff = FrameDiffFeature::new(100);
        let mut gate = GateController::new(false, GateConfig::default());
        let mut audio_buf = [AudioChunk::default(); 16];
        let t0 = Instant::now();
        let period = Duration::from_nanos(16_666_666);
        let mut tick = 0u64;

        // Enter strict zero-allocation guard AFTER all stack/heap setup completes.
        let _guard = AllocGuardScope::enter();
        while !l0_stop.load(Ordering::Relaxed) {
            tick += 1;
            let now_ns = t0.elapsed().as_nanos() as u64;
            let frame = frame_cons.try_read_latest();
            let mut audio_n = 0usize;
            while audio_n < audio_buf.len() {
                match audio_cons.pop() {
                    Ok(chunk) => {
                        audio_buf[audio_n] = chunk;
                        audio_n += 1;
                    }
                    Err(_) => break,
                }
            }
            let _ = gate.update_bool(tick.is_multiple_of(2), now_ns);
            let ctx = L0Ctx {
                frame: frame.as_ref(),
                audio: &audio_buf[..audio_n],
                gates: GateMask::VIDEO.with(GateMask::AUDIO),
            };
            let v = vad.eval(&ctx);
            let f = frame_diff.eval(&ctx);
            if v.dirty || f.dirty {
                let ep = l0_active_epoch.load(Ordering::Acquire);
                mb_prod.publish(MailboxEntry {
                    key: tick % 32,
                    goal_id: tick,
                    epoch: ep,
                    kind: 1,
                    t_ns: now_ns,
                });
            }
            l0_ticks.fetch_add(1, Ordering::Relaxed);
            let next_target = t0 + period.saturating_mul(tick as u32);
            let now = Instant::now();
            if next_target > now {
                thread::sleep(next_target - now);
            }
        }
        drop(_guard);
        rt_policy
    });

    // Thread 2: L1 real-time decision thread (zero-alloc guarded, races CAS with Watchdog!).
    let l1_stop = Arc::clone(&stop);
    let l1_polls = Arc::clone(&l1_polls_ctr);
    let l1_cas = Arc::clone(&cas_word);
    let l1_epoch = Arc::clone(&active_epoch);
    let l1_wins = Arc::clone(&cas_l1_wins);
    let l1_epoch_wins = Arc::clone(&epoch_wins);
    let l1_handle = thread::spawn(move || {
        let rt_policy = try_set_realtime_priority(10_000_000);
        let mut last_attempted_epoch = 0u32;

        // Enter strict zero-allocation guard AFTER setup.
        let _guard = AllocGuardScope::enter();
        while !l1_stop.load(Ordering::Relaxed) {
            while mb_cons.try_pop().is_some() {
                l1_polls.fetch_add(1, Ordering::Relaxed);
            }
            let ep = l1_epoch.load(Ordering::Acquire);
            if ep != last_attempted_epoch && ep > 0 {
                last_attempted_epoch = ep;
                // On even epochs L1 races immediately; on odd epochs let watchdog race/win too.
                if (ep & 1) == 0
                    && l1_cas
                        .try_claim_first_response(ep, ResponseSource::L1Solve)
                        .is_ok()
                {
                    l1_wins.fetch_add(1, Ordering::Relaxed);
                    let idx = (ep as usize) % l1_epoch_wins.len();
                    l1_epoch_wins[idx].fetch_add(1, Ordering::Relaxed);
                }
            }
            l1_polls.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_micros(500));
        }
        drop(_guard);
        rt_policy
    });

    // Thread 3: Watchdog real-time thread (zero-alloc guarded, measures deadline lateness!).
    let wd_stop = Arc::clone(&stop);
    let wd_cas = Arc::clone(&cas_word);
    let wd_epoch = Arc::clone(&active_epoch);
    let wd_wins = Arc::clone(&cas_wd_wins);
    let wd_epoch_wins = Arc::clone(&epoch_wins);
    let wd_handle = thread::spawn(move || {
        let rt_policy = try_set_realtime_priority(wd_period_ns);
        // Pre-allocate fixed sample buffer BEFORE entering AllocGuardScope!
        let mut samples_ns = vec![0u64; max_wd_samples];
        let mut sample_count = 0usize;
        let period = Duration::from_nanos(wd_period_ns);
        let mut tick = 0u32;

        let _guard = AllocGuardScope::enter();
        while !wd_stop.load(Ordering::Relaxed) && sample_count < samples_ns.len() {
            tick = tick.saturating_add(1);
            let epoch = tick + 1;
            let _ = wd_cas.advance_epoch(epoch);
            wd_epoch.store(epoch, Ordering::Release);

            // Arm deadline relative to this epoch's ingress (`t_ingress + D`), avoiding
            // artificial cascading backlog if a single OS preemption occurs.
            let target = Instant::now() + period;
            sleep_until_monotonic(target);
            let actual = Instant::now();
            let lateness_ns = actual.saturating_duration_since(target).as_nanos() as u64;
            samples_ns[sample_count] = lateness_ns;
            sample_count += 1;

            if wd_cas
                .try_claim_first_response(epoch, ResponseSource::WatchdogReflex)
                .is_ok()
            {
                wd_wins.fetch_add(1, Ordering::Relaxed);
                let idx = (epoch as usize) % wd_epoch_wins.len();
                wd_epoch_wins[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        drop(_guard);
        samples_ns.truncate(sample_count);
        (rt_policy, samples_ns)
    });

    // Let the RT system run for the requested duration.
    thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Release);

    let rt_policy_l0 = l0_handle
        .join()
        .map_err(|_| "L0 thread panicked (possible I1 allocation violation)".to_string())?;
    let rt_policy_l1 = l1_handle
        .join()
        .map_err(|_| "L1 thread panicked (possible I1 allocation violation)".to_string())?;
    let (rt_policy_watchdog, mut samples_ns) = wd_handle
        .join()
        .map_err(|_| "Watchdog thread panicked (possible I1 allocation violation)".to_string())?;
    let _ = feeder_handle.join();
    for h in load_handles {
        let _ = h.join();
    }

    let violations_after = violation_count();
    let alloc_violations = violations_after.saturating_sub(violations_before);

    let mut cas_duplicate_winners = 0u64;
    for cell in epoch_wins.iter() {
        if cell.load(Ordering::Relaxed) > 1 {
            cas_duplicate_winners += 1;
        }
    }

    let watchdog_samples = samples_ns.len();
    let watchdog_lateness = LatencySummary::from_ns_samples(&mut samples_ns);

    let i1_passed = guard_active_verified && alloc_violations == 0;
    let i8_passed = watchdog_samples > 0
        && cas_duplicate_winners == 0
        && watchdog_lateness.p999_ms <= config.max_p999_lateness_ms;
    let all_passed = i1_passed && i8_passed;

    Ok(RtSmokeReport {
        host,
        secs,
        load_enabled: config.load,
        load_threads,
        rt_policy_l0,
        rt_policy_l1,
        rt_policy_watchdog,
        guard_active_verified,
        alloc_violations,
        l0_ticks: l0_ticks_ctr.load(Ordering::Relaxed),
        l1_polls: l1_polls_ctr.load(Ordering::Relaxed),
        watchdog_samples,
        cas_l1_wins: cas_l1_wins.load(Ordering::Relaxed),
        cas_watchdog_wins: cas_wd_wins.load(Ordering::Relaxed),
        cas_duplicate_winners,
        watchdog_lateness,
        max_p999_lateness_ms: config.max_p999_lateness_ms,
        i1_passed,
        i8_passed,
        all_passed,
    })
}

#[inline]
fn sleep_until_monotonic(target: Instant) {
    let now = Instant::now();
    if target <= now {
        return;
    }
    let remaining = target - now;
    #[cfg(target_os = "linux")]
    {
        // Use kernel `clock_nanosleep(CLOCK_MONOTONIC, 0, ...)` for precise non-allocating sleep.
        let mut req = libc::timespec {
            tv_sec: remaining.as_secs() as libc::time_t,
            tv_nsec: remaining.subsec_nanos() as libc::c_long,
        };
        let mut rem = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // Safety: `req` and `rem` are valid initialized `timespec` structs.
        loop {
            let rc = unsafe { libc::clock_nanosleep(libc::CLOCK_MONOTONIC, 0, &req, &mut rem) };
            if rc == libc::EINTR {
                req = rem;
                continue;
            }
            break;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        thread::sleep(remaining);
    }
}
