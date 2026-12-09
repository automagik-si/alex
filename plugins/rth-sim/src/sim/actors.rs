//! Virtual-clock RTH actors driving the exact production `rth_core` primitives.

use serde::{Deserialize, Serialize};

use crate::rth_core::event::{
    AudioChunk, CpuFeature, EmergencyRuleFeature, EscalateReason, FrameDiffFeature, FrameView,
    GateMask, L0Ctx, L1Decision, VadFeature, check_l0_cpu_budget, l0_period_ns,
};
use crate::rth_core::gate::{GateConfig, GateController, GateTransition, MAX_FLIPS_PER_MIN};
use crate::rth_core::mailbox::{KeyedMailbox, MailboxEntry};
use crate::rth_core::policy::{
    AudioGapTracker, EscalationCap, EscalationGrant, L0OverrunPolicy, L2Acquire, L2SlotPool,
    L3TokenBucket, SteeringPolicy, SteeringVerdict,
};
use crate::rth_core::ticket::{
    FirstResponseWord, ResponseSource, RthTicket, TicketInput, TransitionEffect, transition,
};
use crate::rth_core::triple::TripleBuffer;
use crate::sim::clock::{VirtualClock, next_aligned_tick};
use crate::sim::latency::LatencySource;
use crate::sim::receipt::{InvariantVerdict, SweepRow};
use crate::sim::rng::Xoshiro256StarStar;
use crate::sim::scenario::{L1WakeMode, Scenario, ScenarioKind};

/// Per-edge backpressure, scheduling, and protocol counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeCounters {
    // Video triple buffer edge
    pub frames_published: u64,
    pub frames_consumed: u64,
    pub frames_skipped: u64,

    // Audio rtrb ring edge
    pub audio_chunks_accepted: u64,
    pub audio_chunks_dropped: u64,
    pub audio_gaps_emitted: u64,

    // L0 CPU budget & overrun skip-and-halve
    pub l0_ticks: u64,
    pub l0_overruns: u64,
    pub l0_ticks_skipped: u64,
    pub l0_rate_halvings: u64,
    pub l0_effective_hz_min: u32,

    // L0 -> L1 keyed mailbox edge
    pub mailbox_published: u64,
    pub mailbox_coalesced: u64,
    pub mailbox_consumed: u64,
    pub mailbox_high_water: usize,
    pub mailbox_capacity: usize,

    // Escalation cap edge
    pub escalations_accepted: u64,
    pub escalations_denied: u64,
    pub escalations_high_water: usize,
    pub escalation_cap: usize,
    pub l0_reflexes: u64,

    // L1 -> L2 slot pool edge
    pub l2_acquired: u64,
    pub l2_busy: u64,
    pub l1_hold_responses: u64,
    pub l2_high_water: usize,
    pub l2_slots: usize,

    // L2 -> L3 token bucket edge
    pub l3_allowed: u64,
    pub l3_throttled: u64,

    // Steering edge
    pub steering_accepted: u64,
    pub steering_stale_dropped: u64,
    pub steering_ttl_dropped: u64,

    // Gate controller (I7)
    pub gate_flips_total: u64,
    pub gate_flips_suppressed: u64,
    pub gate_max_flips_per_min: usize,

    // First-response CAS / ticket outcomes
    pub cas_first_response_wins: u64,
    pub cas_duplicate_rejects: u64,
    pub stale_epoch_rejects: u64,
    pub deadline_violations: u64,
    pub goals_missing_first_response: u64,
    pub goals_duplicate_first_response: u64,
}

/// Summary latency quantiles (in milliseconds).
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    pub count: usize,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub max_ms: f64,
}

impl LatencySummary {
    pub fn from_ns_samples(samples_ns: &mut [u64]) -> Self {
        if samples_ns.is_empty() {
            return Self::default();
        }
        samples_ns.sort_unstable();
        let at = |q: f64| -> f64 {
            let idx = ((samples_ns.len() - 1) as f64 * q).round() as usize;
            samples_ns[idx.min(samples_ns.len() - 1)] as f64 / 1_000_000.0
        };
        Self {
            count: samples_ns.len(),
            p50_ms: at(0.50),
            p90_ms: at(0.90),
            p95_ms: at(0.95),
            p99_ms: at(0.99),
            p999_ms: at(0.999),
            max_ms: *samples_ns.last().unwrap_or(&0) as f64 / 1_000_000.0,
        }
    }
}

/// Complete outcome of executing a single scenario with a single seed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimOutcome {
    pub scenario_name: String,
    pub scenario_digest: String,
    pub seed: u64,
    pub deadline_ms: f64,
    pub latency_model: String,
    pub latency_source: LatencySource,
    pub l1_wake: L1WakeMode,
    pub goals_total: u64,
    pub reflex_count: u64,
    pub reflex_rate: f64,
    pub corrections: u64,
    pub aborts: u64,
    pub tokens_saved: u64,
    pub first_response_latency: LatencySummary,
    pub counters: EdgeCounters,
    pub invariants: Vec<InvariantVerdict>,
}

impl SimOutcome {
    pub fn all_passed(&self) -> bool {
        self.invariants.iter().all(|v| v.passed)
    }

    pub fn to_sweep_row(&self) -> SweepRow {
        SweepRow {
            deadline_ms: self.deadline_ms,
            model: self.latency_model.clone(),
            l1_wake: self.l1_wake.as_str().to_string(),
            reflex_rate: self.reflex_rate,
            first_response_p99_ms: self.first_response_latency.p99_ms,
            corrections: self.corrections,
            aborts: self.aborts,
            tokens_saved: self.tokens_saved,
            latency_source: self.latency_source,
        }
    }
}

/// Virtual-clock simulation engine.
pub struct SimEngine;

impl SimEngine {
    pub fn run(scenario: &Scenario, seed: u64) -> SimOutcome {
        match scenario.kind {
            ScenarioKind::Nominal => run_nominal(scenario, seed),
            ScenarioKind::BackpressureVideo => run_bp_video(scenario, seed),
            ScenarioKind::BackpressureAudio => run_bp_audio(scenario, seed),
            ScenarioKind::BackpressureL0ToL1 => run_bp_l0_to_l1(scenario, seed),
            ScenarioKind::BackpressureEscalation => run_bp_escalation(scenario, seed),
            ScenarioKind::BackpressureL1ToL2 => run_bp_l1_to_l2(scenario, seed),
            ScenarioKind::BackpressureL2ToL3 => run_bp_l2_to_l3(scenario, seed),
            ScenarioKind::BackpressureSteering => run_bp_steering(scenario, seed),
            ScenarioKind::FlappingGate => run_flapping_gate(scenario, seed),
            ScenarioKind::L0Overrun => run_l0_overrun(scenario, seed),
        }
    }
}

#[derive(Debug)]
enum NominalEvent {
    Ingress {
        idx: usize,
        epoch: u32,
    },
    L0Process {
        idx: usize,
        epoch: u32,
    },
    L1Wake {
        idx: usize,
        epoch: u32,
    },
    L1DecisionReady {
        idx: usize,
        epoch: u32,
        decision: L1Decision,
    },
    L1SolveComplete {
        idx: usize,
        epoch: u32,
    },
    L2Complete {
        idx: usize,
        epoch: u32,
    },
    WatchdogFire {
        idx: usize,
        epoch: u32,
    },
}

struct GoalSlot {
    ticket: RthTicket,
    cas_word: FirstResponseWord,
    first_responses: u32,
    first_response_ns: Option<u64>,
    holding_escalation_slot: bool,
}

fn run_nominal(scenario: &Scenario, seed: u64) -> SimOutcome {
    let mut rng = Xoshiro256StarStar::seed_from_u64(seed);
    let n = scenario.num_goals as usize;
    let deadline_ns = (scenario.deadline_ms * 1_000_000.0).round().max(0.0) as u64;
    let slack_ns = (scenario.deadline_slack_ms * 1_000_000.0).round().max(0.0) as u64;
    let l0_period = l0_period_ns(scenario.l0_hz.max(1));
    let l1_period = l0_period_ns(scenario.l1_hz.max(1));
    let decode_ns = (scenario.l1_decode_ms * 1_000_000.0).round().max(0.0) as u64;
    let l2_ns = (scenario.l2_latency_ms * 1_000_000.0).round().max(0.0) as u64;
    let interval_ns = (scenario.goal_interval_ms * 1_000_000.0)
        .round()
        .max(1_000.0) as u64;

    // Verify L0 CPU budget (`sum(COST_NS_P99) <= period`) using real CpuFeature types.
    let l0_budget_res = check_l0_cpu_budget(
        &[
            VadFeature::COST_NS_P99,
            FrameDiffFeature::COST_NS_P99,
            EmergencyRuleFeature::COST_NS_P99,
        ],
        scenario.l0_hz,
    );

    let mut vad = VadFeature::new(4_000);
    let mut frame_diff = FrameDiffFeature::new(100);
    let mut emergency = EmergencyRuleFeature;

    let (mut mb_prod, mut mb_cons) = KeyedMailbox::new(scenario.mailbox_capacity);
    let mut esc_cap = EscalationCap::new(scenario.escalation_cap);
    let mut l2_pool = L2SlotPool::new(scenario.l2_slots);
    let mut l3_bucket = L3TokenBucket::new(scenario.l3_bucket_cap, scenario.l3_refill_per_sec, 0);

    let mut goals: Vec<GoalSlot> = Vec::with_capacity(n);
    let mut clock: VirtualClock<NominalEvent> = VirtualClock::with_capacity(n.min(4096) * 4);

    // Pre-generate arrival timestamps with uniform phase relative to L0 & L1 clocks.
    let mut cursor_ns = 0u64;
    let phase_span_ns = l1_period.max(l0_period).max(1);
    for i in 0..n {
        let phase_jitter = if scenario.zero_ingress_submit_delay {
            0
        } else {
            rng.next_u64() % phase_span_ns
        };
        let t_ingress = cursor_ns.saturating_add(phase_jitter);
        cursor_ns = cursor_ns.saturating_add(interval_ns);

        goals.push(GoalSlot {
            ticket: RthTicket::new(
                i as u64,
                1,
                t_ingress,
                t_ingress.saturating_add(deadline_ns),
            ),
            cas_word: FirstResponseWord::new(1),
            first_responses: 0,
            first_response_ns: None,
            holding_escalation_slot: false,
        });
        clock.schedule_with_priority(t_ingress, 0, NominalEvent::Ingress { idx: i, epoch: 1 });
    }

    let mut counters = EdgeCounters {
        l0_effective_hz_min: scenario.l0_hz,
        mailbox_capacity: scenario.mailbox_capacity,
        escalation_cap: scenario.escalation_cap,
        l2_slots: scenario.l2_slots,
        ..EdgeCounters::default()
    };
    let mut reflex_count = 0u64;
    let mut corrections = 0u64;
    let mut aborts = 0u64;
    let mut tokens_saved = 0u64;
    let mut cas_mismatch = false;

    while let Some((now_ns, ev)) = clock.pop_next() {
        match ev {
            NominalEvent::Ingress { idx, epoch } => {
                let deadline_at = goals[idx].ticket.deadline_ns;
                // Priority 2 for watchdog so L1 finishing at exact `t == deadline_at` wins (`<= D`).
                clock.schedule_with_priority(
                    deadline_at,
                    2,
                    NominalEvent::WatchdogFire { idx, epoch },
                );

                if scenario.zero_ingress_submit_delay {
                    clock.schedule_with_priority(now_ns, 0, NominalEvent::L0Process { idx, epoch });
                } else {
                    let t_l0 = next_aligned_tick(now_ns, l0_period);
                    clock.schedule_with_priority(t_l0, 0, NominalEvent::L0Process { idx, epoch });
                }
            }

            NominalEvent::L0Process { idx, epoch } => {
                counters.l0_ticks += 1;
                let frame = FrameView {
                    seq: idx as u64 + 1,
                    ts_ns: now_ns,
                    width: 640,
                    height: 360,
                    luma_hash: (idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
                    motion_energy: 200,
                };
                let audio = [AudioChunk {
                    seq: idx as u64 + 1,
                    ts_ns: now_ns,
                    rms_q15: 6_000,
                    vad_active: true,
                    sample_count: 160,
                }];
                let ctx = L0Ctx {
                    frame: Some(&frame),
                    audio: &audio,
                    gates: GateMask::VIDEO.with(GateMask::AUDIO),
                };
                let _ = vad.eval(&ctx);
                let _ = frame_diff.eval(&ctx);
                let _ = emergency.eval(&ctx);

                match esc_cap.try_acquire() {
                    EscalationGrant::Accepted => {
                        goals[idx].holding_escalation_slot = true;
                        let key = (idx as u64) % (scenario.mailbox_capacity.max(1) as u64);
                        mb_prod.publish(MailboxEntry {
                            key,
                            goal_id: idx as u64,
                            epoch,
                            kind: 1,
                            t_ns: now_ns,
                        });
                        let t_submit = if scenario.zero_ingress_submit_delay
                            || scenario.l1_wake == L1WakeMode::Event
                        {
                            now_ns
                        } else {
                            next_aligned_tick(now_ns, l1_period)
                        };
                        clock.schedule_with_priority(
                            t_submit,
                            0,
                            NominalEvent::L1Wake { idx, epoch },
                        );
                    }
                    EscalationGrant::DeniedFallbackReflex => {
                        counters.l0_reflexes += 1;
                        let slot = &mut goals[idx];
                        let cas_res = slot
                            .cas_word
                            .try_claim_first_response(epoch, ResponseSource::L0Reflex);
                        let (next_t, eff) = transition(
                            &slot.ticket,
                            TicketInput::FirstResponseAttempt {
                                epoch,
                                source: ResponseSource::L0Reflex,
                                at_ns: now_ns,
                            },
                        );
                        slot.ticket = next_t;
                        match (cas_res, eff) {
                            (Ok(_), TransitionEffect::AppliedFirstResponse { .. }) => {
                                counters.cas_first_response_wins += 1;
                                slot.first_responses += 1;
                                slot.first_response_ns =
                                    Some(now_ns.saturating_sub(slot.ticket.t_ingress_ns));
                                reflex_count += 1;
                            }
                            (Err(_), TransitionEffect::RejectedDuplicateFirstResponse { .. }) => {
                                counters.cas_duplicate_rejects += 1;
                            }
                            _ => cas_mismatch = true,
                        }
                    }
                }
            }

            NominalEvent::L1Wake { idx, epoch } => {
                // Drain available dirty mailbox entries (realistic consumer path).
                while mb_cons.try_pop().is_some() {}

                let ttft_ns = scenario.latency.sample_ns(&mut rng);
                let u = rng.next_f64();
                let decision = if u < scenario.decision_probs.p_silence {
                    L1Decision::Silence
                } else if u < scenario.decision_probs.p_silence + scenario.decision_probs.p_escalate
                {
                    L1Decision::Escalate {
                        reason: EscalateReason::ComplexReasoning,
                    }
                } else {
                    L1Decision::Solve {
                        hold: false,
                        decode_tokens: scenario.avg_decode_tokens as u16,
                    }
                };
                // Priority 0 ensures decision token at exact `t == deadline` beats Watchdog (priority 2).
                clock.schedule_with_priority(
                    now_ns.saturating_add(ttft_ns),
                    0,
                    NominalEvent::L1DecisionReady {
                        idx,
                        epoch,
                        decision,
                    },
                );
            }

            NominalEvent::L1DecisionReady {
                idx,
                epoch,
                decision,
            } => {
                if goals[idx].holding_escalation_slot {
                    goals[idx].holding_escalation_slot = false;
                    esc_cap.release();
                }

                match decision {
                    L1Decision::Silence => {
                        aborts += 1;
                        tokens_saved += scenario.avg_decode_tokens;
                        let slot = &mut goals[idx];
                        let cas_res = slot
                            .cas_word
                            .try_claim_first_response(epoch, ResponseSource::Silenced);
                        let (next_t, eff) = transition(
                            &slot.ticket,
                            TicketInput::SilenceAbort {
                                epoch,
                                at_ns: now_ns,
                            },
                        );
                        slot.ticket = next_t;
                        match (cas_res, eff) {
                            (Ok(_), TransitionEffect::AppliedFirstResponse { .. }) => {
                                counters.cas_first_response_wins += 1;
                                slot.first_responses += 1;
                                slot.first_response_ns =
                                    Some(now_ns.saturating_sub(slot.ticket.t_ingress_ns));
                            }
                            (Err(_), TransitionEffect::RejectedDuplicateFirstResponse { .. }) => {
                                counters.cas_duplicate_rejects += 1;
                            }
                            _ => cas_mismatch = true,
                        }
                    }

                    L1Decision::Solve { .. } => {
                        let slot = &mut goals[idx];
                        let cas_res = slot
                            .cas_word
                            .try_claim_first_response(epoch, ResponseSource::L1Solve);
                        let (next_t, eff) = transition(
                            &slot.ticket,
                            TicketInput::FirstResponseAttempt {
                                epoch,
                                source: ResponseSource::L1Solve,
                                at_ns: now_ns,
                            },
                        );
                        slot.ticket = next_t;
                        match (cas_res, eff) {
                            (Ok(_), TransitionEffect::AppliedFirstResponse { .. }) => {
                                counters.cas_first_response_wins += 1;
                                slot.first_responses += 1;
                                slot.first_response_ns =
                                    Some(now_ns.saturating_sub(slot.ticket.t_ingress_ns));
                            }
                            (Err(_), TransitionEffect::RejectedDuplicateFirstResponse { .. }) => {
                                counters.cas_duplicate_rejects += 1;
                                // Watchdog reflex already won: schedule L1 completion to correct it.
                                clock.schedule_with_priority(
                                    now_ns.saturating_add(decode_ns),
                                    1,
                                    NominalEvent::L1SolveComplete { idx, epoch },
                                );
                            }
                            _ => cas_mismatch = true,
                        }
                    }

                    L1Decision::Escalate { .. } => {
                        aborts += 1;
                        tokens_saved += scenario.avg_decode_tokens;
                        let acquired_l2 = match l2_pool.try_acquire() {
                            L2Acquire::Acquired { .. } => true,
                            L2Acquire::BusyHold => {
                                counters.l1_hold_responses += 1;
                                false
                            }
                        };

                        let slot = &mut goals[idx];
                        let cas_res = slot
                            .cas_word
                            .try_claim_first_response(epoch, ResponseSource::L1Hold);
                        let (next_t, eff) = transition(
                            &slot.ticket,
                            TicketInput::FirstResponseAttempt {
                                epoch,
                                source: ResponseSource::L1Hold,
                                at_ns: now_ns,
                            },
                        );
                        slot.ticket = next_t;
                        match (cas_res, eff) {
                            (Ok(_), TransitionEffect::AppliedFirstResponse { .. }) => {
                                counters.cas_first_response_wins += 1;
                                slot.first_responses += 1;
                                slot.first_response_ns =
                                    Some(now_ns.saturating_sub(slot.ticket.t_ingress_ns));
                            }
                            (Err(_), TransitionEffect::RejectedDuplicateFirstResponse { .. }) => {
                                counters.cas_duplicate_rejects += 1;
                            }
                            _ => cas_mismatch = true,
                        }

                        if acquired_l2 {
                            clock.schedule_with_priority(
                                now_ns.saturating_add(l2_ns),
                                1,
                                NominalEvent::L2Complete { idx, epoch },
                            );
                        }
                    }
                }
            }

            NominalEvent::L1SolveComplete { idx, epoch } => {
                let slot = &mut goals[idx];
                let cas_res = slot
                    .cas_word
                    .try_apply_follow_up(epoch, ResponseSource::L1Solve);
                let (next_t, eff) = transition(
                    &slot.ticket,
                    TicketInput::FollowUpAttempt {
                        epoch,
                        source: ResponseSource::L1Solve,
                        at_ns: now_ns,
                    },
                );
                slot.ticket = next_t;
                match (cas_res, eff) {
                    (Ok(_), TransitionEffect::AppliedCorrection { .. }) => {
                        corrections += 1;
                    }
                    (Ok(_), TransitionEffect::AppliedFollowUp { .. }) | (Err(_), _) => {}
                    _ => cas_mismatch = true,
                }
            }

            NominalEvent::L2Complete { idx, epoch } => {
                l2_pool.release();
                if rng.bernoulli(scenario.decision_probs.p_l3_from_l2) {
                    let _ = l3_bucket.try_consume(now_ns);
                }
                let slot = &mut goals[idx];
                let cas_res = slot
                    .cas_word
                    .try_apply_follow_up(epoch, ResponseSource::L2Solve);
                let (next_t, eff) = transition(
                    &slot.ticket,
                    TicketInput::FollowUpAttempt {
                        epoch,
                        source: ResponseSource::L2Solve,
                        at_ns: now_ns,
                    },
                );
                slot.ticket = next_t;
                match (cas_res, eff) {
                    (Ok(_), TransitionEffect::AppliedCorrection { .. }) => {
                        corrections += 1;
                    }
                    (Ok(_), TransitionEffect::AppliedFollowUp { .. }) | (Err(_), _) => {}
                    _ => cas_mismatch = true,
                }
            }

            NominalEvent::WatchdogFire { idx, epoch } => {
                let slot = &mut goals[idx];
                let cas_res = slot
                    .cas_word
                    .try_claim_first_response(epoch, ResponseSource::WatchdogReflex);
                let (next_t, eff) = transition(
                    &slot.ticket,
                    TicketInput::FirstResponseAttempt {
                        epoch,
                        source: ResponseSource::WatchdogReflex,
                        at_ns: now_ns,
                    },
                );
                slot.ticket = next_t;
                match (cas_res, eff) {
                    (Ok(_), TransitionEffect::AppliedFirstResponse { .. }) => {
                        counters.cas_first_response_wins += 1;
                        slot.first_responses += 1;
                        slot.first_response_ns =
                            Some(now_ns.saturating_sub(slot.ticket.t_ingress_ns));
                        reflex_count += 1;
                    }
                    (Err(_), TransitionEffect::RejectedDuplicateFirstResponse { .. }) => {
                        counters.cas_duplicate_rejects += 1;
                    }
                    _ => cas_mismatch = true,
                }
            }
        }
    }

    let mb_stats = mb_prod.stats();
    counters.mailbox_published = mb_stats.published;
    counters.mailbox_coalesced = mb_stats.coalesced;
    counters.mailbox_consumed = mb_stats.consumed;
    counters.mailbox_high_water = mb_stats.high_water;
    counters.escalations_accepted = esc_cap.accepted;
    counters.escalations_denied = esc_cap.denied;
    counters.escalations_high_water = esc_cap.high_water;
    counters.l2_acquired = l2_pool.acquired;
    counters.l2_busy = l2_pool.busy;
    counters.l2_high_water = l2_pool.high_water;
    counters.l3_allowed = l3_bucket.allowed;
    counters.l3_throttled = l3_bucket.throttled;

    let mut lat_samples = Vec::with_capacity(n);
    let max_allowed_lat = deadline_ns.saturating_add(slack_ns);
    for slot in &goals {
        match slot.first_responses {
            0 => counters.goals_missing_first_response += 1,
            1 => {}
            _ => counters.goals_duplicate_first_response += 1,
        }
        if let Some(lat) = slot.first_response_ns {
            lat_samples.push(lat);
            if lat > max_allowed_lat {
                counters.deadline_violations += 1;
            }
        }
    }

    let first_response_latency = LatencySummary::from_ns_samples(&mut lat_samples);
    let sim_duration_ns = clock.now_ns();
    let l3_budget_ceiling = l3_bucket.max_allowed_over_ns(sim_duration_ns);

    let i2_ok = !cas_mismatch
        && counters.goals_missing_first_response == 0
        && counters.goals_duplicate_first_response == 0
        && counters.deadline_violations == 0;
    let i4_ok = counters.mailbox_high_water <= counters.mailbox_capacity
        && counters.escalations_high_water <= counters.escalation_cap
        && counters.l2_high_water <= counters.l2_slots;
    let i6_ok = counters.l3_allowed <= l3_budget_ceiling;
    let l0_budget_ok = l0_budget_res.is_ok();

    let invariants = vec![
        InvariantVerdict {
            id: "I2".to_string(),
            passed: i2_ok,
            harness: "sim".to_string(),
            detail: format!(
                "goals={n}, missing={}, dup={}, deadline_violations={}, cas_mismatch={cas_mismatch}",
                counters.goals_missing_first_response,
                counters.goals_duplicate_first_response,
                counters.deadline_violations
            ),
        },
        InvariantVerdict {
            id: "I4".to_string(),
            passed: i4_ok,
            harness: "sim".to_string(),
            detail: format!(
                "mailbox_hw={}/{}, esc_hw={}/{}, l2_hw={}/{}",
                counters.mailbox_high_water,
                counters.mailbox_capacity,
                counters.escalations_high_water,
                counters.escalation_cap,
                counters.l2_high_water,
                counters.l2_slots
            ),
        },
        InvariantVerdict {
            id: "I6".to_string(),
            passed: i6_ok,
            harness: "sim".to_string(),
            detail: format!(
                "l3_allowed={} <= budget_ceiling={} (throttled={})",
                counters.l3_allowed, l3_budget_ceiling, counters.l3_throttled
            ),
        },
        InvariantVerdict {
            id: "L0_CPU_BUDGET".to_string(),
            passed: l0_budget_ok,
            harness: "sim".to_string(),
            detail: match l0_budget_res {
                Ok(total) => format!(
                    "sum(COST_NS_P99)={total}ns <= period={}ns at {} Hz",
                    l0_period, scenario.l0_hz
                ),
                Err(e) => e.to_string(),
            },
        },
    ];

    let reflex_rate = if n == 0 {
        0.0
    } else {
        (reflex_count as f64) / (n as f64)
    };

    SimOutcome {
        scenario_name: scenario.name.clone(),
        scenario_digest: scenario.digest_hex(),
        seed,
        deadline_ms: scenario.deadline_ms,
        latency_model: scenario.latency.label(),
        latency_source: scenario.latency.source(),
        l1_wake: scenario.l1_wake,
        goals_total: n as u64,
        reflex_count,
        reflex_rate,
        corrections,
        aborts,
        tokens_saved,
        first_response_latency,
        counters,
        invariants,
    }
}

// ============================================================================
// Backpressure edge scenarios (§3.5) + I7 Flapping + L0 Overrun
// ============================================================================

#[derive(Debug)]
enum VideoEv {
    Produce(u64),
    ConsumeL0,
}

fn run_bp_video(scenario: &Scenario, seed: u64) -> SimOutcome {
    let (mut prod, mut cons) = TripleBuffer::new(FrameView::default());
    let mut clock = VirtualClock::new();
    let prod_period = l0_period_ns(scenario.video_producer_hz.max(1));
    let l0_period = l0_period_ns(scenario.l0_hz.max(1));
    let total_frames = scenario.num_goals.max(120);
    let end_ns = prod_period.saturating_mul(total_frames);

    for i in 0..total_frames {
        clock.schedule(prod_period.saturating_mul(i), VideoEv::Produce(i + 1));
    }
    let mut t = l0_period;
    while t <= end_ns {
        clock.schedule(t, VideoEv::ConsumeL0);
        t = t.saturating_add(l0_period);
    }

    let mut frame_diff = FrameDiffFeature::new(50);
    let mut last_seq = 0u64;
    let mut monotonic = true;
    let mut l0_ticks = 0u64;

    while let Some((now_ns, ev)) = clock.pop_next() {
        match ev {
            VideoEv::Produce(seq) => {
                prod.publish(FrameView {
                    seq,
                    ts_ns: now_ns,
                    width: 1280,
                    height: 720,
                    luma_hash: seq.wrapping_mul(0x517c_c1b7_2722_0a95),
                    motion_energy: 100,
                });
            }
            VideoEv::ConsumeL0 => {
                l0_ticks += 1;
                if let Some(frame) = cons.try_read_latest() {
                    if frame.seq <= last_seq {
                        monotonic = false;
                    }
                    last_seq = frame.seq;
                    let ctx = L0Ctx {
                        frame: Some(&frame),
                        audio: &[],
                        gates: GateMask::VIDEO,
                    };
                    let _ = frame_diff.eval(&ctx);
                }
            }
        }
    }

    let stats = prod.stats();
    let counters = EdgeCounters {
        frames_published: stats.frames_published,
        frames_consumed: stats.frames_consumed,
        frames_skipped: stats.frames_skipped,
        l0_ticks,
        l0_effective_hz_min: scenario.l0_hz,
        ..EdgeCounters::default()
    };

    let passed = monotonic && stats.frames_skipped > 0 && stats.frames_consumed > 0;
    build_specialized_outcome(
        scenario,
        seed,
        counters,
        vec![InvariantVerdict {
            id: "BP_VIDEO".to_string(),
            passed,
            harness: "sim".to_string(),
            detail: format!(
                "published={}, consumed={}, skipped={}, monotonic={monotonic}",
                stats.frames_published, stats.frames_consumed, stats.frames_skipped
            ),
        }],
    )
}

fn run_bp_audio(scenario: &Scenario, seed: u64) -> SimOutcome {
    // 10 ms audio chunks -> 300 ms full stall = 30 consecutive dropped chunks -> 1 AudioGap emitted.
    let chunk_period_ns = 10_000_000u64; // 100 Hz (10 ms chunks)
    let cap = scenario.audio_ring_capacity.max(4);
    let (mut prod, mut cons) = rtrb::RingBuffer::<AudioChunk>::new(cap);
    let mut tracker = AudioGapTracker::new();

    // Phase 1: healthy streaming for 100 ms (consumer drains on each step).
    let mut seq = 0u64;
    let mut now_ns = 0u64;
    for _ in 0..10 {
        seq += 1;
        let chunk = AudioChunk {
            seq,
            ts_ns: now_ns,
            rms_q15: 3_000,
            vad_active: true,
            sample_count: 160,
        };
        if prod.push(chunk).is_ok() {
            tracker.record_ok();
        } else {
            let _ = tracker.record_drop(now_ns);
        }
        let _ = cons.pop();
        now_ns += chunk_period_ns;
    }

    // Phase 2: consumer stalls; fill ring to capacity, then stay full for `audio_stall_ms` (300 ms).
    for _ in 0..cap {
        seq += 1;
        let chunk = AudioChunk {
            seq,
            ts_ns: now_ns,
            rms_q15: 3_000,
            vad_active: true,
            sample_count: 160,
        };
        assert!(prod.push(chunk).is_ok());
        tracker.record_ok();
        now_ns += chunk_period_ns;
    }

    let stall_chunks = (scenario.audio_stall_ms / 10).max(1);
    let mut emitted_during_stall = 0u64;
    for _ in 0..stall_chunks {
        seq += 1;
        let chunk = AudioChunk {
            seq,
            ts_ns: now_ns,
            rms_q15: 3_000,
            vad_active: true,
            sample_count: 160,
        };
        match prod.push(chunk) {
            Ok(()) => tracker.record_ok(),
            Err(_) => {
                if tracker.record_drop(now_ns).is_some() {
                    emitted_during_stall += 1;
                }
            }
        }
        now_ns += chunk_period_ns;
    }

    // Phase 3: consumer recovers and drains ring, then healthy streaming resumes.
    while cons.pop().is_ok() {}
    for _ in 0..10 {
        seq += 1;
        let chunk = AudioChunk {
            seq,
            ts_ns: now_ns,
            rms_q15: 3_000,
            vad_active: true,
            sample_count: 160,
        };
        if prod.push(chunk).is_ok() {
            tracker.record_ok();
        } else {
            let _ = tracker.record_drop(now_ns);
        }
        let _ = cons.pop();
        now_ns += chunk_period_ns;
    }

    let counters = EdgeCounters {
        audio_chunks_accepted: tracker.total_accepted_chunks,
        audio_chunks_dropped: tracker.total_dropped_chunks,
        audio_gaps_emitted: tracker.gaps_emitted,
        ..EdgeCounters::default()
    };

    let passed = emitted_during_stall == 1
        && tracker.gaps_emitted == 1
        && tracker.total_dropped_chunks == stall_chunks;

    build_specialized_outcome(
        scenario,
        seed,
        counters,
        vec![InvariantVerdict {
            id: "BP_AUDIO".to_string(),
            passed,
            harness: "sim".to_string(),
            detail: format!(
                "stall_ms={}, dropped={}, gaps_emitted={} (expected 1)",
                scenario.audio_stall_ms, tracker.total_dropped_chunks, tracker.gaps_emitted
            ),
        }],
    )
}

fn run_bp_l0_to_l1(scenario: &Scenario, seed: u64) -> SimOutcome {
    let mut rng = Xoshiro256StarStar::seed_from_u64(seed);
    let cap = scenario.mailbox_capacity.max(4);
    let (mut prod, mut cons) = KeyedMailbox::new(cap);
    let total_events = cap * scenario.flood_multiplier.max(2) * 4;

    // 10x flood: producer pushes `flood_multiplier` events per consumer poll.
    let mult = scenario.flood_multiplier.max(2);
    let mut now_ns = 0u64;
    let mut step = 0usize;
    while step < total_events {
        for _ in 0..mult {
            let key = rng.next_u64() % (cap as u64 * 2);
            prod.publish(MailboxEntry {
                key,
                goal_id: step as u64,
                epoch: 1,
                kind: 2,
                t_ns: now_ns,
            });
            step += 1;
            now_ns += 100_000;
            if step >= total_events {
                break;
            }
        }
        // Slow consumer pops only 1 entry per flood burst.
        let _ = cons.try_pop();
    }
    while cons.try_pop().is_some() {}

    let stats = prod.stats();
    let counters = EdgeCounters {
        mailbox_published: stats.published,
        mailbox_coalesced: stats.coalesced,
        mailbox_consumed: stats.consumed,
        mailbox_high_water: stats.high_water,
        mailbox_capacity: stats.capacity,
        ..EdgeCounters::default()
    };

    let passed = stats.coalesced > 0 && stats.high_water <= stats.capacity && stats.consumed > 0;
    build_specialized_outcome(
        scenario,
        seed,
        counters,
        vec![
            InvariantVerdict {
                id: "I4".to_string(),
                passed: stats.high_water <= stats.capacity,
                harness: "sim".to_string(),
                detail: format!(
                    "mailbox high_water={} <= capacity={}",
                    stats.high_water, stats.capacity
                ),
            },
            InvariantVerdict {
                id: "BP_L0_TO_L1".to_string(),
                passed,
                harness: "sim".to_string(),
                detail: format!(
                    "published={}, coalesced={}, consumed={}, high_water={}/{}",
                    stats.published,
                    stats.coalesced,
                    stats.consumed,
                    stats.high_water,
                    stats.capacity
                ),
            },
        ],
    )
}

fn run_bp_escalation(scenario: &Scenario, seed: u64) -> SimOutcome {
    let cap = scenario.escalation_cap;
    let burst = scenario.escalation_burst_size;
    let mut esc_cap = EscalationCap::new(cap);
    let mut l0_reflexes = 0u64;

    for i in 0..burst {
        let mut ticket = RthTicket::new(i as u64, 1, 0, 150_000_000);
        match esc_cap.try_acquire() {
            EscalationGrant::Accepted => {}
            EscalationGrant::DeniedFallbackReflex => {
                let (next_t, eff) = transition(
                    &ticket,
                    TicketInput::FirstResponseAttempt {
                        epoch: 1,
                        source: ResponseSource::L0Reflex,
                        at_ns: 1_000_000,
                    },
                );
                ticket = next_t;
                if matches!(eff, TransitionEffect::AppliedFirstResponse { .. })
                    && ticket.first_response_winner() == ResponseSource::L0Reflex
                {
                    l0_reflexes += 1;
                }
            }
        }
    }

    let expected_accepted = cap.min(burst) as u64;
    let expected_denied = burst.saturating_sub(cap) as u64;
    let counters = EdgeCounters {
        escalations_accepted: esc_cap.accepted,
        escalations_denied: esc_cap.denied,
        escalations_high_water: esc_cap.high_water,
        escalation_cap: cap,
        l0_reflexes,
        ..EdgeCounters::default()
    };

    let passed = esc_cap.accepted == expected_accepted
        && esc_cap.denied == expected_denied
        && l0_reflexes == expected_denied
        && esc_cap.high_water <= cap;

    build_specialized_outcome(
        scenario,
        seed,
        counters,
        vec![
            InvariantVerdict {
                id: "I4".to_string(),
                passed: esc_cap.high_water <= cap,
                harness: "sim".to_string(),
                detail: format!("escalation high_water={} <= cap={cap}", esc_cap.high_water),
            },
            InvariantVerdict {
                id: "BP_ESCALATION".to_string(),
                passed,
                harness: "sim".to_string(),
                detail: format!(
                    "burst={burst}, accepted={} (exp {expected_accepted}), denied={} (exp {expected_denied}), l0_reflexes={l0_reflexes}",
                    esc_cap.accepted, esc_cap.denied
                ),
            },
        ],
    )
}

fn run_bp_l1_to_l2(scenario: &Scenario, seed: u64) -> SimOutcome {
    let slots = scenario.l2_slots;
    let burst = scenario.l2_burst_size;
    let mut pool = L2SlotPool::new(slots);
    let mut hold_responses = 0u64;

    for i in 0..burst {
        match pool.try_acquire() {
            L2Acquire::Acquired { .. } => {}
            L2Acquire::BusyHold => {
                let dec = L1Decision::Solve {
                    hold: true,
                    decode_tokens: 12,
                };
                if matches!(dec, L1Decision::Solve { hold: true, .. }) {
                    let ticket = RthTicket::new(i as u64, 1, 0, 150_000_000);
                    let (_, eff) = transition(
                        &ticket,
                        TicketInput::FirstResponseAttempt {
                            epoch: 1,
                            source: ResponseSource::L1Hold,
                            at_ns: 40_000_000,
                        },
                    );
                    if matches!(eff, TransitionEffect::AppliedFirstResponse { .. }) {
                        hold_responses += 1;
                    }
                }
            }
        }
    }

    let expected_acquired = slots.min(burst) as u64;
    let expected_busy = burst.saturating_sub(slots) as u64;
    let counters = EdgeCounters {
        l2_acquired: pool.acquired,
        l2_busy: pool.busy,
        l1_hold_responses: hold_responses,
        l2_high_water: pool.high_water,
        l2_slots: slots,
        ..EdgeCounters::default()
    };

    let passed = pool.acquired == expected_acquired
        && pool.busy == expected_busy
        && hold_responses == expected_busy
        && pool.high_water <= slots;

    build_specialized_outcome(
        scenario,
        seed,
        counters,
        vec![
            InvariantVerdict {
                id: "I4".to_string(),
                passed: pool.high_water <= slots,
                harness: "sim".to_string(),
                detail: format!("l2 high_water={} <= slots={slots}", pool.high_water),
            },
            InvariantVerdict {
                id: "BP_L1_TO_L2".to_string(),
                passed,
                harness: "sim".to_string(),
                detail: format!(
                    "burst={burst}, acquired={}, busy={}, hold_responses={hold_responses}",
                    pool.acquired, pool.busy
                ),
            },
        ],
    )
}

fn run_bp_l2_to_l3(scenario: &Scenario, seed: u64) -> SimOutcome {
    // Sustained 20 escalations/sec over 10 seconds = 200 attempts against 2/sec + burst 4 budget.
    let duration_ns = 10_000_000_000u64;
    let attempts = scenario.num_goals.max(50);
    let step_ns = duration_ns / attempts;
    let mut bucket = L3TokenBucket::new(scenario.l3_bucket_cap, scenario.l3_refill_per_sec, 0);

    let mut now_ns = 0u64;
    for _ in 0..attempts {
        let _ = bucket.try_consume(now_ns);
        now_ns += step_ns;
    }

    let budget_ceiling = bucket.max_allowed_over_ns(now_ns);
    let counters = EdgeCounters {
        l3_allowed: bucket.allowed,
        l3_throttled: bucket.throttled,
        ..EdgeCounters::default()
    };

    let passed = bucket.allowed <= budget_ceiling && bucket.throttled > 0 && bucket.allowed > 0;
    build_specialized_outcome(
        scenario,
        seed,
        counters,
        vec![
            InvariantVerdict {
                id: "I6".to_string(),
                passed: bucket.allowed <= budget_ceiling,
                harness: "sim".to_string(),
                detail: format!(
                    "l3_allowed={} <= budget_ceiling={budget_ceiling}",
                    bucket.allowed
                ),
            },
            InvariantVerdict {
                id: "BP_L2_TO_L3".to_string(),
                passed,
                harness: "sim".to_string(),
                detail: format!(
                    "attempts={attempts}, allowed={}, throttled={}, ceiling={budget_ceiling}",
                    bucket.allowed, bucket.throttled
                ),
            },
        ],
    )
}

fn run_bp_steering(scenario: &Scenario, seed: u64) -> SimOutcome {
    let mut rng = Xoshiro256StarStar::seed_from_u64(seed);
    let mut policy = SteeringPolicy::default();
    let mut ticket = RthTicket::new(1, 5, 0, 150_000_000);
    let cas_word = FirstResponseWord::new(5);

    let total = scenario.num_goals.max(30);
    let mut stale_rejects_ticket = 0u64;
    let mut ttl_rejects_ticket = 0u64;
    let mut accepted_ticket = 0u64;
    let mut agreement = true;

    for i in 0..total {
        let now_ns = 1_000_000_000 + i * 10_000_000;
        let (dir_epoch, issued_ns, ttl_ns) = match i % 3 {
            // Stale epoch (< 5)
            0 => {
                let stale_ep = (rng.next_u64() % 5) as u32;
                (stale_ep, now_ns, 50_000_000)
            }
            // Current epoch, expired TTL
            1 => (5, now_ns.saturating_sub(100_000_000), 20_000_000),
            // Current epoch, valid TTL
            _ => (5, now_ns.saturating_sub(5_000_000), 50_000_000),
        };

        let pv = policy.evaluate(ticket.epoch, dir_epoch, issued_ns, ttl_ns, now_ns);
        let (next_t, eff) = transition(
            &ticket,
            TicketInput::Steering {
                epoch: dir_epoch,
                issued_ns,
                ttl_ns,
                now_ns,
            },
        );
        ticket = next_t;

        match (pv, eff) {
            (SteeringVerdict::DroppedStaleEpoch, TransitionEffect::RejectedStaleEpoch { .. }) => {
                stale_rejects_ticket += 1;
                if cas_word.try_apply_steering(dir_epoch).is_ok() {
                    agreement = false;
                }
            }
            (SteeringVerdict::DroppedExpiredTtl, TransitionEffect::RejectedExpiredTtl) => {
                ttl_rejects_ticket += 1;
            }
            (SteeringVerdict::Accepted, TransitionEffect::AppliedSteering { .. }) => {
                accepted_ticket += 1;
                if cas_word.try_apply_steering(dir_epoch).is_err() {
                    agreement = false;
                }
            }
            _ => agreement = false,
        }
    }

    let counters = EdgeCounters {
        steering_accepted: policy.accepted,
        steering_stale_dropped: policy.stale_epoch_dropped,
        steering_ttl_dropped: policy.expired_ttl_dropped,
        stale_epoch_rejects: stale_rejects_ticket,
        ..EdgeCounters::default()
    };

    let passed = agreement
        && policy.stale_epoch_dropped > 0
        && policy.expired_ttl_dropped > 0
        && policy.accepted > 0
        && stale_rejects_ticket == policy.stale_epoch_dropped
        && ttl_rejects_ticket == policy.expired_ttl_dropped
        && accepted_ticket == policy.accepted;

    build_specialized_outcome(
        scenario,
        seed,
        counters,
        vec![
            InvariantVerdict {
                id: "I3".to_string(),
                passed: agreement && stale_rejects_ticket == policy.stale_epoch_dropped,
                harness: "sim".to_string(),
                detail: format!("stale_rejected={stale_rejects_ticket}, agreement={agreement}"),
            },
            InvariantVerdict {
                id: "BP_STEERING".to_string(),
                passed,
                harness: "sim".to_string(),
                detail: format!(
                    "accepted={}, stale_dropped={}, ttl_dropped={}",
                    policy.accepted, policy.stale_epoch_dropped, policy.expired_ttl_dropped
                ),
            },
        ],
    )
}

fn run_flapping_gate(scenario: &Scenario, seed: u64) -> SimOutcome {
    let mut rng = Xoshiro256StarStar::seed_from_u64(seed);
    let mut gate = GateController::new(false, GateConfig::default());

    let duration_ns = scenario.flapping_duration_secs.max(60) * 1_000_000_000;
    let step_ns = scenario.flapping_interval_ms.max(1) * 1_000_000;
    let mut flip_times = Vec::new();
    let mut now_ns = 0u64;

    // Combine adversarial rapid toggling + sustained hold phases so flips actually attempt to trigger
    // frequently while trying to break the 6/min cap.
    while now_ns <= duration_ns {
        let phase_ms = (now_ns / 1_000_000) % 2_000;
        let desired = if phase_ms < 700 {
            // Sustained opposite signal long enough to pass 500ms debounce!
            (now_ns / 2_000_000_000).is_multiple_of(2)
        } else {
            // Rapid adversarial flapping!
            rng.bernoulli(0.5)
        };
        if let GateTransition::Flipped { at_ns, .. } = gate.update_bool(desired, now_ns) {
            flip_times.push(at_ns);
        }
        now_ns += step_ns;
    }

    // Independent sliding 60-second window verification over EVERY recorded flip timestamp.
    let mut max_in_any_60s_window = 0usize;
    let mut left = 0usize;
    for right in 0..flip_times.len() {
        while flip_times[right].saturating_sub(flip_times[left]) > 60_000_000_000 {
            left += 1;
        }
        let count = right - left + 1;
        if count > max_in_any_60s_window {
            max_in_any_60s_window = count;
        }
    }

    let counters = EdgeCounters {
        gate_flips_total: gate.total_flips,
        gate_flips_suppressed: gate.suppressed_flips,
        gate_max_flips_per_min: max_in_any_60s_window,
        ..EdgeCounters::default()
    };

    let passed = max_in_any_60s_window <= MAX_FLIPS_PER_MIN
        && gate.peak_flips_per_min <= MAX_FLIPS_PER_MIN
        && gate.suppressed_flips > 0;

    build_specialized_outcome(
        scenario,
        seed,
        counters,
        vec![InvariantVerdict {
            id: "I7".to_string(),
            passed,
            harness: "sim".to_string(),
            detail: format!(
                "max_flips_in_any_60s={max_in_any_60s_window} <= {MAX_FLIPS_PER_MIN}, total_flips={}, suppressed={}",
                gate.total_flips, gate.suppressed_flips
            ),
        }],
    )
}

fn run_l0_overrun(scenario: &Scenario, seed: u64) -> SimOutcome {
    let mut rng = Xoshiro256StarStar::seed_from_u64(seed);
    let mut policy = L0OverrunPolicy::new(scenario.l0_hz, 5);
    let base_period = l0_period_ns(scenario.l0_hz);
    let ticks = scenario.num_goals.max(60);
    let mut min_hz = policy.effective_hz;

    for i in 0..ticks {
        // Inject heavy overruns on first 30 ticks, then healthy ticks to observe recovery.
        let actual_ns = if i < 30 {
            base_period * 2 + (rng.next_u64() % base_period)
        } else {
            base_period / 4
        };
        let action = policy.record_tick(actual_ns);
        if action.effective_hz < min_hz {
            min_hz = action.effective_hz;
        }
    }

    let counters = EdgeCounters {
        l0_ticks: ticks,
        l0_overruns: policy.overruns,
        l0_ticks_skipped: policy.ticks_skipped,
        l0_rate_halvings: policy.rate_halvings,
        l0_effective_hz_min: min_hz,
        ..EdgeCounters::default()
    };

    let passed = policy.overruns > 0
        && policy.ticks_skipped > 0
        && policy.rate_halvings > 0
        && min_hz < scenario.l0_hz;

    build_specialized_outcome(
        scenario,
        seed,
        counters,
        vec![InvariantVerdict {
            id: "L0_OVERRUN_POLICY".to_string(),
            passed,
            harness: "sim".to_string(),
            detail: format!(
                "overruns={}, ticks_skipped={}, halvings={}, min_hz={} (base {})",
                policy.overruns, policy.ticks_skipped, policy.rate_halvings, min_hz, scenario.l0_hz
            ),
        }],
    )
}

fn build_specialized_outcome(
    scenario: &Scenario,
    seed: u64,
    counters: EdgeCounters,
    invariants: Vec<InvariantVerdict>,
) -> SimOutcome {
    SimOutcome {
        scenario_name: scenario.name.clone(),
        scenario_digest: scenario.digest_hex(),
        seed,
        deadline_ms: scenario.deadline_ms,
        latency_model: scenario.latency.label(),
        latency_source: scenario.latency.source(),
        l1_wake: scenario.l1_wake,
        goals_total: scenario.num_goals,
        reflex_count: counters.l0_reflexes,
        reflex_rate: 0.0,
        corrections: 0,
        aborts: 0,
        tokens_saved: 0,
        first_response_latency: LatencySummary::default(),
        counters,
        invariants,
    }
}
