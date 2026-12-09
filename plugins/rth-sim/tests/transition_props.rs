//! Property tests (`proptest`) enforcing invariant **I3**:
//! - No stale epoch is ever applied.
//! - Epochs advance strictly monotonically.
//! - At most one first response is ever applied per `(goal, epoch)`.
//! - At most one correction/follow-up is ever applied per `(goal, epoch)`, and only after a
//!   non-terminal first response for that same epoch.
//! - Pure `transition()` and lock-free `FirstResponseWord` stay in exact agreement.

use std::collections::HashMap;

use alex_rth_sim::rth_core::ticket::{
    FirstResponseWord, ResponseSource, RthTicket, TicketInput, TransitionEffect, transition,
};
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum GenOp {
    NewEpoch {
        delta: i8,
    },
    FirstResponse {
        epoch_delta: i8,
        source_idx: u8,
    },
    FollowUp {
        epoch_delta: i8,
        is_l2: bool,
    },
    Silence {
        epoch_delta: i8,
    },
    Steering {
        epoch_delta: i8,
        age_ms: u64,
        ttl_ms: u64,
    },
}

fn arb_op() -> impl Strategy<Value = GenOp> {
    prop_oneof![
        (-2i8..=3i8).prop_map(|delta| GenOp::NewEpoch { delta }),
        (-2i8..=2i8, 0u8..=6u8).prop_map(|(epoch_delta, source_idx)| GenOp::FirstResponse {
            epoch_delta,
            source_idx,
        }),
        (-2i8..=2i8, any::<bool>())
            .prop_map(|(epoch_delta, is_l2)| GenOp::FollowUp { epoch_delta, is_l2 }),
        (-2i8..=2i8).prop_map(|epoch_delta| GenOp::Silence { epoch_delta }),
        (-2i8..=2i8, 0u64..=100u64, 0u64..=80u64).prop_map(|(epoch_delta, age_ms, ttl_ms)| {
            GenOp::Steering {
                epoch_delta,
                age_ms,
                ttl_ms,
            }
        }),
    ]
}

fn source_from_idx(idx: u8) -> ResponseSource {
    match idx {
        0 => ResponseSource::None,
        1 => ResponseSource::L0Reflex,
        2 => ResponseSource::L1Solve,
        3 => ResponseSource::L1Hold,
        4 => ResponseSource::L2Solve,
        5 => ResponseSource::WatchdogReflex,
        _ => ResponseSource::Silenced,
    }
}

fn apply_epoch_delta(cur: u32, delta: i8) -> u32 {
    if delta < 0 {
        cur.saturating_sub(delta.unsigned_abs() as u32)
    } else {
        cur.saturating_add(delta as u32)
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn prop_i3_no_stale_epoch_and_at_most_one_response_per_goal_epoch(
        goal_id in 1u64..=10_000,
        ops in prop::collection::vec(arb_op(), 1..=120),
    ) {
        let mut ticket = RthTicket::new(goal_id, 1, 0, 150_000_000);
        let cas = FirstResponseWord::new(1);

        let mut first_count_by_epoch: HashMap<u32, u32> = HashMap::new();
        let mut followup_count_by_epoch: HashMap<u32, u32> = HashMap::new();
        let mut winner_by_epoch: HashMap<u32, ResponseSource> = HashMap::new();
        let mut now_ns = 1_000_000u64;

        for op in ops {
            now_ns = now_ns.saturating_add(5_000_000);
            let cur_ep = ticket.epoch;
            let input = match op {
                GenOp::NewEpoch { delta } => TicketInput::NewEpoch {
                    epoch: apply_epoch_delta(cur_ep, delta),
                    t_ingress_ns: now_ns,
                    deadline_ns: now_ns + 150_000_000,
                },
                GenOp::FirstResponse { epoch_delta, source_idx } => {
                    TicketInput::FirstResponseAttempt {
                        epoch: apply_epoch_delta(cur_ep, epoch_delta),
                        source: source_from_idx(source_idx),
                        at_ns: now_ns,
                    }
                }
                GenOp::FollowUp { epoch_delta, is_l2 } => TicketInput::FollowUpAttempt {
                    epoch: apply_epoch_delta(cur_ep, epoch_delta),
                    source: if is_l2 { ResponseSource::L2Solve } else { ResponseSource::L1Solve },
                    at_ns: now_ns,
                },
                GenOp::Silence { epoch_delta } => TicketInput::SilenceAbort {
                    epoch: apply_epoch_delta(cur_ep, epoch_delta),
                    at_ns: now_ns,
                },
                GenOp::Steering { epoch_delta, age_ms, ttl_ms } => {
                    let age_ns = age_ms * 1_000_000;
                    TicketInput::Steering {
                        epoch: apply_epoch_delta(cur_ep, epoch_delta),
                        issued_ns: now_ns.saturating_sub(age_ns),
                        ttl_ns: ttl_ms * 1_000_000,
                        now_ns,
                    }
                }
            };

            let prev = ticket;
            let (next, eff) = transition(&ticket, input);
            ticket = next;

            // Epoch is strictly monotonic.
            prop_assert!(ticket.epoch >= prev.epoch);

            // Check stale-epoch rejection and per-epoch response counts.
            match input {
                TicketInput::NewEpoch { epoch, .. } => {
                    let cas_res = cas.advance_epoch(epoch);
                    if epoch <= prev.epoch {
                        prop_assert!(
                            matches!(eff, TransitionEffect::RejectedStaleEpoch { .. }),
                            "expected RejectedStaleEpoch, got {:?}",
                            eff
                        );
                        prop_assert_eq!(ticket, prev);
                        prop_assert!(cas_res.is_err());
                    } else {
                        prop_assert_eq!(
                            eff,
                            TransitionEffect::AdvancedEpoch {
                                old_epoch: prev.epoch,
                                new_epoch: epoch
                            }
                        );
                        prop_assert_eq!(ticket.epoch, epoch);
                        prop_assert!(cas_res.is_ok());
                    }
                }

                TicketInput::FirstResponseAttempt { epoch, source, .. } => {
                    let cas_res = cas.try_claim_first_response(epoch, source);
                    if epoch != prev.epoch {
                        prop_assert!(
                            matches!(eff, TransitionEffect::RejectedStaleEpoch { .. }),
                            "expected RejectedStaleEpoch, got {:?}",
                            eff
                        );
                        prop_assert_eq!(ticket, prev);
                        prop_assert!(cas_res.is_err());
                    } else if let TransitionEffect::AppliedFirstResponse {
                        source: applied_src,
                        epoch: applied_ep,
                        ..
                    } = eff
                    {
                        prop_assert_eq!(applied_ep, prev.epoch);
                        prop_assert!(cas_res.is_ok());
                        let c = first_count_by_epoch.entry(applied_ep).or_insert(0);
                        *c += 1;
                        prop_assert_eq!(*c, 1, "more than one first response for epoch {}", applied_ep);
                        winner_by_epoch.insert(applied_ep, applied_src);
                    } else {
                        prop_assert!(cas_res.is_err());
                        prop_assert_eq!(ticket, prev);
                    }
                }

                TicketInput::SilenceAbort { epoch, .. } => {
                    let cas_res = cas.try_claim_first_response(epoch, ResponseSource::Silenced);
                    if epoch != prev.epoch {
                        prop_assert!(
                            matches!(eff, TransitionEffect::RejectedStaleEpoch { .. }),
                            "expected RejectedStaleEpoch, got {:?}",
                            eff
                        );
                        prop_assert_eq!(ticket, prev);
                        prop_assert!(cas_res.is_err());
                    } else if let TransitionEffect::AppliedFirstResponse { epoch: applied_ep, .. } = eff {
                        prop_assert!(cas_res.is_ok());
                        let c = first_count_by_epoch.entry(applied_ep).or_insert(0);
                        *c += 1;
                        prop_assert_eq!(*c, 1);
                        winner_by_epoch.insert(applied_ep, ResponseSource::Silenced);
                    } else {
                        prop_assert!(cas_res.is_err());
                    }
                }

                TicketInput::FollowUpAttempt { epoch, source, .. } => {
                    let cas_res = cas.try_apply_follow_up(epoch, source);
                    if epoch != prev.epoch {
                        prop_assert!(
                            matches!(eff, TransitionEffect::RejectedStaleEpoch { .. }),
                            "expected RejectedStaleEpoch, got {:?}",
                            eff
                        );
                        prop_assert_eq!(ticket, prev);
                        prop_assert!(cas_res.is_err());
                    } else {
                        match eff {
                            TransitionEffect::AppliedCorrection { epoch: applied_ep, .. } => {
                                prop_assert!(cas_res.is_ok());
                                let w = winner_by_epoch.get(&applied_ep).copied().unwrap_or(ResponseSource::None);
                                prop_assert!(w.is_reflex(), "correction applied without reflex winner: {:?}", w);
                                let c = followup_count_by_epoch.entry(applied_ep).or_insert(0);
                                *c += 1;
                                prop_assert_eq!(*c, 1);
                            }
                            TransitionEffect::AppliedFollowUp { epoch: applied_ep, .. } => {
                                prop_assert!(cas_res.is_ok());
                                let w = winner_by_epoch.get(&applied_ep).copied().unwrap_or(ResponseSource::None);
                                prop_assert_eq!(w, ResponseSource::L1Hold);
                                let c = followup_count_by_epoch.entry(applied_ep).or_insert(0);
                                *c += 1;
                                prop_assert_eq!(*c, 1);
                            }
                            _ => {
                                prop_assert!(cas_res.is_err());
                                prop_assert_eq!(ticket, prev);
                            }
                        }
                    }
                }

                TicketInput::Steering { epoch, issued_ns, ttl_ns, now_ns: ts } => {
                    if epoch != prev.epoch {
                        prop_assert!(
                            matches!(eff, TransitionEffect::RejectedStaleEpoch { .. }),
                            "expected RejectedStaleEpoch, got {:?}",
                            eff
                        );
                        prop_assert_eq!(ticket, prev);
                    } else if ts > issued_ns.saturating_add(ttl_ns) {
                        prop_assert_eq!(eff, TransitionEffect::RejectedExpiredTtl);
                        prop_assert_eq!(ticket, prev);
                    } else {
                        prop_assert!(
                            matches!(eff, TransitionEffect::AppliedSteering { .. }),
                            "expected AppliedSteering, got {:?}",
                            eff
                        );
                        prop_assert!(cas.try_apply_steering(epoch).is_ok());
                    }
                }
            }

            // Packed atomic word matches pure ticket state on every single step!
            let packed = cas.load();
            prop_assert_eq!(packed.epoch, ticket.epoch);
            prop_assert_eq!(packed.winner, ticket.first_response_winner());
        }
    }
}
