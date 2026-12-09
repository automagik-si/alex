//! Bounded concurrency model checking under `loom` verifying invariant **I5**:
//! - First-response CAS (`FirstResponseWord`) has strictly at most one winner per `(goal, epoch)`.
//! - Epoch advancement atomically rejects all stale-epoch CAS attempts.
//! - Follow-up / correction CAS has strictly at most one winner.
//! - `TripleBuffer` has zero data races, zero torn reads, and monotonic frame ordering.
//! - `KeyedMailbox` has zero torn reads, zero lost latest updates, and `high_water <= capacity`.
//!
//! Run with:
//! `RUSTFLAGS="--cfg loom" cargo test -p alex-rth-sim --test loom_cas`

#![cfg(loom)]

use alex_rth_sim::rth_core::mailbox::{KeyedMailbox, MailboxEntry};
use alex_rth_sim::rth_core::ticket::{CasReject, FirstResponseWord, ResponseSource};
use alex_rth_sim::rth_core::triple::TripleBuffer;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_first_response_cas_single_winner() {
    loom::model(|| {
        let word = Arc::new(FirstResponseWord::new(1));
        let w1 = Arc::clone(&word);
        let w2 = Arc::clone(&word);

        let t1 = thread::spawn(move || w1.try_claim_first_response(1, ResponseSource::L1Solve));
        let t2 =
            thread::spawn(move || w2.try_claim_first_response(1, ResponseSource::WatchdogReflex));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();

        let wins = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(wins, 1, "exactly one thread must win first-response CAS");

        let final_state = word.load();
        if r1.is_ok() {
            assert_eq!(final_state.winner, ResponseSource::L1Solve);
            assert_eq!(
                r2,
                Err(CasReject::AlreadyClaimed {
                    winner: ResponseSource::L1Solve
                })
            );
        } else {
            assert_eq!(final_state.winner, ResponseSource::WatchdogReflex);
            assert_eq!(
                r1,
                Err(CasReject::AlreadyClaimed {
                    winner: ResponseSource::WatchdogReflex
                })
            );
        }
    });
}

#[test]
fn loom_first_response_cas_epoch_advance_rejects_stale() {
    loom::model(|| {
        let word = Arc::new(FirstResponseWord::new(1));
        let w_l1 = Arc::clone(&word);
        let w_wd = Arc::clone(&word);
        let w_ep = Arc::clone(&word);

        let t_l1 = thread::spawn(move || w_l1.try_claim_first_response(1, ResponseSource::L1Solve));
        let t_wd =
            thread::spawn(move || w_wd.try_claim_first_response(1, ResponseSource::WatchdogReflex));
        let t_ep = thread::spawn(move || w_ep.advance_epoch(2));

        let r_l1 = t_l1.join().unwrap();
        let r_wd = t_wd.join().unwrap();
        let r_ep = t_ep.join().unwrap();

        // Epoch advance 1 -> 2 must always succeed.
        assert!(r_ep.is_ok());
        // At most one thread can have won epoch 1 before epoch advanced to 2.
        let ep1_wins = usize::from(r_l1.is_ok()) + usize::from(r_wd.is_ok());
        assert!(
            ep1_wins <= 1,
            "at most one epoch-1 winner allowed, got {ep1_wins}"
        );

        // After epoch 2 is active, any stale epoch-1 claim MUST be rejected.
        let stale = word.try_claim_first_response(1, ResponseSource::L0Reflex);
        assert_eq!(stale, Err(CasReject::StaleEpoch { current: 2, got: 1 }));
    });
}

#[test]
fn loom_follow_up_correction_single_winner() {
    loom::model(|| {
        let word = Arc::new(FirstResponseWord::new(1));
        assert!(
            word.try_claim_first_response(1, ResponseSource::WatchdogReflex)
                .is_ok()
        );

        let w1 = Arc::clone(&word);
        let w2 = Arc::clone(&word);
        let t1 = thread::spawn(move || w1.try_apply_follow_up(1, ResponseSource::L1Solve));
        let t2 = thread::spawn(move || w2.try_apply_follow_up(1, ResponseSource::L2Solve));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let wins = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(wins, 1, "exactly one correction may succeed after reflex");

        let final_state = word.load();
        assert!(final_state.corrected);
        assert!(final_state.closed);
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CheckedFrame {
    seq: u64,
    check: u64,
}

impl CheckedFrame {
    const fn new(seq: u64) -> Self {
        Self {
            seq,
            check: seq ^ 0xA5A5_5A5A_1234_5678,
        }
    }

    fn assert_valid(self) {
        assert_eq!(
            self.check,
            self.seq ^ 0xA5A5_5A5A_1234_5678,
            "torn frame read!"
        );
    }
}

#[test]
fn loom_triple_buffer_no_races_or_torn_reads() {
    loom::model(|| {
        let (mut prod, mut cons) = TripleBuffer::new(CheckedFrame::new(0));

        let producer = thread::spawn(move || {
            prod.publish(CheckedFrame::new(1));
            prod.publish(CheckedFrame::new(2));
            prod.stats()
        });

        let mut last_seq = 0u64;
        for _ in 0..2 {
            if let Some(frame) = cons.try_read_latest() {
                frame.assert_valid();
                assert!(frame.seq >= last_seq, "frame seq regressed");
                last_seq = frame.seq;
            }
        }

        let stats = producer.join().unwrap();
        if let Some(frame) = cons.try_read_latest() {
            frame.assert_valid();
            assert!(frame.seq >= last_seq);
            last_seq = frame.seq;
        }
        // Final state must have observed the latest frame (seq 2).
        assert_eq!(last_seq, 2);
        assert_eq!(stats.frames_published, 2);
    });
}

#[test]
fn loom_keyed_mailbox_coalescing_no_torn_reads_no_lost_latest() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(|| {
        let (mut prod, mut cons) = KeyedMailbox::new(2);

        let producer = thread::spawn(move || {
            prod.publish(MailboxEntry {
                key: 0,
                goal_id: 100,
                epoch: 1,
                kind: 10,
                t_ns: 100 ^ 0xDEAD_BEEF,
            });
            prod.publish(MailboxEntry {
                key: 0,
                goal_id: 200,
                epoch: 2,
                kind: 20,
                t_ns: 200 ^ 0xDEAD_BEEF,
            });
            prod.stats()
        });

        let mut last_key0 = 0u64;
        let verify = |e: MailboxEntry, k0: &mut u64| {
            assert_eq!(e.key, 0);
            assert_eq!(e.t_ns, e.goal_id ^ 0xDEAD_BEEF, "torn mailbox entry!");
            assert_eq!((e.kind as u64) * 10, e.goal_id, "torn epoch/kind word!");
            assert!(e.goal_id >= *k0, "key 0 regressed");
            *k0 = e.goal_id;
        };

        if let Some(e) = cons.try_pop() {
            verify(e, &mut last_key0);
        }

        let stats = producer.join().unwrap();

        while let Some(e) = cons.try_pop() {
            verify(e, &mut last_key0);
        }

        assert_eq!(last_key0, 200, "lost latest update for key 0");
        assert!(stats.high_water <= stats.capacity);
    });
}

#[test]
fn loom_keyed_mailbox_two_keys_bounded_ring() {
    loom::model(|| {
        let (mut prod, mut cons) = KeyedMailbox::new(2);

        let producer = thread::spawn(move || {
            prod.publish(MailboxEntry {
                key: 0,
                goal_id: 100,
                epoch: 1,
                kind: 10,
                t_ns: 100 ^ 0xDEAD_BEEF,
            });
            prod.publish(MailboxEntry {
                key: 1,
                goal_id: 300,
                epoch: 3,
                kind: 30,
                t_ns: 300 ^ 0xDEAD_BEEF,
            });
            prod.stats()
        });

        let mut seen0 = false;
        let mut seen1 = false;
        let verify = |e: MailboxEntry, s0: &mut bool, s1: &mut bool| {
            assert_eq!(e.t_ns, e.goal_id ^ 0xDEAD_BEEF, "torn mailbox entry!");
            assert_eq!((e.kind as u64) * 10, e.goal_id, "torn epoch/kind word!");
            match e.key {
                0 => {
                    assert_eq!(e.goal_id, 100);
                    *s0 = true;
                }
                1 => {
                    assert_eq!(e.goal_id, 300);
                    *s1 = true;
                }
                other => panic!("unexpected key {other}"),
            }
        };

        if let Some(e) = cons.try_pop() {
            verify(e, &mut seen0, &mut seen1);
        }

        let stats = producer.join().unwrap();
        while let Some(e) = cons.try_pop() {
            verify(e, &mut seen0, &mut seen1);
        }

        assert!(seen0, "lost key 0 update");
        assert!(seen1, "lost key 1 update");
        assert!(stats.high_water <= stats.capacity);
    });
}
