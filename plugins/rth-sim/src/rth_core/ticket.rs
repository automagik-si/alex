//! Ticket state machine (`transition`) and packed `AtomicU64` first-response CAS word.
//!
//! Enforces:
//! - **I2**: At most one first response per `(goal, epoch)` (by deadline + slack in runtime).
//! - **I3**: No result applied for a stale epoch; monotonic epoch progression.
//! - **I5**: Lock-free single-winner CAS state word verified under `loom`.

use serde::{Deserialize, Serialize};

use crate::rth_core::atomic::{AtomicU64, Ordering};

/// Winner of a ticket's first-response race.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ResponseSource {
    None = 0,
    L0Reflex = 1,
    L1Solve = 2,
    L1Hold = 3,
    L2Solve = 4,
    WatchdogReflex = 5,
    Silenced = 6,
}

impl ResponseSource {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::L0Reflex),
            2 => Some(Self::L1Solve),
            3 => Some(Self::L1Hold),
            4 => Some(Self::L2Solve),
            5 => Some(Self::WatchdogReflex),
            6 => Some(Self::Silenced),
            _ => None,
        }
    }

    /// True if this first response was a reflex that may later be corrected by L1/L2.
    #[inline]
    pub const fn is_reflex(self) -> bool {
        matches!(self, Self::L0Reflex | Self::WatchdogReflex)
    }

    /// True if a subsequent L1/L2 follow-up or correction is permitted on the same epoch.
    #[inline]
    pub const fn allows_follow_up(self) -> bool {
        matches!(self, Self::L0Reflex | Self::WatchdogReflex | Self::L1Hold)
    }

    /// True if claiming this source immediately closes the epoch without follow-up.
    #[inline]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::L1Solve | Self::L2Solve | Self::Silenced)
    }
}

/// Lifecycle state of an [`RthTicket`] for its current epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketState {
    Pending,
    FirstResponded {
        winner: ResponseSource,
        at_ns: u64,
    },
    Completed {
        winner: ResponseSource,
        corrected: bool,
        first_ns: u64,
        final_ns: u64,
    },
}

/// Pure ticket record representing a goal and its active epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RthTicket {
    pub goal_id: u64,
    pub epoch: u32,
    pub t_ingress_ns: u64,
    pub deadline_ns: u64,
    pub state: TicketState,
    pub steering_rev: u32,
}

impl RthTicket {
    #[inline]
    pub const fn new(goal_id: u64, epoch: u32, t_ingress_ns: u64, deadline_ns: u64) -> Self {
        Self {
            goal_id,
            epoch,
            t_ingress_ns,
            deadline_ns,
            state: TicketState::Pending,
            steering_rev: 0,
        }
    }

    #[inline]
    pub const fn first_response_winner(&self) -> ResponseSource {
        match self.state {
            TicketState::Pending => ResponseSource::None,
            TicketState::FirstResponded { winner, .. } | TicketState::Completed { winner, .. } => {
                winner
            }
        }
    }
}

/// Input event fed to the pure [`transition`] function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketInput {
    NewEpoch {
        epoch: u32,
        t_ingress_ns: u64,
        deadline_ns: u64,
    },
    FirstResponseAttempt {
        epoch: u32,
        source: ResponseSource,
        at_ns: u64,
    },
    FollowUpAttempt {
        epoch: u32,
        source: ResponseSource,
        at_ns: u64,
    },
    SilenceAbort {
        epoch: u32,
        at_ns: u64,
    },
    Steering {
        epoch: u32,
        issued_ns: u64,
        ttl_ns: u64,
        now_ns: u64,
    },
}

/// Side-effect classification returned by [`transition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionEffect {
    AdvancedEpoch {
        old_epoch: u32,
        new_epoch: u32,
    },
    AppliedFirstResponse {
        source: ResponseSource,
        goal_id: u64,
        epoch: u32,
        at_ns: u64,
    },
    AppliedCorrection {
        source: ResponseSource,
        goal_id: u64,
        epoch: u32,
        at_ns: u64,
    },
    AppliedFollowUp {
        source: ResponseSource,
        goal_id: u64,
        epoch: u32,
        at_ns: u64,
    },
    AppliedSteering {
        goal_id: u64,
        epoch: u32,
        rev: u32,
    },
    RejectedStaleEpoch {
        got: u32,
        current: u32,
    },
    RejectedDuplicateFirstResponse {
        existing: ResponseSource,
        attempted: ResponseSource,
    },
    RejectedInvalidSource,
    RejectedAlreadyCompleted,
    RejectedNoFirstResponseYet,
    RejectedExpiredTtl,
}

/// Pure, deterministic ticket state transition function.
///
/// Guarantees:
/// - Epoch is strictly monotonic (`NewEpoch` with `epoch <= current` is rejected).
/// - Every non-`NewEpoch` input with `epoch != current` is rejected without mutating state.
/// - At most one [`TransitionEffect::AppliedFirstResponse`] is ever emitted per `(goal_id, epoch)`.
/// - At most one [`TransitionEffect::AppliedCorrection`] is ever emitted per `(goal_id, epoch)`,
///   and only after a reflex won the first response for that same epoch.
pub fn transition(ticket: &RthTicket, input: TicketInput) -> (RthTicket, TransitionEffect) {
    match input {
        TicketInput::NewEpoch {
            epoch,
            t_ingress_ns,
            deadline_ns,
        } => {
            if epoch <= ticket.epoch {
                return (
                    *ticket,
                    TransitionEffect::RejectedStaleEpoch {
                        got: epoch,
                        current: ticket.epoch,
                    },
                );
            }
            let next = RthTicket {
                goal_id: ticket.goal_id,
                epoch,
                t_ingress_ns,
                deadline_ns,
                state: TicketState::Pending,
                steering_rev: ticket.steering_rev,
            };
            (
                next,
                TransitionEffect::AdvancedEpoch {
                    old_epoch: ticket.epoch,
                    new_epoch: epoch,
                },
            )
        }

        TicketInput::FirstResponseAttempt {
            epoch,
            source,
            at_ns,
        } => {
            if epoch != ticket.epoch {
                return (
                    *ticket,
                    TransitionEffect::RejectedStaleEpoch {
                        got: epoch,
                        current: ticket.epoch,
                    },
                );
            }
            if source == ResponseSource::None {
                return (*ticket, TransitionEffect::RejectedInvalidSource);
            }
            match ticket.state {
                TicketState::Pending => {
                    let next_state = if source.is_terminal() {
                        TicketState::Completed {
                            winner: source,
                            corrected: false,
                            first_ns: at_ns,
                            final_ns: at_ns,
                        }
                    } else {
                        TicketState::FirstResponded {
                            winner: source,
                            at_ns,
                        }
                    };
                    let next = RthTicket {
                        state: next_state,
                        ..*ticket
                    };
                    (
                        next,
                        TransitionEffect::AppliedFirstResponse {
                            source,
                            goal_id: ticket.goal_id,
                            epoch,
                            at_ns,
                        },
                    )
                }
                TicketState::FirstResponded { winner, .. }
                | TicketState::Completed { winner, .. } => (
                    *ticket,
                    TransitionEffect::RejectedDuplicateFirstResponse {
                        existing: winner,
                        attempted: source,
                    },
                ),
            }
        }

        TicketInput::SilenceAbort { epoch, at_ns } => transition(
            ticket,
            TicketInput::FirstResponseAttempt {
                epoch,
                source: ResponseSource::Silenced,
                at_ns,
            },
        ),

        TicketInput::FollowUpAttempt {
            epoch,
            source,
            at_ns,
        } => {
            if epoch != ticket.epoch {
                return (
                    *ticket,
                    TransitionEffect::RejectedStaleEpoch {
                        got: epoch,
                        current: ticket.epoch,
                    },
                );
            }
            if !matches!(source, ResponseSource::L1Solve | ResponseSource::L2Solve) {
                return (*ticket, TransitionEffect::RejectedInvalidSource);
            }
            match ticket.state {
                TicketState::Pending => (*ticket, TransitionEffect::RejectedNoFirstResponseYet),
                TicketState::Completed { .. } => {
                    (*ticket, TransitionEffect::RejectedAlreadyCompleted)
                }
                TicketState::FirstResponded {
                    winner,
                    at_ns: first_ns,
                } => {
                    if !winner.allows_follow_up() {
                        return (*ticket, TransitionEffect::RejectedAlreadyCompleted);
                    }
                    let corrected = winner.is_reflex();
                    let next = RthTicket {
                        state: TicketState::Completed {
                            winner,
                            corrected,
                            first_ns,
                            final_ns: at_ns,
                        },
                        ..*ticket
                    };
                    let effect = if corrected {
                        TransitionEffect::AppliedCorrection {
                            source,
                            goal_id: ticket.goal_id,
                            epoch,
                            at_ns,
                        }
                    } else {
                        TransitionEffect::AppliedFollowUp {
                            source,
                            goal_id: ticket.goal_id,
                            epoch,
                            at_ns,
                        }
                    };
                    (next, effect)
                }
            }
        }

        TicketInput::Steering {
            epoch,
            issued_ns,
            ttl_ns,
            now_ns,
        } => {
            if epoch != ticket.epoch {
                return (
                    *ticket,
                    TransitionEffect::RejectedStaleEpoch {
                        got: epoch,
                        current: ticket.epoch,
                    },
                );
            }
            if now_ns > issued_ns.saturating_add(ttl_ns) {
                return (*ticket, TransitionEffect::RejectedExpiredTtl);
            }
            let rev = ticket.steering_rev.wrapping_add(1);
            let next = RthTicket {
                steering_rev: rev,
                ..*ticket
            };
            (
                next,
                TransitionEffect::AppliedSteering {
                    goal_id: ticket.goal_id,
                    epoch,
                    rev,
                },
            )
        }
    }
}

// ============================================================================
// Packed AtomicU64 first-response CAS state word (I5 — loom model-checked)
// ============================================================================

const EPOCH_MASK: u64 = 0xFFFF_FFFF;
const WINNER_SHIFT: u32 = 32;
const WINNER_MASK: u64 = 0b111 << WINNER_SHIFT;
const CORRECTED_BIT: u64 = 1 << 35;
const CLOSED_BIT: u64 = 1 << 36;
const STEERING_SHIFT: u32 = 37;
const STEERING_MASK: u32 = (1 << 27) - 1;

/// Unpacked view of [`FirstResponseWord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackedTicketState {
    pub epoch: u32,
    pub winner: ResponseSource,
    pub corrected: bool,
    pub closed: bool,
    pub steering_rev: u32,
}

impl PackedTicketState {
    #[inline]
    pub const fn pack(self) -> u64 {
        let mut w = self.epoch as u64;
        w |= ((self.winner as u8) as u64) << WINNER_SHIFT;
        if self.corrected {
            w |= CORRECTED_BIT;
        }
        if self.closed {
            w |= CLOSED_BIT;
        }
        w |= ((self.steering_rev & STEERING_MASK) as u64) << STEERING_SHIFT;
        w
    }

    #[inline]
    pub const fn unpack(word: u64) -> Self {
        let epoch = (word & EPOCH_MASK) as u32;
        let winner_raw = ((word & WINNER_MASK) >> WINNER_SHIFT) as u8;
        let winner = match ResponseSource::from_u8(winner_raw) {
            Some(s) => s,
            None => ResponseSource::None,
        };
        let corrected = (word & CORRECTED_BIT) != 0;
        let closed = (word & CLOSED_BIT) != 0;
        let steering_rev = ((word >> STEERING_SHIFT) as u32) & STEERING_MASK;
        Self {
            epoch,
            winner,
            corrected,
            closed,
            steering_rev,
        }
    }
}

/// Rejection reason for a lock-free CAS operation on [`FirstResponseWord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasReject {
    StaleEpoch { current: u32, got: u32 },
    AlreadyClaimed { winner: ResponseSource },
    InvalidSource,
    Closed,
    NoFirstResponseYet,
}

/// Lock-free packed `AtomicU64` state word enforcing single-winner first response
/// per `(goal, epoch)` and monotonic epoch transitions.
#[derive(Debug)]
pub struct FirstResponseWord {
    word: AtomicU64,
}

impl FirstResponseWord {
    /// Creates a new state word initialized at `epoch` with no winner.
    pub fn new(epoch: u32) -> Self {
        let init = PackedTicketState {
            epoch,
            winner: ResponseSource::None,
            corrected: false,
            closed: false,
            steering_rev: 0,
        };
        Self {
            word: AtomicU64::new(init.pack()),
        }
    }

    /// Loads the current unpacked ticket state with `Acquire` ordering.
    #[inline]
    pub fn load(&self) -> PackedTicketState {
        PackedTicketState::unpack(self.word.load(Ordering::Acquire))
    }

    /// Atomically attempts to claim the single first-response slot for `epoch`.
    ///
    /// At most one concurrent caller per `(goal, epoch)` can ever receive `Ok`.
    pub fn try_claim_first_response(
        &self,
        epoch: u32,
        source: ResponseSource,
    ) -> Result<PackedTicketState, CasReject> {
        if source == ResponseSource::None {
            return Err(CasReject::InvalidSource);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let state = PackedTicketState::unpack(cur);
            if epoch != state.epoch {
                return Err(CasReject::StaleEpoch {
                    current: state.epoch,
                    got: epoch,
                });
            }
            if state.winner != ResponseSource::None {
                return Err(CasReject::AlreadyClaimed {
                    winner: state.winner,
                });
            }
            if state.closed {
                return Err(CasReject::Closed);
            }
            let next_state = PackedTicketState {
                epoch: state.epoch,
                winner: source,
                corrected: false,
                closed: source.is_terminal(),
                steering_rev: state.steering_rev,
            };
            match self.word.compare_exchange_weak(
                cur,
                next_state.pack(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_state),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Atomically applies a single follow-up / correction after a non-terminal first response.
    pub fn try_apply_follow_up(
        &self,
        epoch: u32,
        source: ResponseSource,
    ) -> Result<PackedTicketState, CasReject> {
        if !matches!(source, ResponseSource::L1Solve | ResponseSource::L2Solve) {
            return Err(CasReject::InvalidSource);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let state = PackedTicketState::unpack(cur);
            if epoch != state.epoch {
                return Err(CasReject::StaleEpoch {
                    current: state.epoch,
                    got: epoch,
                });
            }
            if state.winner == ResponseSource::None {
                return Err(CasReject::NoFirstResponseYet);
            }
            if state.closed || !state.winner.allows_follow_up() {
                return Err(CasReject::Closed);
            }
            let next_state = PackedTicketState {
                epoch: state.epoch,
                winner: state.winner,
                corrected: state.winner.is_reflex(),
                closed: true,
                steering_rev: state.steering_rev,
            };
            match self.word.compare_exchange_weak(
                cur,
                next_state.pack(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_state),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Atomically advances to `new_epoch` iff `new_epoch > current_epoch`.
    pub fn advance_epoch(&self, new_epoch: u32) -> Result<PackedTicketState, CasReject> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let state = PackedTicketState::unpack(cur);
            if new_epoch <= state.epoch {
                return Err(CasReject::StaleEpoch {
                    current: state.epoch,
                    got: new_epoch,
                });
            }
            let next_state = PackedTicketState {
                epoch: new_epoch,
                winner: ResponseSource::None,
                corrected: false,
                closed: false,
                steering_rev: state.steering_rev,
            };
            match self.word.compare_exchange_weak(
                cur,
                next_state.pack(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_state),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Atomically increments steering revision if `epoch` matches the active epoch.
    pub fn try_apply_steering(&self, epoch: u32) -> Result<PackedTicketState, CasReject> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let state = PackedTicketState::unpack(cur);
            if epoch != state.epoch {
                return Err(CasReject::StaleEpoch {
                    current: state.epoch,
                    got: epoch,
                });
            }
            let next_state = PackedTicketState {
                steering_rev: state.steering_rev.wrapping_add(1) & STEERING_MASK,
                ..state
            };
            match self.word.compare_exchange_weak(
                cur,
                next_state.pack(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_state),
                Err(observed) => cur = observed,
            }
        }
    }
}
