//! Deterministic virtual-clock min-heap event queue keyed by `(t_ns, priority, seq)`.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;

#[derive(Debug)]
struct Scheduled<E> {
    t_ns: u64,
    priority: u8,
    seq: u64,
    event: E,
}

impl<E> PartialEq for Scheduled<E> {
    fn eq(&self, other: &Self) -> bool {
        self.t_ns == other.t_ns && self.priority == other.priority && self.seq == other.seq
    }
}

impl<E> Eq for Scheduled<E> {}

impl<E> PartialOrd for Scheduled<E> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<E> Ord for Scheduled<E> {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.t_ns, self.priority, self.seq).cmp(&(other.t_ns, other.priority, other.seq))
    }
}

/// Deterministic single-threaded virtual-clock event queue.
///
/// Ties at identical `t_ns` break deterministically by `(priority, seq)`.
#[derive(Debug)]
pub struct VirtualClock<E> {
    now_ns: u64,
    next_seq: u64,
    heap: BinaryHeap<Reverse<Scheduled<E>>>,
    high_water: usize,
}

impl<E> Default for VirtualClock<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E> VirtualClock<E> {
    pub fn new() -> Self {
        Self {
            now_ns: 0,
            next_seq: 0,
            heap: BinaryHeap::new(),
            high_water: 0,
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            now_ns: 0,
            next_seq: 0,
            heap: BinaryHeap::with_capacity(capacity),
            high_water: 0,
        }
    }

    #[inline]
    pub const fn now_ns(&self) -> u64 {
        self.now_ns
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    #[inline]
    pub const fn high_water(&self) -> usize {
        self.high_water
    }

    /// Schedules an event at absolute timestamp `t_ns >= self.now_ns` with default priority `1`.
    pub fn schedule(&mut self, t_ns: u64, event: E) -> u64 {
        self.schedule_with_priority(t_ns, 1, event)
    }

    /// Schedules an event with explicit same-timestamp tie-break priority (lower runs first).
    pub fn schedule_with_priority(&mut self, t_ns: u64, priority: u8, event: E) -> u64 {
        debug_assert!(
            t_ns >= self.now_ns,
            "virtual clock cannot schedule into the past: {t_ns} < {}",
            self.now_ns
        );
        let clamped_t = t_ns.max(self.now_ns);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.heap.push(Reverse(Scheduled {
            t_ns: clamped_t,
            priority,
            seq,
            event,
        }));
        if self.heap.len() > self.high_water {
            self.high_water = self.heap.len();
        }
        seq
    }

    /// Schedules an event `delay_ns` after `self.now_ns`.
    #[inline]
    pub fn schedule_after(&mut self, delay_ns: u64, event: E) -> u64 {
        self.schedule(self.now_ns.saturating_add(delay_ns), event)
    }

    /// Pops the earliest scheduled event and advances `now_ns`.
    pub fn pop_next(&mut self) -> Option<(u64, E)> {
        let Reverse(item) = self.heap.pop()?;
        debug_assert!(item.t_ns >= self.now_ns);
        self.now_ns = item.t_ns;
        Some((item.t_ns, item.event))
    }
}

/// Computes the next periodic tick `>= t_ns` aligned to `period_ns`.
#[inline]
pub const fn next_aligned_tick(t_ns: u64, period_ns: u64) -> u64 {
    if period_ns == 0 {
        return t_ns;
    }
    let rem = t_ns % period_ns;
    if rem == 0 {
        t_ns
    } else {
        t_ns.saturating_add(period_ns - rem)
    }
}
