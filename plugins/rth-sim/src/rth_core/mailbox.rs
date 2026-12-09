//! Bounded keyed seqlock / latest-wins SPSC mailbox (`L0 -> L1`).
//!
//! Properties:
//! - Zero heap allocations after construction (`new(capacity)`).
//! - Wait-free / non-blocking producer (`publish`) with overflow coalescing per slot.
//! - Key-ring high-water mark is strictly bounded by `<= capacity` (invariant **I4**).
//! - Boehm-2012 atomic-word seqlock with `SeqCst` dirty-flag handoff: zero torn reads,
//!   zero lost latest updates, and `loom` model-checked (**I5**).

use crate::rth_core::atomic::{
    Arc, AtomicU8, AtomicU64, AtomicUsize, Ordering, fence, spin_or_yield,
};

/// Fixed 32-byte payload transferred through the keyed mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MailboxEntry {
    pub key: u64,
    pub goal_id: u64,
    pub epoch: u32,
    pub kind: u32,
    pub t_ns: u64,
}

impl MailboxEntry {
    #[inline]
    const fn to_words(self) -> [u64; 4] {
        [
            self.key,
            self.goal_id,
            (self.epoch as u64) | ((self.kind as u64) << 32),
            self.t_ns,
        ]
    }

    #[inline]
    const fn from_words(words: [u64; 4]) -> Self {
        Self {
            key: words[0],
            goal_id: words[1],
            epoch: words[2] as u32,
            kind: (words[2] >> 32) as u32,
            t_ns: words[3],
        }
    }
}

/// Snapshot of bounded mailbox telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MailboxStats {
    pub capacity: usize,
    pub published: u64,
    pub coalesced: u64,
    pub consumed: u64,
    pub high_water: usize,
}

#[derive(Debug)]
struct MailboxSlot {
    /// Even = consistent snapshot; odd = producer currently writing.
    seq: AtomicU64,
    words: [AtomicU64; 4],
    /// `1` if this slot index is currently enqueued in the dirty key-ring.
    enqueued: AtomicU8,
}

impl MailboxSlot {
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            words: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            enqueued: AtomicU8::new(0),
        }
    }

    /// Single-writer seqlock write followed by `SeqCst` publication of the even sequence.
    #[inline]
    fn write_entry(&self, entry: MailboxEntry) {
        let words = entry.to_words();
        let s = self.seq.load(Ordering::Relaxed);
        // Mark slot odd with SeqCst before writing payload words so any consumer
        // observing the odd sequence is ordered before our subsequent `enqueued.swap(1)`.
        self.seq.store(s.wrapping_add(1), Ordering::SeqCst);
        fence(Ordering::Release);
        for (dst, &val) in self.words.iter().zip(words.iter()) {
            dst.store(val, Ordering::Relaxed);
        }
        // Publish even sequence with SeqCst so it participates in the SeqCst
        // store-load total order with `enqueued`.
        self.seq.store(s.wrapping_add(2), Ordering::SeqCst);
    }

    /// Reads a consistent `(MailboxEntry, even_seq)` snapshot without mutating the slot.
    /// Returns `None` if `max_retries` is exceeded while writer is actively updating.
    #[inline]
    fn read_consistent(&self, max_retries: usize) -> Option<(MailboxEntry, u64)> {
        let mut attempts = 0usize;
        loop {
            let s1 = self.seq.load(Ordering::SeqCst);
            if (s1 & 1) != 0 {
                attempts += 1;
                if attempts >= max_retries {
                    return None;
                }
                spin_or_yield();
                continue;
            }
            let mut words = [0u64; 4];
            for (dst, src) in words.iter_mut().zip(self.words.iter()) {
                *dst = src.load(Ordering::Relaxed);
            }
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 == s2 {
                return Some((MailboxEntry::from_words(words), s1));
            }
            attempts += 1;
            if attempts >= max_retries {
                return None;
            }
            spin_or_yield();
        }
    }
}

#[derive(Debug)]
struct MailboxShared {
    capacity: usize,
    slots: Box<[MailboxSlot]>,
    ring: Box<[AtomicUsize]>,
    head: AtomicUsize,
    tail: AtomicUsize,
    published: AtomicU64,
    coalesced: AtomicU64,
    consumed: AtomicU64,
    high_water: AtomicUsize,
}

impl MailboxShared {
    fn stats(&self) -> MailboxStats {
        MailboxStats {
            capacity: self.capacity,
            published: self.published.load(Ordering::Relaxed),
            coalesced: self.coalesced.load(Ordering::Relaxed),
            consumed: self.consumed.load(Ordering::Relaxed),
            high_water: self.high_water.load(Ordering::Relaxed),
        }
    }
}

/// Producer handle for [`KeyedMailbox`].
#[derive(Debug)]
pub struct MailboxProducer {
    shared: Arc<MailboxShared>,
    local_tail: usize,
    local_high_water: usize,
}

/// Consumer handle for [`KeyedMailbox`].
#[derive(Debug)]
pub struct MailboxConsumer {
    shared: Arc<MailboxShared>,
    local_head: usize,
    last_seen_seq: Box<[u64]>,
}

/// Factory namespace for creating a bounded SPSC keyed latest-wins mailbox.
pub struct KeyedMailbox;

impl KeyedMailbox {
    /// Allocates all slot and key-ring storage once up front; zero allocations thereafter.
    #[allow(clippy::new_ret_no_self)]
    pub fn new(capacity: usize) -> (MailboxProducer, MailboxConsumer) {
        let cap = capacity.max(1);
        let slots: Vec<MailboxSlot> = (0..cap).map(|_| MailboxSlot::new()).collect();
        let ring: Vec<AtomicUsize> = (0..cap).map(|_| AtomicUsize::new(0)).collect();
        let shared = Arc::new(MailboxShared {
            capacity: cap,
            slots: slots.into_boxed_slice(),
            ring: ring.into_boxed_slice(),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            published: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
            consumed: AtomicU64::new(0),
            high_water: AtomicUsize::new(0),
        });
        let producer = MailboxProducer {
            shared: Arc::clone(&shared),
            local_tail: 0,
            local_high_water: 0,
        };
        let consumer = MailboxConsumer {
            shared,
            local_head: 0,
            last_seen_seq: vec![0u64; cap].into_boxed_slice(),
        };
        (producer, consumer)
    }
}

impl MailboxProducer {
    /// Publishes `entry` into its key bucket using latest-wins coalescing.
    ///
    /// Returns `true` if this write coalesced over an already-pending entry in the same slot,
    /// or `false` if the slot was freshly enqueued into the dirty key-ring.
    pub fn publish(&mut self, entry: MailboxEntry) -> bool {
        let cap = self.shared.capacity;
        let idx = (entry.key as usize) % cap;
        let slot = &self.shared.slots[idx];

        // 1. Write the latest snapshot into the slot via seqlock (ends with SeqCst seq store).
        slot.write_entry(entry);
        self.shared.published.fetch_add(1, Ordering::Relaxed);

        // 2. Claim the dirty-ring token via SeqCst swap.
        // If `enqueued` was already 1, the consumer has not yet cleared it, so this write
        // coalesces into the pending notification without growing the key-ring.
        if slot.enqueued.swap(1, Ordering::SeqCst) == 0 {
            let tail = self.local_tail;
            let ring_idx = tail % cap;
            self.shared.ring[ring_idx].store(idx, Ordering::Relaxed);
            let next_tail = tail.wrapping_add(1);
            self.local_tail = next_tail;
            self.shared.tail.store(next_tail, Ordering::Release);

            // Consumer updated `head` (Release) before clearing `enqueued` (SeqCst),
            // so this Acquire load is guaranteed to observe the popped slot.
            let head = self.shared.head.load(Ordering::Acquire);
            let occ = next_tail.wrapping_sub(head).min(cap);
            if occ > self.local_high_water {
                self.local_high_water = occ;
                self.shared.high_water.store(occ, Ordering::Relaxed);
            }
            false
        } else {
            self.shared.coalesced.fetch_add(1, Ordering::Relaxed);
            true
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    #[inline]
    pub fn stats(&self) -> MailboxStats {
        self.shared.stats()
    }
}

impl MailboxConsumer {
    /// Attempts to pop the next dirty entry without blocking.
    ///
    /// Spurious wakeups for an already-observed sequence number are transparently skipped.
    pub fn try_pop(&mut self) -> Option<MailboxEntry> {
        let cap = self.shared.capacity;
        loop {
            let head = self.local_head;
            let tail = self.shared.tail.load(Ordering::Acquire);
            if head == tail {
                return None;
            }
            let slot_idx = self.shared.ring[head % cap].load(Ordering::Relaxed);
            let next_head = head.wrapping_add(1);
            self.local_head = next_head;
            self.shared.head.store(next_head, Ordering::Release);

            let slot = &self.shared.slots[slot_idx];
            // Clear `enqueued` BEFORE reading the seqlock with SeqCst ordering so no
            // concurrent producer update can be lost between clear and read.
            slot.enqueued.store(0, Ordering::SeqCst);

            let Some((entry, seq)) = slot.read_consistent(1) else {
                // Producer is mid-write (odd seq or torn snapshot). Because we cleared
                // `enqueued = 0` before reading, the producer's subsequent `enqueued.swap(1)`
                // is guaranteed to re-enqueue this slot without blocking the RT consumer.
                continue;
            };
            if seq == 0 || seq == self.last_seen_seq[slot_idx] {
                continue;
            }
            self.last_seen_seq[slot_idx] = seq;
            self.shared.consumed.fetch_add(1, Ordering::Relaxed);
            return Some(entry);
        }
    }

    /// Reads the latest entry for `key` directly without consuming ring notifications.
    pub fn peek_slot(&self, key: u64) -> Option<MailboxEntry> {
        let idx = (key as usize) % self.shared.capacity;
        let (entry, seq) = self.shared.slots[idx].read_consistent(64)?;
        if seq == 0 { None } else { Some(entry) }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    #[inline]
    pub fn stats(&self) -> MailboxStats {
        self.shared.stats()
    }
}
