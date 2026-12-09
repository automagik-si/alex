//! Lock-free SPSC triple buffer for video frames (`Camera -> L0`).
//!
//! Zero blocking, zero heap allocation on hot paths, skips overwritten frames cleanly,
//! and verifies strict mutual exclusion of slots under `loom` (**I5**).

use crate::rth_core::atomic::{Arc, AtomicU8, AtomicU64, Ordering, UnsafeCell};

const IDX_MASK: u8 = 0b11;
const DIRTY_BIT: u8 = 0b100;

/// Telemetry snapshot for [`TripleBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TripleBufferStats {
    pub frames_published: u64,
    pub frames_skipped: u64,
    pub frames_consumed: u64,
}

#[derive(Debug)]
struct TripleShared<T> {
    slots: [UnsafeCell<T>; 3],
    /// Low 2 bits: index of the idle/published middle slot (`0..=2`).
    /// Bit 2 (`DIRTY_BIT`): set if middle slot holds an unread frame.
    back_state: AtomicU8,
    frames_published: AtomicU64,
    frames_skipped: AtomicU64,
    frames_consumed: AtomicU64,
}

// Safety: At any point in time `{producer.write_idx, back_state & IDX_MASK, consumer.read_idx}`
// is a strict permutation of `{0, 1, 2}`. Ownership transitions happen exclusively via
// `AcqRel` atomic swaps on `back_state`, establishing happens-before between writes and reads.
unsafe impl<T: Send> Sync for TripleShared<T> {}
unsafe impl<T: Send> Send for TripleShared<T> {}

/// Single-producer handle for [`TripleBuffer`].
#[derive(Debug)]
pub struct TripleProducer<T> {
    shared: Arc<TripleShared<T>>,
    write_idx: usize,
}

/// Single-consumer handle for [`TripleBuffer`].
#[derive(Debug)]
pub struct TripleConsumer<T> {
    shared: Arc<TripleShared<T>>,
    read_idx: usize,
}

/// Factory namespace for creating a lock-free SPSC triple buffer.
pub struct TripleBuffer;

impl TripleBuffer {
    /// Creates a `(TripleProducer<T>, TripleConsumer<T>)` initialized with `init`.
    #[allow(clippy::new_ret_no_self)]
    pub fn new<T: Copy>(init: T) -> (TripleProducer<T>, TripleConsumer<T>) {
        let shared = Arc::new(TripleShared {
            slots: [
                UnsafeCell::new(init),
                UnsafeCell::new(init),
                UnsafeCell::new(init),
            ],
            // Producer owns slot 0, middle slot is 1 (clean), consumer owns slot 2.
            back_state: AtomicU8::new(1),
            frames_published: AtomicU64::new(0),
            frames_skipped: AtomicU64::new(0),
            frames_consumed: AtomicU64::new(0),
        });
        let producer = TripleProducer {
            shared: Arc::clone(&shared),
            write_idx: 0,
        };
        let consumer = TripleConsumer {
            shared,
            read_idx: 2,
        };
        (producer, consumer)
    }
}

impl<T: Copy> TripleProducer<T> {
    /// Writes `value` into the producer-owned slot and swaps it into the published middle slot.
    ///
    /// Never blocks. Returns `true` if an unread previous frame was skipped (overwritten).
    pub fn publish(&mut self, value: T) -> bool {
        // Safety: `self.write_idx` is exclusively owned by the producer until the AcqRel swap.
        self.shared.slots[self.write_idx].with_mut(|ptr| unsafe {
            *ptr = value;
        });
        let prev = self
            .shared
            .back_state
            .swap((self.write_idx as u8) | DIRTY_BIT, Ordering::AcqRel);
        self.write_idx = (prev & IDX_MASK) as usize;
        self.shared.frames_published.fetch_add(1, Ordering::Relaxed);
        let skipped = (prev & DIRTY_BIT) != 0;
        if skipped {
            self.shared.frames_skipped.fetch_add(1, Ordering::Relaxed);
        }
        skipped
    }

    #[inline]
    pub fn stats(&self) -> TripleBufferStats {
        TripleBufferStats {
            frames_published: self.shared.frames_published.load(Ordering::Relaxed),
            frames_skipped: self.shared.frames_skipped.load(Ordering::Relaxed),
            frames_consumed: self.shared.frames_consumed.load(Ordering::Relaxed),
        }
    }
}

impl<T: Copy> TripleConsumer<T> {
    /// Acquires the newest published frame if one arrived since the last call.
    ///
    /// Never blocks; returns `None` if no new frame has been published.
    pub fn try_read_latest(&mut self) -> Option<T> {
        let cur = self.shared.back_state.load(Ordering::Relaxed);
        if (cur & DIRTY_BIT) == 0 {
            return None;
        }
        let prev = self
            .shared
            .back_state
            .swap(self.read_idx as u8, Ordering::AcqRel);
        self.read_idx = (prev & IDX_MASK) as usize;
        self.shared.frames_consumed.fetch_add(1, Ordering::Relaxed);
        // Safety: `self.read_idx` was just acquired via AcqRel swap and is exclusively owned
        // by the consumer until the next swap.
        Some(self.shared.slots[self.read_idx].with(|ptr| unsafe { *ptr }))
    }

    /// Reads the consumer's currently owned slot without swapping.
    #[inline]
    pub fn current(&self) -> T {
        self.shared.slots[self.read_idx].with(|ptr| unsafe { *ptr })
    }

    #[inline]
    pub fn stats(&self) -> TripleBufferStats {
        TripleBufferStats {
            frames_published: self.shared.frames_published.load(Ordering::Relaxed),
            frames_skipped: self.shared.frames_skipped.load(Ordering::Relaxed),
            frames_consumed: self.shared.frames_consumed.load(Ordering::Relaxed),
        }
    }
}
