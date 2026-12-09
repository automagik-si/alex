//! Counting global allocator wrapper enforcing **I1**:
//! zero heap allocations on tagged real-time threads (`L0`, `L1`, `Watchdog`).
//!
//! Uses OS thread IDs directly (`SYS_gettid` on Linux, `pthread_threadid_np` on macOS)
//! so checking the guard inside `GlobalAlloc::alloc` NEVER touches Rust TLS or recurses.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const MAX_GUARDED_THREADS: usize = 32;

static ALLOC_GUARD_INSTALLED: AtomicBool = AtomicBool::new(false);
static ACTIVE_GUARDS: AtomicUsize = AtomicUsize::new(0);
static PANIC_ON_ALLOC: AtomicBool = AtomicBool::new(true);
static VIOLATION_COUNT: AtomicU64 = AtomicU64::new(0);
static TOTAL_ALLOCS: AtomicU64 = AtomicU64::new(0);
static GUARDED_TIDS: [AtomicU64; MAX_GUARDED_THREADS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const ZERO: AtomicU64 = AtomicU64::new(0);
    [ZERO; MAX_GUARDED_THREADS]
};
static SLOT_VIOLATIONS: [AtomicU64; MAX_GUARDED_THREADS] = {
    #[allow(clippy::declare_interior_mutable_const)]
    const ZERO: AtomicU64 = AtomicU64::new(0);
    [ZERO; MAX_GUARDED_THREADS]
};

/// Global allocator wrapper that panics (or counts) on any allocation from a guarded thread.
///
/// Install in binaries or integration tests via:
/// ```rust,ignore
/// #[global_allocator]
/// static ALLOC: alex_rth_sim::rt::alloc_guard::AllocGuardAllocator =
///     alex_rth_sim::rt::alloc_guard::AllocGuardAllocator::new();
/// ```
pub struct AllocGuardAllocator;

impl AllocGuardAllocator {
    pub const fn new() -> Self {
        Self
    }
}

impl Default for AllocGuardAllocator {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn raw_os_tid() -> u64 {
    #[cfg(target_os = "linux")]
    {
        // Safety: `SYS_gettid` is async-signal-safe, allocation-free, and takes no pointers.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        if tid <= 0 { 1 } else { tid as u64 }
    }
    #[cfg(target_os = "macos")]
    {
        let mut tid: u64 = 0;
        // Safety: `pthread_self()` returns the current thread handle; `&mut tid` is valid.
        unsafe {
            libc::pthread_threadid_np(libc::pthread_self(), &mut tid);
        }
        if tid == 0 { 1 } else { tid }
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        let tid = unsafe { libc::pthread_self() } as u64;
        if tid == 0 { 1 } else { tid }
    }
    #[cfg(not(unix))]
    {
        // Non-allocating stack-pointer bucket fallback for non-Unix platforms.
        let marker = 0u8;
        let addr = (&marker as *const u8) as u64;
        (addr >> 16).max(1)
    }
}

#[inline]
fn check_guarded_alloc() {
    // IMPORTANT: Rust strictly forbids unwinding out of `GlobalAlloc::{alloc,alloc_zeroed,realloc}`.
    // Record violations atomically here and panic safely in `AllocGuardScope::drop` (outside the allocator).
    if ACTIVE_GUARDS.load(Ordering::Acquire) == 0 {
        return;
    }
    let tid = raw_os_tid();
    for (i, slot) in GUARDED_TIDS.iter().enumerate() {
        if slot.load(Ordering::Acquire) == tid {
            VIOLATION_COUNT.fetch_add(1, Ordering::Relaxed);
            SLOT_VIOLATIONS[i].fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
}

// Safety: Delegates actual memory management directly to `std::alloc::System`.
unsafe impl GlobalAlloc for AllocGuardAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_GUARD_INSTALLED.store(true, Ordering::Relaxed);
        TOTAL_ALLOCS.fetch_add(1, Ordering::Relaxed);
        check_guarded_alloc();
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_GUARD_INSTALLED.store(true, Ordering::Relaxed);
        TOTAL_ALLOCS.fetch_add(1, Ordering::Relaxed);
        check_guarded_alloc();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_GUARD_INSTALLED.store(true, Ordering::Relaxed);
        TOTAL_ALLOCS.fetch_add(1, Ordering::Relaxed);
        check_guarded_alloc();
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// RAII scope that forbids heap allocations on the current OS thread until dropped.
pub struct AllocGuardScope {
    slot: usize,
    tid: u64,
}

impl AllocGuardScope {
    /// Registers the current OS thread in the zero-allocation guard table.
    pub fn enter() -> Self {
        let tid = raw_os_tid();
        for (i, slot) in GUARDED_TIDS.iter().enumerate() {
            if slot
                .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                SLOT_VIOLATIONS[i].store(0, Ordering::Release);
                ACTIVE_GUARDS.fetch_add(1, Ordering::Release);
                return Self { slot: i, tid };
            }
        }
        panic!("AllocGuardScope: exceeded MAX_GUARDED_THREADS ({MAX_GUARDED_THREADS})");
    }

    /// Returns the number of heap allocations recorded on this thread since entering the scope.
    #[inline]
    pub fn violations(&self) -> u64 {
        SLOT_VIOLATIONS[self.slot].load(Ordering::Acquire)
    }
}

impl Drop for AllocGuardScope {
    fn drop(&mut self) {
        let recorded = SLOT_VIOLATIONS[self.slot].swap(0, Ordering::AcqRel);
        if GUARDED_TIDS[self.slot]
            .compare_exchange(self.tid, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            ACTIVE_GUARDS.fetch_sub(1, Ordering::Release);
        }
        if recorded > 0 && PANIC_ON_ALLOC.load(Ordering::Relaxed) && !std::thread::panicking() {
            panic!(
                "I1 violation: {recorded} heap allocation(s) detected on RT-guarded thread (tid={})",
                self.tid
            );
        }
    }
}

/// Verifies that [`AllocGuardAllocator`] is actually installed as the process global allocator.
pub fn verify_guard_installed() -> bool {
    let probe = Box::new(42u64);
    let _ = std::hint::black_box(&*probe);
    drop(probe);
    ALLOC_GUARD_INSTALLED.load(Ordering::Relaxed)
}

/// Returns total heap allocation violations observed on guarded threads.
#[inline]
pub fn violation_count() -> u64 {
    VIOLATION_COUNT.load(Ordering::Relaxed)
}

/// Resets the violation counter (for test isolation).
#[inline]
pub fn reset_violation_count() {
    VIOLATION_COUNT.store(0, Ordering::Relaxed);
}

/// Sets whether allocations on guarded threads panic immediately (default `true`).
#[inline]
pub fn set_panic_on_alloc(enabled: bool) {
    PANIC_ON_ALLOC.store(enabled, Ordering::Relaxed);
}

/// Returns total allocations observed by [`AllocGuardAllocator`].
#[inline]
pub fn total_allocs() -> u64 {
    TOTAL_ALLOCS.load(Ordering::Relaxed)
}
