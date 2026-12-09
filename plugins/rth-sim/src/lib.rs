//! `alex-rth-sim`: Virtual-clock RTH simulator, production `rth_core` primitives,
//! and real-thread zero-allocation smoke harness.
//!
//! - [`rth_core`]: Lock-free, allocation-free production core (`plugins/rth` extracts this unchanged).
//! - [`sim`]: Deterministic virtual-clock simulator, latency models, scenarios, receipts, and CSV sweeps.
//! - [`rt`]: Real-thread allocation guard (**I1**) and OS RT scheduling smoke harness (**I8**).

pub mod rt;
pub mod rth_core;
pub mod sim;
