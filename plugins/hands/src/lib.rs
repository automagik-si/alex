//! Native hot-mountable Rust plugin crate for Alex Hands (`alex.mount.v1` / `alex.organ.rpc.v1`).
//!
//! Operates strictly over private stdin/stdout pipes via `alex_mount_abi::serve_rpc_stdio`
//! with zero direct network sockets.

pub mod firewall;
pub mod gate;
pub mod router;
pub mod rpc;
pub mod surface;

pub use firewall::{FirewallDecision, FirewallRequest, check_heldout_firewall};
pub use gate::{GateDecision, GateRequest, check_destructive_gate, tokenize_normalized};
pub use router::{
    Interface, PRIORITY_ORDER, RouteDecision, RouteRequest, Track, enforce_single_track,
    route_interface,
};
pub use rpc::{
    DEFAULT_POLICY_JSON, EvaluateStepDecision, EvaluateStepRequest, HandsPlugin, MOUNT_ID,
    build_mounts_file, default_policy_sha256, evaluate_step, tool_catalog,
};
pub use surface::{
    EventKind, MAX_SPEAK_CHARS, OutputSurface, ReceiptMetrics, SURFACE_RECEIPT_SCHEMA_V1,
    SurfaceReceipt, SurfaceRequest, TileStatus, emit_surface_receipt,
};
