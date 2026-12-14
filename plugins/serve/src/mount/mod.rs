//! Generic, tenant-free Hot-Mountable Rust Plugin Host (`alex.mount.v1` / `alex.organ.rpc.v1`)
//! for `alex-serve` (enabled via `--features mounts`).
//!
//! Zero Core bloat (`crates/` and `OFFICIAL_PLUGINS` untouched).

pub mod attest;
pub mod broker;
pub mod host;
pub mod registry;

pub use attest::{
    NativeAttestationVerifier, RollbackGuard, TrustKeyStore, sign_native_tool_attestation,
};
pub use broker::{
    CanonicalEgressRequest, EgressGuardFn, HostEgressBroker, LogicalDestinationTransport,
    canonicalize_egress_request,
};
pub use host::{
    MountLaunchConfig, MountOrganHost, MountRpcClient, SealedLaunchOutcome,
    launch_verified_mount_binary,
};
pub use registry::{
    ActiveMountSnapshot, DualToolDispatcher, JsToolExecutor, MountHostConfig, MountRegistry,
    MountStatusEntry, MountStatusView, ToolGuardHook, WriteIntentLedger,
};
