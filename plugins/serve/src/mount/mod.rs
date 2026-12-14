//! Generic, tenant-free Hot-Mountable Rust Plugin Host (`alex.mount.v1` / `alex.organ.rpc.v1`)
//! for `alex-serve` (enabled via `--features mounts`).
//!
//! Zero Core bloat (`crates/` and `OFFICIAL_PLUGINS` untouched).

pub mod attest;
pub mod broker;
pub mod host;
pub mod registry;
pub mod runtime;

pub use attest::{
    NativeAttestationVerifier, RollbackGuard, TrustKeyStore, sign_native_tool_attestation,
};
pub use broker::{
    CanonicalEgressRequest, EgressGuardFn, HostBlobStore, HostEgressBroker,
    LogicalDestinationTransport, canonicalize_egress_request, is_public_ip,
};
pub use host::{
    BlobReadCallback, HostHttpCallback, HostMediaFetchCallback, MountHostCallbacks,
    MountLaunchConfig, MountOrganHost, MountRpcClient, SealedLaunchOutcome,
    launch_verified_mount_binary, launch_verified_mount_binary_with_callbacks,
};
pub use registry::{
    ActiveMountSnapshot, DualToolDispatcher, JsToolExecutor, MountHostConfig, MountRegistry,
    MountStatusEntry, MountStatusView, ToolGuardHook, WriteIntentLedger,
};
pub use runtime::{
    NatsJetStreamSource, RegistryDynamicHttpTransport, StimulusDelivery, StimulusEnvelope,
    StimulusSource, ToolsJsExecutor, parse_jetstream_ack_stream_seq, spawn_stimulus_supervisor,
    spawn_worker_supervisor,
};
