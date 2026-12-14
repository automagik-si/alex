//! Generic, tenant-free Hot-Mountable Rust Plugin ABI (`alex.mount.v1` / `alex.organ.rpc.v1`).
//!
//! Architectural laws:
//! - Process-isolated static Rust plugin binaries (`serve-rpc`) over private stdin/stdout pipes
//!   (zero `cdylib` / `dlopen` ABI UB, 0 B Core bloat).
//! - 64 KiB NDJSON JSON-RPC 2.0 frames reusing `alex_protocol::io::read_frame` with `h:` / `p:`
//!   origin-prefixed IDs, explicit `generation`, per-call `deadline_ms`, `rpc.cancel`, bounded
//!   queues, and opaque `BlobHandle` references for larger payloads.
//! - First-class native tool registration (`tools.list` / `tools.invoke`) with bidirectional local
//!   JSON Schema 2020-12 validation (remote `$ref` forbidden) and domain-separated
//!   `alex.native_tool_attest.v1` canonical JCS payloads.
//! - Host-mediated pre-TLS egress authorization (`egress.authorize`), logical-destination local
//!   routing (`logical.handle`), webhook ingress (`route.handle`), NATS stimulus delivery
//!   (`stimulus.deliver`), and generation-leased worker lifecycle (`worker.start/tick/drain/stop`).

pub mod frame;
pub mod manifest;
pub mod tool;

pub use frame::{
    BlobHandle, CancelParams, MAX_FRAME_BYTES, RpcEnvelope, RpcError, RpcId, RpcOrigin,
    encode_rpc_frame, read_rpc_frame, write_rpc_frame,
};
pub use manifest::{
    MOUNT_ABI_VERSION, MOUNT_TRANSPORT_STDIO_NDJSON, NATIVE_TOOL_ATTEST_DOMAIN,
    ORGAN_RPC_PROTOCOL, MountCapability, MountGrants, MountManifestExtension, MountSpec,
    MountsFile, NatsSubjectSpec, NativeToolAttestFlags, NativeToolAttestPayload,
    NativeToolAttestationRecord, SecretBindingSpec, WebhookRouteSpec, WorkerSpec,
    canonical_json_value, compute_catalog_sha256, compute_grants_sha256,
    compute_tool_schema_sha256, is_valid_sha256_prefixed, sha256_prefixed,
    validate_relative_path, validate_safe_slug,
};
pub use tool::{
    BlobReadRequest, BlobReadResponse, EgressAuthorizeParams, EgressDecision, HealthResult,
    HelloParams, HelloResult, HostHttpRequest, HostHttpResponse, HostMediaFetchRequest,
    HostMediaFetchResponse, HostIdentity, HostRpcClient, LogicalRequest, LogicalResponse,
    MAX_BLOB_READ_CHUNK_BYTES, MAX_MEDIA_FETCH_BYTES, MountPluginHandler, NativeToolDescriptor,
    ShutdownParams, StimulusDeliverParams, StimulusDeliverResult, ToolInvokeParams,
    ToolInvokeResult, ToolsListResult, WebhookRequest, WebhookResponse, WorkerControlParams,
    WorkerTickResult, serve_rpc_stdio, serve_rpc_streams, validate_json_against_schema,
    validate_json_schema_definition,
};
