//! 64 KiB NDJSON JSON-RPC 2.0 framing (`alex.organ.rpc.v1`) reusing `alex_protocol::io::read_frame`.

use std::fmt;

use alex_protocol::io::{ReadError, read_frame};
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};

use crate::manifest::ORGAN_RPC_PROTOCOL;

/// Hard 64 KiB frame cap inherited directly from `alex_protocol::MAX_FRAME`.
pub const MAX_FRAME_BYTES: usize = alex_protocol::MAX_FRAME;

pub const JSONRPC_VERSION: &str = "2.0";

/// Standard and `alex.organ.rpc.v1` JSON-RPC error codes.
pub mod error_codes {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;
    pub const CANCELLED: i64 = -32001;
    pub const DEADLINE_EXCEEDED: i64 = -32002;
    pub const STALE_GENERATION: i64 = -32003;
    pub const EGRESS_DENIED: i64 = -32004;
    pub const ATTESTATION_INVALID: i64 = -32005;
    pub const SCHEMA_DRIFT: i64 = -32006;
    pub const QUEUE_FULL: i64 = -32007;
}

/// Origin discriminator for bidirectional JSON-RPC request IDs (`h:<seq>` vs `p:<seq>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcOrigin {
    Host,
    Plugin,
}

/// Origin-prefixed JSON-RPC request ID (`h:<seq>` for host-initiated, `p:<seq>` for plugin-initiated).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RpcId {
    pub origin: RpcOrigin,
    pub seq: u64,
}

impl RpcId {
    pub fn host(seq: u64) -> Self {
        Self {
            origin: RpcOrigin::Host,
            seq,
        }
    }

    pub fn plugin(seq: u64) -> Self {
        Self {
            origin: RpcOrigin::Plugin,
            seq,
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        if let Some(rest) = raw.strip_prefix("h:") {
            let seq: u64 = rest
                .parse()
                .map_err(|_| anyhow!("invalid host RPC id `{raw}`"))?;
            Ok(Self::host(seq))
        } else if let Some(rest) = raw.strip_prefix("p:") {
            let seq: u64 = rest
                .parse()
                .map_err(|_| anyhow!("invalid plugin RPC id `{raw}`"))?;
            Ok(Self::plugin(seq))
        } else {
            bail!("RPC id `{raw}` must start with `h:` or `p:`");
        }
    }
}

impl fmt::Display for RpcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.origin {
            RpcOrigin::Host => write!(f, "h:{}", self.seq),
            RpcOrigin::Plugin => write!(f, "p:{}", self.seq),
        }
    }
}

/// Opaque blob handle for payloads exceeding the 64 KiB NDJSON control frame cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobHandle {
    pub blob_id: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Parameters for `rpc.cancel` notification/request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelParams {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// JSON-RPC 2.0 error payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(code: i64, message: impl Into<String>, data: Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }
}

/// Wire envelope for `alex.organ.rpc.v1` JSON-RPC 2.0 NDJSON frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcEnvelope {
    pub jsonrpc: String,
    pub protocol: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcEnvelope {
    pub fn request(
        id: RpcId,
        generation: u64,
        deadline_ms: Option<u64>,
        method: impl Into<String>,
        params: Value,
    ) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.into(),
            protocol: ORGAN_RPC_PROTOCOL.into(),
            generation,
            deadline_ms,
            id: Some(id.to_string()),
            method: Some(method.into()),
            params: Some(params),
            result: None,
            error: None,
        }
    }

    pub fn notification(
        generation: u64,
        method: impl Into<String>,
        params: Value,
    ) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.into(),
            protocol: ORGAN_RPC_PROTOCOL.into(),
            generation,
            deadline_ms: None,
            id: None,
            method: Some(method.into()),
            params: Some(params),
            result: None,
            error: None,
        }
    }

    pub fn response_ok(id: String, generation: u64, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.into(),
            protocol: ORGAN_RPC_PROTOCOL.into(),
            generation,
            deadline_ms: None,
            id: Some(id),
            method: None,
            params: None,
            result: Some(result),
            error: None,
        }
    }

    pub fn response_err(id: String, generation: u64, error: RpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.into(),
            protocol: ORGAN_RPC_PROTOCOL.into(),
            generation,
            deadline_ms: None,
            id: Some(id),
            method: None,
            params: None,
            result: None,
            error: Some(error),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.jsonrpc != JSONRPC_VERSION {
            bail!(
                "unsupported jsonrpc version `{}` (expected `2.0`)",
                self.jsonrpc
            );
        }
        if self.protocol != ORGAN_RPC_PROTOCOL {
            bail!(
                "unsupported RPC protocol `{}` (expected `{ORGAN_RPC_PROTOCOL}`)",
                self.protocol
            );
        }
        if let Some(id) = self.id.as_deref() {
            RpcId::parse(id)?;
        }
        let is_call = self.method.is_some();
        let is_resp = self.result.is_some() || self.error.is_some();
        if is_call && is_resp {
            bail!("RPC frame cannot carry both method and result/error");
        }
        if !is_call && !is_resp {
            bail!("RPC frame must carry either method or result/error");
        }
        if self.result.is_some() && self.error.is_some() {
            bail!("RPC response cannot carry both result and error");
        }
        if is_resp && self.id.is_none() {
            bail!("RPC response must carry id");
        }
        Ok(())
    }

    pub fn is_request(&self) -> bool {
        self.method.is_some() && self.id.is_some()
    }

    pub fn is_notification(&self) -> bool {
        self.method.is_some() && self.id.is_none()
    }

    pub fn is_response(&self) -> bool {
        self.method.is_none() && (self.result.is_some() || self.error.is_some())
    }
}

/// Validate and encode one NDJSON frame into bytes, enforcing `MAX_FRAME_BYTES` (64 KiB) strictly.
pub fn encode_rpc_frame(envelope: &RpcEnvelope) -> Result<Vec<u8>> {
    envelope.validate()?;
    let mut line = serde_json::to_string(envelope)?;
    if line.len() + 1 > MAX_FRAME_BYTES {
        bail!(
            "RPC frame exceeds MAX_FRAME_BYTES ({} > {MAX_FRAME_BYTES}); use BlobHandle for large payloads",
            line.len() + 1
        );
    }
    line.push('\n');
    Ok(line.into_bytes())
}

/// Serialize and write one NDJSON frame, enforcing `MAX_FRAME_BYTES` (64 KiB) strictly.
pub async fn write_rpc_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    envelope: &RpcEnvelope,
) -> Result<()> {
    let encoded = encode_rpc_frame(envelope)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Read and validate one 64 KiB NDJSON RPC frame via `alex_protocol::io::read_frame`.
pub async fn read_rpc_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> std::result::Result<Option<RpcEnvelope>, String> {
    match read_frame(reader, buf).await {
        Ok(line) => {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return Err("empty RPC frame".into());
            }
            let env: RpcEnvelope = serde_json::from_str(trimmed)
                .map_err(|e| format!("invalid RPC JSON frame: {e}"))?;
            env.validate().map_err(|e| format!("invalid RPC envelope: {e}"))?;
            Ok(Some(env))
        }
        Err(ReadError::Closed) => Ok(None),
        Err(ReadError::TooLarge) => Err(format!("RPC frame exceeds {MAX_FRAME_BYTES} bytes")),
        Err(ReadError::Io(e)) => Err(format!("RPC I/O error: {e}")),
    }
}
