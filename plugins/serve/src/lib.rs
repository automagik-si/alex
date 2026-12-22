//! `alex-serve`: Persistent `daemon` & serverless `app-server` plugin (RFC 0001 §6).
//!
//! Hosts:
//! - OpenAI-compatible HTTP/SSE (`/v1/models`, `/v1/chat/completions`, `/v1/responses`)
//! - Anthropic `/v1/messages` compatibility bridge
//! - Codex app-server JSON-RPC 2.0 over `ws://`, `unix://`, and `stdio://`
//! - Automagik protocol v2 loopback observer for DSH / Coworker / Fractal CX UIs

use std::path::PathBuf;

pub mod anthropic_bridge;
pub mod canonical_session;
pub mod cards_repo;
pub mod codex_rpc;
pub mod coding_agents;
pub mod cycles;
pub mod daemon;
pub mod diagnose;
pub mod escape_velocity;
pub mod expression;
pub mod flight_recorder;
pub mod fractal_cx;
pub mod hc_bridge;
pub mod identity_repo;
pub mod inspection;
pub mod jobs;
pub mod land_client;
pub mod live_voice;
#[cfg(feature = "mounts")]
pub mod mount;
pub mod oidc_auth;
pub mod owner_tools;
pub mod plugin_host;
pub mod plugin_ingress;
pub mod sandbox_isolation;
pub mod settings_repo;
pub mod state_db;
pub mod supervision;
pub mod task_engine;
pub mod tls_doctor;
#[cfg(feature = "live-tsx")]
pub mod tsx_host;
pub mod ui_connect;
pub mod web_auth;

/// Unified default runtime/data root: `$ALEX_DATA_DIR`, else `$ALEX_HOME` / `~/.alex`.
pub fn default_alex_data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("ALEX_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    alex_agentd::auth::alex_home_dir().unwrap_or_else(|| PathBuf::from(".alex"))
}
