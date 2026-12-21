//! Reusable `alex-agentd` core modules shared by the persistent daemon (`alex-agentd`)
//! and the headless Automagik-native CLI (`alex`).

pub use reqwest;

pub mod alex_llm;
pub mod auth;
pub mod backend;
pub mod commands;
pub mod context;
pub mod daemon;
pub mod gemini;
pub mod instance;
pub mod journal;
pub mod media;
pub mod openai_realtime;
pub mod otel_export;
pub mod persona;
pub mod updater;
