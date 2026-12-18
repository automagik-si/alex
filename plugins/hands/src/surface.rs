//! Structured Output Surface Routing receipts (aligned with `rules/05-surface-routing.md`).

use alex_mount_abi::{canonical_json_value, sha256_prefixed};
use serde::{Deserialize, Serialize};

use crate::router::Track;

pub const SURFACE_RECEIPT_SCHEMA_V1: &str = "alex.hands.surface_receipt.v1";
pub const MAX_SPEAK_CHARS: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputSurface {
    CommitSilent,
    TileTally,
    CockpitReceipt,
    Speak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TileStatus {
    Running,
    NeedsInput,
    Error,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    RoutineStep,
    PhaseTransition,
    TaskComplete,
    BatchComplete,
    ConfirmationRequired,
    Blocker,
    VoiceQuery,
}

impl EventKind {
    fn default_surfaces(self) -> (OutputSurface, Vec<OutputSurface>) {
        match self {
            Self::RoutineStep => (OutputSurface::CommitSilent, vec![OutputSurface::TileTally]),
            Self::PhaseTransition => (OutputSurface::TileTally, vec![]),
            Self::TaskComplete | Self::BatchComplete => (
                OutputSurface::CockpitReceipt,
                vec![OutputSurface::TileTally],
            ),
            Self::ConfirmationRequired | Self::Blocker | Self::VoiceQuery => (
                OutputSurface::Speak,
                vec![OutputSurface::CockpitReceipt],
            ),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceRequest {
    pub event_kind: EventKind,
    pub summary: String,
    #[serde(default)]
    pub slot_id: Option<String>,
    #[serde(default)]
    pub track: Option<Track>,
    #[serde(default)]
    pub tile_status: Option<TileStatus>,
    #[serde(default)]
    pub surface_override: Option<OutputSurface>,
    #[serde(default)]
    pub metrics: Option<ReceiptMetrics>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurfaceReceipt {
    pub schema: String,
    pub event_kind: EventKind,
    pub surface: OutputSurface,
    pub secondary_surfaces: Vec<OutputSurface>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub track: Option<Track>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tile_status: Option<TileStatus>,
    pub summary: String,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics: Option<ReceiptMetrics>,
    pub receipt_sha256: String,
}

#[derive(Serialize)]
struct SurfaceReceiptBody<'a> {
    schema: &'a str,
    event_kind: EventKind,
    surface: OutputSurface,
    secondary_surfaces: &'a [OutputSurface],
    #[serde(skip_serializing_if = "Option::is_none")]
    slot_id: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    track: &'a Option<Track>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tile_status: &'a Option<TileStatus>,
    summary: &'a str,
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    metrics: &'a Option<ReceiptMetrics>,
}

fn format_speak_summary(raw: &str) -> (String, bool) {
    let trimmed = raw.trim();
    let mut truncated = false;
    let mut first_sentence = trimmed;

    let mut iter = trimmed.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if matches!(ch, '.' | '!' | '?')
            && let Some(&(_, next_ch)) = iter.peek()
            && next_ch.is_whitespace()
        {
            let end = idx + ch.len_utf8();
            if !trimmed[end..].trim().is_empty() {
                first_sentence = &trimmed[..end];
                truncated = true;
                break;
            }
        }
    }

    if first_sentence.chars().count() > MAX_SPEAK_CHARS {
        let capped: String = first_sentence.chars().take(MAX_SPEAK_CHARS).collect();
        return (capped, true);
    }

    (first_sentence.to_string(), truncated)
}

/// Build a canonical, SHA-256-fingerprinted [`SurfaceReceipt`].
pub fn emit_surface_receipt(req: &SurfaceRequest) -> SurfaceReceipt {
    let (default_primary, mut secondary_surfaces) = req.event_kind.default_surfaces();
    let surface = match req.surface_override {
        Some(override_surface) if override_surface != default_primary => {
            secondary_surfaces.retain(|&s| s != override_surface);
            if !secondary_surfaces.contains(&default_primary) {
                secondary_surfaces.push(default_primary);
            }
            override_surface
        }
        Some(same) => same,
        None => default_primary,
    };

    let (summary, truncated) = if surface == OutputSurface::Speak {
        format_speak_summary(&req.summary)
    } else {
        (req.summary.trim().to_string(), false)
    };

    let body = SurfaceReceiptBody {
        schema: SURFACE_RECEIPT_SCHEMA_V1,
        event_kind: req.event_kind,
        surface,
        secondary_surfaces: &secondary_surfaces,
        slot_id: &req.slot_id,
        track: &req.track,
        tile_status: &req.tile_status,
        summary: &summary,
        truncated,
        metrics: &req.metrics,
    };
    let val = serde_json::to_value(&body).expect("surface receipt body serializes");
    let receipt_sha256 = sha256_prefixed(canonical_json_value(&val).as_bytes());

    SurfaceReceipt {
        schema: SURFACE_RECEIPT_SCHEMA_V1.into(),
        event_kind: req.event_kind,
        surface,
        secondary_surfaces,
        slot_id: req.slot_id.clone(),
        track: req.track,
        tile_status: req.tile_status,
        summary,
        truncated,
        metrics: req.metrics.clone(),
        receipt_sha256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_kind_default_mappings_and_override() {
        let routine = emit_surface_receipt(&SurfaceRequest {
            event_kind: EventKind::RoutineStep,
            summary: "clicked menu".into(),
            slot_id: Some("slot-1".into()),
            track: Some(Track::Hybrid),
            tile_status: Some(TileStatus::Running),
            surface_override: None,
            metrics: None,
        });
        assert_eq!(routine.surface, OutputSurface::CommitSilent);
        assert_eq!(routine.secondary_surfaces, vec![OutputSurface::TileTally]);
        assert!(routine.receipt_sha256.starts_with("sha256:"));
        assert_eq!(routine.receipt_sha256.len(), 71);

        let phase = emit_surface_receipt(&SurfaceRequest {
            event_kind: EventKind::PhaseTransition,
            summary: "entering verify".into(),
            slot_id: None,
            track: None,
            tile_status: None,
            surface_override: None,
            metrics: None,
        });
        assert_eq!(phase.surface, OutputSurface::TileTally);
        assert!(phase.secondary_surfaces.is_empty());

        let done = emit_surface_receipt(&SurfaceRequest {
            event_kind: EventKind::TaskComplete,
            summary: "finished".into(),
            slot_id: None,
            track: None,
            tile_status: Some(TileStatus::Done),
            surface_override: Some(OutputSurface::Speak),
            metrics: Some(ReceiptMetrics {
                steps: Some(4),
                passed: Some(true),
                cost_usd: Some(0.02),
                ..Default::default()
            }),
        });
        assert_eq!(done.surface, OutputSurface::Speak);
        assert_eq!(
            done.secondary_surfaces,
            vec![OutputSurface::TileTally, OutputSurface::CockpitReceipt]
        );
    }

    #[test]
    fn speak_truncates_multi_sentence_and_long_text_preserving_decimals() {
        let decimal = emit_surface_receipt(&SurfaceRequest {
            event_kind: EventKind::VoiceQuery,
            summary: "Cost is 0.50 USD today.".into(),
            slot_id: None,
            track: None,
            tile_status: None,
            surface_override: None,
            metrics: None,
        });
        assert!(!decimal.truncated);
        assert_eq!(decimal.summary, "Cost is 0.50 USD today.");

        let multi = emit_surface_receipt(&SurfaceRequest {
            event_kind: EventKind::Blocker,
            summary: "First sentence blocked. Second sentence omitted!".into(),
            slot_id: None,
            track: None,
            tile_status: None,
            surface_override: None,
            metrics: None,
        });
        assert!(multi.truncated);
        assert_eq!(multi.summary, "First sentence blocked.");

        let long = "a".repeat(300);
        let capped = emit_surface_receipt(&SurfaceRequest {
            event_kind: EventKind::ConfirmationRequired,
            summary: long,
            slot_id: None,
            track: None,
            tile_status: None,
            surface_override: None,
            metrics: None,
        });
        assert!(capped.truncated);
        assert_eq!(capped.summary.chars().count(), MAX_SPEAK_CHARS);

        let unicode_long = format!("Ação bloqueada: {}", "🚀".repeat(300));
        let unicode_capped = emit_surface_receipt(&SurfaceRequest {
            event_kind: EventKind::Blocker,
            summary: unicode_long,
            slot_id: None,
            track: None,
            tile_status: None,
            surface_override: None,
            metrics: None,
        });
        assert!(unicode_capped.truncated);
        assert_eq!(unicode_capped.summary.chars().count(), MAX_SPEAK_CHARS);
        assert!(unicode_capped.summary.starts_with("Ação bloqueada:"));
    }
}
