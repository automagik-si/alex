//! Strict interface routing and single-track enforcement (Rule 01: CLI & MCP first).

use serde::{Deserialize, Serialize};

/// Execution track governing which interaction interfaces are permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Track {
    GuiOnly,
    GuiAx,
    Hybrid,
}

impl Track {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GuiOnly => "gui_only",
            Self::GuiAx => "gui_ax",
            Self::Hybrid => "hybrid",
        }
    }

    pub const fn allowed_interfaces(self) -> &'static [Interface] {
        match self {
            Self::GuiOnly => &[Interface::GuiPixel],
            Self::GuiAx => &[Interface::Ax, Interface::GuiPixel],
            Self::Hybrid => &[
                Interface::CliMcp,
                Interface::Cdp,
                Interface::Ax,
                Interface::GuiPixel,
            ],
        }
    }

    pub fn allows(self, iface: Interface) -> bool {
        self.allowed_interfaces().contains(&iface)
    }
}

/// Interaction surface/interface in strict descending priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Interface {
    #[serde(rename = "cli/mcp")]
    CliMcp,
    #[serde(rename = "cdp")]
    Cdp,
    #[serde(rename = "ax")]
    Ax,
    #[serde(rename = "gui_pixel")]
    GuiPixel,
}

impl Interface {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CliMcp => "cli/mcp",
            Self::Cdp => "cdp",
            Self::Ax => "ax",
            Self::GuiPixel => "gui_pixel",
        }
    }
}

/// Strict global priority order: `cli/mcp` -> `cdp` -> `ax` -> `gui_pixel`.
pub const PRIORITY_ORDER: [Interface; 4] = [
    Interface::CliMcp,
    Interface::Cdp,
    Interface::Ax,
    Interface::GuiPixel,
];

/// Input request to [`route_interface`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRequest {
    pub track: Track,
    pub available: Vec<Interface>,
    #[serde(default)]
    pub preferred: Option<Interface>,
    #[serde(default)]
    pub batch_tracks: Option<Vec<Track>>,
}

/// Deterministic routing decision returned by [`route_interface`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<Interface>,
    pub track: Track,
    pub priority_order: Vec<Interface>,
    pub reason_code: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overridden_preferred: Option<Interface>,
    pub rejected_interfaces: Vec<Interface>,
}

/// Ensure a slice of tracks contains strictly one distinct track (never blend tracks).
pub fn enforce_single_track(tracks: &[Track]) -> Result<Track, String> {
    let Some(&first) = tracks.first() else {
        return Err("batch_tracks must contain at least one track".into());
    };
    for &t in &tracks[1..] {
        if t != first {
            return Err(format!(
                "track blending forbidden: batch mixes `{}` and `{}`",
                first.as_str(),
                t.as_str()
            ));
        }
    }
    Ok(first)
}

/// Select the highest-priority interface permitted by `req.track`, failing closed on
/// track blending, track violations, or absence of permitted interfaces.
pub fn route_interface(req: &RouteRequest) -> RouteDecision {
    let priority_order = PRIORITY_ORDER.to_vec();
    let mut rejected_interfaces = Vec::new();
    for &iface in &req.available {
        if !req.track.allows(iface) && !rejected_interfaces.contains(&iface) {
            rejected_interfaces.push(iface);
        }
    }

    if let Some(batch) = req.batch_tracks.as_deref() {
        match enforce_single_track(batch) {
            Err(msg) => {
                return RouteDecision {
                    allowed: false,
                    selected: None,
                    track: req.track,
                    priority_order,
                    reason_code: "GATE_TRACK_BLEND".into(),
                    reason: msg,
                    overridden_preferred: None,
                    rejected_interfaces,
                };
            }
            Ok(batch_track) if batch_track != req.track => {
                return RouteDecision {
                    allowed: false,
                    selected: None,
                    track: req.track,
                    priority_order,
                    reason_code: "GATE_TRACK_BLEND".into(),
                    reason: format!(
                        "track blending forbidden: requested track `{}` does not match batch track `{}`",
                        req.track.as_str(),
                        batch_track.as_str()
                    ),
                    overridden_preferred: None,
                    rejected_interfaces,
                };
            }
            Ok(_) => {}
        }
    }

    if let Some(pref) = req.preferred
        && !req.track.allows(pref)
    {
        if !rejected_interfaces.contains(&pref) {
            rejected_interfaces.push(pref);
        }
        return RouteDecision {
            allowed: false,
            selected: None,
            track: req.track,
            priority_order,
            reason_code: "GATE_TRACK_VIOLATION".into(),
            reason: format!(
                "preferred interface `{}` is forbidden on track `{}`",
                pref.as_str(),
                req.track.as_str()
            ),
            overridden_preferred: None,
            rejected_interfaces,
        };
    }

    let selected = PRIORITY_ORDER
        .iter()
        .copied()
        .find(|iface| req.track.allows(*iface) && req.available.contains(iface));

    let Some(sel) = selected else {
        return RouteDecision {
            allowed: false,
            selected: None,
            track: req.track,
            priority_order,
            reason_code: "GATE_NO_ALLOWED_INTERFACE".into(),
            reason: format!(
                "no available interface is permitted on track `{}`",
                req.track.as_str()
            ),
            overridden_preferred: None,
            rejected_interfaces,
        };
    };

    let overridden_preferred = req.preferred.filter(|&p| p != sel);
    let (reason_code, reason) = if let Some(pref) = overridden_preferred {
        if req.available.contains(&pref) {
            (
                "ROUTED_PRIORITY_OVERRIDE".into(),
                format!(
                    "selected higher-priority `{}` over preferred `{}` on track `{}`",
                    sel.as_str(),
                    pref.as_str(),
                    req.track.as_str()
                ),
            )
        } else {
            (
                "ROUTED_PREFERRED_UNAVAILABLE".into(),
                format!(
                    "preferred `{}` is unavailable; selected `{}` on track `{}`",
                    pref.as_str(),
                    sel.as_str(),
                    req.track.as_str()
                ),
            )
        }
    } else {
        (
            "ROUTED".into(),
            format!(
                "selected `{}` on track `{}`",
                sel.as_str(),
                req.track.as_str()
            ),
        )
    };

    RouteDecision {
        allowed: true,
        selected: Some(sel),
        track: req.track,
        priority_order,
        reason_code,
        reason,
        overridden_preferred,
        rejected_interfaces,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_prefers_cli_mcp_over_lower_priority_and_overrides_preferred() {
        let dec = route_interface(&RouteRequest {
            track: Track::Hybrid,
            available: vec![
                Interface::GuiPixel,
                Interface::Ax,
                Interface::Cdp,
                Interface::CliMcp,
            ],
            preferred: Some(Interface::GuiPixel),
            batch_tracks: None,
        });
        assert!(dec.allowed);
        assert_eq!(dec.selected, Some(Interface::CliMcp));
        assert_eq!(dec.overridden_preferred, Some(Interface::GuiPixel));
        assert_eq!(dec.reason_code, "ROUTED_PRIORITY_OVERRIDE");
        assert!(dec.rejected_interfaces.is_empty());
        assert_eq!(dec.priority_order, PRIORITY_ORDER);
    }

    #[test]
    fn gui_only_rejects_non_pixel_available_and_selects_pixel() {
        let dec = route_interface(&RouteRequest {
            track: Track::GuiOnly,
            available: vec![Interface::CliMcp, Interface::Ax, Interface::GuiPixel],
            preferred: None,
            batch_tracks: None,
        });
        assert!(dec.allowed);
        assert_eq!(dec.selected, Some(Interface::GuiPixel));
        assert_eq!(dec.rejected_interfaces, vec![Interface::CliMcp, Interface::Ax]);
        assert_eq!(dec.reason_code, "ROUTED");
    }

    #[test]
    fn gui_only_fails_closed_on_disallowed_preferred() {
        let dec = route_interface(&RouteRequest {
            track: Track::GuiOnly,
            available: vec![Interface::GuiPixel, Interface::Ax],
            preferred: Some(Interface::Ax),
            batch_tracks: None,
        });
        assert!(!dec.allowed);
        assert_eq!(dec.selected, None);
        assert_eq!(dec.reason_code, "GATE_TRACK_VIOLATION");
    }

    #[test]
    fn gui_ax_prefers_ax_over_gui_pixel_and_blocks_cdp_preferred() {
        let ok = route_interface(&RouteRequest {
            track: Track::GuiAx,
            available: vec![Interface::GuiPixel, Interface::Ax, Interface::Cdp],
            preferred: Some(Interface::GuiPixel),
            batch_tracks: None,
        });
        assert!(ok.allowed);
        assert_eq!(ok.selected, Some(Interface::Ax));
        assert_eq!(ok.overridden_preferred, Some(Interface::GuiPixel));
        assert_eq!(ok.rejected_interfaces, vec![Interface::Cdp]);

        let deny = route_interface(&RouteRequest {
            track: Track::GuiAx,
            available: vec![Interface::Ax, Interface::Cdp],
            preferred: Some(Interface::Cdp),
            batch_tracks: None,
        });
        assert!(!deny.allowed);
        assert_eq!(deny.reason_code, "GATE_TRACK_VIOLATION");
    }

    #[test]
    fn no_allowed_interface_fails_closed() {
        let dec = route_interface(&RouteRequest {
            track: Track::GuiOnly,
            available: vec![Interface::CliMcp, Interface::Cdp],
            preferred: None,
            batch_tracks: None,
        });
        assert!(!dec.allowed);
        assert_eq!(dec.reason_code, "GATE_NO_ALLOWED_INTERFACE");
        assert_eq!(dec.rejected_interfaces, vec![Interface::CliMcp, Interface::Cdp]);
    }

    #[test]
    fn batch_track_blending_is_blocked() {
        assert!(enforce_single_track(&[]).is_err());
        assert_eq!(enforce_single_track(&[Track::Hybrid, Track::Hybrid]), Ok(Track::Hybrid));
        assert!(enforce_single_track(&[Track::Hybrid, Track::GuiOnly]).is_err());

        let dec = route_interface(&RouteRequest {
            track: Track::Hybrid,
            available: vec![Interface::CliMcp],
            preferred: None,
            batch_tracks: Some(vec![Track::Hybrid, Track::GuiAx]),
        });
        assert!(!dec.allowed);
        assert_eq!(dec.reason_code, "GATE_TRACK_BLEND");

        let mismatch = route_interface(&RouteRequest {
            track: Track::Hybrid,
            available: vec![Interface::CliMcp],
            preferred: None,
            batch_tracks: Some(vec![Track::GuiAx]),
        });
        assert!(!mismatch.allowed);
        assert_eq!(mismatch.reason_code, "GATE_TRACK_BLEND");

        let empty_batch = route_interface(&RouteRequest {
            track: Track::Hybrid,
            available: vec![Interface::CliMcp],
            preferred: None,
            batch_tracks: Some(vec![]),
        });
        assert!(!empty_batch.allowed);
        assert_eq!(empty_batch.reason_code, "GATE_TRACK_BLEND");
    }

    #[test]
    fn preferred_unavailable_uses_distinct_reason_code() {
        let dec = route_interface(&RouteRequest {
            track: Track::Hybrid,
            available: vec![Interface::GuiPixel],
            preferred: Some(Interface::CliMcp),
            batch_tracks: None,
        });
        assert!(dec.allowed);
        assert_eq!(dec.selected, Some(Interface::GuiPixel));
        assert_eq!(dec.overridden_preferred, Some(Interface::CliMcp));
        assert_eq!(dec.reason_code, "ROUTED_PREFERRED_UNAVAILABLE");
        assert!(dec.reason.contains("unavailable"));
    }
}
