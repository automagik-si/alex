//! OSWorld-MCP heldout split firewall (aligned with `rules/03-benchmark-hygiene.md`).

use serde::{Deserialize, Serialize};

/// Input payload for [`check_heldout_firewall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRequest {
    pub split: String,
    #[serde(default)]
    pub allow_heldout_eval: Option<bool>,
    #[serde(default)]
    pub benchmark: Option<String>,
}

/// Deterministic decision returned by [`check_heldout_firewall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallDecision {
    pub allowed: bool,
    pub split: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub benchmark: Option<String>,
    pub is_heldout: bool,
    pub heldout_read_increment: u64,
    pub reason_code: String,
    pub reason: String,
}

/// Enforce heldout benchmark isolation fail-closed.
pub fn check_heldout_firewall(req: &FirewallRequest) -> FirewallDecision {
    let norm = req.split.trim().to_ascii_lowercase();
    let benchmark = req.benchmark.clone();

    if norm.is_empty() {
        return FirewallDecision {
            allowed: false,
            split: norm,
            benchmark,
            is_heldout: false,
            heldout_read_increment: 0,
            reason_code: "GATE_INVALID_SPLIT".into(),
            reason: "split is empty or whitespace (fail-closed)".into(),
        };
    }

    let collapsed: String = norm
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if collapsed.contains("heldout") {
        if req.allow_heldout_eval == Some(true) {
            return FirewallDecision {
                allowed: true,
                split: norm,
                benchmark,
                is_heldout: true,
                heldout_read_increment: 1,
                reason_code: "ALLOWED_HELDOUT_OPT_IN".into(),
                reason: "heldout split permitted via explicit allow_heldout_eval=true".into(),
            };
        }
        return FirewallDecision {
            allowed: false,
            split: norm,
            benchmark,
            is_heldout: true,
            heldout_read_increment: 0,
            reason_code: "GATE_HELDOUT_FIREWALL".into(),
            reason: "heldout split blocked unless allow_heldout_eval=true".into(),
        };
    }

    if norm == "dev_smoke_30" || (norm.starts_with("dev_") && norm.len() > 4) {
        return FirewallDecision {
            allowed: true,
            split: norm,
            benchmark,
            is_heldout: false,
            heldout_read_increment: 0,
            reason_code: "ALLOWED_DEV_SPLIT".into(),
            reason: "development split permitted".into(),
        };
    }

    FirewallDecision {
        allowed: false,
        split: norm,
        benchmark,
        is_heldout: false,
        heldout_read_increment: 0,
        reason_code: "GATE_UNKNOWN_SPLIT".into(),
        reason: "unknown split rejected fail-closed (expected dev_* or opted-in heldout)".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_handles_dev_heldout_empty_and_unknown() {
        let empty = check_heldout_firewall(&FirewallRequest {
            split: "   ".into(),
            allow_heldout_eval: None,
            benchmark: None,
        });
        assert!(!empty.allowed);
        assert_eq!(empty.reason_code, "GATE_INVALID_SPLIT");

        let dev = check_heldout_firewall(&FirewallRequest {
            split: "  DEV_SMOKE_30 ".into(),
            allow_heldout_eval: None,
            benchmark: Some("osworld-mcp".into()),
        });
        assert!(dev.allowed);
        assert!(!dev.is_heldout);
        assert_eq!(dev.heldout_read_increment, 0);
        assert_eq!(dev.split, "dev_smoke_30");
        assert_eq!(dev.reason_code, "ALLOWED_DEV_SPLIT");

        for h in [
            "heldout_100",
            "osworld_held_out",
            "HELD-OUT-v1",
            "dev_heldout",
            "dev_held out",
            "dev_held.out",
            "dev_held__out",
        ] {
            let blocked = check_heldout_firewall(&FirewallRequest {
                split: h.into(),
                allow_heldout_eval: None,
                benchmark: None,
            });
            assert!(!blocked.allowed);
            assert!(blocked.is_heldout);
            assert_eq!(blocked.heldout_read_increment, 0);
            assert_eq!(blocked.reason_code, "GATE_HELDOUT_FIREWALL");

            let opted = check_heldout_firewall(&FirewallRequest {
                split: h.into(),
                allow_heldout_eval: Some(true),
                benchmark: None,
            });
            assert!(opted.allowed);
            assert!(opted.is_heldout);
            assert_eq!(opted.heldout_read_increment, 1);
            assert_eq!(opted.reason_code, "ALLOWED_HELDOUT_OPT_IN");
        }

        for unk in ["test_public", "dev_"] {
            let unknown = check_heldout_firewall(&FirewallRequest {
                split: unk.into(),
                allow_heldout_eval: Some(true),
                benchmark: None,
            });
            assert!(!unknown.allowed, "expected `{unk}` to be rejected");
            assert!(!unknown.is_heldout);
            assert_eq!(unknown.reason_code, "GATE_UNKNOWN_SPLIT");
        }
    }
}
