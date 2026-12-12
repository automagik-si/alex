use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use std::collections::HashSet;

use alex_protocol::simworld::campaign::{CampaignEvidence, ReplayArm, TurnEvidence};
use alex_protocol::simworld::{TrajectoryTurn, WorldTrajectory};
use anyhow::{Context, Result, ensure};
use uuid::Uuid;

use super::ScenarioEvalRecord;
use crate::oracles::compute_p95_latency_ms;

/// The operator pins a public verifier before starting any command. The
/// driver's stdout is transport only, never the authority on source or usage.
pub(super) fn verify_signature(
    key: &[u8; 32],
    arm: ReplayArm,
    scenario: &str,
    seed: u64,
    turn: &TrajectoryTurn,
    item: &TurnEvidence,
) -> Result<()> {
    let TurnEvidence::Command {
        request_id,
        receipt: Some(r),
    } = item
    else {
        anyhow::bail!("missing backend evidence for {scenario}")
    };
    ensure!(
        Uuid::try_parse(request_id).is_ok() && r.request_id == *request_id,
        "receipt request id mismatch"
    );
    let bytes = r.signing_bytes(arm, scenario, seed, turn)?;
    let sig = hex::decode(&r.signature_hex).context("invalid receipt signature encoding")?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&bytes, &sig)
        .map_err(|_| {
            anyhow::anyhow!(
                "invalid backend signature for scenario {scenario} turn {}",
                turn.turn
            )
        })
}

pub(super) fn usage(item: &TurnEvidence) -> Option<(u64, u64)> {
    let TurnEvidence::Command {
        request_id,
        receipt: Some(r),
    } = item
    else {
        return None;
    };
    if request_id != &r.request_id {
        return None;
    }
    r.live_counts()
}

pub(super) fn summarize<'a>(
    rows: impl Iterator<Item = (&'a WorldTrajectory, &'a [TurnEvidence])> + Clone,
) -> CampaignEvidence {
    let p95_latency_ms = compute_p95_latency_ms(rows.clone().flat_map(|(t, _)| &t.turns));
    let (mut turns, mut timed_turns, mut live_usage_turns) = (0, 0, 0);
    let (mut cached, mut prompt) = (0u128, 0u128);
    let mut complete = true;
    for (trajectory, evidence) in rows {
        turns += trajectory.turns.len();
        complete &= !trajectory.turns.is_empty() && trajectory.turns.len() == evidence.len();
        for (turn, item) in trajectory.turns.iter().zip(evidence) {
            if matches!(item, TurnEvidence::Command { .. })
                && turn.latency_ms.is_some_and(|ms| ms > 0)
            {
                timed_turns += 1;
            }
            if let Some((hits, total)) = usage(item) {
                live_usage_turns += 1;
                cached += u128::from(hits);
                prompt += u128::from(total);
            }
        }
    }
    CampaignEvidence {
        turns,
        timed_turns,
        live_usage_turns,
        p95_latency_ms: p95_latency_ms.filter(|_| complete && timed_turns == turns),
        kv_hit_rate: (complete && prompt > 0 && live_usage_turns == turns)
            .then(|| cached as f64 / prompt as f64),
    }
}

pub(super) fn arm(rows: &[ScenarioEvalRecord]) -> CampaignEvidence {
    summarize(rows.iter().map(|r| (&r.trajectory, r.evidence.as_slice())))
}

/// Verify the source again when importing a stored report. A copied green
/// summary, a missing baseline turn or a reused receipt must never suffice.
pub(super) fn verify_rows(
    rows: &[ScenarioEvalRecord],
    arm: ReplayArm,
    key: &[u8; 32],
    ids: &mut HashSet<String>,
) -> Result<()> {
    for row in rows {
        let trajectory = &row.trajectory;
        ensure!(
            trajectory.scenario_id == row.scenario_id
                && trajectory.seed == row.seed
                && trajectory.split == row.split
                && !trajectory.turns.is_empty()
                && trajectory.turns.len() == row.evidence.len(),
            "inconsistent replay trajectory"
        );
        ensure!(
            !row.hard_pass || row.hard_oracles.iter().all(|sig| !sig.hard || sig.passed),
            "failed oracle contradicts replay result"
        );
        ensure!(
            !row.pass_all || (row.hard_pass && row.hard_oracles.iter().all(|sig| sig.passed)),
            "failed oracle contradicts pass_all"
        );
        for (index, (turn, item)) in trajectory.turns.iter().zip(&row.evidence).enumerate() {
            let TurnEvidence::Command { request_id, .. } = item else {
                anyhow::bail!("missing backend evidence for {}", row.scenario_id)
            };
            ensure!(
                turn.turn as usize == index + 1 && ids.insert(request_id.clone()),
                "duplicate request or out-of-order turn"
            );
            verify_signature(key, arm, &row.scenario_id, row.seed, turn, item)?;
            ensure!(usage(item).is_some(), "incomplete backend evidence");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alex_protocol::simworld::campaign::{BackendReceipt, InferenceSource};
    use serde_json::json;

    #[test]
    fn incomplete_or_mixed_usage_does_not_average_only_the_good_turns() {
        let t: WorldTrajectory = serde_json::from_value(json!({
            "scenario_id":"a","seed":2,"turns":[
              {"turn":1,"observation":{"role":"user","content":"a"},"agent_reply":"b","latency_ms":5},
              {"turn":2,"observation":{"role":"user","content":"c"},"agent_reply":"d","latency_ms":15}
            ]
        })).unwrap();
        let item = |source, cached| TurnEvidence::Command {
            request_id: "a".into(),
            receipt: Some(BackendReceipt {
                request_id: "a".into(),
                source,
                prompt_tokens: Some(8),
                cached_tokens: cached,
                signature_hex: String::new(),
            }),
        };
        for second in [
            item(InferenceSource::Live, None),
            item(InferenceSource::Replay, Some(8)),
            item(InferenceSource::Demo, Some(8)),
            TurnEvidence::Script,
        ] {
            let items = [item(InferenceSource::Live, Some(8)), second];
            let result = summarize(std::iter::once((&t, items.as_slice())));
            assert_eq!(result.live_usage_turns, 1);
            assert_eq!(result.kv_hit_rate, None);
        }
    }
}
