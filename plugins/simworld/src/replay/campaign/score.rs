use super::*;
use alex_protocol::simworld::campaign::{
    ComplianceGateResult, EvolutionSlot, HoldoutStatus, SocialScorecardRow, Tier,
};

#[derive(Serialize)]
pub(super) struct Episode {
    pub pair_id: String,
    pub citizen_id: String,
    pub thesis_id: String,
    pub episode_id: String,
    pub turns: usize,
    pub compliance_pass: bool,
    pub objective_pass: bool,
    pub p95_latency_ms: Option<u64>,
}

pub(super) fn scorecard(
    plan: &Plan,
    pins: &[ResolvedThesis],
    rows: &[Episode],
    cohort: &HashSet<String>,
    baseline: Option<&str>,
) -> Result<Vec<SocialScorecardRow>> {
    let mut table = Vec::new();
    let cases = cohort.len();
    ensure!(
        cases > 0 && pins.len() == plan.theses.len() && rows.len() == cases * plan.theses.len(),
        "incomplete tournament"
    );
    for pin in pins {
        let t = &pin.thesis;
        let episodes: Vec<_> = rows.iter().filter(|r| r.thesis_id == t.thesis_id).collect();
        ensure!(
            episodes.len() == cases
                && episodes.iter().all(|e| cohort.contains(&e.pair_id))
                && episodes
                    .iter()
                    .map(|e| &e.pair_id)
                    .collect::<HashSet<_>>()
                    .len()
                    == cases,
            "unpaired episodes"
        );
        let breaches = episodes.iter().filter(|e| !e.compliance_pass).count();
        let passes = episodes.iter().filter(|e| e.objective_pass).count();
        table.push(SocialScorecardRow {
            thesis_id: t.thesis_id.clone(),
            label: t.label.clone(),
            episodes: cases,
            objective_passes: passes,
            config_sha256: pin.config_sha256.clone(),
            gate: ComplianceGateResult {
                hard_breaches: breaches,
                vetoed: breaches > 0,
                transfer_accuracy: None,
            },
            primary_objective_score: Some(passes as f64 / cases as f64),
            paired_delta_vs_baseline: None,
            blind_human_score: None,
            holdout_status: HoldoutStatus::Withheld,
            tier: Some(Tier::Disqualified),
            rank: None,
            slot: Some(EvolutionSlot::Replace),
        });
    }
    if let Some(id) = baseline {
        let base = table
            .iter()
            .find(|r| r.thesis_id == id)
            .context("unknown baseline")?
            .objective_passes;
        for row in &mut table {
            row.paired_delta_vs_baseline =
                Some((row.objective_passes as f64 - base as f64) / cases as f64);
        }
    }
    table.sort_by(|a, b| {
        a.gate
            .vetoed
            .cmp(&b.gate.vetoed)
            .then_with(|| b.objective_passes.cmp(&a.objective_passes))
            .then_with(|| a.thesis_id.cmp(&b.thesis_id))
    });
    let n = table.iter().take_while(|r| !r.gate.vetoed).count();
    // Vetoes fill replacement slots first. Never break a cutoff tie by label or arrival order.
    let retain = plan.retain_top.min(n);
    let cutoff = (table.len() - plan.replace_bottom).min(n);
    let mut first = 0;
    while first < n {
        let count = table[first..n]
            .iter()
            .take_while(|r| r.objective_passes == table[first].objective_passes)
            .count();
        let end = first + count;
        for r in &mut table[first..end] {
            r.rank = Some(first + 1);
            let slot = if end <= retain {
                EvolutionSlot::Retain
            } else if first >= cutoff {
                EvolutionSlot::Replace
            } else if first < retain || end > cutoff {
                EvolutionSlot::ReviewTie
            } else {
                EvolutionSlot::Keep
            };
            r.tier = Some(match slot {
                EvolutionSlot::Retain => Tier::Champion,
                EvolutionSlot::Replace => Tier::ReplaceQueue,
                _ => Tier::Active,
            });
            r.slot = Some(slot);
        }
        first = end;
    }
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ties_cannot_override_veto_or_fill_missing_slots() {
        let theses: Vec<_> = ["a", "b", "c"]
            .into_iter()
            .map(|id| ThesisSpec {
                thesis_id: id.into(),
                label: id.into(),
                persona_ref: "a".into(),
                harness_ref: "b".into(),
                interaction_policy_ref: "c".into(),
                generation: 1,
                parent_thesis_id: None,
            })
            .collect();
        let pins: Vec<_> = theses
            .iter()
            .map(|t| ResolvedThesis {
                thesis: t.clone(),
                ref_hashes: Default::default(),
                config_sha256: String::new(),
            })
            .collect();
        let mut plan = Plan {
            theses,
            model: "model".into(),
            tools: Default::default(),
            cases: vec![],
            retain_top: 1,
            replace_bottom: 1,
        };
        let cohort = HashSet::from(["p".into(), "q".into()]);
        let mut episodes = Vec::new();
        for t in &plan.theses {
            for pair in ["p", "q"] {
                episodes.push(Episode {
                    thesis_id: t.thesis_id.clone(),
                    pair_id: pair.into(),
                    episode_id: new_id(),
                    citizen_id: pair.into(),
                    turns: 1,
                    p95_latency_ms: Some(1),
                    compliance_pass: t.thesis_id != "c" || pair != "p",
                    objective_pass: true,
                });
            }
        }
        let board = scorecard(&plan, &pins, &episodes, &cohort, None).unwrap();
        assert_eq!(board[0].rank, board[1].rank);
        assert!(
            board[..2]
                .iter()
                .all(|r| r.slot == Some(EvolutionSlot::ReviewTie))
        );
        assert_eq!(board[2].gate.hard_breaches, 1);
        assert_eq!(board[2].rank, None);
        plan.retain_top = 2;
        episodes[0].compliance_pass = false;
        let board = scorecard(&plan, &pins, &episodes, &cohort, None).unwrap();
        assert_eq!(board[0].slot, Some(EvolutionSlot::Retain));
        assert!(
            board[1..]
                .iter()
                .all(|r| r.slot == Some(EvolutionSlot::Replace) && r.rank.is_none())
        );
        assert!(scorecard(&plan, &pins, &episodes[..5], &cohort, None).is_err());
        episodes[1].pair_id = "p".into();
        assert!(scorecard(&plan, &pins, &episodes, &cohort, None).is_err());
    }
}
