//! Private disk state, never returned on the WorldProvider wire.
//!
//! Because durable campaign snapshots require a dedicated single-session isolated engine
//! (`self.sessions.len() == 1`), `capture` and `resume` explicitly persist and restore the
//! process-global unscoped `fault_queue` alongside `SessionApiCheckpoint` (in contrast to
//! multi-session `world.checkpoint` / `world.restore`, which checkpoints only session-scoped
//! `EpisodeApiState::session_faults` so one session's restore never perturbs another).
use super::*;
use crate::sim_api::ArmedFault;
use anyhow::ensure;
use std::collections::VecDeque;

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Snapshot {
    pub world: WorldCheckpoint,
    faults: VecDeque<ArmedFault>,
}

impl SimWorldEngine {
    pub(crate) fn capture(&self, id: &str) -> Result<Snapshot> {
        ensure!(
            self.sessions.len() == 1,
            "campaign requires an isolated engine"
        );
        let session = self
            .sessions
            .get(id)
            .ok_or_else(|| anyhow!("unknown episode"))?;
        let (api, faults) = if let Some(rt) = &self.sim_api {
            let state = rt
                .snapshot_session(id)
                .ok_or_else(|| anyhow!("missing API state"))?;
            (Some(state), rt.campaign_faults())
        } else {
            (None, VecDeque::new())
        };
        Ok(Snapshot {
            world: session.snapshot(api),
            faults,
        })
    }

    pub(crate) fn resume(&mut self, id: &str, snapshot: &Snapshot) -> Result<()> {
        ensure!(
            self.sessions.len() == 1,
            "campaign requires an isolated engine"
        );
        let session = self
            .sessions
            .get_mut(id)
            .ok_or_else(|| anyhow!("unknown episode"))?;
        let cp = &snapshot.world;
        ensure!(
            cp.turn as usize == cp.turns.len()
                && cp.turn <= session.max_turns
                && cp
                    .turns
                    .iter()
                    .enumerate()
                    .all(|(i, t)| t.turn as usize == i + 1)
                && cp.world_state["citizen"] == session.world_state["citizen"],
            "inconsistent campaign checkpoint"
        );
        match (&self.sim_api, &cp.api_state) {
            (Some(rt), Some(api)) => {
                ensure!(
                    api.state.session_id == id
                        && api.state.scenario_id == session.scenario.id
                        && api.state.seed == session.seed,
                    "API checkpoint belongs to another episode"
                );
                let initial = rt
                    .snapshot_session(id)
                    .ok_or_else(|| anyhow!("missing initial API state"))?;
                ensure!(
                    initial.state.entities.get("citizen") == api.state.entities.get("citizen"),
                    "API checkpoint citizen mismatch"
                );
                rt.restore_session(id, api.clone());
                rt.restore_campaign_faults(snapshot.faults.clone());
            }
            (None, None) if snapshot.faults.is_empty() => {}
            _ => anyhow::bail!("API checkpoint mismatch"),
        }
        session.apply_snapshot(cp);
        Ok(())
    }
}
