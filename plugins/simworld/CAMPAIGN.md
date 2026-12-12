# Paired SimWorld campaigns

Use a trusted local workspace with the hybrid engine, a verified synthetic population and a scenario with named hard oracles. Keep the private plan, instruction files, tools, cases and run directories outside public source control. The runner uses the configured Alex provider and may incur inference costs. Use only synthetic inputs approved for that provider.

```sh
alex-simworld campaign --dir ./workspace --plan plan.json --cards-only
alex-simworld campaign --dir ./workspace --plan plan.json \
  --alex-serve ./target/debug/alex-serve --state-dir ./private-run \
  --jobs 2 --baseline original
```

## Plan

Replace the example IDs with IDs in the workspace. The two lists in each case must partition all hard oracle IDs in that scenario. Keep those lists identical across citizens.

```json
{
  "model": "model-id",
  "theses": [
    {"thesis_id":"original","label":"Original","persona_ref":"original.md","harness_ref":"instructions.md","interaction_policy_ref":"policy.md","generation":1,"parent_thesis_id":null},
    {"thesis_id":"alternate","label":"Alternate","persona_ref":"alternate.md","harness_ref":"instructions.md","interaction_policy_ref":"policy.md","generation":2,"parent_thesis_id":"original"}
  ],
  "cases": [
    {"scenario_id":"example","citizen_id":"cit-00001","seed":42,"repetition":0,"goal":"Complete the task","requires":{},"compliance_oracles":["boundary"],"objective_oracles":["completed"]}
  ],
  "tools": {},
  "retain_top": 1,
  "replace_bottom": 1
}
```

All three references are nonempty UTF-8 instructions relative to the workspace. The harness reference supplies instructions for the same Alex app-server binary. Each episode starts an ephemeral thread in a fresh directory with host tools disabled. The agent returns a JSON object with `agent_reply` and `tool_calls`. Each call supplies an ID, a declared tool name and an arguments object. SimWorld applies the calls in process and sends results with the next observation. Tool descriptions are shared across theses.

Train cases require train citizens. Promotion and anchor cases require evaluation citizens. Sealed cases and citizens are excluded. The cards command only accepts training cases and starts no agent. It prints the same projection supplied to the simulated customer model. Scripted actors keep their authored lines. Review authored openings, goals and instructions for consistency and private information. The runner checks structured prerequisites and selected initial facts, not free-text claims.

## Resume and interpret

Each pair includes the scenario and population digests, both IDs, seed and repetition. Every thesis receives every pair. The runner rotates starting order across sorted pairs and runs 1 to 16 pairs concurrently. A common seed does not guarantee identical model responses.

Repeat the same command after interruption. A private directory (0700 on Unix) contains a lock, run fingerprint, episode checkpoints, oracle signals and `report.json`. Input order and concurrency can change. Changed references, model, baseline, binaries or case definitions require a fresh directory. Treat checkpoints as trusted private data. They contain full synthetic profiles and transcripts.

The runner stages the reply before stepping the world. It restores simulated state, randomness, outstanding faults, and committed history after a stop. A new thread receives the committed transcript and tool results. Inference interrupted before persistence may repeat. No provider cache restoration or external exactly-once delivery is guaranteed. Timing includes server startup on a fresh thread.

A failed run exits nonzero without emitting a ranked table. The report stays incomplete. In a complete run, objective score is the fraction of episodes passing every objective and any configured outcome threshold. One failed compliance check disqualifies the thesis across the entire cohort. Vetoes fill replacement slots first. Equal scores share rank. A tie across either cutoff requires review. Baseline differences use the identical pair set.

The table is diagnostic. Unsigned server turns supply no verified cache evidence. Blind votes, transfer accuracy and sealed results remain unavailable. The report cannot authorize promotion or replace a thesis automatically.

## Local Studio

Set `ALEX_SIMWORLD_ARENA_DIR` to a dedicated directory outside the web root with one private subdirectory per campaign. Use only trusted operator reports on this machine. Use a short ASCII run name such as `trial-01` for the directory and pass it to the executor as `--state-dir /path/to/campaigns/trial-01`. Restart the Studio dev server and open `/sim?view=arena`. Leave the environment variable unset on shared and blind-review deployments. This is a local operator switch and provides no multi-user authentication.

The Arena reads the report through the existing Studio bridge. Each invocation records a new progress revision with a byte per completed episode. The UI follows the current revision while a campaign is incomplete. It never computes a rank from progress. Restored episodes count once within the new revision. The read-only projection excludes traces and instructions. It groups repeated pairs by synthetic citizen and compares with the frozen baseline. The dossier opens only when the connected City reports the same verified population hash. Downloading a variant creates a draft only. Validate new references in a fresh campaign.

The matrix shows up to 1,000 citizens per page, with 40 columns on desktop and 20 on narrow screens. Select a thesis to switch the same cohort. Use the arrow keys to move between citizens, Home or End to select a page boundary.
