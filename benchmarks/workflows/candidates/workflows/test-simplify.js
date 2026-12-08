export const meta = {
  name: 'test-simplify',
  description: 'Inventory test suites, audit redundant tests in parallel lanes, adversarially refute proposed deletions, and report safe cuts.',
  whenToUse: 'Trimming redundant, flaky, or ceremony-heavy tests without losing real regression coverage.',
  phases: [
    { title: 'Inventory', detail: 'Group test files into parallel audit lanes' },
    { title: 'Lane audit', detail: 'Find duplicate or low-signal tests per lane (read-only)' },
    { title: 'Refutation', detail: 'Adversarially verify each proposed cut does not drop unique coverage' },
    { title: 'Select', detail: 'Emit ranked safe cuts with exact test names and proof' },
  ],
};

const INVENTORY_SCHEMA = {
  type: 'object',
  required: ['lanes'],
  properties: {
    lanes: {
      type: 'array',
      items: {
        type: 'object',
        required: ['id', 'files'],
        properties: {
          id: { type: 'string' },
          files: { type: 'array', items: { type: 'string' } },
        },
      },
    },
  },
};

const LANE_SCHEMA = {
  type: 'object',
  required: ['laneId', 'candidates'],
  properties: {
    laneId: { type: 'string' },
    candidates: {
      type: 'array',
      items: {
        type: 'object',
        required: ['id', 'location', 'reason', 'coveredBy'],
        properties: {
          id: { type: 'string' },
          location: { type: 'string' },
          reason: { type: 'string' },
          coveredBy: { type: 'string' },
        },
      },
    },
  },
};

const REFUTE_SCHEMA = {
  type: 'object',
  required: ['id', 'safeToRemove', 'uniqueCoverageRisk', 'rationale'],
  properties: {
    id: { type: 'string' },
    safeToRemove: { type: 'boolean' },
    uniqueCoverageRisk: { type: 'string' },
    rationale: { type: 'string' },
  },
};

const scope = typeof args === 'string' ? args.trim() : String((args && (args.scope || args.target)) || 'test suite').trim();

phase('Inventory');
const inv = await agent(
  `Discover test files in scope "${scope}" (read-only) and group them into 2-4 balanced lanes.`,
  { label: 'inventory:tests', phase: 'Inventory', schema: INVENTORY_SCHEMA, model: 'worker', effort: 'low', read_only: true }
);
if (!inv || !Array.isArray(inv.lanes) || inv.lanes.length === 0) {
  return { ok: false, error: 'No test lanes discovered.' };
}

phase('Lane audit');
const laneResults = await parallel(
  inv.lanes.slice(0, 4).map((lane) => () =>
    agent(
      `Inspect test files in lane "${lane.id}" (${JSON.stringify(lane.files)}) strictly read-only. Identify strictly redundant or zero-signal tests and cite which stronger test already covers the exact behavior.`,
      { label: `lane:${lane.id}`, phase: 'Lane audit', schema: LANE_SCHEMA, model: 'worker', effort: 'medium', read_only: true }
    )
  )
);

const candidates = [];
for (const lr of laneResults) {
  if (lr && Array.isArray(lr.candidates)) {
    candidates.push(...lr.candidates);
  }
}

if (candidates.length === 0) {
  return { ok: true, safeCuts: [], rejectedCuts: [], summary: 'No redundant test cuts proposed.' };
}

phase('Refutation');
const bounded = candidates.slice(0, 8);
const refutations = await parallel(
  bounded.map((cand) => () =>
    agent(
      `Adversarially try to REFUTE removing test "${cand.id}" at ${cand.location} (proposed because: ${cand.reason}; allegedly covered by ${cand.coveredBy}). Read both tests directly (read-only). Set safeToRemove=false if it covers ANY unique branch, error code, or regression.`,
      { label: `refute:${cand.id}`, phase: 'Refutation', schema: REFUTE_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
    )
  )
);

phase('Select');
const safeCuts = [];
const rejectedCuts = [];
for (let i = 0; i < bounded.length; i++) {
  const ref = refutations[i];
  if (ref && ref.safeToRemove) {
    safeCuts.push({ candidate: bounded[i], verification: ref });
  } else {
    rejectedCuts.push({ candidate: bounded[i], verification: ref || { safeToRemove: false, rationale: 'refuter did not respond' } });
  }
}

log(`Test simplify complete: ${safeCuts.length} safe cut(s), ${rejectedCuts.length} protected.`);
return { ok: true, safeCuts, rejectedCuts };
