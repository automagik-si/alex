export const meta = {
  name: 'evidence-gate',
  description: 'Parallel read-only verification gate (diff audit, test execution, edge-case hunt) returning SHIP, FIX-FIRST, or BLOCKED.',
  whenToUse: 'Before merging, closing a task, or claiming completion when fresh independent verification evidence is required.',
  phases: [
    { title: 'Inspect', detail: 'Run diff-audit, test-verifier, and edge-case-hunter in parallel (read-only)' },
    { title: 'Verdict', detail: 'Consolidate fresh evidence into SHIP, FIX-FIRST, or BLOCKED' },
  ],
};

const CHECK_SCHEMA = {
  type: 'object',
  required: ['lane', 'passed', 'commandsRun', 'blockingFindings', 'notes'],
  properties: {
    lane: { type: 'string' },
    passed: { type: 'boolean' },
    commandsRun: { type: 'array', items: { type: 'string' } },
    blockingFindings: { type: 'array', items: { type: 'string' } },
    notes: { type: 'array', items: { type: 'string' } },
  },
};

const VERDICT_SCHEMA = {
  type: 'object',
  required: ['verdict', 'summary', 'blockingFindings', 'verifiedChecks', 'gaps'],
  properties: {
    verdict: { type: 'string', enum: ['SHIP', 'FIX-FIRST', 'BLOCKED'] },
    summary: { type: 'string' },
    blockingFindings: { type: 'array', items: { type: 'string' } },
    verifiedChecks: { type: 'array', items: { type: 'string' } },
    gaps: { type: 'array', items: { type: 'string' } },
  },
};

const scope = typeof args === 'string' ? args.trim() : String((args && (args.scope || args.target || args.diff)) || 'current workspace diff').trim();
const testCmd = (args && typeof args.testCmd === 'string') ? args.testCmd.trim() : '';
const criteria = (args && Array.isArray(args.criteria)) ? args.criteria : [];

const LANES = [
  {
    key: 'diff-audit',
    prompt: `Audit the code changes in scope (${scope}) strictly read-only. Inspect git status and git diff, check correctness, security boundaries, error handling, and scope hygiene. Never edit files.`,
  },
  {
    key: 'test-verifier',
    prompt: `Run fresh verification checks for scope (${scope}) strictly read-only (never edit source files). ${testCmd ? `Primary command: ${testCmd}` : 'Run the repository test/check commands matching modified files.'} Record exact commands and exit codes.`,
  },
  {
    key: 'edge-case-hunter',
    prompt: `Hunt for subtle regressions, race conditions, boundary inputs, error-path leaks, and unmet acceptance criteria in scope (${scope}) strictly read-only.${criteria.length ? `\nCriteria:\n- ${criteria.join('\n- ')}` : ''}`,
  },
];

phase('Inspect');
log(`Running evidence-gate on: ${scope}`);
const raw = await parallel(
  LANES.map((lane) => () =>
    agent(lane.prompt, {
      label: `gate:${lane.key}`,
      phase: 'Inspect',
      schema: CHECK_SCHEMA,
      model: 'worker',
      effort: 'high',
      read_only: true,
    })
  )
);

const lanes = [];
const notConvened = [];
for (let i = 0; i < LANES.length; i++) {
  if (raw[i]) {
    lanes.push({ key: LANES[i].key, result: raw[i] });
  } else {
    notConvened.push(LANES[i].key);
  }
}

if (lanes.length < 2) {
  return {
    ok: false,
    verdict: 'BLOCKED',
    error: 'Insufficient verification lanes responded.',
    lanes,
    notConvened,
  };
}

phase('Verdict');
const verdict = await agent(
  [
    'Determine the final merge/completion verdict strictly from fresh observed evidence.',
    'Rule: return SHIP ONLY if zero blocking findings exist and tests actually ran and passed.',
    'Return FIX-FIRST for concrete reproducible defects; return BLOCKED if checks could not execute or lanes are missing critical coverage.',
    `Scope: ${scope}`,
    `Lane reports:\n${JSON.stringify(lanes, null, 2)}`,
    notConvened.length ? `Unreached lanes: ${notConvened.join(', ')}` : '',
  ].filter(Boolean).join('\n\n'),
  { label: 'gate:verdict', phase: 'Verdict', schema: VERDICT_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
);

if (!verdict) {
  return { ok: false, verdict: 'BLOCKED', error: 'Verdict judge returned no valid JSON.', lanes, notConvened };
}

log(`Evidence gate verdict: ${verdict.verdict}`);
return {
  ok: verdict.verdict === 'SHIP',
  verdict: verdict.verdict,
  report: verdict,
  lanes,
  notConvened,
};
