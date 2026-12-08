export const meta = {
  name: 'council',
  description: 'Four independent read-only lenses (technical, product, risk, dissent) followed by quorum-gated synthesis.',
  whenToUse: 'Consequential architecture, security, or scope decisions that benefit from independent multi-perspective scrutiny without editing files.',
  phases: [
    { title: 'Lenses', detail: 'Run technical, product, risk, and dissenting reviewers in parallel (read-only)' },
    { title: 'Synthesis', detail: 'Synthesize a concrete decision with tradeoffs, conditions, and unreached lenses' },
  ],
};

const LENSES = [
  {
    key: 'technical',
    focus: 'Architecture, performance, failure modes, maintainability, and implementation cost.',
  },
  {
    key: 'product',
    focus: 'User value, developer ergonomics, scope clarity, and whether this solves the real problem.',
  },
  {
    key: 'risk',
    focus: 'Security, data loss, rollout blast radius, reversibility, and hidden dependencies.',
  },
  {
    key: 'dissent',
    focus: 'Strongest steel-man argument AGAINST the proposal and the cleanest simpler alternative.',
  },
];

const LENS_SCHEMA = {
  type: 'object',
  required: ['lens', 'stance', 'keyPoints', 'blockingConcerns', 'recommendation'],
  properties: {
    lens: { type: 'string' },
    stance: { type: 'string', enum: ['APPROVE', 'CONDITIONAL', 'REJECT'] },
    keyPoints: { type: 'array', items: { type: 'string' } },
    blockingConcerns: { type: 'array', items: { type: 'string' } },
    recommendation: { type: 'string' },
  },
};

const SYNTH_SCHEMA = {
  type: 'object',
  required: ['decision', 'rationale', 'conditions', 'dissentSummary', 'nextSteps'],
  properties: {
    decision: { type: 'string', enum: ['PROCEED', 'PROCEED_WITH_CONDITIONS', 'REVISE', 'REJECT'] },
    rationale: { type: 'string' },
    conditions: { type: 'array', items: { type: 'string' } },
    dissentSummary: { type: 'string' },
    nextSteps: { type: 'array', items: { type: 'string' } },
  },
};

const decision = typeof args === 'string' ? args.trim() : String((args && (args.decision || args.proposal || args.question)) || '').trim();
if (!decision) {
  return { ok: false, error: 'Missing decision/proposal string in args.' };
}
const constraints = (args && Array.isArray(args.constraints)) ? args.constraints : [];
const contextNote = (args && typeof args.context === 'string') ? args.context : '';
const quorum = (args && Number.isInteger(args.quorum)) ? Math.max(2, Math.min(4, args.quorum)) : 3;

log(`Convening council (quorum=${quorum}) on: ${decision.slice(0, 120)}`);

phase('Lenses');
const raw = await parallel(
  LENSES.map((lens) => () =>
    agent(
      [
        `You are the independent READ-ONLY "${lens.key}" lens in a technical council.`,
        `Focus: ${lens.focus}`,
        `Proposal / Decision:\n${decision}`,
        constraints.length ? `Constraints:\n- ${constraints.join('\n- ')}` : '',
        contextNote ? `Additional context:\n${contextNote}` : '',
        'Inspect relevant workspace files read-only if needed. Never edit files. Cite concrete file:line evidence where relevant.',
      ].filter(Boolean).join('\n\n'),
      { label: `lens:${lens.key}`, phase: 'Lenses', schema: LENS_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
    )
  )
);

const responded = [];
const notConvened = [];
for (let i = 0; i < LENSES.length; i++) {
  if (raw[i]) {
    responded.push({ key: LENSES[i].key, response: raw[i] });
  } else {
    notConvened.push(LENSES[i].key);
  }
}

if (responded.length < quorum) {
  return {
    ok: false,
    error: `Quorum not met: ${responded.length}/${quorum} lenses responded.`,
    responded,
    notConvened,
  };
}

phase('Synthesis');
const synth = await agent(
  [
    'Synthesize the following independent council lens assessments into one crisp decision.',
    `Proposal:\n${decision}`,
    `Lens reports:\n${JSON.stringify(responded, null, 2)}`,
    notConvened.length ? `Lenses that did not respond (do not fabricate their views): ${notConvened.join(', ')}` : '',
    'Weigh concrete evidence over rhetoric. Preserve the strongest dissenting point explicitly.',
  ].filter(Boolean).join('\n\n'),
  { label: 'synthesis', phase: 'Synthesis', schema: SYNTH_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
);

if (!synth) {
  return { ok: false, error: 'Synthesis agent returned no valid JSON.', lenses: responded, notConvened };
}

log(`Council decision: ${synth.decision}`);
return {
  ok: true,
  decision: synth.decision,
  synthesis: synth,
  lenses: responded,
  notConvened,
};
