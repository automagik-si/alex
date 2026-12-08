export const meta = {
  name: 'brainstorm-round',
  description: 'Single-round design explorer: scout codebase in parallel, compose crisp options + blocking user questions, and sanity-check trade-offs.',
  whenToUse: 'Ambiguous ideas or architecture choices where you want concrete codebase facts, 2-3 options, and minimal sharp questions before writing code.',
  phases: [
    { title: 'Plan', detail: 'Break the idea into 2-3 focused read-only codebase scout questions' },
    { title: 'Scouts', detail: 'Run codebase scouts in parallel (read-only)' },
    { title: 'Compose', detail: 'Produce concrete design options, trade-offs, and crisp open questions' },
  ],
};

const PLAN_SCHEMA = {
  type: 'object',
  required: ['scouts', 'coreProblem'],
  properties: {
    coreProblem: { type: 'string' },
    scouts: {
      type: 'array',
      items: {
        type: 'object',
        required: ['id', 'question'],
        properties: {
          id: { type: 'string' },
          question: { type: 'string' },
        },
      },
    },
  },
};

const SCOUT_SCHEMA = {
  type: 'object',
  required: ['id', 'findings', 'constraints'],
  properties: {
    id: { type: 'string' },
    findings: { type: 'array', items: { type: 'string' } },
    constraints: { type: 'array', items: { type: 'string' } },
  },
};

const COMPOSE_SCHEMA = {
  type: 'object',
  required: ['problemStatement', 'options', 'recommendedOption', 'openQuestions'],
  properties: {
    problemStatement: { type: 'string' },
    options: {
      type: 'array',
      items: {
        type: 'object',
        required: ['name', 'summary', 'pros', 'cons'],
        properties: {
          name: { type: 'string' },
          summary: { type: 'string' },
          pros: { type: 'array', items: { type: 'string' } },
          cons: { type: 'array', items: { type: 'string' } },
        },
      },
    },
    recommendedOption: { type: 'string' },
    openQuestions: { type: 'array', items: { type: 'string' } },
  },
};

const idea = typeof args === 'string' ? args.trim() : String((args && (args.idea || args.request || args.topic)) || '').trim();
const priorAnswers = (args && typeof args.answers === 'string') ? args.answers : '';
if (!idea) {
  return { ok: false, error: 'Missing idea/request string in args.' };
}

phase('Plan');
const plan = await agent(
  [
    'Decompose this design idea into at most 3 targeted read-only codebase scout questions.',
    `Idea:\n${idea}`,
    priorAnswers ? `Prior user answers:\n${priorAnswers}` : '',
  ].filter(Boolean).join('\n\n'),
  { label: 'brainstorm:plan', phase: 'Plan', schema: PLAN_SCHEMA, model: 'worker', effort: 'low', read_only: true }
);
if (!plan || !Array.isArray(plan.scouts)) {
  return { ok: false, error: 'Failed to plan codebase scouts.' };
}

phase('Scouts');
const scoutSpecs = plan.scouts.slice(0, 3);
const scoutReports = await parallel(
  scoutSpecs.map((s) => () =>
    agent(
      `Investigate strictly read-only for brainstorm scout "${s.id}":\n${s.question}\nCite exact file:line facts and hard constraints.`,
      { label: `scout:${s.id}`, phase: 'Scouts', schema: SCOUT_SCHEMA, model: 'worker', effort: 'medium', read_only: true }
    )
  )
);

phase('Compose');
const composed = await agent(
  [
    'Compose a concise, concrete design round grounded strictly in the codebase scout findings.',
    'Keep openQuestions strictly to decisions only the human owner can make (max 4 questions). Never edit files.',
    `Idea:\n${idea}`,
    priorAnswers ? `Prior answers:\n${priorAnswers}` : '',
    `Scout reports:\n${JSON.stringify(scoutReports.filter(Boolean), null, 2)}`,
  ].filter(Boolean).join('\n\n'),
  { label: 'brainstorm:compose', phase: 'Compose', schema: COMPOSE_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
);

if (!composed) {
  return { ok: false, error: 'Failed to compose design options.' };
}

log(`Brainstorm composed ${composed.options.length} option(s), ${composed.openQuestions.length} open question(s).`);
return {
  ok: true,
  design: composed,
  scouts: scoutReports.filter(Boolean),
};
