export const meta = {
  name: 'workfly-draft',
  description: 'Discover a repeatable procedure from repo sources, draft a 6-primitive .alex/workflows/<name>.js script, and adversarially verify it.',
  whenToUse: 'Converting a repeatable engineering runbook or review ritual into a native Alex dynamic workflow script.',
  phases: [
    { title: 'Discover', detail: 'Extract deterministic control flow, agent steps, and schemas from source docs' },
    { title: 'Draft', detail: 'Write the 6-primitive workflow JS into target path' },
    { title: 'Verify', detail: 'Adversarially validate syntax, static meta, sandbox purity, and error paths' },
  ],
};

const DISCOVER_SCHEMA = {
  type: 'object',
  required: ['workflowName', 'phases', 'steps', 'risks'],
  properties: {
    workflowName: { type: 'string' },
    phases: { type: 'array', items: { type: 'string' } },
    steps: { type: 'array', items: { type: 'string' } },
    risks: { type: 'array', items: { type: 'string' } },
  },
};

const DRAFT_SCHEMA = {
  type: 'object',
  required: ['writtenPath', 'summary'],
  properties: {
    writtenPath: { type: 'string' },
    summary: { type: 'string' },
  },
};

const VERIFY_SCHEMA = {
  type: 'object',
  required: ['passed', 'findings'],
  properties: {
    passed: { type: 'boolean' },
    findings: { type: 'array', items: { type: 'string' } },
  },
};

const objective = typeof args === 'string' ? args.trim() : String((args && args.objective) || '').trim();
const sources = (args && Array.isArray(args.sources)) ? args.sources : [];
const targetDir = (args && typeof args.targetDir === 'string') ? args.targetDir : '.alex/workflows';
if (!objective) {
  return { ok: false, error: 'Missing `objective` in args.' };
}

phase('Discover');
const spec = await agent(
  [
    `Read the referenced procedure sources (read-only) and extract the deterministic control flow, agent steps, JSON schemas, and edge cases.`,
    `Objective: ${objective}`,
    sources.length ? `Sources: ${JSON.stringify(sources)}` : '',
  ].filter(Boolean).join('\n\n'),
  { label: 'workfly:discover', phase: 'Discover', schema: DISCOVER_SCHEMA, model: 'worker', effort: 'medium', read_only: true }
);
if (!spec) {
  return { ok: false, error: 'Discovery failed.' };
}

phase('Draft');
const draft = await agent(
  [
    `Write a clean, sandbox-pure 6-primitive Alex workflow script to "${targetDir}/${spec.workflowName}.js".`,
    'Contract: top-level pure-literal `export const meta = { name, description, whenToUse, phases }`; body uses ONLY (args, agent, parallel, pipeline, phase, log); zero Node/fs/net imports; validate with `alex-workflow validate` if available.',
    `Discovered spec:\n${JSON.stringify(spec, null, 2)}`,
  ].join('\n\n'),
  { label: 'workfly:draft', phase: 'Draft', schema: DRAFT_SCHEMA, model: 'reasoner', effort: 'high', read_only: false }
);
if (!draft) {
  return { ok: false, error: 'Drafting failed.', spec };
}

phase('Verify');
const check = await agent(
  `Adversarially inspect "${draft.writtenPath}" read-only: verify static export const meta literal, zero disallowed globals, schema-checked agent calls, honest null/quorum handling, and clean return shape.`,
  { label: 'workfly:verify', phase: 'Verify', schema: VERIFY_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
);

return {
  ok: Boolean(check && check.passed),
  writtenPath: draft.writtenPath,
  spec,
  verification: check,
};
