export const meta = {
  name: 'docs-audit',
  description: 'Parallel read-only documentation vs live product drift audit across CLI help, README, guides, and error messages.',
  whenToUse: 'Auditing whether documentation, onboarding steps, flags, and examples still match the real live code and CLI.',
  phases: [
    { title: 'Locate', detail: 'Inventory documentation files and live CLI/API entrypoints' },
    { title: 'Audit', detail: 'Audit each documentation surface in parallel (read-only)' },
    { title: 'Consolidate', detail: 'Rank verified doc-vs-code drift items and unprobed claims' },
  ],
};

const LOCATE_SCHEMA = {
  type: 'object',
  required: ['docFiles', 'liveEntrypoints'],
  properties: {
    docFiles: { type: 'array', items: { type: 'string' } },
    liveEntrypoints: { type: 'array', items: { type: 'string' } },
  },
};

const SURFACE_SCHEMA = {
  type: 'object',
  required: ['surface', 'drifts', 'unread', 'unprobed'],
  properties: {
    surface: { type: 'string' },
    drifts: {
      type: 'array',
      items: {
        type: 'object',
        required: ['docLocation', 'claim', 'liveTruth', 'severity'],
        properties: {
          docLocation: { type: 'string' },
          claim: { type: 'string' },
          liveTruth: { type: 'string' },
          severity: { type: 'string', enum: ['P0', 'P1', 'P2'] },
        },
      },
    },
    unread: { type: 'array', items: { type: 'string' } },
    unprobed: { type: 'array', items: { type: 'string' } },
  },
};

const REPORT_SCHEMA = {
  type: 'object',
  required: ['summary', 'drifts', 'unread', 'unprobed'],
  properties: {
    summary: { type: 'string' },
    drifts: { type: 'array' },
    unread: { type: 'array', items: { type: 'string' } },
    unprobed: { type: 'array', items: { type: 'string' } },
  },
};

const focus = (args && typeof args.focus === 'string') ? args.focus.trim() : 'entire repository';
const surfaces = (args && Array.isArray(args.surfaces) && args.surfaces.length)
  ? args.surfaces
  : ['readme', 'cli-help', 'guides', 'errors'];

phase('Locate');
const located = await agent(
  `Locate documentation files and live CLI/API truth sources for focus "${focus}" strictly read-only.`,
  { label: 'locate:docs', phase: 'Locate', schema: LOCATE_SCHEMA, model: 'worker', effort: 'low', read_only: true }
);
if (!located) {
  return { ok: false, error: 'Failed to locate documentation files.' };
}

phase('Audit');
const rawAudits = await parallel(
  surfaces.map((surface) => () =>
    agent(
      [
        `Audit documentation surface "${surface}" against live code/CLI truth strictly read-only (never edit files).`,
        `Focus: ${focus}`,
        `Docs found: ${JSON.stringify(located.docFiles)}`,
        `Live entrypoints: ${JSON.stringify(located.liveEntrypoints)}`,
        'Check flags, subcommands, paths, defaults, and examples against actual code. Record any files you could not read (`unread`) or claims you could not probe (`unprobed`).',
      ].join('\n'),
      { label: `audit:${surface}`, phase: 'Audit', schema: SURFACE_SCHEMA, model: 'worker', effort: 'medium', read_only: true }
    )
  )
);

const responded = [];
const notConvened = [];
for (let i = 0; i < surfaces.length; i++) {
  if (rawAudits[i]) {
    responded.push(rawAudits[i]);
  } else {
    notConvened.push(surfaces[i]);
  }
}

if (responded.length === 0) {
  return { ok: false, error: 'All documentation surface auditors failed.', notConvened };
}

phase('Consolidate');
const report = await agent(
  [
    'Deduplicate and prioritize these verified doc-vs-code drift findings by severity (P0 broken onboarding/commands, P1 wrong flags/defaults, P2 stale notes).',
    `Audits:\n${JSON.stringify(responded, null, 2)}`,
    notConvened.length ? `Unreached surfaces: ${notConvened.join(', ')}` : '',
  ].filter(Boolean).join('\n\n'),
  { label: 'consolidate:docs', phase: 'Consolidate', schema: REPORT_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
);

if (!report) {
  return { ok: false, error: 'Consolidation failed.', audits: responded, notConvened };
}

return {
  ok: true,
  report,
  notConvened,
};
