export const meta = {
  name: 'observability-review',
  description: 'Parallel read-only audit of metrics, structured logging/tracing, and silent failure paths with prioritized instrumentation gaps.',
  whenToUse: 'Auditing a service, runtime loop, or PR for blind spots, swallowed errors, or missing telemetry.',
  phases: [
    { title: 'Audit', detail: 'Run metrics, tracing, and failure-path auditors in parallel (read-only)' },
    { title: 'Prioritize', detail: 'Merge findings into concrete, minimal telemetry improvements' },
  ],
};

const LENS_SCHEMA = {
  type: 'object',
  required: ['lens', 'gaps'],
  properties: {
    lens: { type: 'string' },
    gaps: {
      type: 'array',
      items: {
        type: 'object',
        required: ['location', 'issue', 'impact', 'fix'],
        properties: {
          location: { type: 'string' },
          issue: { type: 'string' },
          impact: { type: 'string' },
          fix: { type: 'string' },
        },
      },
    },
  },
};

const SYNTH_SCHEMA = {
  type: 'object',
  required: ['summary', 'topGaps'],
  properties: {
    summary: { type: 'string' },
    topGaps: { type: 'array' },
  },
};

const scope = typeof args === 'string' ? args.trim() : String((args && (args.scope || args.target)) || 'repository runtime').trim();
const LENSES = [
  { key: 'metrics', prompt: `Audit latency, throughput, cache-hit, and error-rate counters in ${scope} (read-only). Cite exact file:line blind spots.` },
  { key: 'tracing', prompt: `Audit structured logs, correlation/session IDs, and secret redaction in ${scope} (read-only). Cite exact file:line issues.` },
  { key: 'failure-paths', prompt: `Audit swallowed errors, silent fallbacks, dropped timeouts, and unlogged retries in ${scope} (read-only). Cite exact file:line risks.` },
];

phase('Audit');
const raw = await parallel(
  LENSES.map((l) => () =>
    agent(l.prompt, { label: `obs:${l.key}`, phase: 'Audit', schema: LENS_SCHEMA, model: 'worker', effort: 'medium', read_only: true })
  )
);

const audits = raw.filter(Boolean);
if (audits.length === 0) {
  return { ok: false, error: 'All observability audit lenses failed.' };
}

phase('Prioritize');
const synth = await agent(
  `Deduplicate and rank these observability findings for "${scope}" by production debugging value:\n${JSON.stringify(audits, null, 2)}`,
  { label: 'obs:prioritize', phase: 'Prioritize', schema: SYNTH_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
);

if (!synth) {
  return { ok: false, error: 'Prioritization failed.', audits };
}
return { ok: true, report: synth, audits };
