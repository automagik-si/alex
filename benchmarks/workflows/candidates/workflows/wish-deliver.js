export const meta = {
  name: 'wish-deliver',
  description: 'Bounded single-task delivery pipeline: admit scope, implement, verify with fresh tests, independent read-only review, and bounded repair.',
  whenToUse: 'Executing one decided, bounded engineering task end-to-end with independent review and automatic bounded repair.',
  phases: [
    { title: 'Admit', detail: 'Confirm scope, affected files, and concrete verification command' },
    { title: 'Implement', detail: 'Implement the change and run targeted checks' },
    { title: 'Review', detail: 'Independent read-only review returning SHIP or FIX-FIRST' },
    { title: 'Repair', detail: 'Bounded repair loop (up to maxRepairs) if review finds blocking gaps' },
  ],
};

const ADMIT_SCHEMA = {
  type: 'object',
  required: ['admitted', 'filesToTouch', 'verifyCmd', 'reason'],
  properties: {
    admitted: { type: 'boolean' },
    filesToTouch: { type: 'array', items: { type: 'string' } },
    verifyCmd: { type: 'string' },
    reason: { type: 'string' },
  },
};

const WORK_SCHEMA = {
  type: 'object',
  required: ['done', 'filesChanged', 'verifyPassed', 'verifyOutput', 'summary'],
  properties: {
    done: { type: 'boolean' },
    filesChanged: { type: 'array', items: { type: 'string' } },
    verifyPassed: { type: 'boolean' },
    verifyOutput: { type: 'string' },
    summary: { type: 'string' },
  },
};

const REVIEW_SCHEMA = {
  type: 'object',
  required: ['verdict', 'blockingFindings', 'summary'],
  properties: {
    verdict: { type: 'string', enum: ['SHIP', 'FIX-FIRST', 'BLOCKED'] },
    blockingFindings: { type: 'array', items: { type: 'string' } },
    summary: { type: 'string' },
  },
};

const objective = typeof args === 'string' ? args.trim() : String((args && (args.objective || args.task)) || '').trim();
const verifyHint = (args && typeof args.verifyCmd === 'string') ? args.verifyCmd.trim() : '';
const maxRepairs = (args && Number.isInteger(args.maxRepairs)) ? Math.max(0, Math.min(3, args.maxRepairs)) : 2;

if (!objective) {
  return { ok: false, error: 'Missing concrete `objective` in args.' };
}

phase('Admit');
const admit = await agent(
  [
    `Inspect the workspace read-only to confirm whether this task is clear, bounded, and verifiable.`,
    `Objective:\n${objective}`,
    verifyHint ? `Suggested verify command: ${verifyHint}` : '',
  ].filter(Boolean).join('\n\n'),
  { label: 'wish:admit', phase: 'Admit', schema: ADMIT_SCHEMA, model: 'worker', effort: 'low', read_only: true }
);
if (!admit || !admit.admitted) {
  return { ok: false, stage: 'admit', error: (admit && admit.reason) || 'Task failed admission check.' };
}

const verifyCmd = verifyHint || admit.verifyCmd;

phase('Implement');
let impl = await agent(
  [
    `Implement the following objective cleanly and minimally:`,
    objective,
    `Likely files: ${JSON.stringify(admit.filesToTouch)}`,
    verifyCmd ? `Run fresh verification before finishing: ${verifyCmd}` : 'Run relevant build and test checks before finishing.',
  ].join('\n\n'),
  { label: 'wish:implement', phase: 'Implement', schema: WORK_SCHEMA, model: 'reasoner', effort: 'high', read_only: false }
);
if (!impl || !impl.done) {
  return { ok: false, stage: 'implement', error: 'Implementation did not complete cleanly.', implementation: impl };
}

let review = null;
let repairsDone = 0;

for (let round = 0; round <= maxRepairs; round++) {
  phase('Review');
  review = await agent(
    [
      `Perform an INDEPENDENT READ-ONLY review of the changes just made for this objective.`,
      `Objective:\n${objective}`,
      `Files changed: ${JSON.stringify(impl.filesChanged)}`,
      verifyCmd ? `Run fresh verification command read-only: ${verifyCmd}` : 'Inspect git diff and run tests read-only.',
      'Return SHIP only if implementation satisfies the objective with zero blocking bugs and passing checks.',
    ].join('\n\n'),
    { label: `wish:review-${round}`, phase: 'Review', schema: REVIEW_SCHEMA, model: 'reasoner', effort: 'high', read_only: true }
  );

  if (!review) {
    return { ok: false, stage: 'review', error: 'Independent reviewer returned no valid JSON.', repairsDone };
  }
  log(`Review round ${round}: ${review.verdict}`);
  if (review.verdict === 'SHIP') {
    return { ok: true, verdict: 'SHIP', repairsDone, implementation: impl, review };
  }
  if (review.verdict === 'BLOCKED' || round === maxRepairs) {
    return { ok: false, verdict: review.verdict, repairsDone, implementation: impl, review };
  }

  phase('Repair');
  repairsDone += 1;
  impl = await agent(
    [
      `Fix ONLY these verified blocking review findings without expanding scope:`,
      JSON.stringify(review.blockingFindings, null, 2),
      verifyCmd ? `Re-run fresh verification: ${verifyCmd}` : 'Re-run tests after fixing.',
    ].join('\n\n'),
    { label: `wish:repair-${repairsDone}`, phase: 'Repair', schema: WORK_SCHEMA, model: 'reasoner', effort: 'high', read_only: false }
  );
  if (!impl || !impl.done) {
    return { ok: false, stage: 'repair', error: `Repair round ${repairsDone} did not finish.`, repairsDone, review };
  }
}

return { ok: false, verdict: review ? review.verdict : 'BLOCKED', repairsDone, implementation: impl, review };
