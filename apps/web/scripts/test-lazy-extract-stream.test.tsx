import { describe, expect, test } from 'bun:test';
import {
  collectActiveExtractJobIds,
  collectAwaitingSummaryJobIds,
  createLazyExtractStream,
  EXTRACT_SUMMARY_GRACE_MS,
  type ExtractJobRecord,
  type ExtractProgressEvent,
  type ExtractSubscriptionHandlers,
  type ExtractSummaryEvent,
} from '../src/lib/extract';

function makeProgress(
  jobId: string,
  status: ExtractProgressEvent['status'],
): ExtractProgressEvent {
  return {
    jobId,
    tier: 'tier_a_replica_or_snapshot',
    cursor: 'c1',
    rowsStreamed: 100,
    rowsTotalEst: 200,
    cleanWritten: 95,
    piiMasked: 5,
    canaryBlocked: 0,
    headroomPct: 80,
    aimdBatchSize: 50,
    rateRowsPerSec: 25,
    etaSec: 4,
    status,
  };
}

function makeSummary(): ExtractSummaryEvent {
  return {
    conversations_found: 100,
    unique_leads: 80,
    closed_deals: 12,
    clean_written: 95,
    pii_masked: 5,
    canary_blocked: 0,
  };
}

function makeRecord(
  jobId: string,
  status: ExtractProgressEvent['status'],
  summary: ExtractSummaryEvent | null,
): ExtractJobRecord {
  return {
    jobId,
    label: null,
    progress: makeProgress(jobId, status),
    summary,
    startedAt: '2026-12-18T00:00:00Z',
    updatedAt: '2026-12-18T00:01:00Z',
  };
}

/** Stream over a fake transport and a manual clock, so no test waits on real time. */
function makeHarness() {
  const timers: { at: number; fn: () => void }[] = [];
  const seen = { opens: 0, closes: 0, progress: [] as string[], summaries: [] as string[] };
  let now = 0;
  let live: ExtractSubscriptionHandlers | null = null;
  const stream = createLazyExtractStream(
    {
      onProgress: (p) => seen.progress.push(`${p.jobId}:${p.status}`),
      onSummary: (id) => seen.summaries.push(id),
    },
    (handlers) => {
      seen.opens += 1;
      live = handlers;
      return () => {
        seen.closes += 1;
        live = null;
      };
    },
    {
      schedule: (fn, ms) => {
        const timer = { at: now + ms, fn };
        timers.push(timer);
        return () => {
          const i = timers.indexOf(timer);
          if (i >= 0) timers.splice(i, 1);
        };
      },
    },
  );
  return {
    stream,
    seen,
    pendingTimers: () => timers.length,
    advance(ms: number) {
      now += ms;
      for (const timer of timers.filter((t) => t.at <= now)) {
        timers.splice(timers.indexOf(timer), 1);
        timer.fn();
      }
    },
    // Like a real EventSource, a closed transport delivers nothing.
    progress: (jobId: string, status: ExtractProgressEvent['status']) =>
      live?.onProgress?.(makeProgress(jobId, status), { label: 'CRM' }),
    summary: (jobId: string) => live?.onSummary?.(jobId, makeSummary()),
    snapshot: (jobs: ExtractJobRecord[]) => live?.onSnapshot?.(jobs),
    /** Step II settled while `job-1` is still extracting: the usual Step III state. */
    startJobThenSettleStepTwo() {
      stream.sync({ authReady: true, stepTwoOpen: true });
      this.progress('job-1', 'GREEN');
      stream.sync({ stepTwoOpen: false });
      expect(stream.isOpen()).toBe(true);
    },
  };
}

describe('Lazy /_alex/connect/extract/events SSE lifecycle (HTTP/1.1 6-socket hygiene)', () => {
  test('opens 0 EventSource sockets on boot when Step II is closed and no extract job is active', () => {
    let opens = 0;
    let closes = 0;
    const stream = createLazyExtractStream({}, () => {
      opens += 1;
      return () => {
        closes += 1;
      };
    });

    stream.sync({ authReady: true, stepTwoOpen: false, restoredActiveJobIds: [] });
    expect(opens).toBe(0);
    expect(closes).toBe(0);
    expect(stream.isOpen()).toBe(false);

    stream.dispose();
    expect(opens).toBe(0);
    expect(closes).toBe(0);
  });

  test('opens lazily on Step II open, stays open for active jobs after Step II closes, and closes cleanly once idle', () => {
    let opens = 0;
    let closes = 0;
    let currentHandlers: ExtractSubscriptionHandlers | null = null;
    const seenProgress: string[] = [];
    const seenSummaries: string[] = [];

    const stream = createLazyExtractStream(
      {
        onProgress: (p) => seenProgress.push(`${p.jobId}:${p.status}`),
        onSummary: (id) => seenSummaries.push(id),
      },
      (handlers) => {
        opens += 1;
        currentHandlers = handlers;
        return () => {
          closes += 1;
          currentHandlers = null;
        };
      },
    );

    // Boot idle -> 0 sockets.
    stream.sync({ authReady: true, stepTwoOpen: false, restoredActiveJobIds: [] });
    expect(opens).toBe(0);

    // Step II opens -> socket opens.
    stream.sync({ stepTwoOpen: true });
    expect(opens).toBe(1);
    expect(closes).toBe(0);
    expect(stream.isOpen()).toBe(true);

    // Active extraction job starts while Step II is open.
    currentHandlers?.onProgress?.(makeProgress('job-1', 'GREEN'), { label: 'CRM' });
    expect(seenProgress).toEqual(['job-1:GREEN']);
    expect(stream.isOpen()).toBe(true);

    // Step II settles to done -> socket MUST stay open because job-1 is still active.
    stream.sync({ stepTwoOpen: false });
    expect(stream.isOpen()).toBe(true);
    expect(closes).toBe(0);

    // Job completes -> socket stays open for the separate summary event, then closes with it.
    currentHandlers?.onProgress?.(makeProgress('job-1', 'COMPLETED'), { label: 'CRM' });
    expect(stream.isOpen()).toBe(true);
    expect(closes).toBe(0);
    currentHandlers?.onSummary?.('job-1', makeSummary());
    expect(seenSummaries).toEqual(['job-1']);
    expect(stream.isOpen()).toBe(false);
    expect(closes).toBe(1);

    // A summary for a restored active job also closes cleanly.
    stream.sync({ stepTwoOpen: false, restoredActiveJobIds: ['job-2'] });
    expect(opens).toBe(2);
    expect(stream.isOpen()).toBe(true);
    currentHandlers?.onSummary?.('job-2', makeSummary());
    expect(seenSummaries).toEqual(['job-1', 'job-2']);
    expect(stream.isOpen()).toBe(false);
    expect(closes).toBe(2);
  });

  test('closes immediately when restored active job turns out empty/terminal in server snapshot', () => {
    let opens = 0;
    let closes = 0;
    let currentHandlers: ExtractSubscriptionHandlers | null = null;

    const stream = createLazyExtractStream({}, (handlers) => {
      opens += 1;
      currentHandlers = handlers;
      return () => {
        closes += 1;
        currentHandlers = null;
      };
    });

    stream.sync({ authReady: true, stepTwoOpen: false, restoredActiveJobIds: ['stale-job'] });
    expect(opens).toBe(1);
    expect(stream.isOpen()).toBe(true);

    currentHandlers?.onSnapshot?.([makeRecord('stale-job', 'COMPLETED', makeSummary())]);
    expect(stream.isOpen()).toBe(false);
    expect(closes).toBe(1);

    // Empty snapshot on a restored job also closes immediately.
    stream.sync({ restoredActiveJobIds: ['gone-job'] });
    expect(opens).toBe(2);
    currentHandlers?.onSnapshot?.([]);
    expect(stream.isOpen()).toBe(false);
    expect(closes).toBe(2);
  });

  test('closes immediately on authReady=false or reset', () => {
    let closes = 0;
    const stream = createLazyExtractStream({}, () => () => {
      closes += 1;
    });

    stream.sync({ authReady: true, stepTwoOpen: true });
    expect(stream.isOpen()).toBe(true);

    stream.sync({ authReady: false });
    expect(stream.isOpen()).toBe(false);
    expect(closes).toBe(1);

    stream.sync({ authReady: true, stepTwoOpen: true });
    expect(stream.isOpen()).toBe(true);
    stream.reset();
    expect(stream.isOpen()).toBe(false);
    expect(closes).toBe(2);
  });

  test('COMPLETED keeps the socket open after Step II closes until the summary is delivered', () => {
    const h = makeHarness();
    h.startJobThenSettleStepTwo();

    h.progress('job-1', 'COMPLETED');
    expect(h.stream.isOpen()).toBe(true);
    expect(h.seen.closes).toBe(0);

    h.summary('job-1');
    expect(h.seen.summaries).toEqual(['job-1']);
    expect(h.stream.isOpen()).toBe(false);
    expect(h.seen.closes).toBe(1);
    expect(h.pendingTimers()).toBe(0);
  });

  test('COMPLETED without a summary closes once the 5s grace elapses, and repeats do not extend it', () => {
    const h = makeHarness();
    h.startJobThenSettleStepTwo();
    expect(EXTRACT_SUMMARY_GRACE_MS).toBe(5000);

    h.progress('job-1', 'COMPLETED');
    h.advance(4000);
    h.progress('job-1', 'COMPLETED');
    h.advance(999);
    expect(h.stream.isOpen()).toBe(true);

    h.advance(1);
    expect(h.stream.isOpen()).toBe(false);
    expect(h.seen.closes).toBe(1);
    expect(h.pendingTimers()).toBe(0);
  });

  test('summaryGraceMs drives the default timer', async () => {
    let closed = () => {};
    const closing = new Promise<void>((resolve) => {
      closed = resolve;
    });
    let live: ExtractSubscriptionHandlers = {};
    const stream = createLazyExtractStream(
      {},
      (handlers) => {
        live = handlers;
        return closed;
      },
      { summaryGraceMs: 1 },
    );
    stream.sync({ authReady: true, restoredActiveJobIds: ['job-1'] });
    live.onProgress?.(makeProgress('job-1', 'COMPLETED'), { label: null });
    expect(stream.isOpen()).toBe(true);
    await closing;
    expect(stream.isOpen()).toBe(false);
  });

  test('an elapsed grace never closes a socket that Step II or another job still needs', () => {
    const h = makeHarness();
    h.startJobThenSettleStepTwo();
    h.progress('job-2', 'GREEN');
    h.progress('job-1', 'COMPLETED');
    h.advance(EXTRACT_SUMMARY_GRACE_MS);
    expect(h.stream.isOpen()).toBe(true);

    h.stream.sync({ stepTwoOpen: true });
    h.progress('job-2', 'COMPLETED');
    h.advance(EXTRACT_SUMMARY_GRACE_MS);
    expect(h.stream.isOpen()).toBe(true);
    h.stream.sync({ stepTwoOpen: false });
    expect(h.stream.isOpen()).toBe(false);
  });

  test('FAILED closes immediately, with no grace period', () => {
    const h = makeHarness();
    h.startJobThenSettleStepTwo();

    h.progress('job-1', 'FAILED');
    expect(h.seen.progress).toEqual(['job-1:GREEN', 'job-1:FAILED']);
    expect(h.stream.isOpen()).toBe(false);
    expect(h.seen.closes).toBe(1);
    expect(h.pendingTimers()).toBe(0);
  });

  test('a snapshot ends the grace when it carries the summary or omits the job, and keeps it otherwise', () => {
    for (const jobs of [[makeRecord('job-1', 'COMPLETED', makeSummary())], []]) {
      const h = makeHarness();
      h.startJobThenSettleStepTwo();
      h.progress('job-1', 'COMPLETED');
      h.snapshot([makeRecord('job-1', 'COMPLETED', null)]);
      expect(h.stream.isOpen()).toBe(true);
      expect(h.pendingTimers()).toBe(1);

      h.snapshot(jobs);
      expect(h.stream.isOpen()).toBe(false);
      expect(h.pendingTimers()).toBe(0);
    }
  });

  test('dispose() closes an open socket, clears the grace timer and blocks later sync()', () => {
    const h = makeHarness();
    h.startJobThenSettleStepTwo();
    h.progress('job-1', 'COMPLETED');
    expect(h.pendingTimers()).toBe(1);

    h.stream.dispose();
    expect(h.stream.isOpen()).toBe(false);
    expect(h.seen.closes).toBe(1);
    expect(h.pendingTimers()).toBe(0);

    h.stream.sync({
      authReady: true,
      stepTwoOpen: true,
      restoredActiveJobIds: ['job-2'],
      restoredAwaitingSummaryJobIds: ['job-3'],
    });
    expect(h.stream.isOpen()).toBe(false);
    expect(h.seen.opens).toBe(1);
    expect(h.pendingTimers()).toBe(0);
  });

  test('reset() clears the grace timer and a later Step II reopens cleanly', () => {
    const h = makeHarness();
    h.startJobThenSettleStepTwo();
    h.progress('job-1', 'COMPLETED');

    h.stream.reset();
    expect(h.stream.isOpen()).toBe(false);
    expect(h.pendingTimers()).toBe(0);

    h.stream.sync({ stepTwoOpen: true });
    expect(h.stream.isOpen()).toBe(true);
    expect(h.seen.opens).toBe(2);
    // Nothing from before the reset keeps the reopened socket alive.
    h.stream.sync({ stepTwoOpen: false });
    expect(h.stream.isOpen()).toBe(false);
    expect(h.seen.closes).toBe(2);
  });

  test('reload with a COMPLETED card missing its summary reopens briefly and recovers it from the snapshot', () => {
    const turns = [
      {
        role: 'alex',
        spec: {
          elements: {
            extract: {
              type: 'ExtractProgressCard',
              props: { jobId: 'job-1', progress: makeProgress('job-1', 'COMPLETED'), summary: null },
            },
          },
        },
      },
    ];
    const restored = {
      authReady: true,
      stepTwoOpen: false,
      restoredActiveJobIds: collectActiveExtractJobIds(turns),
      restoredAwaitingSummaryJobIds: collectAwaitingSummaryJobIds(turns),
    };
    expect(restored.restoredActiveJobIds).toEqual([]);
    expect(restored.restoredAwaitingSummaryJobIds).toEqual(['job-1']);

    const healed = makeHarness();
    healed.stream.sync(restored);
    expect(healed.stream.isOpen()).toBe(true);
    healed.snapshot([makeRecord('job-1', 'COMPLETED', makeSummary())]);
    expect(healed.stream.isOpen()).toBe(false);

    // No snapshot at all, e.g. when restored into a stream that was already open: still bounded.
    const silent = makeHarness();
    silent.stream.sync(restored);
    silent.advance(EXTRACT_SUMMARY_GRACE_MS);
    expect(silent.stream.isOpen()).toBe(false);
  });

  test('restored job collectors split unsummarized cards into active and awaiting-summary', () => {
    const turns = [
      {
        role: 'alex',
        spec: {
          elements: {
            extract: {
              type: 'ExtractProgressCard',
              props: { jobId: 'job-done', progress: makeProgress('job-done', 'COMPLETED'), summary: null },
            },
          },
        },
      },
      {
        role: 'alex',
        spec: {
          elements: {
            extract: {
              type: 'ExtractProgressCard',
              props: { jobId: 'job-summarized', progress: makeProgress('job-summarized', 'GREEN'), summary: makeSummary() },
            },
          },
        },
      },
      {
        role: 'alex',
        spec: {
          elements: {
            extract: {
              type: 'ExtractProgressCard',
              props: { jobId: 'job-live', progress: makeProgress('job-live', 'THROTTLED'), summary: null },
            },
          },
        },
      },
      {
        role: 'alex',
        spec: {
          elements: {
            extract: {
              type: 'ExtractProgressCard',
              props: { jobId: 'job-failed', progress: makeProgress('job-failed', 'FAILED'), summary: null },
            },
          },
        },
      },
    ];
    expect(collectActiveExtractJobIds(turns)).toEqual(['job-live']);
    expect(collectAwaitingSummaryJobIds(turns)).toEqual(['job-done']);
  });
});
