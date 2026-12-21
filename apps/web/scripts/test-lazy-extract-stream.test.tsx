import { describe, expect, test } from 'bun:test';
import {
  collectActiveExtractJobIds,
  createLazyExtractStream,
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

    // Job completes + summary arrives -> socket closes cleanly immediately.
    currentHandlers?.onProgress?.(makeProgress('job-1', 'COMPLETED'), { label: 'CRM' });
    expect(stream.isOpen()).toBe(false);
    expect(closes).toBe(1);

    // Summary after Step II closes on another active job also closes cleanly.
    stream.sync({ stepTwoOpen: false, restoredActiveJobIds: ['job-2'] });
    expect(opens).toBe(2);
    expect(stream.isOpen()).toBe(true);
    currentHandlers?.onSummary?.('job-2', makeSummary());
    expect(seenSummaries).toEqual(['job-2']);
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

    const terminalJob: ExtractJobRecord = {
      jobId: 'stale-job',
      label: null,
      progress: makeProgress('stale-job', 'COMPLETED'),
      summary: makeSummary(),
      startedAt: '2026-12-18T00:00:00Z',
      updatedAt: '2026-12-18T00:01:00Z',
    };
    currentHandlers?.onSnapshot?.([terminalJob]);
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

  test('collectActiveExtractJobIds detects only non-terminal unsummarized ExtractProgressCard turns', () => {
    const activeIds = collectActiveExtractJobIds([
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
    ]);
    expect(activeIds).toEqual(['job-live']);
  });
});
