export type ExtractTier = 'tier_a_replica_or_snapshot' | 'tier_b_courteous_keyset';

export type ExtractStatus =
  | 'GREEN'
  | 'THROTTLED'
  | 'PAUSED_PROTECTING_VM'
  | 'COMPLETED'
  | 'FAILED';

/** Exact 13-field zero-PII `event: progress` wire payload emitted by the cleaner. */
export interface ExtractProgressEvent {
  jobId: string;
  tier: ExtractTier;
  cursor: string;
  rowsStreamed: number;
  rowsTotalEst: number | null;
  cleanWritten: number;
  piiMasked: number;
  canaryBlocked: number;
  headroomPct: number;
  aimdBatchSize: number;
  rateRowsPerSec: number;
  etaSec: number | null;
  status: ExtractStatus;
}

/** Exact 6-counter zero-PII `event: summary` wire payload emitted at completion. */
export interface ExtractSummaryEvent {
  conversations_found: number;
  unique_leads: number;
  closed_deals: number;
  clean_written: number;
  pii_masked: number;
  canary_blocked: number;
}

export interface ExtractJobRecord {
  jobId: string;
  label: string | null;
  progress: ExtractProgressEvent;
  summary: ExtractSummaryEvent | null;
  startedAt: string;
  updatedAt: string;
}

export interface ExtractSubscriptionHandlers {
  onSnapshot?: (jobs: ExtractJobRecord[]) => void;
  onProgress?: (progress: ExtractProgressEvent, meta: { label: string | null }) => void;
  onSummary?: (jobId: string, summary: ExtractSummaryEvent) => void;
}

export function isActiveExtractStatus(status: unknown): boolean {
  return status === 'GREEN' || status === 'THROTTLED' || status === 'PAUSED_PROTECTING_VM';
}

export interface ExtractTurnLike {
  role?: string;
  spec?: {
    elements?: Record<
      string,
      {
        type?: string;
        props?: Record<string, unknown>;
      }
    >;
  } | null;
}

function collectUnsummarizedJobIds(
  turns: readonly ExtractTurnLike[],
  matches: (status: unknown) => boolean,
): string[] {
  const ids: string[] = [];
  const seen = new Set<string>();
  for (const turn of turns) {
    if (turn.role !== 'alex' || !turn.spec?.elements) continue;
    for (const el of Object.values(turn.spec.elements)) {
      if (!el || el.type !== 'ExtractProgressCard') continue;
      const props = el.props;
      const jobId = typeof props?.jobId === 'string' ? props.jobId : '';
      const progress = props?.progress as { status?: unknown } | undefined;
      if (jobId && !props?.summary && matches(progress?.status) && !seen.has(jobId)) {
        seen.add(jobId);
        ids.push(jobId);
      }
    }
  }
  return ids;
}

/**
 * Inspect restored conversation turns and return job IDs for any `ExtractProgressCard`
 * that is still mid-flight (non-terminal status and no final summary yet).
 */
export function collectActiveExtractJobIds(turns: readonly ExtractTurnLike[]): string[] {
  return collectUnsummarizedJobIds(turns, isActiveExtractStatus);
}

/**
 * Job IDs whose restored card finished but never received its summary (e.g. the page was
 * reloaded between the two events). Kept apart from the active ones because they may only
 * hold the stream open for the summary grace period, never indefinitely.
 */
export function collectAwaitingSummaryJobIds(turns: readonly ExtractTurnLike[]): string[] {
  return collectUnsummarizedJobIds(turns, (status) => status === 'COMPLETED');
}

/**
 * Subscribe to the live zero-PII extraction SSE hub (`/_alex/connect/extract/events`).
 * Reconnects automatically via native EventSource and returns a clean unsubscribe handle.
 */
export function subscribeExtractEvents(handlers: ExtractSubscriptionHandlers): () => void {
  if (typeof window === 'undefined' || typeof EventSource === 'undefined') {
    return () => {};
  }
  const es = new EventSource('/_alex/connect/extract/events', { withCredentials: true });

  es.addEventListener('snapshot', (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent).data) as { jobs?: ExtractJobRecord[] };
      if (Array.isArray(parsed.jobs)) {
        handlers.onSnapshot?.(parsed.jobs);
      }
    } catch {
      // ignore malformed snapshot frame
    }
  });

  es.addEventListener('progress', (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent).data) as
        | ExtractProgressEvent
        | { progress?: ExtractProgressEvent; label?: string | null };
      if ('jobId' in parsed && typeof parsed.jobId === 'string') {
        handlers.onProgress?.(parsed, { label: null });
      } else if ('progress' in parsed && parsed.progress && typeof parsed.progress.jobId === 'string') {
        handlers.onProgress?.(parsed.progress, { label: parsed.label ?? null });
      }
    } catch {
      // ignore malformed progress frame
    }
  });

  es.addEventListener('summary', (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent).data) as {
        jobId?: string;
        summary?: ExtractSummaryEvent;
      };
      if (parsed.jobId && parsed.summary) {
        handlers.onSummary?.(parsed.jobId, parsed.summary);
      }
    } catch {
      // ignore malformed summary frame
    }
  });

  return () => {
    es.close();
  };
}

export interface LazyExtractSyncState {
  authReady?: boolean;
  stepTwoOpen?: boolean;
  restoredActiveJobIds?: readonly string[];
  /** Restored `COMPLETED` jobs still missing a summary: each gets one bounded grace period. */
  restoredAwaitingSummaryJobIds?: readonly string[];
}

/** How long a `COMPLETED` job may keep the stream open while its `summary` is in transit. */
export const EXTRACT_SUMMARY_GRACE_MS = 5000;

export interface LazyExtractStreamOptions {
  summaryGraceMs?: number;
  /** Runs `fn` after `ms` and returns a cancel handle. Injectable for deterministic tests. */
  schedule?: (fn: () => void, ms: number) => () => void;
}

const scheduleTimeout = (fn: () => void, ms: number): (() => void) => {
  const timer = setTimeout(fn, ms);
  return () => clearTimeout(timer);
};

export interface LazyExtractStream {
  sync: (next: LazyExtractSyncState) => void;
  reset: () => void;
  dispose: () => void;
  isOpen: () => boolean;
}

/**
 * Lazy lifecycle wrapper around `subscribeExtractEvents` so browsers never hold an idle
 * `/_alex/connect/extract/events` HTTP/1.1 SSE socket on boot. Opens only while authenticated
 * AND either Step II is open or an extraction job is actively running, and closes immediately
 * once idle (e.g. empty/terminal snapshot, job failure or final summary after Step II settles).
 *
 * The bridge emits `summary` as a separate event after `progress(COMPLETED)`, so a completed
 * job keeps the stream open until its summary arrives or `summaryGraceMs` elapses.
 */
export function createLazyExtractStream(
  handlers: ExtractSubscriptionHandlers,
  subscribe: (h: ExtractSubscriptionHandlers) => () => void = subscribeExtractEvents,
  { summaryGraceMs = EXTRACT_SUMMARY_GRACE_MS, schedule = scheduleTimeout }: LazyExtractStreamOptions = {},
): LazyExtractStream {
  let authReady = false;
  let stepTwoOpen = false;
  let disposed = false;
  const activeJobs = new Set<string>();
  /** Job ID -> cancel handle of its grace timer. */
  const awaitingSummary = new Map<string, () => void>();
  let unsub: (() => void) | null = null;

  const stopAwaiting = (jobId: string) => {
    awaitingSummary.get(jobId)?.();
    awaitingSummary.delete(jobId);
  };

  /** Repeated `COMPLETED` events never extend a grace period that is already running. */
  const awaitSummary = (jobId: string) => {
    activeJobs.delete(jobId);
    if (awaitingSummary.has(jobId)) return;
    awaitingSummary.set(
      jobId,
      schedule(() => {
        awaitingSummary.delete(jobId);
        reconcile();
      }, summaryGraceMs),
    );
  };

  const close = () => {
    for (const jobId of [...awaitingSummary.keys()]) stopAwaiting(jobId);
    if (!unsub) return;
    const stop = unsub;
    unsub = null;
    stop();
  };

  const reconcile = () => {
    if (disposed) {
      close();
      return;
    }
    const wantOpen = authReady && (stepTwoOpen || activeJobs.size > 0 || awaitingSummary.size > 0);
    if (wantOpen && !unsub) {
      unsub = subscribe({
        onSnapshot: (jobs) => {
          activeJobs.clear();
          const pending = new Set<string>();
          for (const j of jobs) {
            if (j.summary) continue;
            if (isActiveExtractStatus(j.progress?.status)) {
              activeJobs.add(j.jobId);
            } else if (j.progress?.status === 'COMPLETED') {
              pending.add(j.jobId);
              awaitSummary(j.jobId);
            }
          }
          for (const jobId of [...awaitingSummary.keys()]) {
            if (!pending.has(jobId)) stopAwaiting(jobId);
          }
          handlers.onSnapshot?.(jobs);
          reconcile();
        },
        onProgress: (progress, meta) => {
          if (progress.status === 'COMPLETED') {
            awaitSummary(progress.jobId);
          } else {
            stopAwaiting(progress.jobId);
            if (isActiveExtractStatus(progress.status)) activeJobs.add(progress.jobId);
            else activeJobs.delete(progress.jobId);
          }
          handlers.onProgress?.(progress, meta);
          reconcile();
        },
        onSummary: (jobId, summary) => {
          activeJobs.delete(jobId);
          stopAwaiting(jobId);
          handlers.onSummary?.(jobId, summary);
          reconcile();
        },
      });
    } else if (!wantOpen) {
      close();
    }
  };

  return {
    sync(next) {
      if (disposed) return;
      if (next.authReady !== undefined) authReady = next.authReady;
      if (next.stepTwoOpen !== undefined) stepTwoOpen = next.stepTwoOpen;
      if (next.restoredActiveJobIds !== undefined) {
        activeJobs.clear();
        for (const id of next.restoredActiveJobIds) {
          if (id) activeJobs.add(id);
        }
      }
      for (const id of next.restoredAwaitingSummaryJobIds ?? []) {
        if (id) awaitSummary(id);
      }
      reconcile();
    },
    reset() {
      stepTwoOpen = false;
      activeJobs.clear();
      close();
    },
    dispose() {
      disposed = true;
      activeJobs.clear();
      close();
    },
    isOpen() {
      return unsub !== null;
    },
  };
}
