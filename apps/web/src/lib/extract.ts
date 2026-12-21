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

/**
 * Inspect restored conversation turns and return job IDs for any `ExtractProgressCard`
 * that is still mid-flight (non-terminal status and no final summary yet).
 */
export function collectActiveExtractJobIds(turns: readonly ExtractTurnLike[]): string[] {
  const active: string[] = [];
  const seen = new Set<string>();
  for (const turn of turns) {
    if (turn.role !== 'alex' || !turn.spec?.elements) continue;
    for (const el of Object.values(turn.spec.elements)) {
      if (!el || el.type !== 'ExtractProgressCard') continue;
      const props = el.props;
      const jobId = typeof props?.jobId === 'string' ? props.jobId : '';
      const progress = props?.progress as { status?: unknown } | undefined;
      if (jobId && !props?.summary && isActiveExtractStatus(progress?.status) && !seen.has(jobId)) {
        seen.add(jobId);
        active.push(jobId);
      }
    }
  }
  return active;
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
}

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
 * once idle (e.g. empty/terminal snapshot or job completion after Step II settles).
 */
export function createLazyExtractStream(
  handlers: ExtractSubscriptionHandlers,
  subscribe: (h: ExtractSubscriptionHandlers) => () => void = subscribeExtractEvents,
): LazyExtractStream {
  let authReady = false;
  let stepTwoOpen = false;
  let disposed = false;
  const activeJobs = new Set<string>();
  let unsub: (() => void) | null = null;

  const close = () => {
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
    const wantOpen = authReady && (stepTwoOpen || activeJobs.size > 0);
    if (wantOpen && !unsub) {
      unsub = subscribe({
        onSnapshot: (jobs) => {
          activeJobs.clear();
          for (const j of jobs) {
            if (!j.summary && isActiveExtractStatus(j.progress?.status)) {
              activeJobs.add(j.jobId);
            }
          }
          handlers.onSnapshot?.(jobs);
          reconcile();
        },
        onProgress: (progress, meta) => {
          if (isActiveExtractStatus(progress.status)) {
            activeJobs.add(progress.jobId);
          } else {
            activeJobs.delete(progress.jobId);
          }
          handlers.onProgress?.(progress, meta);
          reconcile();
        },
        onSummary: (jobId, summary) => {
          activeJobs.delete(jobId);
          handlers.onSummary?.(jobId, summary);
          reconcile();
        },
      });
    } else if (!wantOpen && unsub) {
      close();
    }
  };

  return {
    sync(next) {
      if (next.authReady !== undefined) authReady = next.authReady;
      if (next.stepTwoOpen !== undefined) stepTwoOpen = next.stepTwoOpen;
      if (next.restoredActiveJobIds !== undefined) {
        activeJobs.clear();
        for (const id of next.restoredActiveJobIds) {
          if (id) activeJobs.add(id);
        }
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
