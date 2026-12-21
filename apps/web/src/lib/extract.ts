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
