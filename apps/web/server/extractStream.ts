import fs from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { discoverWatchRoots, isSealedHoldoutPath } from './ontologyBridge.ts';

export type ExtractTier = 'tier_a_replica_or_snapshot' | 'tier_b_courteous_keyset';

export type ExtractStatus =
  | 'GREEN'
  | 'THROTTLED'
  | 'PAUSED_PROTECTING_VM'
  | 'COMPLETED'
  | 'FAILED';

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

const RE_JOB_ID = /^job-[0-9a-f]{32}$/;
const RE_CURSOR = /^(?:cur-init|cur-[0-9a-f]{16})$/;
const RE_LABEL = /^[A-Za-z0-9 ._:/()-]{1,64}$/;

const VALID_TIERS = new Set<ExtractTier>([
  'tier_a_replica_or_snapshot',
  'tier_b_courteous_keyset',
]);

const VALID_STATUSES = new Set<ExtractStatus>([
  'GREEN',
  'THROTTLED',
  'PAUSED_PROTECTING_VM',
  'COMPLETED',
  'FAILED',
]);

function isNonNegInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && Number.isFinite(v) && v >= 0;
}

function isNonNegFloat(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

/**
 * Strictly validate and project ONLY the 13 zero-PII fields of `event: progress`.
 * Any extra or unvalidated properties are dropped so raw strings can never traverse the bridge.
 */
export function sanitizeProgress(raw: unknown): ExtractProgressEvent | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  if (typeof o.jobId !== 'string' || !RE_JOB_ID.test(o.jobId)) return null;
  if (typeof o.tier !== 'string' || !VALID_TIERS.has(o.tier as ExtractTier)) return null;
  if (typeof o.cursor !== 'string' || !RE_CURSOR.test(o.cursor)) return null;
  if (!isNonNegInt(o.rowsStreamed)) return null;
  if (o.rowsTotalEst !== null && !isNonNegInt(o.rowsTotalEst)) return null;
  if (!isNonNegInt(o.cleanWritten)) return null;
  if (!isNonNegInt(o.piiMasked)) return null;
  if (!isNonNegInt(o.canaryBlocked)) return null;
  if (!isNonNegFloat(o.headroomPct) || o.headroomPct > 100) return null;
  if (!isNonNegInt(o.aimdBatchSize)) return null;
  if (!isNonNegFloat(o.rateRowsPerSec)) return null;
  if (o.etaSec !== null && !isNonNegFloat(o.etaSec)) return null;
  if (typeof o.status !== 'string' || !VALID_STATUSES.has(o.status as ExtractStatus)) return null;

  return {
    jobId: o.jobId,
    tier: o.tier as ExtractTier,
    cursor: o.cursor,
    rowsStreamed: o.rowsStreamed,
    rowsTotalEst: o.rowsTotalEst,
    cleanWritten: o.cleanWritten,
    piiMasked: o.piiMasked,
    canaryBlocked: o.canaryBlocked,
    headroomPct: o.headroomPct,
    aimdBatchSize: o.aimdBatchSize,
    rateRowsPerSec: o.rateRowsPerSec,
    etaSec: o.etaSec,
    status: o.status as ExtractStatus,
  };
}

/**
 * Strictly validate and project ONLY the 6 zero-PII integer counters of `event: summary`.
 */
export function sanitizeSummary(raw: unknown): ExtractSummaryEvent | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  if (!isNonNegInt(o.conversations_found)) return null;
  if (!isNonNegInt(o.unique_leads)) return null;
  if (!isNonNegInt(o.closed_deals)) return null;
  if (!isNonNegInt(o.clean_written)) return null;
  if (!isNonNegInt(o.pii_masked)) return null;
  if (!isNonNegInt(o.canary_blocked)) return null;

  return {
    conversations_found: o.conversations_found,
    unique_leads: o.unique_leads,
    closed_deals: o.closed_deals,
    clean_written: o.clean_written,
    pii_masked: o.pii_masked,
    canary_blocked: o.canary_blocked,
  };
}

function sanitizeLabel(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return RE_LABEL.test(trimmed) ? trimmed : null;
}

const MAX_JOBS = 16;
const MAX_WATCH_BYTES = 64 * 1024 * 1024;

function resolveSafeWatchPath(rawPath: string, runtimeRoot?: string): string | null {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.includes('\0')) return null;
  if (isSealedHoldoutPath(trimmed)) return null;
  const abs = path.resolve(trimmed);
  let target = abs;
  try {
    if (fs.existsSync(abs)) {
      target = fs.realpathSync(abs);
    } else {
      const parent = path.dirname(abs);
      if (fs.existsSync(parent)) {
        target = path.join(fs.realpathSync(parent), path.basename(abs));
      }
    }
  } catch {
    return null;
  }
  if (isSealedHoldoutPath(target)) return null;
  const allowedRoots = runtimeRoot
    ? discoverWatchRoots(runtimeRoot)
    : [path.join(os.homedir(), '.alex'), os.tmpdir(), '/tmp'];
  const okRoot = allowedRoots.some((root) => {
    let realRoot = root;
    try {
      if (fs.existsSync(root)) realRoot = fs.realpathSync(root);
    } catch {
      // keep logical root
    }
    return target === realRoot || target.startsWith(`${realRoot}${path.sep}`);
  });
  if (!okRoot) return null;
  if (!/\.(?:sse|ndjson|jsonl|log)$/i.test(target)) return null;
  return target;
}

interface ActiveWatcher {
  path: string;
  jobIdHint: string | null;
  label: string | null;
  offset: number;
  buffer: string;
  pendingEvent: string | null;
  timer: NodeJS.Timeout;
  watcher: fs.FSWatcher | null;
}

function writeSseFrame(res: ServerResponse, event: string, data: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  try {
    res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  } catch {
    // client disconnected
  }
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  if (res.writableEnded) return;
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(payload));
}

export class ExtractStreamHub {
  private readonly jobs = new Map<string, ExtractJobRecord>();
  private readonly subscribers = new Set<ServerResponse>();
  private readonly watchers = new Map<string, ActiveWatcher>();
  private latestJobId: string | null = null;
  private readonly keepaliveTimer: NodeJS.Timeout;
  private readonly snapshotFile: string | null;
  private readonly journalFile: string | null;

  constructor(private readonly runtimeRoot?: string) {
    this.snapshotFile = runtimeRoot ? path.join(runtimeRoot, 'extract-jobs.json') : null;
    this.journalFile = runtimeRoot ? path.join(runtimeRoot, 'extract-journal.jsonl') : null;
    this.loadFromDisk();

    this.keepaliveTimer = setInterval(() => {
      for (const res of this.subscribers) {
        if (res.writableEnded || res.destroyed) {
          this.subscribers.delete(res);
          continue;
        }
        try {
          res.write(': keepalive\n\n');
        } catch {
          this.subscribers.delete(res);
        }
      }
    }, 15_000);
    this.keepaliveTimer.unref?.();
  }

  private ensureDir(): void {
    if (!this.runtimeRoot) return;
    fs.mkdirSync(this.runtimeRoot, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.runtimeRoot, 0o700);
    } catch {
      // non-fatal
    }
  }

  private loadFromDisk(): void {
    if (!this.snapshotFile || !this.journalFile) return;
    try {
      if (fs.existsSync(this.snapshotFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.snapshotFile, 'utf8')) as {
          jobs?: unknown[];
          latestJobId?: unknown;
        };
        if (Array.isArray(parsed.jobs)) {
          for (const raw of parsed.jobs) {
            if (!raw || typeof raw !== 'object') continue;
            const rec = raw as Record<string, unknown>;
            const progress = sanitizeProgress(rec.progress);
            if (!progress) continue;
            const summary = rec.summary ? sanitizeSummary(rec.summary) : null;
            this.jobs.set(progress.jobId, {
              jobId: progress.jobId,
              label: sanitizeLabel(rec.label),
              progress,
              summary,
              startedAt: typeof rec.startedAt === 'string' ? rec.startedAt : new Date().toISOString(),
              updatedAt: typeof rec.updatedAt === 'string' ? rec.updatedAt : new Date().toISOString(),
            });
            this.latestJobId = progress.jobId;
          }
          if (typeof parsed.latestJobId === 'string' && this.jobs.has(parsed.latestJobId)) {
            this.latestJobId = parsed.latestJobId;
          }
          return;
        }
      }
    } catch {
      // Fall back to append-only journal replay.
    }

    try {
      if (!fs.existsSync(this.journalFile)) return;
      const lines = fs.readFileSync(this.journalFile, 'utf8').split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const entry = JSON.parse(trimmed) as {
            event?: string;
            jobId?: string;
            label?: unknown;
            data?: unknown;
            ts?: string;
          };
          if (entry.event === 'jobs.cleared') {
            this.jobs.clear();
            this.latestJobId = null;
          } else if (entry.event === 'progress') {
            const progress = sanitizeProgress(entry.data);
            if (!progress) continue;
            const existing = this.jobs.get(progress.jobId);
            const ts = typeof entry.ts === 'string' ? entry.ts : new Date().toISOString();
            this.jobs.set(progress.jobId, {
              jobId: progress.jobId,
              label: sanitizeLabel(entry.label) ?? existing?.label ?? null,
              progress,
              summary: existing?.summary ?? null,
              startedAt: existing?.startedAt ?? ts,
              updatedAt: ts,
            });
            this.latestJobId = progress.jobId;
          } else if (entry.event === 'summary') {
            const summary = sanitizeSummary(entry.data);
            const jid = typeof entry.jobId === 'string' ? entry.jobId : this.latestJobId;
            if (summary && jid && this.jobs.has(jid)) {
              const existing = this.jobs.get(jid)!;
              existing.summary = summary;
              existing.updatedAt = typeof entry.ts === 'string' ? entry.ts : existing.updatedAt;
            }
          }
        } catch {
          // ignore corrupt trailing line after crash
        }
      }
    } catch {
      // ignore
    }
  }

  private persistSnapshot(): void {
    if (!this.snapshotFile) return;
    try {
      this.ensureDir();
      const tmp = `${this.snapshotFile}.tmp.${process.pid}.${Date.now()}`;
      fs.writeFileSync(
        tmp,
        JSON.stringify({ schema: 'alex.extract.jobs.v1', latestJobId: this.latestJobId, jobs: this.listJobs() }, null, 2),
        { mode: 0o600 },
      );
      fs.renameSync(tmp, this.snapshotFile);
    } catch {
      // non-fatal
    }
  }

  private appendJournal(entry: Record<string, unknown>): void {
    if (!this.journalFile) return;
    try {
      this.ensureDir();
      const fd = fs.openSync(this.journalFile, 'a', 0o600);
      try {
        fs.writeSync(fd, `${JSON.stringify(entry)}\n`, undefined, 'utf8');
      } finally {
        fs.closeSync(fd);
      }
      try {
        fs.chmodSync(this.journalFile, 0o600);
      } catch {
        // non-fatal
      }
    } catch {
      // non-fatal
    }
  }

  listJobs(): ExtractJobRecord[] {
    return [...this.jobs.values()];
  }

  clearJobs(): void {
    this.jobs.clear();
    this.latestJobId = null;
    this.appendJournal({ ts: new Date().toISOString(), event: 'jobs.cleared' });
    this.persistSnapshot();
    this.broadcast('snapshot', { jobs: [] });
  }

  private broadcast(event: string, data: unknown): void {
    for (const res of this.subscribers) {
      if (res.writableEnded || res.destroyed) {
        this.subscribers.delete(res);
        continue;
      }
      writeSseFrame(res, event, data);
    }
  }

  recordProgress(progress: ExtractProgressEvent, label: string | null = null): ExtractJobRecord {
    const now = new Date().toISOString();
    const existing = this.jobs.get(progress.jobId);
    const rec: ExtractJobRecord = {
      jobId: progress.jobId,
      label: label ?? existing?.label ?? null,
      progress,
      summary: existing?.summary ?? null,
      startedAt: existing?.startedAt ?? now,
      updatedAt: now,
    };
    this.jobs.delete(progress.jobId);
    this.jobs.set(progress.jobId, rec);
    this.latestJobId = progress.jobId;
    while (this.jobs.size > MAX_JOBS) {
      const oldest = this.jobs.keys().next().value;
      if (!oldest) break;
      this.jobs.delete(oldest);
    }
    this.appendJournal({
      ts: now,
      event: 'progress',
      jobId: progress.jobId,
      label: rec.label,
      data: progress,
    });
    this.persistSnapshot();
    this.broadcast('progress', { progress, label: rec.label });
    return rec;
  }

  recordSummary(summary: ExtractSummaryEvent, jobIdHint: string | null = null): string | null {
    const targetId =
      (jobIdHint && RE_JOB_ID.test(jobIdHint) && this.jobs.has(jobIdHint) ? jobIdHint : null) ??
      (this.latestJobId && this.jobs.has(this.latestJobId) ? this.latestJobId : null);
    if (!targetId) return null;
    const existing = this.jobs.get(targetId);
    if (!existing) return null;
    const now = new Date().toISOString();
    existing.summary = summary;
    existing.updatedAt = now;
    this.appendJournal({
      ts: now,
      event: 'summary',
      jobId: targetId,
      data: summary,
    });
    this.persistSnapshot();
    this.broadcast('summary', { jobId: targetId, summary });
    return targetId;
  }

  /**
   * Process one JSON object (envelope or bare 13-field progress / 6-counter summary).
   */
  ingestObject(
    obj: unknown,
    opts: { eventHint?: string | null; jobIdHint?: string | null; label?: string | null },
  ): { kind: 'progress' | 'summary' | 'rejected'; jobId?: string } {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      return { kind: 'rejected' };
    }
    const rec = obj as Record<string, unknown>;
    const envEvent = typeof rec.event === 'string' ? rec.event.trim().toLowerCase() : opts.eventHint?.trim().toLowerCase() ?? null;
    const envJobId = typeof rec.jobId === 'string' && RE_JOB_ID.test(rec.jobId) ? rec.jobId : opts.jobIdHint ?? null;
    const envLabel = sanitizeLabel(rec.label) ?? opts.label ?? null;
    const payload = rec.data && typeof rec.data === 'object' ? rec.data : rec;

    if (envEvent === 'summary') {
      const summary = sanitizeSummary(payload);
      if (!summary) return { kind: 'rejected' };
      const jid = this.recordSummary(summary, envJobId);
      return jid ? { kind: 'summary', jobId: jid } : { kind: 'rejected' };
    }

    if (envEvent === 'progress' || !envEvent) {
      const progress = sanitizeProgress(payload);
      if (progress) {
        this.recordProgress(progress, envLabel);
        return { kind: 'progress', jobId: progress.jobId };
      }
      const summary = sanitizeSummary(payload);
      if (summary) {
        const jid = this.recordSummary(summary, envJobId);
        return jid ? { kind: 'summary', jobId: jid } : { kind: 'rejected' };
      }
    }

    return { kind: 'rejected' };
  }

  /**
   * Parse incremental SSE (`event:` + `data:`) or NDJSON text lines into strict progress/summary updates.
   */
  feedStreamText(
    chunk: string,
    state: { buffer: string; pendingEvent: string | null; jobIdHint: string | null; label: string | null },
  ): { acceptedProgress: number; acceptedSummary: number; rejected: number; jobIds: Set<string> } {
    let acceptedProgress = 0;
    let acceptedSummary = 0;
    let rejected = 0;
    const jobIds = new Set<string>();

    state.buffer += chunk;
    const lines = state.buffer.split(/\r?\n/);
    state.buffer = lines.pop() ?? '';

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) {
        state.pendingEvent = null;
        continue;
      }
      if (line.startsWith(':')) continue;
      if (line.startsWith('event:')) {
        state.pendingEvent = line.slice(6).trim().toLowerCase();
        continue;
      }
      const jsonText = line.startsWith('data:') ? line.slice(5).trim() : line;
      if (!jsonText.startsWith('{')) continue;
      try {
        const parsed = JSON.parse(jsonText);
        const res = this.ingestObject(parsed, {
          eventHint: state.pendingEvent,
          jobIdHint: state.jobIdHint,
          label: state.label,
        });
        if (res.kind === 'progress' && res.jobId) {
          acceptedProgress++;
          state.jobIdHint = res.jobId;
          jobIds.add(res.jobId);
        } else if (res.kind === 'summary' && res.jobId) {
          acceptedSummary++;
          jobIds.add(res.jobId);
        } else {
          rejected++;
        }
      } catch {
        rejected++;
      }
    }
    return { acceptedProgress, acceptedSummary, rejected, jobIds };
  }

  stopWatcher(filePath: string): boolean {
    const existing = this.watchers.get(filePath);
    if (!existing) return false;
    clearInterval(existing.timer);
    try {
      existing.watcher?.close();
    } catch {
      // ignore
    }
    this.watchers.delete(filePath);
    return true;
  }

  startWatcher(filePath: string, opts: { jobIdHint?: string | null; label?: string | null }): boolean {
    const safe = resolveSafeWatchPath(filePath, this.runtimeRoot);
    if (!safe) return false;
    this.stopWatcher(safe);

    const w: ActiveWatcher = {
      path: safe,
      jobIdHint: opts.jobIdHint ?? null,
      label: opts.label ?? null,
      offset: 0,
      buffer: '',
      pendingEvent: null,
      timer: setInterval(() => pump(), 300),
      watcher: null,
    };
    w.timer.unref?.();

    const pump = () => {
      try {
        if (!fs.existsSync(w.path)) return;
        const st = fs.statSync(w.path);
        if (!st.isFile()) return;
        if (st.size > MAX_WATCH_BYTES) {
          this.stopWatcher(safe);
          return;
        }
        if (st.size < w.offset) {
          // File was truncated/recreated; restart from 0.
          w.offset = 0;
          w.buffer = '';
          w.pendingEvent = null;
        }
        if (st.size === w.offset) return;
        const len = Math.min(st.size - w.offset, 262_144);
        const buf = Buffer.allocUnsafe(len);
        const fd = fs.openSync(w.path, 'r');
        try {
          fs.readSync(fd, buf, 0, len, w.offset);
        } finally {
          fs.closeSync(fd);
        }
        w.offset += len;
        this.feedStreamText(buf.toString('utf8'), w);
      } catch {
        // non-fatal transient read error
      }
    };

    try {
      if (fs.existsSync(safe)) {
        w.watcher = fs.watch(safe, () => pump());
        w.watcher.on('error', () => {});
      }
    } catch {
      // polling timer still drives updates
    }

    this.watchers.set(safe, w);
    pump();
    return true;
  }

  /**
   * Handle `/_alex/connect/extract/*` routes. Returns true when handled.
   */
  async handleRequest(req: IncomingMessage, res: ServerResponse, pathname: string): Promise<boolean> {
    if (!pathname.startsWith('/_alex/connect/extract/')) return false;

    const fullUrl = new URL(req.url || pathname, 'http://localhost');
    const qJobId = fullUrl.searchParams.get('jobId');
    const qLabel = sanitizeLabel(fullUrl.searchParams.get('label'));

    if (req.method === 'GET' && pathname === '/_alex/connect/extract/events') {
      res.statusCode = 200;
      res.setHeader('content-type', 'text/event-stream; charset=utf-8');
      res.setHeader('cache-control', 'no-store');
      res.setHeader('connection', 'keep-alive');
      res.setHeader('x-accel-buffering', 'no');
      res.flushHeaders?.();

      this.subscribers.add(res);
      writeSseFrame(res, 'snapshot', { jobs: this.listJobs() });

      req.on('close', () => {
        this.subscribers.delete(res);
      });
      return true;
    }

    if (req.method === 'GET' && pathname === '/_alex/connect/extract/jobs') {
      sendJson(res, 200, {
        ok: true,
        jobs: this.listJobs(),
        watchers: [...this.watchers.keys()],
      });
      return true;
    }

    if (req.method === 'GET' && (pathname === '/_alex/connect/extract/checkpoint' || pathname.startsWith('/_alex/connect/extract/checkpoint/'))) {
      const rawId = pathname.startsWith('/_alex/connect/extract/checkpoint/')
        ? pathname.slice('/_alex/connect/extract/checkpoint/'.length)
        : qJobId || this.latestJobId || '';
      const rec = rawId ? this.jobs.get(rawId) ?? null : null;
      if (!rec) {
        sendJson(res, 404, { ok: false, error: 'Nenhum ponto de retomada encontrado para esta tarefa.' });
        return true;
      }
      sendJson(res, 200, {
        ok: true,
        jobId: rec.jobId,
        label: rec.label,
        tier: rec.progress.tier,
        cursor: rec.progress.cursor,
        rowsStreamed: rec.progress.rowsStreamed,
        rowsTotalEst: rec.progress.rowsTotalEst,
        cleanWritten: rec.progress.cleanWritten,
        piiMasked: rec.progress.piiMasked,
        canaryBlocked: rec.progress.canaryBlocked,
        status: rec.progress.status,
        resumable: rec.progress.status !== 'COMPLETED',
        updatedAt: rec.updatedAt,
      });
      return true;
    }

    if (req.method === 'DELETE' && pathname === '/_alex/connect/extract/jobs') {
      this.clearJobs();
      sendJson(res, 200, { ok: true });
      return true;
    }

    if (req.method === 'POST' && pathname === '/_alex/connect/extract/ingest') {
      const contentType = String(req.headers['content-type'] || '').toLowerCase();
      const state = {
        buffer: '',
        pendingEvent: null as string | null,
        jobIdHint: qJobId && RE_JOB_ID.test(qJobId) ? qJobId : null,
        label: qLabel,
      };
      let acceptedProgress = 0;
      let acceptedSummary = 0;
      let rejected = 0;
      const jobIds = new Set<string>();
      let totalBytes = 0;
      const isStream =
        contentType.includes('text/event-stream') ||
        contentType.includes('x-ndjson') ||
        contentType.includes('text/plain');

      if (isStream) {
        for await (const rawChunk of req) {
          const buf = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
          totalBytes += buf.length;
          if (totalBytes > MAX_WATCH_BYTES) {
            sendJson(res, 413, { error: 'O fluxo de ingestão excedeu o limite seguro de 64 MiB.' });
            return true;
          }
          const delta = this.feedStreamText(buf.toString('utf8'), state);
          acceptedProgress += delta.acceptedProgress;
          acceptedSummary += delta.acceptedSummary;
          rejected += delta.rejected;
          for (const j of delta.jobIds) jobIds.add(j);
        }
        // Flush any final line lacking trailing newline.
        if (state.buffer.trim()) {
          const delta = this.feedStreamText('\n', state);
          acceptedProgress += delta.acceptedProgress;
          acceptedSummary += delta.acceptedSummary;
          rejected += delta.rejected;
          for (const j of delta.jobIds) jobIds.add(j);
        }
      } else {
        const chunks: Buffer[] = [];
        for await (const rawChunk of req) {
          const buf = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
          totalBytes += buf.length;
          if (totalBytes > 2 * 1024 * 1024) {
            sendJson(res, 413, { error: 'Corpo JSON grande demais.' });
            return true;
          }
          chunks.push(buf);
        }
        const rawText = Buffer.concat(chunks).toString('utf8').trim();
        if (!rawText) {
          sendJson(res, 400, { error: 'Corpo da requisição vazio.' });
          return true;
        }
        if (rawText.startsWith('event:') || rawText.startsWith('data:') || rawText.includes('\n')) {
          const delta = this.feedStreamText(`${rawText}\n`, state);
          acceptedProgress += delta.acceptedProgress;
          acceptedSummary += delta.acceptedSummary;
          rejected += delta.rejected;
          for (const j of delta.jobIds) jobIds.add(j);
        } else {
          try {
            const parsed = JSON.parse(rawText);
            if (Array.isArray(parsed)) {
              for (const item of parsed) {
                const r = this.ingestObject(item, { jobIdHint: state.jobIdHint, label: state.label });
                if (r.kind === 'progress' && r.jobId) {
                  acceptedProgress++;
                  state.jobIdHint = r.jobId;
                  jobIds.add(r.jobId);
                } else if (r.kind === 'summary' && r.jobId) {
                  acceptedSummary++;
                  jobIds.add(r.jobId);
                } else {
                  rejected++;
                }
              }
            } else {
              const r = this.ingestObject(parsed, { jobIdHint: state.jobIdHint, label: state.label });
              if (r.kind === 'progress' && r.jobId) {
                acceptedProgress++;
                jobIds.add(r.jobId);
              } else if (r.kind === 'summary' && r.jobId) {
                acceptedSummary++;
                jobIds.add(r.jobId);
              } else {
                rejected++;
              }
            }
          } catch {
            sendJson(res, 400, { error: 'Conteúdo JSON inválido.' });
            return true;
          }
        }
      }

      sendJson(res, acceptedProgress + acceptedSummary > 0 ? 200 : 422, {
        ok: acceptedProgress + acceptedSummary > 0,
        acceptedProgress,
        acceptedSummary,
        rejected,
        jobIds: [...jobIds],
      });
      return true;
    }

    if (req.method === 'POST' && pathname === '/_alex/connect/extract/watch') {
      const chunks: Buffer[] = [];
      for await (const rawChunk of req) {
        chunks.push(Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk));
      }
      let body: Record<string, unknown> = {};
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      } catch {
        sendJson(res, 400, { error: 'Corpo JSON inválido.' });
        return true;
      }
      const rawPath = typeof body.path === 'string' ? body.path : '';
      if (rawPath && isSealedHoldoutPath(rawPath)) {
        sendJson(res, 403, { error: 'Acesso negado: arquivos de holdout selados não podem ser monitorados.' });
        return true;
      }
      const label = sanitizeLabel(body.label) ?? qLabel;
      const jobIdHint = typeof body.jobId === 'string' && RE_JOB_ID.test(body.jobId) ? body.jobId : qJobId;
      const started = this.startWatcher(rawPath, { jobIdHint, label });
      if (!started) {
        sendJson(res, 400, {
          error: 'O caminho monitorado deve ser um arquivo .sse/.ndjson/.jsonl/.log em um diretório limpo permitido.',
        });
        return true;
      }
      sendJson(res, 200, { ok: true, watching: [...this.watchers.keys()] });
      return true;
    }

    if (req.method === 'DELETE' && pathname === '/_alex/connect/extract/watch') {
      for (const p of [...this.watchers.keys()]) this.stopWatcher(p);
      sendJson(res, 200, { ok: true, watching: [] });
      return true;
    }

    return false;
  }
}
