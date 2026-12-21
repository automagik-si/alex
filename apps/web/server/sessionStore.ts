import crypto from 'node:crypto';
import fs from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';

export interface PersistedUiSession {
  schema: 'alex.ui.session.v1';
  sessionId: string;
  rev: number;
  updatedAt: string;
  purpose: string | null;
  trainer?: Record<string, unknown>;
  origin: string | null;
  originChosen: boolean;
  stepTwo: 'none' | 'open' | 'done' | 'later';
  room?: 'conversation' | 'guardiao' | 'datasets' | 'simworld' | 'scorecard';
  model: string;
  sshPluginShown: boolean;
  activeCards: Array<{ turn: string; kind: 'ssh-start' | 'discovered' | 'vault-seal' }>;
  wizards: string[];
  extractTurns: Array<{ jobId: string; turnId: string; label: string | null }>;
  counters: { turn: number; wire: number };
  turns: unknown[];
  wire: unknown[];
}

const MAX_SESSION_BYTES = 4 * 1024 * 1024;
const MAX_TURNS = 200;
const MAX_WIRE = 260;
const RE_SESSION_ID = /^sess-[0-9a-f]{24,32}$/;
const RE_SENSITIVE_KEY = /(?:passphrase|password|private_?key|secret_?val|raw_?secret|api_?key_?raw|token_?raw|bearer_?secret)/i;

function newSessionId(): string {
  return `sess-${crypto.randomBytes(12).toString('hex')}`;
}

/**
 * Recursively strip any sensitive-looking property keys so raw secrets can never
 * accidentally enter the immutable UI session log.
 */
function stripSensitive(value: unknown, depth = 0): unknown {
  if (depth > 16 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => stripSensitive(item, depth + 1));
  }
  const src = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(src)) {
    if (RE_SENSITIVE_KEY.test(k)) continue;
    out[k] = stripSensitive(v, depth + 1);
  }
  return out;
}

function sanitizeSession(raw: unknown): PersistedUiSession | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  if (o.schema !== 'alex.ui.session.v1') return null;

  const sessionId =
    typeof o.sessionId === 'string' && RE_SESSION_ID.test(o.sessionId)
      ? o.sessionId
      : newSessionId();
  const rev = typeof o.rev === 'number' && Number.isInteger(o.rev) && o.rev >= 0 ? o.rev : 1;
  const stepTwo =
    o.stepTwo === 'open' || o.stepTwo === 'done' || o.stepTwo === 'later' ? o.stepTwo : 'none';
  const room =
    o.room === 'guardiao' || o.room === 'datasets' || o.room === 'simworld' || o.room === 'scorecard'
      ? o.room
      : 'conversation';

  const rawActive = Array.isArray(o.activeCards) ? o.activeCards : [];
  const activeCards = rawActive
    .filter((c): c is { turn: string; kind: 'ssh-start' | 'discovered' | 'vault-seal' } => {
      if (!c || typeof c !== 'object') return false;
      const rec = c as Record<string, unknown>;
      return (
        typeof rec.turn === 'string' &&
        (rec.kind === 'ssh-start' || rec.kind === 'discovered' || rec.kind === 'vault-seal')
      );
    })
    .slice(-16);

  const rawWizards = Array.isArray(o.wizards) ? o.wizards : [];
  const wizards = rawWizards.filter((w): w is string => typeof w === 'string').slice(-16);

  const rawExtract = Array.isArray(o.extractTurns) ? o.extractTurns : [];
  const extractTurns = rawExtract
    .filter((e): e is { jobId: string; turnId: string; label: string | null } => {
      if (!e || typeof e !== 'object') return false;
      const rec = e as Record<string, unknown>;
      return typeof rec.jobId === 'string' && typeof rec.turnId === 'string';
    })
    .map((e) => ({
      jobId: e.jobId,
      turnId: e.turnId,
      label: typeof e.label === 'string' ? e.label.slice(0, 64) : null,
    }))
    .slice(-32);

  const rawCounters =
    o.counters && typeof o.counters === 'object' ? (o.counters as Record<string, unknown>) : {};
  const turnCounter =
    typeof rawCounters.turn === 'number' && Number.isInteger(rawCounters.turn) && rawCounters.turn >= 0
      ? rawCounters.turn
      : 0;
  const wireCounter =
    typeof rawCounters.wire === 'number' && Number.isInteger(rawCounters.wire) && rawCounters.wire >= 0
      ? rawCounters.wire
      : 0;

  const rawTurns = Array.isArray(o.turns) ? o.turns.slice(-MAX_TURNS) : [];
  const rawWire = Array.isArray(o.wire) ? o.wire.slice(-MAX_WIRE) : [];

  return {
    schema: 'alex.ui.session.v1',
    sessionId,
    rev,
    updatedAt: new Date().toISOString(),
    purpose: typeof o.purpose === 'string' ? o.purpose.slice(0, 32) : null,
    ...(o.trainer && typeof o.trainer === 'object' && !Array.isArray(o.trainer)
      ? { trainer: stripSensitive(o.trainer) as Record<string, unknown> }
      : {}),
    origin: typeof o.origin === 'string' ? o.origin.slice(0, 64) : null,
    originChosen: Boolean(o.originChosen),
    stepTwo,
    room,
    model: typeof o.model === 'string' && o.model.trim() ? o.model.trim().slice(0, 64) : 'alex',
    sshPluginShown: Boolean(o.sshPluginShown),
    activeCards,
    wizards,
    extractTurns,
    counters: { turn: turnCounter, wire: wireCounter },
    turns: stripSensitive(rawTurns) as unknown[],
    wire: stripSensitive(rawWire) as unknown[],
  };
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  if (res.writableEnded) return;
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(payload));
}

/**
 * Crash-safe single immutable UI session store under `~/.alex/live-runtime/`.
 * - `ui-session.json`  (0600, atomic tmp + rename) -> authoritative latest session snapshot.
 * - `ui-session.jsonl` (0600, append-only)         -> immutable session ledger across refreshes & resets.
 */
export class UiSessionStore {
  private readonly snapshotFile: string;
  private readonly journalFile: string;
  private current: PersistedUiSession | null = null;

  constructor(private readonly runtimeRoot: string) {
    this.snapshotFile = path.join(runtimeRoot, 'ui-session.json');
    this.journalFile = path.join(runtimeRoot, 'ui-session.jsonl');
    this.loadFromDisk();
  }

  private ensureDir(): void {
    fs.mkdirSync(this.runtimeRoot, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.runtimeRoot, 0o700);
    } catch {
      // non-fatal
    }
  }

  private loadFromDisk(): void {
    try {
      if (fs.existsSync(this.snapshotFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.snapshotFile, 'utf8'));
        const clean = sanitizeSession(parsed);
        if (clean) {
          this.current = clean;
          return;
        }
      }
    } catch {
      // Fall back to immutable journal replay below.
    }

    try {
      if (!fs.existsSync(this.journalFile)) return;
      const lines = fs.readFileSync(this.journalFile, 'utf8').split(/\r?\n/);
      let latest: PersistedUiSession | null = null;
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const entry = JSON.parse(trimmed) as { event?: string; snapshot?: unknown };
          if (entry.event === 'session.reset') {
            latest = null;
          } else if (entry.event === 'session.commit' && entry.snapshot) {
            const clean = sanitizeSession(entry.snapshot);
            if (clean) latest = clean;
          }
        } catch {
          // skip corrupt trailing line after crash
        }
      }
      this.current = latest;
    } catch {
      this.current = null;
    }
  }

  private persistSnapshot(session: PersistedUiSession): void {
    this.ensureDir();
    const tmp = `${this.snapshotFile}.tmp.${process.pid}.${Date.now()}`;
    fs.writeFileSync(tmp, JSON.stringify(session, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.snapshotFile);
  }

  private appendJournal(entry: Record<string, unknown>): void {
    this.ensureDir();
    const line = `${JSON.stringify(entry)}\n`;
    const fd = fs.openSync(this.journalFile, 'a', 0o600);
    try {
      fs.writeSync(fd, line, undefined, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.chmodSync(this.journalFile, 0o600);
    } catch {
      // non-fatal
    }
  }

  get(): PersistedUiSession | null {
    return this.current;
  }

  save(raw: unknown): { ok: true; session: PersistedUiSession } | { ok: false; conflict: boolean; session: PersistedUiSession | null; error: string } {
    const clean = sanitizeSession(raw);
    if (!clean) {
      return { ok: false, conflict: false, session: this.current, error: 'invalid alex.ui.session.v1 payload' };
    }

    if (this.current) {
      // Single immutable session invariant:
      // 1) Stale tab with a different sessionId must never overwrite an existing session.
      // 2) Stale revision (<= current.rev) must never roll back newer state.
      // 3) Append-only turn history must never shrink except via explicit DELETE (Start over).
      if (clean.sessionId !== this.current.sessionId) {
        return { ok: false, conflict: true, session: this.current, error: 'session id mismatch' };
      }
      if (clean.rev <= this.current.rev) {
        return { ok: false, conflict: true, session: this.current, error: 'stale revision' };
      }
      if (clean.turns.length < this.current.turns.length) {
        return { ok: false, conflict: true, session: this.current, error: 'cannot shrink immutable session turns' };
      }
    }

    this.current = clean;
    this.persistSnapshot(clean);
    this.appendJournal({
      ts: clean.updatedAt,
      event: 'session.commit',
      sessionId: clean.sessionId,
      rev: clean.rev,
      turnCount: clean.turns.length,
      wireCount: clean.wire.length,
      purpose: clean.purpose,
      origin: clean.origin,
      stepTwo: clean.stepTwo,
      snapshot: clean,
    });
    return { ok: true, session: clean };
  }

  reset(): void {
    const prevId = this.current?.sessionId ?? null;
    this.current = null;
    try {
      if (fs.existsSync(this.snapshotFile)) fs.unlinkSync(this.snapshotFile);
    } catch {
      // ignore
    }
    try {
      this.appendJournal({
        ts: new Date().toISOString(),
        event: 'session.reset',
        previousSessionId: prevId,
      });
    } catch {
      // non-fatal
    }
  }

  async handleRequest(req: IncomingMessage, res: ServerResponse, pathname: string): Promise<boolean> {
    if (pathname !== '/_alex/connect/session') return false;

    if (req.method === 'GET') {
      sendJson(res, 200, { ok: true, session: this.get() });
      return true;
    }

    if (req.method === 'PUT' || req.method === 'POST') {
      const chunks: Buffer[] = [];
      let total = 0;
      for await (const rawChunk of req) {
        const buf = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
        total += buf.length;
        if (total > MAX_SESSION_BYTES) {
          sendJson(res, 413, { error: 'session snapshot exceeds 4 MiB safety limit' });
          return true;
        }
        chunks.push(buf);
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        sendJson(res, 400, { error: 'invalid session json' });
        return true;
      }
      const resSave = this.save(parsed);
      if (!resSave.ok) {
        sendJson(res, resSave.conflict ? 200 : 422, {
          ok: false,
          conflict: resSave.conflict,
          error: resSave.error,
          session: resSave.session,
        });
        return true;
      }
      sendJson(res, 200, { ok: true, session: resSave.session });
      return true;
    }

    if (req.method === 'DELETE') {
      this.reset();
      sendJson(res, 200, { ok: true });
      return true;
    }

    return false;
  }
}
