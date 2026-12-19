import type { Spec } from '@json-render/core';
import type { PurposeId } from '../data/purposes';
import type { ModelId } from './runtime';
import type { RoomId } from './studio';
import type { TrainerSessionConfig } from './trainerPurpose';
import type { Turn, WireLine } from '../flow/useAlex';

export type StepTwoState = 'none' | 'open' | 'done' | 'later';

export interface PersistedUiSession {
  schema: 'alex.ui.session.v1';
  sessionId: string;
  rev: number;
  updatedAt: string;
  purpose: PurposeId | null;
  trainer?: TrainerSessionConfig;
  origin: string | null;
  originChosen: boolean;
  stepTwo: StepTwoState;
  room?: RoomId;
  model: ModelId;
  sshPluginShown: boolean;
  activeCards: Array<{ turn: string; kind: 'ssh-start' | 'discovered' | 'vault-seal' }>;
  wizards: string[];
  extractTurns: Array<{ jobId: string; turnId: string; label: string | null }>;
  counters: { turn: number; wire: number };
  turns: Turn[];
  wire: WireLine[];
}

const SESSION_CACHE_KEY = 'alex.ui.session.v1';

export function newClientSessionId(): string {
  const bytes = new Uint8Array(12);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return `sess-${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
}

/**
 * Clean transient mid-flight animation flags on restored turns so a refresh in
 * the middle of a streaming sentence or interrupted HTTP call never leaves a
 * permanently stuck spinner. Server-backed `ExtractProgressCard` stays live
 * because the SSE hub immediately sends fresh snapshots on reconnect.
 */
export function normalizeRestoredTurns(turns: Turn[]): Turn[] {
  return turns.map((t) => {
    if (t.role !== 'alex') return t;
    let spec: Spec | null = t.spec;
    if (spec && spec.elements) {
      const cloned: Spec = JSON.parse(JSON.stringify(spec)) as Spec;
      let touched = false;
      for (const el of Object.values(cloned.elements)) {
        if (!el || typeof el !== 'object') continue;
        if (el.type === 'ExploreTaskCard' && el.props?.status === 'running') {
          el.props.status = 'error';
          el.props.error = 'Interrompido ao recarregar — clique em Inspecionar servidor para executar novamente.';
          if (Array.isArray(el.props.steps)) {
            el.props.steps = el.props.steps.map((s: Record<string, unknown>) =>
              s && s.status === 'running'
                ? { ...s, status: 'error', detail: 'Interrompido ao recarregar' }
                : s,
            );
          }
          touched = true;
        } else if (el.type === 'VaultSealCard' && el.props?.status === 'sealing') {
          el.props.status = 'ready';
          touched = true;
        } else if (el.type === 'ToolCallCard' && el.props?.status === 'running') {
          el.props.status = 'done';
          touched = true;
        } else if (
          (el.type === 'OnboardingChecklistCard' ||
            el.type === 'IdentityNameCard' ||
            el.type === 'IdentityPaletteCard' ||
            el.type === 'IdentityPetCard' ||
            el.type === 'IdentityVoiceCard' ||
            el.type === 'IdentityCommitCard') &&
          el.props?.saving === true
        ) {
          el.props.saving = false;
          touched = true;
        }
      }
      if (touched) spec = cloned;
    }
    return {
      ...t,
      wait: null,
      typing: false,
      drawing: false,
      spec,
    };
  });
}

export function readCachedSession(): PersistedUiSession | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = localStorage.getItem(SESSION_CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as PersistedUiSession;
    if (!parsed || parsed.schema !== 'alex.ui.session.v1' || !Array.isArray(parsed.turns)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function writeCachedSession(session: PersistedUiSession): void {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem(SESSION_CACHE_KEY, JSON.stringify(session));
  } catch {
    // storage quota or private mode: server session still remains authoritative
  }
}

export function clearCachedSession(): void {
  if (typeof window === 'undefined') return;
  try {
    localStorage.removeItem(SESSION_CACHE_KEY);
  } catch {
    // ignore
  }
}

export async function fetchServerSession(): Promise<{ ok: boolean; session: PersistedUiSession | null }> {
  try {
    const res = await fetch('/_alex/connect/session', {
      cache: 'no-store',
      credentials: 'same-origin',
    });
    if (!res.ok) return { ok: false, session: null };
    const data = (await res.json()) as { ok?: boolean; session?: PersistedUiSession | null };
    return { ok: true, session: data.session ?? null };
  } catch {
    return { ok: false, session: null };
  }
}

export interface SaveSessionResult {
  ok: boolean;
  conflict: boolean;
  session: PersistedUiSession | null;
}

export async function saveServerSession(
  session: PersistedUiSession,
  opts?: { keepalive?: boolean; csrfToken?: string },
): Promise<SaveSessionResult> {
  try {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (opts?.csrfToken) headers['X-Alex-Csrf'] = opts.csrfToken;
    const res = await fetch('/_alex/connect/session', {
      method: 'PUT',
      credentials: 'same-origin',
      headers,
      body: JSON.stringify(session),
      keepalive: opts?.keepalive,
    });
    const data = (await res.json().catch(() => ({}))) as {
      ok?: boolean;
      conflict?: boolean;
      session?: PersistedUiSession | null;
    };
    if (res.status === 409 || data.conflict === true) {
      return { ok: false, conflict: true, session: data.session ?? null };
    }
    if (!res.ok) return { ok: false, conflict: false, session: null };
    return { ok: true, conflict: false, session: data.session ?? null };
  } catch {
    return { ok: false, conflict: false, session: null };
  }
}

export async function resetServerSession(csrfToken?: string): Promise<void> {
  try {
    const headers: Record<string, string> = {};
    if (csrfToken) headers['X-Alex-Csrf'] = csrfToken;
    await fetch('/_alex/connect/session', {
      method: 'DELETE',
      credentials: 'same-origin',
      headers,
      keepalive: true,
    });
  } catch {
    // ignore offline reset error
  }
}
