/**
 * Declarative repo-backed Generative UI Cards API & safe mustache interpolation (`alex.card.v1`).
 *
 * Strictly declarative:
 * - Zero `eval`, zero `Function`, zero `dangerouslySetInnerHTML`, zero HTML parsing.
 * - Prototype-pollution-safe dot-path resolution (`__proto__`, `constructor`, `prototype` blocked).
 * - Same-origin session cookie + `X-Alex-Csrf` header (zero tokens in query params or localStorage).
 */

import { useSyncExternalStore } from 'react';

export const CARD_SCHEMA_V1 = 'alex.card.v1' as const;
export const CARDS_SNAPSHOT_SCHEMA_V1 = 'alex.cards.v1' as const;
export const CARD_ID_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;

export type CardTone = 'neutral' | 'info' | 'success' | 'warning' | 'danger';
export type TableAlign = 'left' | 'center' | 'right';
export type CardSource = 'builtin' | 'repo';

export interface CardFieldItem {
  label: string;
  value: string;
  mono?: boolean;
}

export interface CardMetricItem {
  label: string;
  value: string;
  unit?: string;
  delta?: string;
  tone?: CardTone;
}

export interface CardChecklistItem {
  label: string;
  checked?: boolean | string;
  detail?: string;
}

export interface CardTableColumn {
  key: string;
  label: string;
  align?: TableAlign;
}

export interface CardBadgeItem {
  label: string;
  tone?: CardTone;
}

export interface CardAction {
  label: string;
  prompt?: string;
  intent?: string;
  tone?: CardTone;
}

export type CardLayoutBlock =
  | {
      type: 'fields';
      title?: string;
      items: CardFieldItem[];
    }
  | {
      type: 'metrics';
      title?: string;
      items: CardMetricItem[];
    }
  | {
      type: 'checklist';
      title?: string;
      items?: CardChecklistItem[];
      items_key?: string;
    }
  | {
      type: 'table';
      title?: string;
      columns: CardTableColumn[];
      rows_key?: string;
      rows?: Array<Record<string, string>>;
    }
  | {
      type: 'badges';
      title?: string;
      items?: CardBadgeItem[];
      items_key?: string;
    }
  | {
      type: 'actions';
      title?: string;
      items: CardAction[];
    };

export interface CardTemplate {
  schema: string;
  id: string;
  title: string;
  description?: string;
  tone?: CardTone;
  layout: CardLayoutBlock[];
  actions?: CardAction[];
}

export interface CardEntry {
  source: CardSource;
  overrides_builtin: boolean;
  template: CardTemplate;
}

export interface CardsSnapshot {
  schema: string;
  cards: CardEntry[];
  head_sha: string | null;
  commit_count: number;
}

export interface CardsApiResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  error?: string;
}

/** Shipped default Alex card templates (mirrors `plugins/serve/src/cards_repo.rs`). */
export const BUILTIN_CARD_TEMPLATES: readonly CardTemplate[] = [
  {
    schema: CARD_SCHEMA_V1,
    id: 'decision-desk',
    title: '{{title}}',
    description: '{{summary}}',
    tone: 'info',
    layout: [
      {
        type: 'badges',
        items: [
          { label: '{{status}}', tone: 'info' },
          { label: '{{priority}}', tone: 'warning' },
        ],
        items_key: 'tags',
      },
      {
        type: 'fields',
        title: 'Decision brief',
        items: [
          { label: 'Recommendation', value: '{{recommendation}}' },
          { label: 'Owner', value: '{{owner}}' },
          { label: 'Impact', value: '{{impact}}' },
        ],
      },
      {
        type: 'checklist',
        title: 'Criteria',
        items_key: 'criteria',
      },
    ],
    actions: [
      {
        label: 'Approve',
        prompt: 'Approve decision {{id}}: {{title}}',
        intent: 'decision.approve',
        tone: 'success',
      },
      {
        label: 'Request changes',
        prompt: 'Request revisions on decision {{id}}: {{title}}',
        intent: 'decision.revise',
        tone: 'warning',
      },
    ],
  },
  {
    schema: CARD_SCHEMA_V1,
    id: 'training-receipt',
    title: '{{title}}',
    description: '{{summary}}',
    tone: 'success',
    layout: [
      {
        type: 'metrics',
        title: 'Training metrics',
        items: [
          { label: 'Loss', value: '{{loss}}', delta: '{{loss_delta}}', tone: 'success' },
          { label: 'Steps', value: '{{steps}}', tone: 'neutral' },
          { label: 'Duration', value: '{{duration}}', tone: 'info' },
        ],
      },
      {
        type: 'fields',
        title: 'Artifact provenance',
        items: [
          { label: 'Model', value: '{{model}}', mono: true },
          { label: 'Adapter SHA', value: '{{adapter_sha}}', mono: true },
          { label: 'Dataset', value: '{{dataset}}' },
        ],
      },
      {
        type: 'badges',
        items_key: 'tags',
      },
    ],
    actions: [
      {
        label: 'Run evaluation',
        prompt: 'Run evaluation suite for adapter {{adapter_sha}}',
        intent: 'training.evaluate',
        tone: 'info',
      },
      {
        label: 'Promote adapter',
        prompt: 'Promote verified adapter {{adapter_sha}} to active profile',
        intent: 'training.promote',
        tone: 'success',
      },
    ],
  },
  {
    schema: CARD_SCHEMA_V1,
    id: 'desktop-slot',
    title: '{{title}}',
    description: '{{summary}}',
    tone: 'neutral',
    layout: [
      {
        type: 'metrics',
        title: 'Slot telemetry',
        items: [
          { label: 'Status', value: '{{status}}', tone: 'info' },
          { label: 'Latency', value: '{{latency_ms}}', unit: 'ms', tone: 'neutral' },
        ],
      },
      {
        type: 'fields',
        title: 'Desktop target',
        items: [
          { label: 'Slot', value: '{{slot}}', mono: true },
          { label: 'Host', value: '{{host}}', mono: true },
          { label: 'Surface', value: '{{surface}}' },
        ],
      },
      {
        type: 'checklist',
        title: 'Readiness checks',
        items_key: 'checks',
      },
    ],
    actions: [
      {
        label: 'Inspect state',
        prompt: 'Inspect live accessibility state of desktop slot {{slot}}',
        intent: 'desktop.inspect',
        tone: 'info',
      },
    ],
  },
  {
    schema: CARD_SCHEMA_V1,
    id: 'status-summary',
    title: '{{title}}',
    description: '{{summary}}',
    tone: 'neutral',
    layout: [
      {
        type: 'metrics',
        title: 'Snapshot',
        items: [
          { label: 'Health', value: '{{health}}', tone: 'success' },
          { label: 'Uptime', value: '{{uptime}}', tone: 'neutral' },
          { label: 'Active jobs', value: '{{active_jobs}}', tone: 'info' },
        ],
      },
      {
        type: 'fields',
        title: 'Runtime',
        items: [
          { label: 'Environment', value: '{{environment}}' },
          { label: 'Commit', value: '{{commit}}', mono: true },
        ],
      },
      {
        type: 'table',
        title: 'Services',
        columns: [
          { key: 'service', label: 'Service', align: 'left' },
          { key: 'status', label: 'Status', align: 'left' },
          { key: 'latency', label: 'Latency', align: 'right' },
        ],
        rows_key: 'services',
      },
      {
        type: 'badges',
        items_key: 'badges',
      },
    ],
    actions: [
      {
        label: 'Refresh status',
        prompt: 'Refresh status summary for {{environment}}',
        intent: 'status.refresh',
        tone: 'neutral',
      },
    ],
  },
];

const BUILTIN_CARD_ENTRIES: readonly CardEntry[] = BUILTIN_CARD_TEMPLATES.map((template) => ({
  source: 'builtin',
  overrides_builtin: false,
  template,
}));

const FORBIDDEN_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);
const PLACEHOLDER_RE = /\{\{\s*([a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63})\s*\}\}/g;

/** Safely traverse nested objects by dot path, blocking prototype-chain keys. */
export function resolveDataPath(
  data: Record<string, unknown> | undefined | null,
  path: string,
): unknown {
  if (!data || typeof data !== 'object') return undefined;
  const trimmed = path.trim();
  if (!trimmed) return undefined;
  const parts = trimmed.split('.');
  let current: unknown = data;
  for (const part of parts) {
    if (!part || FORBIDDEN_SEGMENTS.has(part)) return undefined;
    if (current === null || current === undefined || typeof current !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(current, part)) return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

/** Format any scalar JSON value cleanly as plain text (never HTML). */
export function formatScalarValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : '';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (Array.isArray(value)) {
    return value
      .map((item) => formatScalarValue(item))
      .filter((s) => s.length > 0)
      .join(', ');
  }
  return '';
}

/**
 * Safe double-brace `{{key}}` mustache interpolation returning plain text.
 * Never evaluates expressions and never emits raw HTML (React escapes all text nodes).
 */
export function interpolateTemplate(
  template: string,
  data?: Record<string, unknown> | null,
): string {
  if (!template) return '';
  if (!template.includes('{{')) return template;
  return template.replace(PLACEHOLDER_RE, (_match, key: string) => {
    const val = resolveDataPath(data, key);
    return formatScalarValue(val);
  });
}

/** Evaluate a checklist item's `checked` field (static boolean or `{{flag}}` template). */
export function evaluateChecklistChecked(
  checked: boolean | string | undefined,
  data?: Record<string, unknown> | null,
): boolean {
  if (typeof checked === 'boolean') return checked;
  if (typeof checked !== 'string') return false;
  const resolved = interpolateTemplate(checked, data).trim().toLowerCase();
  return (
    resolved === 'true' ||
    resolved === '1' ||
    resolved === 'yes' ||
    resolved === 'done' ||
    resolved === 'ok' ||
    resolved === 'passed'
  );
}

export function normalizeTone(raw: unknown, fallback: CardTone = 'neutral'): CardTone {
  if (
    raw === 'neutral' ||
    raw === 'info' ||
    raw === 'success' ||
    raw === 'warning' ||
    raw === 'danger'
  ) {
    return raw;
  }
  return fallback;
}

export type CardFenceSegment =
  | { type: 'text'; text: string }
  | { type: 'card'; templateId: string; data: Record<string, unknown>; raw: string };

const CARD_FENCE_RE = /```card:([a-z0-9][a-z0-9_-]{0,47})[ \t]*\r?\n([\s\S]*?)```/g;

/**
 * Parse ```` ```card:<template-id>\n{...}\n``` ```` blocks from assistant prose.
 * Malformed or non-object JSON fences degrade safely back into plain text segments.
 */
export function parseCardFences(prose: string): CardFenceSegment[] {
  if (!prose || !prose.includes('```card:')) {
    return prose ? [{ type: 'text', text: prose }] : [];
  }
  const segments: CardFenceSegment[] = [];
  let cursor = 0;
  CARD_FENCE_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = CARD_FENCE_RE.exec(prose)) !== null) {
    const [fullMatch, templateId, rawBody] = match;
    const start = match.index;
    if (start > cursor) {
      segments.push({ type: 'text', text: prose.slice(cursor, start) });
    }
    const trimmedBody = rawBody.trim();
    let parsedData: Record<string, unknown> | null = null;
    if (trimmedBody === '') {
      parsedData = {};
    } else {
      try {
        const parsed = JSON.parse(trimmedBody) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          parsedData = parsed as Record<string, unknown>;
        }
      } catch {
        parsedData = null;
      }
    }
    if (parsedData !== null) {
      segments.push({
        type: 'card',
        templateId,
        data: parsedData,
        raw: fullMatch,
      });
    } else {
      segments.push({ type: 'text', text: fullMatch });
    }
    cursor = start + fullMatch.length;
  }
  if (cursor < prose.length) {
    segments.push({ type: 'text', text: prose.slice(cursor) });
  }
  return segments;
}

// ---------------------------------------------------------------------------
// Reactive card template store (populated on session unlock via GET /_alex/cards)
// ---------------------------------------------------------------------------

interface CardsStoreState {
  entries: readonly CardEntry[];
  byId: ReadonlyMap<string, CardEntry>;
  loaded: boolean;
  headSha: string | null;
  commitCount: number;
}

function buildStoreState(
  entries: readonly CardEntry[],
  loaded: boolean,
  headSha: string | null,
  commitCount: number,
): CardsStoreState {
  const byId = new Map<string, CardEntry>();
  for (const entry of entries) {
    if (entry?.template?.id && CARD_ID_RE.test(entry.template.id)) {
      byId.set(entry.template.id, entry);
    }
  }
  return { entries, byId, loaded, headSha, commitCount };
}

let storeState: CardsStoreState = buildStoreState(BUILTIN_CARD_ENTRIES, false, null, 0);
const storeListeners = new Set<() => void>();

function emitStoreChange(): void {
  for (const listener of storeListeners) listener();
}

export function subscribeCardsStore(listener: () => void): () => void {
  storeListeners.add(listener);
  return () => {
    storeListeners.delete(listener);
  };
}

export function getCardsStoreSnapshot(): CardsStoreState {
  return storeState;
}

export function setCardsSnapshot(snapshot: CardsSnapshot): void {
  const nextEntries = Array.isArray(snapshot.cards) ? snapshot.cards : BUILTIN_CARD_ENTRIES;
  storeState = buildStoreState(
    nextEntries,
    true,
    snapshot.head_sha ?? null,
    snapshot.commit_count ?? 0,
  );
  emitStoreChange();
}

export function resetCardsStore(): void {
  storeState = buildStoreState(BUILTIN_CARD_ENTRIES, false, null, 0);
  emitStoreChange();
}

export function lookupCardEntry(
  templateId: string,
  overrideCollection?: ReadonlyMap<string, CardTemplate> | readonly CardEntry[],
): CardEntry | null {
  if (!CARD_ID_RE.test(templateId)) return null;
  if (overrideCollection) {
    if (overrideCollection instanceof Map) {
      const tpl = overrideCollection.get(templateId);
      return tpl ? { source: 'repo', overrides_builtin: false, template: tpl } : null;
    }
    if (Array.isArray(overrideCollection)) {
      const found = (overrideCollection as readonly CardEntry[]).find(
        (e) => e.template.id === templateId,
      );
      if (found) return found;
    }
  }
  return storeState.byId.get(templateId) ?? null;
}

export function useCardTemplates(): CardsStoreState {
  return useSyncExternalStore(subscribeCardsStore, getCardsStoreSnapshot, getCardsStoreSnapshot);
}

// ---------------------------------------------------------------------------
// Single-origin HTTP API client (`/_alex/cards`)
// ---------------------------------------------------------------------------

async function cardsApiJson<T>(
  path: string,
  opts: {
    method?: string;
    body?: unknown;
    csrfToken?: string;
  } = {},
): Promise<CardsApiResult<T>> {
  const headers: Record<string, string> = {};
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  if (opts.csrfToken) headers['X-Alex-Csrf'] = opts.csrfToken;
  try {
    const res = await fetch(path, {
      method: opts.method ?? 'GET',
      credentials: 'same-origin',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const text = await res.text();
    let parsed: Record<string, unknown> | undefined;
    try {
      parsed = text ? (JSON.parse(text) as Record<string, unknown>) : undefined;
    } catch {
      parsed = undefined;
    }
    if (!res.ok) {
      const msg =
        (typeof parsed?.error === 'string' && parsed.error) ||
        (typeof (parsed?.error as { message?: string } | undefined)?.message === 'string' &&
          (parsed?.error as { message?: string }).message) ||
        `HTTP ${res.status}`;
      return { ok: false, status: res.status, error: msg };
    }
    return { ok: true, status: res.status, data: parsed as T };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err instanceof Error ? err.message : 'network error',
    };
  }
}

export async function fetchCardsSnapshot(): Promise<CardsApiResult<CardsSnapshot>> {
  const res = await cardsApiJson<CardsSnapshot>('/_alex/cards');
  if (res.ok && res.data) {
    setCardsSnapshot(res.data);
  }
  return res;
}

export async function putCardTemplate(
  id: string,
  template: CardTemplate,
  opts?: { commitMessage?: string; csrfToken?: string },
): Promise<CardsApiResult<CardsSnapshot>> {
  if (!CARD_ID_RE.test(id)) {
    return { ok: false, status: 400, error: `Invalid card id "${id}"` };
  }
  const body = opts?.commitMessage
    ? { template, commit_message: opts.commitMessage }
    : template;
  const res = await cardsApiJson<CardsSnapshot>(`/_alex/cards/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body,
    csrfToken: opts?.csrfToken,
  });
  if (res.ok && res.data) {
    setCardsSnapshot(res.data);
  }
  return res;
}

export async function deleteCardTemplate(
  id: string,
  csrfToken?: string,
): Promise<CardsApiResult<CardsSnapshot>> {
  if (!CARD_ID_RE.test(id)) {
    return { ok: false, status: 400, error: `Invalid card id "${id}"` };
  }
  const res = await cardsApiJson<CardsSnapshot>(`/_alex/cards/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    csrfToken,
  });
  if (res.ok && res.data) {
    setCardsSnapshot(res.data);
  }
  return res;
}
