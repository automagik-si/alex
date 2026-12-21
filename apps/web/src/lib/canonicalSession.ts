/**
 * Canonical permanent live stateful session client (`alex.canonical_session.v1`).
 *
 * Uses `BroadcastChannel("alex.canonical-session.v1")` tab-leader election so any
 * number of open browser tabs share **ONE** HTTP/1.1 SSE socket to
 * `GET /_alex/session/stream`, mirroring snapshots and live token/tool/child events
 * across every tab in <10 ms without risking Chrome's 6-socket per-origin limit.
 */

import type { LiveToolCallRecord, SpawnedChildRecord } from '../components/TurnActivityPanel';

export const CANONICAL_SESSION_CHANNEL = 'alex.canonical-session.v1';

export interface CanonicalChildMeta {
  child_id: string;
  label: string;
  kind: string;
  slot?: string | null;
  task_preview?: string | null;
}

export interface CanonicalToolCall {
  call_id: string;
  name: string;
  args_summary: string;
  status: 'running' | 'done' | 'error' | string;
  ok?: boolean | null;
  duration_ms?: number | null;
  output_preview?: string | null;
  child?: CanonicalChildMeta | null;
  started_at_ms: number;
  finished_at_ms?: number | null;
}

export interface CanonicalChildUpdate {
  child_id: string;
  label: string;
  kind?: string;
  slot?: string | null;
  task_preview?: string | null;
  task_prompt?: string | null;
  transcript?: string;
  reasoning?: string;
  summary?: string | null;
  duration_ms?: number | null;
  status_detail?: string | null;
  status: 'working' | 'done' | 'error' | 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled' | string;
  detail?: string | null;
  calls?: CanonicalToolCall[];
  updated_at_ms: number;
}

export function toLiveToolCallRecord(tc: CanonicalToolCall): LiveToolCallRecord {
  const status: LiveToolCallRecord['status'] =
    tc.status === 'running' ? 'running' : tc.status === 'error' || tc.ok === false ? 'error' : 'done';
  return {
    callId: tc.call_id,
    tool: tc.name,
    status,
    argsPreview: tc.args_summary || '',
    outputPreview: tc.output_preview ?? undefined,
    durationMs: typeof tc.duration_ms === 'number' ? tc.duration_ms : undefined,
    child: tc.child
      ? {
          child_id: tc.child.child_id,
          label: tc.child.label,
          kind: tc.child.kind,
          slot: tc.child.slot ?? undefined,
          task_preview: tc.child.task_preview ?? undefined,
        }
      : null,
  };
}

export function toSpawnedChildRecord(ch: CanonicalChildUpdate): SpawnedChildRecord {
  const status: SpawnedChildRecord['status'] =
    ch.status === 'working' || ch.status === 'running' || ch.status === 'queued'
      ? 'working'
      : ch.status === 'done' || ch.status === 'succeeded'
        ? 'done'
        : 'error';
  return {
    childId: ch.child_id,
    label: ch.label || ch.child_id,
    kind: ch.kind || 'subagent',
    slot: ch.slot ?? undefined,
    taskPreview: ch.task_preview ?? undefined,
    taskPrompt: ch.task_prompt ?? ch.task_preview ?? undefined,
    transcript: ch.transcript ?? '',
    reasoning: ch.reasoning ?? '',
    summary: ch.summary ?? ch.detail ?? undefined,
    durationMs: typeof ch.duration_ms === 'number' ? ch.duration_ms : undefined,
    statusDetail: ch.status_detail ?? undefined,
    status,
    calls: (ch.calls ?? []).map(toLiveToolCallRecord),
  };
}

export interface CanonicalTurn {
  id: string;
  turn_id: string;
  response_id?: string | null;
  role: 'user' | 'alex' | string;
  text: string;
  reasoning?: string;
  model?: string | null;
  source?: string | null;
  status: 'done' | 'streaming' | 'stopped' | 'error' | string;
  error?: string | null;
  tool_calls?: CanonicalToolCall[];
  children?: CanonicalChildUpdate[];
  created_at_ms: number;
  updated_at_ms: number;
}

export interface CanonicalSessionSnapshot {
  schema: 'alex.canonical_session.v1' | string;
  session_id: string;
  rev: number;
  seq: number;
  busy: boolean;
  active_turn_id?: string | null;
  active_response_id?: string | null;
  turns: CanonicalTurn[];
  created_at_ms: number;
  updated_at_ms: number;
}

export type CanonicalEventName =
  | 'turn.user'
  | 'turn.delta'
  | 'turn.reasoning'
  | 'turn.tool_started'
  | 'turn.tool_finished'
  | 'turn.child_started'
  | 'turn.child_delta'
  | 'turn.child_tool_started'
  | 'turn.child_tool_finished'
  | 'turn.child_finished'
  | 'turn.child_update'
  | 'turn.done'
  | 'turn.stopped'
  | 'session.reset';

export interface CanonicalSessionEvent {
  seq: number;
  event: CanonicalEventName | string;
  session_id: string;
  ts_ms: number;
  payload: Record<string, unknown>;
}

export interface CanonicalApiResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  error?: string;
}

function authPostHeaders(csrfToken?: string): Record<string, string> {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (csrfToken) headers['X-Alex-Csrf'] = csrfToken;
  return headers;
}

export async function sendCanonicalMessage(
  payload: {
    message: string;
    model?: string;
    thinking?: string;
    system_context?: string | null;
  },
  csrfToken?: string,
): Promise<CanonicalApiResult<{ ok: boolean; session_id: string; turn_id: string; response_id: string }>> {
  try {
    const body: Record<string, unknown> = { message: payload.message };
    if (payload.model) body.model = payload.model;
    if (payload.thinking) body.thinking = payload.thinking;
    if (payload.system_context) body.system_context = payload.system_context;
    const res = await fetch('/_alex/session/message', {
      method: 'POST',
      credentials: 'same-origin',
      headers: authPostHeaders(csrfToken),
      body: JSON.stringify(body),
    });
    const parsed = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok) {
      const err =
        typeof parsed?.error === 'string'
          ? parsed.error
          : typeof (parsed?.error as { message?: string } | undefined)?.message === 'string'
            ? (parsed?.error as { message: string }).message
            : `HTTP ${res.status}`;
      return { ok: false, status: res.status, error: err };
    }
    return {
      ok: true,
      status: res.status,
      data: parsed as { ok: boolean; session_id: string; turn_id: string; response_id: string },
    };
  } catch (err) {
    return { ok: false, status: 0, error: err instanceof Error ? err.message : 'network error' };
  }
}

export async function stopCanonicalTurn(
  csrfToken?: string,
): Promise<CanonicalApiResult<{ ok: boolean; stopped: boolean; turn_id?: string | null }>> {
  try {
    const res = await fetch('/_alex/session/stop', {
      method: 'POST',
      credentials: 'same-origin',
      headers: authPostHeaders(csrfToken),
      body: '{}',
    });
    const parsed = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok) {
      return { ok: false, status: res.status, error: typeof parsed?.error === 'string' ? parsed.error : `HTTP ${res.status}` };
    }
    return {
      ok: true,
      status: res.status,
      data: parsed as { ok: boolean; stopped: boolean; turn_id?: string | null },
    };
  } catch (err) {
    return { ok: false, status: 0, error: err instanceof Error ? err.message : 'network error' };
  }
}

export async function resetCanonicalSession(
  csrfToken?: string,
): Promise<CanonicalApiResult<{ ok: boolean; session: CanonicalSessionSnapshot }>> {
  try {
    const res = await fetch('/_alex/session/reset', {
      method: 'POST',
      credentials: 'same-origin',
      headers: authPostHeaders(csrfToken),
      body: '{}',
    });
    const parsed = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok) {
      return { ok: false, status: res.status, error: typeof parsed?.error === 'string' ? parsed.error : `HTTP ${res.status}` };
    }
    return {
      ok: true,
      status: res.status,
      data: parsed as { ok: boolean; session: CanonicalSessionSnapshot },
    };
  } catch (err) {
    return { ok: false, status: 0, error: err instanceof Error ? err.message : 'network error' };
  }
}

/**
 * Pure deterministic reducer applying a live `CanonicalSessionEvent` onto the
 * current `CanonicalSessionSnapshot`. Returns a fresh snapshot reference when
 * changed, or the same reference when deduplicated (`seq <= current.seq`).
 */
export function applyCanonicalEvent(
  current: CanonicalSessionSnapshot | null,
  ev: CanonicalSessionEvent,
): CanonicalSessionSnapshot {
  if (ev.event === 'session.reset') {
    const nextSid =
      typeof ev.payload.session_id === 'string' && ev.payload.session_id
        ? ev.payload.session_id
        : ev.session_id;
    return {
      schema: 'alex.canonical_session.v1',
      session_id: nextSid,
      rev: typeof ev.payload.rev === 'number' ? ev.payload.rev : 1,
      seq: ev.seq,
      busy: false,
      active_turn_id: null,
      active_response_id: null,
      turns: [],
      created_at_ms: ev.ts_ms,
      updated_at_ms: ev.ts_ms,
    };
  }

  const base: CanonicalSessionSnapshot = current ?? {
    schema: 'alex.canonical_session.v1',
    session_id: ev.session_id,
    rev: 1,
    seq: 0,
    busy: false,
    active_turn_id: null,
    active_response_id: null,
    turns: [],
    created_at_ms: ev.ts_ms,
    updated_at_ms: ev.ts_ms,
  };

  if (current && current.session_id === ev.session_id && ev.seq <= current.seq) {
    return current;
  }

  const turnId = typeof ev.payload.turn_id === 'string' ? ev.payload.turn_id : '';
  const responseId = typeof ev.payload.response_id === 'string' ? ev.payload.response_id : null;

  if (ev.event === 'turn.user') {
    const userTurn = ev.payload.user_turn as CanonicalTurn | undefined;
    const alexTurn = ev.payload.alex_turn as CanonicalTurn | undefined;
    const turns = [...base.turns];
    if (userTurn && !turns.some((t) => t.id === userTurn.id)) {
      turns.push(userTurn);
    }
    if (alexTurn && !turns.some((t) => t.id === alexTurn.id)) {
      turns.push(alexTurn);
    }
    return {
      ...base,
      session_id: ev.session_id,
      rev: typeof ev.payload.rev === 'number' ? ev.payload.rev : base.rev + 1,
      seq: ev.seq,
      busy: true,
      active_turn_id: turnId || base.active_turn_id,
      active_response_id: responseId ?? base.active_response_id,
      turns,
      updated_at_ms: ev.ts_ms,
    };
  }

  if (ev.event === 'turn.delta' || ev.event === 'turn.reasoning') {
    const delta = typeof ev.payload.delta === 'string' ? ev.payload.delta : '';
    const turns = base.turns.map((t) => {
      if (t.role !== 'alex' || t.turn_id !== turnId) return t;
      return ev.event === 'turn.delta'
        ? { ...t, text: `${t.text}${delta}`, status: 'streaming', updated_at_ms: ev.ts_ms }
        : { ...t, reasoning: `${t.reasoning ?? ''}${delta}`, status: 'streaming', updated_at_ms: ev.ts_ms };
    });
    return {
      ...base,
      seq: ev.seq,
      busy: true,
      active_turn_id: turnId || base.active_turn_id,
      turns,
      updated_at_ms: ev.ts_ms,
    };
  }

  if (ev.event === 'turn.tool_started' || ev.event === 'turn.tool_finished') {
    const tool = ev.payload.tool as CanonicalToolCall | undefined;
    if (!tool) return { ...base, seq: ev.seq, updated_at_ms: ev.ts_ms };
    const turns = base.turns.map((t) => {
      if (t.role !== 'alex' || t.turn_id !== turnId) return t;
      const existing = [...(t.tool_calls ?? [])];
      const idx = existing.findIndex((c) => c.call_id === tool.call_id);
      if (idx >= 0) existing[idx] = tool;
      else existing.push(tool);
      const children = [...(t.children ?? [])];
      if (tool.child) {
        const meta = tool.child;
        let cIdx = children.findIndex((c) => c.child_id === meta.child_id);
        const cur: CanonicalChildUpdate =
          cIdx >= 0
            ? { ...children[cIdx], calls: [...(children[cIdx].calls ?? [])] }
            : {
                child_id: meta.child_id,
                label: meta.label || meta.child_id,
                kind: meta.kind || 'subagent',
                slot: meta.slot ?? null,
                task_preview: meta.task_preview ?? null,
                task_prompt: meta.task_preview ?? null,
                transcript: '',
                reasoning: '',
                status: 'working',
                calls: [],
                updated_at_ms: ev.ts_ms,
              };
        const callIdx = (cur.calls ?? []).findIndex((c) => c.call_id === tool.call_id);
        if (callIdx >= 0) cur.calls![callIdx] = tool;
        else cur.calls!.push(tool);
        if (cur.calls!.some((c) => c.status === 'running')) cur.status = 'working';
        else if (cur.calls!.some((c) => c.status === 'error')) cur.status = 'error';
        else cur.status = 'done';
        cur.updated_at_ms = ev.ts_ms;
        if (cIdx >= 0) children[cIdx] = cur;
        else children.push(cur);
      }
      return { ...t, tool_calls: existing, children, updated_at_ms: ev.ts_ms };
    });
    return {
      ...base,
      seq: ev.seq,
      turns,
      updated_at_ms: ev.ts_ms,
    };
  }

  if (
    ev.event === 'turn.child_started' ||
    ev.event === 'turn.child_delta' ||
    ev.event === 'turn.child_tool_started' ||
    ev.event === 'turn.child_tool_finished' ||
    ev.event === 'turn.child_finished'
  ) {
    const childId = typeof ev.payload.child_id === 'string' ? ev.payload.child_id : '';
    if (!childId) return { ...base, seq: ev.seq, updated_at_ms: ev.ts_ms };
    const turns = base.turns.map((t) => {
      if (t.role !== 'alex' || t.turn_id !== turnId) return t;
      const children = [...(t.children ?? [])];
      const cIdx = children.findIndex((c) => c.child_id === childId);
      const cur: CanonicalChildUpdate =
        cIdx >= 0
          ? { ...children[cIdx], calls: [...(children[cIdx].calls ?? [])] }
          : {
              child_id: childId,
              label: (typeof ev.payload.label === 'string' && ev.payload.label) || childId,
              kind: (typeof ev.payload.kind === 'string' && ev.payload.kind) || 'subagent',
              slot: typeof ev.payload.slot_id === 'string' ? ev.payload.slot_id : null,
              transcript: '',
              reasoning: '',
              status: 'working',
              calls: [],
              updated_at_ms: ev.ts_ms,
            };

      if (ev.event === 'turn.child_started') {
        const snapChild = ev.payload.child as CanonicalChildUpdate | undefined;
        if (snapChild) {
          Object.assign(cur, snapChild, { calls: cur.calls?.length ? cur.calls : [...(snapChild.calls ?? [])] });
        } else {
          if (typeof ev.payload.label === 'string' && ev.payload.label) cur.label = ev.payload.label;
          if (typeof ev.payload.kind === 'string' && ev.payload.kind) cur.kind = ev.payload.kind;
          if (typeof ev.payload.slot_id === 'string' && ev.payload.slot_id) cur.slot = ev.payload.slot_id;
          if (typeof ev.payload.task === 'string' && ev.payload.task) {
            cur.task_prompt = ev.payload.task;
            cur.task_preview = ev.payload.task.length > 140 ? `${ev.payload.task.slice(0, 139)}…` : ev.payload.task;
          }
          cur.status = 'working';
        }
      } else if (ev.event === 'turn.child_delta') {
        const td = typeof ev.payload.text_delta === 'string' ? ev.payload.text_delta : '';
        const rd = typeof ev.payload.reasoning_delta === 'string' ? ev.payload.reasoning_delta : '';
        if (td) cur.transcript = `${cur.transcript ?? ''}${td}`;
        if (rd) cur.reasoning = `${cur.reasoning ?? ''}${rd}`;
        cur.status = 'working';
      } else if (ev.event === 'turn.child_tool_started' || ev.event === 'turn.child_tool_finished') {
        if (typeof ev.payload.slot_id === 'string' && ev.payload.slot_id) cur.slot = ev.payload.slot_id;
        const callObj = ev.payload.call as CanonicalToolCall | undefined;
        const callId = callObj?.call_id ?? (typeof ev.payload.call_id === 'string' ? ev.payload.call_id : '');
        if (callId) {
          const calls = cur.calls ?? [];
          const idx = calls.findIndex((c) => c.call_id === callId);
          const prevCall = idx >= 0 ? calls[idx] : null;
          const nextCall: CanonicalToolCall = callObj ?? {
            call_id: callId,
            name: typeof ev.payload.tool === 'string' ? ev.payload.tool : prevCall?.name ?? '',
            args_summary:
              typeof ev.payload.args_preview === 'string'
                ? ev.payload.args_preview
                : prevCall?.args_summary ?? '',
            status:
              ev.event === 'turn.child_tool_started'
                ? 'running'
                : ev.payload.ok === false
                  ? 'error'
                  : 'done',
            ok: ev.event === 'turn.child_tool_finished' ? Boolean(ev.payload.ok) : null,
            duration_ms:
              typeof ev.payload.duration_ms === 'number' ? ev.payload.duration_ms : prevCall?.duration_ms ?? null,
            output_preview:
              typeof ev.payload.output_preview === 'string'
                ? ev.payload.output_preview
                : prevCall?.output_preview ?? null,
            started_at_ms: prevCall?.started_at_ms ?? ev.ts_ms,
            finished_at_ms: ev.event === 'turn.child_tool_finished' ? ev.ts_ms : null,
          };
          if (idx >= 0) calls[idx] = nextCall;
          else calls.push(nextCall);
          cur.calls = calls;
        }
        if (ev.event === 'turn.child_tool_started') cur.status = 'working';
      } else if (ev.event === 'turn.child_finished') {
        const snapChild = ev.payload.child as CanonicalChildUpdate | undefined;
        if (snapChild) {
          Object.assign(cur, snapChild, {
            transcript: cur.transcript || snapChild.transcript || '',
            reasoning: cur.reasoning || snapChild.reasoning || '',
            calls: (snapChild.calls && snapChild.calls.length >= (cur.calls?.length ?? 0))
              ? snapChild.calls
              : cur.calls ?? [],
          });
        } else {
          if (typeof ev.payload.slot_id === 'string' && ev.payload.slot_id) cur.slot = ev.payload.slot_id;
          cur.status = ev.payload.ok === false ? 'error' : 'done';
          if (typeof ev.payload.status === 'string') cur.status_detail = ev.payload.status;
          if (typeof ev.payload.summary === 'string') cur.summary = ev.payload.summary;
          if (typeof ev.payload.duration_ms === 'number') cur.duration_ms = ev.payload.duration_ms;
        }
      }

      cur.updated_at_ms = ev.ts_ms;
      if (cIdx >= 0) children[cIdx] = cur;
      else children.push(cur);
      return { ...t, children, updated_at_ms: ev.ts_ms };
    });
    return {
      ...base,
      seq: ev.seq,
      turns,
      updated_at_ms: ev.ts_ms,
    };
  }

  if (ev.event === 'turn.child_update') {
    const child = ev.payload.child as CanonicalChildUpdate | undefined;
    if (!child) return { ...base, seq: ev.seq, updated_at_ms: ev.ts_ms };
    const turns = base.turns.map((t) => {
      if (t.role !== 'alex' || t.turn_id !== turnId) return t;
      const existing = [...(t.children ?? [])];
      const idx = existing.findIndex((c) => c.child_id === child.child_id);
      if (idx >= 0) existing[idx] = child;
      else existing.push(child);
      return { ...t, children: existing, updated_at_ms: ev.ts_ms };
    });
    return {
      ...base,
      seq: ev.seq,
      turns,
      updated_at_ms: ev.ts_ms,
    };
  }

  if (ev.event === 'turn.done' || ev.event === 'turn.stopped') {
    const finished = ev.payload.turn as CanonicalTurn | undefined;
    const targetStatus = ev.event === 'turn.stopped' ? 'stopped' : 'done';
    const turns = base.turns.map((t) => {
      if (t.role !== 'alex' || t.turn_id !== turnId) return t;
      return finished ? { ...t, ...finished } : { ...t, status: targetStatus, updated_at_ms: ev.ts_ms };
    });
    const nextBusy = typeof ev.payload.busy === 'boolean' ? ev.payload.busy : false;
    return {
      ...base,
      rev: typeof ev.payload.rev === 'number' ? ev.payload.rev : base.rev + 1,
      seq: ev.seq,
      busy: nextBusy,
      active_turn_id: nextBusy ? base.active_turn_id : null,
      active_response_id: nextBusy ? base.active_response_id : null,
      turns,
      updated_at_ms: ev.ts_ms,
    };
  }

  return { ...base, seq: ev.seq, updated_at_ms: ev.ts_ms };
}

// ---------------------------------------------------------------------------
// BroadcastChannel("alex.canonical-session.v1") tab-leader election + SSE hub
// ---------------------------------------------------------------------------

export interface BroadcastChannelLike {
  postMessage: (msg: unknown) => void;
  addEventListener: (type: 'message', listener: (ev: { data: unknown }) => void) => void;
  removeEventListener: (type: 'message', listener: (ev: { data: unknown }) => void) => void;
  close: () => void;
}

export interface EventSourceLike {
  addEventListener: (type: string, listener: (ev: { data?: string }) => void) => void;
  close: () => void;
}

type ChannelWireMsg =
  | { kind: 'hello'; tabId: string }
  | { kind: 'leader_claim'; tabId: string; ts: number }
  | { kind: 'leader_alive'; tabId: string; seq: number; ts: number }
  | { kind: 'leader_bye'; tabId: string }
  | { kind: 'snapshot'; from: string; snapshot: CanonicalSessionSnapshot }
  | { kind: 'event'; from: string; event: CanonicalSessionEvent };

export interface CanonicalStreamHandlers {
  onSnapshot: (snapshot: CanonicalSessionSnapshot) => void;
  onEvent: (event: CanonicalSessionEvent, nextSnapshot: CanonicalSessionSnapshot) => void;
  onRoleChange?: (role: 'leader' | 'follower') => void;
  onStatusChange?: (connected: boolean) => void;
}

export interface CanonicalStreamOptions {
  tabId?: string;
  channelName?: string;
  claimDelayMs?: number;
  heartbeatMs?: number;
  leaderTimeoutMs?: number;
  createBroadcastChannel?: (name: string) => BroadcastChannelLike | null;
  createEventSource?: (url: string) => EventSourceLike | null;
}

export interface CanonicalStreamHandle {
  role: () => 'leader' | 'follower';
  snapshot: () => CanonicalSessionSnapshot | null;
  dispose: () => void;
}

const CANONICAL_SSE_EVENTS: readonly CanonicalEventName[] = [
  'turn.user',
  'turn.delta',
  'turn.reasoning',
  'turn.tool_started',
  'turn.tool_finished',
  'turn.child_started',
  'turn.child_delta',
  'turn.child_tool_started',
  'turn.child_tool_finished',
  'turn.child_finished',
  'turn.child_update',
  'turn.done',
  'turn.stopped',
  'session.reset',
];

function defaultTabId(): string {
  const bytes = new Uint8Array(6);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `tab-${Date.now().toString(36).padStart(9, '0')}-${hex}`;
}

function defaultCreateBroadcastChannel(name: string): BroadcastChannelLike | null {
  if (typeof BroadcastChannel === 'undefined') return null;
  try {
    return new BroadcastChannel(name);
  } catch {
    return null;
  }
}

function defaultCreateEventSource(url: string): EventSourceLike | null {
  if (typeof EventSource === 'undefined') return null;
  return new EventSource(url, { withCredentials: true });
}

/**
 * Subscribe to the canonical owner session across all open browser tabs.
 * Only the elected leader tab opens `GET /_alex/session/stream`; all follower
 * tabs mirror snapshots and live token/tool/child deltas over BroadcastChannel.
 */
export function subscribeCanonicalSession(
  handlers: CanonicalStreamHandlers,
  opts: CanonicalStreamOptions = {},
): CanonicalStreamHandle {
  const tabId = opts.tabId ?? defaultTabId();
  const channelName = opts.channelName ?? CANONICAL_SESSION_CHANNEL;
  const claimDelayMs = opts.claimDelayMs ?? 80;
  const heartbeatMs = opts.heartbeatMs ?? 1500;
  const leaderTimeoutMs = opts.leaderTimeoutMs ?? 4500;
  const makeBc = opts.createBroadcastChannel ?? defaultCreateBroadcastChannel;
  const makeEs = opts.createEventSource ?? defaultCreateEventSource;

  let role: 'leader' | 'follower' = 'follower';
  let currentLeaderId: string | null = null;
  let lastLeaderSeenAt = 0;
  let latestSnapshot: CanonicalSessionSnapshot | null = null;
  let es: EventSourceLike | null = null;
  let disposed = false;

  let claimTimer: ReturnType<typeof setTimeout> | null = null;
  let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  let watchdogTimer: ReturnType<typeof setInterval> | null = null;

  const bc = makeBc(channelName);

  const post = (msg: ChannelWireMsg) => {
    if (disposed || !bc) return;
    try {
      bc.postMessage(msg);
    } catch {
      // ignore closed channel
    }
  };

  const clearClaimTimer = () => {
    if (claimTimer !== null) {
      clearTimeout(claimTimer);
      claimTimer = null;
    }
  };

  const stopHeartbeat = () => {
    if (heartbeatTimer !== null) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
  };

  const closeSse = () => {
    if (es) {
      try {
        es.close();
      } catch {
        // ignore
      }
      es = null;
    }
  };

  const deliverSnapshot = (snap: CanonicalSessionSnapshot) => {
    latestSnapshot = snap;
    handlers.onSnapshot(snap);
  };

  const deliverEvent = (ev: CanonicalSessionEvent) => {
    const prev = latestSnapshot;
    const next = applyCanonicalEvent(prev, ev);
    if (next === prev && prev !== null) return;
    latestSnapshot = next;
    handlers.onEvent(ev, next);
  };

  const setRole = (next: 'leader' | 'follower') => {
    if (role === next) return;
    role = next;
    handlers.onRoleChange?.(next);
  };

  const demoteToFollower = (leaderId: string) => {
    clearClaimTimer();
    stopHeartbeat();
    closeSse();
    currentLeaderId = leaderId;
    lastLeaderSeenAt = Date.now();
    setRole('follower');
    handlers.onStatusChange?.(true);
  };

  const openSseAsLeader = () => {
    if (disposed || es) return;
    const created = makeEs('/_alex/session/stream');
    if (!created) return;
    es = created;

    created.addEventListener('session.snapshot', (raw) => {
      if (disposed || es !== created || typeof raw.data !== 'string') return;
      try {
        const snap = JSON.parse(raw.data) as CanonicalSessionSnapshot;
        if (!snap || typeof snap.session_id !== 'string' || !Array.isArray(snap.turns)) return;
        handlers.onStatusChange?.(true);
        deliverSnapshot(snap);
        post({ kind: 'snapshot', from: tabId, snapshot: snap });
      } catch {
        // ignore malformed snapshot
      }
    });

    for (const eventName of CANONICAL_SSE_EVENTS) {
      created.addEventListener(eventName, (raw) => {
        if (disposed || es !== created || typeof raw.data !== 'string') return;
        try {
          const ev = JSON.parse(raw.data) as CanonicalSessionEvent;
          if (!ev || typeof ev.seq !== 'number') return;
          deliverEvent(ev);
          post({ kind: 'event', from: tabId, event: ev });
        } catch {
          // ignore malformed event
        }
      });
    }

    created.addEventListener('session.revoked', () => {
      if (disposed || es !== created) return;
      handlers.onStatusChange?.(false);
      closeSse();
    });

    created.addEventListener('error', () => {
      if (disposed || es !== created) return;
      handlers.onStatusChange?.(false);
    });
  };

  const promoteToLeader = () => {
    if (disposed) return;
    clearClaimTimer();
    currentLeaderId = tabId;
    lastLeaderSeenAt = Date.now();
    setRole('leader');
    post({ kind: 'leader_claim', tabId, ts: Date.now() });
    openSseAsLeader();
    stopHeartbeat();
    heartbeatTimer = setInterval(() => {
      if (disposed || role !== 'leader') return;
      post({
        kind: 'leader_alive',
        tabId,
        seq: latestSnapshot?.seq ?? 0,
        ts: Date.now(),
      });
    }, heartbeatMs);
  };

  const scheduleClaim = (delayMs: number) => {
    if (disposed || role === 'leader') return;
    clearClaimTimer();
    claimTimer = setTimeout(() => {
      claimTimer = null;
      if (disposed || role === 'leader') return;
      if (currentLeaderId && currentLeaderId !== tabId && Date.now() - lastLeaderSeenAt < leaderTimeoutMs) {
        return;
      }
      promoteToLeader();
    }, delayMs);
  };

  const onMessage = (raw: { data: unknown }) => {
    if (disposed) return;
    const msg = raw.data as ChannelWireMsg | null;
    if (!msg || typeof msg !== 'object' || !('kind' in msg)) return;

    if (msg.kind === 'hello') {
      if (msg.tabId === tabId) return;
      if (role === 'leader') {
        post({ kind: 'leader_alive', tabId, seq: latestSnapshot?.seq ?? 0, ts: Date.now() });
        if (latestSnapshot) {
          post({ kind: 'snapshot', from: tabId, snapshot: latestSnapshot });
        }
      }
      return;
    }

    if (msg.kind === 'leader_claim') {
      if (msg.tabId === tabId) return;
      if (role === 'leader') {
        // Deterministic tie-breaker: lexicographically smaller tabId stays leader.
        if (msg.tabId < tabId) {
          demoteToFollower(msg.tabId);
          post({ kind: 'hello', tabId });
        } else {
          post({ kind: 'leader_alive', tabId, seq: latestSnapshot?.seq ?? 0, ts: Date.now() });
          if (latestSnapshot) {
            post({ kind: 'snapshot', from: tabId, snapshot: latestSnapshot });
          }
        }
      } else {
        demoteToFollower(msg.tabId);
      }
      return;
    }

    if (msg.kind === 'leader_alive') {
      if (msg.tabId === tabId) return;
      if (role === 'leader' && msg.tabId < tabId) {
        demoteToFollower(msg.tabId);
        post({ kind: 'hello', tabId });
      } else if (role === 'follower') {
        const hadLeader = currentLeaderId === msg.tabId;
        currentLeaderId = msg.tabId;
        lastLeaderSeenAt = Date.now();
        clearClaimTimer();
        handlers.onStatusChange?.(true);
        if (!hadLeader || !latestSnapshot || (msg.seq > (latestSnapshot?.seq ?? 0))) {
          post({ kind: 'hello', tabId });
        }
      }
      return;
    }

    if (msg.kind === 'leader_bye') {
      if (msg.tabId === tabId) return;
      if (currentLeaderId === msg.tabId) {
        currentLeaderId = null;
        lastLeaderSeenAt = 0;
        handlers.onStatusChange?.(false);
        scheduleClaim(Math.min(claimDelayMs, 40));
      }
      return;
    }

    if (msg.kind === 'snapshot') {
      if (msg.from === tabId) return;
      if (role === 'leader' && msg.from < tabId) {
        demoteToFollower(msg.from);
      }
      if (role === 'follower') {
        currentLeaderId = msg.from;
        lastLeaderSeenAt = Date.now();
        clearClaimTimer();
        handlers.onStatusChange?.(true);
        deliverSnapshot(msg.snapshot);
      }
      return;
    }

    if (msg.kind === 'event') {
      if (msg.from === tabId) return;
      if (role === 'follower') {
        currentLeaderId = msg.from;
        lastLeaderSeenAt = Date.now();
        handlers.onStatusChange?.(true);
        deliverEvent(msg.event);
      }
    }
  };

  const onPageUnload = () => {
    if (role === 'leader') {
      post({ kind: 'leader_bye', tabId });
      closeSse();
    }
  };

  if (bc) {
    bc.addEventListener('message', onMessage);
    if (typeof window !== 'undefined') {
      window.addEventListener('beforeunload', onPageUnload);
      window.addEventListener('pagehide', onPageUnload);
    }
    post({ kind: 'hello', tabId });
    scheduleClaim(claimDelayMs);
    watchdogTimer = setInterval(() => {
      if (disposed || role === 'leader') return;
      if (!currentLeaderId || Date.now() - lastLeaderSeenAt >= leaderTimeoutMs) {
        currentLeaderId = null;
        promoteToLeader();
      }
    }, Math.max(250, Math.floor(leaderTimeoutMs / 2)));
  } else {
    // No BroadcastChannel support: act directly as leader.
    promoteToLeader();
  }

  return {
    role: () => role,
    snapshot: () => latestSnapshot,
    dispose() {
      if (disposed) return;
      const wasLeader = role === 'leader';
      disposed = true;
      clearClaimTimer();
      stopHeartbeat();
      if (watchdogTimer !== null) {
        clearInterval(watchdogTimer);
        watchdogTimer = null;
      }
      if (typeof window !== 'undefined') {
        window.removeEventListener('beforeunload', onPageUnload);
        window.removeEventListener('pagehide', onPageUnload);
      }
      closeSse();
      if (wasLeader) {
        try {
          bc?.postMessage({ kind: 'leader_bye', tabId } satisfies ChannelWireMsg);
        } catch {
          // ignore
        }
      }
      if (bc) {
        bc.removeEventListener('message', onMessage);
        try {
          bc.close();
        } catch {
          // ignore
        }
      }
    },
  };
}
