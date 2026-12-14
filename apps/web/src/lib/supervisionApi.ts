/**
 * RFC 0009 PR 9B — Typed client & replay-safe state machine for Human Supervision,
 * Fractal Atendimento Cockpit, Manifest Icon Registry, and Auth-Revoked SSE.
 */

export interface CallerCapabilities {
  supervise: boolean;
  practice: boolean;
  training_xray: boolean;
  diagnose: boolean;
  approve_issues: boolean;
}

export interface AuthMeResponse {
  role: 'owner' | 'operator' | 'trainer' | 'curator' | 'end_user' | string;
  display_name: string;
  principal_id: string;
  capabilities: CallerCapabilities;
}

export interface ChannelManifestEntry {
  id: string;
  label: string;
  icon: string;
  kind: string;
  icon_url?: string | null;
}

export interface WorkflowUiEntry {
  kind: string;
  icon: string;
  label: string;
  inspect: string;
  icon_url?: string | null;
}

export interface ChannelsAndWorkflowsResponse {
  channels: ChannelManifestEntry[];
  workflows: WorkflowUiEntry[];
}

export type ConversationBucket = 'mother' | 'needs_help' | 'active' | 'practice';

export interface TakeoverLease {
  holder_principal_id: string;
  holder_display_name: string;
  acquired_at_ms: number;
  expires_at_ms: number;
}

export interface InlineActivityPillData {
  job_id: string;
  kind: string;
  icon: string;
  status: 'queued' | 'running' | 'awaiting_approval' | 'succeeded' | 'failed' | 'cancelled' | string;
  elapsed_s: number;
  summary?: string | null;
  icon_url?: string | null;
}

export interface ConversationMessage {
  id: string;
  conversation_id: string;
  ts_ms: number;
  sender_role: 'customer' | 'assistant' | 'supervisor' | 'system' | string;
  sender_name: string;
  text: string;
  activity_pills?: InlineActivityPillData[];
  xray?: Record<string, unknown> | null;
}

export interface ConversationSummary {
  id: string;
  bucket: ConversationBucket;
  channel_id: string;
  customer_label: string;
  needs_help_reason?: string | null;
  waiting_since_ms?: number | null;
  updated_at_ms: number;
  ai_paused: boolean;
  lease?: TakeoverLease | null;
  unread_count: number;
  last_preview: string;
}

export interface ConversationsSnapshot {
  boot_utc_ms: number;
  seq: number;
  mother: ConversationSummary;
  needs_help: ConversationSummary[];
  active: ConversationSummary[];
  practice: ConversationSummary[];
  next_cursor?: string | null;
}

export interface SupervisionEvent {
  boot_utc_ms: number;
  seq: number;
  ts_ms: number;
  event: 'conversation.updated' | 'needs_help.changed' | 'lease.changed' | 'message.added' | string;
  payload: Record<string, unknown>;
}

export interface CurationExampleV1 {
  schema: string;
  example_id: string;
  conversation_id: string;
  message_id?: string | null;
  channel_id: string;
  verdict: 'good' | 'rewrite' | string;
  suggested_reply?: string | null;
  submitted_by_principal: string;
  submitted_by_name: string;
  created_at_ms: number;
  pii_scrubbed: boolean;
  promoted: boolean;
  helped_conversations_7d: number;
}

export interface CurationImpactResponse {
  submitted_count: number;
  promoted_count: number;
  helped_conversations_7d: number;
}

export interface SupervisionState {
  bootUtcMs: number | null;
  lastSeq: number;
  connected: boolean;
  authRevoked: boolean;
  mother: ConversationSummary | null;
  needsHelp: ConversationSummary[];
  active: ConversationSummary[];
  practice: ConversationSummary[];
  messagesByConv: Record<string, ConversationMessage[]>;
}

export function createSupervisionState(): SupervisionState {
  return {
    bootUtcMs: null,
    lastSeq: 0,
    connected: false,
    authRevoked: false,
    mother: null,
    needsHelp: [],
    active: [],
    practice: [],
    messagesByConv: {},
  };
}

export function applySupervisionSnapshot(
  prev: SupervisionState,
  snap: ConversationsSnapshot,
): SupervisionState {
  const rebooted = prev.bootUtcMs !== null && prev.bootUtcMs !== snap.boot_utc_ms;
  return {
    ...prev,
    bootUtcMs: snap.boot_utc_ms,
    lastSeq: rebooted ? snap.seq : Math.max(prev.lastSeq, snap.seq),
    connected: true,
    authRevoked: false,
    mother: snap.mother,
    needsHelp: [...snap.needs_help],
    active: [...snap.active],
    practice: [...snap.practice],
    messagesByConv: rebooted ? {} : prev.messagesByConv,
  };
}

function upsertSummaryInBuckets(
  prev: SupervisionState,
  conv: ConversationSummary,
): Pick<SupervisionState, 'mother' | 'needsHelp' | 'active' | 'practice'> {
  if (conv.bucket === 'mother' || conv.id === 'mother') {
    return {
      mother: conv,
      needsHelp: prev.needsHelp,
      active: prev.active,
      practice: prev.practice,
    };
  }
  const needsHelp = prev.needsHelp.filter((c) => c.id !== conv.id);
  const active = prev.active.filter((c) => c.id !== conv.id);
  const practice = prev.practice.filter((c) => c.id !== conv.id);
  if (conv.bucket === 'needs_help') {
    needsHelp.push(conv);
    needsHelp.sort((a, b) => (a.waiting_since_ms ?? a.updated_at_ms) - (b.waiting_since_ms ?? b.updated_at_ms));
  } else if (conv.bucket === 'practice') {
    practice.unshift(conv);
    practice.sort((a, b) => b.updated_at_ms - a.updated_at_ms);
  } else {
    active.unshift(conv);
    active.sort((a, b) => b.updated_at_ms - a.updated_at_ms);
  }
  return { mother: prev.mother, needsHelp, active, practice };
}

export function applySupervisionEvent(
  prev: SupervisionState,
  ev: SupervisionEvent,
  allowXray: boolean,
): SupervisionState {
  if (prev.bootUtcMs !== null && ev.boot_utc_ms !== prev.bootUtcMs) {
    // Restart detected; wait for snapshot resync rather than mixing epochs.
    return prev;
  }
  if (ev.seq <= prev.lastSeq) {
    return prev;
  }
  let next: SupervisionState = {
    ...prev,
    bootUtcMs: ev.boot_utc_ms,
    lastSeq: ev.seq,
    connected: true,
  };
  if (ev.event === 'conversation.updated' && ev.payload?.conversation) {
    const conv = ev.payload.conversation as ConversationSummary;
    next = { ...next, ...upsertSummaryInBuckets(next, conv) };
  } else if (ev.event === 'message.added' && ev.payload?.message && typeof ev.payload.conversation_id === 'string') {
    const cid = ev.payload.conversation_id;
    const rawMsg = ev.payload.message as ConversationMessage;
    const msg: ConversationMessage = allowXray ? rawMsg : { ...rawMsg, xray: null };
    const existing = next.messagesByConv[cid] ?? [];
    if (!existing.some((m) => m.id === msg.id)) {
      next = {
        ...next,
        messagesByConv: {
          ...next.messagesByConv,
          [cid]: [...existing, msg],
        },
      };
    }
  }
  return next;
}

export function clearSupervisionOnAuthRevoked(): SupervisionState {
  return {
    ...createSupervisionState(),
    authRevoked: true,
  };
}

export interface ApiResult<T> {
  ok: boolean;
  status: number;
  data?: T;
  error?: string;
  holderDisplayName?: string;
}

async function fetchJson<T>(
  url: string,
  init: RequestInit = {},
): Promise<ApiResult<T>> {
  try {
    const res = await fetch(url, { credentials: 'same-origin', ...init });
    const text = await res.text();
    let parsed: Record<string, unknown> | undefined;
    try {
      parsed = text ? (JSON.parse(text) as Record<string, unknown>) : undefined;
    } catch {
      parsed = undefined;
    }
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        error: typeof parsed?.error === 'string' ? parsed.error : `HTTP ${res.status}`,
        holderDisplayName:
          typeof parsed?.holder_display_name === 'string' ? parsed.holder_display_name : undefined,
      };
    }
    return { ok: true, status: res.status, data: parsed as T };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err instanceof Error ? err.message : 'Network error',
    };
  }
}

export function fetchAuthMe(): Promise<ApiResult<AuthMeResponse>> {
  return fetchJson<AuthMeResponse>('/_alex/auth/me');
}

export function fetchChannelsAndWorkflows(): Promise<ApiResult<ChannelsAndWorkflowsResponse>> {
  return fetchJson<ChannelsAndWorkflowsResponse>('/_alex/channels');
}

export function fetchConversations(channel?: string): Promise<ApiResult<ConversationsSnapshot>> {
  const qs = channel ? `?channel=${encodeURIComponent(channel)}` : '';
  return fetchJson<ConversationsSnapshot>(`/_alex/conversations${qs}`);
}

export function fetchConversationMessages(
  convId: string,
): Promise<ApiResult<{ conversation: ConversationSummary; messages: ConversationMessage[] }>> {
  return fetchJson(`/_alex/conversations/${encodeURIComponent(convId)}/messages`);
}

function postHeaders(csrfToken?: string): Record<string, string> {
  const h: Record<string, string> = { 'Content-Type': 'application/json' };
  if (csrfToken) h['X-Alex-Csrf'] = csrfToken;
  return h;
}

export function requestTakeover(
  convId: string,
  csrfToken?: string,
): Promise<ApiResult<{ conversation: ConversationSummary }>> {
  return fetchJson(`/_alex/conversations/${encodeURIComponent(convId)}/takeover`, {
    method: 'POST',
    headers: postHeaders(csrfToken),
    body: '{}',
  });
}

export function requestHandback(
  convId: string,
  csrfToken?: string,
): Promise<ApiResult<{ conversation: ConversationSummary }>> {
  return fetchJson(`/_alex/conversations/${encodeURIComponent(convId)}/handback`, {
    method: 'POST',
    headers: postHeaders(csrfToken),
    body: '{}',
  });
}

export function postSupervisionMessage(
  convId: string,
  text: string,
  csrfToken?: string,
): Promise<ApiResult<{ message: ConversationMessage }>> {
  return fetchJson(`/_alex/conversations/${encodeURIComponent(convId)}/messages`, {
    method: 'POST',
    headers: postHeaders(csrfToken),
    body: JSON.stringify({ text }),
  });
}

export function submitCurationFeedback(
  convId: string,
  payload: { message_id?: string; verdict: 'good' | 'rewrite'; suggested_reply?: string },
  csrfToken?: string,
): Promise<ApiResult<{ example: CurationExampleV1 }>> {
  return fetchJson(`/_alex/conversations/${encodeURIComponent(convId)}/feedback`, {
    method: 'POST',
    headers: postHeaders(csrfToken),
    body: JSON.stringify(payload),
  });
}

export function startPracticeConversation(
  channelId: string,
  scenarioId?: string,
  csrfToken?: string,
): Promise<ApiResult<{ conversation_id: string; conversation: ConversationSummary }>> {
  return fetchJson('/_alex/practice/start', {
    method: 'POST',
    headers: postHeaders(csrfToken),
    body: JSON.stringify({ channel_id: channelId, scenario_id: scenarioId || undefined }),
  });
}

export function fetchCurationImpact(): Promise<ApiResult<CurationImpactResponse>> {
  return fetchJson<CurationImpactResponse>('/_alex/curation/impact');
}

export function subscribeSupervisionEvents(handlers: {
  onSnapshot: (snap: ConversationsSnapshot) => void;
  onEvent: (ev: SupervisionEvent) => void;
  onDisconnect: () => void;
  onAuthRevoked: () => void;
}): () => void {
  if (typeof EventSource === 'undefined') {
    return () => {};
  }
  const es = new EventSource('/_alex/conversations/events', { withCredentials: true });
  let closed = false;

  es.addEventListener('snapshot', (e) => {
    try {
      const snap = JSON.parse((e as MessageEvent).data) as ConversationsSnapshot;
      handlers.onSnapshot(snap);
    } catch {
      // Ignore malformed SSE frames.
    }
  });

  for (const name of ['conversation.updated', 'needs_help.changed', 'lease.changed', 'message.added']) {
    es.addEventListener(name, (e) => {
      try {
        const ev = JSON.parse((e as MessageEvent).data) as SupervisionEvent;
        handlers.onEvent(ev);
      } catch {
        // Ignore malformed SSE frames.
      }
    });
  }

  es.onerror = () => {
    if (closed) return;
    handlers.onDisconnect();
    // Probe auth status; if cookie was revoked/expired (401/403), close stream & wipe client state!
    void fetchAuthMe().then((res) => {
      if (closed) return;
      if (res.status === 401 || res.status === 403 || (res.ok && res.data && !res.data.capabilities.supervise)) {
        closed = true;
        es.close();
        handlers.onAuthRevoked();
      }
    });
  };

  return () => {
    closed = true;
    es.close();
  };
}
