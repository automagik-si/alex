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
  /** Monotonic counter incremented on EVERY applied snapshot (including same-boot reconnects). */
  snapshotGen: number;
  connected: boolean;
  authRevoked: boolean;
  mother: ConversationSummary | null;
  needsHelp: ConversationSummary[];
  active: ConversationSummary[];
  practice: ConversationSummary[];
  nextCursor: string | null;
  messagesByConv: Record<string, ConversationMessage[]>;
}

export function createSupervisionState(): SupervisionState {
  return {
    bootUtcMs: null,
    lastSeq: 0,
    snapshotGen: 0,
    connected: false,
    authRevoked: false,
    mother: null,
    needsHelp: [],
    active: [],
    practice: [],
    nextCursor: null,
    messagesByConv: {},
  };
}

export function applySupervisionSnapshot(
  prev: SupervisionState,
  snap: ConversationsSnapshot,
): SupervisionState {
  const rebooted = prev.bootUtcMs !== null && prev.bootUtcMs !== snap.boot_utc_ms;
  // On same-boot reconnect snapshots, preserve already-loaded page 2+ active conversations that
  // are not in the snapshot's first page so an open `SupervisionThreadView` on a deeper page
  // NEVER unmounts and drops its draft before history refetch completes!
  let nextActive = [...snap.active];
  if (!rebooted && prev.active.length > 0) {
    const snapIds = new Set<string>([
      ...snap.needs_help.map((c) => c.id),
      ...snap.active.map((c) => c.id),
      ...snap.practice.map((c) => c.id),
    ]);
    for (const extra of prev.active) {
      if (!snapIds.has(extra.id)) {
        snapIds.add(extra.id);
        nextActive.push(extra);
      }
    }
    nextActive.sort((a, b) => b.updated_at_ms - a.updated_at_ms || a.id.localeCompare(b.id));
  }
  return {
    ...prev,
    bootUtcMs: snap.boot_utc_ms,
    lastSeq: rebooted ? snap.seq : Math.max(prev.lastSeq, snap.seq),
    snapshotGen: prev.snapshotGen + 1,
    connected: true,
    authRevoked: false,
    mother: snap.mother,
    needsHelp: [...snap.needs_help],
    active: nextActive,
    practice: [...snap.practice],
    nextCursor: snap.next_cursor ?? null,
    messagesByConv: rebooted ? {} : prev.messagesByConv,
  };
}

export function mergeActiveConversationsPage(
  prev: SupervisionState,
  page: ConversationsSnapshot,
): SupervisionState {
  const byId = new Map<string, ConversationSummary>();
  for (const conv of prev.active) {
    byId.set(conv.id, conv);
  }
  const sameBoot = prev.bootUtcMs === null || prev.bootUtcMs === page.boot_utc_ms;
  const pageAtLeastAsFresh = sameBoot && page.seq >= prev.lastSeq;
  for (const conv of page.active) {
    const existing = byId.get(conv.id);
    if (!existing) {
      byId.set(conv.id, conv);
    } else if (pageAtLeastAsFresh && conv.updated_at_ms >= existing.updated_at_ms) {
      // Only refresh a retained entry when the paginated response is at least as fresh as the
      // live SSE cursor (`page.seq >= prev.lastSeq`) AND has equal/newer `updated_at_ms`; a
      // delayed page (`page.seq < prev.lastSeq`) MUST NEVER overwrite newer SSE lease/pause state.
      byId.set(conv.id, conv);
    }
  }
  const merged = Array.from(byId.values());
  merged.sort((a, b) => b.updated_at_ms - a.updated_at_ms || a.id.localeCompare(b.id));
  return {
    ...prev,
    // NEVER advance global `lastSeq` from a paginated HTTP response: an in-flight SSE event
    // (e.g. `message.added` at seq=11 for another conversation) must not be dropped if a page
    // fetch at seq=12 arrives first!
    active: merged,
    nextCursor: page.next_cursor ?? null,
  };
}

function updateLeaseAcrossBuckets(
  prev: SupervisionState,
  convId: string,
  lease: TakeoverLease | null,
  aiPaused: boolean,
): Pick<SupervisionState, 'mother' | 'needsHelp' | 'active' | 'practice'> {
  const patch = (c: ConversationSummary): ConversationSummary =>
    c.id === convId ? { ...c, lease, ai_paused: aiPaused } : c;
  return {
    mother: prev.mother ? patch(prev.mother) : null,
    needsHelp: prev.needsHelp.map(patch),
    active: prev.active.map(patch),
    practice: prev.practice.map(patch),
  };
}

export function applyDirectConversationUpdate(
  prev: SupervisionState,
  conv: ConversationSummary,
): SupervisionState {
  return {
    ...prev,
    ...upsertSummaryInBuckets(prev, conv),
  };
}

export function applyDirectMessageAdded(
  prev: SupervisionState,
  convId: string,
  rawMsg: ConversationMessage,
  allowXray: boolean,
): SupervisionState {
  const msg: ConversationMessage = allowXray ? rawMsg : { ...rawMsg, xray: null };
  const existing = prev.messagesByConv[convId] ?? [];
  if (existing.some((m) => m.id === msg.id)) {
    return prev;
  }
  return {
    ...prev,
    messagesByConv: {
      ...prev.messagesByConv,
      [convId]: [...existing, msg].sort((a, b) => a.ts_ms - b.ts_ms),
    },
  };
}

/**
 * Reconcile a fetched conversation history response against any newer SSE `message.added`
 * messages already received for the same conversation (prevents delayed GET from dropping newer SSE).
 */
export function reconcileConversationHistory(
  prev: SupervisionState,
  conversation: ConversationSummary,
  fetchedMessages: ConversationMessage[],
  allowXray: boolean,
): SupervisionState {
  const existing = prev.messagesByConv[conversation.id] ?? [];
  const byId = new Map<string, ConversationMessage>();
  for (const m of fetchedMessages) {
    byId.set(m.id, allowXray ? m : { ...m, xray: null });
  }
  for (const m of existing) {
    if (!byId.has(m.id)) {
      byId.set(m.id, allowXray ? m : { ...m, xray: null });
    }
  }
  const merged = Array.from(byId.values()).sort((a, b) => a.ts_ms - b.ts_ms);
  const existingSummary =
    (prev.mother?.id === conversation.id ? prev.mother : null) ??
    prev.needsHelp.find((c) => c.id === conversation.id) ??
    prev.active.find((c) => c.id === conversation.id) ??
    prev.practice.find((c) => c.id === conversation.id) ??
    null;
  // Preserve newer in-memory summary/lease state delivered by SSE so a delayed GET response
  // can NEVER roll back a fresher takeover lease, handback, or updated preview!
  const winningSummary =
    existingSummary && existingSummary.updated_at_ms >= conversation.updated_at_ms
      ? existingSummary
      : conversation;
  return {
    ...prev,
    ...upsertSummaryInBuckets(prev, winningSummary),
    messagesByConv: {
      ...prev.messagesByConv,
      [conversation.id]: merged,
    },
  };
}

/**
 * Strip all cached X-Ray telemetry from in-memory conversation messages (e.g. Trainer -> Curator downgrade).
 */
export function stripXrayFromSupervisionState(prev: SupervisionState): SupervisionState {
  const nextMessages: Record<string, ConversationMessage[]> = {};
  for (const [cid, list] of Object.entries(prev.messagesByConv)) {
    nextMessages[cid] = list.map((m) => (m.xray ? { ...m, xray: null } : m));
  }
  return {
    ...prev,
    messagesByConv: nextMessages,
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
  } else if (ev.event === 'lease.changed' && typeof ev.payload?.conversation_id === 'string') {
    const cid = ev.payload.conversation_id;
    const lease = (ev.payload.lease as TakeoverLease | null | undefined) ?? null;
    const aiPaused = Boolean(ev.payload.ai_paused);
    next = { ...next, ...updateLeaseAcrossBuckets(next, cid, lease, aiPaused) };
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
          [cid]: [...existing, msg].sort((a, b) => a.ts_ms - b.ts_ms),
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

export function fetchConversations(
  channel?: string,
  cursor?: string,
  limit?: number,
): Promise<ApiResult<ConversationsSnapshot>> {
  const qs = new URLSearchParams();
  if (channel) qs.set('channel', channel);
  if (cursor) qs.set('cursor', cursor);
  if (typeof limit === 'number' && limit > 0) qs.set('limit', String(limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return fetchJson<ConversationsSnapshot>(`/_alex/conversations${suffix}`);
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
  onRevalidated?: (me: AuthMeResponse) => void;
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
    // If role/capabilities changed (e.g. Trainer -> Curator downgrade), notify immediately!
    void fetchAuthMe().then((res) => {
      if (closed) return;
      if (res.status === 401 || res.status === 403 || (res.ok && res.data && !res.data.capabilities.supervise)) {
        closed = true;
        es.close();
        handlers.onAuthRevoked();
      } else if (res.ok && res.data) {
        handlers.onRevalidated?.(res.data);
      }
    });
  };

  return () => {
    closed = true;
    es.close();
  };
}
