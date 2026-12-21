/**
 * Single multiplexed `/_alex/events` SSE client with topic subscriptions and
 * `BroadcastChannel` tab-leader sharing (1 SSE socket total across all tabs!).
 *
 * Topics follow dot-separated namespaces (`repo.changed`, `task.*`, `session.*`,
 * `settings.*`, or `*`). Only the elected leader tab opens an `EventSource`;
 * follower tabs receive forwarded frames over `BroadcastChannel` and seamlessly
 * take over if the leader closes or stops heartbeating.
 */

export interface AlexStreamEvent<T = unknown> {
  topic: string;
  payload: T;
  id?: string;
  seq?: number;
  ts: number;
}

export type StreamListener<T = unknown> = (event: AlexStreamEvent<T>) => void;

export interface EventSourceLike {
  readyState: number;
  onopen: ((ev: Event) => unknown) | null;
  onerror: ((ev: Event) => unknown) | null;
  onmessage: ((ev: MessageEvent) => unknown) | null;
  addEventListener: (type: string, listener: EventListener) => void;
  removeEventListener: (type: string, listener: EventListener) => void;
  close: () => void;
}

export interface BroadcastChannelLike {
  onmessage: ((ev: MessageEvent) => unknown) | null;
  postMessage: (message: unknown) => void;
  close: () => void;
}

export interface EventStreamOptions {
  url?: string;
  channelName?: string;
  heartbeatMs?: number;
  leaderTtlMs?: number;
  electionDelayMs?: number;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
  tabId?: string;
  eventSourceFactory?: (url: string) => EventSourceLike;
  broadcastChannelFactory?: (name: string) => BroadcastChannelLike | null;
}

export interface EventStreamState {
  role: 'idle' | 'leader' | 'follower';
  connected: boolean;
  subscriberCount: number;
  lastEventId: string | null;
  leaderId: string | null;
}

export interface AlexEventStream {
  subscribe<T = unknown>(topicPattern: string, listener: StreamListener<T>): () => void;
  getState(): EventStreamState;
  dispose(): void;
}

type ChannelWireMessage =
  | { kind: 'leader.claim'; tabId: string; ts: number }
  | { kind: 'leader.ping'; tabId: string; ts: number; connected: boolean }
  | { kind: 'leader.resign'; tabId: string }
  | { kind: 'leader.query'; tabId: string }
  | { kind: 'event'; tabId: string; event: AlexStreamEvent };

const DEFAULT_KNOWN_EVENT_TYPES = [
  'repo.changed',
  'task.created',
  'task.updated',
  'task.completed',
  'session.updated',
  'settings.updated',
];

/**
 * Match a subscription pattern against an event topic.
 * Supports exact match, `*`, and dotted prefix wildcards (`task.*`).
 */
export function matchTopic(pattern: string, topic: string): boolean {
  if (pattern === '*' || pattern === topic) return true;
  if (pattern.endsWith('.*')) {
    const prefix = pattern.slice(0, -1); // keeps trailing '.'
    return topic.startsWith(prefix);
  }
  return false;
}

function defaultTabId(): string {
  return `tab_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}

function defaultEventSourceFactory(url: string): EventSourceLike {
  return new EventSource(url, { withCredentials: true }) as unknown as EventSourceLike;
}

function defaultBroadcastChannelFactory(name: string): BroadcastChannelLike | null {
  if (typeof BroadcastChannel === 'undefined') return null;
  try {
    return new BroadcastChannel(name);
  } catch {
    return null;
  }
}

export function createAlexEventStream(options: EventStreamOptions = {}): AlexEventStream {
  const url = options.url ?? '/_alex/events';
  const channelName = options.channelName ?? 'alex.events.v1';
  const heartbeatMs = options.heartbeatMs ?? 2000;
  const leaderTtlMs = options.leaderTtlMs ?? 5000;
  const electionDelayMs = options.electionDelayMs ?? 120;
  const reconnectBaseMs = options.reconnectBaseMs ?? 500;
  const reconnectMaxMs = options.reconnectMaxMs ?? 15_000;
  const tabId = options.tabId ?? defaultTabId();
  const makeEventSource = options.eventSourceFactory ?? defaultEventSourceFactory;
  const makeChannel = options.broadcastChannelFactory ?? defaultBroadcastChannelFactory;

  const subscriptions = new Map<string, Set<StreamListener>>();
  let channel: BroadcastChannelLike | null = null;
  let source: EventSourceLike | null = null;
  let role: 'idle' | 'leader' | 'follower' = 'idle';
  let connected = false;
  let leaderId: string | null = null;
  let lastLeaderHeartbeat = 0;
  let lastEventId: string | null = null;
  let reconnectAttempt = 0;
  let disposed = false;

  let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  let watchdogTimer: ReturnType<typeof setInterval> | null = null;
  let electionTimer: ReturnType<typeof setTimeout> | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  const totalSubscribers = (): number => {
    let n = 0;
    for (const set of subscriptions.values()) n += set.size;
    return n;
  };

  const clearTimers = () => {
    if (heartbeatTimer !== null) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (watchdogTimer !== null) {
      clearInterval(watchdogTimer);
      watchdogTimer = null;
    }
    if (electionTimer !== null) {
      clearTimeout(electionTimer);
      electionTimer = null;
    }
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  };

  const closeSource = () => {
    if (source) {
      try {
        source.close();
      } catch {
        // Ignore close errors.
      }
      source = null;
    }
    connected = false;
  };

  const dispatchLocal = (ev: AlexStreamEvent) => {
    if (ev.id) lastEventId = ev.id;
    for (const [pattern, listeners] of subscriptions.entries()) {
      if (!matchTopic(pattern, ev.topic)) continue;
      for (const fn of Array.from(listeners)) {
        try {
          fn(ev);
        } catch {
          // Never let one subscriber break fan-out to other subscribers.
        }
      }
    }
  };

  const parseSseMessage = (eventType: string, msg: MessageEvent): AlexStreamEvent | null => {
    const raw = typeof msg.data === 'string' ? msg.data : '';
    let parsed: unknown = raw;
    if (raw) {
      try {
        parsed = JSON.parse(raw);
      } catch {
        parsed = raw;
      }
    }
    let topic = eventType === 'message' ? 'message' : eventType;
    let payload: unknown = parsed;
    let seq: number | undefined;

    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      if (typeof obj.topic === 'string' && obj.topic.length > 0) {
        topic = obj.topic;
        payload = 'payload' in obj ? obj.payload : obj;
      } else if (typeof obj.type === 'string' && eventType === 'message') {
        topic = obj.type;
        payload = 'payload' in obj ? obj.payload : obj;
      }
      if (typeof obj.seq === 'number') {
        seq = obj.seq;
      }
    }

    const id = typeof msg.lastEventId === 'string' && msg.lastEventId ? msg.lastEventId : undefined;
    return { topic, payload, id, seq, ts: Date.now() };
  };

  const openLeaderSocket = () => {
    if (disposed || role !== 'leader' || totalSubscribers() === 0) return;
    closeSource();

    const targetUrl =
      lastEventId !== null
        ? `${url}${url.includes('?') ? '&' : '?'}last_event_id=${encodeURIComponent(lastEventId)}`
        : url;

    let es: EventSourceLike;
    try {
      es = makeEventSource(targetUrl);
    } catch {
      scheduleReconnect();
      return;
    }
    source = es;

    const handleFrame = (eventType: string, msg: MessageEvent) => {
      const ev = parseSseMessage(eventType, msg);
      if (!ev) return;
      dispatchLocal(ev);
      channel?.postMessage({ kind: 'event', tabId, event: ev } satisfies ChannelWireMessage);
    };

    es.onopen = () => {
      connected = true;
      reconnectAttempt = 0;
      channel?.postMessage({
        kind: 'leader.ping',
        tabId,
        ts: Date.now(),
        connected: true,
      } satisfies ChannelWireMessage);
    };

    es.onmessage = (msg: MessageEvent) => {
      handleFrame('message', msg);
    };

    for (const namedType of DEFAULT_KNOWN_EVENT_TYPES) {
      es.addEventListener(namedType, ((msg: Event) => {
        handleFrame(namedType, msg as MessageEvent);
      }) as EventListener);
    }

    es.onerror = () => {
      connected = false;
      closeSource();
      scheduleReconnect();
    };
  };

  const scheduleReconnect = () => {
    if (disposed || role !== 'leader' || totalSubscribers() === 0) return;
    if (reconnectTimer !== null) return;
    const delay = Math.min(reconnectMaxMs, reconnectBaseMs * Math.pow(2, reconnectAttempt));
    reconnectAttempt += 1;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      openLeaderSocket();
    }, delay);
  };

  const becomeLeader = () => {
    if (disposed || totalSubscribers() === 0) return;
    if (role === 'leader') return;
    clearTimers();
    role = 'leader';
    leaderId = tabId;
    lastLeaderHeartbeat = Date.now();
    channel?.postMessage({
      kind: 'leader.claim',
      tabId,
      ts: lastLeaderHeartbeat,
    } satisfies ChannelWireMessage);

    heartbeatTimer = setInterval(() => {
      if (role !== 'leader') return;
      channel?.postMessage({
        kind: 'leader.ping',
        tabId,
        ts: Date.now(),
        connected,
      } satisfies ChannelWireMessage);
    }, heartbeatMs);

    openLeaderSocket();
  };

  const becomeFollower = (remoteLeaderId: string, remoteConnected: boolean) => {
    if (disposed) return;
    if (role === 'leader') {
      closeSource();
    }
    clearTimers();
    role = 'follower';
    leaderId = remoteLeaderId;
    connected = remoteConnected;
    lastLeaderHeartbeat = Date.now();

    watchdogTimer = setInterval(() => {
      if (disposed || role !== 'follower' || totalSubscribers() === 0) return;
      if (Date.now() - lastLeaderHeartbeat > leaderTtlMs) {
        startElection();
      }
    }, Math.max(250, Math.floor(leaderTtlMs / 2)));
  };

  const startElection = () => {
    if (disposed || totalSubscribers() === 0) return;
    if (!channel) {
      becomeLeader();
      return;
    }
    if (electionTimer !== null) return;
    channel.postMessage({ kind: 'leader.query', tabId } satisfies ChannelWireMessage);
    electionTimer = setTimeout(() => {
      electionTimer = null;
      if (disposed || totalSubscribers() === 0) return;
      const leaderFresh =
        leaderId !== null && leaderId !== tabId && Date.now() - lastLeaderHeartbeat <= leaderTtlMs;
      if (!leaderFresh) {
        becomeLeader();
      }
    }, electionDelayMs);
  };

  const ensureChannel = () => {
    if (channel !== null || disposed) return;
    const ch = makeChannel(channelName);
    if (!ch) return;
    channel = ch;
    ch.onmessage = (ev: MessageEvent) => {
      const msg = ev.data as ChannelWireMessage | null | undefined;
      if (!msg || typeof msg !== 'object' || msg.tabId === tabId) return;

      if (msg.kind === 'leader.query') {
        if (role === 'leader') {
          ch.postMessage({
            kind: 'leader.ping',
            tabId,
            ts: Date.now(),
            connected,
          } satisfies ChannelWireMessage);
        }
        return;
      }

      if (msg.kind === 'leader.claim') {
        // Deterministic tie-break if two tabs claim simultaneously: lexicographically smaller tabId wins.
        if (role === 'leader' && tabId < msg.tabId) {
          ch.postMessage({
            kind: 'leader.ping',
            tabId,
            ts: Date.now(),
            connected,
          } satisfies ChannelWireMessage);
          return;
        }
        becomeFollower(msg.tabId, false);
        return;
      }

      if (msg.kind === 'leader.ping') {
        if (role === 'leader' && tabId < msg.tabId) {
          return;
        }
        if (role !== 'follower' || leaderId !== msg.tabId) {
          becomeFollower(msg.tabId, msg.connected);
        } else {
          lastLeaderHeartbeat = Date.now();
          connected = msg.connected;
        }
        return;
      }

      if (msg.kind === 'leader.resign') {
        if (leaderId === msg.tabId) {
          leaderId = null;
          lastLeaderHeartbeat = 0;
          if (totalSubscribers() > 0) {
            startElection();
          }
        }
        return;
      }

      if (msg.kind === 'event') {
        if (role !== 'leader') {
          lastLeaderHeartbeat = Date.now();
          dispatchLocal(msg.event);
        }
      }
    };
  };

  const goIdle = () => {
    const wasLeader = role === 'leader';
    role = 'idle';
    leaderId = null;
    connected = false;
    closeSource();
    clearTimers();
    if (wasLeader) {
      channel?.postMessage({ kind: 'leader.resign', tabId } satisfies ChannelWireMessage);
    }
  };

  const handleBeforeUnload = () => {
    if (role === 'leader') {
      channel?.postMessage({ kind: 'leader.resign', tabId } satisfies ChannelWireMessage);
    }
  };

  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('beforeunload', handleBeforeUnload);
  }

  return {
    subscribe<T = unknown>(topicPattern: string, listener: StreamListener<T>): () => void {
      if (disposed) return () => {};
      let set = subscriptions.get(topicPattern);
      if (!set) {
        set = new Set();
        subscriptions.set(topicPattern, set);
      }
      const wrapped = listener as StreamListener;
      set.add(wrapped);

      if (role === 'idle') {
        ensureChannel();
        startElection();
      }

      let active = true;
      return () => {
        if (!active) return;
        active = false;
        const current = subscriptions.get(topicPattern);
        if (current) {
          current.delete(wrapped);
          if (current.size === 0) {
            subscriptions.delete(topicPattern);
          }
        }
        if (totalSubscribers() === 0) {
          goIdle();
        }
      };
    },

    getState(): EventStreamState {
      return {
        role,
        connected,
        subscriberCount: totalSubscribers(),
        lastEventId,
        leaderId,
      };
    },

    dispose(): void {
      if (disposed) return;
      disposed = true;
      goIdle();
      subscriptions.clear();
      if (channel) {
        try {
          channel.close();
        } catch {
          // Ignore channel close errors.
        }
        channel = null;
      }
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('beforeunload', handleBeforeUnload);
      }
    },
  };
}

let sharedStream: AlexEventStream | null = null;

/** Singleton multiplexed `/_alex/events` stream shared by the host UI and plugin frames. */
export function getAlexEventStream(): AlexEventStream {
  if (!sharedStream) {
    sharedStream = createAlexEventStream();
  }
  return sharedStream;
}
