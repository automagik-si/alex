import { expect, test } from 'bun:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import {
  ALEX_BROKER_PROTOCOL,
  Badge,
  Button,
  Card,
  DataTable,
  DisposableScope,
  Metric,
  SimpleChart,
  Stack,
  createBrokerClient,
  definePlugin,
  isAllowedStyleHref,
  type HostToSandboxMessage,
  type SandboxToHostMessage,
} from '../src/sdk';
import {
  createAlexEventStream,
  matchTopic,
  type BroadcastChannelLike,
  type EventSourceLike,
} from '../src/lib/eventStream';
import {
  SandboxedPluginFrame,
  buildSandboxUrl,
  createInitialGenerationState,
  generationReducer,
  isEventTopicAuthorized,
  isSafeMode,
  isToolAuthorized,
} from '../src/components/SandboxedPluginFrame';

// ---------------------------------------------------------------------------
// 1. Cordis-inspired DisposableScope
// ---------------------------------------------------------------------------

test('DisposableScope tears down listeners, timers, and child scopes in LIFO order with error isolation', async () => {
  const scope = new DisposableScope();
  const order: string[] = [];

  scope.register(() => order.push('first'));
  scope.register(() => {
    order.push('throwing');
    throw new Error('boom');
  });
  scope.register(() => order.push('last'));

  // DOM-like listener registration + cleanup
  let attached = 0;
  const fakeTarget = {
    addEventListener: () => {
      attached += 1;
    },
    removeEventListener: () => {
      attached -= 1;
    },
  };
  scope.on(fakeTarget, 'click', () => {});
  expect(attached).toBe(1);

  // Timer cancellation
  let fired = 0;
  scope.timer(() => {
    fired += 1;
  }, 15);
  scope.timer(
    () => {
      fired += 1;
    },
    10,
    'interval',
  );

  // Nested child scope
  const child = scope.child();
  child.register(() => order.push('child-cleanup'));

  scope.dispose();
  // Idempotent second dispose
  scope.dispose();

  expect(scope.disposed).toBe(true);
  expect(child.disposed).toBe(true);
  expect(attached).toBe(0);
  expect(order).toEqual(['child-cleanup', 'last', 'throwing', 'first']);

  // Registering on an already-disposed scope runs cleanup immediately
  let immediate = false;
  scope.register(() => {
    immediate = true;
  });
  expect(immediate).toBe(true);

  await new Promise((r) => setTimeout(r, 35));
  expect(fired).toBe(0);
});

// ---------------------------------------------------------------------------
// 2. Multiplexed /_alex/events SSE + BroadcastChannel tab-leader sharing
// ---------------------------------------------------------------------------

function createMockEventBus() {
  const peers = new Set<{
    onmessage: ((ev: MessageEvent) => unknown) | null;
    closed: boolean;
  }>();

  const factory = (): BroadcastChannelLike => {
    const peer = { onmessage: null as ((ev: MessageEvent) => unknown) | null, closed: false };
    peers.add(peer);
    return {
      get onmessage() {
        return peer.onmessage;
      },
      set onmessage(fn) {
        peer.onmessage = fn;
      },
      postMessage(message: unknown) {
        for (const other of peers) {
          if (other === peer || other.closed) continue;
          other.onmessage?.({ data: message } as MessageEvent);
        }
      },
      close() {
        peer.closed = true;
        peers.delete(peer);
      },
    };
  };

  return { factory };
}

class MockEventSource implements EventSourceLike {
  readyState = 1;
  onopen: ((ev: Event) => unknown) | null = null;
  onerror: ((ev: Event) => unknown) | null = null;
  onmessage: ((ev: MessageEvent) => unknown) | null = null;
  closed = false;
  private listeners = new Map<string, Set<EventListener>>();

  constructor(public readonly url: string) {}

  addEventListener(type: string, listener: EventListener): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  removeEventListener(type: string, listener: EventListener): void {
    this.listeners.get(type)?.delete(listener);
  }

  emit(type: string, data: unknown, lastEventId = ''): void {
    const ev = {
      data: typeof data === 'string' ? data : JSON.stringify(data),
      lastEventId,
    } as MessageEvent;
    if (type === 'message') {
      this.onmessage?.(ev);
    }
    for (const fn of this.listeners.get(type) ?? []) {
      fn(ev);
    }
  }

  close(): void {
    this.closed = true;
    this.readyState = 2;
  }
}

test('matchTopic supports exact, wildcard prefix, and global * matching', () => {
  expect(matchTopic('repo.changed', 'repo.changed')).toBe(true);
  expect(matchTopic('repo.changed', 'repo.other')).toBe(false);
  expect(matchTopic('task.*', 'task.created')).toBe(true);
  expect(matchTopic('task.*', 'task.nested.done')).toBe(true);
  expect(matchTopic('task.*', 'tasks.created')).toBe(false);
  expect(matchTopic('*', 'settings.updated')).toBe(true);
});

test('eventStream shares ONE SSE socket across tabs via BroadcastChannel and fails over on leader exit', async () => {
  const bus = createMockEventBus();
  const openedSockets: MockEventSource[] = [];

  const tabA = createAlexEventStream({
    tabId: 'tab-a',
    electionDelayMs: 15,
    heartbeatMs: 40,
    leaderTtlMs: 120,
    broadcastChannelFactory: bus.factory,
    eventSourceFactory: (url) => {
      const es = new MockEventSource(url);
      openedSockets.push(es);
      return es;
    },
  });

  const tabB = createAlexEventStream({
    tabId: 'tab-b',
    electionDelayMs: 15,
    heartbeatMs: 40,
    leaderTtlMs: 120,
    broadcastChannelFactory: bus.factory,
    eventSourceFactory: (url) => {
      const es = new MockEventSource(url);
      openedSockets.push(es);
      return es;
    },
  });

  const receivedA: string[] = [];
  const receivedB: string[] = [];

  const unsubA = tabA.subscribe<{ plugin: string }>('repo.changed', (ev) => {
    receivedA.push(`${ev.topic}:${ev.payload.plugin}`);
  });

  // Let tabA win leadership first.
  await new Promise((r) => setTimeout(r, 35));
  expect(tabA.getState().role).toBe('leader');
  expect(openedSockets).toHaveLength(1);

  // Now subscribe in tabB — tabB MUST stay a follower and NOT open a 2nd SSE socket!
  const unsubB = tabB.subscribe<{ id: string }>('task.*', (ev) => {
    receivedB.push(`${ev.topic}:${ev.payload.id}`);
  });
  await new Promise((r) => setTimeout(r, 35));
  expect(tabB.getState().role).toBe('follower');
  expect(openedSockets).toHaveLength(1);

  // Emit multiplexed events on the single leader socket.
  openedSockets[0].onopen?.({} as Event);
  openedSockets[0].emit('repo.changed', { plugin: 'boletim', graph_rev: 'rev2' }, 'evt-1');
  openedSockets[0].emit('task.updated', { id: 't-42', status: 'running' }, 'evt-2');

  expect(receivedA).toEqual(['repo.changed:boletim']);
  expect(receivedB).toEqual(['task.updated:t-42']);

  // Leader resigns/unsubscribes -> tabB promotes itself and opens the replacement socket.
  unsubA();
  await new Promise((r) => setTimeout(r, 40));
  expect(openedSockets[0].closed).toBe(true);
  expect(tabB.getState().role).toBe('leader');
  expect(openedSockets).toHaveLength(2);

  unsubB();
  tabA.dispose();
  tabB.dispose();
});

// ---------------------------------------------------------------------------
// 3. @alex/sdk postMessage Broker + Components
// ---------------------------------------------------------------------------

test('@alex/sdk broker client handles callTool, kvGet/kvSet, and event subscriptions via postMessage only', async () => {
  const sent: SandboxToHostMessage[] = [];
  const listeners = new Set<EventListener>();
  const fakeWindow = {
    addEventListener: (_t: string, fn: EventListener) => listeners.add(fn),
    removeEventListener: (_t: string, fn: EventListener) => listeners.delete(fn),
  };

  const dispatchFromHost = (msg: HostToSandboxMessage) => {
    for (const fn of listeners) {
      fn({ data: msg } as MessageEvent);
    }
  };

  const kvStore = new Map<string, unknown>();
  const client = createBrokerClient({
    plugin: 'kanban',
    graphRev: 'rev-abc',
    listenWindow: fakeWindow,
    postToHost: (msg) => {
      sent.push(msg);
      if (msg.kind === 'rpc.request') {
        if (msg.method === 'tool.call') {
          dispatchFromHost({
            protocol: ALEX_BROKER_PROTOCOL,
            kind: 'rpc.response',
            id: msg.id,
            ok: true,
            result: { echoed: msg.params.name, args: msg.params.args },
          });
        } else if (msg.method === 'kv.set') {
          kvStore.set(String(msg.params.key), msg.params.value);
          dispatchFromHost({
            protocol: ALEX_BROKER_PROTOCOL,
            kind: 'rpc.response',
            id: msg.id,
            ok: true,
            result: null,
          });
        } else if (msg.method === 'kv.get') {
          dispatchFromHost({
            protocol: ALEX_BROKER_PROTOCOL,
            kind: 'rpc.response',
            id: msg.id,
            ok: true,
            result: { value: kvStore.get(String(msg.params.key)) ?? null },
          });
        } else if (msg.method === 'event.subscribe') {
          dispatchFromHost({
            protocol: ALEX_BROKER_PROTOCOL,
            kind: 'rpc.response',
            id: msg.id,
            ok: true,
            result: { subscribed: msg.params.topic },
          });
        }
      }
    },
  });

  const res = await client.callTool<{ echoed: string }>('tasks.list', { limit: 5 });
  expect(res.echoed).toBe('tasks.list');

  await client.kvSet('filter', { lane: 'doing' });
  expect(await client.kvGet<{ lane: string }>('filter')).toEqual({ lane: 'doing' });

  const pushed: unknown[] = [];
  client.subscribeEvent('task.*', (payload) => pushed.push(payload));
  dispatchFromHost({
    protocol: ALEX_BROKER_PROTOCOL,
    kind: 'event.push',
    topic: 'task.created',
    payload: { id: 't-9' },
  });
  expect(pushed).toEqual([{ id: 't-9' }]);

  expect(isAllowedStyleHref('./theme.css')).toBe(true);
  expect(isAllowedStyleHref('/_alex/mod/rev1/kanban/theme.css')).toBe(true);
  expect(isAllowedStyleHref('https://evil.example/a.css')).toBe(false);
  expect(isAllowedStyleHref('../secret/x.css')).toBe(false);

  const def = definePlugin({ mount: () => {} });
  expect(def.__alexPlugin).toBe(true);

  client.dispose();
  expect(client.scope.disposed).toBe(true);
  expect(sent[0].kind).toBe('hello');
});

test('@alex/sdk Alexandria primitives render cleanly to markup', () => {
  const html = renderToStaticMarkup(
    <Card title="Boletim" subtitle="Live telemetry" actions={<Badge tone="ok">Healthy</Badge>}>
      <Stack direction="row" gap={12}>
        <Metric label="Latency" value="271us" delta="-12%" tone="gold" />
        <Button variant="primary">Refresh</Button>
      </Stack>
      <DataTable
        columns={[
          { key: 'name', header: 'Plugin' },
          { key: 'status', header: 'State' },
        ]}
        rows={[{ name: 'boletim', status: 'active' }]}
      />
      <SimpleChart
        title="Throughput"
        data={[
          { label: 'Mon', value: 12 },
          { label: 'Tue', value: 19 },
        ]}
      />
    </Card>,
  );
  expect(html).toContain('Boletim');
  expect(html).toContain('271us');
  expect(html).toContain('Healthy');
  expect(html).toContain('Throughput');
  expect(html).toContain('<svg');
});

// ---------------------------------------------------------------------------
// 4. SandboxedPluginFrame (?safe recovery + import->commit->dispose fallback)
// ---------------------------------------------------------------------------

test('isSafeMode and SandboxedPluginFrame ?safe bypass all editable plugin iframes', () => {
  expect(isSafeMode('')).toBe(false);
  expect(isSafeMode('?foo=bar')).toBe(false);
  expect(isSafeMode('?safe')).toBe(true);
  expect(isSafeMode('?safe=1')).toBe(true);
  expect(isSafeMode('?view=void&safe=true')).toBe(true);
  expect(isSafeMode('?safe=0')).toBe(false);
  expect(isSafeMode('?safe=false')).toBe(false);

  const safeHtml = renderToStaticMarkup(
    <SandboxedPluginFrame plugin="boletim" graphRev="rev1" safeMode={true} />,
  );
  expect(safeHtml).toContain('Safe Recovery Mode (?safe)');
  expect(safeHtml).toContain('boletim');
  expect(safeHtml).not.toContain('<iframe');

  // Normal mode mounts a credential-free sandbox="allow-scripts" iframe (NEVER allow-same-origin!)
  const normalHtml = renderToStaticMarkup(
    <SandboxedPluginFrame plugin="boletim" graphRev="rev1" entry="App.tsx" safeMode={false} />,
  );
  expect(normalHtml).toContain('<iframe');
  expect(normalHtml).toContain('sandbox="allow-scripts"');
  expect(normalHtml).not.toContain('allow-same-origin');
  expect(normalHtml).toContain(buildSandboxUrl('/_alex/sandbox', 'rev1', 'boletim', 'App.tsx'));
});

test('generationReducer implements import -> commit -> THEN dispose and keeps last-good alive on candidate failure', () => {
  // Initial load stages rev1 as candidate.
  let state = createInitialGenerationState('rev1', 'App.tsx');
  expect(state.active).toBeNull();
  expect(state.candidate?.graphRev).toBe('rev1');

  // rev1 signals ready -> committed as active!
  state = generationReducer(state, { type: 'candidate_ready', graphRev: 'rev1' });
  expect(state.active?.graphRev).toBe('rev1');
  expect(state.candidate).toBeNull();
  expect(state.diagnostic).toBeNull();
  expect(state.swapCount).toBe(1);

  // repo.changed introduces broken rev2 -> rev1 stays active while rev2 stages.
  state = generationReducer(state, {
    type: 'stage_candidate',
    graphRev: 'rev2-broken',
    entry: 'App.tsx',
  });
  expect(state.active?.graphRev).toBe('rev1');
  expect(state.candidate?.graphRev).toBe('rev2-broken');

  // rev2 fails -> candidate is discarded, rev1 STAYS active, diagnostic banner surfaces!
  state = generationReducer(state, {
    type: 'candidate_error',
    graphRev: 'rev2-broken',
    message: 'disallowed bare import "lodash"',
  });
  expect(state.active?.graphRev).toBe('rev1');
  expect(state.candidate).toBeNull();
  expect(state.diagnostic?.graphRev).toBe('rev2-broken');
  expect(state.diagnostic?.message).toContain('lodash');

  // Agent repairs plugin -> rev3 stages & commits -> active swaps to rev3 and diagnostic clears!
  state = generationReducer(state, {
    type: 'stage_candidate',
    graphRev: 'rev3-fixed',
    entry: 'App.tsx',
  });
  state = generationReducer(state, { type: 'candidate_ready', graphRev: 'rev3-fixed' });
  expect(state.active?.graphRev).toBe('rev3-fixed');
  expect(state.candidate).toBeNull();
  expect(state.diagnostic).toBeNull();
  expect(state.swapCount).toBe(2);
});

test('host capability checks default-deny unauthorized tools and event topics', () => {
  expect(isToolAuthorized('shell.exec', undefined)).toBe(false);
  expect(isToolAuthorized('shell.exec', { allowedTools: ['tasks.list'] })).toBe(false);
  expect(isToolAuthorized('tasks.list', { allowedTools: ['tasks.list'] })).toBe(true);
  expect(isToolAuthorized('anything', { allowedTools: '*' })).toBe(true);

  expect(isEventTopicAuthorized('repo.changed', undefined)).toBe(false);
  expect(isEventTopicAuthorized('task.updated', { allowedEvents: ['task.*'] })).toBe(true);
  expect(isEventTopicAuthorized('settings.updated', { allowedEvents: ['task.*'] })).toBe(false);
});
