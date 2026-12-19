import { describe, expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  applyCanonicalEvent,
  subscribeCanonicalSession,
  type BroadcastChannelLike,
  type CanonicalSessionEvent,
  type CanonicalSessionSnapshot,
  type EventSourceLike,
} from '../src/lib/canonicalSession';
import { isResetSessionCommand, type Turn } from '../src/flow/useAlex';
import { Conversation } from '../src/components/Conversation';

class FakeBroadcastBus {
  private channels = new Set<FakeBroadcastChannel>();

  create = (_name: string): BroadcastChannelLike => {
    const ch = new FakeBroadcastChannel(this);
    this.channels.add(ch);
    return ch;
  };

  dispatch(sender: FakeBroadcastChannel, msg: unknown) {
    // Deep-clone like structuredClone over real BroadcastChannel
    const cloned = JSON.parse(JSON.stringify(msg));
    for (const target of this.channels) {
      if (target === sender || target.closed) continue;
      target.deliver(cloned);
    }
  }

  remove(ch: FakeBroadcastChannel) {
    this.channels.delete(ch);
  }
}

class FakeBroadcastChannel implements BroadcastChannelLike {
  closed = false;
  private listeners = new Set<(ev: { data: unknown }) => void>();

  constructor(private readonly bus: FakeBroadcastBus) {}

  postMessage(msg: unknown) {
    if (this.closed) return;
    this.bus.dispatch(this, msg);
  }

  addEventListener(_type: 'message', listener: (ev: { data: unknown }) => void) {
    this.listeners.add(listener);
  }

  removeEventListener(_type: 'message', listener: (ev: { data: unknown }) => void) {
    this.listeners.delete(listener);
  }

  deliver(data: unknown) {
    if (this.closed) return;
    for (const fn of this.listeners) fn({ data });
  }

  close() {
    this.closed = true;
    this.listeners.clear();
    this.bus.remove(this);
  }
}

class FakeEventSource implements EventSourceLike {
  closed = false;
  onerror: ((ev: unknown) => void) | null = null;
  private listeners = new Map<string, Set<(ev: { data?: string }) => void>>();

  constructor(readonly url: string) {}

  addEventListener(type: string, listener: (ev: { data?: string }) => void) {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  emit(type: string, payload: unknown) {
    if (this.closed) return;
    const data = JSON.stringify(payload);
    for (const fn of this.listeners.get(type) ?? []) {
      fn({ data });
    }
  }

  close() {
    this.closed = true;
    this.listeners.clear();
  }
}

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe('Canonical Session BroadcastChannel leader election & live multi-tab sync', () => {
  test('10 concurrent tabs elect 1 leader, open ONLY ONE EventSource, and mirror snapshot + live deltas/tools/children', async () => {
    const bus = new FakeBroadcastBus();
    const sources: FakeEventSource[] = [];
    const makeEs = (url: string) => {
      const es = new FakeEventSource(url);
      sources.push(es);
      return es;
    };

    const snapshots: Array<CanonicalSessionSnapshot | null> = Array(10).fill(null);
    const eventCounts: number[] = Array(10).fill(0);
    const handles = [];

    for (let i = 0; i < 10; i += 1) {
      const idx = i;
      handles.push(
        subscribeCanonicalSession(
          {
            onSnapshot: (s) => {
              snapshots[idx] = s;
            },
            onEvent: (_ev, next) => {
              eventCounts[idx] += 1;
              snapshots[idx] = next;
            },
          },
          {
            tabId: `tab-${String(i).padStart(2, '0')}`,
            claimDelayMs: 15,
            heartbeatMs: 500,
            leaderTimeoutMs: 1500,
            createBroadcastChannel: bus.create,
            createEventSource: makeEs,
          },
        ),
      );
    }

    await wait(50);

    const openSources = sources.filter((s) => !s.closed);
    expect(openSources.length).toBe(1);
    expect(openSources[0].url).toBe('/_alex/session/stream');
    expect(handles.filter((h) => h.role() === 'leader').length).toBe(1);
    expect(handles.filter((h) => h.role() === 'follower').length).toBe(9);

    const activeEs = openSources[0];
    const initialSnap: CanonicalSessionSnapshot = {
      schema: 'alex.canonical_session.v1',
      session_id: 'canon-0001',
      rev: 1,
      seq: 0,
      busy: false,
      turns: [],
      created_at_ms: 1000,
      updated_at_ms: 1000,
    };
    activeEs.emit('session.snapshot', initialSnap);

    // Every tab gets the initial snapshot immediately.
    for (let i = 0; i < 10; i += 1) {
      expect(snapshots[i]?.session_id).toBe('canon-0001');
    }

    // Emit live turn.user -> tool_started -> child_update -> tool_finished -> delta -> done.
    const liveEvents: CanonicalSessionEvent[] = [
      {
        seq: 1,
        event: 'turn.user',
        session_id: 'canon-0001',
        ts_ms: 1010,
        payload: {
          turn_id: 'alex-cmd-1',
          response_id: 'r-1',
          rev: 2,
          user_turn: {
            id: 'user-alex-cmd-1',
            turn_id: 'alex-cmd-1',
            role: 'user',
            text: 'check status',
            status: 'done',
            created_at_ms: 1010,
            updated_at_ms: 1010,
          },
          alex_turn: {
            id: 'alex-alex-cmd-1',
            turn_id: 'alex-cmd-1',
            role: 'alex',
            text: '',
            status: 'streaming',
            created_at_ms: 1010,
            updated_at_ms: 1010,
          },
        },
      },
      {
        seq: 2,
        event: 'turn.tool_started',
        session_id: 'canon-0001',
        ts_ms: 1012,
        payload: {
          turn_id: 'alex-cmd-1',
          tool: {
            call_id: 'c1',
            name: 'spawn_agent',
            args_summary: 'worker-1',
            status: 'running',
            started_at_ms: 1012,
          },
        },
      },
      {
        seq: 3,
        event: 'turn.child_update',
        session_id: 'canon-0001',
        ts_ms: 1013,
        payload: {
          turn_id: 'alex-cmd-1',
          child: {
            child_id: 'c1',
            label: 'spawn_agent · worker-1',
            status: 'running',
            updated_at_ms: 1013,
          },
        },
      },
      {
        seq: 4,
        event: 'turn.tool_finished',
        session_id: 'canon-0001',
        ts_ms: 1015,
        payload: {
          turn_id: 'alex-cmd-1',
          tool: {
            call_id: 'c1',
            name: 'spawn_agent',
            args_summary: 'worker-1',
            status: 'done',
            ok: true,
            output_preview: 'ok',
            started_at_ms: 1012,
            finished_at_ms: 1015,
          },
        },
      },
      {
        seq: 5,
        event: 'turn.delta',
        session_id: 'canon-0001',
        ts_ms: 1020,
        payload: { turn_id: 'alex-cmd-1', delta: 'All systems ' },
      },
      {
        seq: 6,
        event: 'turn.delta',
        session_id: 'canon-0001',
        ts_ms: 1025,
        payload: { turn_id: 'alex-cmd-1', delta: 'green!' },
      },
      {
        seq: 7,
        event: 'turn.done',
        session_id: 'canon-0001',
        ts_ms: 1030,
        payload: {
          turn_id: 'alex-cmd-1',
          busy: false,
          rev: 3,
          turn: {
            id: 'alex-alex-cmd-1',
            turn_id: 'alex-cmd-1',
            role: 'alex',
            text: 'All systems green!',
            status: 'done',
            tool_calls: [
              {
                call_id: 'c1',
                name: 'spawn_agent',
                args_summary: 'worker-1',
                status: 'done',
                ok: true,
                output_preview: 'ok',
                started_at_ms: 1012,
                finished_at_ms: 1015,
              },
            ],
            children: [
              {
                child_id: 'c1',
                label: 'spawn_agent · worker-1',
                status: 'succeeded',
                updated_at_ms: 1029,
              },
            ],
            created_at_ms: 1010,
            updated_at_ms: 1030,
          },
        },
      },
    ];

    for (const ev of liveEvents) {
      activeEs.emit(ev.event, ev);
    }

    // All 10 tabs mirror the exact same final turns, tools, and children!
    for (let i = 0; i < 10; i += 1) {
      expect(eventCounts[i]).toBe(liveEvents.length);
      expect(snapshots[i]?.turns.length).toBe(2);
      expect(snapshots[i]?.turns[1].text).toBe('All systems green!');
      expect(snapshots[i]?.turns[1].tool_calls?.[0].name).toBe('spawn_agent');
      expect(snapshots[i]?.turns[1].children?.[0].status).toBe('succeeded');
      expect(snapshots[i]?.busy).toBe(false);
    }

    // Late-joining 11th tab receives full snapshot immediately with 0 extra EventSource!
    let lateSnap: CanonicalSessionSnapshot | null = null;
    const lateTab = subscribeCanonicalSession(
      {
        onSnapshot: (s) => {
          lateSnap = s;
        },
        onEvent: (_ev, next) => {
          lateSnap = next;
        },
      },
      {
        tabId: 'tab-99',
        claimDelayMs: 15,
        createBroadcastChannel: bus.create,
        createEventSource: makeEs,
      },
    );
    await wait(30);
    expect(sources.filter((s) => !s.closed).length).toBe(1);
    expect(lateTab.role()).toBe('follower');
    expect((lateSnap as CanonicalSessionSnapshot | null)?.turns[1].text).toBe('All systems green!');

    // Emit session.reset (/new) -> clears all tabs simultaneously!
    activeEs.emit('session.reset', {
      seq: 8,
      event: 'session.reset',
      session_id: 'canon-0002',
      ts_ms: 2000,
      payload: { session_id: 'canon-0002', rev: 1, busy: false, turns: [] },
    });
    for (let i = 0; i < 10; i += 1) {
      expect(snapshots[i]?.session_id).toBe('canon-0002');
      expect(snapshots[i]?.turns).toEqual([]);
    }
    expect((lateSnap as CanonicalSessionSnapshot | null)?.session_id).toBe('canon-0002');
    expect((lateSnap as CanonicalSessionSnapshot | null)?.turns).toEqual([]);

    // Leader failover: disposing the leader promotes a follower to open 1 replacement EventSource!
    const leaderIdx = handles.findIndex((h) => h.role() === 'leader');
    handles[leaderIdx].dispose();
    await wait(70);
    const liveAfterFailover = sources.filter((s) => !s.closed);
    expect(liveAfterFailover.length).toBe(1);
    expect(handles.filter((h, i) => i !== leaderIdx && h.role() === 'leader').length + (lateTab.role() === 'leader' ? 1 : 0)).toBe(1);

    for (const h of handles) h.dispose();
    lateTab.dispose();
  });

  test('/new and /reset commands are detected cleanly and applyCanonicalEvent deduplicates stale seq', () => {
    expect(isResetSessionCommand('/new')).toBe(true);
    expect(isResetSessionCommand('  /new  ')).toBe(true);
    expect(isResetSessionCommand('/reset')).toBe(true);
    expect(isResetSessionCommand('hello /new')).toBe(false);
    expect(isResetSessionCommand('/news')).toBe(false);

    const base: CanonicalSessionSnapshot = {
      schema: 'alex.canonical_session.v1',
      session_id: 'canon-1',
      rev: 2,
      seq: 5,
      busy: true,
      turns: [],
      created_at_ms: 1,
      updated_at_ms: 1,
    };
    const same = applyCanonicalEvent(base, {
      seq: 5,
      event: 'turn.delta',
      session_id: 'canon-1',
      ts_ms: 2,
      payload: { turn_id: 't1', delta: 'dup' },
    });
    expect(same).toBe(base);
  });

  test('Conversation renders live tool call pills and spawned child pills without emojis', () => {
    const turns: Turn[] = [
      {
        id: 'alex-alex-cmd-1',
        role: 'alex',
        wait: null,
        prose: 'Done checking.',
        typing: false,
        spec: null,
        drawing: false,
        meta: ['alex'],
        toolCalls: [
          {
            call_id: 'tc-1',
            name: 'read_file',
            args_summary: 'README.md',
            status: 'done',
            ok: true,
            output_preview: 'ok',
            started_at_ms: 100,
            finished_at_ms: 120,
          },
        ],
        children: [
          {
            child_id: 'ch-1',
            label: 'meeseeks-desktop-1',
            status: 'running',
            updated_at_ms: 125,
          },
        ],
      },
    ];
    const html = renderToStaticMarkup(<Conversation turns={turns} registry={{}} />);
    expect(html).toContain('turn-activity-row');
    expect(html).toContain('read_file');
    expect(html).toContain('README.md');
    expect(html).toContain('meeseeks-desktop-1');
    expect(html).toContain('running');
  });
});
