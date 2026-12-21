import { describe, expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  applyCanonicalEvent,
  subscribeCanonicalSession,
  toLiveToolCallRecord,
  toSpawnedChildRecord,
  type BroadcastChannelLike,
  type CanonicalSessionEvent,
  type CanonicalSessionSnapshot,
  type EventSourceLike,
} from '../src/lib/canonicalSession';
import { isResetSessionCommand, stripStaleCanonicalTurns, type Turn } from '../src/flow/useAlex';
import { Conversation } from '../src/components/Conversation';
import { TurnActivityPanel } from '../src/components/TurnActivityPanel';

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
        event: 'turn.child_started',
        session_id: 'canon-0001',
        ts_ms: 1012,
        payload: {
          turn_id: 'alex-cmd-1',
          child_id: 'subagent-worker-1',
          label: 'Worker Meeseeks #1',
          kind: 'subagent',
          task: 'Inspect workspace status',
          slot_id: 'slot-1',
        },
      },
      {
        seq: 3,
        event: 'turn.child_delta',
        session_id: 'canon-0001',
        ts_ms: 1013,
        payload: {
          turn_id: 'alex-cmd-1',
          child_id: 'subagent-worker-1',
          text_delta: 'Scanning workspace...',
          reasoning_delta: 'Need to check files',
        },
      },
      {
        seq: 4,
        event: 'turn.child_tool_started',
        session_id: 'canon-0001',
        ts_ms: 1014,
        payload: {
          turn_id: 'alex-cmd-1',
          child_id: 'subagent-worker-1',
          call_id: 'mc-1',
          tool: 'read_file',
          args_preview: 'README.md',
          slot_id: 'slot-1',
        },
      },
      {
        seq: 5,
        event: 'turn.child_tool_finished',
        session_id: 'canon-0001',
        ts_ms: 1015,
        payload: {
          turn_id: 'alex-cmd-1',
          child_id: 'subagent-worker-1',
          call_id: 'mc-1',
          tool: 'read_file',
          ok: true,
          duration_ms: 14,
          output_preview: 'ok',
          slot_id: 'slot-1',
        },
      },
      {
        seq: 6,
        event: 'turn.child_finished',
        session_id: 'canon-0001',
        ts_ms: 1016,
        payload: {
          turn_id: 'alex-cmd-1',
          child_id: 'subagent-worker-1',
          status: 'completed',
          ok: true,
          summary: 'Workspace green',
          duration_ms: 42,
          slot_id: 'slot-1',
        },
      },
      {
        seq: 7,
        event: 'turn.delta',
        session_id: 'canon-0001',
        ts_ms: 1020,
        payload: { turn_id: 'alex-cmd-1', delta: 'All systems ' },
      },
      {
        seq: 8,
        event: 'turn.delta',
        session_id: 'canon-0001',
        ts_ms: 1025,
        payload: { turn_id: 'alex-cmd-1', delta: 'green!' },
      },
      {
        seq: 9,
        event: 'turn.done',
        session_id: 'canon-0001',
        ts_ms: 1030,
        payload: {
          turn_id: 'alex-cmd-1',
          busy: false,
          rev: 3,
        },
      },
    ];

    for (const ev of liveEvents) {
      activeEs.emit(ev.event, ev);
    }

    // All 10 tabs mirror the exact same final turns, child transcript, child tools, and summary!
    for (let i = 0; i < 10; i += 1) {
      expect(eventCounts[i]).toBe(liveEvents.length);
      expect(snapshots[i]?.turns.length).toBe(2);
      expect(snapshots[i]?.turns[1].text).toBe('All systems green!');
      const ch = snapshots[i]?.turns[1].children?.[0];
      expect(ch?.label).toBe('Worker Meeseeks #1');
      expect(ch?.transcript).toBe('Scanning workspace...');
      expect(ch?.reasoning).toBe('Need to check files');
      expect(ch?.calls?.[0].name).toBe('read_file');
      expect(ch?.summary).toBe('Workspace green');
      expect(ch?.status).toBe('done');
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
      seq: 10,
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

  test('Canonical tool/child records convert cleanly into TurnActivityPanel + Live Sub-Agent Drawer', () => {
    const toolRec = toLiveToolCallRecord({
      call_id: 'tc-1',
      name: 'read_file',
      args_summary: 'README.md',
      status: 'done',
      ok: true,
      duration_ms: 20,
      output_preview: 'ok',
      started_at_ms: 100,
      finished_at_ms: 120,
    });
    const childRec = toSpawnedChildRecord({
      child_id: 'ch-1',
      label: 'meeseeks-desktop-1',
      kind: 'subagent',
      slot: 'slot-1',
      task_prompt: 'Inspect browser window',
      transcript: 'Opened target page cleanly.',
      reasoning: 'Checking layout',
      summary: 'Browser inspected',
      duration_ms: 125,
      status_detail: 'completed',
      status: 'done',
      calls: [
        {
          call_id: 'cc-1',
          name: 'read_file',
          args_summary: 'index.html',
          status: 'done',
          ok: true,
          duration_ms: 10,
          output_preview: 'html ok',
          started_at_ms: 105,
          finished_at_ms: 115,
        },
      ],
      updated_at_ms: 125,
    });
    const panelHtml = renderToStaticMarkup(
      <TurnActivityPanel
        toolCalls={[toolRec]}
        spawnedChildren={[childRec]}
        toolCallsConfig={{ visible: true, expandByDefault: true, showArguments: true }}
        spawnedChildrenConfig={{ visible: true, expandByDefault: true }}
      />,
    );
    expect(panelHtml).toContain('turn-activity');
    expect(panelHtml).toContain('read_file');
    expect(panelHtml).toContain('meeseeks-desktop-1');
    expect(panelHtml).toContain('Opened target page cleanly.');
    expect(panelHtml).toContain('Inspect browser window');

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
        toolCalls: [toolRec],
        spawnedChildren: [childRec],
      },
    ];
    const html = renderToStaticMarkup(<Conversation turns={turns} registry={{}} />);
    expect(html).toContain('Done checking.');
    expect(html).toContain('meeseeks-desktop-1');
  });

  test('empty reconnect snapshot after remote /new strips stale canonical turns while keeping local-only turns', () => {
    const localOnboarding: Turn = {
      id: 'alex-1',
      role: 'alex',
      wait: null,
      prose: 'Welcome to Alex!',
      typing: false,
      spec: null,
      drawing: false,
      meta: [],
    };
    const staleUser: Turn = {
      id: 'user-alex-cmd-boot1-1',
      role: 'user',
      text: 'old message before reset',
    };
    const staleAlex: Turn = {
      id: 'alex-alex-cmd-boot1-1',
      role: 'alex',
      wait: null,
      prose: 'old reply before reset',
      typing: false,
      spec: null,
      drawing: false,
      meta: ['alex'],
      canonicalTurnId: 'alex-cmd-boot1-1',
    };
    const trackedCustomCanonical: Turn = {
      id: 'user-custom-7',
      role: 'user',
      text: 'synced from previous snapshot',
    };

    const prevTurns: Turn[] = [localOnboarding, staleUser, staleAlex, trackedCustomCanonical];
    const prevCanonicalIds = new Set(['user-alex-cmd-boot1-1', 'alex-alex-cmd-boot1-1', 'user-custom-7']);

    // Empty authoritative snapshot arrives on reconnect after another surface ran /new.
    const kept = stripStaleCanonicalTurns(prevTurns, new Set(), prevCanonicalIds);
    expect(kept.map((t) => t.id)).toEqual(['alex-1']);
  });
});
