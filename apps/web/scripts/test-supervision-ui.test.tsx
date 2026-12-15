import { describe, expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { WorkflowIcon, isSafeCustomIconUrl } from '../src/components/icons/workflowIcons';
import { TopChrome } from '../src/components/TopChrome';
import { ConversationRail } from '../src/components/supervision/ConversationRail';
import { InlineActivityPill } from '../src/components/supervision/InlineActivityPill';
import { SupervisionThreadView } from '../src/components/supervision/SupervisionThreadView';
import { bestButtonInk } from '../src/lib/identityApi';
import {
  applyDirectConversationUpdate,
  applyDirectMessageAdded,
  applySupervisionEvent,
  applySupervisionSnapshot,
  clearSupervisionOnAuthRevoked,
  createSupervisionState,
  mergeActiveConversationsPage,
  reconcileConversationHistory,
  stripXrayFromSupervisionState,
  type AuthMeResponse,
  type ConversationMessage,
  type ConversationSummary,
} from '../src/lib/supervisionApi';

const curatorMe: AuthMeResponse = {
  role: 'curator',
  display_name: 'Alice',
  principal_id: 'cookie:alice',
  capabilities: {
    supervise: true,
    practice: true,
    training_xray: false,
    diagnose: false,
    approve_issues: false,
  },
};

const trainerMe: AuthMeResponse = {
  role: 'trainer',
  display_name: 'Dana',
  principal_id: 'cookie:dana',
  capabilities: {
    supervise: true,
    practice: true,
    training_xray: true,
    diagnose: true,
    approve_issues: false,
  },
};

const motherConv: ConversationSummary = {
  id: 'mother',
  bucket: 'mother',
  channel_id: 'web',
  customer_label: 'Ask Alex',
  updated_at_ms: 1_765_000_000_000,
  ai_paused: false,
  unread_count: 0,
  last_preview: 'Main helper thread',
};

const liveNeedsHelp: ConversationSummary = {
  id: 'conv-live-1',
  bucket: 'needs_help',
  channel_id: 'whatsapp',
  customer_label: 'Customer #91',
  needs_help_reason: 'Asked for a human',
  waiting_since_ms: 1_765_000_000_000,
  updated_at_ms: 1_765_000_005_000,
  ai_paused: false,
  lease: null,
  unread_count: 1,
  last_preview: 'Can I talk to someone?',
};

const sampleMessages: ConversationMessage[] = [
  {
    id: 'm1',
    conversation_id: 'conv-live-1',
    ts_ms: 1_765_000_001_000,
    sender_role: 'customer',
    sender_name: 'Customer #91',
    text: 'Can I talk to a person about my invoice?',
  },
  {
    id: 'm2',
    conversation_id: 'conv-live-1',
    ts_ms: 1_765_000_002_000,
    sender_role: 'assistant',
    sender_name: 'Alex',
    text: 'I am checking that for you right now.',
    activity_pills: [
      {
        job_id: 'job-check-1',
        kind: 'diagnose.incident',
        icon: 'activity',
        status: 'running',
        elapsed_s: 4,
      },
    ],
    xray: { ttft_ms: 340, kv_hit: 0.91 },
  },
];

describe('RFC 0009 PR 9B — Human Supervision Cockpit, ConversationRail & Inline Activity Pills', () => {
  test('Gate 1: Zero-Jargon Day-1 Gate for Curator — no engineering jargon, no emojis, no Training X-Ray toggle', () => {
    const railHtml = renderToStaticMarkup(
      <ConversationRail
        open
        me={curatorMe}
        channels={[
          { id: 'whatsapp', label: 'WhatsApp', icon: 'message-circle', kind: 'chat' },
          { id: 'phone', label: 'Phone', icon: 'phone', kind: 'voice' },
        ]}
        mother={motherConv}
        needsHelp={[liveNeedsHelp]}
        active={[]}
        practice={[]}
        selectedId="conv-live-1"
        trainingXrayOn={false}
        onSelectConversation={() => {}}
        onStartPractice={() => {}}
        onToggleTrainingXray={() => {}}
        onToggleOpen={() => {}}
      />,
    );
    const threadHtml = renderToStaticMarkup(
      <SupervisionThreadView
        me={curatorMe}
        conversation={liveNeedsHelp}
        messages={sampleMessages}
        trainingXrayOn={true} // Even if accidentally true in state, Curator capability MUST gate it off!
        onTakeover={() => {}}
        onHandback={() => {}}
        onSendMessage={() => true}
        onSubmitFeedback={() => true}
      />,
    );
    const combined = `${railHtml}\n${threadHtml}`;

    // Zero Training X-Ray toggle or telemetry for Curator!
    expect(combined).not.toContain('Training X-Ray');
    expect(combined).not.toContain('ttft_ms');
    expect(combined).not.toContain('kv_hit');

    // Zero technical jargon terms in everyday Curator DOM!
    for (const jargon of ['prompt', 'ontology', 'TTFT', 'KV', 'SSE', 'PTY', 'JSON', 'tokens']) {
      expect(combined).not.toMatch(new RegExp(`\\b${jargon}\\b`, 'i'));
    }

    // Zero emojis in rail or inline activity pills!
    expect(combined).not.toMatch(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u);

    // Trainer sees Training X-Ray toggle & telemetry strip ONLY when enabled!
    const trainerRail = renderToStaticMarkup(
      <ConversationRail
        open
        me={trainerMe}
        channels={[]}
        mother={motherConv}
        needsHelp={[liveNeedsHelp]}
        active={[]}
        practice={[]}
        selectedId="conv-live-1"
        trainingXrayOn={false}
        onSelectConversation={() => {}}
        onStartPractice={() => {}}
        onToggleTrainingXray={() => {}}
        onToggleOpen={() => {}}
      />,
    );
    expect(trainerRail).toContain('Training X-Ray');
    const trainerThread = renderToStaticMarkup(
      <SupervisionThreadView
        me={trainerMe}
        conversation={liveNeedsHelp}
        messages={sampleMessages}
        trainingXrayOn={true}
        onTakeover={() => {}}
        onHandback={() => {}}
        onSendMessage={() => true}
        onSubmitFeedback={() => true}
      />,
    );
    expect(trainerThread).toContain('ttft_ms: 340');
  });

  test('Gate 2: Read-Only before takeover, Being handled by <Name> conflict guard, composer on own lease, and Practice ribbon', () => {
    // 1. Unleased live conversation -> read-only footer with Take over button, NO reply input!
    const readOnlyHtml = renderToStaticMarkup(
      <SupervisionThreadView
        me={curatorMe}
        conversation={liveNeedsHelp}
        messages={sampleMessages}
        trainingXrayOn={false}
        onTakeover={() => {}}
        onHandback={() => {}}
        onSendMessage={() => true}
        onSubmitFeedback={() => true}
      />,
    );
    expect(readOnlyHtml).toContain('Take over');
    expect(readOnlyHtml).not.toContain('Type your reply');

    // 2. Leased by Bob -> displays Being handled by Bob and refuses composer!
    const leasedByBob: ConversationSummary = {
      ...liveNeedsHelp,
      ai_paused: true,
      lease: {
        holder_principal_id: 'cookie:bob',
        holder_display_name: 'Bob',
        acquired_at_ms: 1_765_000_010_000,
        expires_at_ms: 1_765_000_900_000,
      },
    };
    const conflictHtml = renderToStaticMarkup(
      <SupervisionThreadView
        me={curatorMe}
        conversation={leasedByBob}
        messages={sampleMessages}
        trainingXrayOn={false}
        nowMsOverride={1_765_000_100_000}
        onTakeover={() => {}}
        onHandback={() => {}}
        onSendMessage={() => true}
        onSubmitFeedback={() => true}
      />,
    );
    expect(conflictHtml).toContain('Being handled by Bob');
    expect(conflictHtml).not.toContain('Type your reply');
    expect(conflictHtml).not.toContain('Take over');

    // 3. Leased by Alice (current user) -> active composer + Hand back to Alex!
    const leasedByAlice: ConversationSummary = {
      ...liveNeedsHelp,
      ai_paused: true,
      lease: {
        holder_principal_id: 'cookie:alice',
        holder_display_name: 'Alice',
        acquired_at_ms: 1_765_000_010_000,
        expires_at_ms: 1_765_000_900_000,
      },
    };
    const activeHtml = renderToStaticMarkup(
      <SupervisionThreadView
        me={curatorMe}
        conversation={leasedByAlice}
        messages={sampleMessages}
        trainingXrayOn={false}
        nowMsOverride={1_765_000_100_000}
        onTakeover={() => {}}
        onHandback={() => {}}
        onSendMessage={() => true}
        onSubmitFeedback={() => true}
      />,
    );
    expect(activeHtml).toContain('Type your reply');
    expect(activeHtml).toContain('Hand back to Alex');
    expect(activeHtml).toContain('Good');
    expect(activeHtml).toContain('How I&#x27;d answer');

    // 3b. Expired Alice lease (`nowMsOverride > expires_at_ms`) -> MUST revert to Read-only + Take over!
    const expiredHtml = renderToStaticMarkup(
      <SupervisionThreadView
        me={curatorMe}
        conversation={leasedByAlice}
        messages={sampleMessages}
        trainingXrayOn={false}
        nowMsOverride={1_765_001_000_000}
        onTakeover={() => {}}
        onHandback={() => {}}
        onSendMessage={() => true}
        onSubmitFeedback={() => true}
      />,
    );
    expect(expiredHtml).toContain('Take over');
    expect(expiredHtml).not.toContain('Type your reply');

    // 4. Practice conversation -> unmistakable Practice ribbon & direct composer!
    const practiceConv: ConversationSummary = {
      id: 'prac-1',
      bucket: 'practice',
      channel_id: 'whatsapp',
      customer_label: 'Practice · Billing question',
      updated_at_ms: 1_765_000_020_000,
      ai_paused: false,
      unread_count: 0,
      last_preview: 'Practice started',
    };
    const practiceHtml = renderToStaticMarkup(
      <SupervisionThreadView
        me={curatorMe}
        conversation={practiceConv}
        messages={[]}
        trainingXrayOn={false}
        onTakeover={() => {}}
        onHandback={() => {}}
        onSendMessage={() => true}
        onSubmitFeedback={() => true}
      />,
    );
    expect(practiceHtml).toContain('Practice conversation');
    expect(practiceHtml).toContain('Type a practice message');
  });

  test('Gate 3: Inline Activity Pill states & strict CSS mask-image icon URL confinement', () => {
    const runningHtml = renderToStaticMarkup(
      <InlineActivityPill
        pill={{
          job_id: 'j1',
          kind: 'code.delegate',
          icon: 'briefcase',
          status: 'running',
          elapsed_s: 3,
        }}
      />,
    );
    expect(runningHtml).toContain('sup-pill-dots');
    expect(runningHtml).toContain('<svg');

    const reviewHtml = renderToStaticMarkup(
      <InlineActivityPill
        pill={{
          job_id: 'j2',
          kind: 'diagnose.incident',
          icon: 'activity',
          status: 'awaiting_approval',
          elapsed_s: 12,
          icon_url: '/_alex/assets/icons/custom.clean',
        }}
      />,
    );
    expect(reviewHtml).toContain('Ready to review');
    expect(reviewHtml).toContain('mask:url(&quot;/_alex/assets/icons/custom.clean&quot;)');

    // Unsafe custom icon URLs MUST be rejected and fall back to built-in monochrome SVG!
    expect(isSafeCustomIconUrl('/_alex/assets/icons/custom.clean')).toBe(true);
    expect(isSafeCustomIconUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeCustomIconUrl('https://evil.example/x.svg')).toBe(false);
    expect(isSafeCustomIconUrl('/_alex/assets/icons/../secret')).toBe(false);

    const safeFallback = renderToStaticMarkup(
      <WorkflowIcon name="activity" customUrl="javascript:alert(1)" />,
    );
    expect(safeFallback).toContain('<svg');
    expect(safeFallback).not.toContain('javascript:');
  });

  test('Gate 4 & 5: Auth-revoked state purge, replay cursor dedup, and WCAG 2.2 AA >= 4.5:1 Night & Day contrast', async () => {
    // 1. Snapshot + seq dedup + xray strip + immediate auth-revoked purge!
    let st = createSupervisionState();
    st = applySupervisionSnapshot(st, {
      boot_utc_ms: 1000,
      seq: 5,
      mother: motherConv,
      needs_help: [liveNeedsHelp],
      active: [],
      practice: [],
    });
    expect(st.lastSeq).toBe(5);
    expect(st.needsHelp.length).toBe(1);

    // Stale seq <= 5 ignored; newer seq 6 strips xray for Curator!
    st = applySupervisionEvent(
      st,
      {
        boot_utc_ms: 1000,
        seq: 5,
        ts_ms: 1001,
        event: 'message.added',
        payload: { conversation_id: 'conv-live-1', message: sampleMessages[1] },
      },
      false,
    );
    expect(st.messagesByConv['conv-live-1']).toBeUndefined();

    st = applySupervisionEvent(
      st,
      {
        boot_utc_ms: 1000,
        seq: 6,
        ts_ms: 1002,
        event: 'message.added',
        payload: { conversation_id: 'conv-live-1', message: sampleMessages[1] },
      },
      false,
    );
    expect(st.messagesByConv['conv-live-1']?.[0]?.xray).toBeNull();

    // Auth revocation clears all sensitive conversations & messages immediately!
    st = clearSupervisionOnAuthRevoked();
    expect(st.authRevoked).toBe(true);
    expect(st.needsHelp).toEqual([]);
    expect(st.messagesByConv).toEqual({});

    // 2. WCAG 2.2 AA relative-luminance contrast math (>= 4.5:1) across ALL 3 palettes:
    //    Night (`tokens.css`), Day (`tokens.css` #b0882e), AND Server default Day identity (#faf7f0/#302820/#805814)!
    const hexToRgb = (hex: string): [number, number, number] => {
      const n = parseInt(hex.replace('#', ''), 16);
      return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
    };
    const mix = (a: [number, number, number], p: number, b: [number, number, number]): [number, number, number] => [
      a[0] * p + b[0] * (1 - p),
      a[1] * p + b[1] * (1 - p),
      a[2] * p + b[2] * (1 - p),
    ];
    const relLum = ([r, g, b]: [number, number, number]): number => {
      const f = (c: number) => {
        const s = c / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      };
      return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
    };
    const contrast = (fg: [number, number, number], bg: [number, number, number]): number => {
      const l1 = relLum(fg);
      const l2 = relLum(bg);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    };

    for (const theme of [
      {
        name: 'tokens-night',
        ground: '#0f0d0c',
        surface: '#181614',
        text: '#ebe6da',
        gold: '#d9b45a',
        btnInk: '#171209',
      },
      {
        name: 'tokens-day',
        ground: '#efe6d5',
        surface: '#f8f1e3',
        text: '#221911',
        gold: '#b0882e',
        btnInk: '#171209',
      },
      {
        name: 'server-default-day-identity',
        ground: '#faf7f0',
        surface: '#faf7f0',
        text: '#302820',
        gold: '#805814',
        btnInk: bestButtonInk('#805814'),
      },
    ]) {
      const ground = hexToRgb(theme.ground);
      const surface = hexToRgb(theme.surface);
      const text = hexToRgb(theme.text);
      const gold = hexToRgb(theme.gold);
      const muted86 = mix(text, 0.86, ground);
      const placeholder78 = mix(text, 0.78, ground);
      const practiceRibbonBg = mix(surface, 0.92, text);
      expect(contrast(text, surface)).toBeGreaterThanOrEqual(4.5);
      expect(contrast(muted86, surface)).toBeGreaterThanOrEqual(4.5);
      expect(contrast(placeholder78, ground)).toBeGreaterThanOrEqual(4.5);
      expect(contrast(text, practiceRibbonBg)).toBeGreaterThanOrEqual(4.5);
      expect(contrast(hexToRgb(theme.btnInk), gold)).toBeGreaterThanOrEqual(4.5);
    }
  });

  test('R2: lease.changed SSE, history GET vs newer SSE reconciliation, Trainer->Curator X-Ray purge, pagination, custom manifest icons, and zero-jargon TopChrome', () => {
    // 1. `lease.changed` updates & clears lease in place.
    let st = createSupervisionState();
    st = applySupervisionSnapshot(st, {
      boot_utc_ms: 2000,
      seq: 1,
      mother: motherConv,
      needs_help: [liveNeedsHelp],
      active: [],
      practice: [],
      next_cursor: '50',
    });
    expect(st.nextCursor).toBe('50');

    st = applySupervisionEvent(
      st,
      {
        boot_utc_ms: 2000,
        seq: 2,
        ts_ms: 2010,
        event: 'lease.changed',
        payload: {
          conversation_id: 'conv-live-1',
          ai_paused: true,
          lease: {
            holder_principal_id: 'cookie:alice',
            holder_display_name: 'Alice',
            acquired_at_ms: 2010,
            expires_at_ms: 902010,
          },
        },
      },
      false,
    );
    expect(st.needsHelp[0]?.ai_paused).toBe(true);
    expect(st.needsHelp[0]?.lease?.holder_display_name).toBe('Alice');

    st = applySupervisionEvent(
      st,
      {
        boot_utc_ms: 2000,
        seq: 3,
        ts_ms: 2020,
        event: 'lease.changed',
        payload: { conversation_id: 'conv-live-1', ai_paused: false, lease: null },
      },
      false,
    );
    expect(st.needsHelp[0]?.ai_paused).toBe(false);
    expect(st.needsHelp[0]?.lease).toBeNull();

    // 2. Delayed history GET MUST NOT drop a newer SSE `message.added` message!
    const newerSseMsg: ConversationMessage = {
      id: 'm-sse-new',
      conversation_id: 'conv-live-1',
      ts_ms: 1_765_000_050_000,
      sender_role: 'customer',
      sender_name: 'Customer #91',
      text: 'Just arrived via SSE!',
      xray: { ttft_ms: 111 },
    };
    st = applySupervisionEvent(
      st,
      {
        boot_utc_ms: 2000,
        seq: 4,
        ts_ms: 2030,
        event: 'message.added',
        payload: { conversation_id: 'conv-live-1', message: newerSseMsg },
      },
      true,
    );
    st = reconcileConversationHistory(st, liveNeedsHelp, sampleMessages, true);
    const mergedIds = (st.messagesByConv['conv-live-1'] ?? []).map((m) => m.id);
    expect(mergedIds).toEqual(['m1', 'm2', 'm-sse-new']);

    // 3. Trainer -> Curator downgrade immediately strips ALL cached xray telemetry!
    expect(st.messagesByConv['conv-live-1']?.some((m) => m.xray != null)).toBe(true);
    st = stripXrayFromSupervisionState(st);
    expect(st.messagesByConv['conv-live-1']?.every((m) => m.xray == null)).toBe(true);

    // 4. Direct HTTP update helpers & `next_cursor` pagination merge without duplicates!
    st = applyDirectConversationUpdate(st, { ...liveNeedsHelp, ai_paused: true });
    st = applyDirectMessageAdded(st, 'conv-live-1', {
      id: 'm-http-direct',
      conversation_id: 'conv-live-1',
      ts_ms: 1_765_000_060_000,
      sender_role: 'supervisor',
      sender_name: 'Alice',
      text: 'Direct reply',
    }, false);
    expect(st.messagesByConv['conv-live-1']?.some((m) => m.id === 'm-http-direct')).toBe(true);

    const activePageConv: ConversationSummary = {
      id: 'conv-page-2',
      bucket: 'active',
      channel_id: 'web',
      customer_label: 'Customer #200',
      updated_at_ms: 1_765_000_000_100,
      ai_paused: false,
      unread_count: 0,
      last_preview: 'Older active chat',
    };
    st = mergeActiveConversationsPage(st, {
      boot_utc_ms: 2000,
      seq: 4,
      mother: motherConv,
      needs_help: [],
      active: [activePageConv],
      practice: [],
      next_cursor: null,
    });
    expect(st.active.some((c) => c.id === 'conv-page-2')).toBe(true);
    expect(st.nextCursor).toBeNull();

    // 5. Custom workflow & channel `icon_url` resolved from catalog onto thread header & pill!
    const pillWithoutIconUrl: ConversationMessage = {
      id: 'm-wf',
      conversation_id: 'conv-live-1',
      ts_ms: 1_765_000_070_000,
      sender_role: 'assistant',
      sender_name: 'Alex',
      text: 'Checking now.',
      activity_pills: [
        {
          job_id: 'job-custom-77',
          kind: 'custom.clean',
          icon: 'activity',
          status: 'done',
          elapsed_s: 2,
        },
      ],
    };
    const customHtml = renderToStaticMarkup(
      <SupervisionThreadView
        me={curatorMe}
        conversation={liveNeedsHelp}
        messages={[pillWithoutIconUrl]}
        channels={[
          {
            id: 'whatsapp',
            label: 'WhatsApp',
            icon: 'message-circle',
            kind: 'chat',
            icon_url: '/_alex/assets/icons/whatsapp',
          },
        ]}
        workflows={[
          {
            kind: 'custom.clean',
            icon: 'activity',
            label: 'Clean Flow',
            inspect: 'job',
            icon_url: '/_alex/assets/icons/custom.clean',
          },
        ]}
        trainingXrayOn={false}
        onTakeover={() => {}}
        onHandback={() => {}}
        onSendMessage={() => true}
        onSubmitFeedback={() => true}
      />,
    );
    expect(customHtml).toContain('mask:url(&quot;/_alex/assets/icons/whatsapp&quot;)');
    expect(customHtml).toContain('mask:url(&quot;/_alex/assets/icons/custom.clean&quot;)');

    // 6. ConversationRail renders Load more button when `nextCursor` is set!
    const railWithMore = renderToStaticMarkup(
      <ConversationRail
        open
        me={curatorMe}
        channels={[]}
        mother={motherConv}
        needsHelp={[]}
        active={[activePageConv]}
        practice={[]}
        selectedId="mother"
        trainingXrayOn={false}
        nextCursor="50"
        onLoadMore={() => {}}
        onSelectConversation={() => {}}
        onStartPractice={() => {}}
        onToggleOpen={() => {}}
      />,
    );
    expect(railWithMore).toContain('Load more');

    // 7. Zero-jargon Curator TopChrome omits Fluxo JSON, Studio rooms menu, Jobs, and Identity!
    const curatorChromeHtml = renderToStaticMarkup(
      <TopChrome
        runtime={{ state: 'connecting' }}
        started={false}
        doing=""
        identityName="Alex"
        room="conversation"
        activeVersion={null}
        menuOpen={false}
        onToggleMenu={() => {}}
        onSelectRoom={() => {}}
        streamOpen={false}
        onToggleStream={() => {}}
        theme="night"
        onToggleTheme={() => {}}
        allowTechnicalChrome={false}
      />,
    );
    expect(curatorChromeHtml).not.toContain('Fluxo JSON');
    expect(curatorChromeHtml).not.toContain('alexandria-menu');
    expect(curatorChromeHtml).not.toContain('rfc-jobs-pill');
    expect(curatorChromeHtml).not.toContain('Identidade');
  });

  test('R3: snapshotGen increments on same-boot reconnect, reconcileConversationHistory preserves newer SSE lease/summary, and Load more renders even when active list is empty', () => {
    // 1. Same-boot SSE reconnect increments snapshotGen every time so selected thread refetches!
    let st = createSupervisionState();
    st = applySupervisionSnapshot(st, {
      boot_utc_ms: 4200,
      seq: 10,
      mother: motherConv,
      needs_help: [liveNeedsHelp],
      active: [],
      practice: [],
    });
    expect(st.snapshotGen).toBe(1);
    st = applySupervisionSnapshot(st, {
      boot_utc_ms: 4200,
      seq: 12,
      mother: motherConv,
      needs_help: [liveNeedsHelp],
      active: [],
      practice: [],
    });
    expect(st.snapshotGen).toBe(2);

    // 2. Delayed GET response with older `updated_at_ms` MUST NOT clobber newer SSE lease state!
    const newerLeased: ConversationSummary = {
      ...liveNeedsHelp,
      updated_at_ms: 9000,
      ai_paused: true,
      lease: {
        holder_principal_id: 'curator:alice',
        holder_display_name: 'Alice',
        acquired_at_ms: 8900,
        expires_at_ms: 900_000,
      },
    };
    const staleFetched: ConversationSummary = {
      ...liveNeedsHelp,
      updated_at_ms: 5000,
      ai_paused: false,
      lease: null,
    };
    st = applySupervisionSnapshot(st, {
      boot_utc_ms: 4200,
      seq: 13,
      mother: motherConv,
      needs_help: [newerLeased],
      active: [],
      practice: [],
    });
    const reconciled = reconcileConversationHistory(st, staleFetched, sampleMessages, false);
    expect(reconciled.needsHelp[0]?.ai_paused).toBe(true);
    expect(reconciled.needsHelp[0]?.lease?.holder_display_name).toBe('Alice');
    expect(reconciled.messagesByConv[liveNeedsHelp.id]?.length).toBe(sampleMessages.length);

    // 3. ConversationRail renders Load more whenever `nextCursor && onLoadMore` even if `active` is empty!
    const emptyActiveWithCursor = renderToStaticMarkup(
      <ConversationRail
        open
        me={curatorMe}
        channels={[]}
        mother={motherConv}
        needsHelp={[]}
        active={[]}
        practice={[]}
        selectedId="mother"
        trainingXrayOn={false}
        nextCursor="50"
        onLoadMore={() => {}}
        onSelectConversation={() => {}}
        onStartPractice={() => {}}
        onToggleOpen={() => {}}
      />,
    );
    expect(emptyActiveWithCursor).toContain('Load more');

    // 4. R4: Same-boot reconnect snapshot preserves already-loaded page 2+ active conversations
    //    so an open SupervisionThreadView on a deeper page never unmounts & loses drafts!
    const page1Active: ConversationSummary = {
      ...liveNeedsHelp,
      id: 'wa:page1-active',
      bucket: 'active',
      customer_label: 'Page 1 Customer',
      updated_at_ms: 8000,
    };
    const page2Conv: ConversationSummary = {
      ...page1Active,
      id: 'wa:page2-open',
      customer_label: 'Page 2 Customer',
      updated_at_ms: 4000,
    };
    st = mergeActiveConversationsPage(st, {
      boot_utc_ms: 4200,
      seq: 13,
      mother: motherConv,
      needs_help: [],
      active: [page2Conv],
      practice: [],
      next_cursor: null,
    });
    expect(st.active.some((c) => c.id === 'wa:page2-open')).toBe(true);
    st = applySupervisionSnapshot(st, {
      boot_utc_ms: 4200,
      seq: 14,
      mother: motherConv,
      needs_help: [newerLeased],
      active: [page1Active],
      practice: [],
      next_cursor: '50',
    });
    expect(st.active.some((c) => c.id === 'wa:page2-open')).toBe(true);
    expect(st.active.some((c) => c.id === page1Active.id)).toBe(true);

    // 5. R5: Loading page 2 after reconnect MUST merge fresher summaries/leases for retained IDs
    //    while still preserving strictly newer SSE updates (seq/updated_at_ms)!
    const fresherPage2: ConversationSummary = {
      ...page2Conv,
      updated_at_ms: 5200,
      last_preview: 'Fresh preview after reconnect',
      ai_paused: true,
      lease: {
        holder_principal_id: 'bob',
        holder_display_name: 'Bob',
        acquired_at_ms: 5100,
        expires_at_ms: 9999999999999,
      },
    };
    st = mergeActiveConversationsPage(st, {
      boot_utc_ms: 4200,
      seq: 15,
      mother: motherConv,
      needs_help: [],
      active: [fresherPage2],
      practice: [],
      next_cursor: null,
    });
    const mergedFresh = st.active.find((c) => c.id === 'wa:page2-open')!;
    expect(mergedFresh.last_preview).toBe('Fresh preview after reconnect');
    expect(mergedFresh.lease?.holder_display_name).toBe('Bob');
    // Global `lastSeq` MUST NOT advance from a paginated HTTP response (stays at 14, not 15),
    // so an in-flight SSE `message.added` at seq=15 for another conversation is NOT dropped!
    expect(st.lastSeq).toBe(14);
    st = applySupervisionEvent(
      st,
      {
        boot_utc_ms: 4200,
        seq: 15,
        ts_ms: 5300,
        event: 'message.added',
        payload: {
          conversation_id: page1Active.id,
          message: {
            id: 'm-inflight-15',
            conversation_id: page1Active.id,
            ts_ms: 5300,
            sender_role: 'customer',
            sender_name: 'Page 1 Customer',
            text: 'In-flight SSE message must not be dropped',
          },
        },
      },
      false,
    );
    expect(st.lastSeq).toBe(15);
    expect(st.messagesByConv[page1Active.id]?.some((m) => m.id === 'm-inflight-15')).toBe(true);

    // A delayed page-2 response (`page.seq < st.lastSeq`) MUST NOT overwrite newer SSE lease/pause
    // state EVEN IF the delayed page carries a higher `updated_at_ms`!
    st = mergeActiveConversationsPage(st, {
      boot_utc_ms: 4200,
      seq: 14,
      mother: motherConv,
      needs_help: [],
      active: [{ ...page2Conv, updated_at_ms: 99999, last_preview: 'Delayed page', lease: null, ai_paused: false }],
      practice: [],
      next_cursor: null,
    });
    const keptNewer = st.active.find((c) => c.id === 'wa:page2-open')!;
    expect(keptNewer.last_preview).toBe('Fresh preview after reconnect');
    expect(keptNewer.lease?.holder_display_name).toBe('Bob');
    expect(keptNewer.ai_paused).toBe(true);
  });
});
