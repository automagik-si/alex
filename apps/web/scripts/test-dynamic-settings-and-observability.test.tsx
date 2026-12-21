import { describe, expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { Composer } from '../src/components/Composer';
import { SettingControlCardView, SettingsOverviewCardView } from '../src/components/SettingsCards';
import { TopChrome } from '../src/components/TopChrome';
import {
  TurnActivityPanel,
  type LiveToolCallRecord,
  type SpawnedChildRecord,
} from '../src/components/TurnActivityPanel';
import { applyLiveToolEvent, shouldTriggerExploreIntent } from '../src/flow/useAlex';
import { catalog } from '../src/jsonRender/catalog';
import { settingControlPatches, settingsOverviewPatches } from '../src/jsonRender/specs';
import { createSpecChannel } from '../src/jsonRender/stream';
import {
  hasIdentityMutations,
  parseConversationalIdentityIntent,
} from '../src/lib/identityOnboarding';
import {
  buildSettingsSystemContext,
  createFallbackSettingsSnapshot,
  deriveSettingsState,
  isShortSingleIntentCommand,
  parseConversationalSettingsIntent,
  startSettingsLiveSync,
} from '../src/lib/settingsRuntime';
import {
  StreamPacer,
  splitIntoStreamUnits,
  splitWordIntoSyllables,
  type StreamAnimationConfig,
} from '../src/lib/streamPacer';

describe('Dynamic Settings Ontology, Stream Animation & Clickable Tool/Child Observability', () => {
  test('StreamPacer splits syllables/words/graphemes losslessly and paces live stream cleanly', async () => {
    const sample = 'Configuração de streaming ao vivo — syllable animation!';
    for (const mode of ['instant', 'fade', 'word', 'syllable', 'typewriter'] as const) {
      const units = splitIntoStreamUnits(sample, mode);
      expect(units.join('')).toBe(sample);
    }

    const ptSyllables = splitWordIntoSyllables('Configuração ');
    expect(ptSyllables.length).toBeGreaterThanOrEqual(4);
    expect(ptSyllables.join('')).toBe('Configuração ');

    const enSyllables = splitWordIntoSyllables('animation');
    expect(enSyllables.length).toBeGreaterThanOrEqual(3);
    expect(enSyllables.join('')).toBe('animation');

    // Live pacing emits multiple progressive prefixes in syllable mode and settles to exact full text
    const emissions: string[] = [];
    const cfg: StreamAnimationConfig = {
      mode: 'syllable',
      fade: true,
      speedLimit: true,
      unitsPerSec: 180,
      fadeMs: 120,
    };
    const pacer = new StreamPacer({
      getConfig: () => cfg,
      isReducedMotion: () => false,
      onEmit: (txt) => emissions.push(txt),
    });
    pacer.pushFullText('Animação ');
    pacer.pushFullText('Animação suave');
    await pacer.finish('Animação suave');
    expect(emissions.length).toBeGreaterThanOrEqual(2);
    expect(emissions[emissions.length - 1]).toBe('Animação suave');

    // Reduced motion flushes immediately in a single emission
    const reducedEmissions: string[] = [];
    const reducedPacer = new StreamPacer({
      getConfig: () => cfg,
      isReducedMotion: () => true,
      onEmit: (txt) => reducedEmissions.push(txt),
    });
    reducedPacer.pushFullText('Instantâneo');
    await reducedPacer.finish('Instantâneo');
    expect(reducedEmissions).toEqual(['Instantâneo']);
  });

  test('Conversational settings parser switches stream animation, theme, observability, and detects forge intent', () => {
    const snap = createFallbackSettingsSnapshot();

    const overview = parseConversationalSettingsIntent('mostrar minhas configurações', snap);
    expect(overview?.openOverview).toBe(true);

    const syllable = parseConversationalSettingsIntent(
      'muda a animação de streaming para sílaba por sílaba com 24 un/s',
      snap,
    );
    expect(syllable?.focusSettingId).toBe('experience.stream-animation');
    expect(syllable?.patch?.id).toBe('experience.stream-animation');
    const saVal = syllable?.patch?.value as Record<string, unknown>;
    expect(saVal.mode).toBe('syllable');
    expect(saVal.units_per_sec).toBe(24);
    expect(saVal.speed_limit).toBe(true);

    const instant = parseConversationalSettingsIntent('stream as fast as the token renders', snap);
    expect((instant?.patch?.value as Record<string, unknown>).mode).toBe('instant');

    const day = parseConversationalSettingsIntent('switch to day mode', snap);
    expect(day?.patch?.id).toBe('appearance.theme');
    expect(day?.patch?.value).toBe('day');

    const hideTools = parseConversationalSettingsIntent('hide tool calls', snap);
    expect(hideTools?.patch?.id).toBe('observability.tool-calls');
    expect((hideTools?.patch?.value as Record<string, unknown>).visible).toBe(false);

    const showChildren = parseConversationalSettingsIntent('mostrar meus meeseeks', snap);
    expect(showChildren?.patch?.id).toBe('observability.spawned-children');
    expect((showChildren?.patch?.value as Record<string, unknown>).visible).toBe(true);

    const forge = parseConversationalSettingsIntent('cria uma nova configuração para largura da coluna', snap);
    expect(forge?.wantsForge?.description).toContain('largura da coluna');

    // System context includes active settings & custom prompt_context bindings
    const snapWithCustom = {
      ...snap,
      settings: [
        ...snap.settings,
        {
          source: 'repo' as const,
          overrides_builtin: false,
          definition: {
            schema: 'alex.setting.v1',
            id: 'behavior.concise',
            category: 'custom',
            label: 'Respostas diretas',
            description: 'Controla concisão.',
            control: { kind: 'boolean' as const },
            default: true,
            bindings: [
              { target: 'prompt_context' as const, template: 'Keep replies concise: {{value}}' },
            ],
          },
          value: true,
        },
      ],
    };
    const ctx = buildSettingsSystemContext(snapWithCustom);
    expect(ctx).toContain('experience.stream-animation');
    expect(ctx).toContain('observability.tool-calls');
    expect(ctx).toContain('observability.spawned-children');
    expect(ctx).toContain('alex-settings-forge');
    expect(ctx).toContain('Keep replies concise: true');
  });

  test('SettingControlCard & SettingsOverviewCard validate strictly in catalog and render via SSR', () => {
    const snap = createFallbackSettingsSnapshot();

    const ctrlChannel = createSpecChannel();
    ctrlChannel.apply(settingControlPatches('alex-1', 'experience.stream-animation'));
    const ctrlSpec = ctrlChannel.spec();
    expect(ctrlSpec.elements['setting-control']?.type).toBe('SettingControlCard');
    expect(
      catalog.data.components.SettingControlCard.props.safeParse(
        ctrlSpec.elements['setting-control'].props,
      ).success,
    ).toBe(true);

    const ovChannel = createSpecChannel();
    ovChannel.apply(settingsOverviewPatches('alex-2'));
    const ovSpec = ovChannel.spec();
    expect(ovSpec.elements['settings-overview']?.type).toBe('SettingsOverviewCard');
    expect(
      catalog.data.components.SettingsOverviewCard.props.safeParse(
        ovSpec.elements['settings-overview'].props,
      ).success,
    ).toBe(true);

    const streamEntry = snap.settings.find((s) => s.definition.id === 'experience.stream-animation')!;
    const ctrlHtml = renderToStaticMarkup(
      <SettingControlCardView
        turn="alex-1"
        settingId="experience.stream-animation"
        folded={false}
        entryOverride={streamEntry}
        onChangeValue={() => {}}
        onRevert={() => {}}
        onOpenOverview={() => {}}
      />,
    );
    expect(ctrlHtml).toContain('Animação de streaming');
    expect(ctrlHtml).toContain('Instantâneo');
    expect(ctrlHtml).toContain('Fade suave');
    expect(ctrlHtml).toContain('Palavra por palavra');
    expect(ctrlHtml).toContain('Sílaba por sílaba');
    expect(ctrlHtml).toContain('Caractere por caractere');
    expect(ctrlHtml).toContain('Prévia ao vivo');

    const overviewHtml = renderToStaticMarkup(
      <SettingsOverviewCardView
        turn="alex-2"
        folded={false}
        snapshotOverride={snap.settings}
        onSelectSetting={() => {}}
        onRequestForge={() => {}}
      />,
    );
    expect(overviewHtml).toContain('Ontologia de configurações');
    expect(overviewHtml).toContain('Animação de streaming');
    expect(overviewHtml).toContain('Chamadas de ferramentas');
    expect(overviewHtml).toContain('Filhos paralelos (Meeseeks)');
    expect(overviewHtml).toContain('Criar nova configuração');
  });

  test('Zero permanent settings chrome in TopChrome and Composer', () => {
    const topHtml = renderToStaticMarkup(
      <TopChrome
        runtime={{ state: 'connecting' }}
        started={true}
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
        activeJobsCount={0}
        onToggleJobs={() => {}}
        onOpenIdentity={() => {}}
        allowTechnicalChrome={true}
      />,
    );
    expect(topHtml).not.toContain('theme-sw');
    expect(topHtml).not.toContain('Editor avançado');
    expect(topHtml).not.toContain('Fluxo JSON');

    const composerHtml = renderToStaticMarkup(
      <Composer
        started={true}
        streaming={false}
        generation="gen-1"
        onSend={() => true}
        onStop={() => {}}
        onVoice={() => {}}
        onDictating={() => {}}
        onStartCx={() => {}}
        onOpenConnect={() => {}}
        onReset={() => {}}
      />,
    );
    expect(composerHtml).not.toContain('model-pill');
    expect(composerHtml).not.toContain('Escolher modelo');
  });

  test('Clickable tool calls & spawned Meeseeks children aggregate live SSE events and obey observability settings', () => {
    let calls: LiveToolCallRecord[] = [];
    let children: SpawnedChildRecord[] = [];

    // 1. Standalone tool call starts & finishes
    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'tool_started',
      call_id: 'c1',
      tool: 'read_file',
      args_preview: '{"path":"apps/web/src/App.tsx"}',
      child: null,
    }));
    expect(calls).toHaveLength(1);
    expect(calls[0].status).toBe('running');

    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'tool_finished',
      call_id: 'c1',
      tool: 'read_file',
      ok: true,
      duration_ms: 42,
      output_preview: 'export function App() ...',
      child: null,
    }));
    expect(calls[0].status).toBe('done');
    expect(calls[0].durationMs).toBe(42);

    // 2. Spawned Meeseeks child (OSWorld desktop slot) starts & finishes
    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'tool_started',
      call_id: 'c2',
      tool: 'osworld_prepare_slot',
      args_preview: '{"slot":"slot-1","task":"Open GIMP and export PNG"}',
      child: {
        child_id: 'slot-slot-1',
        label: 'Desktop Slot slot-1',
        kind: 'desktop_slot',
        slot: 'slot-1',
        task_preview: 'Open GIMP and export PNG',
      },
    }));
    expect(children).toHaveLength(1);
    expect(children[0].status).toBe('working');

    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'tool_finished',
      call_id: 'c2',
      tool: 'osworld_prepare_slot',
      ok: true,
      duration_ms: 820,
      output_preview: '{"ready":true}',
      child: {
        child_id: 'slot-slot-1',
        label: 'Desktop Slot slot-1',
        kind: 'desktop_slot',
        slot: 'slot-1',
        task_preview: 'Open GIMP and export PNG',
      },
    }));
    expect(children[0].status).toBe('done');
    expect(children[0].calls).toHaveLength(1);

    const derived = deriveSettingsState(createFallbackSettingsSnapshot());

    // Visible + clickable rendering
    const visibleHtml = renderToStaticMarkup(
      <TurnActivityPanel
        toolCalls={calls}
        spawnedChildren={children}
        toolCallsConfig={derived.toolCalls}
        spawnedChildrenConfig={derived.spawnedChildren}
      />,
    );
    expect(visibleHtml).toContain('Desktop Slot slot-1');
    expect(visibleHtml).toContain('Open GIMP and export PNG');
    expect(visibleHtml).toContain('read_file');
    expect(visibleHtml).toContain('42ms');
    expect(visibleHtml).toContain('aria-expanded="false"');

    // Hidden when observability settings are turned off
    const hiddenHtml = renderToStaticMarkup(
      <TurnActivityPanel
        toolCalls={calls}
        spawnedChildren={children}
        toolCallsConfig={{ ...derived.toolCalls, visible: false }}
        spawnedChildrenConfig={{ ...derived.spawnedChildren, visible: false }}
      />,
    );
    expect(hiddenHtml).toBe('');
  });

  test('Pitstop #5 regressions: zero boot EventSource sockets in settings sync & zero intent-parser hijack on task prompts', () => {
    // 1. startSettingsLiveSync MUST NOT open an EventSource socket (uses GET once + BroadcastChannel)
    let eventSourceCalls = 0;
    const origES = globalThis.EventSource;
    const origFetch = globalThis.fetch;
    try {
      (globalThis as Record<string, unknown>).EventSource = class MockES {
        constructor() {
          eventSourceCalls += 1;
        }
        close() {}
      };
      (globalThis as Record<string, unknown>).fetch = async () =>
        new Response(JSON.stringify(createFallbackSettingsSnapshot()), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      const stop = startSettingsLiveSync();
      expect(eventSourceCalls).toBe(0);
      stop();
    } finally {
      (globalThis as Record<string, unknown>).EventSource = origES;
      (globalThis as Record<string, unknown>).fetch = origFetch;
    }

    // 2. Multi-sentence coaching prompt mentioning "clickable tool calls" MUST reach the LLM (never hijacked)
    const snap = createFallbackSettingsSnapshot();
    const coachingPrompt =
      'Let us test the new Pitstop #5 build thoroughly. First check that clickable tool calls render cleanly when you inspect files. Then verify spawned children show up for desktop slots. Also switch your approach if a task stalls. Report back with evidence.';
    expect(isShortSingleIntentCommand(coachingPrompt)).toBe(false);
    expect(parseConversationalSettingsIntent(coachingPrompt, snap)).toBeNull();
    expect(hasIdentityMutations(parseConversationalIdentityIntent(coachingPrompt, { onboardingActive: false }))).toBe(false);

    // 3. Questions about tool calls or prompts mentioning "name: alex-desktop" MUST NOT hijack or rename Alex
    expect(parseConversationalSettingsIntent('How do clickable tool calls work?', snap)).toBeNull();
    expect(parseConversationalSettingsIntent('Check clickable tool calls on this turn', snap)).toBeNull();

    const mcpPromptShort = 'Verify MCP server name: alex-desktop';
    expect(hasIdentityMutations(parseConversationalIdentityIntent(mcpPromptShort, { onboardingActive: false }))).toBe(false);

    const mcpPromptLong = 'Use the alex-desktop MCP server (name: alex-desktop) to list tasks.\nThen run slot 1.';
    expect(hasIdentityMutations(parseConversationalIdentityIntent(mcpPromptLong, { onboardingActive: false }))).toBe(false);
    expect(hasIdentityMutations(parseConversationalIdentityIntent(mcpPromptLong, { onboardingActive: true }))).toBe(false);

    // 4. Pitstop #5b: long/multi-sentence prompts containing "inspect", "discover", or "investigate"
    //    MUST NOT be hijacked into the Step II SSH Explore card!
    expect(shouldTriggerExploreIntent(coachingPrompt)).toBe(false);
    expect(
      shouldTriggerExploreIntent(
        'Please investigate the OSWorld failure logs and discover why the slot timed out. Then inspect the screenshot and summarize what happened.',
      ),
    ).toBe(false);
    expect(shouldTriggerExploreIntent('inspect the server')).toBe(true);
  });

  test('Sub-Agent Session Drawer renders full live Meeseeks prompt, streamed transcript, reasoning, slot_id, and clickable per-tool calls', () => {
    let calls: LiveToolCallRecord[] = [];
    let children: SpawnedChildRecord[] = [];

    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'child_started',
      child_id: 'subagent-slot1',
      label: 'OSWorld Runner #1',
      kind: 'subagent',
      task: 'Prepare OSWorld slot-1 and export the GIMP image to PNG.',
      slot_id: 'slot-1',
    }));
    expect(children).toHaveLength(1);
    expect(children[0].status).toBe('working');
    expect(children[0].slot).toBe('slot-1');
    expect(children[0].taskPrompt).toContain('Prepare OSWorld slot-1');

    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'child_delta',
      child_id: 'subagent-slot1',
      reasoning_delta: 'Checking paired alex-desktop tools first.',
      text_delta: null,
    }));
    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'child_delta',
      child_id: 'subagent-slot1',
      text_delta: 'Opening GIMP on slot-1…',
      reasoning_delta: null,
    }));

    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'child_tool_started',
      child_id: 'subagent-slot1',
      call_id: 'mc-1',
      tool: 'alex-desktop.desktop_navigate',
      args_preview: '{"slot_id":"slot-1","action":"open_gimp"}',
      slot_id: 'slot-1',
    }));
    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'child_tool_finished',
      child_id: 'subagent-slot1',
      call_id: 'mc-1',
      tool: 'alex-desktop.desktop_navigate',
      ok: true,
      duration_ms: 410,
      output_preview: '{"exported":"/tmp/out.png"}',
      slot_id: 'slot-1',
    }));

    ({ toolCalls: calls, spawnedChildren: children } = applyLiveToolEvent(calls, children, {
      type: 'child_finished',
      child_id: 'subagent-slot1',
      status: 'completed',
      ok: true,
      summary: 'Exported /tmp/out.png cleanly.',
      duration_ms: 1500,
      slot_id: 'slot-1',
    }));

    expect(children[0].status).toBe('done');
    expect(children[0].durationMs).toBe(1500);
    expect(children[0].calls).toHaveLength(1);
    expect(children[0].transcript).toContain('Opening GIMP on slot-1…');
    expect(children[0].reasoning).toContain('Checking paired alex-desktop tools first.');

    const derived = deriveSettingsState(createFallbackSettingsSnapshot());
    const expandedHtml = renderToStaticMarkup(
      <TurnActivityPanel
        toolCalls={calls}
        spawnedChildren={children}
        toolCallsConfig={derived.toolCalls}
        spawnedChildrenConfig={{ ...derived.spawnedChildren, expandByDefault: true }}
      />,
    );
    expect(expandedHtml).toContain('OSWorld Runner #1');
    expect(expandedHtml).toContain('slot-1');
    expect(expandedHtml).toContain('Tarefa / Prompt');
    expect(expandedHtml).toContain('Prepare OSWorld slot-1 and export the GIMP image to PNG.');
    expect(expandedHtml).toContain('Opening GIMP on slot-1…');
    expect(expandedHtml).toContain('Raciocínio do subagente');
    expect(expandedHtml).toContain('Ferramentas executadas (1)');
    expect(expandedHtml).toContain('alex-desktop.desktop_navigate');
    expect(expandedHtml).toContain('/tmp/out.png');
    expect(expandedHtml).toContain('1.5s');
  });
});
