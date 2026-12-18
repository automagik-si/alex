import { afterEach, describe, expect, test } from 'bun:test';
import { Renderer, JSONUIProvider } from '@json-render/react';
import { renderToStaticMarkup } from 'react-dom/server';
import { Conversation } from '../src/components/Conversation';
import { CardProseBlocks, DynamicCardView } from '../src/components/DynamicCardView';
import type { AlexTurn } from '../src/flow/useAlex';
import { catalog } from '../src/jsonRender/catalog';
import { createAlexRegistry, type AlexActions } from '../src/jsonRender/registry';
import { createMixedResponseStream } from '../src/jsonRender/stream';
import {
  BUILTIN_CARD_TEMPLATES,
  CARD_SCHEMA_V1,
  CARDS_SNAPSHOT_SCHEMA_V1,
  evaluateChecklistChecked,
  interpolateTemplate,
  lookupCardEntry,
  parseCardFences,
  resetCardsStore,
  resolveDataPath,
  setCardsSnapshot,
  type CardTemplate,
} from '../src/lib/cardsApi';

const NOOP_ACTIONS: AlexActions = {
  choosePurpose: () => {},
  chooseOrigin: () => {},
  startOver: () => {},
  openConnect: () => {},
  runExplore: () => {},
  finishConnect: () => {},
  tunePlugins: async () => {},
  startSshExplore: () => {},
  confirmDiscovered: () => {},
  sealIntoVault: () => {},
  openManualWizard: () => {},
  skipConnectCard: () => {},
  selectOnboardingStep: () => {},
  applyOnboardingName: () => {},
  previewOnboardingPalette: () => {},
  applyOnboardingPalette: () => {},
  applyOnboardingPet: () => {},
  applyOnboardingVoice: () => {},
  commitOnboardingIdentity: () => {},
  revertOnboardingIdentity: () => {},
  skipOnboardingStep: () => {},
  openAdvancedIdentity: () => {},
  triggerCardAction: () => {},
};

const CUSTOM_DEPLOY_CARD: CardTemplate = {
  schema: CARD_SCHEMA_V1,
  id: 'release-gate',
  title: 'Release {{service}} ({{env}})',
  description: 'Summary: {{note}}',
  tone: 'success',
  layout: [
    {
      type: 'badges',
      items: [{ label: '{{status}}', tone: 'success' }],
      items_key: 'tags',
    },
    {
      type: 'metrics',
      title: 'Telemetry',
      items: [
        { label: 'P95', value: '{{metrics.p95}}', unit: 'ms', delta: '{{metrics.delta}}', tone: 'info' },
      ],
    },
    {
      type: 'fields',
      title: 'Metadata',
      items: [{ label: 'Commit', value: '{{sha}}', mono: true }],
    },
    {
      type: 'checklist',
      title: 'Checks',
      items: [{ label: 'Tests passed', checked: '{{checks.tests}}', detail: '{{checks.detail}}' }],
      items_key: 'extra_checks',
    },
    {
      type: 'table',
      title: 'Targets',
      columns: [
        { key: 'node', label: 'Node', align: 'left' },
        { key: 'state', label: 'State', align: 'right' },
      ],
      rows_key: 'targets',
    },
  ],
  actions: [
    {
      label: 'Promote {{service}}',
      prompt: 'Promote {{service}} to {{env}}',
      intent: 'release.promote',
      tone: 'success',
    },
  ],
};

afterEach(() => {
  resetCardsStore();
});

describe('Declarative repo-backed Generative UI cards (alex.card.v1)', () => {
  test('interpolateTemplate and resolveDataPath block prototype pollution safely', () => {
    const data = {
      service: 'alex-serve',
      nested: { region: 'sa-east-1', count: 4 },
    };
    expect(interpolateTemplate('Deploy {{service}} to {{nested.region}} ({{nested.count}})', data)).toBe(
      'Deploy alex-serve to sa-east-1 (4)',
    );
    expect(interpolateTemplate('Missing {{nope}} ok', data)).toBe('Missing  ok');
    expect(resolveDataPath(data, '__proto__.polluted')).toBeUndefined();
    expect(resolveDataPath(data, 'constructor.name')).toBeUndefined();
    expect(resolveDataPath(data, 'nested.prototype.x')).toBeUndefined();
    expect(interpolateTemplate('{{__proto__.toString}} {{constructor.name}}', data)).toBe(' ');

    expect(evaluateChecklistChecked(true, data)).toBe(true);
    expect(evaluateChecklistChecked('{{nested.count}}', { nested: { count: 'done' } })).toBe(true);
    expect(evaluateChecklistChecked('{{nested.count}}', { nested: { count: 'false' } })).toBe(false);
  });

  test('renders built-in templates and dynamically loaded repo templates via store lookup', () => {
    expect(BUILTIN_CARD_TEMPLATES.map((t) => t.id)).toEqual([
      'decision-desk',
      'training-receipt',
      'desktop-slot',
      'status-summary',
    ]);

    const builtinHtml = renderToStaticMarkup(
      <DynamicCardView
        templateId="status-summary"
        data={{
          title: 'Cluster Status',
          summary: 'All core loops nominal',
          health: 'Healthy',
          uptime: '99.98%',
          active_jobs: 2,
          environment: 'ryzen-prod',
          commit: '6674662',
          services: [{ service: 'alex-serve', status: 'ok', latency: '11ms' }],
          badges: ['wcag-aa', 'zero-bloat'],
        }}
      />,
    );
    expect(builtinHtml).toContain('Cluster Status');
    expect(builtinHtml).toContain('alex-serve');
    expect(builtinHtml).toContain('11ms');
    expect(builtinHtml).toContain('wcag-aa');
    expect(builtinHtml).toContain('data-card-id="status-summary"');
    expect(builtinHtml).toContain('data-card-source="builtin"');

    // Before snapshot arrives, custom repo card is not in store
    expect(lookupCardEntry('release-gate')).toBeNull();

    // After GET /_alex/cards populates store, custom repo card resolves immediately
    setCardsSnapshot({
      schema: CARDS_SNAPSHOT_SCHEMA_V1,
      cards: [
        ...BUILTIN_CARD_TEMPLATES.map((template) => ({
          source: 'builtin' as const,
          overrides_builtin: false,
          template,
        })),
        {
          source: 'repo',
          overrides_builtin: false,
          template: CUSTOM_DEPLOY_CARD,
        },
      ],
      head_sha: 'deadbeef',
      commit_count: 2,
    });

    expect(lookupCardEntry('release-gate')?.source).toBe('repo');

    const repoHtml = renderToStaticMarkup(
      <DynamicCardView
        templateId="release-gate"
        data={{
          service: 'alex-web',
          env: 'staging',
          note: 'Zero core crate diffs',
          status: 'Ready',
          tags: [{ label: 'canary', tone: 'info' }],
          metrics: { p95: 42, delta: '-8%' },
          sha: 'abc1234',
          checks: { tests: true, detail: '131/131 green' },
          extra_checks: [{ label: 'WCAG AA verified', checked: true }],
          targets: [{ node: 'hx470', state: 'synced' }],
        }}
      />,
    );
    expect(repoHtml).toContain('Release alex-web (staging)');
    expect(repoHtml).toContain('data-card-source="repo"');
    expect(repoHtml).toContain('42');
    expect(repoHtml).toContain('131/131 green');
    expect(repoHtml).toContain('WCAG AA verified');
    expect(repoHtml).toContain('hx470');
    expect(repoHtml).toContain('Promote alex-web');
  });

  test('strictly escapes XSS payloads in every interpolated data slot (zero raw HTML injection)', () => {
    const xss = '<script>alert("xss")</script><img src=x onerror=alert(1)>';
    const attrBreakout = '" onclick="alert(2)';

    const html = renderToStaticMarkup(
      <DynamicCardView
        templateId="release-gate"
        template={CUSTOM_DEPLOY_CARD}
        data={{
          service: xss,
          env: attrBreakout,
          note: xss,
          status: xss,
          tags: [xss],
          metrics: { p95: xss, delta: xss },
          sha: xss,
          checks: { tests: true, detail: xss },
          extra_checks: [{ label: xss, checked: true, detail: attrBreakout }],
          targets: [{ node: xss, state: attrBreakout }],
        }}
      />,
    );

    // Must NEVER emit raw unescaped script tags, img tags, or event-handler attributes
    expect(html).not.toContain('<script>');
    expect(html).not.toContain('<img ');
    expect(html).not.toContain('<img\t');
    expect(html).not.toContain('onclick="alert(2)"');
    // Must contain HTML-escaped plain text representation
    expect(html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).toContain('&quot; onclick=&quot;alert(2)');
  });

  test('parses ```card:<id> fences in assistant prose and degrades malformed JSON safely', () => {
    const prose = [
      'Here is your receipt:',
      '',
      '```card:training-receipt',
      JSON.stringify({
        title: 'VoxCPM2 LoRA v3',
        summary: '48 kHz clean voice adapter',
        loss: '0.184',
        loss_delta: '-14%',
        steps: 800,
        duration: '6m 12s',
        model: 'openbmb/VoxCPM2',
        adapter_sha: '9f8e7d6c',
        dataset: 'guided-60',
        tags: ['48khz', 'verified'],
      }),
      '```',
      '',
      'Malformed fence stays safe text:',
      '```card:status-summary',
      '{ not valid json',
      '```',
    ].join('\n');

    const segments = parseCardFences(prose);
    const cardSegments = segments.filter((s) => s.type === 'card');
    expect(cardSegments).toHaveLength(1);
    expect(cardSegments[0]?.templateId).toBe('training-receipt');

    const html = renderToStaticMarkup(<CardProseBlocks text={prose} />);
    expect(html).toContain('VoxCPM2 LoRA v3');
    expect(html).toContain('0.184');
    expect(html).toContain('9f8e7d6c');
    expect(html).toContain('{ not valid json');
  });

  test('DynamicCard is registered in jsonRender catalog & registry and validates templateId slugs', () => {
    const schema = catalog.data.components.DynamicCard.props;
    expect(schema.safeParse({ templateId: 'decision-desk', data: { title: 'Go' } }).success).toBe(true);
    expect(schema.safeParse({ templateId: '../etc/passwd' }).success).toBe(false);
    expect(schema.safeParse({ templateId: 'UpperCase' }).success).toBe(false);

    const made = createAlexRegistry(NOOP_ACTIONS);
    const spec = {
      root: 'root',
      elements: {
        root: {
          type: 'Stack',
          props: {},
          children: ['card1'],
        },
        card1: {
          type: 'DynamicCard',
          props: {
            templateId: 'decision-desk',
            data: {
              id: 'DEC-42',
              title: 'Adopt alex.card.v1',
              summary: 'Declarative repo-backed cards',
              status: 'Open',
              priority: 'P1',
              recommendation: 'Ship PR to dev',
              owner: 'Felipe',
              impact: 'Zero Core bloat',
              criteria: [{ label: 'Zero XSS', checked: true }],
            },
          },
        },
      },
    };

    const html = renderToStaticMarkup(
      <JSONUIProvider registry={made.registry} handlers={made.handlers(() => undefined, () => ({}))}>
        <Renderer spec={spec} registry={made.registry} />
      </JSONUIProvider>,
    );

    expect(html).toContain('Adopt alex.card.v1');
    expect(html).toContain('Ship PR to dev');
    expect(html).toContain('Zero XSS');
    expect(html).toContain('Approve');
  });

  test('unknown template ID renders calm escaped fallback card', () => {
    const html = renderToStaticMarkup(
      <DynamicCardView
        templateId="missing-card"
        data={{ note: '<script>nope()</script>' }}
      />,
    );
    expect(html).toContain('missing-card');
    expect(html).toContain('unknown template');
    expect(html).toContain('&lt;script&gt;nope()&lt;/script&gt;');
    expect(html).not.toContain('<script>');
  });

  test('coexists with Streamdown cards and live jsonRender streaming in the same turn', () => {
    const stream = createMixedResponseStream();
    const payload = [
      '| Service | Status |',
      '| --- | --- |',
      '| `alex-serve` | OK |',
      '',
      '```card:status-summary',
      JSON.stringify({
        title: 'Repo Card Live',
        summary: 'Rendered alongside Streamdown',
        health: 'Healthy',
        uptime: '99.99%',
        active_jobs: 1,
        environment: 'dev',
        commit: 'ccc35c6',
      }),
      '```',
      '',
      '```metrics',
      'title: Streamed Telemetry',
      'Latency: 14 ms',
      '```',
    ].join('\n');

    for (let i = 0; i < payload.length; i += 7) {
      stream.push(payload.slice(i, i + 7));
    }
    const settled = stream.flush();

    // ```card:<id> stays in prose for CardProseBlocks while ```metrics streams into spec
    expect(settled.prose).toContain('```card:status-summary');
    expect(settled.prose).not.toContain('```metrics');
    expect(settled.spec?.root).toBe('root');

    const made = createAlexRegistry(NOOP_ACTIONS);
    const turn: AlexTurn = {
      id: 'alex-interop-1',
      role: 'alex',
      prose: settled.prose.trim(),
      typing: false,
      wait: null,
      spec: settled.spec,
      drawing: false,
      meta: [],
    };

    const html = renderToStaticMarkup(
      <JSONUIProvider registry={made.registry} handlers={made.handlers(() => undefined, () => ({}))}>
        <Conversation turns={[turn]} registry={made.registry} />
      </JSONUIProvider>,
    );

    // PR #173 Streamdown table card
    expect(html).toContain('data-alex-card="table"');
    expect(html).toContain('alex-serve');
    // PR #174 Declarative card:<id>
    expect(html).toContain('data-card-id="status-summary"');
    expect(html).toContain('Repo Card Live');
    // PR #173 Live streamed MetricGridCard in jsonRender spec
    expect(html).toContain('Streamed Telemetry');
    expect(html).toContain('14');
  });
});
