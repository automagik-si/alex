import { describe, expect, test } from 'bun:test';
import { JSONUIProvider } from '@json-render/react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AlexProse, Conversation } from '../src/components/Conversation';
import { shouldOfferStepTwoChip, type AlexTurn } from '../src/flow/useAlex';
import { createAlexRegistry, type AlexActions } from '../src/jsonRender/registry';
import { createMixedResponseStream, createSpecChannel } from '../src/jsonRender/stream';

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
};

const { registry, handlers } = createAlexRegistry(NOOP_ACTIONS);

function relativeLuminance(hex: string): number {
  const clean = hex.replace('#', '');
  const rgb = [0, 2, 4].map((offset) => {
    const c = Number.parseInt(clean.slice(offset, offset + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
}

function contrastRatio(fg: string, bg: string): number {
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

describe('Streamdown smart Generative UI cards (AlexProse)', () => {
  test('renders row-by-row streaming Data Table cards with chrome counters, status badges, and copy control', () => {
    // Row 1 arriving mid-stream
    const row1Stream = [
      '## Exposed tools',
      '',
      '| Tool | Status | Purpose |',
      '| --- | --- | --- |',
      '| `read_file` | OK | Read repository files',
    ].join('\n');

    const html1 = renderToStaticMarkup(<AlexProse text={row1Stream} typing={true} />);
    expect(html1).toContain('data-alex-card="table"');
    expect(html1).toContain('data-cols="3"');
    expect(html1).toContain('data-rows="1"');
    expect(html1).toContain('3 colunas · 1 linha');
    expect(html1).toContain('sd-table-card is-streaming');
    expect(html1).toContain('data-alex-badge="true"');
    expect(html1).toContain('data-tone="ok"');
    expect(html1).toContain('disabled=""');

    // Row 2 + 3 settled
    const settledTable = [
      '## Exposed tools',
      '',
      '| Tool | Status | Purpose |',
      '| --- | --- | --- |',
      '| `read_file` | OK | Read repository files |',
      '| `ssh_probe` | Warning | Read-only host check |',
      '| `vault_write` | Blocked | Requires explicit owner consent |',
    ].join('\n');

    const html2 = renderToStaticMarkup(<AlexProse text={settledTable} typing={false} />);
    expect(html2).toContain('data-cols="3"');
    expect(html2).toContain('data-rows="3"');
    expect(html2).toContain('3 colunas · 3 linhas');
    expect(html2).toContain('data-tone="ok"');
    expect(html2).toContain('data-tone="warn"');
    expect(html2).toContain('data-tone="error"');
    expect(html2).toContain('Copiar');
    expect(html2).not.toContain('sd-table-card is-streaming');
  });

  test('renders elevated Streaming Code cards with language pill, line count, and Copy button', () => {
    const settledCode = [
      '```ts',
      'const status = "ready";',
      'console.log(status);',
      '```',
    ].join('\n');

    const html = renderToStaticMarkup(<AlexProse text={settledCode} typing={false} />);
    expect(html).toContain('data-alex-card="code"');
    expect(html).toContain('data-language="ts"');
    expect(html).toContain('class="sd-lang-pill"');
    expect(html).toContain('2 linhas');
    expect(html).toContain('data-streamdown="code-block-copy-button"');
    expect(html).toContain('const status = &quot;ready&quot;;');

    // Unclosed streaming code fence shows live streaming state
    const streamingCode = ['```bash', 'bun test scripts/'].join('\n');
    const streamingHtml = renderToStaticMarkup(<AlexProse text={streamingCode} typing={true} />);
    expect(streamingHtml).toContain('data-alex-card="code"');
    expect(streamingHtml).toContain('data-language="bash"');
    expect(streamingHtml).toContain('sd-code-card is-streaming');
    expect(streamingHtml).toContain('bun test scripts/');
  });

  test('renders smart Callout cards from tone-prefixed blockquotes and refined quote cards for plain quotes', () => {
    const md = [
      '> [!WARNING]',
      '> Verify read-only credentials before running explore.',
      '',
      '> **Tip:** Keep secrets sealed in Alex Vault.',
      '',
      '> Note: Local runtime is healthy.',
      '',
      '> Simplicity is the ultimate sophistication.',
    ].join('\n');

    const html = renderToStaticMarkup(<AlexProse text={md} typing={false} />);

    expect(html).toContain('data-alex-card="callout"');
    expect(html).toContain('data-callout-tone="warning"');
    expect(html).toContain('Atenção');
    expect(html).toContain('Verify read-only credentials before running explore.');
    expect(html).not.toContain('[!WARNING]');

    expect(html).toContain('data-callout-tone="tip"');
    expect(html).toContain('Dica');
    expect(html).toContain('Keep secrets sealed in Alex Vault.');

    expect(html).toContain('data-callout-tone="note"');
    expect(html).toContain('Nota');
    expect(html).toContain('Local runtime is healthy.');

    expect(html).toContain('data-alex-card="quote"');
    expect(html).toContain('Simplicity is the ultimate sophistication.');
  });

  test('renders GFM task lists as interactive Checklist cards with live progress counter and preserves regular bullet lists', () => {
    const md = [
      '- [x] Install Vercel streamdown',
      '- [x] Style Night & Day WCAG AA cards',
      '- [ ] Verify live dogfooding session',
      '',
      '---',
      '',
      '- Regular editorial bullet',
    ].join('\n');

    const html = renderToStaticMarkup(<AlexProse text={md} typing={false} />);

    expect(html).toContain('data-alex-card="checklist"');
    expect(html).toContain('data-done="2"');
    expect(html).toContain('data-total="3"');
    expect(html).toContain('2/3 concluídas');
    expect(html).toContain('width:67%');
    expect(html).toContain('role="checkbox"');
    expect(html).toContain('aria-checked="true"');
    expect(html).toContain('aria-checked="false"');
    expect(html).toContain('data-alex-divider="true"');
    expect(html).toContain('class="sd-ul"');
    expect(html).toContain('Regular editorial bullet');
  });

  test('renders partial streaming bold without raw ** artifacts', () => {
    const streamingBold = ['## Exposed tools', '', 'Status: **count: 0'].join('\n');
    const html = renderToStaticMarkup(<AlexProse text={streamingBold} typing={true} />);

    expect(html).toContain('class="prose is-typing"');
    expect(html).toContain('data-streamdown="strong"');
    expect(html).toContain('count: 0');
    expect(html).not.toContain('**count: 0');
  });

  test('upgrades standalone ```metrics and ```card fences inside AlexProse into tactile cards', () => {
    const md = [
      '```metrics',
      'title: Runtime snapshot',
      'badge: Live',
      'Exposed tools: 0',
      'TTFT: 120 ms',
      '```',
      '',
      '```card',
      'title: Vault Guard',
      'tone: tip',
      'badge: Verified',
      'Suite: alex-pqc-v1',
      '```',
    ].join('\n');

    const html = renderToStaticMarkup(<AlexProse text={md} typing={false} />);
    expect(html).toContain('data-alex-card="metrics"');
    expect(html).toContain('Runtime snapshot');
    expect(html).toContain('120');
    expect(html).toContain('ms');
    expect(html).toContain('data-alex-card="info"');
    expect(html).toContain('Vault Guard');
    expect(html).toContain('alex-pqc-v1');
  });
});

describe('Incremental JSON-Render mixed stream splitting (json-render, spec, card, metrics)', () => {
  test('splits fenced ```json-render RFC 6902 patches from Markdown prose incrementally without leaking raw JSON', () => {
    const stream = createMixedResponseStream(createSpecChannel());

    const fullPayload = [
      '## Exposed tools',
      '',
      'Currently **count: 0** external tools.',
      '',
      '```json-render',
      '{"op":"add","path":"/elements/root","value":{"type":"Stack","props":{},"children":[]}}',
      '{"op":"add","path":"/root","value":"root"}',
      '{"op":"add","path":"/elements/receipt","value":{"type":"RuntimeReceipt","props":{"label":"Tools","value":"0 active","mark":null,"open":true},"children":[]}}',
      '{"op":"add","path":"/elements/root/children/-","value":"receipt"}',
      '```',
      '',
      'Ready whenever you need me.',
    ].join('\n');

    let sawLiveSpecDuringStreaming = false;
    let totalAppliedPatches = 0;

    for (let i = 0; i < fullPayload.length; i += 7) {
      const update = stream.push(fullPayload.slice(i, i + 7));
      totalAppliedPatches += update.newPatches.length;

      expect(update.prose).not.toContain('```json-render');
      expect(update.prose).not.toContain('"op":"add"');
      expect(update.prose).not.toContain('/elements/receipt');

      if (update.spec && update.spec.elements.receipt) {
        sawLiveSpecDuringStreaming = true;
      }
    }

    const settled = stream.flush();
    totalAppliedPatches += settled.newPatches.length;

    expect(sawLiveSpecDuringStreaming).toBe(true);
    expect(totalAppliedPatches).toBe(4);
    expect(settled.hasPatches).toBe(true);
    expect(settled.prose.trim()).toContain('## Exposed tools');
    expect(settled.prose.trim()).toContain('Ready whenever you need me.');
    expect(settled.prose).not.toContain('```json-render');
    expect(settled.spec?.root).toBe('root');
    expect(settled.spec?.elements.receipt?.props.value).toBe('0 active');

    const turn: AlexTurn = {
      id: 'alex-1',
      role: 'alex',
      wait: null,
      prose: settled.prose.trim(),
      typing: false,
      spec: settled.spec,
      drawing: false,
      meta: ['Motor · gen-1', 'alex'],
    };

    const html = renderToStaticMarkup(
      <JSONUIProvider registry={registry} handlers={handlers}>
        <Conversation turns={[turn]} registry={registry} identityName="Alex Hands" />
      </JSONUIProvider>,
    );

    expect(html).toContain('Exposed tools');
    expect(html).toContain('0 active');
    expect(html).toContain('class="receipt is-open"');
    expect(html).not.toContain('"op":"add"');
  });

  test('streams ```metrics and ```card fences live into @json-render MetricGridCard & InfoCard without leaking raw JSON into prose', () => {
    const stream = createMixedResponseStream(createSpecChannel());

    const payload = [
      'Here is your live overview:',
      '',
      '```metrics',
      'title: Alex Hands Runtime',
      'badge: Live',
      'Exposed tools: 0',
      'Latency: 42 ms',
      'KV cache: 94%',
      '```',
      '',
      '```card',
      '{',
      '  "eyebrow": "Security",',
      '  "title": "Read-only Sandbox",',
      '  "tone": "tip",',
      '  "badge": "Verified",',
      '  "body": "No host secrets are exposed in chat.",',
      '  "fields": [{"label": "Vault", "value": "alex-pqc-v1"}, {"label": "Mode", "value": "Read-only"}],',
      '  "items": [{"label": "SSH key isolated", "done": true}, {"label": "Tool guard active", "done": true}]',
      '}',
      '```',
      '',
      'Let me know what to inspect next.',
    ].join('\n');

    let sawIncrementalMetricCount = 0;

    for (let i = 0; i < payload.length; i += 6) {
      const update = stream.push(payload.slice(i, i + 6));
      expect(update.prose).not.toContain('```metrics');
      expect(update.prose).not.toContain('```card');
      expect(update.prose).not.toContain('"eyebrow"');
      expect(update.prose).not.toContain('alex-pqc-v1');

      const m = update.spec?.elements['gen-metrics-1'];
      if (m && Array.isArray(m.props.items) && m.props.items.length === 1) {
        sawIncrementalMetricCount = 1;
      }
    }

    const settled = stream.flush();
    expect(sawIncrementalMetricCount).toBe(1);
    expect(settled.prose.trim()).toBe('Here is your live overview:\n\nLet me know what to inspect next.');
    expect(settled.spec?.elements['gen-metrics-1']?.type).toBe('MetricGridCard');
    expect(settled.spec?.elements['gen-card-2']?.type).toBe('InfoCard');

    const turn: AlexTurn = {
      id: 'alex-2',
      role: 'alex',
      wait: null,
      prose: settled.prose.trim(),
      typing: false,
      spec: settled.spec,
      drawing: false,
      meta: ['Motor · gen-1', 'alex'],
    };

    const html = renderToStaticMarkup(
      <JSONUIProvider registry={registry} handlers={handlers}>
        <Conversation turns={[turn]} registry={registry} identityName="Alex Hands" />
      </JSONUIProvider>,
    );

    expect(html).toContain('data-alex-card="metrics"');
    expect(html).toContain('Alex Hands Runtime');
    expect(html).toContain('42');
    expect(html).toContain('ms');
    expect(html).toContain('94');
    expect(html).toContain('data-alex-card="info"');
    expect(html).toContain('Read-only Sandbox');
    expect(html).toContain('alex-pqc-v1');
    expect(html).toContain('SSH key isolated');
    expect(html).not.toContain('```metrics');
    expect(html).not.toContain('```card');
  });

  test('supports fenced ```spec blocks and bare top-level RFC 6902 JSONL patch lines', () => {
    const specFenceStream = createMixedResponseStream();
    const specPayload = [
      'Summary before card.',
      '```spec',
      '{"op":"add","path":"/elements/root","value":{"type":"Stack","props":{},"children":["k1"]}}',
      '{"op":"add","path":"/elements/k1","value":{"type":"Kicker","props":{"label":"Live status","tone":"start"},"children":[]}}',
      '{"op":"add","path":"/root","value":"root"}',
      '```',
    ].join('\n');

    for (let i = 0; i < specPayload.length; i += 5) {
      const u = specFenceStream.push(specPayload.slice(i, i + 5));
      expect(u.prose).not.toContain('```spec');
      expect(u.prose).not.toContain('"op":"add"');
    }
    const specFinal = specFenceStream.flush();
    expect(specFinal.prose.trim()).toBe('Summary before card.');
    expect(specFinal.spec?.elements.k1?.props.label).toBe('Live status');

    const bareStream = createMixedResponseStream();
    const barePayload = [
      'Here is your live receipt:',
      '{"op":"add","path":"/elements/root","value":{"type":"Stack","props":{},"children":["r1"]}}',
      '{"op":"add","path":"/elements/r1","value":{"type":"RuntimeReceipt","props":{"label":"Vault","value":"Sealed","mark":null,"open":true},"children":[]}}',
      '{"op":"add","path":"/root","value":"root"}',
    ].join('\n');

    for (let i = 0; i < barePayload.length; i += 4) {
      const u = bareStream.push(barePayload.slice(i, i + 4));
      expect(u.prose).not.toContain('"op":"add"');
      expect(u.prose).not.toContain('/elements/r1');
    }
    const bareFinal = bareStream.flush();
    expect(bareFinal.prose.trim()).toBe('Here is your live receipt:');
    expect(bareFinal.spec?.root).toBe('root');
    expect(bareFinal.spec?.elements.r1?.props.value).toBe('Sealed');
  });

  test('preserves normal fenced JSON/TS code blocks verbatim without hijacking RFC 6902 examples', () => {
    const stream = createMixedResponseStream();
    const payload = [
      'Example RFC 6902 patch in documentation:',
      '',
      '```json',
      '{"op":"add","path":"/elements/root","value":{"type":"Stack","props":{},"children":[]}}',
      '{"op":"add","path":"/root","value":"root"}',
      '```',
    ].join('\n');

    for (let i = 0; i < payload.length; i += 6) {
      stream.push(payload.slice(i, i + 6));
    }
    const final = stream.flush();

    expect(final.hasPatches).toBe(false);
    expect(final.spec).toBeNull();
    expect(final.prose).toContain('```json');
    expect(final.prose).toContain('{"op":"add","path":"/root","value":"root"}');
  });

  test('safely ignores malformed JSON lines inside ```json-render without crashing or leaking into prose', () => {
    const stream = createMixedResponseStream();
    const payload = [
      'Safe prose line.',
      '```json-render',
      '{not valid json}',
      '{"op":"add","path":"/elements/root","value":{"type":"Stack","props":{},"children":[]}}',
      '{"op":"add","path":"/root","value":"root"}',
      '```',
    ].join('\n');

    stream.push(payload);
    const final = stream.flush();

    expect(final.prose.trim()).toBe('Safe prose line.');
    expect(final.prose).not.toContain('{not valid json}');
    expect(final.spec?.root).toBe('root');
  });
});

describe('WCAG 2.2 AA contrast verification for Streamdown & Generative Card tokens', () => {
  test('Night and Day card ink tokens exceed WCAG 2.2 AA (>= 4.5:1) against card surfaces', () => {
    const nightSurface = '#181614';
    const nightSurface2 = '#1f1c19';
    for (const fg of ['#ebe6da', '#b1a899', '#d9b45a', '#9cc5a1', '#8aa7c8', '#e2a650', '#e08a72']) {
      expect(contrastRatio(fg, nightSurface)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(fg, nightSurface2)).toBeGreaterThanOrEqual(4.5);
    }

    const daySurface = '#f8f1e3';
    const daySurface2 = '#fbf6ec';
    for (const fg of ['#221911', '#5a4633', '#7a5712', '#35593c', '#1c4b68', '#9a5a0c', '#9b3320']) {
      expect(contrastRatio(fg, daySurface)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(fg, daySurface2)).toBeGreaterThanOrEqual(4.5);
    }
  });
});

describe('Step II fallback chip gating (no stale chips on normal chat)', () => {
  test('never attaches Step II chip once Step II was skipped, completed, or is open', () => {
    expect(shouldOfferStepTwoChip('Abrir Passo II', 'later')).toBe(false);
    expect(shouldOfferStepTwoChip('Open step 2', 'done')).toBe(false);
    expect(shouldOfferStepTwoChip('connect my github', 'open')).toBe(false);
    expect(shouldOfferStepTwoChip('conectar somente leitura', 'done')).toBe(false);
  });

  test('never attaches Step II chip on normal technical chat turns even when stepTwo is none', () => {
    expect(shouldOfferStepTwoChip('What tools are exposed right now?', 'none')).toBe(false);
    expect(shouldOfferStepTwoChip('Which repos are connected?', 'none')).toBe(false);
    expect(shouldOfferStepTwoChip('How does vault encryption protect secrets in .env?', 'none')).toBe(false);
    expect(shouldOfferStepTwoChip('Show me the connection status table', 'none')).toBe(false);
  });

  test('never overwrites a streamed jsonRender spec or active onboarding with a Step II chip', () => {
    expect(shouldOfferStepTwoChip('Abrir Passo II', 'none', { hasStreamedSpec: true })).toBe(false);
    expect(shouldOfferStepTwoChip('open step 2', 'none', { onboardingActive: true })).toBe(false);
  });

  test('offers Step II chip only on explicit Step II / connect source requests while stepTwo is none', () => {
    expect(shouldOfferStepTwoChip('Abrir Passo II', 'none')).toBe(true);
    expect(shouldOfferStepTwoChip('Please open step 2', 'none')).toBe(true);
    expect(shouldOfferStepTwoChip('Quero conectar meu servidor', 'none')).toBe(true);
    expect(shouldOfferStepTwoChip('Connect my GitHub repo', 'none')).toBe(true);
  });
});
