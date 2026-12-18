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

describe('Streamdown Markdown rendering in Conversation / AlexProse', () => {
  test('renders headings, bold, inline code, GFM tables, lists, blockquotes, and fenced code blocks when settled (isAnimating=false)', () => {
    const markdown = [
      '## Exposed tools',
      '',
      'Active count: **count: 0** via `alex-hands`.',
      '',
      '| Tool | Purpose |',
      '| --- | --- |',
      '| `read_file` | Read repository files |',
      '| `run_tests` | Execute local test suite |',
      '',
      '- Read-only by default',
      '- Zero secrets in chat context',
      '',
      '> Calmly verified from live runtime.',
      '',
      '```ts',
      'const status = "ready";',
      'console.log(status);',
      '```',
    ].join('\n');

    const html = renderToStaticMarkup(<AlexProse text={markdown} typing={false} />);

    expect(html).toContain('class="prose"');
    expect(html).toContain('alex-streamdown');
    expect(html).toContain('<h2');
    expect(html).toContain('data-streamdown="heading-2"');
    expect(html).toContain('Exposed tools');
    expect(html).toContain('data-streamdown="strong"');
    expect(html).toContain('count: 0');
    expect(html).not.toContain('**count: 0**');
    expect(html).toContain('data-streamdown="inline-code"');
    expect(html).toContain('alex-hands');
    expect(html).toContain('<table');
    expect(html).toContain('data-streamdown="table"');
    expect(html).toContain('<th');
    expect(html).toContain('Tool');
    expect(html).toContain('Purpose');
    expect(html).toContain('<td');
    expect(html).toContain('read_file');
    expect(html).toContain('Read repository files');
    expect(html).toContain('<ul');
    expect(html).toContain('<blockquote');
    expect(html).toContain('data-streamdown="code-block"');
    expect(html).toContain('data-language="ts"');
    expect(html).toContain('const status = &quot;ready&quot;;');
  });

  test('renders partial streaming Markdown (isAnimating=true) without raw partial bold or table pipe artifacts', () => {
    // 1) Active trailing unclosed bold token is auto-completed by Streamdown's remend
    const streamingBold = ['## Exposed tools', '', 'Status: **count: 0'].join('\n');
    const boldHtml = renderToStaticMarkup(<AlexProse text={streamingBold} typing={true} />);

    expect(boldHtml).toContain('class="prose is-typing"');
    expect(boldHtml).toContain('<h2');
    expect(boldHtml).toContain('Exposed tools');
    expect(boldHtml).toContain('data-streamdown="strong"');
    expect(boldHtml).toContain('count: 0');
    expect(boldHtml).not.toContain('**count: 0');

    // 2) Active trailing partial GFM table row renders cleanly as a structured table
    const streamingTable = [
      '## Exposed tools',
      '',
      'Status: **count: 0**',
      '',
      '| Tool | Purpose |',
      '| --- | --- |',
      '| `read_file` | Read files',
    ].join('\n');
    const tableHtml = renderToStaticMarkup(<AlexProse text={streamingTable} typing={true} />);

    expect(tableHtml).toContain('class="prose is-typing"');
    expect(tableHtml).toContain('data-streamdown="strong"');
    expect(tableHtml).toContain('<table');
    expect(tableHtml).toContain('data-streamdown="table-header-cell"');
    expect(tableHtml).toContain('read_file');
    expect(tableHtml).toContain('Read files');
  });
});

describe('Incremental JSON-Render mixed stream splitting', () => {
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

    // Feed in tiny 7-character chunks to stress partial fences and partial JSON lines
    let sawLiveSpecDuringStreaming = false;
    let totalAppliedPatches = 0;

    for (let i = 0; i < fullPayload.length; i += 7) {
      const chunk = fullPayload.slice(i, i + 7);
      const update = stream.push(chunk);
      totalAppliedPatches += update.newPatches.length;

      // Raw fence opener and JSON patch lines must NEVER leak into prose at any intermediate chunk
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
    expect(settled.prose.trim()).toContain('Currently **count: 0** external tools.');
    expect(settled.prose.trim()).toContain('Ready whenever you need me.');
    expect(settled.prose).not.toContain('```json-render');
    expect(settled.prose).not.toContain('"op":"add"');
    expect(settled.spec).not.toBeNull();
    expect(settled.spec?.root).toBe('root');
    expect(settled.spec?.elements.receipt?.type).toBe('RuntimeReceipt');
    expect(settled.spec?.elements.receipt?.props.value).toBe('0 active');

    // Verify both Streamdown prose AND @json-render/react card render together in Conversation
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
    expect(html).toContain('data-streamdown="strong"');
    expect(html).toContain('0 active');
    expect(html).toContain('class="receipt is-open"');
    expect(html).not.toContain('"op":"add"');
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

    // Bare top-level RFC 6902 JSONL lines (including trailing line without \n)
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
