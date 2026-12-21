import { describe, expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { TrainerSetupCardView } from '../src/components/TrainerSetupCard';
import { getPurpose, isWired, PURPOSE_IDS, PURPOSES, WIRED_PURPOSES } from '../src/data/purposes';
import { catalog } from '../src/jsonRender/catalog';
import {
  explorePathsPatches,
  purposeChoicesPatches,
  receiptOpenPatches,
  trainerActiveActionsPatches,
  trainerSetupConfirmPatches,
  trainerSetupDraftPatches,
  trainerSetupPatches,
} from '../src/jsonRender/specs';
import { createSpecChannel } from '../src/jsonRender/stream';
import { contrastRatio } from '../src/lib/identityApi';
import {
  TRAINER_LOOP_MODES,
  TRAINER_PLUGIN_PRESETS,
  applyTrainerSelection,
  buildTrainerSystemContext,
  createInitialTrainerConfig,
  formatTrainerConfirmationCopy,
  formatTrainerReceipt,
  normalizePluginSlug,
} from '../src/lib/trainerPurpose';

describe('Trainer Purpose — first-class purpose, Her-style setup card & LLM context', () => {
  test('trainer appears in PURPOSES and is wired as a first-class purpose', () => {
    expect(PURPOSES.length).toBe(5);
    expect(PURPOSE_IDS).toContain('trainer');
    expect(WIRED_PURPOSES).toContain('trainer');
    expect(isWired('trainer')).toBe(true);

    const trainer = getPurpose('trainer');
    expect(trainer).toBeDefined();
    expect(trainer?.label).toBe('Trainer');
    expect(trainer?.whisper.toLowerCase()).toContain('plugins');
    expect(trainer?.whisper.toLowerCase()).toContain('benchmarks');
    expect(trainer?.whisper.toLowerCase()).toContain('trajetórias');

    // Included in conversational PurposeChoices & wired explorePaths chips
    const choicesChannel = createSpecChannel();
    choicesChannel.apply(purposeChoicesPatches());
    const choicesSpec = choicesChannel.spec();
    expect(choicesSpec.elements['p-trainer']?.type).toBe('PurposeChip');
    expect(choicesSpec.elements['p-trainer']?.props.purpose).toBe('trainer');
    expect(choicesSpec.elements['p-trainer']?.props.label).toBe('Trainer');

    const chipParsed = catalog.data.components.PurposeChip.props.safeParse(
      choicesSpec.elements['p-trainer'].props,
    );
    expect(chipParsed.success).toBe(true);

    const exploreChannel = createSpecChannel();
    exploreChannel.apply(explorePathsPatches());
    expect(exploreChannel.spec().elements['p-trainer']?.props.purpose).toBe('trainer');
  });

  test('TrainerSetupCard renders cleanly with target plugin presets, custom slug, loop modes & hygiene rules', () => {
    const html = renderToStaticMarkup(
      <TrainerSetupCardView
        turn="alex-1"
        pluginSlug="hands"
        customPluginSlug=""
        loopMode="benchmark_gym"
        settled="open"
        folded={false}
        onConfirm={() => {}}
      />,
    );

    expect(html).toContain('Modo Trainer');
    expect(html).toContain('Hands · Desktop Control');
    expect(html).toContain('Voice');
    expect(html).toContain('DataGuard');
    expect(html).toContain('Workflow');
    expect(html).toContain('Benchmark Gym');
    expect(html).toContain('Live Shadow / Dogfood');
    expect(html).toContain('Dataset Curation');
    expect(html).toContain('OSWorld-MCP');
    expect(html).toContain('gui_only');
    expect(html).toContain('gui_ax');
    expect(html).toContain('hybrid');
    expect(html).toContain('Iniciar ciclo · hands');
    expect(html).toContain('role="radiogroup"');
    expect(html).toContain('aria-checked="true"');

    // Custom plugin slug and dataset_curation mode render cleanly
    const customHtml = renderToStaticMarkup(
      <TrainerSetupCardView
        turn="alex-2"
        pluginSlug="browser-use"
        customPluginSlug="browser-use"
        loopMode="dataset_curation"
        settled="open"
        folded={false}
        onConfirm={() => {}}
      />,
    );
    expect(customHtml).toContain('browser-use');
    expect(customHtml).toContain('Iniciar ciclo · browser-use');
    expect(customHtml).toContain('Dataset Curation');
  });

  test('RFC 6902 Trainer patches mount, update draft, validate strictly in catalog, and fold into a receipt', () => {
    const initial = createInitialTrainerConfig({ active: true });
    const channel = createSpecChannel();
    channel.apply(trainerSetupPatches('alex-10', initial));

    let spec = channel.spec();
    expect(spec.root).toBe('root');
    expect(spec.elements['trainer-setup']?.type).toBe('TrainerSetupCard');
    expect(spec.elements['trainer-setup']?.props.pluginSlug).toBe('hands');
    expect(spec.elements['trainer-setup']?.props.loopMode).toBe('benchmark_gym');
    expect(spec.elements['trainer-setup']?.props.folded).toBe(false);

    // Strict catalog Zod validation passes
    const validProps = catalog.data.components.TrainerSetupCard.props.safeParse(
      spec.elements['trainer-setup'].props,
    );
    expect(validProps.success).toBe(true);

    // Malformed loopMode fails closed
    const badProps = catalog.data.components.TrainerSetupCard.props.safeParse({
      turn: 'alex-10',
      pluginSlug: 'hands',
      customPluginSlug: '',
      loopMode: 'invalid_mode',
      settled: 'open',
      folded: false,
    });
    expect(badProps.success).toBe(false);

    // Update draft selection in place
    const updated = applyTrainerSelection(initial, {
      pluginSlug: 'My Custom_Plugin!!',
      loopMode: 'live_shadow',
      configured: false,
    });
    expect(updated.pluginSlug).toBe('my-custom_plugin');
    expect(updated.isCustomPlugin).toBe(true);
    channel.apply(trainerSetupDraftPatches(updated));
    spec = channel.spec();
    expect(spec.elements['trainer-setup'].props.pluginSlug).toBe('my-custom_plugin');
    expect(spec.elements['trainer-setup'].props.customPluginSlug).toBe('my-custom_plugin');
    expect(spec.elements['trainer-setup'].props.loopMode).toBe('live_shadow');

    // Confirm and fold into verified RuntimeReceipt
    const confirmed = applyTrainerSelection(updated, {
      pluginSlug: 'dataguard',
      loopMode: 'dataset_curation',
      configured: true,
    });
    channel.apply(trainerSetupConfirmPatches('Trainer', formatTrainerReceipt(confirmed)));
    channel.apply(receiptOpenPatches());
    spec = channel.spec();
    expect(spec.elements['trainer-setup'].props.settled).toBe('confirmed');
    expect(spec.elements['trainer-setup'].props.folded).toBe(true);
    expect(spec.elements.receipt?.type).toBe('RuntimeReceipt');
    expect(spec.elements.receipt?.props.value).toBe('DataGuard · Dataset Curation');
    expect(spec.elements.receipt?.props.open).toBe(true);

    // Active Trainer turn offers reopenTrainerSetup action
    const actionsChannel = createSpecChannel();
    actionsChannel.apply(trainerActiveActionsPatches());
    const actionsSpec = actionsChannel.spec();
    expect(actionsSpec.elements['reopen-trainer']?.on?.press?.action).toBe('reopenTrainerSetup');
  });

  test('buildTrainerSystemContext updates dynamically and enforces benchmark hygiene rules', () => {
    const inactive = createInitialTrainerConfig({ active: false });
    expect(buildTrainerSystemContext(inactive)).toBe('');

    const handsGym = createInitialTrainerConfig({
      active: true,
      pluginSlug: 'hands',
      loopMode: 'benchmark_gym',
      configured: true,
    });
    const gymCtx = buildTrainerSystemContext(handsGym);
    expect(gymCtx).toContain('Active Purpose: Trainer');
    expect(gymCtx).toContain('Hands · Desktop Control');
    expect(gymCtx).toContain('slug: hands');
    expect(gymCtx).toContain('Benchmark Gym');
    expect(gymCtx).toContain('OSWorld-MCP');
    expect(gymCtx).toContain('Never blend gui_only or gui_ax lanes with hybrid');
    expect(gymCtx).toContain('independent external oracles');
    expect(gymCtx).toContain('heldout firewall');
    expect(gymCtx).toContain('Wh/token');
    expect(gymCtx).toContain('English or PT-BR');

    // Switching target plugin & loop mode updates context cleanly
    const customCurate = applyTrainerSelection(handsGym, {
      pluginSlug: 'Desktop-Agent 2',
      loopMode: 'dataset_curation',
      configured: true,
    });
    expect(normalizePluginSlug('Desktop-Agent 2')).toBe('desktop-agent-2');
    const curateCtx = buildTrainerSystemContext(customCurate);
    expect(curateCtx).toContain('slug: desktop-agent-2, custom');
    expect(curateCtx).toContain('Dataset Curation');
    expect(curateCtx).toContain('SFT/RL');
    expect(curateCtx).toContain('Action Decision Models');

    // All presets and loop modes produce non-empty confirmation copy
    expect(TRAINER_PLUGIN_PRESETS.length).toBe(4);
    for (const mode of TRAINER_LOOP_MODES) {
      const cfg = createInitialTrainerConfig({ active: true, pluginSlug: 'hands', loopMode: mode.id, configured: true });
      const copy = formatTrainerConfirmationCopy(cfg);
      expect(copy).toContain('Hands · Desktop Control');
      expect(copy).toContain(mode.label);
    }
  });

  test('Trainer card Night and Day token pairs meet strict WCAG 2.2 AA contrast (>= 4.5:1)', () => {
    // Night palette tokens from tokens.css
    expect(contrastRatio('#ebe6da', '#181614')!).toBeGreaterThanOrEqual(4.5); // --text on --surface
    expect(contrastRatio('#b1a899', '#181614')!).toBeGreaterThanOrEqual(4.5); // --text-muted on --surface
    expect(contrastRatio('#171209', '#d9b45a')!).toBeGreaterThanOrEqual(4.5); // button ink on --gold

    // Day palette tokens from tokens.css
    expect(contrastRatio('#221911', '#f8f1e3')!).toBeGreaterThanOrEqual(4.5); // --text on --surface
    expect(contrastRatio('#5a4633', '#f8f1e3')!).toBeGreaterThanOrEqual(4.5); // --text-muted on --surface
    expect(contrastRatio('#7a5712', '#f8f1e3')!).toBeGreaterThanOrEqual(4.5); // --gold-ink on --surface
    expect(contrastRatio('#f8f1e3', '#2a1f15')!).toBeGreaterThanOrEqual(4.5); // --accent-ink on --accent (Day CTA)
  });
});
