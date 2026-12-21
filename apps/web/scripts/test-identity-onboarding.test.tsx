import { describe, expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  IdentityCommitCardView,
  IdentityNameCardView,
  IdentityPaletteCardView,
  IdentityPetCardView,
  IdentityVoiceCardView,
  OnboardingChecklistCardView,
} from '../src/components/IdentityOnboardingCards';
import { catalog } from '../src/jsonRender/catalog';
import {
  onboardingChecklistUpdatePatches,
  onboardingStepSavingPatches,
  onboardingSwitchStepPatches,
  onboardingTurnFoldPatches,
  onboardingTurnPatches,
} from '../src/jsonRender/specs';
import { createSpecChannel } from '../src/jsonRender/stream';
import {
  CURATED_PALETTES,
  DEFAULT_IDENTITY,
  DEFAULT_VOICE_CONFIG,
  type IdentitySnapshot,
} from '../src/lib/identityApi';
import {
  ONBOARDING_STEPS,
  applyPaletteToManifest,
  buildChecklistItems,
  buildOnboardingSystemContext,
  createInitialOnboardingState,
  evaluatePaletteWcag,
  formatVoiceLabel,
  hasIdentityMutations,
  nextIncompleteStep,
  parseConversationalIdentityIntent,
} from '../src/lib/identityOnboarding';
import { normalizeRestoredTurns } from '../src/lib/session';

const SAMPLE_SNAPSHOT: IdentitySnapshot = {
  identity: { ...DEFAULT_IDENTITY },
  soul: 'Fale com clareza e calma.',
  voice: { ...DEFAULT_VOICE_CONFIG },
  head_sha: 'a1b2c3d4e5f6',
  commit_count: 1,
  has_custom_pet: false,
};

describe('Conversational Identity Onboarding — Her-style inline jsonRender flow', () => {
  test('every curated palette passes WCAG 2.2 AA contrast in both Night and Day themes', () => {
    expect(CURATED_PALETTES.length).toBeGreaterThanOrEqual(4);
    for (const palette of CURATED_PALETTES) {
      const manifest = applyPaletteToManifest(DEFAULT_IDENTITY, palette);
      const report = evaluatePaletteWcag(manifest);
      expect(report.valid).toBe(true);
      expect(report.nightText).toBeGreaterThanOrEqual(4.5);
      expect(report.nightAccent).toBeGreaterThanOrEqual(3.0);
      expect(report.nightButton).toBeGreaterThanOrEqual(4.5);
      expect(report.dayText).toBeGreaterThanOrEqual(4.5);
      expect(report.dayAccent).toBeGreaterThanOrEqual(3.0);
      expect(report.dayButton).toBeGreaterThanOrEqual(4.5);
    }

    // Reject a low-contrast custom palette
    const lowContrast = {
      ...DEFAULT_IDENTITY,
      night: { bg: '#222222', fg: '#333333', accent: '#2b2b2b' },
    };
    expect(evaluatePaletteWcag(lowContrast).valid).toBe(false);
  });

  test('natural language parser extracts combined PT-BR & EN identity updates', () => {
    const multi = parseConversationalIdentityIntent(
      'chame-se Alex Hands, paleta Aegean Night, pet Copper Fox',
      { onboardingActive: true },
    );
    expect(multi.name).toBe('Alex Hands');
    expect(multi.paletteId).toBe('aegean-slate');
    expect(multi.petId).toBe('fox-copper');
    expect(hasIdentityMutations(multi)).toBe(true);

    const startOnly = parseConversationalIdentityIntent('quero moldar minha identidade', {
      onboardingActive: false,
    });
    expect(startOnly.wantsStartOnboarding).toBe(true);
    expect(hasIdentityMutations(startOnly)).toBe(false);

    const voiceAndCommit = parseConversationalIdentityIntent(
      'usar voz padrão e pode gravar identidade',
      { onboardingActive: true },
    );
    expect(voiceAndCommit.voiceMode).toBe('default');
    expect(voiceAndCommit.wantsCommit).toBe(true);

    const soulAndTagline = parseConversationalIdentityIntent(
      'tagline: Parceiro calmo de engenharia; alma: responda sempre com evidências reais',
      { onboardingActive: true },
    );
    expect(soulAndTagline.tagline).toBe('Parceiro calmo de engenharia');
    expect(soulAndTagline.soulAppend).toBe('responda sempre com evidências reais');

    const english = parseConversationalIdentityIntent(
      'call yourself Nova, palette Rose Copper',
      { onboardingActive: false },
    );
    expect(english.name).toBe('Nova');
    expect(english.paletteId).toBe('copper-nocturne');
  });

  test('live checklist and system context track completed milestones accurately', () => {
    const state = createInitialOnboardingState(SAMPLE_SNAPSHOT);
    state.active = true;
    state.draft = applyPaletteToManifest(
      { ...state.draft, name: 'Alex Hands', tagline: 'Parceiro de engenharia local' },
      CURATED_PALETTES[1],
    );
    state.selectedPaletteId = CURATED_PALETTES[1].id;
    state.completed.identity = true;
    state.completed.palette = true;
    state.activeStep = nextIncompleteStep(state.completed, 'palette');

    expect(state.activeStep).toBe('pet');
    const items = buildChecklistItems(state);
    expect(items.map((i) => i.id)).toEqual([...ONBOARDING_STEPS]);
    expect(items[0].status).toBe('done');
    expect(items[0].summary).toBe('Alex Hands');
    expect(items[1].status).toBe('done');
    expect(items[1].summary).toBe('Aegean Night');
    expect(items[2].status).toBe('active');
    expect(items[3].status).toBe('pending');
    expect(items[4].status).toBe('pending');

    const ctx = buildOnboardingSystemContext(state, ['nome "Alex Hands"', 'paleta Aegean Night']);
    expect(ctx).toContain('2/5 marcos concluídos');
    expect(ctx).toContain('[x] Nome e propósito (Alex Hands)');
    expect(ctx).toContain('[x] Paleta e presença (Aegean Night)');
    expect(ctx).toContain('[>] Pet vivo');
    expect(ctx).toContain('Aegean Night');
  });

  test('RFC 6902 jsonRender patch streams mount, switch steps, update saving state, and fold cleanly', () => {
    const state = createInitialOnboardingState(SAMPLE_SNAPSHOT);
    state.active = true;
    state.activeStep = 'identity';

    const channel = createSpecChannel();
    channel.apply(onboardingTurnPatches('alex-1', state));

    let spec = channel.spec();
    expect(spec.root).toBe('root');
    expect(spec.elements['id-checklist']?.type).toBe('OnboardingChecklistCard');
    expect(spec.elements['id-step-identity']?.type).toBe('IdentityNameCard');

    // Catalog strict Zod validation passes for streamed elements
    const checklistParsed = catalog.data.components.OnboardingChecklistCard.props.safeParse(
      spec.elements['id-checklist'].props,
    );
    expect(checklistParsed.success).toBe(true);

    const nameParsed = catalog.data.components.IdentityNameCard.props.safeParse(
      spec.elements['id-step-identity'].props,
    );
    expect(nameParsed.success).toBe(true);

    // Malformed props fail closed
    const badChecklist = catalog.data.components.OnboardingChecklistCard.props.safeParse({
      turn: 'alex-1',
      activeStep: 'invalid-step',
    });
    expect(badChecklist.success).toBe(false);

    // Toggle saving state in place
    channel.apply(onboardingStepSavingPatches('identity', true, null));
    spec = channel.spec();
    expect(spec.elements['id-checklist'].props.saving).toBe(true);
    expect(spec.elements['id-step-identity'].props.saving).toBe(true);

    // Switch step directly inside the same turn
    state.completed.identity = true;
    state.activeStep = 'palette';
    channel.apply(onboardingSwitchStepPatches('alex-1', state, Object.keys(spec.elements)));
    spec = channel.spec();
    expect(spec.elements['id-step-identity'].props.folded).toBe(true);
    expect(spec.elements['id-step-palette']?.type).toBe('IdentityPaletteCard');
    expect(spec.elements['id-step-palette'].props.folded).toBe(false);

    // Update checklist in place
    state.commitCount = 2;
    state.headSha = 'deadbeef1234';
    channel.apply(onboardingChecklistUpdatePatches('alex-1', state));
    spec = channel.spec();
    expect(spec.elements['id-checklist'].props.commitCount).toBe(2);
    expect(spec.elements['id-checklist'].props.headSha).toBe('deadbeef1234');

    // Fold turn into a verified RuntimeReceipt
    channel.apply(
      onboardingTurnFoldPatches(Object.keys(spec.elements), {
        label: 'Paleta',
        value: 'Aegean Night',
      }),
    );
    spec = channel.spec();
    expect(spec.elements['id-checklist'].props.folded).toBe(true);
    expect(spec.elements['id-step-palette'].props.folded).toBe(true);
    expect(spec.elements.receipt?.type).toBe('RuntimeReceipt');
    expect(spec.elements.receipt.props.value).toBe('Aegean Night');
  });

  test('all 6 inline onboarding jsonRender cards render cleanly with checkmarks, WCAG badge, and Editor avançado escape hatch', () => {
    const state = createInitialOnboardingState(SAMPLE_SNAPSHOT);
    state.active = true;
    state.completed.identity = true;
    state.draft.name = 'Alex Hands';
    state.activeStep = 'palette';
    const steps = buildChecklistItems(state);

    const checklistHtml = renderToStaticMarkup(
      <OnboardingChecklistCardView
        turn="alex-1"
        activeStep="palette"
        steps={steps}
        identityName="Alex Hands"
        commitCount={2}
        headSha="a1b2c3d4"
        saving={false}
        folded={false}
        onSelectStep={() => {}}
        onOpenAdvanced={() => {}}
      />,
    );
    expect(checklistHtml).toContain('Sua presença');
    expect(checklistHtml).toContain('Identidade de Alex Hands');
    expect(checklistHtml).toContain('1/5 marcos');
    expect(checklistHtml).toContain('Salvo automaticamente');
    expect(checklistHtml).toContain('Editor avançado');
    expect(checklistHtml).not.toContain('a1b2c3d4');

    const nameHtml = renderToStaticMarkup(
      <IdentityNameCardView
        turn="alex-1"
        name="Alex"
        tagline="Inteligência aberta, moldada por você"
        creatorHandle="owner"
        saving={false}
        error={null}
        folded={false}
        onApply={() => {}}
        onSkip={() => {}}
      />,
    );
    expect(nameHtml).toContain('Alex Hands');
    expect(nameHtml).toContain('Salvar nome e continuar');

    const paletteHtml = renderToStaticMarkup(
      <IdentityPaletteCardView
        turn="alex-2"
        selectedPaletteId="aegean-slate"
        draft={DEFAULT_IDENTITY}
        saving={false}
        error={null}
        folded={false}
        onPreviewPalette={() => {}}
        onApplyPalette={() => {}}
        onSkip={() => {}}
      />,
    );
    expect(paletteHtml).toContain('Aegean Night');
    expect(paletteHtml).toContain('WCAG 2.2 AA PASS');
    expect(paletteHtml).toContain('Aplicar Aegean Night');

    const petHtml = renderToStaticMarkup(
      <IdentityPetCardView
        turn="alex-3"
        selectedPetId="fox-copper"
        customBrief=""
        saving={false}
        error={null}
        folded={false}
        onApplyPet={() => {}}
        onSkip={() => {}}
      />,
    );
    expect(petHtml).toContain('Copper Fox');
    expect(petHtml).toContain('Escolher Copper Fox');

    const voiceHtml = renderToStaticMarkup(
      <IdentityVoiceCardView
        turn="alex-4"
        voiceMode="default"
        provider="openbmb/VoxCPM2"
        sampleRateHz={48000}
        hasAdapter={false}
        saving={false}
        error={null}
        folded={false}
        onApplyVoice={() => {}}
        onOpenVoiceStudio={() => {}}
        onSkip={() => {}}
      />,
    );
    expect(voiceHtml).toContain('Voz natural do Alex');
    expect(voiceHtml).toContain('Voz natural · pronta agora');
    expect(voiceHtml).toContain('Gravar sua própria voz (estúdio guiado)');
    expect(voiceHtml).toContain('Confirmar voz natural');

    const commitHtml = renderToStaticMarkup(
      <IdentityCommitCardView
        turn="alex-5"
        draft={applyPaletteToManifest({ ...DEFAULT_IDENTITY, name: 'Alex Hands' }, CURATED_PALETTES[1])}
        soul="Fale com calma e clareza."
        paletteLabel="Aegean Night"
        petLabel="Copper Fox"
        voiceLabel={formatVoiceLabel('default')}
        commitCount={2}
        headSha="a1b2c3d4"
        saving={false}
        committed={false}
        error={null}
        folded={false}
        onCommit={() => {}}
        onRevert={() => {}}
        onOpenAdvanced={() => {}}
      />,
    );
    expect(commitHtml).toContain('Alex Hands');
    expect(commitHtml).toContain('Aegean Night');
    expect(commitHtml).toContain('AA PASS');
    expect(commitHtml).toContain('Personalidade e tom');
    expect(commitHtml).toContain('Salvar identidade');
    expect(commitHtml).toContain('Editor avançado');
    expect(commitHtml).toContain('Desfazer última alteração');
  });

  test('default rendered onboarding cards contain zero raw plumbing strings (progressive disclosure hygiene)', () => {
    const state = createInitialOnboardingState({
      ...SAMPLE_SNAPSHOT,
      head_sha: '9aac255a1234',
      commit_count: 3,
    });
    state.active = true;
    state.completed.identity = true;
    state.completed.palette = true;
    state.completed.pet = true;
    state.completed.voice = true;
    state.completed.commit = true;
    state.draft.name = 'Alex Hands';
    state.activeStep = 'commit';

    const stepsDefault = buildChecklistItems(state);
    const stepsStudio = buildChecklistItems({ ...state, voiceMode: 'studio' });

    const renderedCards = [
      // Checklist (saved + unsaved)
      renderToStaticMarkup(
        <OnboardingChecklistCardView
          turn="alex-1"
          activeStep="commit"
          steps={stepsDefault}
          identityName="Alex Hands"
          commitCount={3}
          headSha="9aac255a1234"
          saving={false}
          folded={false}
          onSelectStep={() => {}}
          onOpenAdvanced={() => {}}
        />,
      ),
      renderToStaticMarkup(
        <OnboardingChecklistCardView
          turn="alex-1b"
          activeStep="identity"
          steps={stepsStudio}
          identityName="Alex"
          commitCount={0}
          headSha={null}
          saving={false}
          folded={false}
          onSelectStep={() => {}}
          onOpenAdvanced={() => {}}
        />,
      ),
      // Step 1: Name
      renderToStaticMarkup(
        <IdentityNameCardView
          turn="alex-2"
          name="Alex Hands"
          tagline="Parceiro calmo"
          creatorHandle="owner"
          saving={false}
          error={null}
          folded={false}
          onApply={() => {}}
          onSkip={() => {}}
        />,
      ),
      // Step 2: Palette
      renderToStaticMarkup(
        <IdentityPaletteCardView
          turn="alex-3"
          selectedPaletteId="aegean-slate"
          draft={state.draft}
          saving={false}
          error={null}
          folded={false}
          onPreviewPalette={() => {}}
          onApplyPalette={() => {}}
          onSkip={() => {}}
        />,
      ),
      // Step 3: Pet
      renderToStaticMarkup(
        <IdentityPetCardView
          turn="alex-4"
          selectedPetId="fox-copper"
          customBrief=""
          saving={false}
          error={null}
          folded={false}
          onApplyPet={() => {}}
          onSkip={() => {}}
        />,
      ),
      // Step 4: Voice (default + studio)
      renderToStaticMarkup(
        <IdentityVoiceCardView
          turn="alex-5a"
          voiceMode="default"
          provider="openbmb/VoxCPM2"
          sampleRateHz={48000}
          hasAdapter={false}
          saving={false}
          error={null}
          folded={false}
          onApplyVoice={() => {}}
          onOpenVoiceStudio={() => {}}
          onSkip={() => {}}
        />,
      ),
      renderToStaticMarkup(
        <IdentityVoiceCardView
          turn="alex-5b"
          voiceMode="studio"
          provider="openbmb/VoxCPM2"
          sampleRateHz={48000}
          hasAdapter={true}
          saving={false}
          error={null}
          folded={false}
          onApplyVoice={() => {}}
          onOpenVoiceStudio={() => {}}
          onSkip={() => {}}
        />,
      ),
      // Step 5: Commit (draft + committed)
      renderToStaticMarkup(
        <IdentityCommitCardView
          turn="alex-6a"
          draft={state.draft}
          soul="Fale com clareza e calma."
          paletteLabel="Aegean Night"
          petLabel="Copper Fox"
          voiceLabel={formatVoiceLabel('default')}
          commitCount={3}
          headSha="9aac255a1234"
          saving={false}
          committed={false}
          error={null}
          folded={false}
          onCommit={() => {}}
          onRevert={() => {}}
          onOpenAdvanced={() => {}}
        />,
      ),
      renderToStaticMarkup(
        <IdentityCommitCardView
          turn="alex-6b"
          draft={state.draft}
          soul="Fale com clareza e calma."
          paletteLabel="Aegean Night"
          petLabel="Companheiro sob medida"
          voiceLabel={formatVoiceLabel('studio')}
          commitCount={3}
          headSha="9aac255a1234"
          saving={false}
          committed={true}
          error={null}
          folded={false}
          onCommit={() => {}}
          onRevert={() => {}}
          onOpenAdvanced={() => {}}
        />,
      ),
    ];

    const FORBIDDEN_PLUMBING = [
      'ALEX.IDENTITY.V1',
      '/_alex/identity',
      '/alex/repo',
      'VoxCPM2',
      'LoRA',
      'SOUL.md',
      'sprites',
      'automagik-pets',
      'openbmb',
      'commit #',
      '9aac255a',
      '48 kHz',
    ];

    for (const html of renderedCards) {
      const lower = html.toLowerCase();
      for (const forbidden of FORBIDDEN_PLUMBING) {
        expect(lower).not.toContain(forbidden.toLowerCase());
      }
    }

    // Technical props still flow through jsonRender specs for the Fluxo JSON drawer
    const channel = createSpecChannel();
    channel.apply(onboardingTurnPatches('alex-tech', state));
    const spec = channel.spec();
    expect(spec.elements['id-checklist'].props.headSha).toBe('9aac255a1234');
    expect(spec.elements['id-checklist'].props.commitCount).toBe(3);
    expect(spec.elements['id-step-commit'].props.voiceLabel).toBe('Voz natural · pronta agora');
  });

  test('normalizeRestoredTurns resets transient saving flag on onboarding cards', () => {
    const state = createInitialOnboardingState(SAMPLE_SNAPSHOT);
    const channel = createSpecChannel();
    channel.apply(onboardingTurnPatches('alex-9', state, { saving: true }));

    const restored = normalizeRestoredTurns([
      {
        id: 'alex-9',
        role: 'alex',
        wait: null,
        prose: 'Ajustando…',
        typing: false,
        spec: channel.spec(),
        drawing: false,
        meta: [],
      },
    ]);

    const turn = restored[0];
    expect(turn.role).toBe('alex');
    if (turn.role === 'alex') {
      expect(turn.spec?.elements['id-checklist'].props.saving).toBe(false);
      expect(turn.spec?.elements['id-step-identity'].props.saving).toBe(false);
    }
  });
});
