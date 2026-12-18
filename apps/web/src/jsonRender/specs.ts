import type { JsonPatch, UIElement } from '@json-render/core';
import { PURPOSES, STEP_III, WIRED_PURPOSES, type Origin, type Purpose, type PurposeId } from '../data/purposes';
import { sourcesFor, type SourceId } from '../data/sources';
import type { ExploreStep, SshSealReceipt } from '../lib/connect';
import type { ExtractProgressEvent, ExtractSummaryEvent } from '../lib/extract';
import { CURATED_PETS } from '../lib/identityApi';
import {
  buildChecklistItems,
  findCuratedPalette,
  findCuratedPet,
  formatVoiceLabel,
  type IdentityOnboardingState,
  type OnboardingStepId,
} from '../lib/identityOnboarding';
import type { TrainerSessionConfig } from '../lib/trainerPurpose';

/**
 * Slice 1's scripted "runtime": each function returns the RFC 6902 patches a
 * runtime would stream for that moment. When the real stream is wired, these
 * are what it replaces; the renderer and registry do not change.
 */
type Binding = { action: string; params?: Record<string, unknown> };

function el(type: string, props: Record<string, unknown> = {}, on?: Record<string, Binding>): UIElement {
  return on ? { type, props, children: [], on } : { type, props, children: [] };
}

const add = (path: string, value: unknown): JsonPatch => ({ op: 'add', path, value });
const replace = (path: string, value: unknown): JsonPatch => ({ op: 'replace', path, value });

/** Add an element, then attach it to its parent: the element always exists before it is referenced. */
const mount = (parent: string, key: string, element: UIElement): JsonPatch[] => [
  add(`/elements/${key}`, element),
  add(`/elements/${parent}/children/-`, key),
];

const root = (): JsonPatch[] => [add('/elements/root', el('Stack')), add('/root', 'root')];

export function originPickerPatches(turn: string, purpose: Purpose): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'picker', el('OriginPicker', { folded: false })),
    ...mount('picker', 'k-start', el('Kicker', { label: 'Comece aqui', tone: 'start' })),
    ...mount('picker', 'tiles', el('TileRow', { locked: false })),
    ...purpose.origins.flatMap((o) =>
      mount('tiles', `o-${o.id}`, el('OriginTile', { name: o.name, mark: o.mark, chosen: false }, {
        press: { action: 'chooseOrigin', params: { turn, purpose: purpose.id, origin: o.id } },
      })),
    ),
    ...mount('picker', 'k-soon', el('Kicker', { label: 'Em breve', tone: 'soon' })),
    ...mount('picker', 'soon', el('SoonRow')),
    ...purpose.soon.flatMap((s, i) => mount('soon', `s-${i}`, el('SoonMark', { name: s.name, mark: s.mark }))),
  ];
}

/** The chosen tile lights, the rest recede. */
export const originChosenPatches = (origin: Origin): JsonPatch[] => [
  replace(`/elements/o-${origin.id}/props/chosen`, true),
  replace('/elements/tiles/props/locked', true),
];

/** The picker folds shut and a closed receipt takes its place... */
export const originFoldPatches = (origin: Origin): JsonPatch[] => [
  ...mount('root', 'receipt', el('RuntimeReceipt', { label: 'Origem', value: origin.name, mark: origin.mark, open: false })),
  replace('/elements/picker/props/folded', true),
];

/** ...then opens, one frame later, so the same node animates. */
export const receiptOpenPatches = (): JsonPatch[] => [replace('/elements/receipt/props/open', true)];

const restart = (): JsonPatch[] => mount('actions', 'restart', el('LinkAction', { label: 'Recomeçar' }, { press: { action: 'startOver', params: {} } }));
const reopen = (): JsonPatch[] => mount('actions', 'reopen', el('LinkAction', { label: 'Editar conexões' }, { press: { action: 'openConnect', params: { from: '' } } }));
const exploreAgain = (): JsonPatch[] => mount('actions', 're-explore', el('LinkAction', { label: 'Inspecionar servidor' }, { press: { action: 'runExplore', params: {} } }));

/** An invitation that has been taken stops inviting. */
export const chipTakenPatches = (): JsonPatch[] => [replace('/elements/open-connect/props/done', true)];

/** Under a typed answer that asked about connecting: Step II is one tap away. */
export function connectChipPatches(turn: string): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'actions', el('ActionRow')),
    ...mount('actions', 'open-connect', el('ActionChip', { label: 'Abrir Passo II · Conectar somente leitura', done: false }, {
      press: { action: 'openConnect', params: { from: turn } },
    })),
  ];
}

/**
 * Act II. The Connect wizard and one tile per data point this origin offers,
 * streamed in order. The spec carries the origin, the purpose and source ids
 * only: selection, progress and every value live in the host, never here.
 */
export function connectWizardPatches(turn: string, origin: string, purpose: PurposeId | null): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'wizard', el('ConnectWizard', { turn, origin, purpose, folded: false, settled: 'open' })),
    ...sourcesFor(origin).flatMap((id) => mount('wizard', `src-${id}`, el('SourceTile', { source: id }))),
  ];
}

/** One row of a finished tool call: what was enabled, why, and how long it took. Never a value. */
export interface ToolRow {
  id: string;
  name: string;
  kind: 'plugin' | 'skill';
  sizeLabel: string;
  reason: string;
  status: 'active' | 'ready';
  elapsedMs: number;
  detail: string;
}

export interface ToolCallStart {
  tool: string;
  title: string;
  args: { plugins: string[]; origin: string | null; sources: string[] };
}

/**
 * Alex calls a tool on himself. The card mounts above the wizard (index 0 of the
 * turn's root) the first time; a second call re-arms the same card in place.
 */
export function toolCallStartPatches(exists: boolean, call: ToolCallStart): JsonPatch[] {
  const running = { status: 'running', title: call.title, args: call.args, plugins: [], elapsedMs: null, error: null, collapsed: false };
  if (!exists) {
    return [
      add('/elements/tune', el('ToolCallCard', { tool: call.tool, ...running })),
      add('/elements/root/children/0', 'tune'),
    ];
  }
  return Object.entries(running).map(([key, value]) => replace(`/elements/tune/props/${key}`, value));
}

/** The call returned: the card turns active, then its rows stream in one patch each (toolRowPatch). */
export const toolCallDonePatches = (elapsedMs: number): JsonPatch[] => [
  replace('/elements/tune/props/elapsedMs', elapsedMs),
  replace('/elements/tune/props/status', 'done'),
];

export const toolRowPatch = (row: ToolRow): JsonPatch => add('/elements/tune/props/plugins/-', row);

export const toolCallErrorPatches = (error: string): JsonPatch[] => [
  replace('/elements/tune/props/error', error),
  replace('/elements/tune/props/status', 'error'),
];

/** Once its step is finished, the card folds into a one-line receipt. */
export const toolCallCollapsePatches = (): JsonPatch[] => [replace('/elements/tune/props/collapsed', true)];

/** The wizard settles first, so its controls let go before the fold. */
export const connectSettlePatches = (settled: 'done' | 'skipped'): JsonPatch[] => [replace('/elements/wizard/props/settled', settled)];

/** The wizard folds shut and a closed receipt takes its place (receiptOpenPatches opens it a frame later). */
export const connectFoldPatches = (label: string, value: string): JsonPatch[] => [
  ...mount('root', 'receipt', el('RuntimeReceipt', { label, value, mark: null, open: false })),
  replace('/elements/wizard/props/folded', true),
];

/** Step II is settled: Step III is named and waiting, and connections can always be edited or explored. */
export function stepThreePatches(hasSsh = false): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'next', el('NextStepHint', { ...STEP_III })),
    ...mount('root', 'actions', el('ActionRow')),
    ...(hasSsh ? exploreAgain() : []),
    ...reopen(),
    ...restart(),
  ];
}

// --- Progressive Disclosure: SSH Start -> Delegated Explore -> Service Select -> Post-Quantum Vault ---

export function sshStartPatches(turn: string, origin: string): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'ssh-start', el('SshStartCard', { turn, origin, folded: false })),
  ];
}

export const sshStartFoldPatches = (): JsonPatch[] => [
  replace('/elements/ssh-start/props/folded', true),
];

export function exploreTaskPatches(
  hasRoot: boolean,
  exists: boolean,
  call: { turn: string; target: string; hostname: string | null; depth: 'standard' | 'deep' },
): JsonPatch[] {
  const props = {
    turn: call.turn,
    target: call.target,
    hostname: call.hostname,
    status: 'running',
    depth: call.depth,
    steps: [] as ExploreStep[],
    elapsedMs: null,
    error: null,
    collapsed: false,
  };
  if (!exists) {
    return [
      ...(hasRoot ? [] : root()),
      ...mount('root', 'explore', el('ExploreTaskCard', props)),
    ];
  }
  return Object.entries(props).map(([key, value]) => replace(`/elements/explore/props/${key}`, value));
}

export const exploreStepsPatch = (steps: ExploreStep[]): JsonPatch[] => [
  replace('/elements/explore/props/steps', steps),
];

export const exploreDonePatches = (hostname: string, elapsedMs: number, steps: ExploreStep[]): JsonPatch[] => [
  replace('/elements/explore/props/hostname', hostname),
  replace('/elements/explore/props/elapsedMs', elapsedMs),
  replace('/elements/explore/props/steps', steps),
  replace('/elements/explore/props/status', 'done'),
];

export const exploreErrorPatches = (error: string, steps: ExploreStep[]): JsonPatch[] => [
  replace('/elements/explore/props/error', error),
  replace('/elements/explore/props/steps', steps),
  replace('/elements/explore/props/status', 'error'),
];

export const exploreCollapsePatches = (): JsonPatch[] => [
  replace('/elements/explore/props/collapsed', true),
];

export function discoveredSelectPatches(
  hasRoot: boolean,
  turn: string,
  hostname: string,
  preselected: SourceId[],
): JsonPatch[] {
  return [
    ...(hasRoot ? [] : root()),
    ...mount('root', 'discovered', el('DiscoveredSelectCard', {
      turn,
      hostname,
      preselected,
      folded: false,
      settled: 'open',
    })),
  ];
}

export const discoveredSettlePatches = (settled: 'done' | 'skipped', label?: string, value?: string): JsonPatch[] => [
  replace('/elements/discovered/props/settled', settled),
  replace('/elements/discovered/props/folded', true),
  ...(label && value ? mount('root', 'receipt', el('RuntimeReceipt', { label, value, mark: null, open: false })) : []),
];

export function vaultSealPatches(
  hasRoot: boolean,
  turn: string,
  hostname: string,
  services: SourceId[],
): JsonPatch[] {
  return [
    ...(hasRoot ? [] : root()),
    ...mount('root', 'vault-seal', el('VaultSealCard', {
      turn,
      hostname,
      services,
      status: 'ready',
      sealed: [] as SshSealReceipt[],
      needsManual: [] as SourceId[],
      error: null,
      folded: false,
    })),
  ];
}

export const vaultSealBusyPatches = (): JsonPatch[] => [
  replace('/elements/vault-seal/props/error', null),
  replace('/elements/vault-seal/props/status', 'sealing'),
];

export const vaultSealDonePatches = (sealed: SshSealReceipt[], needsManual: SourceId[]): JsonPatch[] => [
  replace('/elements/vault-seal/props/sealed', sealed),
  replace('/elements/vault-seal/props/needsManual', needsManual),
  replace('/elements/vault-seal/props/status', 'done'),
];

export const vaultSealErrorPatches = (error: string): JsonPatch[] => [
  replace('/elements/vault-seal/props/error', error),
  replace('/elements/vault-seal/props/status', 'error'),
];

export const vaultSealFoldPatches = (): JsonPatch[] => [
  replace('/elements/vault-seal/props/folded', true),
];

// --- Step III: Live zero-PII Extraction JSON-Stream Card (`task.extract`) ---

export function extractTaskPatches(
  jobId: string,
  label: string | null,
  progress: ExtractProgressEvent,
  summary: ExtractSummaryEvent | null = null,
): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'extract', el('ExtractProgressCard', {
      jobId,
      label,
      progress,
      summary,
      collapsed: false,
    })),
  ];
}

export const extractProgressPatches = (
  progress: ExtractProgressEvent,
  label?: string | null,
): JsonPatch[] => [
  ...(label ? [replace('/elements/extract/props/label', label)] : []),
  replace('/elements/extract/props/progress', progress),
];

export const extractSummaryPatches = (summary: ExtractSummaryEvent): JsonPatch[] => [
  replace('/elements/extract/props/summary', summary),
];

export function purposeChoicesPatches(): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'purposes', el('PurposeChoices')),
    ...PURPOSES.flatMap((p) =>
      mount('purposes', `p-${p.id}`, el('PurposeChip', { purpose: p.id, label: p.label }, {
        press: { action: 'choosePurpose', params: { purpose: p.id } },
      })),
    ),
  ];
}

const WIRED_LABEL: Record<string, string> = {
  cx: 'Explorar o ambiente CX',
  coding: 'Testar o caminho de código',
  trainer: 'Abrir o modo Trainer',
};

/** Under a conversation about any other purpose: the paths wired end to end stay a tap away. */
export function explorePathsPatches(): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'purposes', el('PurposeChoices')),
    ...WIRED_PURPOSES.flatMap((id) =>
      mount('purposes', `p-${id}`, el('PurposeChip', { purpose: id, label: WIRED_LABEL[id] ?? id }, {
        press: { action: 'choosePurpose', params: { purpose: id } },
      })),
    ),
  ];
}

// --- Conversational Identity Onboarding (Her-style live checklist + step cards) ---

function onboardingStepElement(
  turn: string,
  state: IdentityOnboardingState,
  step: OnboardingStepId,
  opts?: { saving?: boolean; error?: string | null; folded?: boolean },
): { key: string; element: UIElement } {
  const saving = opts?.saving ?? false;
  const error = opts?.error ?? state.lastError ?? null;
  const folded = opts?.folded ?? false;

  if (step === 'identity') {
    return {
      key: 'id-step-identity',
      element: el('IdentityNameCard', {
        turn,
        name: state.draft.name,
        tagline: state.draft.tagline,
        creatorHandle: state.draft.creator.handle,
        saving,
        error,
        folded,
      }),
    };
  }
  if (step === 'palette') {
    return {
      key: 'id-step-palette',
      element: el('IdentityPaletteCard', {
        turn,
        selectedPaletteId: state.selectedPaletteId,
        draft: state.draft,
        saving,
        error,
        folded,
      }),
    };
  }
  if (step === 'pet') {
    return {
      key: 'id-step-pet',
      element: el('IdentityPetCard', {
        turn,
        selectedPetId: state.selectedPetId,
        customBrief: state.customPetBrief,
        saving,
        error,
        folded,
      }),
    };
  }
  if (step === 'voice') {
    return {
      key: 'id-step-voice',
      element: el('IdentityVoiceCard', {
        turn,
        voiceMode: state.voiceMode,
        provider: state.voice.provider,
        sampleRateHz: state.voice.sample_rate_hz,
        hasAdapter: Boolean(state.voice.adapter_sha256),
        saving,
        error,
        folded,
      }),
    };
  }
  const palette = state.selectedPaletteId ? findCuratedPalette(state.selectedPaletteId) : null;
  const pet = findCuratedPet(state.selectedPetId) ?? CURATED_PETS[0];
  return {
    key: 'id-step-commit',
    element: el('IdentityCommitCard', {
      turn,
      draft: state.draft,
      soul: state.soul,
      paletteLabel: palette ? palette.label : 'Paleta personalizada',
      petLabel: state.customPetBrief.trim() ? 'Companheiro sob medida' : pet.name,
      voiceLabel: formatVoiceLabel(state.voiceMode),
      commitCount: state.commitCount,
      headSha: state.headSha,
      saving,
      committed: state.completed.commit,
      error,
      folded,
    }),
  };
}

export const onboardingStepKey = (step: OnboardingStepId): string => `id-step-${step}`;

export function onboardingChecklistProps(
  turn: string,
  state: IdentityOnboardingState,
  opts?: { saving?: boolean; folded?: boolean },
): Record<string, unknown> {
  return {
    turn,
    activeStep: state.activeStep,
    steps: buildChecklistItems(state),
    identityName: state.draft.name.trim() || 'Alex',
    commitCount: state.commitCount,
    headSha: state.headSha,
    saving: opts?.saving ?? false,
    folded: opts?.folded ?? false,
  };
}

/** Stream the live checklist card plus the currently active inline step card. */
export function onboardingTurnPatches(
  turn: string,
  state: IdentityOnboardingState,
  opts?: { includeStepCard?: boolean; saving?: boolean; error?: string | null },
): JsonPatch[] {
  const includeStep = opts?.includeStepCard ?? true;
  const stepCard = onboardingStepElement(turn, state, state.activeStep, {
    saving: opts?.saving,
    error: opts?.error,
    folded: false,
  });
  return [
    ...root(),
    ...mount('root', 'id-checklist', el('OnboardingChecklistCard', onboardingChecklistProps(turn, state, { saving: opts?.saving }))),
    ...(includeStep ? mount('root', stepCard.key, stepCard.element) : []),
  ];
}

/** Update the live checklist props in place without remounting. */
export function onboardingChecklistUpdatePatches(
  turn: string,
  state: IdentityOnboardingState,
  opts?: { saving?: boolean; folded?: boolean },
): JsonPatch[] {
  const props = onboardingChecklistProps(turn, state, opts);
  return Object.entries(props).map(([k, v]) => replace(`/elements/id-checklist/props/${k}`, v));
}

/** Switch the active step card inside an existing onboarding turn (folding any other open step cards). */
export function onboardingSwitchStepPatches(
  turn: string,
  state: IdentityOnboardingState,
  existingKeys: string[],
): JsonPatch[] {
  const target = onboardingStepElement(turn, state, state.activeStep, { folded: false });
  const patches: JsonPatch[] = [...onboardingChecklistUpdatePatches(turn, state)];

  for (const key of existingKeys) {
    if (key.startsWith('id-step-') && key !== target.key) {
      patches.push(replace(`/elements/${key}/props/folded`, true));
    }
  }

  if (existingKeys.includes(target.key)) {
    for (const [k, v] of Object.entries(target.element.props)) {
      patches.push(replace(`/elements/${target.key}/props/${k}`, v));
    }
  } else {
    patches.push(...mount('root', target.key, target.element));
  }

  return patches;
}

/** Fold an entire onboarding turn's checklist + open step cards, optionally leaving a verified receipt. */
export function onboardingTurnFoldPatches(
  existingKeys: string[],
  receipt?: { label: string; value: string },
): JsonPatch[] {
  const patches: JsonPatch[] = [];
  if (existingKeys.includes('id-checklist')) {
    patches.push(replace('/elements/id-checklist/props/folded', true));
  }
  for (const key of existingKeys) {
    if (key.startsWith('id-step-')) {
      patches.push(replace(`/elements/${key}/props/folded`, true));
    }
  }
  if (receipt && !existingKeys.includes('receipt')) {
    patches.push(...mount('root', 'receipt', el('RuntimeReceipt', { label: receipt.label, value: receipt.value, mark: null, open: false })));
  }
  return patches;
}

export function onboardingStepSavingPatches(step: OnboardingStepId, saving: boolean, error: string | null = null): JsonPatch[] {
  const key = onboardingStepKey(step);
  return [
    replace('/elements/id-checklist/props/saving', saving),
    replace(`/elements/${key}/props/saving`, saving),
    replace(`/elements/${key}/props/error`, error),
  ];
}

// --- Trainer Purpose (Her-style inline setup card + receipt fold) ---

export function trainerSetupPatches(turn: string, config: TrainerSessionConfig): JsonPatch[] {
  return [
    ...root(),
    ...mount(
      'root',
      'trainer-setup',
      el('TrainerSetupCard', {
        turn,
        pluginSlug: config.pluginSlug,
        customPluginSlug: config.isCustomPlugin ? config.pluginSlug : '',
        loopMode: config.loopMode,
        settled: 'open',
        folded: false,
      }),
    ),
  ];
}

export function trainerSetupDraftPatches(config: TrainerSessionConfig): JsonPatch[] {
  return [
    replace('/elements/trainer-setup/props/pluginSlug', config.pluginSlug),
    replace('/elements/trainer-setup/props/customPluginSlug', config.isCustomPlugin ? config.pluginSlug : ''),
    replace('/elements/trainer-setup/props/loopMode', config.loopMode),
  ];
}

export function trainerSetupConfirmPatches(label: string, value: string): JsonPatch[] {
  return [
    replace('/elements/trainer-setup/props/settled', 'confirmed'),
    replace('/elements/trainer-setup/props/folded', true),
    ...mount('root', 'receipt', el('RuntimeReceipt', { label, value, mark: null, open: false })),
  ];
}

export const trainerSetupFoldPatches = (): JsonPatch[] => [
  replace('/elements/trainer-setup/props/folded', true),
];

export function trainerActiveActionsPatches(): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'actions', el('ActionRow')),
    ...mount(
      'actions',
      'reopen-trainer',
      el('LinkAction', { label: 'Ajustar treino' }, { press: { action: 'reopenTrainerSetup', params: {} } }),
    ),
    ...restart(),
  ];
}

// --- Dynamic Settings Ontology inline cards ---

export function settingControlPatches(turn: string, settingId: string): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'setting-control', el('SettingControlCard', { turn, settingId, folded: false })),
  ];
}

export function settingsOverviewPatches(turn: string): JsonPatch[] {
  return [
    ...root(),
    ...mount('root', 'settings-overview', el('SettingsOverviewCard', { turn, folded: false })),
  ];
}
