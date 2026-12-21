import {
  CURATED_PALETTES,
  CURATED_PETS,
  DEFAULT_IDENTITY,
  DEFAULT_VOICE_CONFIG,
  bestButtonInkContrast,
  contrastRatio,
  type CuratedPalette,
  type CuratedPetPreset,
  type IdentityManifest,
  type IdentitySnapshot,
  type VoiceConfig,
} from './identityApi';

export const ONBOARDING_STEPS = ['identity', 'palette', 'pet', 'voice', 'commit'] as const;
export type OnboardingStepId = (typeof ONBOARDING_STEPS)[number];

export interface OnboardingChecklistItem {
  id: OnboardingStepId;
  label: string;
  status: 'pending' | 'active' | 'done';
  summary: string | null;
}

export interface IdentityPreset {
  id: string;
  name: string;
  tagline: string;
  hint: string;
}

export const IDENTITY_PRESETS: IdentityPreset[] = [
  {
    id: 'alex-base',
    name: 'Alex',
    tagline: 'Inteligência aberta, moldada por você',
    hint: 'Equilibrado e sereno',
  },
  {
    id: 'alex-hands',
    name: 'Alex Hands',
    tagline: 'Parceiro de engenharia e automação local',
    hint: 'Código e execução',
  },
  {
    id: 'alex-cx',
    name: 'Alexia',
    tagline: 'Atendimento acolhedor com memória viva',
    hint: 'Clientes e operações',
  },
  {
    id: 'alex-curator',
    name: 'Aurelia',
    tagline: 'Curadoria serena e síntese estratégica',
    hint: 'Pesquisa e decisões',
  },
];

export const STEP_LABELS: Record<OnboardingStepId, string> = {
  identity: 'Nome e propósito',
  palette: 'Paleta e presença',
  pet: 'Pet vivo',
  voice: 'Voz',
  commit: 'Personalidade e salvar',
};

const PALETTE_FRIENDLY_NOTES: Record<string, string> = {
  'alexandria-gold': 'Ouro sereno · noite e dia',
  'aegean-slate': 'Azul noturno · leitura suave',
  'sage-parchment': 'Sálvia botânica · calma natural',
  'copper-nocturne': 'Cobre rosado · toque acolhedor',
};

const PET_FRIENDLY_NOTES: Record<string, string> = {
  'owl-gold': 'Companheira padrão · atenta e serena',
  'fox-copper': 'Ágil e observadora',
  'cat-aegean': 'Presença calma para leitura e foco',
  'octopus-ivory': 'Curioso e pronto para várias frentes',
};

export function paletteFriendlyNote(paletteId: string): string {
  return PALETTE_FRIENDLY_NOTES[paletteId] ?? 'Noite e dia equilibrados';
}

export function petFriendlyNote(petId: string): string {
  return PET_FRIENDLY_NOTES[petId] ?? 'Companheiro vivo para a conversa';
}

export function formatVoiceLabel(mode: 'default' | 'studio'): string {
  return mode === 'studio' ? 'Sua voz (estúdio guiado)' : 'Voz natural · pronta agora';
}

export interface PaletteWcagReport {
  valid: boolean;
  nightText: number;
  nightAccent: number;
  nightButton: number;
  dayText: number;
  dayAccent: number;
  dayButton: number;
}

export function evaluatePaletteWcag(identity: IdentityManifest): PaletteWcagReport {
  const nightText = contrastRatio(identity.night.fg, identity.night.bg) ?? 0;
  const nightAccent = contrastRatio(identity.night.accent, identity.night.bg) ?? 0;
  const nightButton = bestButtonInkContrast(identity.night.accent);
  const dayText = contrastRatio(identity.day.fg, identity.day.bg) ?? 0;
  const dayAccent = contrastRatio(identity.day.accent, identity.day.bg) ?? 0;
  const dayButton = bestButtonInkContrast(identity.day.accent);

  const valid =
    nightText >= 4.5 &&
    nightAccent >= 3.0 &&
    nightButton >= 4.5 &&
    dayText >= 4.5 &&
    dayAccent >= 3.0 &&
    dayButton >= 4.5;

  return {
    valid,
    nightText,
    nightAccent,
    nightButton,
    dayText,
    dayAccent,
    dayButton,
  };
}

export function detectPaletteId(identity: IdentityManifest): string | null {
  const norm = (hex: string) => hex.trim().toLowerCase();
  const match = CURATED_PALETTES.find(
    (p) =>
      norm(p.night.bg) === norm(identity.night.bg) &&
      norm(p.night.accent) === norm(identity.night.accent),
  );
  return match?.id ?? null;
}

export function findCuratedPalette(idOrName: string): CuratedPalette | null {
  const clean = idOrName.trim().toLowerCase();
  if (!clean) return null;
  return (
    CURATED_PALETTES.find(
      (p) => p.id.toLowerCase() === clean || p.label.toLowerCase() === clean,
    ) ?? null
  );
}

export function findCuratedPet(idOrName: string): CuratedPetPreset | null {
  const clean = idOrName.trim().toLowerCase();
  if (!clean) return null;
  return (
    CURATED_PETS.find(
      (p) =>
        p.id.toLowerCase() === clean ||
        p.name.toLowerCase() === clean ||
        p.character.toLowerCase() === clean,
    ) ?? null
  );
}

export interface IdentityOnboardingState {
  active: boolean;
  activeStep: OnboardingStepId;
  completed: Record<OnboardingStepId, boolean>;
  draft: IdentityManifest;
  soul: string;
  voice: VoiceConfig;
  selectedPaletteId: string | null;
  selectedPetId: string;
  customPetBrief: string;
  voiceMode: 'default' | 'studio';
  headSha: string | null;
  commitCount: number;
  progressiveSaves: number;
  lastError: string | null;
}

export function createInitialOnboardingState(
  snapshot: IdentitySnapshot | null,
): IdentityOnboardingState {
  const draft: IdentityManifest = snapshot?.identity
    ? {
        ...snapshot.identity,
        creator: { ...snapshot.identity.creator },
        night: { ...snapshot.identity.night },
        day: { ...snapshot.identity.day },
        orb: [snapshot.identity.orb[0], snapshot.identity.orb[1]],
      }
    : {
        ...DEFAULT_IDENTITY,
        creator: { ...DEFAULT_IDENTITY.creator },
        night: { ...DEFAULT_IDENTITY.night },
        day: { ...DEFAULT_IDENTITY.day },
        orb: [DEFAULT_IDENTITY.orb[0], DEFAULT_IDENTITY.orb[1]],
      };

  const voice: VoiceConfig = snapshot?.voice ? { ...snapshot.voice } : { ...DEFAULT_VOICE_CONFIG };
  const paletteId = detectPaletteId(draft);
  const hasCustomIdentity = Boolean(
    snapshot &&
      (snapshot.identity.name.trim() !== DEFAULT_IDENTITY.name ||
        snapshot.identity.tagline.trim() !== DEFAULT_IDENTITY.tagline),
  );
  const hasCustomPalette = Boolean(paletteId && paletteId !== CURATED_PALETTES[0].id);

  return {
    active: false,
    activeStep: 'identity',
    completed: {
      identity: hasCustomIdentity,
      palette: hasCustomPalette,
      pet: Boolean(snapshot?.has_custom_pet),
      voice: Boolean(voice.adapter_sha256 || voice.consent_ref),
      commit: Boolean(snapshot && snapshot.commit_count > 1),
    },
    draft,
    soul: snapshot?.soul ?? '',
    voice,
    selectedPaletteId: paletteId ?? CURATED_PALETTES[0].id,
    selectedPetId: CURATED_PETS[0].id,
    customPetBrief: '',
    voiceMode: voice.adapter_sha256 ? 'studio' : 'default',
    headSha: snapshot?.head_sha ?? null,
    commitCount: snapshot?.commit_count ?? 0,
    progressiveSaves: 0,
    lastError: null,
  };
}

export function buildChecklistItems(state: IdentityOnboardingState): OnboardingChecklistItem[] {
  const palette = state.selectedPaletteId ? findCuratedPalette(state.selectedPaletteId) : null;
  const pet = findCuratedPet(state.selectedPetId) ?? CURATED_PETS[0];

  const summaries: Record<OnboardingStepId, string | null> = {
    identity: state.draft.name.trim() || 'Alex',
    palette: palette ? palette.label : 'Paleta personalizada',
    pet: state.customPetBrief.trim() ? 'Companheiro sob medida' : pet.name,
    voice: state.voiceMode === 'studio' ? 'Estúdio guiado' : 'Voz natural',
    commit:
      state.completed.commit || (state.commitCount > 0 && Boolean(state.headSha))
        ? 'Salvo automaticamente'
        : null,
  };

  return ONBOARDING_STEPS.map((id) => {
    const done = state.completed[id];
    const status: 'pending' | 'active' | 'done' =
      done ? 'done' : state.activeStep === id ? 'active' : 'pending';
    return {
      id,
      label: STEP_LABELS[id],
      status,
      summary: done || state.activeStep === id ? summaries[id] : null,
    };
  });
}

export function nextIncompleteStep(
  completed: Record<OnboardingStepId, boolean>,
  afterStep?: OnboardingStepId,
): OnboardingStepId {
  const startIdx = afterStep ? ONBOARDING_STEPS.indexOf(afterStep) + 1 : 0;
  for (let i = startIdx; i < ONBOARDING_STEPS.length; i += 1) {
    const step = ONBOARDING_STEPS[i];
    if (!completed[step]) return step;
  }
  for (const step of ONBOARDING_STEPS) {
    if (!completed[step]) return step;
  }
  return 'commit';
}

export function applyPaletteToManifest(
  draft: IdentityManifest,
  palette: CuratedPalette,
): IdentityManifest {
  return {
    ...draft,
    night: { ...palette.night },
    day: { ...palette.day },
    orb: [palette.orb[0], palette.orb[1]],
    tui: palette.tui,
  };
}

export interface ConversationalIdentityPatch {
  name?: string;
  tagline?: string;
  creatorHandle?: string;
  paletteId?: string;
  petId?: string;
  customPetBrief?: string;
  voiceMode?: 'default' | 'studio';
  soulAppend?: string;
  wantsCommit?: boolean;
  wantsStartOnboarding?: boolean;
  requestedStep?: OnboardingStepId;
}

const START_ONBOARDING_RE =
  /\b(?:moldar\s+(?:minha|sua|a)\s+identidade|configurar\s+(?:minha|sua|a)\s+identidade|personalizar\s+(?:o\s+alex|minha\s+identidade|sua\s+identidade|identidade)|shape\s+(?:my|your)\s+identity|customize\s+identity|auto[-\s]?ajuste\s+de\s+identidade)\b/i;

const COMMIT_INTENT_RE =
  /\b(?:gravar\s+identidade|salvar\s+(?:tudo|identidade|agora)|confirmar\s+identidade|pode\s+(?:salvar|gravar|commitar|confirmar)|finalizar\s+identidade|commit(?:ar)?\s+(?:a\s+)?identidade|commit\s+identity|save\s+identity)\b/i;

const PALETTE_MATCHERS: Array<{ id: string; re: RegExp }> = [
  { id: 'alexandria-gold', re: /\b(?:alexandria\s*gold|ouro\s+de\s+alexandria|dourad[ao]|gold)\b/i },
  { id: 'aegean-slate', re: /\b(?:aegean\s*night|aegean\s*slate|aegean|egeu|azul\s+noturno|slate)\b/i },
  { id: 'sage-parchment', re: /\b(?:botanical\s*sage|sage\s*parchment|sage|s[áa]lvia|bot[âa]nic[ao]|verde\s+suave)\b/i },
  { id: 'copper-nocturne', re: /\b(?:rose\s*copper|copper\s*nocturne|copper|cobre|ros[êe]\s*cobre)\b/i },
];

const PET_MATCHERS: Array<{ id: string; re: RegExp }> = [
  { id: 'owl-gold', re: /\b(?:alex\s*owl|owl|coruja)\b/i },
  { id: 'fox-copper', re: /\b(?:copper\s*fox|fox|raposa)\b/i },
  { id: 'cat-aegean', re: /\b(?:library\s*cat|cat|gato|gatinh[ao])\b/i },
  { id: 'octopus-ivory', re: /\b(?:parallel\s*octo|octopus|octo|polvo)\b/i },
];

function cleanExtractedPhrase(raw: string, maxLen: number): string {
  return raw
    .trim()
    .replace(/^["'“”‘’]+|["'“”‘’]+$/g, '')
    .replace(/[.,;!?]+$/g, '')
    .trim()
    .slice(0, maxLen);
}

import { isShortSingleIntentCommand } from './settingsRuntime';

/**
 * Extract structured identity customizations from short, explicit PT-BR or EN commands.
 * Strictly gated so multi-sentence prompts or technical instructions mentioning "name:"
 * or tool names (e.g. "alex-desktop") NEVER hijack the turn or silently rename Alex.
 */
export function parseConversationalIdentityIntent(
  text: string,
  opts: { onboardingActive: boolean },
): ConversationalIdentityPatch {
  const message = text.trim();
  const patch: ConversationalIdentityPatch = {};
  if (!isShortSingleIntentCommand(message)) return patch;

  if (START_ONBOARDING_RE.test(message)) {
    patch.wantsStartOnboarding = true;
  }

  // Name extraction: require explicit self-naming verb when onboarding is inactive
  // (never let "name: alex-desktop" inside a technical prompt silently rename Alex!).
  const namePatterns = [
    /(?:chame-se|cham[ea]-se|se\s+chame|pode\s+se\s+chamar|te\s+chamar\s+de)\s+["'“]?([^,.;!?\n]+?)(?=["'”]?(?:\s*(?:,|;|com\s+(?:paleta|tagline|lema|pet|voz)|paleta\b|tagline\b|lema\b|pet\b|voz\b|e\s+(?:paleta|tagline|lema|pet|voz)\b)|$))/i,
    /(?:mude|alterar|trocar|definir|defina|coloque|colocar)\s+(?:o\s+|seu\s+)?nome\s+(?:para|como)\s+["'“]?([^,.;!?\n]+?)(?=["'”]?(?:\s*(?:,|;|com\s+(?:paleta|tagline|lema|pet|voz)|paleta\b|tagline\b|lema\b|pet\b|voz\b|e\s+(?:paleta|tagline|lema|pet|voz)\b)|$))/i,
    /(?:call\s+yourself|your\s+name\s+is|rename\s+(?:yourself\s+)?to)\s+["'“]?([^,.;!?\n]+?)(?=["'”]?(?:\s*(?:,|;|palette\b|tagline\b|pet\b|voice\b|and\s+(?:palette|tagline|pet|voice)\b)|$))/i,
    ...(opts.onboardingActive
      ? [
          /(?:seu\s+nome\s+(?:é|sera|será|vai\s+ser)|nome\s*[:=])\s*["'“]?([^,.;!?\n]+?)(?=["'”]?(?:\s*(?:,|;|paleta\b|tagline\b|lema\b|pet\b|voz\b|e\s+(?:paleta|tagline|lema|pet|voz)\b)|$))/i,
          /(?:name\s*[:=])\s*["'“]?([^,.;!?\n]+?)(?=["'”]?(?:\s*(?:,|;|palette\b|tagline\b|pet\b|voice\b|and\s+(?:palette|tagline|pet|voice)\b)|$))/i,
        ]
      : [
          /(?:seu\s+nome\s+(?:é|sera|será|vai\s+ser))\s+["'“]?([^,.;!?\n]+?)(?=["'”]?(?:\s*(?:,|;|paleta\b|tagline\b|lema\b|pet\b|voz\b|e\s+(?:paleta|tagline|lema|pet|voz)\b)|$))/i,
        ]),
  ];
  for (const re of namePatterns) {
    const m = re.exec(message);
    if (m?.[1]) {
      const candidate = cleanExtractedPhrase(m[1], 64);
      if (candidate.length >= 2) {
        patch.name = candidate;
        break;
      }
    }
  }

  // Tagline extraction: require explicit `tagline:`/`lema:` unless onboarding is active
  const taglinePatterns = opts.onboardingActive
    ? [
        /(?:tagline|lema|subt[íi]tulo|descri[çc][ãa]o|prop[óo]sito)\s*(?::|=|para|como)\s*["'“]?([^;\n]+?)(?=["'”]?(?:\s*(?:;|paleta\b|pet\b|voz\b)|$))/i,
      ]
    : [
        /(?:tagline|lema)\s*(?::|=)\s*["'“]?([^;\n]+?)(?=["'”]?(?:\s*(?:;|paleta\b|pet\b|voz\b)|$))/i,
      ];
  for (const re of taglinePatterns) {
    const m = re.exec(message);
    if (m?.[1]) {
      const candidate = cleanExtractedPhrase(m[1], 160);
      if (candidate.length >= 3) {
        patch.tagline = candidate;
        break;
      }
    }
  }

  // Palette extraction: match curated palette names when onboarding is active OR when "paleta/palette/tema/cor" is mentioned
  const mentionsPaletteWord = /\b(?:paleta|palette|cores|tema\s+de\s+cor|visual)\b/i.test(message);
  if (opts.onboardingActive || mentionsPaletteWord) {
    for (const matcher of PALETTE_MATCHERS) {
      if (matcher.re.test(message)) {
        patch.paletteId = matcher.id;
        break;
      }
    }
  }

  // Pet extraction: match curated pets when onboarding is active OR when "pet/mascote/companheiro" is mentioned
  const mentionsPetWord = /\b(?:pet|mascote|companheiro|bichinho|living\s+pet)\b/i.test(message);
  if (opts.onboardingActive || mentionsPetWord) {
    for (const matcher of PET_MATCHERS) {
      if (matcher.re.test(message)) {
        patch.petId = matcher.id;
        break;
      }
    }
  }

  // Voice extraction
  if (opts.onboardingActive || /\b(?:voz|voice|voxcpm)\b/i.test(message)) {
    if (/\b(?:gravar\s+(?:minha\s+)?voz|est[úu]dio\s+de\s+voz|clonar\s+voz|voice\s+studio|custom\s+voice|lora)\b/i.test(message)) {
      patch.voiceMode = 'studio';
    } else if (/\b(?:voz\s+padr[ãa]o|manter\s+(?:a\s+)?voz|default\s+voice|usar\s+voz\s+padr[ãa]o|voxcpm2?\s+padr[ãa]o)\b/i.test(message)) {
      patch.voiceMode = 'default';
    }
  }

  // Soul note extraction: "alma: ..." or "soul: ..."
  const soulMatch = /(?:^|[\s,;])(?:alma|soul|princ[íi]pios)\s*[:=]\s*([^\n]+)/i.exec(message);
  if (soulMatch?.[1]) {
    const candidate = cleanExtractedPhrase(soulMatch[1], 400);
    if (candidate.length >= 4) {
      patch.soulAppend = candidate;
    }
  }

  // Commit intent
  if (opts.onboardingActive && COMMIT_INTENT_RE.test(message)) {
    patch.wantsCommit = true;
  }

  // Explicit step navigation when user asks to jump to a step without providing a value
  if (opts.onboardingActive) {
    if (!patch.paletteId && /\b(?:ver|mostrar|escolher|mudar|trocar)\s+(?:as?\s+)?paletas?\b/i.test(message)) {
      patch.requestedStep = 'palette';
    } else if (!patch.petId && /\b(?:ver|mostrar|escolher|mudar|trocar)\s+(?:o\s+)?(?:pet|mascote)\b/i.test(message)) {
      patch.requestedStep = 'pet';
    } else if (!patch.voiceMode && /\b(?:ver|mostrar|escolher|configurar|mudar)\s+(?:a\s+)?voz\b/i.test(message)) {
      patch.requestedStep = 'voice';
    } else if (!patch.name && /\b(?:mudar|trocar|escolher)\s+(?:o\s+)?nome\b/i.test(message)) {
      patch.requestedStep = 'identity';
    } else if (!patch.wantsCommit && /\b(?:ver|revisar|editar)\s+(?:a\s+)?(?:alma|soul|resumo)\b/i.test(message)) {
      patch.requestedStep = 'commit';
    }
  }

  return patch;
}

export function hasIdentityMutations(patch: ConversationalIdentityPatch): boolean {
  return Boolean(
    patch.name ||
      patch.tagline ||
      patch.creatorHandle ||
      patch.paletteId ||
      patch.petId ||
      patch.customPetBrief ||
      patch.voiceMode ||
      patch.soulAppend ||
      patch.wantsCommit,
  );
}

/**
 * Builds concise live checklist context for Alex's system prompt so natural language
 * turns stay tightly synchronized with the inline jsonRender onboarding cards.
 */
export function buildOnboardingSystemContext(
  state: IdentityOnboardingState,
  justApplied?: string[],
): string {
  const items = buildChecklistItems(state);
  const lines = items.map((item) => {
    const mark = item.status === 'done' ? '[x]' : item.status === 'active' ? '[>]' : '[ ]';
    return `${mark} ${item.label}${item.summary ? ` (${item.summary})` : ''}`;
  });
  const doneCount = items.filter((i) => i.status === 'done').length;
  const palettesList = CURATED_PALETTES.map((p) => p.label).join(', ');
  const petsList = CURATED_PETS.map((p) => p.name).join(', ');
  const appliedNote =
    justApplied && justApplied.length > 0
      ? ` Acabamos de aplicar e salvar automaticamente: ${justApplied.join('; ')}.`
      : '';

  return (
    ` Modo de personalização conversacional de identidade ativo (${doneCount}/${ONBOARDING_STEPS.length} marcos concluídos).` +
    ` Checklist atual: ${lines.join(' | ')}.` +
    ` Etapa em foco: ${STEP_LABELS[state.activeStep]}.` +
    ` Identidade em rascunho: nome "${state.draft.name}", frase de propósito "${state.draft.tagline}".` +
    ` Paletas disponíveis: ${palettesList}.` +
    ` Pets vivos disponíveis: ${petsList}.` +
    appliedNote +
    ' Conduza com calor e leveza no estilo "Her" em 1 a 3 frases naturais em português do Brasil, sem listas, sem markdown e sem jargões técnicos (não mencione Git, commits, SHAs, rotas de API, arquivos ou nomes de modelos), lembrando que a pessoa pode clicar nos cartões abaixo ou apenas falar o que quer mudar.'
  );
}
