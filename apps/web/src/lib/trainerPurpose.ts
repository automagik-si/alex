export const TRAINER_LOOP_MODE_IDS = [
  'benchmark_gym',
  'live_shadow',
  'dataset_curation',
] as const;

export type TrainerLoopMode = (typeof TRAINER_LOOP_MODE_IDS)[number];

export interface TrainerPluginPreset {
  id: string;
  slug: string;
  label: string;
  subtitle: string;
  hint: string;
}

export interface TrainerLoopModeMeta {
  id: TrainerLoopMode;
  label: string;
  shortLabel: string;
  subtitle: string;
  detail: string;
  focusEn: string;
}

export interface TrainerSessionConfig {
  active: boolean;
  pluginSlug: string;
  pluginLabel: string;
  isCustomPlugin: boolean;
  loopMode: TrainerLoopMode;
  configured: boolean;
}

export const TRAINER_PLUGIN_PRESETS: readonly TrainerPluginPreset[] = [
  {
    id: 'hands',
    slug: 'hands',
    label: 'Hands · Desktop Control',
    subtitle: 'hands',
    hint: 'Controle de desktop, GUI, árvore de acessibilidade e calibração OSWorld',
  },
  {
    id: 'voice',
    slug: 'voice',
    label: 'Voice',
    subtitle: 'voice',
    hint: 'Áudio ao vivo, latência ponta a ponta, STT/TTS e controle de barge-in',
  },
  {
    id: 'dataguard',
    slug: 'dataguard',
    label: 'DataGuard',
    subtitle: 'dataguard',
    hint: 'Privacidade, redação de PII e guardas rápidos System 1',
  },
  {
    id: 'workflow',
    slug: 'workflow',
    label: 'Workflow',
    subtitle: 'workflow',
    hint: 'Orquestração de tarefas, decisões de roteamento e execução confiável',
  },
] as const;

export const TRAINER_LOOP_MODES: readonly TrainerLoopModeMeta[] = [
  {
    id: 'benchmark_gym',
    label: 'Benchmark Gym',
    shortLabel: 'Benchmark Gym',
    subtitle: 'Oráculos externos independentes (ex.: OSWorld-MCP) + firewall de heldout',
    detail: 'Executa baterias calibradas sem misturar lanes e registra ganho real + Wh/token.',
    focusEn:
      'Benchmark Gym — run calibrated evaluation cohorts (e.g. OSWorld-MCP) with independent external oracles, strict lane separation, heldout firewall, and structured trajectory + Wh/token logging.',
  },
  {
    id: 'live_shadow',
    label: 'Live Shadow / Dogfood',
    shortLabel: 'Live Shadow',
    subtitle: 'Captura trajetórias reais + sinais implícitos de recompensa',
    detail: 'Observa o uso real sem atrapalhar, registrando correções, recuperações e custo.',
    focusEn:
      'Live Shadow / Dogfood — capture real operational trajectories alongside implicit reward signals (human overrides, retries, latency, and Wh/token economics) without leaking heldout tasks.',
  },
  {
    id: 'dataset_curation',
    label: 'Dataset Curation',
    shortLabel: 'Dataset Curation',
    subtitle: 'Filtra e exporta pares SFT/RL para destilação de modelos',
    detail: 'Seleciona trajetórias verificadas para Action Decision Models, routing heads e LoRAs.',
    focusEn:
      'Dataset Curation — audit, deduplicate, filter, and export verified SFT/RL trajectory pairs with Wh/token economics for distilling specialized small models (Action Decision Models, routing heads, LoRAs).',
  },
] as const;

export const BENCHMARK_HYGIENE_RULES: readonly string[] = [
  'Never blend gui_only or gui_ax lanes with hybrid lanes in the same cohort, aggregate score, or training slice.',
  'Use independent external oracles only for task verification (never self-grade or let the evaluated policy certify its own success).',
  'Enforce a strict heldout firewall: never train on, tune prompts against, or leak heldout benchmark items into training datasets.',
  'Log structured verified trajectories with Wh/token economics so curated runs can distill cleanly into small specialist models (Action Decision Models, routing heads, LoRAs).',
] as const;

export function normalizePluginSlug(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

export function findTrainerPluginPreset(slugOrId: string): TrainerPluginPreset | undefined {
  const clean = normalizePluginSlug(slugOrId);
  if (!clean) return undefined;
  return TRAINER_PLUGIN_PRESETS.find((p) => p.id === clean || p.slug === clean);
}

export function findTrainerLoopMode(mode: string): TrainerLoopModeMeta {
  return (
    TRAINER_LOOP_MODES.find((m) => m.id === mode) ??
    TRAINER_LOOP_MODES[0]
  );
}

export function resolveTrainerPlugin(slugOrId: string): {
  pluginSlug: string;
  pluginLabel: string;
  isCustomPlugin: boolean;
} {
  const preset = findTrainerPluginPreset(slugOrId);
  if (preset) {
    return {
      pluginSlug: preset.slug,
      pluginLabel: preset.label,
      isCustomPlugin: false,
    };
  }
  const normalized = normalizePluginSlug(slugOrId);
  if (!normalized) {
    const fallback = TRAINER_PLUGIN_PRESETS[0];
    return {
      pluginSlug: fallback.slug,
      pluginLabel: fallback.label,
      isCustomPlugin: false,
    };
  }
  return {
    pluginSlug: normalized,
    pluginLabel: normalized,
    isCustomPlugin: true,
  };
}

export function createInitialTrainerConfig(
  partial?: Partial<Pick<TrainerSessionConfig, 'pluginSlug' | 'loopMode' | 'active' | 'configured'>>,
): TrainerSessionConfig {
  const resolved = resolveTrainerPlugin(partial?.pluginSlug ?? 'hands');
  const mode = findTrainerLoopMode(partial?.loopMode ?? 'benchmark_gym').id;
  return {
    active: partial?.active ?? false,
    pluginSlug: resolved.pluginSlug,
    pluginLabel: resolved.pluginLabel,
    isCustomPlugin: resolved.isCustomPlugin,
    loopMode: mode,
    configured: partial?.configured ?? false,
  };
}

export function applyTrainerSelection(
  current: TrainerSessionConfig,
  selection: { pluginSlug: string; loopMode: TrainerLoopMode; configured?: boolean },
): TrainerSessionConfig {
  const resolved = resolveTrainerPlugin(selection.pluginSlug);
  const mode = findTrainerLoopMode(selection.loopMode).id;
  return {
    ...current,
    active: true,
    pluginSlug: resolved.pluginSlug,
    pluginLabel: resolved.pluginLabel,
    isCustomPlugin: resolved.isCustomPlugin,
    loopMode: mode,
    configured: selection.configured ?? current.configured,
  };
}

export function formatTrainerReceipt(config: TrainerSessionConfig): string {
  const mode = findTrainerLoopMode(config.loopMode);
  return `${config.pluginLabel} · ${mode.shortLabel}`;
}

export function formatTrainerConfirmationCopy(config: TrainerSessionConfig): string {
  const mode = findTrainerLoopMode(config.loopMode);
  if (config.loopMode === 'benchmark_gym') {
    return (
      `Ciclo Trainer calibrado para ${config.pluginLabel} em ${mode.label}. ` +
      'Vou manter lanes gui_only/gui_ax estritamente separados de hybrid, validar apenas com oráculos externos independentes, preservar o firewall de heldout e registrar trajetórias verificadas com economia Wh/token. ' +
      'Qual bateria ou tarefa de benchmark vamos rodar primeiro?'
    );
  }
  if (config.loopMode === 'live_shadow') {
    return (
      `Ciclo Trainer calibrado para ${config.pluginLabel} em ${mode.label}. ` +
      'Vou acompanhar trajetórias reais e sinais implícitos de recompensa com higiene estrita de heldout e registro de Wh/token para destilação futura. ' +
      'Qual fluxo real ou sessão de dogfood você quer observar agora?'
    );
  }
  return (
    `Ciclo Trainer calibrado para ${config.pluginLabel} em ${mode.label}. ` +
    'Vou auditar e filtrar pares SFT/RL somente a partir de trajetórias verificadas por oráculos independentes, sem contaminação de heldout e sem misturar lanes gui_only/gui_ax com hybrid. ' +
    'Qual conjunto de trajetórias ou critério de qualidade vamos curar primeiro?'
  );
}

/**
 * Build the structured LLM system context injected while the Trainer purpose is active.
 * Keeps Alex aligned on the selected target plugin, training loop mode, mandatory
 * benchmark hygiene rules, and bilingual English / PT-BR guidance.
 */
export function buildTrainerSystemContext(config: TrainerSessionConfig | null | undefined): string {
  if (!config || !config.active) return '';
  const mode = findTrainerLoopMode(config.loopMode);
  const statusTag = config.configured ? 'confirmed' : 'draft-in-setup';
  const rulesBlock = BENCHMARK_HYGIENE_RULES.map((rule, i) => `${i + 1}) ${rule}`).join(' ');

  return (
    ' Active Purpose: Trainer (Plugin & Model Trainer). ' +
    `Setup status: ${statusTag}. ` +
    `Target plugin/specialist: ${config.pluginLabel} (slug: ${config.pluginSlug}${config.isCustomPlugin ? ', custom' : ''}). ` +
    `Training loop mode: ${mode.label} (${mode.id}) — ${mode.focusEn} ` +
    `Mandatory benchmark hygiene rules (non-negotiable): ${rulesBlock} ` +
    'Respond naturally in the user’s language (English or PT-BR), keeping the training loop grounded, evidence-driven, and ready to log structured trajectories and Wh/token economics.'
  );
}
