/**
 * Dynamic Settings Ontology Live Runtime Store (`apps/web`).
 *
 * Loads once via `GET /_alex/settings`, updates live directly from `PUT`/`PATCH`/`DELETE`
 * responses, and synchronizes across same-origin tabs via `BroadcastChannel("alex.settings.v1")`
 * (ZERO persistent SSE sockets, preventing HTTP/1.1 6-socket origin starvation).
 */

import { useSyncExternalStore } from 'react';
import { bestButtonInk, contrastRatio } from './identityApi';
import {
  SETTING_SCHEMA_V1,
  SETTINGS_SNAPSHOT_SCHEMA_V1,
  deleteSettingDefinition,
  fetchSettingsSnapshot,
  patchSettingValue,
  upsertSettingDefinition,
  type SettingDefinition,
  type SettingEntry,
  type SettingsApiResult,
  type SettingsSnapshot,
} from './settingsApi';
import {
  DEFAULT_STREAM_ANIMATION,
  type StreamAnimationConfig,
  type StreamAnimationMode,
} from './streamPacer';

export interface ObservabilityToolCallsConfig {
  visible: boolean;
  expandByDefault: boolean;
  showArgs: boolean;
  showOutput: boolean;
}

export interface ObservabilitySpawnedChildrenConfig {
  visible: boolean;
  expandByDefault: boolean;
  showChildTools: boolean;
}

export interface CustomColorsConfig {
  enabled: boolean;
  ground: string;
  text: string;
  accent: string;
}

export interface SettingsDerivedState {
  theme: 'night' | 'day';
  colors: CustomColorsConfig;
  streamAnimation: StreamAnimationConfig;
  toolCalls: ObservabilityToolCallsConfig;
  spawnedChildren: ObservabilitySpawnedChildrenConfig;
  telemetryStrip: 'show' | 'compact' | 'hide';
  motion: 'auto' | 'full' | 'reduced';
  model: string;
  streamOpen: boolean;
  trainingXray: boolean;
  promptFragments: string[];
}

export const BUILTIN_FALLBACK_SETTINGS: SettingEntry[] = [
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'appearance.theme',
      category: 'appearance',
      label: 'Tema (Noite / Dia)',
      description: 'Alterna a atmosfera principal entre Noite (obsidiana) e Dia (travertino).',
      scope: 'owner',
      control: {
        kind: 'enum',
        options: [
          { value: 'night', label: 'Noite', hint: 'Obsidiana quente e ouro antigo' },
          { value: 'day', label: 'Dia', hint: 'Travertino claro e tinta sépia' },
        ],
      },
      default: 'night',
      bindings: [
        { target: 'dom_attr', name: 'data-theme' },
        { target: 'runtime_knob', key: 'appearance.theme' },
      ],
    },
    value: 'night',
  },
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'appearance.colors',
      category: 'appearance',
      label: 'Cores personalizadas',
      description: 'Sobrepõe fundo, texto e destaque em tempo real mantendo contraste WCAG 2.2 AA.',
      scope: 'owner',
      control: {
        kind: 'compound',
        fields: [
          { kind: 'boolean', key: 'enabled', label: 'Ativar cores personalizadas' },
          { kind: 'color', key: 'ground', label: 'Fundo' },
          { kind: 'color', key: 'text', label: 'Texto', contrast_against: 'ground', min_ratio: 4.5 },
          { kind: 'color', key: 'accent', label: 'Destaque', contrast_against: 'ground', min_ratio: 3.0 },
        ],
      },
      default: { enabled: false, ground: '#0f0d0c', text: '#ebe6da', accent: '#d9b45a' },
      bindings: [{ target: 'runtime_knob', key: 'appearance.colors' }],
    },
    value: { enabled: false, ground: '#0f0d0c', text: '#ebe6da', accent: '#d9b45a' },
  },
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'experience.stream-animation',
      category: 'experience',
      label: 'Animação de streaming',
      description: 'Controla como as respostas do Alex fluem na tela: instantâneo, fade, palavra, sílaba ou velocidade limitada.',
      scope: 'owner',
      control: {
        kind: 'compound',
        fields: [
          {
            kind: 'enum',
            key: 'mode',
            label: 'Modo de ritmo',
            options: [
              { value: 'instant', label: 'Instantâneo', hint: 'Tão rápido quanto o token chega' },
              { value: 'fade', label: 'Fade suave', hint: 'Cada trecho surge com transição suave' },
              { value: 'word', label: 'Palavra por palavra', hint: 'Cadência limpa por palavra' },
              { value: 'syllable', label: 'Sílaba por sílaba', hint: 'Fluxo orgânico por sílaba (PT-BR & EN)' },
              { value: 'typewriter', label: 'Caractere por caractere', hint: 'Ritmo preciso de máquina de escrever' },
            ],
          },
          { kind: 'boolean', key: 'fade', label: 'Suavizar entrada (fade)' },
          { kind: 'boolean', key: 'speed_limit', label: 'Limitar velocidade' },
          { kind: 'range', key: 'units_per_sec', label: 'Velocidade', min: 6, max: 180, step: 2, unit: 'un/s' },
          { kind: 'range', key: 'fade_ms', label: 'Duração do fade', min: 40, max: 420, step: 20, unit: 'ms' },
        ],
      },
      default: { mode: 'word', fade: true, speed_limit: true, units_per_sec: 48, fade_ms: 180 },
      bindings: [
        { target: 'runtime_knob', key: 'stream.mode', from: 'mode' },
        { target: 'runtime_knob', key: 'stream.fade', from: 'fade' },
        { target: 'runtime_knob', key: 'stream.speedLimit', from: 'speed_limit' },
        { target: 'runtime_knob', key: 'stream.unitsPerSec', from: 'units_per_sec' },
        { target: 'css_var', name: '--stream-fade-ms', from: 'fade_ms', template: '{{value}}ms' },
        { target: 'dom_attr', name: 'data-stream-anim', from: 'mode' },
        { target: 'dom_attr', name: 'data-stream-fade', from: 'fade' },
      ],
    },
    value: { mode: 'word', fade: true, speed_limit: true, units_per_sec: 48, fade_ms: 180 },
  },
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'observability.tool-calls',
      category: 'observability',
      label: 'Chamadas de ferramentas',
      description: 'Mostra e permite clicar em cada ferramenta que o Alex executa durante a resposta.',
      scope: 'owner',
      control: {
        kind: 'compound',
        fields: [
          { kind: 'boolean', key: 'visible', label: 'Mostrar chamadas de ferramentas' },
          { kind: 'boolean', key: 'expand_by_default', label: 'Abrir detalhes automaticamente' },
          { kind: 'boolean', key: 'show_args', label: 'Mostrar argumentos (redigidos)' },
          { kind: 'boolean', key: 'show_output', label: 'Mostrar prévia do resultado' },
        ],
      },
      default: { visible: true, expand_by_default: false, show_args: true, show_output: true },
      bindings: [
        { target: 'runtime_knob', key: 'observability.toolCalls.visible', from: 'visible' },
        { target: 'runtime_knob', key: 'observability.toolCalls.expandByDefault', from: 'expand_by_default' },
        { target: 'runtime_knob', key: 'observability.toolCalls.showArgs', from: 'show_args' },
        { target: 'runtime_knob', key: 'observability.toolCalls.showOutput', from: 'show_output' },
      ],
    },
    value: { visible: true, expand_by_default: false, show_args: true, show_output: true },
  },
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'observability.spawned-children',
      category: 'observability',
      label: 'Filhos paralelos (Meeseeks)',
      description: 'Torna visíveis e clicáveis os subagentes, tarefas paralelas e slots de desktop criados pelo Alex.',
      scope: 'owner',
      control: {
        kind: 'compound',
        fields: [
          { kind: 'boolean', key: 'visible', label: 'Mostrar filhos paralelos' },
          { kind: 'boolean', key: 'expand_by_default', label: 'Expandir ações dos filhos' },
          { kind: 'boolean', key: 'show_child_tools', label: 'Mostrar ferramentas do filho' },
        ],
      },
      default: { visible: true, expand_by_default: false, show_child_tools: true },
      bindings: [
        { target: 'runtime_knob', key: 'observability.spawnedChildren.visible', from: 'visible' },
        { target: 'runtime_knob', key: 'observability.spawnedChildren.expandByDefault', from: 'expand_by_default' },
        { target: 'runtime_knob', key: 'observability.spawnedChildren.showChildTools', from: 'show_child_tools' },
      ],
    },
    value: { visible: true, expand_by_default: false, show_child_tools: true },
  },
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'experience.telemetry-strip',
      category: 'experience',
      label: 'Faixa de telemetria e energia',
      description: 'Mostra ou oculta velocidade, latência e consumo Wh/token abaixo de cada resposta.',
      scope: 'owner',
      control: {
        kind: 'enum',
        options: [
          { value: 'show', label: 'Completa' },
          { value: 'compact', label: 'Compacta' },
          { value: 'hide', label: 'Oculta' },
        ],
      },
      default: 'show',
      bindings: [
        { target: 'dom_attr', name: 'data-telemetry' },
        { target: 'runtime_knob', key: 'ui.telemetryStrip' },
      ],
    },
    value: 'show',
  },
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'experience.motion',
      category: 'experience',
      label: 'Movimento da interface',
      description: 'Controla transições e animações respeitando acessibilidade do sistema.',
      scope: 'owner',
      control: {
        kind: 'enum',
        options: [
          { value: 'auto', label: 'Automático (SO)' },
          { value: 'full', label: 'Completo' },
          { value: 'reduced', label: 'Reduzido' },
        ],
      },
      default: 'auto',
      bindings: [
        { target: 'dom_attr', name: 'data-motion' },
        { target: 'runtime_knob', key: 'experience.motion' },
      ],
    },
    value: 'auto',
  },
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'runtime.model',
      category: 'runtime',
      label: 'Rota de modelo',
      description: 'Define a rota padrão do motor (automático, conversa rápida, código ou baixo consumo).',
      scope: 'owner',
      control: {
        kind: 'enum',
        options: [
          { value: 'alex', label: 'alex', hint: 'Roteamento automático' },
          { value: 'alex-talk', label: 'alex-talk', hint: 'Conversa rápida' },
          { value: 'alex-code', label: 'alex-code', hint: 'Código e ferramentas' },
          { value: 'alex-eco', label: 'alex-eco', hint: 'Baixo consumo' },
        ],
      },
      default: 'alex',
      bindings: [{ target: 'runtime_knob', key: 'runtime.model' }],
    },
    value: 'alex',
  },
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'dev.json-stream',
      category: 'observability',
      label: 'Fluxo JSON lateral',
      description: 'Abre ou fecha o painel técnico de patches RFC 6902 ao vivo.',
      scope: 'owner',
      control: { kind: 'boolean' },
      default: false,
      bindings: [{ target: 'runtime_knob', key: 'ui.streamOpen' }],
    },
    value: false,
  },
  {
    source: 'builtin',
    overrides_builtin: false,
    definition: {
      schema: SETTING_SCHEMA_V1,
      id: 'supervision.training-xray',
      category: 'observability',
      label: 'Raio-X de supervisão',
      description: 'Exibe metadados internos de treino nas conversas supervisionadas (quando autorizado).',
      scope: 'owner',
      control: { kind: 'boolean' },
      default: false,
      bindings: [{ target: 'runtime_knob', key: 'supervision.xray' }],
    },
    value: false,
  },
];

export function createFallbackSettingsSnapshot(): SettingsSnapshot {
  return {
    schema: SETTINGS_SNAPSHOT_SCHEMA_V1,
    seq: 0,
    head_sha: null,
    commit_count: 0,
    settings: BUILTIN_FALLBACK_SETTINGS.map((e) => ({
      ...e,
      value: typeof e.value === 'object' && e.value !== null ? { ...(e.value as Record<string, unknown>) } : e.value,
    })),
  };
}

function asObj(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function extractBindingValue(entry: SettingEntry, from?: string): unknown {
  if (!from) return entry.value;
  return asObj(entry.value)[from];
}

function interpolateTemplate(template: string, value: unknown): string {
  const obj = asObj(value);
  return template.replace(/\{\{\s*([a-zA-Z0-9_-]+)\s*\}\}/g, (_m, key: string) => {
    if (key === 'value') return String(value ?? '');
    if (key in obj) return String(obj[key] ?? '');
    return '';
  });
}

const SAFE_CSS_VAR_RE = /^--[a-z0-9][a-z0-9-]{0,47}$/;
const SAFE_CSS_VALUE_RE = /^[#a-zA-Z0-9.,%()/_+\s-]{1,96}$/;
const SAFE_DOM_ATTR_RE = /^data-(?:theme|telemetry|motion|stream-[a-z0-9-]{1,32}|alex-[a-z0-9-]{1,40})$/;

export function deriveSettingsState(snapshot: SettingsSnapshot): SettingsDerivedState {
  const byId = new Map<string, SettingEntry>();
  for (const entry of snapshot.settings) {
    byId.set(entry.definition.id, entry);
  }

  const themeRaw = byId.get('appearance.theme')?.value;
  const theme: 'night' | 'day' = themeRaw === 'day' ? 'day' : 'night';

  const colorsRaw = asObj(byId.get('appearance.colors')?.value);
  const colors: CustomColorsConfig = {
    enabled: Boolean(colorsRaw.enabled),
    ground: typeof colorsRaw.ground === 'string' ? colorsRaw.ground : '#0f0d0c',
    text: typeof colorsRaw.text === 'string' ? colorsRaw.text : '#ebe6da',
    accent: typeof colorsRaw.accent === 'string' ? colorsRaw.accent : '#d9b45a',
  };

  const saRaw = asObj(byId.get('experience.stream-animation')?.value);
  const validModes: StreamAnimationMode[] = ['instant', 'fade', 'word', 'syllable', 'typewriter'];
  const saMode = validModes.includes(saRaw.mode as StreamAnimationMode)
    ? (saRaw.mode as StreamAnimationMode)
    : DEFAULT_STREAM_ANIMATION.mode;
  const streamAnimation: StreamAnimationConfig = {
    mode: saMode,
    fade: typeof saRaw.fade === 'boolean' ? saRaw.fade : DEFAULT_STREAM_ANIMATION.fade,
    speedLimit:
      typeof saRaw.speed_limit === 'boolean' ? saRaw.speed_limit : DEFAULT_STREAM_ANIMATION.speedLimit,
    unitsPerSec:
      typeof saRaw.units_per_sec === 'number' && Number.isFinite(saRaw.units_per_sec)
        ? Math.max(6, Math.min(180, saRaw.units_per_sec))
        : DEFAULT_STREAM_ANIMATION.unitsPerSec,
    fadeMs:
      typeof saRaw.fade_ms === 'number' && Number.isFinite(saRaw.fade_ms)
        ? Math.max(40, Math.min(420, saRaw.fade_ms))
        : DEFAULT_STREAM_ANIMATION.fadeMs,
  };

  const tcRaw = asObj(byId.get('observability.tool-calls')?.value);
  const toolCalls: ObservabilityToolCallsConfig = {
    visible: typeof tcRaw.visible === 'boolean' ? tcRaw.visible : true,
    expandByDefault: typeof tcRaw.expand_by_default === 'boolean' ? tcRaw.expand_by_default : false,
    showArgs: typeof tcRaw.show_args === 'boolean' ? tcRaw.show_args : true,
    showOutput: typeof tcRaw.show_output === 'boolean' ? tcRaw.show_output : true,
  };

  const scRaw = asObj(byId.get('observability.spawned-children')?.value);
  const spawnedChildren: ObservabilitySpawnedChildrenConfig = {
    visible: typeof scRaw.visible === 'boolean' ? scRaw.visible : true,
    expandByDefault: typeof scRaw.expand_by_default === 'boolean' ? scRaw.expand_by_default : false,
    showChildTools: typeof scRaw.show_child_tools === 'boolean' ? scRaw.show_child_tools : true,
  };

  const telemetryRaw = byId.get('experience.telemetry-strip')?.value;
  const telemetryStrip: 'show' | 'compact' | 'hide' =
    telemetryRaw === 'compact' || telemetryRaw === 'hide' ? telemetryRaw : 'show';

  const motionRaw = byId.get('experience.motion')?.value;
  const motion: 'auto' | 'full' | 'reduced' =
    motionRaw === 'full' || motionRaw === 'reduced' ? motionRaw : 'auto';

  const modelRaw = byId.get('runtime.model')?.value;
  const model = typeof modelRaw === 'string' && modelRaw.trim() ? modelRaw : 'alex';

  const streamOpen = Boolean(byId.get('dev.json-stream')?.value);
  const trainingXray = Boolean(byId.get('supervision.training-xray')?.value);

  const promptFragments: string[] = [];
  for (const entry of snapshot.settings) {
    for (const b of entry.definition.bindings) {
      if (b.target === 'prompt_context') {
        const rendered = interpolateTemplate(b.template, entry.value).trim();
        if (rendered) promptFragments.push(rendered);
      }
    }
  }

  return {
    theme,
    colors,
    streamAnimation,
    toolCalls,
    spawnedChildren,
    telemetryStrip,
    motion,
    model,
    streamOpen,
    trainingXray,
    promptFragments,
  };
}

const appliedCssVars = new Set<string>();
const appliedDomAttrs = new Set<string>();

/** Apply declarative `css_var` & `dom_attr` bindings safely to `document.documentElement`. */
export function applySettingsToDocument(snapshot: SettingsSnapshot): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  const nextCssVars = new Map<string, string>();
  const nextDomAttrs = new Map<string, string>();

  for (const entry of snapshot.settings) {
    for (const b of entry.definition.bindings) {
      if (b.target === 'css_var' && SAFE_CSS_VAR_RE.test(b.name)) {
        const raw = extractBindingValue(entry, b.from);
        const formatted = b.template ? interpolateTemplate(b.template, raw) : String(raw ?? '');
        if (formatted && SAFE_CSS_VALUE_RE.test(formatted) && !formatted.toLowerCase().includes('url(')) {
          nextCssVars.set(b.name, formatted);
        }
      } else if (b.target === 'dom_attr' && SAFE_DOM_ATTR_RE.test(b.name)) {
        const raw = extractBindingValue(entry, b.from);
        const val = typeof raw === 'boolean' ? (raw ? 'on' : 'off') : String(raw ?? '').trim();
        if (val && val.length <= 48) {
          nextDomAttrs.set(b.name, val);
        }
      }
    }
  }

  // Apply custom colors only when explicitly enabled & WCAG AA compliant.
  const derived = deriveSettingsState(snapshot);
  if (derived.colors.enabled) {
    const textRatio = contrastRatio(derived.colors.text, derived.colors.ground) ?? 0;
    const accentRatio = contrastRatio(derived.colors.accent, derived.colors.ground) ?? 0;
    if (textRatio >= 4.5 && accentRatio >= 3.0) {
      nextCssVars.set('--ground', derived.colors.ground);
      nextCssVars.set('--text', derived.colors.text);
      nextCssVars.set('--gold', derived.colors.accent);
      nextCssVars.set('--gold-ink', derived.colors.accent);
      nextCssVars.set('--rfc7-btn-ink', bestButtonInk(derived.colors.accent));
    }
  }

  for (const prevVar of appliedCssVars) {
    if (!nextCssVars.has(prevVar)) {
      root.style.removeProperty(prevVar);
      appliedCssVars.delete(prevVar);
    }
  }
  for (const [name, val] of nextCssVars) {
    root.style.setProperty(name, val);
    appliedCssVars.add(name);
  }

  for (const prevAttr of appliedDomAttrs) {
    if (!nextDomAttrs.has(prevAttr)) {
      root.removeAttribute(prevAttr);
      appliedDomAttrs.delete(prevAttr);
    }
  }
  for (const [name, val] of nextDomAttrs) {
    root.setAttribute(name, val);
    appliedDomAttrs.add(name);
  }
}

/** Build compact system-prompt context exposing active settings & forge capability to Alex. */
export function buildSettingsSystemContext(snapshot: SettingsSnapshot): string {
  const derived = deriveSettingsState(snapshot);
  const ids = snapshot.settings.map((s) => s.definition.id).join(', ');
  const customPrompts = derived.promptFragments.length
    ? ` Active prompt_context settings: ${derived.promptFragments.join(' | ')}.`
    : '';
  return (
    ' Dynamic Settings Ontology (zero permanent UI chrome — everything is switchable conversationally or via Cmd/Ctrl+,): ' +
    `Active settings (${snapshot.settings.length}): [${ids}]. ` +
    `Current stream animation: mode=${derived.streamAnimation.mode}, fade=${derived.streamAnimation.fade}, speed_limit=${derived.streamAnimation.speedLimit} (${derived.streamAnimation.unitsPerSec} u/s). ` +
    `Observability: tool-calls=${derived.toolCalls.visible ? 'visible' : 'hidden'}, spawned-children=${derived.spawnedChildren.visible ? 'visible' : 'hidden'}. ` +
    'If the user asks for a setting that does not exist yet, use the alex-settings-forge skill to design a strict alex.setting.v1 manifest with css_var/dom_attr/runtime_knob/prompt_context bindings (WCAG 2.2 AA safe) and persist it via PUT /_alex/settings/<id> so it hot-reloads immediately.' +
    customPrompts
  );
}

// ---------------------------------------------------------------------------
// Reactive Settings Store (shared across App, Conversation, StreamPacer, Cards)
// ---------------------------------------------------------------------------

interface StoreState {
  snapshot: SettingsSnapshot;
  derived: SettingsDerivedState;
  connected: boolean;
  previousValues: Map<string, unknown>;
}

const SETTINGS_BROADCAST_CHANNEL = 'alex.settings.v1';

const listeners = new Set<() => void>();
let broadcastChannel: BroadcastChannel | null = null;
let state: StoreState = (() => {
  const snap = createFallbackSettingsSnapshot();
  return {
    snapshot: snap,
    derived: deriveSettingsState(snap),
    connected: false,
    previousValues: new Map(),
  };
})();

function emit() {
  for (const fn of listeners) fn();
}

function broadcastSnapshot(snap: SettingsSnapshot) {
  if (typeof BroadcastChannel === 'undefined') return;
  try {
    if (broadcastChannel) {
      broadcastChannel.postMessage({ type: 'snapshot', snapshot: snap });
    } else {
      const ch = new BroadcastChannel(SETTINGS_BROADCAST_CHANNEL);
      ch.postMessage({ type: 'snapshot', snapshot: snap });
      ch.close();
    }
  } catch {
    // ignore cross-context BroadcastChannel errors
  }
}

export function getSettingsStoreState(): StoreState {
  return state;
}

export function setSettingsSnapshot(next: SettingsSnapshot, opts?: { broadcast?: boolean }): void {
  state = {
    ...state,
    snapshot: next,
    derived: deriveSettingsState(next),
  };
  applySettingsToDocument(next);
  emit();
  if (opts?.broadcast) {
    broadcastSnapshot(next);
  }
}

export function getSettingEntry(id: string): SettingEntry | undefined {
  return state.snapshot.settings.find((e) => e.definition.id === id);
}

/** Optimistically update a setting locally, persist via `PATCH /_alex/settings/<id>/value`, and sync tabs via BroadcastChannel. */
export async function updateSettingLive(
  id: string,
  value: unknown,
  csrfToken?: string,
  commitMessage?: string,
): Promise<SettingsApiResult<SettingsSnapshot>> {
  const existing = getSettingEntry(id);
  if (existing) {
    state.previousValues.set(id, existing.value);
    const optimistic: SettingsSnapshot = {
      ...state.snapshot,
      settings: state.snapshot.settings.map((e) =>
        e.definition.id === id ? { ...e, value } : e,
      ),
    };
    setSettingsSnapshot(optimistic);
  }
  const res = await patchSettingValue(id, value, csrfToken, commitMessage);
  if (res.ok && res.data) {
    setSettingsSnapshot(res.data, { broadcast: true });
  } else if (!res.ok && res.status >= 400 && existing) {
    // Roll back on server Inner Ring rejection (e.g. WCAG contrast fail or 403)
    const rolled: SettingsSnapshot = {
      ...state.snapshot,
      settings: state.snapshot.settings.map((e) =>
        e.definition.id === id ? { ...e, value: existing.value } : e,
      ),
    };
    setSettingsSnapshot(rolled);
  }
  return res;
}

export async function forgeSettingLive(
  definition: SettingDefinition,
  opts?: { value?: unknown; csrfToken?: string; commitMessage?: string },
): Promise<SettingsApiResult<SettingsSnapshot>> {
  const res = await upsertSettingDefinition(definition.id, definition, opts);
  if (res.ok && res.data) {
    setSettingsSnapshot(res.data, { broadcast: true });
  }
  return res;
}

export async function revertSettingLive(
  id: string,
  csrfToken?: string,
): Promise<SettingsApiResult<SettingsSnapshot>> {
  const prev = state.previousValues.get(id);
  if (prev !== undefined) {
    state.previousValues.delete(id);
    return updateSettingLive(id, prev, csrfToken, `settings: undo ${id}`);
  }
  const existing = getSettingEntry(id);
  if (existing?.source === 'repo' && !existing.overrides_builtin) {
    const res = await deleteSettingDefinition(id, csrfToken);
    if (res.ok && res.data) setSettingsSnapshot(res.data, { broadcast: true });
    return res;
  }
  if (existing) {
    return updateSettingLive(id, existing.definition.default, csrfToken, `settings: reset ${id}`);
  }
  return { ok: false, status: 404, error: `Unknown setting ${id}` };
}

/**
 * Boot-time settings sync using ZERO persistent SSE sockets:
 * 1) Single `GET /_alex/settings` fetch on boot.
 * 2) Instant same-origin multi-tab sync via `BroadcastChannel("alex.settings.v1")`.
 * 3) Live updates from `PUT`/`PATCH`/`DELETE` responses.
 */
export function startSettingsLiveSync(): () => void {
  let cancelled = false;
  void fetchSettingsSnapshot().then((res) => {
    if (!cancelled && res.ok && res.data) {
      state = { ...state, connected: true };
      setSettingsSnapshot(res.data);
    }
  });

  let ch: BroadcastChannel | null = null;
  if (typeof BroadcastChannel !== 'undefined') {
    try {
      ch = new BroadcastChannel(SETTINGS_BROADCAST_CHANNEL);
      broadcastChannel = ch;
      ch.onmessage = (event: MessageEvent) => {
        if (cancelled) return;
        const payload = event.data as { type?: string; snapshot?: SettingsSnapshot } | null;
        if (payload?.type === 'snapshot' && payload.snapshot && Array.isArray(payload.snapshot.settings)) {
          setSettingsSnapshot(payload.snapshot);
        }
      };
    } catch {
      ch = null;
    }
  }

  return () => {
    cancelled = true;
    if (ch) {
      if (broadcastChannel === ch) broadcastChannel = null;
      ch.close();
    }
  };
}

export function useSettingsStore(): StoreState {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => state,
    () => state,
  );
}

// ---------------------------------------------------------------------------
// Conversational Settings Intent Parser (PT-BR & EN)
// ---------------------------------------------------------------------------

export interface ConversationalSettingsIntent {
  openOverview?: boolean;
  focusSettingId?: string;
  patch?: { id: string; value: unknown; summary: string };
  wantsForge?: { description: string };
}

export const MAX_CLIENT_INTENT_CHARS = 140;

/**
 * Strict client-side command gate: only short, single-line, single-sentence explicit
 * commands (<= 140 chars) may be intercepted locally. Normal multi-sentence coaching,
 * coding, or task prompts MUST ALWAYS reach the LLM untouched.
 */
export function isShortSingleIntentCommand(raw: string): boolean {
  const msg = raw.trim();
  if (!msg || msg.length > MAX_CLIENT_INTENT_CHARS) return false;
  if (msg.includes('\n')) return false;
  if (/[.!?]\s+\S/.test(msg)) return false;
  if (msg.includes('```') || msg.includes('{') || msg.includes('}')) return false;
  return true;
}

const OVERVIEW_RE =
  /^(?:(?:mostrar?|abrir?|ver|listar?|show|open|list)\s+(?:minhas\s+|as\s+|all\s+|my\s+)?(?:configuraç(?:ões|oes)|settings|preferências|preferencias)|\/settings|configuraç(?:ões|oes)|settings)[.!?]?$/i;

const FORGE_RE =
  /\b(?:cria(?:r)?|adiciona(?:r)?|faz(?:er)?|inventa(?:r)?|create|make|add|forge|build)\s+(?:uma?\s+|a\s+|new\s+)?(?:nova\s+)?(?:configuraç(?:ão|ao)|setting|preferência|preferencia|toggle|knob)\b/i;

const EXPLICIT_QUESTION_RE =
  /^(?:como|por\s+que|o\s+que|qual|quais|explica|explique|how|why|what|explain|can\s+you\s+explain|tell\s+me\s+about)\b/i;

export function parseConversationalSettingsIntent(
  raw: string,
  snapshot: SettingsSnapshot,
): ConversationalSettingsIntent | null {
  const msg = raw.trim();
  if (!isShortSingleIntentCommand(msg)) return null;
  if (EXPLICIT_QUESTION_RE.test(msg)) return null;
  const lower = msg.toLowerCase();

  if (OVERVIEW_RE.test(msg)) {
    return { openOverview: true };
  }

  if (FORGE_RE.test(msg)) {
    return { wantsForge: { description: msg } };
  }

  const derived = deriveSettingsState(snapshot);

  // 1. Theme switch (Day / Night)
  if (/\b(?:modo\s+dia|tema\s+(?:dia|claro)|day\s+mode|light\s+(?:mode|theme)|switch\s+to\s+day)\b/i.test(msg)) {
    return {
      focusSettingId: 'appearance.theme',
      patch: { id: 'appearance.theme', value: 'day', summary: 'Tema Dia ativado' },
    };
  }
  if (/\b(?:modo\s+noite|tema\s+(?:noite|escuro)|night\s+mode|dark\s+(?:mode|theme)|switch\s+to\s+night)\b/i.test(msg)) {
    return {
      focusSettingId: 'appearance.theme',
      patch: { id: 'appearance.theme', value: 'night', summary: 'Tema Noite ativado' },
    };
  }

  // 2. Stream Animation (`experience.stream-animation`)
  const mentionsStream =
    /\b(?:stream(?:ing)?|animaç(?:ão|ao)|s[íi]laba|syllable|palavra\s+por\s+palavra|word\s+(?:by|per)\s+word|typewriter|caractere\s+por\s+caractere|token\s+renders?|velocidade\s+de\s+stream|limit\s+speed|fade)\b/i.test(
      msg,
    );
  if (mentionsStream) {
    const cur = derived.streamAnimation;
    let nextMode: StreamAnimationMode = cur.mode;
    let nextFade = cur.fade;
    let nextSpeedLimit = cur.speedLimit;
    let nextUps = cur.unitsPerSec;
    let changed = false;

    if (/\b(?:s[íi]laba|syllable|silabe)\b/i.test(msg)) {
      nextMode = 'syllable';
      changed = true;
    } else if (/\b(?:palavra\s+por\s+palavra|word\s+(?:by|per)\s+word)\b/i.test(msg)) {
      nextMode = 'word';
      changed = true;
    } else if (/\b(?:instant[âa]neo|instant|as\s+fast\s+as|raw\s+token|sem\s+atraso|sem\s+animaç(?:ão|ao))\b/i.test(msg)) {
      nextMode = 'instant';
      nextSpeedLimit = false;
      changed = true;
    } else if (/\b(?:typewriter|caractere\s+por\s+caractere|letra\s+por\s+letra|char\s+by\s+char)\b/i.test(msg)) {
      nextMode = 'typewriter';
      changed = true;
    } else if (/\bfade\b/i.test(msg)) {
      nextMode = 'fade';
      nextFade = true;
      changed = true;
    }

    if (/\b(?:sem\s+fade|no\s+fade|disable\s+fade)\b/i.test(msg)) {
      nextFade = false;
      changed = true;
    } else if (/\b(?:com\s+fade|with\s+fade)\b/i.test(msg)) {
      nextFade = true;
      changed = true;
    }

    if (/\b(?:limitar?\s+velocidade|limit\s+speed|mais\s+devagar|slower|suave|calmo)\b/i.test(msg)) {
      nextSpeedLimit = true;
      nextUps = Math.min(nextUps, 28);
      changed = true;
    } else if (/\b(?:mais\s+r[áa]pido|faster|sem\s+limite\s+de\s+velocidade|no\s+speed\s+limit)\b/i.test(msg)) {
      nextUps = Math.max(nextUps, 96);
      changed = true;
    }

    const speedNum = /\b(\d{1,3})\s*(?:un\/s|ups|words?\/s|syllables?\/s|chars?\/s|ms)\b/i.exec(msg);
    if (speedNum) {
      const n = Number(speedNum[1]);
      if (Number.isFinite(n) && n > 0) {
        const isMs = speedNum[0].toLowerCase().endsWith('ms');
        nextUps = Math.max(6, Math.min(180, isMs ? Math.round(1000 / Math.max(10, n)) : n));
        nextSpeedLimit = true;
        changed = true;
      }
    }

    if (changed) {
      return {
        focusSettingId: 'experience.stream-animation',
        patch: {
          id: 'experience.stream-animation',
          value: {
            mode: nextMode,
            fade: nextFade,
            speed_limit: nextSpeedLimit,
            units_per_sec: nextUps,
            fade_ms: cur.fadeMs,
          },
          summary: `Streaming: ${nextMode}${nextSpeedLimit ? ` · ${nextUps} un/s` : ' · sem limite'}`,
        },
      };
    }
    if (/^(?:abrir?|ajustar?|configurar?|mudar?|trocar?|open|change|set|configure)\s+.*(?:stream(?:ing)?\s+anim|animaç(?:ão|ao)\s+de\s+stream)/i.test(msg)) {
      return { focusSettingId: 'experience.stream-animation' };
    }
  }

  // 3. Observability: Tool Calls (require explicit toggle/open verb — never hijack task mentions!)
  if (/\b(?:tool[\s_-]?calls?|ferramentas?\s+chamadas?|chamadas?\s+de\s+ferramentas?)\b/i.test(msg)) {
    const cur = derived.toolCalls;
    const hide = /\b(?:esconder?|ocultar?|desativar?|desligar?|hide|disable|turn\s+off)\b/i.test(msg);
    const show = /\b(?:mostrar?|exibir?|ativar?|ligar?|show|enable|turn\s+on)\b/i.test(msg);
    if (hide || show) {
      const visible = show && !hide;
      return {
        focusSettingId: 'observability.tool-calls',
        patch: {
          id: 'observability.tool-calls',
          value: {
            visible,
            expand_by_default: cur.expandByDefault,
            show_args: cur.showArgs,
            show_output: cur.showOutput,
          },
          summary: visible ? 'Chamadas de ferramentas visíveis' : 'Chamadas de ferramentas ocultas',
        },
      };
    }
    if (/^(?:abrir?|ajustar?|configurar?|open|configure)\s+.*(?:tool[\s_-]?calls?|chamadas?\s+de\s+ferramentas?)/i.test(msg)) {
      return { focusSettingId: 'observability.tool-calls' };
    }
  }

  // 4. Observability: Spawned Children / Meeseeks (require explicit toggle/open verb)
  if (/\b(?:meeseeks|filhos?\s+paralelos?|subagentes?|spawned[\s_-]?children|sub-?alex)\b/i.test(msg)) {
    const cur = derived.spawnedChildren;
    const hide = /\b(?:esconder?|ocultar?|desativar?|desligar?|hide|disable|turn\s+off)\b/i.test(msg);
    const show = /\b(?:mostrar?|exibir?|ativar?|ligar?|show|enable|turn\s+on)\b/i.test(msg);
    if (hide || show) {
      const visible = show && !hide;
      return {
        focusSettingId: 'observability.spawned-children',
        patch: {
          id: 'observability.spawned-children',
          value: {
            visible,
            expand_by_default: cur.expandByDefault,
            show_child_tools: cur.showChildTools,
          },
          summary: visible ? 'Filhos paralelos (Meeseeks) visíveis' : 'Filhos paralelos ocultos',
        },
      };
    }
    if (/^(?:abrir?|ajustar?|configurar?|open|configure)\s+.*(?:meeseeks|filhos?\s+paralelos?|spawned[\s_-]?children)/i.test(msg)) {
      return { focusSettingId: 'observability.spawned-children' };
    }
  }

  // 5. JSON Stream drawer toggle
  if (/\b(?:fluxo\s+json|json\s+stream|patch\s+stream)\b/i.test(msg)) {
    const hide = /\b(?:fechar?|esconder?|ocultar?|hide|close|off)\b/i.test(msg);
    const show = /\b(?:abrir?|mostrar?|ver|open|show|on)\b/i.test(msg);
    if (hide || show) {
      const next = show && !hide;
      return {
        focusSettingId: 'dev.json-stream',
        patch: {
          id: 'dev.json-stream',
          value: next,
          summary: next ? 'Fluxo JSON aberto' : 'Fluxo JSON fechado',
        },
      };
    }
  }

  // 6. Telemetry strip toggle
  if (/\b(?:telemetria|telemetry|energia\s+embaixo|wh\/token\s+strip)\b/i.test(msg)) {
    if (/\b(?:esconder?|ocultar?|hide|off)\b/i.test(msg)) {
      return {
        focusSettingId: 'experience.telemetry-strip',
        patch: { id: 'experience.telemetry-strip', value: 'hide', summary: 'Telemetria oculta' },
      };
    }
    if (/\b(?:mostrar?|exibir?|show|on)\b/i.test(msg)) {
      return {
        focusSettingId: 'experience.telemetry-strip',
        patch: { id: 'experience.telemetry-strip', value: 'show', summary: 'Telemetria visível' },
      };
    }
  }

  // 7. Model route switch
  const modelMatch = /\b(?:usar?|mudar?\s+(?:o\s+)?modelo(?:\s+para)?|switch\s+model\s+to|use\s+model)\s+(alex(?:-talk|-code|-eco)?)\b/i.exec(msg);
  if (modelMatch) {
    const targetModel = modelMatch[1].toLowerCase();
    return {
      focusSettingId: 'runtime.model',
      patch: { id: 'runtime.model', value: targetModel, summary: `Modelo: ${targetModel}` },
    };
  }

  // 8. Custom colors card summon
  if (/^(?:mudar?|trocar?|alterar?|ajustar?|abrir?|change|set|open|custom)\s+.*(?:cores?|colors?|cor\s+de\s+destaque)/i.test(lower)) {
    return { focusSettingId: 'appearance.colors' };
  }

  // 9. Exact match when user directly types a setting ID (e.g. `experience.stream-animation`)
  for (const entry of snapshot.settings) {
    if (lower === entry.definition.id.toLowerCase()) {
      return { focusSettingId: entry.definition.id };
    }
  }

  return null;
}
