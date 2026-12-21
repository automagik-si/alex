import { modelNotice } from '../lib/modelAccess';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { JsonPatch, Spec } from '@json-render/core';
import type { WizardOutcome } from '../components/ConnectWizard';
import { formatExtractSpokenStatus, formatExtractSummaryHeadline } from '../components/ExtractProgressCard';
import type { MarkId } from '../components/Mark';
import type { LiveToolCallRecord, SpawnedChildRecord } from '../components/TurnActivityPanel';
import { planPluginsForSelection, planSealPlugins, planSshBootstrapPlugins, type PluginPlan } from '../data/plugins';
import { getPurpose, isWired, PURPOSE_IDS, type PurposeId } from '../data/purposes';
import { asSourceId, connectOpener, listPhrase, originName, SOURCES, type SourceId } from '../data/sources';
import type { AlexActions } from '../jsonRender/registry';
import {
  chipTakenPatches,
  connectChipPatches,
  connectFoldPatches,
  connectSettlePatches,
  connectWizardPatches,
  discoveredSelectPatches,
  discoveredSettlePatches,
  exploreCollapsePatches,
  exploreDonePatches,
  exploreErrorPatches,
  explorePathsPatches,
  exploreStepsPatch,
  exploreTaskPatches,
  extractProgressPatches,
  extractSummaryPatches,
  extractTaskPatches,
  onboardingChecklistUpdatePatches,
  onboardingStepSavingPatches,
  onboardingSwitchStepPatches,
  onboardingTurnFoldPatches,
  onboardingTurnPatches,
  originChosenPatches,
  originFoldPatches,
  originPickerPatches,
  purposeChoicesPatches,
  receiptOpenPatches,
  settingControlPatches,
  settingsOverviewPatches,
  sshStartFoldPatches,
  sshStartPatches,
  stepThreePatches,
  toolCallCollapsePatches,
  toolCallDonePatches,
  toolCallErrorPatches,
  toolCallStartPatches,
  toolRowPatch,
  trainerActiveActionsPatches,
  trainerSetupConfirmPatches,
  trainerSetupFoldPatches,
  trainerSetupPatches,
  vaultSealBusyPatches,
  vaultSealDonePatches,
  vaultSealErrorPatches,
  vaultSealFoldPatches,
  vaultSealPatches,
} from '../jsonRender/specs';
import {
  createMixedResponseStream,
  createSpecChannel,
  toJsonl,
  type MixedResponseStream,
  type SpecChannel,
} from '../jsonRender/stream';
import {
  resetCanonicalSession,
  sendCanonicalMessage,
  stopCanonicalTurn,
  subscribeCanonicalSession,
  toLiveToolCallRecord,
  toSpawnedChildRecord,
  type CanonicalSessionSnapshot,
  type CanonicalTurn,
} from '../lib/canonicalSession';
import type { ConnectState, ExploreReport, ExploreStep } from '../lib/connect';
import {
  collectActiveExtractJobIds,
  collectAwaitingSummaryJobIds,
  createLazyExtractStream,
  type ExtractProgressEvent,
  type ExtractSummaryEvent,
  type LazyExtractStream,
} from '../lib/extract';
import {
  CURATED_PETS,
  createAlexJob,
  revertIdentitySnapshot,
  updateIdentitySnapshot,
  type IdentityManifest,
  type IdentitySnapshot,
} from '../lib/identityApi';
import {
  applyPaletteToManifest,
  buildOnboardingSystemContext,
  createInitialOnboardingState,
  evaluatePaletteWcag,
  findCuratedPalette,
  findCuratedPet,
  hasIdentityMutations,
  nextIncompleteStep,
  parseConversationalIdentityIntent,
  type IdentityOnboardingState,
  type OnboardingStepId,
} from '../lib/identityOnboarding';
import { CANCELLED, createRunner, reduceMotion, type Run } from '../lib/motion';
import { DEFAULT_MODEL, fetchEnergyNote, isModelId, RuntimeError, streamChat, type ChatMessage, type LiveToolEvent, type ModelId, type RuntimeStatus } from '../lib/runtime';
import {
  clearCachedSession,
  fetchServerSession,
  newClientSessionId,
  normalizeRestoredTurns,
  readCachedSession,
  resetServerSession,
  saveServerSession,
  writeCachedSession,
  type PersistedUiSession,
} from '../lib/session';
import {
  buildSettingsSystemContext,
  getSettingEntry,
  getSettingsStoreState,
  isShortSingleIntentCommand,
  parseConversationalSettingsIntent,
  revertSettingLive,
  updateSettingLive,
} from '../lib/settingsRuntime';
import { StreamPacer } from '../lib/streamPacer';
import { readStoredRoom, writeStoredRoom, type RoomId } from '../lib/studio';
import type { TurnTelemetry } from '../lib/telemetry';
import {
  applyTrainerSelection,
  buildTrainerSystemContext,
  createInitialTrainerConfig,
  findTrainerLoopMode,
  formatTrainerConfirmationCopy,
  formatTrainerReceipt,
  type TrainerLoopMode,
  type TrainerSessionConfig,
} from '../lib/trainerPurpose';
import { connectTally, type ConnectApi, type SshFound } from './useConnect';

export interface UserTurn {
  id: string;
  role: 'user';
  text: string;
  /** A purpose chosen by tap rather than typed. */
  purpose?: PurposeId;
  mark?: MarkId;
  /** Any other tapped step: carries the one small lit point. */
  seed?: boolean;
}
export interface AlexTurn {
  id: string;
  role: 'alex';
  act?: { numeral: string; title: string };
  /** Shimmering line shown until Alex has something to say. */
  wait: string | null;
  prose: string;
  /** The daemon is up but has no model credentials; render a status notice, not prose. */
  modelAccessMissing?: boolean;
  /** Only complete spoken sentences are safe as context after a voice interruption. */
  spokenPrefix?: string;
  typing: boolean;
  /** json-render spec for this turn, built by patches. */
  spec: Spec | null;
  drawing: boolean;
  meta: string[];
  /** What a reply streamed from the runtime really cost: speed, energy, dollars. */
  telemetry?: TurnTelemetry;
  /** Alex's one closing sentence about that cost; arrives after the reply, or never. */
  energyNote?: string | null;
  /** Live tool calls executed during this turn (clickable when `observability.tool-calls` is visible). */
  toolCalls?: LiveToolCallRecord[];
  /** Live spawned children / Meeseeks / desktop slots created during this turn. */
  spawnedChildren?: SpawnedChildRecord[];
  /** Correlation ID (`alex-cmd-<seq>`) when backed by the canonical owner session. */
  canonicalTurnId?: string;
}
export type Turn = UserTurn | AlexTurn;

/** Returns true when user input is an explicit `/new` (or `/reset`) session command. */
export function isResetSessionCommand(text: string): boolean {
  return /^\/(?:new|reset)(?:\s|$)/i.test(text.trim());
}

/**
 * Strip previously synced or server-originated canonical turns before applying an
 * authoritative `session.snapshot` (including an empty snapshot after a remote `/new`),
 * while preserving purely local turns (e.g. onboarding greeting cards).
 */
export function stripStaleCanonicalTurns(
  prev: Turn[],
  nextCanonicalIds: ReadonlySet<string>,
  prevCanonicalIds: ReadonlySet<string>,
): Turn[] {
  return prev.filter((t) => {
    if (nextCanonicalIds.has(t.id)) return false;
    if (prevCanonicalIds.has(t.id)) return false;
    if (t.role === 'alex' && t.canonicalTurnId) return false;
    if (t.id.startsWith('user-alex-cmd-') || t.id.startsWith('alex-alex-cmd-')) return false;
    return true;
  });
}
/** One applied patch, serialized at the moment it was applied. */
export interface WireLine { n: number; op: string; path: string; value?: string }
/** ready is calm; thinking waits on the runtime; streaming is Alex answering or drawing. */
export type FlowPhase = 'ready' | 'thinking' | 'streaming';
export interface Presence { phase: FlowPhase; label: string }
/** Where Step II stands: never opened, open in a wizard, finished with something connected, or left for later. */
export type StepTwo = 'none' | 'open' | 'done' | 'later';
type Tally = ReturnType<typeof connectTally>;

const READY: Presence = { phase: 'ready', label: '' };
const WIRE_LIMIT = 260;
const HISTORY_LIMIT = 12;

/** Pure reducer applying a live SSE tool_started / tool_finished event to turn observability lists. */
export function applyLiveToolEvent(
  prevCalls: LiveToolCallRecord[],
  prevChildren: SpawnedChildRecord[],
  ev: LiveToolEvent,
): { toolCalls: LiveToolCallRecord[]; spawnedChildren: SpawnedChildRecord[] } {
  const nextCalls = prevCalls.map((c) => ({ ...c }));
  const nextChildren = prevChildren.map((ch) => ({
    ...ch,
    calls: ch.calls.map((c) => ({ ...c })),
  }));

  const ensureChild = (
    childId: string,
    defaults?: Partial<SpawnedChildRecord>,
  ): SpawnedChildRecord => {
    let ch = nextChildren.find((item) => item.childId === childId);
    if (!ch) {
      ch = {
        childId,
        label: defaults?.label || childId,
        kind: defaults?.kind || 'subagent',
        slot: defaults?.slot,
        taskPreview: defaults?.taskPreview,
        taskPrompt: defaults?.taskPrompt,
        transcript: defaults?.transcript ?? '',
        reasoning: defaults?.reasoning ?? '',
        summary: defaults?.summary,
        durationMs: defaults?.durationMs,
        statusDetail: defaults?.statusDetail,
        status: defaults?.status ?? 'working',
        calls: [],
      };
      nextChildren.push(ch);
    }
    return ch;
  };

  if (ev.type === 'child_started') {
    const ch = ensureChild(ev.child_id, {
      label: ev.label,
      kind: ev.kind,
      slot: ev.slot_id || undefined,
      taskPrompt: ev.task,
      taskPreview: ev.task.length > 140 ? `${ev.task.slice(0, 139)}…` : ev.task,
      status: 'working',
    });
    if (ev.label) ch.label = ev.label;
    if (ev.kind) ch.kind = ev.kind;
    if (ev.slot_id) ch.slot = ev.slot_id;
    if (ev.task) {
      ch.taskPrompt = ev.task;
      ch.taskPreview = ev.task.length > 140 ? `${ev.task.slice(0, 139)}…` : ev.task;
    }
    ch.status = 'working';
    return { toolCalls: nextCalls, spawnedChildren: nextChildren };
  }

  if (ev.type === 'child_delta') {
    const ch = ensureChild(ev.child_id, { status: 'working' });
    if (ev.text_delta) ch.transcript = `${ch.transcript ?? ''}${ev.text_delta}`;
    if (ev.reasoning_delta) ch.reasoning = `${ch.reasoning ?? ''}${ev.reasoning_delta}`;
    return { toolCalls: nextCalls, spawnedChildren: nextChildren };
  }

  if (ev.type === 'child_tool_started') {
    const ch = ensureChild(ev.child_id, { status: 'working', slot: ev.slot_id || undefined });
    if (ev.slot_id) ch.slot = ev.slot_id;
    const callRec: LiveToolCallRecord = {
      callId: ev.call_id,
      tool: ev.tool,
      status: 'running',
      argsPreview: ev.args_preview || '',
      child: {
        child_id: ch.childId,
        label: ch.label,
        kind: ch.kind,
        slot: ch.slot,
        task_preview: ch.taskPreview,
      },
    };
    const idx = ch.calls.findIndex((c) => c.callId === ev.call_id);
    if (idx >= 0) ch.calls[idx] = callRec;
    else ch.calls.push(callRec);
    ch.status = 'working';
    return { toolCalls: nextCalls, spawnedChildren: nextChildren };
  }

  if (ev.type === 'child_tool_finished') {
    const ch = ensureChild(ev.child_id, { status: 'working', slot: ev.slot_id || undefined });
    if (ev.slot_id) ch.slot = ev.slot_id;
    const idx = ch.calls.findIndex((c) => c.callId === ev.call_id);
    const prev = idx >= 0 ? ch.calls[idx] : null;
    const callRec: LiveToolCallRecord = {
      callId: ev.call_id,
      tool: ev.tool,
      status: ev.ok ? 'done' : 'error',
      argsPreview: prev?.argsPreview ?? '',
      outputPreview: ev.output_preview || '',
      durationMs: ev.duration_ms,
      child: {
        child_id: ch.childId,
        label: ch.label,
        kind: ch.kind,
        slot: ch.slot,
        task_preview: ch.taskPreview,
      },
    };
    if (idx >= 0) ch.calls[idx] = callRec;
    else ch.calls.push(callRec);
    return { toolCalls: nextCalls, spawnedChildren: nextChildren };
  }

  if (ev.type === 'child_finished') {
    const ch = ensureChild(ev.child_id);
    if (ev.slot_id) ch.slot = ev.slot_id;
    ch.status = ev.ok ? 'done' : 'error';
    ch.statusDetail = ev.status;
    ch.summary = ev.summary || undefined;
    ch.durationMs = ev.duration_ms;
    return { toolCalls: nextCalls, spawnedChildren: nextChildren };
  }

  const existingIdx = nextCalls.findIndex((c) => c.callId === ev.call_id);
  let updatedCall: LiveToolCallRecord;

  if (ev.type === 'tool_started') {
    updatedCall = {
      callId: ev.call_id,
      tool: ev.tool,
      status: 'running',
      argsPreview: ev.args_preview || '',
      child: ev.child ?? null,
    };
    if (existingIdx >= 0) nextCalls[existingIdx] = updatedCall;
    else nextCalls.push(updatedCall);
  } else {
    const base = existingIdx >= 0 ? nextCalls[existingIdx] : null;
    updatedCall = {
      callId: ev.call_id,
      tool: ev.tool,
      status: ev.ok ? 'done' : 'error',
      argsPreview: base?.argsPreview ?? '',
      outputPreview: ev.output_preview || '',
      durationMs: ev.duration_ms,
      child: ev.child ?? base?.child ?? null,
    };
    if (existingIdx >= 0) nextCalls[existingIdx] = updatedCall;
    else nextCalls.push(updatedCall);
  }

  const meta = updatedCall.child;
  if (meta) {
    const ch = ensureChild(meta.child_id, {
      label: meta.label,
      kind: meta.kind,
      slot: meta.slot,
      taskPreview: meta.task_preview,
      taskPrompt: meta.task_preview,
    });
    if (meta.label) ch.label = meta.label;
    if (meta.slot) ch.slot = meta.slot;
    if (meta.task_preview) {
      ch.taskPreview = meta.task_preview;
      if (!ch.taskPrompt) ch.taskPrompt = meta.task_preview;
    }
    const callIdx = ch.calls.findIndex((c) => c.callId === updatedCall.callId);
    if (callIdx >= 0) ch.calls[callIdx] = updatedCall;
    else ch.calls.push(updatedCall);

    if (ch.calls.some((c) => c.status === 'running')) {
      ch.status = 'working';
    } else if (ch.calls.some((c) => c.status === 'error')) {
      ch.status = 'error';
    } else {
      ch.status = 'done';
    }
  }

  return { toolCalls: nextCalls, spawnedChildren: nextChildren };
}

function isEffectiveReducedMotion(): boolean {
  const pref = getSettingsStoreState().derived.motion;
  if (pref === 'reduced') return true;
  if (pref === 'full') return false;
  return reduceMotion();
}

const SYSTEM_NOTE =
  'Você é o Alex, dentro do aplicativo Alexandria: uma conversa calma e atenta com a pessoa que está configurando você. ' +
  'Você acabou de despertar no seu próprio motor e tem curiosidade sobre com quem está falando. ' +
  'Fale em português do Brasil natural, acolhedor e objetivo, sem jargões técnicos a menos que perguntem. ' +
  'Responda em uma a três frases curtas de prosa simples, sem listas, sem títulos, sem markdown e sem emojis. ' +
  'Suas palavras podem ser lidas em voz alta, então escreva como soa naturalmente na fala.';

const purposeNote = (label: string): string =>
  `A pessoa acabou de escolher seu propósito: ${label}. Seja sincero nesta prévia: apenas os caminhos de Atendimento (CX), Código e Trainer estão conectados de ponta a ponta hoje. ` +
  `Para ${label} ainda não há nada conectado, então não diga que tem acesso a repositórios, agendas, colegas, arquivos ou ferramentas. ` +
  'Receba a escolha com cordialidade, diga com suas próprias palavras o que você faria por ela e faça uma pergunta simples sobre o que ela quer primeiro.';

const CONNECT_NOTE =
  'A Etapa II deste aplicativo (Conectar somente leitura) segue um fluxo progressivo: conectar SSH somente leitura com sua própria chave de sandbox, executar uma tarefa Explorar ao vivo para descobrir serviços ativos (Omni, Agno, Postgres, NATS, LangWatch, GitHub), deixar a pessoa escolher quais serviços conectar, habilitar apenas os módulos necessários ao vivo e selar as credenciais selecionadas direto do servidor no cofre pós-quântico Alex Vault (alex-pqc-v1) neste dispositivo com consentimento explícito — sem nunca expor segredos no chat ou no contexto do modelo.';

const CONNECT_INTENT =
  /\b(?:(?:step|passo|etapa)\s*(?:ii|2|two|dois)|open\s+connect|abrir\s+(?:o\s+)?(?:passo\s*(?:ii|2|dois)|etapa\s*(?:ii|2|dois)|conectar)|conectar\s+somente\s+leitura|connect\s+(?:read[\s-]?only|(?:my|our|a)\s+(?:server|host|ssh|github|repos?|repositor(?:y|ies)|postgres|omni|agno|nats|services?|sources?))|conectar\s+(?:(?:meu|minha|meus|minhas|o|a|os|as)\s+)?(?:servidor|host|ssh|github|reposit[oó]rios?|postgres|omni|agno|nats|servi[cç]os?|fontes?))\b/i;

/**
 * Only offer the Step II fallback chip when Step II has never been opened,
 * skipped, or completed (`stepTwo === 'none'`), no live jsonRender spec was
 * already streamed on this turn, identity onboarding is inactive, and the
 * user explicitly asked to open Step II or connect read-only sources.
 */
export function shouldOfferStepTwoChip(
  message: string,
  stepTwo: StepTwo,
  opts?: { hasStreamedSpec?: boolean; onboardingActive?: boolean },
): boolean {
  if (stepTwo !== 'none') return false;
  if (opts?.hasStreamedSpec || opts?.onboardingActive) return false;
  return CONNECT_INTENT.test(message);
}

const EXPLORE_INTENT =
  /\b(?:inspect|explore|scan|discover|investigate|check\s+(?:the\s+)?(?:vm|server|host|ssh|machine|services)|what(?:'s| is)\s+running|find\s+(?:all\s+)?(?:the\s+)?services|extract\s+(?:the\s+)?(?:creds?|credentials?|secrets?)|get\s+(?:all\s+)?(?:the\s+)?(?:creds?|credentials?)|seal\s+(?:all\s+)?(?:the\s+)?(?:creds?|credentials?|services))\b/i;

const SERVICE_MENTION_PATTERNS: Array<[SourceId, RegExp]> = [
  ['omni', /\bomni\b/i],
  ['agno', /\bagno\b/i],
  ['postgres', /\b(?:postgres(?:ql)?|pg|db|database)\b/i],
  ['nats', /\bnats\b/i],
  ['langwatch', /\b(?:langwatch|langfuse)\b/i],
  ['github', /\b(?:github|repos?)\b/i],
];

function extractMentionedServices(text: string): SourceId[] {
  const out: SourceId[] = [];
  for (const [id, re] of SERVICE_MENTION_PATTERNS) {
    if (re.test(text) && !out.includes(id)) out.push(id);
  }
  return out;
}

/**
 * Only short, single-sentence explicit explore commands may short-circuit into the Step II
 * SSH Explore card; multi-sentence prompts mentioning "inspect"/"discover"/"investigate"
 * MUST reach the LLM untouched.
 */
export function shouldTriggerExploreIntent(message: string): boolean {
  if (!isShortSingleIntentCommand(message)) return false;
  const mentioned = extractMentionedServices(message);
  return (
    EXPLORE_INTENT.test(message) ||
    (mentioned.length >= 2 && /\b(?:vault|creds?|credentials?|ssh|server|vm|running)\b/i.test(message))
  );
}

function hasConnectedSsh(state: ConnectState | null): boolean {
  if (!state) return false;
  return Boolean(state.host.sshTarget || (state.host.connectedSources ?? []).some((s) => s.id === 'ssh'));
}

function liveTopologyContext(state: ConnectState | null): string {
  if (!state) return '';
  const parts: string[] = [];
  const ssh = (state.host.connectedSources ?? []).find((s) => s.id === 'ssh');
  if (ssh) parts.push(`Connected read-only SSH host: ${ssh.host ?? state.host.sshTarget ?? 'connected'}.`);
  const rep = state.host.lastExplore;
  if (rep && rep.services.length) {
    const summary = rep.services
      .map((s) => `${s.label}${s.ports.length ? ` (:${s.ports.slice(0, 2).join(', :')})` : ''}`)
      .join(', ');
    parts.push(`Last Explore mapped on ${rep.hostname}: ${summary}.`);
  }
  const sealed = (state.host.connectedSources ?? []).filter((s) => s.id !== 'ssh');
  if (sealed.length) {
    parts.push(`Sealed read-only in Alex Vault (${state.vault.suite}): ${sealed.map((s) => s.label).join(', ')}.`);
  }
  return parts.length ? ` Live host state (metadata only, zero secrets): ${parts.join(' ')}` : '';
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

const sourceName = (id: SourceId, t: Tally): string =>
  id === 'github' && t.repos.length ? `GitHub (${plural(t.repos.length, 'repositório')})` : SOURCES[id].name;

const SHADOW = 'A seguir vem a Observação e Guardião: acompanho o trabalho real em silêncio antes de agir.';

function closingNote(connected: string[], skipped: string[], sealedAny: boolean, t: Tally, spotted: string): string {
  if (!connected.length) {
    const kept = t.ready ? ' O que já estava conectado continua somente leitura neste dispositivo.' : '';
    return `Sem pressa — nada novo conectado, nada novo selado.${kept} Você pode editar as conexões quando quiser que eu comece a ler. ${SHADOW}`;
  }
  const sealed = sealedAny ? ' Cada credencial fica selada com proteção pós-quântica neste dispositivo.' : '';
  const later = skipped.length ? ` Deixei ${listPhrase(skipped)} para depois — edite as conexões quando quiser.` : '';
  return `Conectado. Agora posso ler ${listPhrase(connected)} — somente leitura, nada do que faço escreve de volta.${sealed}${spotted}${later} ${SHADOW}`;
}

function spottedNote(found: SshFound | null, connected: SourceId[]): string {
  const rest = (found?.discovered ?? []).filter((id) => !connected.includes(id)).map((id) => SOURCES[id].name);
  return found && rest.length ? ` Em ${found.hostname} também identifiquei ${listPhrase(rest)}.` : '';
}

function guidance(err: unknown, purpose: PurposeId | null, originChosen: boolean, stepTwo: StepTwo): string {
  const kind = err instanceof RuntimeError ? err.kind : 'unreachable';
  if (kind === 'refused') return 'O servidor recusou a mensagem. Confira a conexão com o Alex antes de tentar novamente.';
  const why =
    kind === 'unreachable' ? 'Não estou conseguindo alcançar meu motor daqui agora, então estou respondendo da memória local.'
    : 'Meu motor respondeu vazio, então estou respondendo da memória local.';
  const next =
    stepTwo === 'done' ? 'A Etapa II já foi concluída; Observação e Guardião é o próximo passo quando você quiser.'
    : stepTwo === 'open' ? 'O cartão Conectar acima está aberto: escolha o que devo ler ou pule por enquanto.'
    : !purpose ? 'Comece escolhendo para que vou servir — toque em um propósito e eu sigo daqui.'
    : purpose === 'trainer' ? 'Configure o plugin alvo e o modo do ciclo no cartão Trainer acima, ou me diga qual benchmark ou dataset vamos calibrar.'
    : !isWired(purpose) ? 'Me diga o que você gostaria primeiro. Quando quiser ver um fluxo completo de ponta a ponta, Atendimento (CX), Código e Trainer já estão prontos.'
    : !originChosen ? 'O seletor acima ainda está aberto: escolha por onde devo começar.'
    : 'A conexão está pronta quando você quiser — eu faço apenas leitura.';
  return `${why} ${next}`;
}

function isServerOrigin(origin: string, purpose: PurposeId | null): boolean {
  return origin === 'khal' || (purpose === 'cx' && origin !== 'github');
}

export interface IdentityBridge {
  snapshot: IdentitySnapshot | null;
  authReady?: boolean;
  csrfToken?: string;
  allowOwnerIdentity: boolean;
  onPreviewIdentity: (next: IdentityManifest | null) => void;
  onCommitted: (snap: IdentitySnapshot) => void;
  onJobQueued?: () => void;
  onOpenAdvancedEditor: (beat?: 1 | 2 | 3) => void;
}

export function useAlex(
  runtime: RuntimeStatus,
  connect: ConnectApi,
  identitySoul?: string | null,
  identityBridge?: IdentityBridge,
) {
  const boot = useMemo(() => {
    const cached = readCachedSession();
    if (!cached) return null;
    return { ...cached, turns: normalizeRestoredTurns(cached.turns) };
  }, []);

  const [turns, setTurns] = useState<Turn[]>(() => boot?.turns ?? []);
  const [presence, setPresence] = useState<Presence>(READY);
  const [purpose, setPurpose] = useState<PurposeId | null>(() => (boot?.purpose ?? null));
  const [trainer, setTrainer] = useState<TrainerSessionConfig>(() =>
    boot?.trainer
      ? createInitialTrainerConfig(boot.trainer)
      : createInitialTrainerConfig({ active: boot?.purpose === 'trainer' }),
  );
  const [wire, setWire] = useState<WireLine[]>(() => boot?.wire ?? []);
  const [shimmer, setShimmer] = useState(0);
  const [model, setModelState] = useState<ModelId>(() =>
    boot?.model && isModelId(boot.model) ? boot.model : DEFAULT_MODEL,
  );
  const [room, setRoomState] = useState<RoomId>(() => boot?.room ?? readStoredRoom());

  const live = useRef({
    turns,
    purpose,
    trainer,
    trainerTurnId:
      boot?.turns
        ?.slice()
        .reverse()
        .find(
          (t) =>
            t.role === 'alex' &&
            t.spec?.elements?.['trainer-setup'] &&
            t.spec.elements['trainer-setup'].props?.folded === false,
        )?.id ?? null,
    runtime,
    connect,
    model,
    room,
    identitySoul: identitySoul?.trim() || null,
    identityBridge: identityBridge ?? null,
    onboarding: createInitialOnboardingState(identityBridge?.snapshot ?? null),
    onboardingTurnId:
      boot?.turns
        ?.slice()
        .reverse()
        .find(
          (t) =>
            t.role === 'alex' &&
            t.spec?.elements?.['id-checklist'] &&
            t.spec.elements['id-checklist'].props?.folded === false,
        )?.id ?? null,
    purposeOffered: Boolean(boot?.turns?.some((t) => t.role === 'alex' && Boolean(t.spec?.elements?.purposes))),
    voiceBrainTurns: new Map<string, { turnId: string; prose: string; channel: SpecChannel; stream: MixedResponseStream; hadDeltas: boolean; tools: Array<{ name: string; status: 'running' | 'done' | 'error' }> }>(),
    notes: new Set<AbortController>(),
    originChosen: boot?.originChosen ?? false,
    origin: boot?.origin ?? null as string | null,
    stepTwo: (boot?.stepTwo ?? 'none') as StepTwo,
    invites: new Map<string, JsonPatch[]>(),
    wizards: boot?.wizards ? [...boot.wizards] : [] as string[],
    activeCards: boot?.activeCards ? [...boot.activeCards] : [] as Array<{ turn: string; kind: 'ssh-start' | 'discovered' | 'vault-seal' }>,
    sshPluginShown: boot?.sshPluginShown ?? false,
    extractTurns: new Map<string, { turnId: string; label: string | null }>(
      (boot?.extractTurns ?? []).map((e) => [e.jobId, { turnId: e.turnId, label: e.label }]),
    ),
  });
  live.current.turns = turns;
  live.current.purpose = purpose;
  live.current.trainer = trainer;
  live.current.runtime = runtime;
  live.current.connect = connect;
  live.current.model = model;
  live.current.room = room;
  live.current.identitySoul = identitySoul?.trim() || null;
  live.current.identityBridge = identityBridge ?? null;

  useEffect(() => {
    const snap = identityBridge?.snapshot ?? null;
    if (!snap) return;
    const cur = live.current.onboarding;
    if (!cur.active) {
      live.current.onboarding = createInitialOnboardingState(snap);
    } else {
      cur.headSha = snap.head_sha;
      cur.commitCount = snap.commit_count;
    }
  }, [identityBridge?.snapshot]);

  useEffect(() => {
    if (identityBridge && !identityBridge.allowOwnerIdentity && live.current.onboarding.active) {
      live.current.onboarding.active = false;
      identityBridge.onPreviewIdentity(null);
    }
  }, [identityBridge]);

  const runner = useMemo(createRunner, []);
  const initialChannels = useMemo(() => {
    const map = new Map<string, SpecChannel>();
    if (boot) {
      for (const t of boot.turns) {
        if (t.role === 'alex' && t.spec) {
          map.set(t.id, createSpecChannel(t.spec));
          const oc = t.spec.elements?.['open-connect'];
          if (oc && oc.props?.done === false) {
            live.current.invites.set(t.id, chipTakenPatches());
          }
        }
      }
    }
    return map;
  }, [boot]);
  const channels = useRef<Map<string, SpecChannel>>(initialChannels);

  const counters = useRef({
    turn: boot?.counters.turn ?? 0,
    wire: boot?.counters.wire ?? 0,
    busy: false,
    reset: 0,
  });

  const sessionMeta = useRef({
    sessionId: boot?.sessionId ?? newClientSessionId(),
    rev: boot?.rev ?? 0,
    hydrated: false,
    lastSavedKey: '',
    saveTimer: null as number | null,
  });

  const buildSnapshot = useCallback((): PersistedUiSession => ({
    schema: 'alex.ui.session.v1',
    sessionId: sessionMeta.current.sessionId,
    rev: sessionMeta.current.rev,
    updatedAt: new Date().toISOString(),
    purpose: live.current.purpose,
    trainer: live.current.trainer,
    origin: live.current.origin,
    originChosen: live.current.originChosen,
    stepTwo: live.current.stepTwo,
    room: live.current.room,
    model: live.current.model,
    sshPluginShown: live.current.sshPluginShown,
    activeCards: live.current.activeCards.slice(-16),
    wizards: live.current.wizards.slice(-16),
    extractTurns: [...live.current.extractTurns.entries()].map(([jobId, v]) => ({
      jobId,
      turnId: v.turnId,
      label: v.label,
    })),
    counters: { turn: counters.current.turn, wire: counters.current.wire },
    turns: live.current.turns,
    wire: wire,
  }), [wire]);

  const setModel = useCallback((next: string) => {
    if (!isModelId(next)) return;
    live.current.model = next;
    setModelState(next);
  }, []);

  const setRoom = useCallback((next: RoomId) => {
    live.current.room = next;
    writeStoredRoom(next);
    setRoomState(next);
  }, []);

  // --- writers -------------------------------------------------------------
  const push = useCallback((turn: Turn) => setTurns((all) => [...all, turn]), []);
  const patch = useCallback((id: string, change: Partial<AlexTurn>) => {
    setTurns((all) => all.map((t) => (t.id === id && t.role === 'alex' ? { ...t, ...change } : t)));
  }, []);
  const nextId = (role: string) => `${role}-${++counters.current.turn}`;

  const log = useCallback((patches: JsonPatch[]) => {
    if (!patches.length) return;
    const lines = patches.map((p): WireLine => ({
      n: ++counters.current.wire,
      op: JSON.stringify(p.op),
      path: JSON.stringify(p.path),
      value: 'value' in p ? JSON.stringify(p.value) : undefined,
    }));
    setWire((all) => [...all, ...lines].slice(-WIRE_LIMIT));
  }, []);

  const userTurn = (turn: Omit<UserTurn, 'id' | 'role'>) => push({ id: nextId('user'), role: 'user', ...turn });
  const alexTurn = (wait: string, act?: AlexTurn['act']): string => {
    const id = nextId('alex');
    push({ id, role: 'alex', act, wait, prose: '', typing: false, spec: null, drawing: false, meta: [] });
    setPresence({ phase: 'thinking', label: wait });
    return id;
  };

  const say = async (run: Run, id: string, text: string) => {
    setPresence({ phase: 'streaming', label: 'Respondendo' });
    if (isEffectiveReducedMotion() || getSettingsStoreState().derived.streamAnimation.mode === 'instant') {
      patch(id, { wait: null, prose: text, typing: false });
      return;
    }
    patch(id, { wait: null, typing: true });
    const pacer = new StreamPacer({
      getConfig: () => getSettingsStoreState().derived.streamAnimation,
      isReducedMotion: isEffectiveReducedMotion,
      onEmit: (visible) => {
        if (!run.alive()) return;
        patch(id, { wait: null, prose: visible, typing: true });
      },
    });
    const onAbort = () => pacer.cancel();
    run.signal.addEventListener('abort', onAbort, { once: true });
    try {
      pacer.pushFullText(text);
      await pacer.finish(text);
    } finally {
      run.signal.removeEventListener('abort', onAbort);
      pacer.cancel();
    }
    if (!run.alive()) throw CANCELLED;
    patch(id, { wait: null, prose: text, typing: false });
  };

  const ensureChannel = useCallback((id: string): SpecChannel => {
    let channel = channels.current.get(id);
    if (!channel) {
      channel = createSpecChannel();
      channels.current.set(id, channel);
    }
    return channel;
  }, []);

  const draw = async (run: Run, id: string, patches: JsonPatch[]) => {
    const channel = ensureChannel(id);
    setPresence({ phase: 'streaming', label: 'Desenhando' });
    for (const line of patches) {
      log(channel.write(toJsonl(line)));
      patch(id, { wait: null, spec: channel.spec(), drawing: true });
      await run.sleep(42);
    }
    patch(id, { drawing: false });
  };

  const amend = useCallback((id: string, patches: JsonPatch[]) => {
    if (!patches.length) return;
    const channel = ensureChannel(id);
    log(channel.apply(patches));
    patch(id, { wait: null, spec: channel.spec() });
  }, [ensureChannel, log, patch]);

  const authReady = identityBridge?.authReady ?? true;
  const allowCanonicalSession = authReady && Boolean(identityBridge?.allowOwnerIdentity);
  const extractStreamRef = useRef<LazyExtractStream | null>(null);
  const syncStepTwo = useCallback((next: StepTwo) => {
    live.current.stepTwo = next;
    extractStreamRef.current?.sync({ stepTwoOpen: next === 'open' });
  }, []);
  const canonicalStreams = useRef<
    Map<string, { mixed: MixedResponseStream; channel: SpecChannel; consumed: number; flushed: boolean }>
  >(new Map());
  const canonicalSessionIdRef = useRef<string | null>(null);
  const canonicalTurnIdsRef = useRef<Set<string>>(new Set());

  const materializeCanonicalTurn = useCallback(
    (ct: CanonicalTurn, existingLocal?: Turn): Turn => {
      if (ct.role === 'user') {
        return {
          id: ct.id,
          role: 'user',
          text: ct.text,
        };
      }
      const key = ct.turn_id || ct.id;
      let entry = canonicalStreams.current.get(key);
      if (!entry || ct.text.length < entry.consumed) {
        const channel = createSpecChannel();
        entry = {
          mixed: createMixedResponseStream(channel),
          channel,
          consumed: 0,
          flushed: false,
        };
        canonicalStreams.current.set(key, entry);
      }
      if (ct.text.length > entry.consumed) {
        const delta = ct.text.slice(entry.consumed);
        entry.consumed = ct.text.length;
        const upd = entry.mixed.push(delta);
        if (upd.newPatches.length) {
          channels.current.set(ct.id, entry.channel);
          log(upd.newPatches);
        }
      }
      const isStreaming = ct.status === 'streaming';
      const current = !isStreaming && !entry.flushed
        ? (() => {
            entry.flushed = true;
            const settled = entry.mixed.flush();
            if (settled.newPatches.length) {
              channels.current.set(ct.id, entry.channel);
              log(settled.newPatches);
            }
            return { prose: settled.prose.trim(), spec: settled.spec, inSpecBlock: false };
          })()
        : (() => {
            const snap = entry.mixed.push('');
            return { prose: snap.prose, spec: snap.spec, inSpecBlock: snap.inSpecBlock };
          })();

      const prevAlex = existingLocal?.role === 'alex' ? existingLocal : undefined;
      const spec = current.spec ?? prevAlex?.spec ?? null;
      const toolCalls = ct.tool_calls && ct.tool_calls.length > 0
        ? ct.tool_calls.map(toLiveToolCallRecord)
        : undefined;
      const spawnedChildren = ct.children && ct.children.length > 0
        ? ct.children.map(toSpawnedChildRecord)
        : undefined;
      const workingChildren = spawnedChildren?.filter((c) => c.status === 'working') ?? [];
      const runningTool = toolCalls?.find((t) => t.status === 'running');
      const wait = !isStreaming || current.prose
        ? null
        : workingChildren.length > 0
          ? `Em ação · ${workingChildren.length} filho${workingChildren.length > 1 ? 's' : ''}`
          : runningTool
            ? `Executando ${runningTool.tool}`
            : ct.reasoning
              ? 'Pensando na melhor resposta'
              : 'Alcançando meu motor';
      const meta: string[] = [];
      if (ct.model) meta.push(ct.model);
      if (ct.status === 'stopped') meta.push('Interrompido');
      else if (ct.status === 'error') meta.push(ct.error || 'Erro no motor');

      return {
        id: ct.id,
        role: 'alex',
        act: prevAlex?.act,
        wait,
        prose: current.prose,
        typing: isStreaming && Boolean(current.prose),
        spec,
        drawing: isStreaming && (current.inSpecBlock || Boolean(spec)),
        meta,
        telemetry: prevAlex?.telemetry,
        energyNote: prevAlex?.energyNote,
        toolCalls,
        spawnedChildren,
        canonicalTurnId: ct.turn_id,
      };
    },
    [log],
  );

  const applyCanonicalSnapshotToUi = useCallback(
    (snap: CanonicalSessionSnapshot) => {
      const prevSid = canonicalSessionIdRef.current;
      const sessionChanged = prevSid !== null && prevSid !== snap.session_id;
      canonicalSessionIdRef.current = snap.session_id;

      if (sessionChanged || snap.turns.length === 0) {
        canonicalStreams.current.clear();
      }

      setTurns((prev) => {
        const byId = new Map(prev.map((t) => [t.id, t]));
        const canonicalIds = new Set(snap.turns.map((ct) => ct.id));
        const localOnly = stripStaleCanonicalTurns(prev, canonicalIds, canonicalTurnIdsRef.current);
        canonicalTurnIdsRef.current = canonicalIds;
        const mergedCanonical = snap.turns.map((ct) => materializeCanonicalTurn(ct, byId.get(ct.id)));
        const next = [...localOnly, ...mergedCanonical];
        live.current.turns = next;
        return next;
      });
      if (snap.turns.length === 0) {
        counters.current.busy = false;
        setPresence(READY);
        return;
      }
      counters.current.busy = snap.busy;
      if (snap.busy) {
        const active = [...snap.turns].reverse().find((t) => t.role === 'alex' && t.status === 'streaming');
        const runningTool = active?.tool_calls?.find((tc) => tc.status === 'running');
        if (runningTool) {
          setPresence({ phase: 'streaming', label: `Executando ${runningTool.name}` });
        } else if (active?.text) {
          setPresence({ phase: 'streaming', label: 'Respondendo' });
        } else if (active?.reasoning) {
          setPresence({ phase: 'thinking', label: 'Pensando na melhor resposta' });
        } else {
          setPresence({ phase: 'thinking', label: 'Alcançando meu motor' });
        }
      } else {
        setPresence(READY);
      }
    },
    [materializeCanonicalTurn],
  );

  // Subscribe to ONE canonical live owner session via BroadcastChannel tab-leader election
  // so every open window/TUI/API/Voice shares ONE permanent self over a single SSE socket.
  useEffect(() => {
    if (!allowCanonicalSession) return;
    const handle = subscribeCanonicalSession({
      onSnapshot: (snap) => {
        applyCanonicalSnapshotToUi(snap);
      },
      onEvent: (ev, nextSnap) => {
        if (ev.event === 'session.reset') {
          runner.cancel();
          for (const note of live.current.notes) note.abort();
          live.current.notes.clear();
          channels.current.clear();
          canonicalStreams.current.clear();
          canonicalTurnIdsRef.current.clear();
          canonicalSessionIdRef.current = nextSnap.session_id;
          counters.current.busy = false;
          counters.current.turn = 0;
          counters.current.wire = 0;
          live.current.turns = [];
          live.current.purpose = null;
          live.current.trainer = createInitialTrainerConfig();
          live.current.trainerTurnId = null;
          live.current.purposeOffered = false;
          live.current.originChosen = false;
          live.current.origin = null;
          live.current.stepTwo = 'none';
          extractStreamRef.current?.reset();
          live.current.invites.clear();
          live.current.wizards = [];
          live.current.activeCards = [];
          live.current.extractTurns.clear();
          live.current.onboardingTurnId = null;
          sessionMeta.current.sessionId = newClientSessionId();
          sessionMeta.current.rev = 0;
          sessionMeta.current.lastSavedKey = '';
          clearCachedSession();
          setTurns([]);
          setWire([]);
          setPurpose(null);
          setTrainer(createInitialTrainerConfig());
          setPresence(READY);
          return;
        }
        applyCanonicalSnapshotToUi(nextSnap);
      },
    });
    return () => {
      handle.dispose();
    };
  }, [allowCanonicalSession, applyCanonicalSnapshotToUi, runner]);

  // Authoritative single-immutable-session hydration + lazy zero-PII extraction stream.
  // 1) Reconcile with ~/.alex/live-runtime/ui-session.json first so browser refresh,
  //    another device/tab, or a server restart resumes the EXACT live screen.
  // 2) Keep /_alex/connect/extract/events strictly lazy: 0 idle EventSource sockets on
  //    boot; only open while Step II is open or an extraction job is actively running,
  //    closing cleanly once idle so Chrome's 6-socket HTTP/1.1 pool is never starved.
  useEffect(() => {
    if (!authReady) return;
    let cancelled = false;

    const hydrateFromServer = (s: PersistedUiSession) => {
      const normalizedTurns = normalizeRestoredTurns(s.turns);
      const map = new Map<string, SpecChannel>();
      const invites = new Map<string, JsonPatch[]>();
      let maxTurnNum = s.counters.turn;
      for (const t of normalizedTurns) {
        const m = /-(\d+)$/.exec(t.id);
        if (m) maxTurnNum = Math.max(maxTurnNum, Number(m[1]));
        if (t.role === 'alex' && t.spec) {
          map.set(t.id, createSpecChannel(t.spec));
          const oc = t.spec.elements?.['open-connect'];
          if (oc && oc.props?.done === false) {
            invites.set(t.id, chipTakenPatches());
          }
        }
      }
      const maxWireNum = s.wire.reduce((hi, w) => Math.max(hi, w.n), s.counters.wire);

      channels.current = map;
      counters.current.turn = maxTurnNum;
      counters.current.wire = maxWireNum;
      sessionMeta.current.sessionId = s.sessionId;
      sessionMeta.current.rev = s.rev;

      live.current.turns = normalizedTurns;
      live.current.purposeOffered = normalizedTurns.some(
        (t) => t.role === 'alex' && Boolean(t.spec?.elements?.purposes),
      );
      live.current.purpose = s.purpose;
      const hydratedTrainer = s.trainer
        ? createInitialTrainerConfig(s.trainer)
        : createInitialTrainerConfig({ active: s.purpose === 'trainer' });
      live.current.trainer = hydratedTrainer;
      const openTrainerTurn = normalizedTurns
        .slice()
        .reverse()
        .find(
          (t) =>
            t.role === 'alex' &&
            t.spec?.elements?.['trainer-setup'] &&
            t.spec.elements['trainer-setup'].props?.folded === false,
        );
      live.current.trainerTurnId = openTrainerTurn?.id ?? null;
      live.current.origin = s.origin;
      live.current.originChosen = s.originChosen;
      live.current.stepTwo = s.stepTwo;
      live.current.sshPluginShown = s.sshPluginShown;
      live.current.activeCards = [...s.activeCards];
      live.current.wizards = [...s.wizards];
      live.current.invites = invites;
      live.current.extractTurns = new Map(
        s.extractTurns.map((e) => [e.jobId, { turnId: e.turnId, label: e.label }]),
      );
      const openOnboardingTurn = normalizedTurns
        .slice()
        .reverse()
        .find(
          (t) =>
            t.role === 'alex' &&
            t.spec?.elements?.['id-checklist'] &&
            t.spec.elements['id-checklist'].props?.folded === false,
        );
      live.current.onboardingTurnId = openOnboardingTurn?.id ?? null;
      if (openOnboardingTurn) {
        live.current.onboarding.active = true;
      }
      if (isModelId(s.model)) {
        live.current.model = s.model;
        setModelState(s.model);
      }
      if (s.room) {
        live.current.room = s.room;
        writeStoredRoom(s.room);
        setRoomState(s.room);
      }

      const restored: PersistedUiSession = { ...s, turns: normalizedTurns };
      writeCachedSession(restored);
      sessionMeta.current.lastSavedKey = JSON.stringify({
        turns: normalizedTurns,
        wire: s.wire,
        purpose: s.purpose,
        trainer: hydratedTrainer,
        origin: s.origin,
        originChosen: s.originChosen,
        stepTwo: s.stepTwo,
        room: s.room ?? live.current.room,
        model: live.current.model,
        sshPluginShown: s.sshPluginShown,
        activeCards: s.activeCards,
        wizards: s.wizards,
      });

      setTurns(normalizedTurns);
      setWire(s.wire);
      setPurpose(s.purpose);
      setTrainer(hydratedTrainer);
    };

    const upsertJob = (
      progress: ExtractProgressEvent,
      label: string | null,
      summary: ExtractSummaryEvent | null,
    ) => {
      const existing = live.current.extractTurns.get(progress.jobId);
      const tierMeta =
        progress.tier === 'tier_a_replica_or_snapshot' ? 'De cópia de segurança' : 'Leitura leve direto da origem';
      const meta = summary
        ? [tierMeta, `${summary.clean_written.toLocaleString('pt-BR')} limpas salvas`, 'Pronto para estudo']
        : [
            tierMeta,
            progress.status === 'COMPLETED'
              ? 'Concluído'
              : progress.status === 'PAUSED_PROTECTING_VM'
                ? 'Poupando servidor'
                : progress.status === 'THROTTLED'
                  ? 'Ritmo suave'
                  : progress.status === 'FAILED'
                    ? 'Interrompido com segurança'
                    : 'Lendo com cuidado',
          ];
      const spoken = formatExtractSpokenStatus(progress, summary);

      if (!existing) {
        const id = `alex-${++counters.current.turn}`;
        live.current.extractTurns.set(progress.jobId, { turnId: id, label });
        const channel = ensureChannel(id);
        log(channel.apply(extractTaskPatches(progress.jobId, label, progress, summary)));
        push({
          id,
          role: 'alex',
          act: live.current.turns.length > 0 ? { numeral: 'III', title: 'Observação e Guardião' } : undefined,
          wait: null,
          prose: spoken,
          typing: false,
          spec: channel.spec(),
          drawing: false,
          meta,
        });
        return;
      }

      const nextLabel = label && label !== existing.label ? label : null;
      if (nextLabel) existing.label = nextLabel;
      amend(existing.turnId, [
        ...extractProgressPatches(progress, nextLabel),
        ...(summary ? extractSummaryPatches(summary) : []),
      ]);
      patch(existing.turnId, {
        meta,
        prose: spoken,
      });
    };

    void (async () => {
      const server = await fetchServerSession();
      if (cancelled) return;

      if (server.ok) {
        if (server.session) {
          const sameSession = server.session.sessionId === sessionMeta.current.sessionId;
          const serverAhead = !sameSession || server.session.rev > sessionMeta.current.rev || live.current.turns.length === 0;
          if (serverAhead) {
            hydrateFromServer(server.session);
          }
        } else if (live.current.turns.length > 0) {
          // Server was explicitly reset via Start over: clear stale browser cache.
          clearCachedSession();
          channels.current.clear();
          live.current.turns = [];
          live.current.purpose = null;
          live.current.trainer = createInitialTrainerConfig();
          live.current.trainerTurnId = null;
    live.current.purposeOffered = false;
    live.current.voiceBrainTurns.clear();
          live.current.origin = null;
          live.current.originChosen = false;
          live.current.stepTwo = 'none';
          live.current.invites.clear();
          live.current.wizards = [];
          live.current.activeCards = [];
          live.current.sshPluginShown = false;
          live.current.extractTurns.clear();
          counters.current.turn = 0;
          counters.current.wire = 0;
          sessionMeta.current.sessionId = newClientSessionId();
          sessionMeta.current.rev = 0;
          sessionMeta.current.lastSavedKey = '';
          setTurns([]);
          setWire([]);
          setPurpose(null);
          setTrainer(createInitialTrainerConfig());
        }
      }

      sessionMeta.current.hydrated = true;

      const stream = createLazyExtractStream({
        onSnapshot: (jobs) => {
          for (const j of jobs) {
            upsertJob(j.progress, j.label, j.summary);
          }
        },
        onProgress: (progress, meta) => {
          upsertJob(progress, meta.label, null);
        },
        onSummary: (jobId, summary) => {
          const existing = live.current.extractTurns.get(jobId);
          if (!existing) return;
          amend(existing.turnId, extractSummaryPatches(summary));
          patch(existing.turnId, {
            prose: formatExtractSummaryHeadline(summary),
            meta: [`${summary.clean_written.toLocaleString('pt-BR')} limpas salvas`, 'Amostra privada pronta'],
          });
        },
      });
      extractStreamRef.current = stream;
      stream.sync({
        authReady: true,
        stepTwoOpen: live.current.stepTwo === 'open',
        restoredActiveJobIds: collectActiveExtractJobIds(live.current.turns),
        restoredAwaitingSummaryJobIds: collectAwaitingSummaryJobIds(live.current.turns),
      });
    })();

    return () => {
      cancelled = true;
      extractStreamRef.current?.dispose();
      extractStreamRef.current = null;
    };
  }, [authReady, amend, ensureChannel, log, patch, push]);

  // Persist the single immutable session atomically to ~/.alex/live-runtime/ui-session.json
  // + localStorage cache whenever settled state advances, plus best-effort flush on pagehide.
  useEffect(() => {
    if (!sessionMeta.current.hydrated) return;
    if (turns.length === 0 && room === 'conversation') return;

    const animBusy = turns.some((t) => t.role === 'alex' && (t.typing || t.drawing));
    const key = JSON.stringify({
      turns,
      wire,
      purpose,
      trainer,
      origin: live.current.origin,
      originChosen: live.current.originChosen,
      stepTwo: live.current.stepTwo,
      room,
      model,
      sshPluginShown: live.current.sshPluginShown,
      activeCards: live.current.activeCards,
      wizards: live.current.wizards,
    });
    if (key === sessionMeta.current.lastSavedKey) return;

    const commit = (keepalive = false) => {
      sessionMeta.current.rev += 1;
      sessionMeta.current.lastSavedKey = key;
      const snap = buildSnapshot();
      writeCachedSession(snap);
      if (live.current.identityBridge?.authReady === false) return;
      // A reply that lands after Start over belongs to the discarded session.
      const reset = counters.current.reset;
      void saveServerSession(snap, {
        keepalive,
        csrfToken: live.current.identityBridge?.csrfToken,
      }).then((res) => {
        if (reset !== counters.current.reset) return;
        if (res.ok && res.session) {
          sessionMeta.current.sessionId = res.session.sessionId;
          sessionMeta.current.rev = Math.max(sessionMeta.current.rev, res.session.rev);
          writeCachedSession(res.session);
        } else if (res.conflict && res.session && !keepalive) {
          // Another tab advanced the single immutable session ahead of us: heal from server.
          sessionMeta.current.sessionId = res.session.sessionId;
          sessionMeta.current.rev = res.session.rev;
          writeCachedSession(res.session);
          if (res.session.turns.length >= live.current.turns.length) {
            const normalized = normalizeRestoredTurns(res.session.turns);
            const map = new Map<string, SpecChannel>();
            for (const t of normalized) {
              if (t.role === 'alex' && t.spec) map.set(t.id, createSpecChannel(t.spec));
            }
            channels.current = map;
            live.current.turns = normalized;
            live.current.purpose = res.session.purpose;
            const healedTrainer = res.session.trainer
              ? createInitialTrainerConfig(res.session.trainer)
              : createInitialTrainerConfig({ active: res.session.purpose === 'trainer' });
            live.current.trainer = healedTrainer;
            live.current.origin = res.session.origin;
            live.current.originChosen = res.session.originChosen;
            live.current.stepTwo = res.session.stepTwo;
            live.current.sshPluginShown = res.session.sshPluginShown;
            live.current.activeCards = [...res.session.activeCards];
            live.current.wizards = [...res.session.wizards];
            live.current.extractTurns = new Map(
              res.session.extractTurns.map((e) => [e.jobId, { turnId: e.turnId, label: e.label }]),
            );
            extractStreamRef.current?.sync({
              stepTwoOpen: res.session.stepTwo === 'open',
              restoredActiveJobIds: collectActiveExtractJobIds(normalized),
              restoredAwaitingSummaryJobIds: collectAwaitingSummaryJobIds(normalized),
            });
            counters.current.turn = Math.max(counters.current.turn, res.session.counters.turn);
            counters.current.wire = Math.max(counters.current.wire, res.session.counters.wire);
            sessionMeta.current.lastSavedKey = JSON.stringify({
              turns: normalized,
              wire: res.session.wire,
              purpose: res.session.purpose,
              trainer: healedTrainer,
              origin: res.session.origin,
              originChosen: res.session.originChosen,
              stepTwo: res.session.stepTwo,
              room: res.session.room ?? live.current.room,
              model: res.session.model,
              sshPluginShown: res.session.sshPluginShown,
              activeCards: res.session.activeCards,
              wizards: res.session.wizards,
            });
            setTurns(normalized);
            setWire(res.session.wire);
            setPurpose(res.session.purpose);
            setTrainer(healedTrainer);
          }
        }
      });
    };

    if (sessionMeta.current.saveTimer !== null) {
      window.clearTimeout(sessionMeta.current.saveTimer);
      sessionMeta.current.saveTimer = null;
    }

    if (animBusy) {
      sessionMeta.current.saveTimer = window.setTimeout(() => {
        sessionMeta.current.saveTimer = null;
        commit(false);
      }, 300);
    } else {
      commit(false);
    }

    const onHide = () => {
      if (sessionMeta.current.saveTimer !== null) {
        window.clearTimeout(sessionMeta.current.saveTimer);
        sessionMeta.current.saveTimer = null;
      }
      if (key !== sessionMeta.current.lastSavedKey) commit(true);
    };
    window.addEventListener('pagehide', onHide);
    return () => {
      window.removeEventListener('pagehide', onHide);
      if (sessionMeta.current.saveTimer !== null) {
        window.clearTimeout(sessionMeta.current.saveTimer);
        sessionMeta.current.saveTimer = null;
      }
    };
  }, [buildSnapshot, model, purpose, room, trainer, turns, wire]);

  const sequence = (script: (run: Run) => Promise<void>): boolean => {
    if (counters.current.busy) return false;
    counters.current.busy = true;
    const run = runner.run();
    script(run)
      .catch((err: unknown) => {
        if (err !== CANCELLED && run.alive()) console.error(err);
      })
      .finally(() => {
        if (!run.alive()) return;
        counters.current.busy = false;
        setPresence(READY);
      });
    return true;
  };

  const runtimeMeta = (): string => {
    const rt = live.current.runtime;
    return rt.state === 'live' || rt.state === 'degraded' ? `Motor · ${rt.health.gen_id}` : 'Motor · desconectado';
  };

  const dropNotes = () => {
    for (const note of live.current.notes) note.abort();
    live.current.notes.clear();
  };

  const reflect = (reply: string, telemetry: TurnTelemetry) => {
    const controller = new AbortController();
    const generation = counters.current.reset;
    live.current.notes.add(controller);
    void fetchEnergyNote(telemetry, controller.signal).then((note) => {
      live.current.notes.delete(controller);
      if (controller.signal.aborted || generation !== counters.current.reset) return;
      patch(reply, { energyNote: note });
    });
  };

  const answer = async (
    run: Run,
    reply: string,
    messages: ChatMessage[],
    fallbackText?: string,
  ): Promise<{ hasSpec: boolean; modelAccessMissing?: boolean }> => {
    let streaming = false;
    let consumed = 0;
    let specChannel: SpecChannel | null = null;
    let mixed: MixedResponseStream | null = null;
    let turnTools: LiveToolCallRecord[] = [];
    let turnChildren: SpawnedChildRecord[] = [];
    const getMixed = (): MixedResponseStream => {
      if (!mixed) {
        specChannel = createSpecChannel();
        mixed = createMixedResponseStream(specChannel);
      }
      return mixed;
    };
    const registerSpecChannel = () => {
      if (specChannel && channels.current.get(reply) !== specChannel) {
        channels.current.set(reply, specChannel);
      }
    };
    const pacer = new StreamPacer({
      getConfig: () => getSettingsStoreState().derived.streamAnimation,
      isReducedMotion: isEffectiveReducedMotion,
      onEmit: (visibleProse) => {
        if (!run.alive()) return;
        patch(reply, { wait: null, prose: visibleProse, typing: true });
      },
    });
    const onAbort = () => pacer.cancel();
    run.signal.addEventListener('abort', onAbort, { once: true });
    dropNotes();
    try {
      const result = await streamChat({
        messages,
        model: live.current.model,
        signal: run.signal,
        onReasoning: () => {
          if (!run.alive() || streaming) return;
          patch(reply, { wait: 'Pensando na melhor resposta' });
          setPresence({ phase: 'thinking', label: 'Pensando na melhor resposta' });
        },
        onToolEvent: (ev) => {
          if (!run.alive()) return;
          const next = applyLiveToolEvent(turnTools, turnChildren, ev);
          turnTools = next.toolCalls;
          turnChildren = next.spawnedChildren;
          if (ev.type === 'tool_started') {
            const label = ev.child ? `${ev.child.label} em ação` : `Executando ${ev.tool}`;
            setPresence({ phase: 'streaming', label });
            patch(reply, {
              wait: streaming ? null : label,
              toolCalls: turnTools,
              spawnedChildren: turnChildren,
            });
          } else {
            patch(reply, {
              toolCalls: turnTools,
              spawnedChildren: turnChildren,
            });
          }
        },
        onText: (soFar) => {
          if (!run.alive()) return;
          if (!streaming) { streaming = true; setPresence({ phase: 'streaming', label: 'Respondendo' }); }
          if (soFar.length < consumed) {
            consumed = 0;
            channels.current.delete(reply);
            specChannel = null;
            mixed = null;
          }
          const delta = soFar.slice(consumed);
          consumed = soFar.length;
          const update = getMixed().push(delta);
          if (update.newPatches.length) {
            registerSpecChannel();
            log(update.newPatches);
            setPresence({ phase: 'streaming', label: 'Desenhando' });
          }
          pacer.pushFullText(update.prose);
          if (update.spec || update.inSpecBlock) {
            patch(reply, {
              wait: null,
              typing: true,
              ...(update.spec ? { spec: update.spec, drawing: true } : { drawing: true }),
            });
          }
        },
      });
      if (!run.alive()) throw CANCELLED;
      if (result.text.length > consumed) {
        const extra = getMixed().push(result.text.slice(consumed));
        consumed = result.text.length;
        if (extra.newPatches.length) {
          registerSpecChannel();
          log(extra.newPatches);
        }
      }
      const settled = getMixed().flush();
      if (settled.newPatches.length) {
        registerSpecChannel();
        log(settled.newPatches);
      }
      const finalProse = settled.prose.trim();
      await pacer.finish(finalProse);
      if (!run.alive()) throw CANCELLED;
      patch(reply, {
        wait: null,
        prose: finalProse,
        typing: false,
        drawing: false,
        ...(settled.spec ? { spec: settled.spec } : {}),
        ...(turnTools.length ? { toolCalls: turnTools } : {}),
        ...(turnChildren.length ? { spawnedChildren: turnChildren } : {}),
        telemetry: result.telemetry,
        meta: [runtimeMeta(), result.model],
      });
      reflect(reply, result.telemetry);
      return { hasSpec: Boolean(settled.spec) };
    } catch (err) {
      pacer.cancel();
      if (err === CANCELLED || !run.alive()) throw CANCELLED;
      if (err instanceof RuntimeError && err.kind === 'modelAccess') {
        patch(reply, { wait: null, prose: '', typing: false, drawing: false, modelAccessMissing: true, meta: [] });
        return { hasSpec: false, modelAccessMissing: true };
      }
      patch(reply, { prose: '', typing: false, drawing: false });
      const { purpose: p, originChosen, stepTwo } = live.current;
      await say(run, reply, fallbackText ?? guidance(err, p, originChosen, stepTwo));
      patch(reply, { meta: ['Orientação local', err instanceof Error ? err.message : 'motor indisponível'] });
      return { hasSpec: false };
    } finally {
      run.signal.removeEventListener('abort', onAbort);
      pacer.cancel();
    }
  };

  const history = (): ChatMessage[] =>
    live.current.turns
      .filter(t => t.role === 'user' || !modelNotice(t))
      .map((t): ChatMessage => (t.role === 'user' ? { role: 'user', content: t.text } : { role: 'assistant', content: t.spokenPrefix ?? t.prose }))
      .filter((m) => m.content)
      .slice(-HISTORY_LIMIT);

  const retireInvites = () => {
    for (const [turn, patches] of live.current.invites) amend(turn, patches);
    live.current.invites.clear();
  };

  const wizardOpen = (turn: string): boolean => {
    const wizard = channels.current.get(turn)?.spec().elements.wizard;
    return Boolean(wizard && wizard.props.folded === false && wizard.props.settled === 'open');
  };

  const collapseTool = (turn: string): JsonPatch[] =>
    channels.current.get(turn)?.spec().elements.tune ? toolCallCollapsePatches() : [];

  const collapseExplore = (turn: string): JsonPatch[] =>
    channels.current.get(turn)?.spec().elements.explore ? exploreCollapsePatches() : [];

  const foldOpenWizards = async (run: Run) => {
    const openWizards = live.current.wizards.filter(wizardOpen);
    live.current.wizards = [];
    for (const t of openWizards) amend(t, [...connectSettlePatches('skipped'), ...collapseTool(t), ...connectFoldPatches('Conectar', 'Continuado abaixo')]);

    const openCards = live.current.activeCards;
    live.current.activeCards = [];
    for (const item of openCards) {
      const elems = channels.current.get(item.turn)?.spec().elements;
      if (!elems) continue;
      if (item.kind === 'ssh-start' && elems['ssh-start'] && elems['ssh-start'].props.folded === false) {
        amend(item.turn, sshStartFoldPatches());
      } else if (item.kind === 'discovered' && elems.discovered && elems.discovered.props.folded === false) {
        amend(item.turn, [...discoveredSettlePatches('skipped'), ...collapseExplore(item.turn)]);
      } else if (item.kind === 'vault-seal' && elems['vault-seal'] && elems['vault-seal'].props.folded === false && elems['vault-seal'].props.status !== 'done') {
        amend(item.turn, [...vaultSealFoldPatches(), ...collapseTool(item.turn)]);
      }
    }

    // Folding dismisses Step II, so settle it before any await: left 'open' it would hold the
    // extraction SSE socket indefinitely. Callers that continue Step II reopen it themselves.
    if ((openWizards.length > 0 || openCards.length > 0) && live.current.stepTwo === 'open') {
      syncStepTwo(connectTally(live.current.connect.current()).ready ? 'done' : 'later');
    }

    if (openWizards.length) {
      await run.sleep(40);
      for (const t of openWizards) amend(t, receiptOpenPatches());
    }
  };

  /**
   * Run `runtime.enable_plugins` live and render the `ToolCallCard` inside `turn`.
   * Reusable for Beat 1 (1 plugin: `alex-mcp`) and Beat 4 (`alex-vault` + guard + connectors).
   */
  const runPluginCard = async (
    turn: string,
    plan: PluginPlan,
    opts: { title: string; origin: string | null; sources: SourceId[]; collapseAfter?: boolean },
  ): Promise<void> => {
    const channel = ensureChannel(turn);
    const spec = channel.spec();
    const hasRoot = Boolean(spec.root && spec.elements.root);
    const exists = Boolean(spec.elements.tune);
    const quiet = reduceMotion();
    const pause = (ms: number) => (quiet ? Promise.resolve() : new Promise<void>((done) => window.setTimeout(done, ms)));
    const stillHere = () => channels.current.get(turn) === channel;

    if (!hasRoot) {
      amend(turn, [{ op: 'add', path: '/elements/root', value: { type: 'Stack', props: {}, children: [] } }, { op: 'add', path: '/root', value: 'root' }]);
    }

    amend(turn, toolCallStartPatches(exists, {
      tool: 'runtime.enable_plugins',
      title: opts.title,
      args: { plugins: plan.plugins, origin: opts.origin, sources: opts.sources },
    }));
    const t0 = performance.now();
    try {
      const result = await live.current.connect.enablePlugins({
        plugins: plan.plugins,
        origin: opts.origin ?? undefined,
        sources: opts.sources,
        reasons: plan.reasons,
      });
      await pause(Math.max(0, 620 - (performance.now() - t0)));
      if (!stillHere()) return;
      amend(turn, toolCallDonePatches(result.elapsedMs));
      for (const r of result.enabled) {
        await pause(95);
        if (!stillHere()) return;
        amend(turn, [toolRowPatch({
          id: r.id,
          name: r.name,
          kind: r.kind === 'skill' ? 'skill' : 'plugin',
          sizeLabel: r.sizeLabel,
          reason: r.reason,
          status: r.status === 'ready' ? 'ready' : 'active',
          elapsedMs: r.elapsedMs,
          detail: r.detail,
        })]);
      }
      setShimmer((n) => n + 1);
      await pause(260);
      if (opts.collapseAfter && stillHere()) {
        amend(turn, toolCallCollapsePatches());
      }
    } catch (err) {
      if (!stillHere()) return;
      amend(turn, toolCallErrorPatches(err instanceof Error && err.message ? err.message : 'O motor não respondeu.'));
      await pause(500);
    }
  };

  /** Usado pelos slides manuais do `ConnectWizard` ao percorrer fontes manuais. */
  const tunePlugins = async (turn: string, sources: SourceId[]): Promise<void> => {
    const channel = channels.current.get(turn);
    const wizard = channel?.spec().elements.wizard;
    if (!channel || !wizard || !sources.length) return;
    const origin = typeof wizard.props.origin === 'string' ? wizard.props.origin : live.current.origin ?? '';
    const p = wizard.props.purpose;
    const purposeId = PURPOSE_IDS.find((id) => id === p) ?? live.current.purpose;
    const plan = planPluginsForSelection(origin, purposeId, sources);
    await runPluginCard(turn, plan, {
      title: `Ajustando motor para ${originName(origin)} · ${plural(sources.length, 'fonte')}`,
      origin: origin || null,
      sources,
    });
  };

  /**
   * Beat 2: Run the live read-only SSH Explore task inline in `turn`, streaming
   * every real SSE step into `ExploreTaskCard`. Returns the ExploreReport or null on error.
   */
  const runExploreInTurn = async (
    run: Run,
    turn: string,
    opts: { target?: string; depth?: 'standard' | 'deep' },
  ): Promise<ExploreReport | null> => {
    const channel = ensureChannel(turn);
    const spec = channel.spec();
    const hasRoot = Boolean(spec.root && spec.elements.root);
    const exists = Boolean(spec.elements.explore);
    const depth = opts.depth ?? 'standard';
    const curState = live.current.connect.current();
    const fallbackTarget = opts.target || curState?.host.sshTarget || curState?.host.lastExplore?.target || '';
    const existingHost = curState?.host.lastExplore?.hostname || (curState?.host.connectedSources ?? []).find((s) => s.id === 'ssh')?.host || null;

    setPresence({ phase: 'streaming', label: depth === 'deep' ? 'Investigando mais fundo no servidor' : 'Explorando servidor' });
    amend(turn, exploreTaskPatches(hasRoot, exists, {
      turn,
      target: fallbackTarget,
      hostname: existingHost,
      depth,
    }));

    const stepMap = new Map<string, ExploreStep>();
    const orderedIds = ['handshake', 'runtime', 'services', 'credentials'];
    const snapshotSteps = (): ExploreStep[] => {
      const list: ExploreStep[] = [];
      for (const id of orderedIds) {
        const s = stepMap.get(id);
        if (s) list.push(s);
      }
      for (const [id, s] of stepMap) {
        if (!orderedIds.includes(id)) list.push(s);
      }
      return list;
    };

    try {
      const res = await live.current.connect.exploreSsh({
        target: opts.target,
        depth,
        signal: run.signal,
        onStep: (step) => {
          if (!run.alive()) return;
          stepMap.set(step.id, step);
          amend(turn, exploreStepsPatch(snapshotSteps()));
        },
      });
      if (!run.alive()) throw CANCELLED;
      amend(turn, exploreDonePatches(res.report.hostname, res.report.elapsedMs, snapshotSteps()));
      setShimmer((n) => n + 1);
      return res.report;
    } catch (err) {
      if (err === CANCELLED || !run.alive()) throw CANCELLED;
      const msg = err instanceof Error && err.message ? err.message : 'A exploração SSH não foi concluída.';
      amend(turn, exploreErrorPatches(msg, snapshotSteps()));
      return null;
    }
  };

  /** Mount `DiscoveredSelectCard` right below `ExploreTaskCard` in `turn`. */
  const mountDiscoveredSelect = (turn: string, hostname: string, preselected: SourceId[] = []) => {
    const channel = ensureChannel(turn);
    const hasRoot = Boolean(channel.spec().root && channel.spec().elements.root);
    amend(turn, discoveredSelectPatches(hasRoot, turn, hostname, preselected));
    live.current.activeCards.push({ turn, kind: 'discovered' });
  };

  /**
   * Act II · Connect (progressive disclosure).
   * - Server origins (CX / KHAL): SSH first (or live Explore immediately when SSH is already linked).
   * - Editing connections: always opens a live interactive selector / re-explore flow (never frozen!).
   * - Coding / GitHub origin: keeps the sleek slidy ConnectWizard.
   */
  const connectTurn = async (run: Run, origin: string, wait: string, editing = false) => {
    syncStepTwo('open');
    const turn = alexTurn(wait, { numeral: 'II', title: 'Conectar' });
    const state = (await live.current.connect.refresh()) ?? live.current.connect.current();
    if (!run.alive()) throw CANCELLED;

    if (!isServerOrigin(origin, live.current.purpose)) {
      live.current.wizards.push(turn);
      await say(run, turn, connectOpener(origin));
      await draw(run, turn, connectWizardPatches(turn, origin, live.current.purpose));
      patch(turn, { meta: ['Ponte de conexão', state ? 'Somente leitura' : 'Ponte indisponível'] });
      return;
    }

    const sshLinked = hasConnectedSsh(state);
    const existingExplore = state?.host.lastExplore ?? null;
    const sshHost = existingExplore?.hostname || (state?.host.connectedSources ?? []).find((s) => s.id === 'ssh')?.host || 'seu servidor';

    if (!sshLinked) {
      await say(
        run,
        turn,
        `${originName(origin)} roda no seu servidor. Me dê acesso SSH somente leitura primeiro e eu mapeio cada serviço ativo antes de tocar em qualquer credencial.`,
      );
      await draw(run, turn, sshStartPatches(turn, origin));
      live.current.activeCards.push({ turn, kind: 'ssh-start' });
      patch(turn, { meta: ['Ponte de conexão', 'Somente leitura · SSH primeiro'] });
      return;
    }

    if (editing && existingExplore && existingExplore.services.length > 0) {
      await say(
        run,
        turn,
        `Conectado somente leitura em ${sshHost}. Escolha os serviços descobertos para selar no Alex Vault, reexplore o servidor ou adicione ferramentas externas manualmente.`,
      );
      mountDiscoveredSelect(turn, existingExplore.hostname, []);
      patch(turn, { meta: ['Ponte de conexão', `Somente leitura · ${existingExplore.hostname}`] });
      return;
    }

    await say(
      run,
      turn,
      `Sua ponte SSH somente leitura com ${sshHost} está pronta. Vou executar uma tarefa de exploração agora para mapear cada serviço ativo e onde estão as credenciais.`,
    );
    if (!live.current.sshPluginShown) {
      live.current.sshPluginShown = true;
      await runPluginCard(turn, planSshBootstrapPlugins(), {
        title: 'Ativando ponte SSH somente leitura',
        origin,
        sources: ['ssh'],
        collapseAfter: true,
      });
    }
    const report = await runExploreInTurn(run, turn, { depth: 'standard' });
    if (report) {
      mountDiscoveredSelect(turn, report.hostname, []);
      patch(turn, { meta: ['Ponte de conexão', `Somente leitura · ${report.hostname}`] });
    } else {
      await draw(run, turn, sshStartPatches(turn, origin));
      live.current.activeCards.push({ turn, kind: 'ssh-start' });
      patch(turn, { meta: ['Ponte de conexão', 'Verificação SSH necessária'] });
    }
  };

  const foldPreviousTrainerTurn = (turnId: string | null) => {
    if (!turnId) return;
    const elems = channels.current.get(turnId)?.spec().elements;
    if (!elems?.['trainer-setup'] || elems['trainer-setup'].props.folded === true) return;
    amend(turnId, trainerSetupFoldPatches());
  };

  // --- sequences -----------------------------------------------------------
  const choosePurpose = (id: PurposeId): boolean => {
    const chosen = getPurpose(id);
    if (!chosen) return false;
    return sequence(async (run) => {
      const past = history();
      live.current.purpose = id;
      live.current.originChosen = false;
      setPurpose(id);
      if (id === 'trainer') {
        retireInvites();
        await foldOpenWizards(run);
        foldPreviousTrainerTurn(live.current.trainerTurnId);
        const nextTrainer = createInitialTrainerConfig({
          pluginSlug: live.current.trainer.pluginSlug,
          loopMode: live.current.trainer.loopMode,
          active: true,
          configured: false,
        });
        live.current.trainer = nextTrainer;
        setTrainer(nextTrainer);
        userTurn({ text: chosen.label, purpose: id });
        await run.sleep(reduceMotion() ? 0 : 400);
        const turn = alexTurn(chosen.thinking, chosen.act);
        await run.sleep(reduceMotion() ? 0 : 420);
        await say(run, turn, chosen.intro);
        await draw(run, turn, trainerSetupPatches(turn, nextTrainer));
        live.current.trainerTurnId = turn;
        patch(turn, { meta: ['Trainer', 'Higiene de benchmark ativa'] });
        return;
      }
      if (live.current.trainer.active) {
        foldPreviousTrainerTurn(live.current.trainerTurnId);
        live.current.trainerTurnId = null;
        const inactiveTrainer = { ...live.current.trainer, active: false };
        live.current.trainer = inactiveTrainer;
        setTrainer(inactiveTrainer);
      }
      userTurn({ text: chosen.label, purpose: id });
      await run.sleep(reduceMotion() ? 0 : 400);
      if (isWired(id)) {
        const turn = alexTurn(chosen.thinking, chosen.act);
        await run.sleep(700);
        await say(run, turn, chosen.intro);
        await draw(run, turn, originPickerPatches(turn, chosen));
        return;
      }
      const reply = alexTurn(chosen.thinking);
      const answered = await answer(run, reply, [
        { role: 'system', content: `${live.current.identitySoul || SYSTEM_NOTE} ${purposeNote(chosen.label)}` },
        ...past,
        { role: 'user', content: `Quero que você atue como ${chosen.label.toLowerCase()}.` },
      ]);
      if (answered.modelAccessMissing) return;
      await draw(run, reply, explorePathsPatches());
    });
  };

  const updateTrainerDraft = (_turn: string, pluginSlug: string, loopMode: TrainerLoopMode) => {
    const next = applyTrainerSelection(live.current.trainer, {
      pluginSlug,
      loopMode,
      configured: false,
    });
    live.current.trainer = next;
    setTrainer(next);
  };

  const confirmTrainerSetup = (turn: string, pluginSlug: string, loopMode: TrainerLoopMode): boolean => {
    const setupEl = channels.current.get(turn)?.spec().elements['trainer-setup'];
    if (!setupEl || setupEl.props.settled === 'confirmed') return false;
    return sequence(async (run) => {
      const next = applyTrainerSelection(live.current.trainer, {
        pluginSlug,
        loopMode,
        configured: true,
      });
      live.current.purpose = 'trainer';
      setPurpose('trainer');
      live.current.trainer = next;
      setTrainer(next);
      live.current.trainerTurnId = null;

      const receipt = formatTrainerReceipt(next);
      amend(turn, trainerSetupConfirmPatches('Trainer', receipt));
      await run.sleep(40);
      amend(turn, receiptOpenPatches());
      setShimmer((n) => n + 1);
      await run.sleep(reduceMotion() ? 0 : 320);

      userTurn({ text: receipt, seed: true });
      const reply = alexTurn('Calibrando ciclo de treino', { numeral: 'II', title: 'Ciclo ativo' });
      await run.sleep(reduceMotion() ? 0 : 320);
      await say(run, reply, formatTrainerConfirmationCopy(next));
      await draw(run, reply, trainerActiveActionsPatches());
      patch(reply, {
        meta: ['Trainer', next.pluginSlug, findTrainerLoopMode(next.loopMode).shortLabel],
      });
    });
  };

  const reopenTrainerSetup = (): boolean =>
    sequence(async (run) => {
      retireInvites();
      await foldOpenWizards(run);
      foldPreviousTrainerTurn(live.current.trainerTurnId);
      const next = createInitialTrainerConfig({
        pluginSlug: live.current.trainer.pluginSlug,
        loopMode: live.current.trainer.loopMode,
        active: true,
        configured: false,
      });
      live.current.purpose = 'trainer';
      setPurpose('trainer');
      live.current.trainer = next;
      setTrainer(next);

      userTurn({ text: 'Ajustar treino', seed: true });
      await run.sleep(reduceMotion() ? 0 : 280);
      const turn = alexTurn('Abrindo calibração Trainer', { numeral: 'I', title: 'Trainer' });
      await run.sleep(reduceMotion() ? 0 : 280);
      await say(
        run,
        turn,
        'Escolha o novo plugin alvo ou modo do ciclo abaixo — atualizo o contexto de treino assim que confirmar.',
      );
      await draw(run, turn, trainerSetupPatches(turn, next));
      live.current.trainerTurnId = turn;
      patch(turn, { meta: ['Trainer', 'Ajuste de ciclo'] });
    });

  const chooseOrigin = (turn: string, purposeId: PurposeId, originId: string): boolean => {
    const origin = getPurpose(purposeId)?.origins.find((o) => o.id === originId);
    const channel = channels.current.get(turn);
    if (!origin || !channel) return false;
    const tiles = channel.spec().elements.tiles;
    if (!tiles || tiles.props.locked === true) return false;
    return sequence(async (run) => {
      live.current.originChosen = true;
      live.current.origin = origin.id;
      amend(turn, originChosenPatches(origin));
      await run.sleep(380);
      amend(turn, originFoldPatches(origin));
      await run.sleep(40);
      amend(turn, receiptOpenPatches());
      setShimmer((n) => n + 1);
      await run.sleep(480);
      userTurn({ text: origin.name, mark: origin.mark });
      retireInvites();
      await foldOpenWizards(run);
      await connectTurn(run, origin.id, 'Verificando conexão do servidor', false);
    });
  };

  const openConnect = (): boolean =>
    sequence(async (run) => {
      retireInvites();
      // Read before folding, which settles a Step II that is still open.
      const editing = live.current.stepTwo === 'done' || live.current.stepTwo === 'later';
      await foldOpenWizards(run);
      const origin = live.current.origin ?? (live.current.purpose === 'coding' ? 'github' : 'khal');
      userTurn({ text: editing ? 'Editar conexões' : 'Conectar somente leitura', seed: true });
      await run.sleep(reduceMotion() ? 0 : 320);
      await connectTurn(run, origin, 'Lendo conexões ativas', editing);
    });

  const startSshExplore = (turn: string, target: string): boolean =>
    sequence(async (run) => {
      amend(turn, sshStartFoldPatches());
      live.current.activeCards = live.current.activeCards.filter((c) => !(c.turn === turn && c.kind === 'ssh-start'));
      if (!live.current.sshPluginShown) {
        live.current.sshPluginShown = true;
        await runPluginCard(turn, planSshBootstrapPlugins(), {
          title: 'Ativando ponte SSH somente leitura',
          origin: live.current.origin,
          sources: ['ssh'],
          collapseAfter: true,
        });
      }
      const report = await runExploreInTurn(run, turn, { target, depth: 'standard' });
      if (report) {
        mountDiscoveredSelect(turn, report.hostname, []);
        patch(turn, { meta: ['Ponte de conexão', `Somente leitura · ${report.hostname}`] });
      } else {
        amend(turn, [{ op: 'replace', path: '/elements/ssh-start/props/folded', value: false }]);
        live.current.activeCards.push({ turn, kind: 'ssh-start' });
      }
    });

  const runExplore = (opts?: { target?: string; depth?: 'standard' | 'deep'; turn?: string }): boolean =>
    sequence(async (run) => {
      if (opts?.depth === 'deep' && opts.turn && channels.current.get(opts.turn)?.spec().elements.explore) {
        await runExploreInTurn(run, opts.turn, { target: opts.target, depth: 'deep' });
        return;
      }
      retireInvites();
      const continuesStepTwo = live.current.stepTwo === 'open';
      await foldOpenWizards(run);
      if (continuesStepTwo) syncStepTwo('open');
      userTurn({ text: 'Inspecionar servidor', seed: true });
      const turn = alexTurn('Delegando tarefa de exploração');
      const state = (await live.current.connect.refresh()) ?? live.current.connect.current();
      if (!run.alive()) throw CANCELLED;

      if (!hasConnectedSsh(state) && !opts?.target) {
        await say(run, turn, 'Conecte o SSH somente leitura primeiro — assim que seu servidor aceitar minha chave, mapeio todos os serviços ativos imediatamente.');
        await draw(run, turn, sshStartPatches(turn, live.current.origin ?? 'khal'));
        live.current.activeCards.push({ turn, kind: 'ssh-start' });
        return;
      }

      if (!live.current.sshPluginShown) {
        live.current.sshPluginShown = true;
        await runPluginCard(turn, planSshBootstrapPlugins(), {
          title: 'Ativando ponte SSH somente leitura',
          origin: live.current.origin,
          sources: ['ssh'],
          collapseAfter: true,
        });
      }

      const report = await runExploreInTurn(run, turn, { target: opts?.target, depth: opts?.depth ?? 'standard' });
      if (report) {
        const names = report.services.map((s) => s.label);
        await say(
          run,
          turn,
          names.length
            ? `Mapeamento de ${report.hostname}: encontrei ${listPhrase(names)} (apenas metadados — nenhum segredo foi lido). Escolha abaixo o que deseja conectar.`
            : `Alcancei ${report.hostname}, mas nenhum serviço padrão correspondeu ainda. Você pode investigar mais de perto ou adicionar serviços manualmente abaixo.`,
        );
        mountDiscoveredSelect(turn, report.hostname, []);
        patch(turn, { meta: ['task.explore', `${report.hostname} · somente leitura`] });
      }
    });

  const confirmDiscovered = (turn: string, services: SourceId[]): boolean => {
    if (!services.length) return false;
    return sequence(async (run) => {
      const names = services.map((id) => SOURCES[id].name);
      amend(turn, [...discoveredSettlePatches('done', 'Selecionados', names.join(' · ')), ...collapseExplore(turn)]);
      await run.sleep(40);
      amend(turn, receiptOpenPatches());
      live.current.activeCards = live.current.activeCards.filter((c) => !(c.turn === turn && c.kind === 'discovered'));

      userTurn({ text: `Conectar ${listPhrase(names)}`, seed: true });
      const vaultTurn = alexTurn('Destrancando módulos e Alex Vault');
      const origin = live.current.origin ?? 'khal';
      const hostname = live.current.connect.lastExplore()?.hostname || (live.current.connect.current()?.host.connectedSources ?? []).find((s) => s.id === 'ssh')?.host || 'seu servidor';

      const plan = planSealPlugins(origin, live.current.purpose, services);
      await runPluginCard(vaultTurn, plan, {
        title: `Ativando módulos para ${listPhrase(names, 'e')}`,
        origin,
        sources: services,
        collapseAfter: false,
      });

      await say(
        run,
        vaultTurn,
        `Ativei os módulos para ${listPhrase(names)} — incluindo o Alex Vault, nosso cofre pós-quântico criptografado neste dispositivo. Confirme abaixo e eu selo as credenciais escolhidas direto de ${hostname} para o cofre sem nunca trazer segredos para este chat.`,
      );
      const hasRoot = Boolean(channels.current.get(vaultTurn)?.spec().root);
      amend(vaultTurn, vaultSealPatches(hasRoot, vaultTurn, hostname, services));
      live.current.activeCards.push({ turn: vaultTurn, kind: 'vault-seal' });
      patch(vaultTurn, { meta: ['Alex Vault', 'alex-pqc-v1 · aguardando consentimento'] });
    });
  };

  const sealIntoVault = (turn: string, services: SourceId[]): boolean =>
    sequence(async (run) => {
      if (!services.length) return;
      amend(turn, vaultSealBusyPatches());
      setPresence({ phase: 'streaming', label: 'Selando credenciais no Alex Vault' });
      try {
        const res = await live.current.connect.sealDiscovered(services);
        if (!run.alive()) throw CANCELLED;
        const needsManual = res.needsManual
          .map(asSourceId)
          .filter((id): id is SourceId => id !== null);
        amend(turn, [...vaultSealDonePatches(res.sealed, needsManual), ...collapseTool(turn)]);
        live.current.activeCards = live.current.activeCards.filter((c) => !(c.turn === turn && c.kind === 'vault-seal'));
        setShimmer((n) => n + 1);
        syncStepTwo('done');
        retireInvites();
        patch(turn, { meta: ['Alex Vault', `${res.vault.suite} · ${res.vault.entryCount} selada(s)`] });

        const sealedNames = res.sealed.map((s) => s.label);
        const manualNames = needsManual.map((id) => SOURCES[id].name);
        const reply = alexTurn('Concluindo Etapa II');
        await run.sleep(360);
        const tail = manualNames.length
          ? ` ${listPhrase(manualNames)} não tinha(m) chaves de ambiente locais — use Concluir manualmente acima ou Editar conexões quando quiser.`
          : '';
        await say(
          run,
          reply,
          sealedNames.length
            ? `Selado e conectado. Agora posso ler ${listPhrase(sealedNames)} — somente leitura, com cada segredo criptografado com segurança pós-quântica (${res.vault.suite}) neste dispositivo e nunca exposto no chat.${tail} ${SHADOW}`
            : `Nada foi selado automaticamente para esses serviços — use Concluir manualmente acima para inserir as credenciais direto no Alex Vault.`,
        );
        await draw(run, reply, stepThreePatches(true));
        patch(reply, { meta: [runtimeMeta(), 'Etapa II concluída'] });
      } catch (err) {
        if (err === CANCELLED || !run.alive()) throw CANCELLED;
        const msg = err instanceof Error && err.message ? err.message : 'Não foi possível selar as credenciais no Alex Vault.';
        amend(turn, vaultSealErrorPatches(msg));
      }
    });

  const openManualWizard = (opts?: { turn?: string; origin?: string; preselected?: SourceId[] }): boolean =>
    sequence(async (run) => {
      retireInvites();
      await foldOpenWizards(run);
      const origin = opts?.origin ?? live.current.origin ?? 'khal';
      userTurn({ text: opts?.preselected?.length ? 'Informar credenciais manualmente' : 'Adicionar serviços manualmente', seed: true });
      const turn = alexTurn('Abrindo conexão manual');
      syncStepTwo('open');
      live.current.wizards.push(turn);
      await say(run, turn, 'Escolha qualquer serviço que deseja conectar manualmente — cada credencial informada vai direto para o Alex Vault, nunca para o chat.');
      await draw(run, turn, connectWizardPatches(turn, origin, live.current.purpose));
      patch(turn, { meta: ['Ponte de conexão', 'Manual · somente leitura'] });
    });

  const skipConnectCard = (turn: string): boolean =>
    sequence(async (run) => {
      const elems = channels.current.get(turn)?.spec().elements;
      if (elems?.['ssh-start']) amend(turn, sshStartFoldPatches());
      if (elems?.discovered) {
        amend(turn, [...discoveredSettlePatches('skipped', 'Conectar', 'Deixado para depois'), ...collapseExplore(turn)]);
        await run.sleep(40);
        amend(turn, receiptOpenPatches());
      }
      live.current.activeCards = live.current.activeCards.filter((c) => c.turn !== turn);
      const state = live.current.connect.current();
      const tally = connectTally(state);
      syncStepTwo(tally.ready ? 'done' : 'later');
      retireInvites();
      userTurn({ text: 'Pular por enquanto', seed: true });
      const reply = alexTurn('Deixando a porta aberta');
      await run.sleep(360);
      await say(run, reply, closingNote([], [], false, tally, ''));
      await draw(run, reply, stepThreePatches(hasConnectedSsh(state)));
      patch(reply, { meta: [runtimeMeta(), tally.ready ? 'Etapa II pronta' : 'Etapa II para depois'] });
    });

  const finishConnect = (turn: string, outcome: WizardOutcome): boolean => {
    if (!wizardOpen(turn)) return false;
    return sequence(async (run) => {
      live.current.wizards = live.current.wizards.filter((t) => t !== turn);
      const state = live.current.connect.current();
      const tally = connectTally(state);
      const connected = outcome.connected.map((id) => sourceName(id, tally));
      const skipped = outcome.skipped.map((id) => SOURCES[id].name);
      const any = connected.length > 0;
      syncStepTwo(any ? 'done' : 'later');
      retireInvites();
      amend(turn, [...connectSettlePatches(any ? 'done' : 'skipped'), ...collapseTool(turn)]);
      await run.sleep(360);
      amend(turn, any ? connectFoldPatches('Conectado', connected.join(' · ')) : connectFoldPatches('Conectar', 'Deixado para depois'));
      await run.sleep(40);
      amend(turn, receiptOpenPatches());
      setShimmer((n) => n + 1);
      await run.sleep(480);
      userTurn({ text: outcome.how === 'skip' ? 'Pular por enquanto' : any ? `Conectar ${listPhrase(connected)}` : 'Deixar para depois', seed: true });
      const reply = alexTurn(any ? 'Fazendo o balanço' : 'Deixando a porta aberta');
      await run.sleep(560);
      const sealedAny = outcome.connected.some((id) => id !== 'github');
      const spotted = outcome.connected.includes('ssh') ? spottedNote(live.current.connect.found(), outcome.connected) : '';
      await say(run, reply, closingNote(connected, skipped, sealedAny, tally, spotted));
      await draw(run, reply, stepThreePatches(hasConnectedSsh(state)));
      patch(reply, { meta: [runtimeMeta(), any ? 'Etapa II concluída' : 'Etapa II para depois'] });
    });
  };

  // --- Conversational Identity Onboarding (Her-style inline jsonRender) ----
  const foldPreviousOnboardingTurn = async (
    run: Run,
    turnId: string | null,
    receipt?: { label: string; value: string },
  ) => {
    if (!turnId) return;
    const elems = channels.current.get(turnId)?.spec().elements;
    if (!elems) return;
    const keys = Object.keys(elems);
    const foldPatches = onboardingTurnFoldPatches(keys, receipt);
    if (!foldPatches.length) return;
    amend(turnId, foldPatches);
    if (receipt && !keys.includes('receipt')) {
      await run.sleep(40);
      amend(turnId, receiptOpenPatches());
    }
  };

  const persistIdentityProgressively = async (
    next: IdentityOnboardingState,
    commitMessage: string,
  ): Promise<{ ok: boolean; error?: string; snapshot?: IdentitySnapshot }> => {
    const bridge = live.current.identityBridge;
    if (!bridge || !bridge.allowOwnerIdentity) {
      return { ok: false, error: 'Somente o proprietário pode salvar alterações de identidade.' };
    }
    const wcag = evaluatePaletteWcag(next.draft);
    if (!wcag.valid) {
      const msg = 'A paleta precisa passar no contraste WCAG 2.2 AA antes de salvar.';
      next.lastError = msg;
      return { ok: false, error: msg };
    }
    const res = await updateIdentitySnapshot(
      {
        identity: next.draft,
        soul: next.soul,
        voice: next.voice,
        commit_message: commitMessage,
      },
      bridge.csrfToken,
    );
    if (res.ok && res.data) {
      next.headSha = res.data.head_sha;
      next.commitCount = res.data.commit_count;
      next.progressiveSaves += 1;
      next.lastError = null;
      bridge.onCommitted(res.data);
      bridge.onPreviewIdentity(null);
      setShimmer((n) => n + 1);
      return { ok: true, snapshot: res.data };
    }
    const errMsg = res.error ?? 'Não foi possível salvar a identidade agora.';
    next.lastError = errMsg;
    return { ok: false, error: errMsg };
  };

  const stepPromptText = (step: OnboardingStepId, name: string): string => {
    if (step === 'identity') {
      return 'Vamos começar pelo essencial: como você quer me chamar e qual frase resume o meu propósito por aqui?';
    }
    if (step === 'palette') {
      return `Perfeito, ${name}. Agora escolha a atmosfera visual que mais combina com a gente — toque em qualquer opção para pré-visualizar na hora, todas pensadas para leitura confortável de dia e à noite.`;
    }
    if (step === 'pet') {
      return 'Agora o nosso pet vivo: podemos manter a coruja Alex Owl, escolher outro companheiro abaixo ou descrever um sob medida para você.';
    }
    if (step === 'voice') {
      return 'Quase lá. Sobre a minha voz: você pode começar agora com a voz natural do Alex ou abrir o estúdio guiado para gravar a sua própria voz.';
    }
    return 'Chegamos ao último passo: revise o resumo e a personalidade e tom abaixo e clique em salvar para deixar tudo do seu jeito.';
  };

  const startIdentityOnboarding = (initialStep?: OnboardingStepId): boolean => {
    const bridge = live.current.identityBridge;
    if (!bridge || !bridge.allowOwnerIdentity) return false;
    return sequence(async (run) => {
      retireInvites();
      await foldOpenWizards(run);
      await foldPreviousOnboardingTurn(run, live.current.onboardingTurnId);

      const base = live.current.onboarding.active
        ? live.current.onboarding
        : createInitialOnboardingState(bridge.snapshot);
      base.active = true;
      base.lastError = null;
      base.activeStep = initialStep ?? nextIncompleteStep(base.completed);
      live.current.onboarding = base;

      userTurn({ text: 'Moldar minha identidade', seed: true });
      await run.sleep(reduceMotion() ? 0 : 280);
      const turn = alexTurn('Preparando sua presença', { numeral: 'I', title: 'Identidade' });
      await run.sleep(reduceMotion() ? 0 : 320);
      await say(
        run,
        turn,
        'Que bom começarmos por quem eu sou. Vamos escolher meu nome, visual, companheiro, voz e personalidade por aqui mesmo — você pode usar os cartões abaixo ou apenas me dizer em conversa livre o que imagina.',
      );
      await draw(run, turn, onboardingTurnPatches(turn, base));
      live.current.onboardingTurnId = turn;
      patch(turn, { meta: ['Sua presença', 'Salvo automaticamente'] });
    });
  };

  const selectOnboardingStep = (turn: string, step: OnboardingStepId) => {
    const channel = channels.current.get(turn);
    if (!channel) return;
    const state = live.current.onboarding;
    state.active = true;
    state.activeStep = step;
    state.lastError = null;
    const keys = Object.keys(channel.spec().elements);
    amend(turn, onboardingSwitchStepPatches(turn, state, keys));
  };

  const previewOnboardingPalette = (paletteId: string) => {
    const bridge = live.current.identityBridge;
    const palette = findCuratedPalette(paletteId);
    if (!bridge || !palette) return;
    const preview = applyPaletteToManifest(live.current.onboarding.draft, palette);
    live.current.onboarding.selectedPaletteId = palette.id;
    live.current.onboarding.draft = preview;
    bridge.onPreviewIdentity(preview);
  };

  const applyOnboardingName = (
    turn: string,
    payload: { name: string; tagline: string; creatorHandle: string },
  ): boolean =>
    sequence(async (run) => {
      const state = live.current.onboarding;
      state.active = true;
      state.draft = {
        ...state.draft,
        name: payload.name.trim() || state.draft.name,
        tagline: payload.tagline.trim() || state.draft.tagline,
        creator: { handle: payload.creatorHandle.trim() || state.draft.creator.handle },
      };
      live.current.identityBridge?.onPreviewIdentity(state.draft);

      if (channels.current.get(turn)?.spec().elements['id-step-identity']) {
        amend(turn, onboardingStepSavingPatches('identity', true, null));
      }

      const saved = await persistIdentityProgressively(
        state,
        `identity(onboarding): set name to ${state.draft.name}`,
      );
      if (!run.alive()) throw CANCELLED;

      if (!saved.ok) {
        if (channels.current.get(turn)?.spec().elements['id-step-identity']) {
          amend(turn, onboardingStepSavingPatches('identity', false, saved.error ?? 'Falha ao salvar nome.'));
        }
        return;
      }

      state.completed.identity = true;
      state.activeStep = nextIncompleteStep(state.completed, 'identity');
      await foldPreviousOnboardingTurn(run, turn, { label: 'Nome', value: state.draft.name });

      userTurn({ text: `Chame-se ${state.draft.name}`, seed: true });
      const nextTurn = alexTurn('Atualizando identidade');
      await run.sleep(reduceMotion() ? 0 : 240);
      await say(run, nextTurn, stepPromptText(state.activeStep, state.draft.name));
      await draw(run, nextTurn, onboardingTurnPatches(nextTurn, state));
      live.current.onboardingTurnId = nextTurn;
      patch(nextTurn, {
        meta: ['Sua presença', 'Salvo automaticamente'],
      });
    });

  const applyOnboardingPalette = (turn: string, paletteId: string): boolean =>
    sequence(async (run) => {
      const palette = findCuratedPalette(paletteId);
      if (!palette) return;
      const state = live.current.onboarding;
      state.active = true;
      state.selectedPaletteId = palette.id;
      state.draft = applyPaletteToManifest(state.draft, palette);
      live.current.identityBridge?.onPreviewIdentity(state.draft);

      if (channels.current.get(turn)?.spec().elements['id-step-palette']) {
        amend(turn, onboardingStepSavingPatches('palette', true, null));
      }

      const saved = await persistIdentityProgressively(
        state,
        `identity(onboarding): apply ${palette.label} palette`,
      );
      if (!run.alive()) throw CANCELLED;

      if (!saved.ok) {
        if (channels.current.get(turn)?.spec().elements['id-step-palette']) {
          amend(turn, onboardingStepSavingPatches('palette', false, saved.error ?? 'Falha ao salvar paleta.'));
        }
        return;
      }

      state.completed.palette = true;
      state.activeStep = nextIncompleteStep(state.completed, 'palette');
      await foldPreviousOnboardingTurn(run, turn, { label: 'Paleta', value: palette.label });

      userTurn({ text: `Paleta ${palette.label}`, seed: true });
      const nextTurn = alexTurn('Ajustando paleta e presença');
      await run.sleep(reduceMotion() ? 0 : 240);
      await say(
        run,
        nextTurn,
        `Paleta ${palette.label} aplicada e salva. ${stepPromptText(state.activeStep, state.draft.name)}`,
      );
      await draw(run, nextTurn, onboardingTurnPatches(nextTurn, state));
      live.current.onboardingTurnId = nextTurn;
      patch(nextTurn, {
        meta: [palette.label, 'Salvo automaticamente'],
      });
    });

  const applyOnboardingPet = (
    turn: string,
    payload: { petId: string; customBrief: string },
  ): boolean =>
    sequence(async (run) => {
      const state = live.current.onboarding;
      const bridge = live.current.identityBridge;
      const preset = findCuratedPet(payload.petId) ?? CURATED_PETS[0];
      const brief = payload.customBrief.trim().slice(0, 500);
      const isCustom = brief.length > 0;
      const petLabel = isCustom ? 'Companheiro sob medida' : preset.name;

      state.active = true;
      state.selectedPetId = preset.id;
      state.customPetBrief = brief;

      if (channels.current.get(turn)?.spec().elements['id-step-pet']) {
        amend(turn, onboardingStepSavingPatches('pet', true, null));
      }

      let jobNote = '';
      if (bridge?.allowOwnerIdentity && (isCustom || preset.id !== CURATED_PETS[0].id)) {
        const jobRes = await createAlexJob(
          {
            kind: 'pet.studio',
            title: isCustom ? 'Custom Pet Studio request' : `Pet preset: ${preset.name}`,
            stage: 'Queued for headless Pet Studio runner',
            metadata: isCustom
              ? { mode: 'custom', brief, brief_chars: brief.length }
              : { mode: 'preset', character: preset.character, ink: preset.ink },
          },
          bridge.csrfToken,
        );
        if (!run.alive()) throw CANCELLED;
        if (!jobRes.ok) {
          if (channels.current.get(turn)?.spec().elements['id-step-pet']) {
            amend(turn, onboardingStepSavingPatches('pet', false, jobRes.error ?? 'Não foi possível preparar seu companheiro agora.'));
          }
          return;
        }
        bridge.onJobQueued?.();
        jobNote = ' Preparando seu companheiro em segundo plano sem interromper nossa conversa.';
      }

      state.completed.pet = true;
      state.activeStep = nextIncompleteStep(state.completed, 'pet');
      await foldPreviousOnboardingTurn(run, turn, { label: 'Pet vivo', value: petLabel });

      userTurn({ text: isCustom ? `Pet personalizado: ${brief.slice(0, 72)}` : `Pet ${preset.name}`, seed: true });
      const nextTurn = alexTurn('Registrando companheiro');
      await run.sleep(reduceMotion() ? 0 : 240);
      await say(
        run,
        nextTurn,
        `${petLabel} escolhido.${jobNote} ${stepPromptText(state.activeStep, state.draft.name)}`,
      );
      await draw(run, nextTurn, onboardingTurnPatches(nextTurn, state));
      live.current.onboardingTurnId = nextTurn;
      patch(nextTurn, { meta: ['Pet vivo', petLabel] });
    });

  const applyOnboardingVoice = (turn: string, mode: 'default' | 'studio'): boolean => {
    if (mode === 'studio') {
      live.current.identityBridge?.onOpenAdvancedEditor(3);
      return true;
    }
    return sequence(async (run) => {
      const state = live.current.onboarding;
      state.active = true;
      state.voiceMode = 'default';

      if (channels.current.get(turn)?.spec().elements['id-step-voice']) {
        amend(turn, onboardingStepSavingPatches('voice', true, null));
      }

      const saved = await persistIdentityProgressively(
        state,
        'identity(onboarding): confirm default VoxCPM2 voice profile',
      );
      if (!run.alive()) throw CANCELLED;

      if (!saved.ok) {
        if (channels.current.get(turn)?.spec().elements['id-step-voice']) {
          amend(turn, onboardingStepSavingPatches('voice', false, saved.error ?? 'Falha ao salvar voz.'));
        }
        return;
      }

      state.completed.voice = true;
      state.activeStep = nextIncompleteStep(state.completed, 'voice');
      await foldPreviousOnboardingTurn(run, turn, { label: 'Voz', value: 'Voz natural · pronta agora' });

      userTurn({ text: 'Usar voz natural do Alex', seed: true });
      const nextTurn = alexTurn('Confirmando perfil de voz');
      await run.sleep(reduceMotion() ? 0 : 240);
      await say(
        run,
        nextTurn,
        `Perfeito — vou falar com a minha voz natural, pronta agora. ${stepPromptText(state.activeStep, state.draft.name)}`,
      );
      await draw(run, nextTurn, onboardingTurnPatches(nextTurn, state));
      live.current.onboardingTurnId = nextTurn;
      patch(nextTurn, { meta: ['Voz', 'Voz natural · pronta agora'] });
    });
  };

  const commitOnboardingIdentity = (
    turn: string,
    payload: { soul: string; commitMessage: string },
  ): boolean =>
    sequence(async (run) => {
      const state = live.current.onboarding;
      state.active = true;
      state.soul = payload.soul;

      if (channels.current.get(turn)?.spec().elements['id-step-commit']) {
        amend(turn, onboardingStepSavingPatches('commit', true, null));
      }

      const saved = await persistIdentityProgressively(
        state,
        payload.commitMessage || `identity: finalize ${state.draft.name}`,
      );
      if (!run.alive()) throw CANCELLED;

      if (!saved.ok) {
        if (channels.current.get(turn)?.spec().elements['id-step-commit']) {
          amend(turn, onboardingStepSavingPatches('commit', false, saved.error ?? 'Falha ao gravar identidade.'));
        }
        return;
      }

      state.completed.identity = true;
      state.completed.palette = true;
      state.completed.commit = true;
      state.active = false;

      await foldPreviousOnboardingTurn(run, turn, { label: 'Sua presença', value: state.draft.name });
      live.current.onboardingTurnId = null;

      userTurn({ text: 'Salvar identidade', seed: true });
      const reply = alexTurn('Salvando sua identidade');
      await run.sleep(reduceMotion() ? 0 : 280);
      await say(
        run,
        reply,
        `Pronto — agora eu sou ${state.draft.name}, e tudo ficou salvo com segurança. Quando quiser ajustar qualquer detalhe, basta me falar por aqui ou abrir Identidade no topo. Como posso ajudar você agora?`,
      );
      if (!live.current.purpose) {
        live.current.purposeOffered = true;
        await draw(run, reply, purposeChoicesPatches());
      }
      patch(reply, {
        meta: ['Sua presença', 'Salvo automaticamente'],
      });
    });

  const revertOnboardingIdentity = (turn: string): boolean =>
    sequence(async (run) => {
      const bridge = live.current.identityBridge;
      if (!bridge?.allowOwnerIdentity) return;
      if (channels.current.get(turn)?.spec().elements['id-step-commit']) {
        amend(turn, onboardingStepSavingPatches('commit', true, null));
      }
      const res = await revertIdentitySnapshot(bridge.csrfToken);
      if (!run.alive()) throw CANCELLED;
      if (res.ok && res.data) {
        bridge.onCommitted(res.data);
        bridge.onPreviewIdentity(null);
        const refreshed = createInitialOnboardingState(res.data);
        refreshed.active = true;
        refreshed.activeStep = 'commit';
        live.current.onboarding = refreshed;
        const keys = Object.keys(channels.current.get(turn)?.spec().elements ?? {});
        amend(turn, onboardingSwitchStepPatches(turn, refreshed, keys));
        setShimmer((n) => n + 1);
      } else if (channels.current.get(turn)?.spec().elements['id-step-commit']) {
        amend(turn, onboardingStepSavingPatches('commit', false, res.error ?? 'Reversão indisponível.'));
      }
    });

  const skipOnboardingStep = (turn: string, step: OnboardingStepId) => {
    const nextStep = nextIncompleteStep(live.current.onboarding.completed, step);
    const fallbackOrder: OnboardingStepId[] = ['identity', 'palette', 'pet', 'voice', 'commit'];
    const idx = fallbackOrder.indexOf(step);
    const target = nextStep === step ? fallbackOrder[Math.min(idx + 1, fallbackOrder.length - 1)] : nextStep;
    selectOnboardingStep(turn, target);
  };

  const openAdvancedIdentity = (opts?: { beat?: 1 | 2 | 3 }) => {
    live.current.identityBridge?.onOpenAdvancedEditor(opts?.beat ?? 1);
  };

  // --- Dynamic Settings Ontology (conversational + Cmd/Ctrl+, inline cards) ---
  const openSettingsOverview = (): boolean =>
    sequence(async (run) => {
      retireInvites();
      await foldOpenWizards(run);
      userTurn({ text: 'Configurações', seed: true });
      const turn = alexTurn('Abrindo configurações');
      await say(
        run,
        turn,
        'Aqui estão suas configurações dinâmicas — toque em qualquer uma para ajustar ao vivo, ou me peça uma configuração nova que eu crio para você.',
      );
      await draw(run, turn, settingsOverviewPatches(turn));
      patch(turn, { meta: ['Configurações', 'Ontologia ao vivo'] });
    });

  const openSettingControl = (settingId: string): boolean =>
    sequence(async (run) => {
      const entry = getSettingEntry(settingId);
      const label = entry?.definition.label ?? settingId;
      userTurn({ text: `Ajustar ${label}`, seed: true });
      const turn = alexTurn(`Abrindo ${label}`);
      await say(
        run,
        turn,
        entry
          ? `Ajuste ${entry.definition.label} abaixo — cada mudança entra em vigor imediatamente em toda a interface.`
          : `A configuração "${settingId}" ainda não existe no repositório. Me diga o que você quer controlar e eu crio para você.`,
      );
      await draw(run, turn, settingControlPatches(turn, settingId));
      patch(turn, { meta: ['Configuração', settingId] });
    });

  const updateSettingValue = (settingId: string, value: unknown) => {
    const csrf = live.current.identityBridge?.csrfToken;
    if (settingId === 'runtime.model' && typeof value === 'string' && isModelId(value)) {
      setModel(value);
    }
    void updateSettingLive(settingId, value, csrf);
    setShimmer((n) => n + 1);
  };

  const revertSettingValue = (settingId: string) => {
    const csrf = live.current.identityBridge?.csrfToken;
    void revertSettingLive(settingId, csrf);
    setShimmer((n) => n + 1);
  };

  const requestForgeSetting = () => {
    send('Quero criar uma nova configuração dinâmica para personalizar a interface.');
  };

  const send = (text: string): boolean => {
    const message = text.trim();
    if (!message) return false;
    if (isResetSessionCommand(message)) {
      startOver();
      return true;
    }
    return sequence(async (run) => {
      const past = history();
      const shortCommand = isShortSingleIntentCommand(message);
      const mentioned = extractMentionedServices(message);
      const wantsExplore = shortCommand && shouldTriggerExploreIntent(message);
      const bridge = live.current.identityBridge;
      const canShapeIdentity = Boolean(bridge?.allowOwnerIdentity) && shortCommand;
      const identityIntent = canShapeIdentity
        ? parseConversationalIdentityIntent(message, { onboardingActive: live.current.onboarding.active })
        : {};
      const hasIdentityEdits = hasIdentityMutations(identityIntent);
      const canUseCanonical =
        (bridge?.authReady ?? true) &&
        Boolean(bridge?.allowOwnerIdentity) &&
        (live.current.runtime.state === 'live' || live.current.runtime.state === 'degraded');

      const settingsSnap = getSettingsStoreState().snapshot;
      const settingsIntent = shortCommand
        ? parseConversationalSettingsIntent(message, settingsSnap)
        : null;
      const handlesLocally =
        Boolean(settingsIntent && !settingsIntent.wantsForge) ||
        (canShapeIdentity && identityIntent.wantsStartOnboarding && !hasIdentityEdits) ||
        (canShapeIdentity && (hasIdentityEdits || (live.current.onboarding.active && identityIntent.requestedStep))) ||
        wantsExplore;

      if (!handlesLocally && canUseCanonical) {
        const state = live.current.connect.current();
        const onboardingActive = live.current.onboarding.active;
        const wantsConnect = shouldOfferStepTwoChip(message, live.current.stepTwo, { onboardingActive });
        const onboardingContext = onboardingActive ? buildOnboardingSystemContext(live.current.onboarding) : '';
        const trainerActive = live.current.purpose === 'trainer' || live.current.trainer.active;
        const trainerContext = trainerActive
          ? buildTrainerSystemContext({ ...live.current.trainer, active: true })
          : '';
        const settingsContext = buildSettingsSystemContext(settingsSnap);
        const customSoul = live.current.identitySoul;
        const systemPrompt = customSoul
          ? `${customSoul}${liveTopologyContext(state)}${onboardingContext}${trainerContext}${settingsContext}${wantsConnect ? ` ${CONNECT_NOTE}` : ''}`
          : `${SYSTEM_NOTE}${liveTopologyContext(state)}${onboardingContext}${trainerContext}${settingsContext}${wantsConnect ? ` ${CONNECT_NOTE}` : ''}`;

        const res = await sendCanonicalMessage(
          {
            message,
            model: live.current.model,
            system_context: systemPrompt,
          },
          bridge?.csrfToken,
        );
        if (res.ok && res.data?.turn_id) {
          const tid = res.data.turn_id;
          const userId = `user-${tid}`;
          const alexId = `alex-${tid}`;
          setTurns((prev) => {
            const next = [...prev];
            if (!next.some((t) => t.id === userId)) {
              next.push({ id: userId, role: 'user', text: message });
            }
            if (!next.some((t) => t.id === alexId)) {
              next.push({
                id: alexId,
                role: 'alex',
                wait: 'Alcançando meu motor',
                prose: '',
                typing: false,
                spec: null,
                drawing: false,
                meta: [],
                canonicalTurnId: tid,
              });
            }
            live.current.turns = next;
            return next;
          });
          counters.current.busy = true;
          setPresence({ phase: 'thinking', label: 'Alcançando meu motor' });
          return;
        }
        // Fallback cleanly to local /v1/chat/completions ONLY when the canonical endpoint is unsupported (404/405/501).
        // Never silently retry over /v1/chat/completions on 401/403/5xx/network timeout (risk of double inference).
        if (res.status !== 404 && res.status !== 405 && res.status !== 501) {
          userTurn({ text: message });
          const reply = alexTurn('Erro no envio');
          patch(reply, {
            wait: null,
            prose: `Não consegui enviar sua mensagem para a sessão canônica (${res.error || `HTTP ${res.status}`}). Tente novamente.`,
            typing: false,
            meta: ['Erro no motor'],
          });
          setPresence(READY);
          return;
        }
      }

      userTurn({ text: message });

      // Conversational Dynamic Settings Ontology (strictly gated to short single-intent commands!)
      if (settingsIntent && !settingsIntent.wantsForge) {
        if (settingsIntent.openOverview) {
          const reply = alexTurn('Carregando configurações');
          await say(
            run,
            reply,
            'Aqui estão todas as suas configurações vivas — toque em qualquer uma para ajustar agora ou peça uma nova que eu crio para você.',
          );
          await draw(run, reply, settingsOverviewPatches(reply));
          patch(reply, { meta: ['Configurações', 'Ontologia ao vivo'] });
          return;
        }
        if (settingsIntent.patch) {
          const { id, value, summary } = settingsIntent.patch;
          if (id === 'runtime.model' && typeof value === 'string' && isModelId(value)) {
            setModel(value);
          }
          const res = await updateSettingLive(id, value, bridge?.csrfToken, `settings: ${summary}`);
          if (!run.alive()) throw CANCELLED;
          setShimmer((n) => n + 1);
          const reply = alexTurn('Aplicando ao vivo');
          const msgCopy =
            !res.ok && res.status >= 400
              ? `Não foi possível aplicar agora: ${res.error ?? 'verifique permissões ou contraste WCAG 2.2 AA'}.`
              : `Feito — ${summary}. Você pode refinar ou desfazer abaixo a qualquer momento.`;
          await say(run, reply, msgCopy);
          await draw(run, reply, settingControlPatches(reply, id));
          patch(reply, { meta: ['Configuração ao vivo', id] });
          return;
        }
        if (settingsIntent.focusSettingId) {
          const entry = getSettingEntry(settingsIntent.focusSettingId);
          const reply = alexTurn('Abrindo ajuste');
          await say(
            run,
            reply,
            entry
              ? `Aqui está ${entry.definition.label} — qualquer alteração abaixo é aplicada imediatamente ao vivo.`
              : `Abri o painel de ${settingsIntent.focusSettingId} abaixo.`,
          );
          await draw(run, reply, settingControlPatches(reply, settingsIntent.focusSettingId));
          patch(reply, { meta: ['Configuração', settingsIntent.focusSettingId] });
          return;
        }
      }

      // Explicit request to open conversational identity onboarding without inline edits
      if (canShapeIdentity && identityIntent.wantsStartOnboarding && !hasIdentityEdits) {
        retireInvites();
        await foldOpenWizards(run);
        await foldPreviousOnboardingTurn(run, live.current.onboardingTurnId);
        const onb = live.current.onboarding.active
          ? live.current.onboarding
          : createInitialOnboardingState(bridge?.snapshot ?? null);
        onb.active = true;
        onb.lastError = null;
        onb.activeStep = identityIntent.requestedStep ?? nextIncompleteStep(onb.completed);
        live.current.onboarding = onb;

        const reply = alexTurn('Preparando sua presença', { numeral: 'I', title: 'Identidade' });
        await say(
          run,
          reply,
          'Vamos ajustar sua identidade juntos por aqui. Você pode escolher nos cartões abaixo ou apenas me dizer em conversa natural o nome, visual, companheiro, voz ou personalidade que prefere.',
        );
        await draw(run, reply, onboardingTurnPatches(reply, onb));
        live.current.onboardingTurnId = reply;
        patch(reply, { meta: ['Sua presença', 'Salvo automaticamente'] });
        return;
      }

      // Natural language identity updates (e.g. "chame-se Alex Hands, paleta Aegean Night")
      if (canShapeIdentity && (hasIdentityEdits || (live.current.onboarding.active && identityIntent.requestedStep))) {
        const onb = live.current.onboarding.active
          ? live.current.onboarding
          : createInitialOnboardingState(bridge?.snapshot ?? null);
        onb.active = true;
        onb.lastError = null;
        const applied: string[] = [];
        let needsIdentityPut = false;

        if (identityIntent.name) {
          onb.draft = { ...onb.draft, name: identityIntent.name };
          onb.completed.identity = true;
          applied.push(`nome "${identityIntent.name}"`);
          needsIdentityPut = true;
        }
        if (identityIntent.tagline) {
          onb.draft = { ...onb.draft, tagline: identityIntent.tagline };
          onb.completed.identity = true;
          applied.push(`propósito "${identityIntent.tagline}"`);
          needsIdentityPut = true;
        }
        if (identityIntent.paletteId) {
          const pal = findCuratedPalette(identityIntent.paletteId);
          if (pal) {
            onb.selectedPaletteId = pal.id;
            onb.draft = applyPaletteToManifest(onb.draft, pal);
            onb.completed.palette = true;
            applied.push(`paleta ${pal.label}`);
            needsIdentityPut = true;
          }
        }
        if (identityIntent.petId) {
          const pet = findCuratedPet(identityIntent.petId);
          if (pet) {
            onb.selectedPetId = pet.id;
            onb.customPetBrief = '';
            onb.completed.pet = true;
            applied.push(`pet ${pet.name}`);
            if (pet.id !== CURATED_PETS[0].id && bridge) {
              const jobRes = await createAlexJob(
                {
                  kind: 'pet.studio',
                  title: `Pet preset: ${pet.name}`,
                  stage: 'Queued for headless Pet Studio runner',
                  metadata: { mode: 'preset', character: pet.character, ink: pet.ink },
                },
                bridge.csrfToken,
              );
              if (jobRes.ok) bridge.onJobQueued?.();
            }
          }
        }
        if (identityIntent.voiceMode) {
          onb.voiceMode = identityIntent.voiceMode;
          if (identityIntent.voiceMode === 'default') {
            onb.completed.voice = true;
            applied.push('voz natural');
            needsIdentityPut = true;
          } else {
            applied.push('estúdio de voz');
            bridge?.onOpenAdvancedEditor(3);
          }
        }
        if (identityIntent.soulAppend) {
          onb.soul = onb.soul.trim()
            ? `${onb.soul.trim()}\n${identityIntent.soulAppend}`
            : identityIntent.soulAppend;
          applied.push('personalidade e tom');
          needsIdentityPut = true;
        }
        if (identityIntent.wantsCommit) {
          needsIdentityPut = true;
        }

        if (needsIdentityPut) {
          bridge?.onPreviewIdentity(onb.draft);
          const saveMsg = identityIntent.wantsCommit
            ? `identity: finalize ${onb.draft.name} via conversational onboarding`
            : `identity(onboarding): update ${applied.join(', ') || onb.draft.name}`;
          const saved = await persistIdentityProgressively(onb, saveMsg);
          if (!run.alive()) throw CANCELLED;
          if (saved.ok && identityIntent.wantsCommit) {
            onb.completed.identity = true;
            onb.completed.palette = true;
            onb.completed.commit = true;
            onb.active = false;
          }
        }

        if (identityIntent.requestedStep) {
          onb.activeStep = identityIntent.requestedStep;
        } else if (!identityIntent.wantsCommit) {
          onb.activeStep = nextIncompleteStep(onb.completed);
        }
        live.current.onboarding = onb;

        await foldPreviousOnboardingTurn(
          run,
          live.current.onboardingTurnId,
          applied.length ? { label: 'Identidade', value: applied.join(' · ') } : undefined,
        );

        const reply = alexTurn(identityIntent.wantsCommit ? 'Salvando sua identidade' : 'Ajustando sua presença');
        const systemBase = live.current.identitySoul || SYSTEM_NOTE;
        const onbContext = buildOnboardingSystemContext(onb, applied);
        const fallback = identityIntent.wantsCommit && onb.completed.commit
          ? `Pronto — a identidade de ${onb.draft.name} foi salva com segurança. Quando quiser ajustar algo novo, é só me falar.`
          : applied.length > 0
            ? `Ajustei ${listPhrase(applied)} e salvei automaticamente.${onb.lastError ? ` (${onb.lastError})` : ''} ${stepPromptText(onb.activeStep, onb.draft.name)}`
            : stepPromptText(onb.activeStep, onb.draft.name);

        if (live.current.runtime.state === 'live' || live.current.runtime.state === 'degraded') {
          await answer(
            run,
            reply,
            [
              { role: 'system', content: `${systemBase}${onbContext}` },
              ...past,
              { role: 'user', content: message },
            ],
            fallback,
          );
        } else {
          await say(run, reply, fallback);
        }

        if (onb.active) {
          await draw(run, reply, onboardingTurnPatches(reply, onb, { error: onb.lastError }));
          live.current.onboardingTurnId = reply;
          patch(reply, {
            meta: ['Sua presença', 'Salvo automaticamente'],
          });
        } else {
          live.current.onboardingTurnId = null;
          if (!live.current.purpose) {
            live.current.purposeOffered = true;
            await draw(run, reply, purposeChoicesPatches());
          }
          patch(reply, {
            meta: ['Sua presença', 'Salvo automaticamente'],
          });
        }
        return;
      }

      if (wantsExplore) {
        const reply = alexTurn('Delegando tarefa de exploração');
        const state = live.current.connect.current() ?? (await live.current.connect.refresh());
        if (!run.alive()) throw CANCELLED;

        if (!hasConnectedSsh(state)) {
          await say(
            run,
            reply,
            'Posso inspecionar seu servidor em modo somente leitura e selar as credenciais que você escolher no Alex Vault — comece autorizando minha chave SSH abaixo.',
          );
          await draw(run, reply, sshStartPatches(reply, live.current.origin ?? 'khal'));
          live.current.activeCards.push({ turn: reply, kind: 'ssh-start' });
          patch(reply, { meta: ['Ponte de conexão', 'SSH primeiro'] });
          return;
        }

        if (!live.current.sshPluginShown) {
          live.current.sshPluginShown = true;
          await runPluginCard(reply, planSshBootstrapPlugins(), {
            title: 'Ativando ponte SSH somente leitura',
            origin: live.current.origin ?? 'khal',
            sources: ['ssh'],
            collapseAfter: true,
          });
        }

        const report = await runExploreInTurn(run, reply, { depth: 'standard' });
        if (report) {
          const foundNames = report.services.map((s) => `${s.label}${s.ports[0] ? ` (:${s.ports[0]})` : ''}`);
          const credCount = report.services.reduce((n, s) => n + new Set(s.credentialSources.flatMap((cs) => cs.keys)).size, 0);
          await say(
            run,
            reply,
            foundNames.length
              ? `Dei uma olhada silenciosa em ${report.hostname} e encontrei ${listPhrase(foundNames)} — identifiquei onde estão ${credCount} chaves sem ler nenhuma ainda. Escolha abaixo o que deseja conectar para selar com segurança no Alex Vault.`
              : `Dei uma olhada silenciosa em ${report.hostname}, mas nada correspondeu automaticamente ainda. Você pode investigar mais de perto ou adicionar serviços manualmente abaixo.`,
          );
          mountDiscoveredSelect(reply, report.hostname, mentioned);
          patch(reply, { meta: ['task.explore', `${report.hostname} · somente leitura`] });
        }
        return;
      }

      const state = live.current.connect.current();
      const onboardingActive = live.current.onboarding.active;
      const wantsConnect = shouldOfferStepTwoChip(message, live.current.stepTwo, { onboardingActive });
      const onboardingContext = onboardingActive ? buildOnboardingSystemContext(live.current.onboarding) : '';
      const trainerActive = live.current.purpose === 'trainer' || live.current.trainer.active;
      const trainerContext = trainerActive
        ? buildTrainerSystemContext({ ...live.current.trainer, active: true })
        : '';
      const settingsContext = buildSettingsSystemContext(getSettingsStoreState().snapshot);
      const reply = alexTurn('Alcançando meu motor');
      const customSoul = live.current.identitySoul;
      const systemPrompt = customSoul
        ? `${customSoul}${liveTopologyContext(state)}${onboardingContext}${trainerContext}${settingsContext}${wantsConnect ? ` ${CONNECT_NOTE}` : ''}`
        : `${SYSTEM_NOTE}${liveTopologyContext(state)}${onboardingContext}${trainerContext}${settingsContext}${wantsConnect ? ` ${CONNECT_NOTE}` : ''}`;
      const chatMessages: ChatMessage[] = systemPrompt
        ? [{ role: 'system', content: systemPrompt }, ...past, { role: 'user', content: message }]
        : [...past, { role: 'user', content: message }];
      const answerResult = await answer(
        run,
        reply,
        chatMessages,
        onboardingActive
          ? stepPromptText(live.current.onboarding.activeStep, live.current.onboarding.draft.name)
          : undefined,
      );
      if (answerResult.modelAccessMissing) return;
      const alreadyOfferedPurpose =
        live.current.purposeOffered ||
        past.length > 0 ||
        live.current.turns.some((t) => t.role === 'alex' && Boolean(t.spec?.elements?.purposes));
      if (shouldOfferStepTwoChip(message, live.current.stepTwo, { hasStreamedSpec: answerResult.hasSpec, onboardingActive })) {
        await draw(run, reply, connectChipPatches(reply));
        live.current.invites.set(reply, chipTakenPatches());
      } else if (onboardingActive && !answerResult.hasSpec) {
        // Keep the live checklist & active step card synced right below Alex's conversational reply
        if (live.current.onboardingTurnId && live.current.onboardingTurnId !== reply) {
          const prevTurn = live.current.onboardingTurnId;
          const prevElems = channels.current.get(prevTurn)?.spec().elements;
          if (prevElems?.['id-checklist']) {
            amend(prevTurn, onboardingChecklistUpdatePatches(prevTurn, live.current.onboarding, { folded: true }));
          }
          await foldPreviousOnboardingTurn(run, prevTurn);
        }
        await draw(run, reply, onboardingTurnPatches(reply, live.current.onboarding));
        live.current.onboardingTurnId = reply;
      } else if (!live.current.purpose && !alreadyOfferedPurpose && !answerResult.hasSpec) {
        live.current.purposeOffered = true;
        await draw(run, reply, purposeChoicesPatches());
      }
    });
  };

  const stop = () => {
    const bridge = live.current.identityBridge;
    const canUseCanonical = (bridge?.authReady ?? true) && Boolean(bridge?.allowOwnerIdentity);
    if (!counters.current.busy && !canUseCanonical) return;
    runner.cancel();
    counters.current.busy = false;
    setPresence(READY);
    setTurns((all) => all.map((t) => {
      if (t.role !== 'alex' || !(t.wait || t.typing || t.drawing)) return t;
      return { ...t, wait: null, typing: false, drawing: false, meta: [...t.meta.filter((m) => m !== 'Interrompido'), 'Interrompido'] };
    }));
    if (canUseCanonical) {
      void stopCanonicalTurn(bridge?.csrfToken);
    }
  };

  const stopVoice = (id: string | undefined, spokenPrefix: string) => {
    stop();
    if (!id) return;
    // An interrupting transcript can start the next request before React commits.
    live.current.turns = live.current.turns.map(t =>
      t.role === 'alex' && t.id === id ? { ...t, spokenPrefix } : t);
    patch(id, { spokenPrefix });
  };

  const startOver = () => {
    runner.cancel();
    counters.current.reset++;
    dropNotes();
    channels.current.clear();
    canonicalStreams.current.clear();
    counters.current.busy = false;
    counters.current.turn = 0;
    counters.current.wire = 0;
    live.current.purpose = null;
    live.current.trainer = createInitialTrainerConfig();
    live.current.trainerTurnId = null;
    live.current.purposeOffered = false;
    live.current.voiceBrainTurns.clear();
    live.current.originChosen = false;
    live.current.origin = null;
    live.current.stepTwo = 'none';
    extractStreamRef.current?.reset();
    live.current.invites.clear();
    live.current.wizards = [];
    live.current.activeCards = [];
    live.current.sshPluginShown = false;
    live.current.extractTurns.clear();
    live.current.onboardingTurnId = null;
    live.current.onboarding = createInitialOnboardingState(live.current.identityBridge?.snapshot ?? null);
    live.current.identityBridge?.onPreviewIdentity(null);
    sessionMeta.current.sessionId = newClientSessionId();
    sessionMeta.current.rev = 0;
    sessionMeta.current.lastSavedKey = '';
    clearCachedSession();
    if (live.current.identityBridge?.authReady !== false) {
      void resetServerSession(live.current.identityBridge?.csrfToken);
      if (live.current.identityBridge?.allowOwnerIdentity) {
        void resetCanonicalSession(live.current.identityBridge?.csrfToken);
      }
    }
    setTurns([]);
    setWire([]);
    setPurpose(null);
    setTrainer(createInitialTrainerConfig());
    setPresence(READY);
  };

  const latest = useRef({
    choosePurpose,
    chooseOrigin,
    startOver,
    openConnect,
    runExplore,
    finishConnect,
    tunePlugins,
    startSshExplore,
    confirmDiscovered,
    sealIntoVault,
    openManualWizard,
    skipConnectCard,
    startIdentityOnboarding,
    selectOnboardingStep,
    applyOnboardingName,
    previewOnboardingPalette,
    applyOnboardingPalette,
    applyOnboardingPet,
    applyOnboardingVoice,
    commitOnboardingIdentity,
    revertOnboardingIdentity,
    skipOnboardingStep,
    openAdvancedIdentity,
    send,
    updateTrainerDraft,
    confirmTrainerSetup,
    reopenTrainerSetup,
    openSettingsOverview,
    openSettingControl,
    updateSettingValue,
    revertSettingValue,
    requestForgeSetting,
  });
  latest.current = {
    choosePurpose,
    chooseOrigin,
    startOver,
    openConnect,
    runExplore,
    finishConnect,
    tunePlugins,
    startSshExplore,
    confirmDiscovered,
    sealIntoVault,
    openManualWizard,
    skipConnectCard,
    startIdentityOnboarding,
    selectOnboardingStep,
    applyOnboardingName,
    previewOnboardingPalette,
    applyOnboardingPalette,
    applyOnboardingPet,
    applyOnboardingVoice,
    commitOnboardingIdentity,
    revertOnboardingIdentity,
    skipOnboardingStep,
    openAdvancedIdentity,
    send,
    updateTrainerDraft,
    confirmTrainerSetup,
    reopenTrainerSetup,
    openSettingsOverview,
    openSettingControl,
    updateSettingValue,
    revertSettingValue,
    requestForgeSetting,
  };

  const actions = useMemo<AlexActions>(() => ({
    choosePurpose: ({ purpose: id }) => { latest.current.choosePurpose(id); },
    chooseOrigin: ({ turn, purpose: id, origin }) => { latest.current.chooseOrigin(turn, id, origin); },
    startOver: () => latest.current.startOver(),
    openConnect: () => { latest.current.openConnect(); },
    runExplore: (opts) => { latest.current.runExplore(opts); },
    finishConnect: ({ turn, ...outcome }) => {
      const attempt = (left: number) => {
        if (latest.current.finishConnect(turn, outcome) || !counters.current.busy || left === 0) return;
        window.setTimeout(() => attempt(left - 1), 150);
      };
      attempt(20);
    },
    tunePlugins: ({ turn, sources }) => latest.current.tunePlugins(turn, sources),
    startSshExplore: ({ turn, target }) => { latest.current.startSshExplore(turn, target); },
    confirmDiscovered: ({ turn, services }) => { latest.current.confirmDiscovered(turn, services); },
    sealIntoVault: ({ turn, services }) => { latest.current.sealIntoVault(turn, services); },
    openManualWizard: (opts) => { latest.current.openManualWizard(opts); },
    skipConnectCard: ({ turn }) => { latest.current.skipConnectCard(turn); },
    selectOnboardingStep: ({ turn, step }) => { latest.current.selectOnboardingStep(turn, step); },
    applyOnboardingName: ({ turn, ...payload }) => { latest.current.applyOnboardingName(turn, payload); },
    previewOnboardingPalette: ({ paletteId }) => { latest.current.previewOnboardingPalette(paletteId); },
    applyOnboardingPalette: ({ turn, paletteId }) => { latest.current.applyOnboardingPalette(turn, paletteId); },
    applyOnboardingPet: ({ turn, ...payload }) => { latest.current.applyOnboardingPet(turn, payload); },
    applyOnboardingVoice: ({ turn, mode }) => { latest.current.applyOnboardingVoice(turn, mode); },
    commitOnboardingIdentity: ({ turn, ...payload }) => { latest.current.commitOnboardingIdentity(turn, payload); },
    revertOnboardingIdentity: ({ turn }) => { latest.current.revertOnboardingIdentity(turn); },
    skipOnboardingStep: ({ turn, step }) => { latest.current.skipOnboardingStep(turn, step); },
    openAdvancedIdentity: (opts) => { latest.current.openAdvancedIdentity(opts); },
    triggerCardAction: ({ prompt, intent, label }) => {
      const next = (prompt ?? intent ?? label).trim();
      if (next) latest.current.send(next);
    },
    updateTrainerDraft: ({ turn, pluginSlug, loopMode }) => {
      latest.current.updateTrainerDraft(turn, pluginSlug, loopMode);
    },
    confirmTrainerSetup: ({ turn, pluginSlug, loopMode }) => {
      latest.current.confirmTrainerSetup(turn, pluginSlug, loopMode);
    },
    reopenTrainerSetup: () => { latest.current.reopenTrainerSetup(); },
    openSettingsOverview: () => { latest.current.openSettingsOverview(); },
    openSettingControl: ({ settingId }) => { latest.current.openSettingControl(settingId); },
    updateSettingValue: ({ settingId, value }) => { latest.current.updateSettingValue(settingId, value); },
    revertSettingValue: ({ settingId }) => { latest.current.revertSettingValue(settingId); },
    requestForgeSetting: () => { latest.current.requestForgeSetting(); },
  }), []);

  const openStepTwo = useCallback(() => latest.current.openConnect(), []);
  const launchIdentityOnboarding = useCallback(
    (step?: OnboardingStepId) => latest.current.startIdentityOnboarding(step),
    [],
  );
  const openSettings = useCallback(() => latest.current.openSettingsOverview(), []);

  const recordVoiceUser = useCallback((text: string): string => {
    const trimmed = text.trim();
    const id = `user-${++counters.current.turn}`;
    if (!trimmed) return id;
    push({ id, role: 'user', text: trimmed });
    return id;
  }, [push]);

  const recordVoiceMouth = useCallback((text: string, opts?: { ack?: boolean }): string => {
    const trimmed = text.trim();
    const id = `alex-${++counters.current.turn}`;
    if (!trimmed) return id;
    push({
      id,
      role: 'alex',
      wait: null,
      prose: trimmed,
      typing: false,
      spec: null,
      drawing: false,
      meta: opts?.ack ? ['Voz · delegando'] : ['Voz'],
    });
    return id;
  }, [push]);

  const startVoiceBrain = useCallback((jobId: string): string => {
    const existing = live.current.voiceBrainTurns.get(jobId);
    if (existing) return existing.turnId;
    const id = `alex-${++counters.current.turn}`;
    const channel = createSpecChannel();
    live.current.voiceBrainTurns.set(jobId, {
      turnId: id,
      prose: '',
      channel,
      stream: createMixedResponseStream(channel),
      hadDeltas: false,
      tools: [],
    });
    push({
      id,
      role: 'alex',
      wait: 'Executando em segundo plano…',
      prose: '',
      typing: true,
      spec: null,
      drawing: false,
      meta: ['Cérebro · pensando'],
    });
    return id;
  }, [push]);

  const updateVoiceBrainTool = useCallback((jobId: string, name: string, status: 'running' | 'done' | 'error') => {
    let entry = live.current.voiceBrainTurns.get(jobId);
    if (!entry) {
      startVoiceBrain(jobId);
      entry = live.current.voiceBrainTurns.get(jobId);
      if (!entry) return;
    }
    const idx = entry.tools.findIndex((t) => t.name === name && t.status === 'running');
    if (status === 'running' || idx === -1) entry.tools.push({ name, status });
    else entry.tools[idx] = { name, status };
    const toolMeta = entry.tools.slice(-4).map((t) =>
      t.status === 'running' ? `⚙ ${t.name}…` : t.status === 'done' ? `✓ ${t.name}` : `✕ ${t.name}`,
    );
    patch(entry.turnId, {
      wait: entry.prose ? null : `Executando ${name}…`,
      meta: ['Cérebro', ...toolMeta],
    });
  }, [patch, startVoiceBrain]);

  const appendVoiceBrainDelta = useCallback((jobId: string, delta: string) => {
    if (!delta) return;
    let entry = live.current.voiceBrainTurns.get(jobId);
    if (!entry) {
      startVoiceBrain(jobId);
      entry = live.current.voiceBrainTurns.get(jobId);
      if (!entry) return;
    }
    entry.hadDeltas = true;
    const update = entry.stream.push(delta);
    entry.prose = update.prose;
    if (update.newPatches.length) {
      channels.current.set(entry.turnId, entry.channel);
      log(update.newPatches);
    }
    patch(entry.turnId, {
      wait: null,
      prose: update.prose,
      typing: true,
      ...(update.spec ? { spec: update.spec, drawing: true } : update.inSpecBlock ? { drawing: true } : {}),
    });
  }, [log, patch, startVoiceBrain]);

  const finishVoiceBrain = useCallback((jobId: string, status: string, content: string, error?: string | null) => {
    const entry = live.current.voiceBrainTurns.get(jobId);
    if (!entry) return;
    live.current.voiceBrainTurns.delete(jobId);
    if (!entry.hadDeltas && content.trim()) {
      const pushed = entry.stream.push(content);
      if (pushed.newPatches.length) {
        channels.current.set(entry.turnId, entry.channel);
        log(pushed.newPatches);
      }
    }
    const settled = entry.stream.flush();
    if (settled.newPatches.length) {
      channels.current.set(entry.turnId, entry.channel);
      log(settled.newPatches);
    }
    const finalText = settled.prose.trim() || (settled.spec ? '' : status === 'cancelled' ? 'Tarefa interrompida.' : error || '');
    const toolMeta = entry.tools.slice(-4).map((t) => (t.status === 'done' ? `✓ ${t.name}` : `✕ ${t.name}`));
    const badge = status === 'cancelled' ? 'Interrompido' : status === 'failed' ? 'Falhou' : 'Concluído';
    patch(entry.turnId, {
      wait: null,
      prose: finalText,
      typing: false,
      drawing: false,
      ...(settled.spec ? { spec: settled.spec } : {}),
      meta: ['Cérebro', ...toolMeta, badge],
    });
  }, [log, patch]);

  const settleVoiceBrains = useCallback((badge: string) => {
    if (!live.current.voiceBrainTurns.size) return;
    const entries = [...live.current.voiceBrainTurns.values()];
    live.current.voiceBrainTurns.clear();
    for (const entry of entries) {
      const settled = entry.stream.flush();
      if (settled.newPatches.length) {
        channels.current.set(entry.turnId, entry.channel);
        log(settled.newPatches);
      }
      const toolMeta = entry.tools.slice(-4).map((t) => (t.status === 'done' ? `✓ ${t.name}` : `✕ ${t.name}`));
      patch(entry.turnId, {
        wait: null,
        prose: settled.prose.trim() || (settled.spec ? '' : badge),
        typing: false,
        drawing: false,
        ...(settled.spec ? { spec: settled.spec } : {}),
        meta: ['Cérebro', ...toolMeta, badge],
      });
    }
  }, [log, patch]);

  const recentHistory = useCallback((): Array<{ role: 'user' | 'assistant'; content: string }> => {
    const out: Array<{ role: 'user' | 'assistant'; content: string }> = [];
    for (const t of live.current.turns.slice(-HISTORY_LIMIT)) {
      if (t.role === 'user' && t.text.trim()) out.push({ role: 'user', content: t.text.trim() });
      else if (t.role === 'alex' && !modelNotice(t) && t.prose.trim()) out.push({ role: 'assistant', content: t.prose.trim() });
    }
    return out;
  }, []);

  return {
    turns,
    presence,
    purpose,
    trainer,
    wire,
    shimmer,
    model,
    setModel,
    room,
    setRoom,
    actions,
    choosePurpose,
    openConnect: openStepTwo,
    startIdentityOnboarding: launchIdentityOnboarding,
    openSettingsOverview: openSettings,
    send,
    stop,
    stopVoice,
    startOver,
    recordVoiceUser,
    recordVoiceMouth,
    startVoiceBrain,
    updateVoiceBrainTool,
    appendVoiceBrainDelta,
    finishVoiceBrain,
    settleVoiceBrains,
    recentHistory,
  };
}
