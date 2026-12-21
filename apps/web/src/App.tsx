import { measuredUsage } from './lib/modelAccess';
import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { JSONUIProvider } from '@json-render/react';
import { AlexOrb, type OrbState } from './components/AlexOrb';
import { AlexandriaDrawer } from './components/AlexandriaDrawer';
import { Composer } from './components/Composer';
import { Conversation } from './components/Conversation';
import { DatasetsView } from './components/DatasetsView';
import { GuardiaoView } from './components/GuardiaoView';
import { ArrowIcon } from './components/icons';
import { JobsDrawer } from './components/JobsDrawer';
import { Mark } from './components/Mark';
import { MetamorphosisModal } from './components/MetamorphosisModal';
import { OwnerAuthGate } from './components/OwnerAuthGate';
import { PatchStream } from './components/PatchStream';
import { ScorecardView } from './components/ScorecardView';
import { SimWorldView } from './components/SimWorldView';
import { TopChrome, type Theme } from './components/TopChrome';
import { InlineOwlBar } from './components/InlineOwlBar';
import { ConversationRail } from './components/supervision/ConversationRail';
import { SupervisionThreadView } from './components/supervision/SupervisionThreadView';
import { VoiceStage, type VoicePhase } from './components/VoiceStage';
import { PURPOSES, type PurposeId } from './data/purposes';
import { useAlex } from './flow/useAlex';
import { ConnectContext, useConnect } from './flow/useConnect';
import { useInlineVoice } from './flow/useInlineVoice';
import { createAlexRegistry } from './jsonRender/registry';
import { fetchCardsSnapshot, resetCardsStore } from './lib/cardsApi';
import {
  applyIdentityToDocument,
  fetchAuthSession,
  fetchIdentitySnapshot,
  fetchJobsList,
  subscribeJobEvents,
  type AlexJob,
  type IdentityManifest,
  type IdentitySnapshot,
} from './lib/identityApi';
import { fetchOntologyState } from './lib/ontologyApi';
import { createPersonalStateCoordinator, type PersonalAuthState } from './lib/personalState';
import { isModelId, useRuntime } from './lib/runtime';
import {
  startSettingsLiveSync,
  updateSettingLive,
  useSettingsStore,
} from './lib/settingsRuntime';
import { fetchScorecardsDoc } from './lib/simworldApi';
import type { Vote } from './components/VoiceFeedback';
import { fetchDatasets, type RoomId } from './lib/studio';
import { buildTrainerSystemContext } from './lib/trainerPurpose';
import {
  applyDirectConversationUpdate,
  applyDirectMessageAdded,
  applySupervisionEvent,
  applySupervisionSnapshot,
  clearSupervisionOnAuthRevoked,
  createSupervisionState,
  fetchAuthMe,
  fetchChannelsAndWorkflows,
  fetchConversationMessages,
  fetchConversations,
  mergeActiveConversationsPage,
  postSupervisionMessage,
  reconcileConversationHistory,
  requestHandback,
  requestTakeover,
  startPracticeConversation,
  stripXrayFromSupervisionState,
  submitCurationFeedback,
  subscribeSupervisionEvents,
  type AuthMeResponse,
  type ChannelManifestEntry,
  type ConversationSummary,
  type InlineActivityPillData,
  type SupervisionState,
  type WorkflowUiEntry,
} from './lib/supervisionApi';

const THEME_KEY = 'alex.theme';
const STREAM_KEY = 'alex.streamOpen';

const initialTheme = (): Theme => {
  const qs = new URLSearchParams(window.location.search);
  const t = qs.get('theme');
  if (t === 'day' || t === 'night') return t;
  return document.documentElement.dataset.theme === 'day' ? 'day' : 'night';
};
const initialStream = (): boolean => {
  try { return localStorage.getItem(STREAM_KEY) === '1'; } catch { return false; }
};

interface RouteState {
  explicitRoom: RoomId | null;
  runId: string | null;
  ep: string | null;
  turn: number | null;
  focus: string | null;
  timeMs: number | null;
  version: string | null;
  metric: string | null;
  frozen: boolean;
  devMode: boolean;
}

function parseRouteFromLocation(): RouteState {
  const pathname = window.location.pathname.replace(/\/+$/, '') || '/';
  const qs = new URLSearchParams(window.location.search);
  const rawTurn = qs.get('turn');
  const parsedTurn = rawTurn !== null && /^\d+$/.test(rawTurn) ? Number(rawTurn) : null;
  const rawT = qs.get('t');
  const parsedT = rawT !== null && /^\d+$/.test(rawT) ? Number(rawT) : null;
  const frozen = qs.get('freeze') === '1';
  const devMode = qs.get('dev') === '1';

  const simMatch = /^\/sim\/([^/]+)$/.exec(pathname);
  if (simMatch) {
    return {
      explicitRoom: 'simworld',
      runId: decodeURIComponent(simMatch[1]),
      ep: qs.get('ep') || null,
      turn: parsedTurn,
      focus: qs.get('focus') || null,
      timeMs: parsedT,
      version: null,
      metric: null,
      frozen,
      devMode,
    };
  }
  if (pathname === '/sim' || pathname === '/simworld') {
    return {
      explicitRoom: 'simworld',
      runId: null,
      ep: qs.get('ep') || null,
      turn: parsedTurn,
      focus: qs.get('focus') || null,
      timeMs: parsedT,
      version: null,
      metric: null,
      frozen,
      devMode,
    };
  }
  if (pathname === '/guardiao' || pathname === '/guard') {
    return {
      explicitRoom: 'guardiao',
      runId: null,
      ep: null,
      turn: null,
      focus: null,
      timeMs: null,
      version: null,
      metric: null,
      frozen,
      devMode,
    };
  }
  if (pathname === '/lessons' || pathname === '/datasets') {
    return {
      explicitRoom: 'datasets',
      runId: null,
      ep: null,
      turn: null,
      focus: null,
      timeMs: null,
      version: null,
      metric: null,
      frozen,
      devMode,
    };
  }
  if (pathname === '/scorecard' || pathname === '/boletim') {
    return {
      explicitRoom: 'scorecard',
      runId: null,
      ep: null,
      turn: null,
      focus: null,
      timeMs: null,
      version: qs.get('v') || null,
      metric: qs.get('metric') || null,
      frozen,
      devMode,
    };
  }
  return {
    explicitRoom: null,
    runId: null,
    ep: null,
    turn: null,
    focus: null,
    timeMs: null,
    version: null,
    metric: null,
    frozen,
    devMode,
  };
}

/** Despertar gradual: cada linha surge um compasso após a anterior (`.wake`). */
const wake = (ms: number) => ({ '--wake': `${ms}ms` } as CSSProperties);

const VOICE_ORB: Record<VoicePhase, OrbState> = {
  ready: 'rest',
  paused: 'rest',
  listening: 'listening',
  thinking: 'thinking',
  speaking: 'speaking',
};

export function App() {
  const runtime = useRuntime();
  const connect = useConnect();
  const [identitySnap, setIdentitySnap] = useState<IdentitySnapshot | null>(null);
  const [route, setRoute] = useState<RouteState>(parseRouteFromLocation);
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [streamOpen, setStreamOpen] = useState(initialStream);
  const [menuOpen, setMenuOpen] = useState(false);
  const [datasetCount, setDatasetCount] = useState(0);
  const [guardPendingCount, setGuardPendingCount] = useState(0);
  const [scoreVersion, setScoreVersion] = useState<string | null>('1.0.3');
  const [considering, setConsidering] = useState<PurposeId | null>(null);
  const [dictating, setDictating] = useState(false);
  const [micCheck, setMicCheck] = useState(() => new URLSearchParams(window.location.search).get('voice') === 'mic');
  const [voiceOpen, setVoiceOpen] = useState(micCheck);
  const [voicePhase, setVoicePhase] = useState<VoicePhase>('speaking');
  const [authState, setAuthState] = useState<PersonalAuthState>('checking');
  const [csrfToken, setCsrfToken] = useState<string | undefined>(undefined);
  const [previewIdentity, setPreviewIdentity] = useState<IdentityManifest | null>(null);
  const [identityOpen, setIdentityOpen] = useState(false);
  const [identityModalBeat, setIdentityModalBeat] = useState<1 | 2 | 3>(1);
  const [jobsOpen, setJobsOpen] = useState(false);
  const [focusedJobId, setFocusedJobId] = useState<string | null>(null);
  const [authMe, setAuthMe] = useState<AuthMeResponse | null>(null);
  const [supChannels, setSupChannels] = useState<ChannelManifestEntry[]>([]);
  const [supWorkflows, setSupWorkflows] = useState<WorkflowUiEntry[]>([]);
  const [supState, setSupState] = useState<SupervisionState>(() => createSupervisionState());
  const [railOpen, setRailOpen] = useState(false);
  const [selectedConvId, setSelectedConvId] = useState<string>('mother');
  const [trainingXrayOn, setTrainingXrayOn] = useState(false);
  const [supBusy, setSupBusy] = useState(false);
  const [loadingMoreConvs, setLoadingMoreConvs] = useState(false);
  const [supError, setSupError] = useState<string | null>(null);
  const supEpochRef = useRef(0);
  const historyFetchEpochRef = useRef(0);
  const [jobs, setJobs] = useState<AlexJob[]>([]);
  const [sseConnected, setSseConnected] = useState(false);
  const [reconciledOnBoot, setReconciledOnBoot] = useState(0);
  const level = useRef(0);

  const personalCoord = useMemo(
    () =>
      createPersonalStateCoordinator({
        fetchAuthSession,
        fetchIdentitySnapshot,
        fetchJobsList,
        setAuthState,
        setCsrfToken,
        setIdentitySnap,
        setJobs,
        setReconciledOnBoot,
        scheduleRetry: (fn, delayMs) => window.setTimeout(fn, delayMs),
        clearRetry: (handle) => window.clearTimeout(handle),
      }),
    [],
  );

  useEffect(() => {
    void personalCoord.loadPersonalState();
    return () => {
      personalCoord.dispose();
    };
  }, [personalCoord]);

  const activeIdentity = previewIdentity ?? identitySnap?.identity ?? null;
  const activeIdentityName = activeIdentity?.name?.trim() || 'Alex';
  const allowSupervise = Boolean(authMe?.capabilities?.supervise);
  const allowTrainingXray = Boolean(authMe?.capabilities?.training_xray);
  const allowDiagnose = Boolean(authMe?.capabilities?.diagnose);
  // Fail strictly CLOSED whenever `authMe` is null/loading/revoked so auth revocation can NEVER
  // re-enable Owner identity editing, technical chrome, Studio rooms, or `/_alex/jobs/events`!
  const allowOwnerIdentity = Boolean(authMe && authMe.role === 'owner');
  // RFC 0009 §6 Gate 1: Curators (no training_xray / no diagnose) see ZERO technical chrome
  // (no JSON stream button/shortcut, no Jobs drawer/SSE, no Studio rooms).
  const allowTechnicalChrome = Boolean(authMe && (allowDiagnose || allowTrainingXray));

  const openAdvancedIdentityModal = useCallback((beat: 1 | 2 | 3 = 1) => {
    setIdentityModalBeat(beat);
    setIdentityOpen(true);
  }, []);

  const identityBridge = useMemo(
    () => ({
      snapshot: identitySnap,
      authReady: authState === 'ready',
      csrfToken,
      allowOwnerIdentity,
      onPreviewIdentity: setPreviewIdentity,
      onCommitted: (snap: IdentitySnapshot) => {
        setIdentitySnap(snap);
        setPreviewIdentity(null);
      },
      onJobQueued: () => {
        if (allowTechnicalChrome) {
          void personalCoord.refreshJobs();
        }
      },
      onOpenAdvancedEditor: (beat?: 1 | 2 | 3) => {
        openAdvancedIdentityModal(beat ?? 1);
      },
    }),
    [identitySnap, authState, csrfToken, allowOwnerIdentity, allowTechnicalChrome, personalCoord, openAdvancedIdentityModal],
  );

  const alex = useAlex(runtime, connect, identitySnap?.soul, identityBridge);
  const settingsStore = useSettingsStore();

  useEffect(() => {
    if (authState !== 'ready') return;
    return startSettingsLiveSync();
  }, [authState]);

  // Keep reactive runtime state synced from the Dynamic Settings Ontology SSE stream.
  useEffect(() => {
    const d = settingsStore.derived;
    setTheme(d.theme);
    if (allowTechnicalChrome) {
      setStreamOpen(d.streamOpen);
    }
    if (allowTrainingXray) {
      setTrainingXrayOn(d.trainingXray);
    }
    if (isModelId(d.model) && d.model !== alex.model) {
      alex.setModel(d.model);
    }
  }, [settingsStore.derived, allowTechnicalChrome, allowTrainingXray, alex.model, alex.setModel]);

  useEffect(() => {
    if (authState !== 'ready') {
      resetCardsStore();
      return;
    }
    void fetchCardsSnapshot();
  }, [authState]);

  const revokeSupervisionSession = useCallback(() => {
    supEpochRef.current += 1;
    historyFetchEpochRef.current += 1;
    setAuthMe(null);
    setSupChannels([]);
    setSupWorkflows([]);
    setTrainingXrayOn(false);
    setJobsOpen(false);
    setFocusedJobId(null);
    setJobs([]);
    setStreamOpen(false);
    setSelectedConvId('mother');
    setSupError(null);
    setSupState(clearSupervisionOnAuthRevoked());
  }, []);

  const applyRevalidatedAuthMe = useCallback(
    (nextMe: AuthMeResponse) => {
      if (!nextMe.capabilities.supervise) {
        revokeSupervisionSession();
        return;
      }
      setAuthMe(nextMe);
      if (!nextMe.capabilities.training_xray) {
        setTrainingXrayOn(false);
        setSupState((prev) => stripXrayFromSupervisionState(prev));
      }
      if (!nextMe.capabilities.diagnose && !nextMe.capabilities.training_xray) {
        setJobsOpen(false);
        setFocusedJobId(null);
        setJobs([]);
        setStreamOpen(false);
        setMenuOpen(false);
      }
      if (nextMe.role !== 'owner') {
        setIdentityOpen(false);
        setPreviewIdentity(null);
      }
    },
    [revokeSupervisionSession],
  );

  useEffect(() => {
    if (authState !== 'ready') {
      revokeSupervisionSession();
      return;
    }
    let cancelled = false;
    void fetchAuthMe().then((res) => {
      if (cancelled) return;
      if (res.status === 401 || res.status === 403) {
        revokeSupervisionSession();
        return;
      }
      if (res.ok && res.data) {
        applyRevalidatedAuthMe(res.data);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [authState, applyRevalidatedAuthMe, revokeSupervisionSession]);

  useEffect(() => {
    if (!allowSupervise) return;
    const epoch = supEpochRef.current;
    let cancelled = false;
    void fetchChannelsAndWorkflows().then((res) => {
      if (cancelled || epoch !== supEpochRef.current) return;
      if (res.status === 401 || res.status === 403) {
        revokeSupervisionSession();
        return;
      }
      if (res.ok && res.data) {
        setSupChannels(res.data.channels);
        setSupWorkflows(res.data.workflows);
      }
    });
    const unsub = subscribeSupervisionEvents({
      onSnapshot: (snap) => {
        if (epoch !== supEpochRef.current) return;
        setSupState((prev) => applySupervisionSnapshot(prev, snap));
      },
      onEvent: (ev) => {
        if (epoch !== supEpochRef.current) return;
        setSupState((prev) => applySupervisionEvent(prev, ev, allowTrainingXray));
      },
      onDisconnect: () => {
        if (epoch !== supEpochRef.current) return;
        setSupState((prev) => ({ ...prev, connected: false }));
      },
      onAuthRevoked: () => {
        revokeSupervisionSession();
      },
      onRevalidated: (nextMe) => {
        if (epoch !== supEpochRef.current) return;
        applyRevalidatedAuthMe(nextMe);
      },
    });
    return () => {
      cancelled = true;
      unsub();
    };
  }, [allowSupervise, allowTrainingXray, applyRevalidatedAuthMe, revokeSupervisionSession]);

  // Fetch & reconcile conversation history whenever selection, server `bootUtcMs`, OR same-boot
  // SSE reconnect `snapshotGen` changes (prevents delayed GET from overwriting newer SSE messages
  // AND refetches missed messages on every reconnect!).
  useEffect(() => {
    if (!allowSupervise || selectedConvId === 'mother') return;
    const reqEpoch = ++historyFetchEpochRef.current;
    const sessionEpoch = supEpochRef.current;
    let cancelled = false;
    setSupError(null);
    void fetchConversationMessages(selectedConvId).then((res) => {
      if (sessionEpoch !== supEpochRef.current) {
        return;
      }
      // Check 401/403 revocation BEFORE `cancelled || reqEpoch` staleness so switching threads or
      // same-boot reconnects can NEVER swallow a same-session revocation response!
      if (res.status === 401 || res.status === 403) {
        revokeSupervisionSession();
        return;
      }
      if (cancelled || reqEpoch !== historyFetchEpochRef.current) {
        return;
      }
      if (res.ok && res.data) {
        const { conversation, messages } = res.data;
        setSupState((prev) =>
          reconcileConversationHistory(prev, conversation, messages, allowTrainingXray),
        );
      }
    });
    return () => {
      cancelled = true;
    };
  }, [
    allowSupervise,
    allowTrainingXray,
    selectedConvId,
    supState.bootUtcMs,
    supState.snapshotGen,
    revokeSupervisionSession,
  ]);

  const selectedSupervisionConv: ConversationSummary | null = useMemo(() => {
    if (selectedConvId === 'mother') return null;
    return (
      supState.needsHelp.find((c) => c.id === selectedConvId) ??
      supState.active.find((c) => c.id === selectedConvId) ??
      supState.practice.find((c) => c.id === selectedConvId) ??
      null
    );
  }, [selectedConvId, supState.needsHelp, supState.active, supState.practice]);

  const handleLoadMoreConversations = useCallback(async () => {
    if (!supState.nextCursor || loadingMoreConvs) return;
    const sessionEpoch = supEpochRef.current;
    setLoadingMoreConvs(true);
    const res = await fetchConversations(undefined, supState.nextCursor, 50);
    setLoadingMoreConvs(false);
    if (sessionEpoch !== supEpochRef.current) return;
    if (res.status === 401 || res.status === 403) {
      revokeSupervisionSession();
      return;
    }
    if (res.ok && res.data) {
      setSupState((prev) => mergeActiveConversationsPage(prev, res.data!));
    }
  }, [supState.nextCursor, loadingMoreConvs, revokeSupervisionSession]);

  const handleTakeover = useCallback(async (convId: string) => {
    const sessionEpoch = supEpochRef.current;
    setSupBusy(true);
    setSupError(null);
    const res = await requestTakeover(convId, csrfToken);
    setSupBusy(false);
    if (sessionEpoch !== supEpochRef.current) return;
    if (res.status === 401 || res.status === 403) {
      revokeSupervisionSession();
      return;
    }
    if (res.ok && res.data?.conversation) {
      setSupState((prev) => applyDirectConversationUpdate(prev, res.data!.conversation));
    } else if (!res.ok) {
      setSupError(
        res.holderDisplayName
          ? `Being handled by ${res.holderDisplayName}`
          : (res.error ?? 'Could not take over this conversation.'),
      );
    }
  }, [csrfToken, revokeSupervisionSession]);

  const handleHandback = useCallback(async (convId: string) => {
    const sessionEpoch = supEpochRef.current;
    setSupBusy(true);
    setSupError(null);
    const res = await requestHandback(convId, csrfToken);
    setSupBusy(false);
    if (sessionEpoch !== supEpochRef.current) return;
    if (res.status === 401 || res.status === 403) {
      revokeSupervisionSession();
      return;
    }
    if (res.ok && res.data?.conversation) {
      setSupState((prev) => applyDirectConversationUpdate(prev, res.data!.conversation));
    } else if (!res.ok) {
      setSupError(res.error ?? 'Could not hand back this conversation.');
    }
  }, [csrfToken, revokeSupervisionSession]);

  const handleSendSupervisionMsg = useCallback(
    async (convId: string, text: string): Promise<boolean> => {
      const sessionEpoch = supEpochRef.current;
      setSupBusy(true);
      setSupError(null);
      const res = await postSupervisionMessage(convId, text, csrfToken);
      setSupBusy(false);
      if (sessionEpoch !== supEpochRef.current) return false;
      if (res.status === 401 || res.status === 403) {
        revokeSupervisionSession();
        return false;
      }
      if (res.ok && res.data?.message) {
        setSupState((prev) =>
          applyDirectMessageAdded(prev, convId, res.data!.message, allowTrainingXray),
        );
        return true;
      }
      setSupError(res.error ?? 'Could not send message.');
      return false;
    },
    [csrfToken, allowTrainingXray, revokeSupervisionSession],
  );

  const handleSubmitCuration = useCallback(
    async (
      convId: string,
      payload: { message_id: string; verdict: 'good' | 'rewrite'; suggested_reply?: string },
    ): Promise<boolean> => {
      const sessionEpoch = supEpochRef.current;
      const res = await submitCurationFeedback(convId, payload, csrfToken);
      if (sessionEpoch !== supEpochRef.current) return false;
      if (res.status === 401 || res.status === 403) {
        revokeSupervisionSession();
        return false;
      }
      if (!res.ok) {
        setSupError(res.error ?? 'Could not save feedback.');
        return false;
      }
      return true;
    },
    [csrfToken, revokeSupervisionSession],
  );

  const handleStartPractice = useCallback(async (channelId: string, scenarioId?: string) => {
    const sessionEpoch = supEpochRef.current;
    setSupBusy(true);
    setSupError(null);
    const res = await startPracticeConversation(channelId, scenarioId, csrfToken);
    setSupBusy(false);
    if (sessionEpoch !== supEpochRef.current) return;
    if (res.status === 401 || res.status === 403) {
      revokeSupervisionSession();
      return;
    }
    if (res.ok && res.data?.conversation_id) {
      if (res.data.conversation) {
        setSupState((prev) => applyDirectConversationUpdate(prev, res.data!.conversation));
      }
      setSelectedConvId(res.data.conversation_id);
    } else {
      setSupError(res.error ?? 'Could not start practice session.');
    }
  }, [csrfToken, revokeSupervisionSession]);

  const handleInspectPill = useCallback(
    (pill: InlineActivityPillData) => {
      if (!allowTrainingXray || !trainingXrayOn) return;
      setFocusedJobId(pill.job_id);
      setJobsOpen(true);
    },
    [allowTrainingXray, trainingXrayOn],
  );

  const activeJobsCount = useMemo(
    () => jobs.filter((j) => j.status === 'queued' || j.status === 'running').length,
    [jobs],
  );

  // Lazy-gate `/_alex/jobs/events` SSE: only open when Jobs drawer is open or a job is active,
  // preventing Chrome HTTP/1.1 6-socket per-origin exhaustion on idle tabs.
  useEffect(() => {
    if (authState !== 'ready' || !allowTechnicalChrome || (!jobsOpen && activeJobsCount === 0)) {
      setSseConnected(false);
      return;
    }
    return subscribeJobEvents({
      onSnapshot: (snap) => personalCoord.onSseSnapshot(snap),
      onEvent: (ev) => personalCoord.onSseEvent(ev.job),
      onStatus: setSseConnected,
    });
  }, [authState, allowTechnicalChrome, jobsOpen, activeJobsCount, personalCoord]);

  useEffect(() => {
    if (activeIdentity) {
      applyIdentityToDocument(activeIdentity, theme);
    }
  }, [activeIdentity, theme]);

  useEffect(() => {
    const onPop = () => setRoute(parseRouteFromLocation());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  useEffect(() => {
    if (route.frozen) {
      document.documentElement.dataset.freeze = '1';
    } else {
      delete document.documentElement.dataset.freeze;
    }
  }, [route.frozen]);

  const activeRoom: RoomId = route.explicitRoom ?? alex.room;
  const effectiveRoom: RoomId = allowTechnicalChrome ? activeRoom : 'conversation';
  const started = alex.turns.length > 0;
  const inConversation = effectiveRoom === 'conversation';
  const docked = started || !inConversation;
  const busy = alex.presence.phase !== 'ready';
  const up = runtime.state === 'live' || runtime.state === 'degraded';
  const whisper = started || !inConversation ? null : PURPOSES.find((p) => p.id === considering) ?? null;

  useEffect(() => {
    if (!allowTechnicalChrome) return;
    void fetchDatasets().then((d) => setDatasetCount(d.datasets.length)).catch(() => {});
    void fetchOntologyState()
      .then((s) => {
        const pending = s.cards.filter(
          (c) => c.steward_state === 'propose' || c.steward_state === 'discussing' || c.steward_state === 'needs_decision',
        ).length;
        setGuardPendingCount(pending);
      })
      .catch(() => {});
    void fetchScorecardsDoc('alex')
      .then((s) => {
        const latest = s.versions[s.versions.length - 1];
        if (latest) setScoreVersion(latest.version);
      })
      .catch(() => {});
  }, [allowTechnicalChrome]);

  const pushUrl = useCallback(
    (nextPath: string, persistRoom?: RoomId) => {
      if (window.location.pathname + window.location.search !== nextPath) {
        window.history.pushState(null, '', nextPath);
      }
      setRoute(parseRouteFromLocation());
      if (persistRoom && !route.frozen) {
        alex.setRoom(persistRoom);
      }
    },
    [alex, route.frozen],
  );

  const selectRoom = useCallback(
    (next: RoomId) => {
      if (!allowTechnicalChrome && next !== 'conversation') {
        pushUrl('/', 'conversation');
        return;
      }
      if (next === 'conversation') {
        pushUrl('/', 'conversation');
      } else if (next === 'guardiao') {
        pushUrl('/guardiao', 'guardiao');
      } else if (next === 'datasets') {
        pushUrl('/datasets', 'datasets');
      } else if (next === 'simworld') {
        pushUrl(route.runId ? `/sim/${encodeURIComponent(route.runId)}` : '/sim', 'simworld');
      } else if (next === 'scorecard') {
        const vParam = route.version ? `?v=${encodeURIComponent(route.version)}` : '';
        pushUrl(`/scorecard${vParam}`, 'scorecard');
      }
    },
    [allowTechnicalChrome, pushUrl, route.runId, route.version],
  );

  const navigateSimRun = useCallback(
    (nextRunId: string, opts?: { focus?: string | null; ep?: string | null; turn?: number | null }) => {
      const qs = new URLSearchParams();
      if (opts?.focus) qs.set('focus', opts.focus);
      if (opts?.ep) qs.set('ep', opts.ep);
      if (opts?.turn !== null && opts?.turn !== undefined) qs.set('turn', String(opts.turn));
      if (route.frozen) qs.set('freeze', '1');
      if (route.devMode) qs.set('dev', '1');
      const suffix = qs.toString() ? `?${qs.toString()}` : '';
      pushUrl(`/sim/${encodeURIComponent(nextRunId)}${suffix}`, 'simworld');
    },
    [pushUrl, route.frozen, route.devMode],
  );

  const navigateScorecardVersion = useCallback(
    (version: string) => {
      const qs = new URLSearchParams();
      qs.set('v', version);
      if (route.frozen) qs.set('freeze', '1');
      if (route.devMode) qs.set('dev', '1');
      pushUrl(`/scorecard?${qs.toString()}`, 'scorecard');
    },
    [pushUrl, route.frozen, route.devMode],
  );

  const { registry, handlers } = useMemo(() => {
    const made = createAlexRegistry(alex.actions);
    return { registry: made.registry, handlers: made.handlers(() => undefined, () => ({})) };
  }, [alex.actions]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    if (!route.frozen) {
      try { localStorage.setItem(THEME_KEY, theme); } catch { /* ignore */ }
    }
  }, [theme, route.frozen]);

  const toggleStream = useCallback(() => {
    const next = !streamOpen;
    setStreamOpen(next);
    try { localStorage.setItem(STREAM_KEY, next ? '1' : '0'); } catch { /* ignore */ }
    void updateSettingLive('dev.json-stream', next, csrfToken);
  }, [streamOpen, csrfToken]);
  const toggleMenu = useCallback(() => setMenuOpen((v) => !v), []);
  const closeMenu = useCallback(() => setMenuOpen(false), []);
  const toggleTheme = useCallback(() => {
    const next: Theme = theme === 'day' ? 'night' : 'day';
    setTheme(next);
    void updateSettingLive('appearance.theme', next, csrfToken);
  }, [theme, csrfToken]);
  const voiceInstructions = useMemo(() => {
    const base = identitySnap?.soul?.trim() ?? '';
    const trainerCtx = alex.trainer.active ? buildTrainerSystemContext(alex.trainer).trim() : '';
    const combined = [base, trainerCtx].filter(Boolean).join('\n\n');
    return combined || null;
  }, [identitySnap?.soul, alex.trainer]);
  const inlineVoice = useInlineVoice({
    instructions: voiceInstructions,
    level,
    recentHistory: alex.recentHistory,
    onUserWords: alex.recordVoiceUser,
    onMouthReply: alex.recordVoiceMouth,
    onBrainStarted: (jobId) => alex.startVoiceBrain(jobId),
    onBrainTool: alex.updateVoiceBrainTool,
    onBrainDelta: alex.appendVoiceBrainDelta,
    onBrainDone: alex.finishVoiceBrain,
    onSettleBrains: alex.settleVoiceBrains,
  });

  const [votes, setVotes] = useState<Record<string, Vote>>({});
  const onVote = (id: string, vote: Vote) => setVotes(prev => ({...prev, [id]:vote}));
  useEffect(() => { if (!alex.turns.length) setVotes({}); }, [alex.turns.length]);
  const openVoice = useCallback(() => {
    if (dictating || !inConversation) return;
    if (inlineVoice.open) {
      inlineVoice.end();
      return;
    }
    setMicCheck(false);
    setVoiceOpen(false);
    inlineVoice.start();
  }, [dictating, inConversation, inlineVoice]);
  const closeVoice = useCallback(() => setVoiceOpen(false), []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key === ',') {
        e.preventDefault();
        if (inConversation) alex.openSettingsOverview();
        return;
      }
      if (e.altKey && !e.metaKey && !e.ctrlKey && e.code === 'KeyV') { e.preventDefault(); openVoice(); return; }
      const el = e.target;
      const typing = el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || (el instanceof HTMLElement && el.isContentEditable);
      if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
      if (allowTechnicalChrome && inConversation && (e.key === 'j' || e.key === 'J')) toggleStream();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [allowTechnicalChrome, inConversation, toggleStream, openVoice, alex]);

  const orbState: OrbState = inlineVoice.open ? VOICE_ORB[inlineVoice.phase]
    : voiceOpen ? VOICE_ORB[voicePhase]
    : dictating ? 'listening'
    : alex.presence.phase === 'thinking' ? 'thinking'
    : alex.presence.phase === 'streaming' ? 'speaking'
    : connect.activity ? 'thinking'
    : 'rest';
  const doing = dictating ? 'Ouvindo' : inlineVoice.open ? (inlineVoice.muted ? 'Voz pausada' : inlineVoice.spoken ? 'Falando' : 'Ouvindo') : alex.presence.label || connect.activity || '';

  return (
    <div className="stage" data-stream={allowTechnicalChrome && inConversation && streamOpen ? '' : undefined} data-room={effectiveRoom}>
      <div className="room" data-started={docked ? '' : undefined} inert={voiceOpen && micCheck}>
        <TopChrome
          runtime={runtime}
          started={docked}
          doing={doing}
          identityName={activeIdentityName}
          room={effectiveRoom}
          activeVersion={scoreVersion}
          menuOpen={menuOpen}
          onToggleMenu={toggleMenu}
          onSelectRoom={selectRoom}
          streamOpen={allowTechnicalChrome && streamOpen}
          onToggleStream={toggleStream}
          theme={theme}
          onToggleTheme={toggleTheme}
          activeJobsCount={activeJobsCount}
          jobsOpen={allowTechnicalChrome && jobsOpen}
          onToggleJobs={allowTechnicalChrome ? () => setJobsOpen((v) => !v) : undefined}
          onOpenIdentity={allowOwnerIdentity && identitySnap ? () => openAdvancedIdentityModal(1) : undefined}
          allowTechnicalChrome={allowTechnicalChrome}
        />

        {inConversation ? (
          <div className={allowSupervise ? 'sup-shell' : undefined}>
            {allowSupervise && (
              <ConversationRail
                open={railOpen}
                me={authMe}
                channels={supChannels}
                mother={supState.mother}
                needsHelp={supState.needsHelp}
                active={supState.active}
                practice={supState.practice}
                selectedId={selectedConvId}
                trainingXrayOn={allowTrainingXray && trainingXrayOn}
                nextCursor={supState.nextCursor}
                loadingMore={loadingMoreConvs}
                onLoadMore={() => void handleLoadMoreConversations()}
                onSelectConversation={setSelectedConvId}
                onStartPractice={(ch, sc) => void handleStartPractice(ch, sc)}
                onToggleTrainingXray={allowTrainingXray ? setTrainingXrayOn : undefined}
                onToggleOpen={() => setRailOpen((v) => !v)}
              />
            )}
            {selectedSupervisionConv ? (
              <SupervisionThreadView
                key={selectedSupervisionConv.id}
                me={authMe}
                conversation={selectedSupervisionConv}
                messages={supState.messagesByConv[selectedSupervisionConv.id] ?? []}
                channels={supChannels}
                workflows={supWorkflows}
                trainingXrayOn={allowTrainingXray && trainingXrayOn}
                busy={supBusy}
                actionError={supError}
                onTakeover={(id) => void handleTakeover(id)}
                onHandback={(id) => void handleHandback(id)}
                onSendMessage={handleSendSupervisionMsg}
                onSubmitFeedback={handleSubmitCuration}
                onAskAlexAbout={(conv) => {
                  setSelectedConvId('mother');
                  alex.send(`Help me review conversation "${conv.customer_label}" (${conv.id}).`);
                }}
                onInspectPill={allowTrainingXray && trainingXrayOn ? handleInspectPill : undefined}
              />
            ) : (
          <main className="alex" data-phase={alex.presence.phase} data-started={started ? '' : undefined}>
            <section className="arrival" inert={started} aria-label="Conhecer o Alex">
              <div className="arrival-in">
                <div className="arrival-pad">
                  <div className="hero-orb" data-orb-anchor="hero" aria-hidden="true" />
                  <p className="eyebrow wake" style={wake(500)}>Uma presença<i aria-hidden="true">·</i>Um começo</p>
                  <p className="model wake" style={wake(640)}>{alex.model}</p>
                  <h1 className="wake" style={wake(780)}>
                    {activeIdentityName === 'Alex' ? 'Oi, eu sou o Alex.' : `Oi, eu sou ${activeIdentityName}.`}
                  </h1>
                  <p className="intro wake" style={wake(1020)}>
                    <span>
                      {activeIdentity?.tagline?.trim() || 'Acabei de despertar no meu próprio motor.'}
                    </span>{' '}
                    <em>Qual é o meu propósito?</em>
                  </p>
                  {allowOwnerIdentity && identitySnap && (
                    <button
                      type="button"
                      className="rfc-arrival-shape wake"
                      style={wake(1140)}
                      onClick={() => alex.startIdentityOnboarding()}
                    >
                      <span className="rfc-identity-dot" aria-hidden="true" />
                      <span>Moldar minha identidade</span>
                    </button>
                  )}
                  <div className="purposes" role="group" aria-label="Escolha o propósito do Alex">
                    {PURPOSES.map((p, i) => (
                      <button
                        key={p.id}
                        type="button"
                        className="purpose wake"
                        style={wake(1260 + i * 70)}
                        data-purpose={p.id}
                        data-chosen={alex.purpose === p.id ? '' : undefined}
                        onPointerEnter={() => setConsidering(p.id)}
                        onPointerLeave={() => setConsidering((now) => (now === p.id ? null : now))}
                        onFocus={() => setConsidering(p.id)}
                        onBlur={() => setConsidering((now) => (now === p.id ? null : now))}
                        onClick={() => alex.choosePurpose(p.id)}
                      >
                        {p.id === 'cx' ? <Mark id="khal" /> : <i aria-hidden="true" />}
                        <span>{p.label}</span>
                        <ArrowIcon />
                      </button>
                    ))}
                  </div>
                  <p className="whisper" aria-live="polite">
                    {whisper && <span key={whisper.id}>{whisper.whisper}</span>}
                  </p>
                </div>
              </div>
            </section>

            <JSONUIProvider registry={registry} handlers={handlers}>
              <ConnectContext.Provider value={connect}>
                <Conversation
                  turns={alex.turns}
                  registry={registry}
                  identityName={activeIdentityName}
                  onCardAction={alex.actions.triggerCardAction}
                />
              </ConnectContext.Provider>
            </JSONUIProvider>

            <InlineOwlBar voice={inlineVoice} identityName={activeIdentityName} />

            <Composer
              started={started}
              streaming={busy}
              usage={measuredUsage(alex.turns)}
              generation={up ? runtime.health.gen_id : null}
              model={alex.model}
              onModel={alex.setModel}
              onSend={alex.send}
              onStop={alex.stop}
              onVoice={openVoice}
              onDictating={setDictating}
              onStartCx={() => alex.choosePurpose('cx')}
              onOpenConnect={alex.openConnect}
              onToggleStream={allowTechnicalChrome ? toggleStream : undefined}
              onReset={alex.startOver}
            />
          </main>
            )}
          </div>
        ) : (
          <main className="studio-main">
            {effectiveRoom === 'guardiao' && <GuardiaoView />}
            {effectiveRoom === 'datasets' && (
              <DatasetsView
                onCountChange={setDatasetCount}
                onPracticeRun={(runId, epId) => navigateSimRun(runId, { focus: null, ep: epId ?? null, turn: null })}
              />
            )}
            {effectiveRoom === 'simworld' && (
              <SimWorldView
                runId={route.runId}
                focusMetricId={route.focus}
                selectedEpisodeId={route.ep}
                selectedTurnIndex={route.turn}
                initialTimeMs={route.timeMs}
                frozen={route.frozen}
                devMode={route.devMode}
                onNavigateRun={navigateSimRun}
              />
            )}
            {effectiveRoom === 'scorecard' && (
              <ScorecardView
                selectedVersionParam={route.version}
                highlightedMetricId={route.metric}
                devMode={route.devMode}
                onVersionLoaded={setScoreVersion}
                onSelectVersionUrl={navigateScorecardVersion}
                onDrillDown={(runId, metricId) =>
                  navigateSimRun(runId, { focus: metricId, ep: null, turn: null })
                }
              />
            )}
          </main>
        )}
      </div>

      {allowTechnicalChrome && (
        <AlexandriaDrawer
          open={menuOpen}
          room={effectiveRoom}
          datasetCount={datasetCount}
          guardPendingCount={guardPendingCount}
          activeVersion={scoreVersion}
          vaultReady={Boolean(connect.state?.vault.initialized)}
          onSelect={selectRoom}
          onClose={closeMenu}
        />
      )}

      {allowTechnicalChrome && <PatchStream open={inConversation && streamOpen} wire={alex.wire} />}
      {voiceOpen && micCheck && (
        <VoiceStage
          initialCheck={micCheck}
          turns={alex.turns}
          busy={busy}
          level={level}
          onPhase={setVoicePhase}
          onSay={alex.send}
          onStop={alex.stopVoice}
          onClose={closeVoice}
          votes={votes}
          onVote={onVote}
        />
      )}
      {inConversation && !(voiceOpen && micCheck) && (
        <AlexOrb
          state={orbState}
          anchor={voiceOpen ? 'voice' : docked ? 'dock' : 'hero'}
          level={level}
          pulse={alex.shimmer}
          customOrb={activeIdentity?.orb}
        />
      )}
      {allowOwnerIdentity && identitySnap && (
        <MetamorphosisModal
          open={identityOpen}
          initialBeat={identityModalBeat}
          snapshot={identitySnap}
          csrfToken={csrfToken}
          onPreviewIdentity={setPreviewIdentity}
          onCommitted={(snap) => {
            setIdentitySnap(snap);
            setPreviewIdentity(null);
          }}
          onJobQueued={() => {
            setIdentityOpen(false);
            if (allowTechnicalChrome) {
              setJobsOpen(true);
              void personalCoord.refreshJobs();
            }
          }}
          onClose={() => {
            setPreviewIdentity(null);
            setIdentityOpen(false);
          }}
        />
      )}
      {allowTechnicalChrome && (
        <JobsDrawer
          open={jobsOpen}
          jobs={jobs}
          sseConnected={sseConnected}
          reconciledOnBoot={reconciledOnBoot}
          csrfToken={csrfToken}
          focusedJobId={focusedJobId}
          onClose={() => {
            setJobsOpen(false);
            setFocusedJobId(null);
          }}
          onRefreshJobs={() => {
            void personalCoord.refreshJobs();
          }}
        />
      )}
      {authState === 'required' && (
        <OwnerAuthGate
          onAuthenticated={(nextCsrf) => {
            personalCoord.onAuthenticated(nextCsrf);
          }}
        />
      )}
    </div>
  );
}
