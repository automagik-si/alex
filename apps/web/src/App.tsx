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
import { VoiceStage, type VoicePhase } from './components/VoiceStage';
import { PURPOSES, type PurposeId } from './data/purposes';
import { useAlex } from './flow/useAlex';
import { ConnectContext, useConnect } from './flow/useConnect';
import { createAlexRegistry } from './jsonRender/registry';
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
import { useRuntime } from './lib/runtime';
import { fetchScorecardsDoc } from './lib/simworldApi';
import { VoiceFeedback, type Vote } from './components/VoiceFeedback';
import { fetchDatasets, type RoomId } from './lib/studio';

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
  const alex = useAlex(runtime, connect);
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
  const [authState, setAuthState] = useState<'checking' | 'required' | 'ready'>('checking');
  const [csrfToken, setCsrfToken] = useState<string | undefined>(undefined);
  const [identitySnap, setIdentitySnap] = useState<IdentitySnapshot | null>(null);
  const [previewIdentity, setPreviewIdentity] = useState<IdentityManifest | null>(null);
  const [identityOpen, setIdentityOpen] = useState(false);
  const [jobsOpen, setJobsOpen] = useState(false);
  const [jobs, setJobs] = useState<AlexJob[]>([]);
  const [sseConnected, setSseConnected] = useState(false);
  const [reconciledOnBoot, setReconciledOnBoot] = useState(0);
  const level = useRef(0);
  const loadGenRef = useRef<number>(0);
  const jobsWriteGenRef = useRef<number>(0);
  const retryTimerRef = useRef<number | null>(null);

  const loadPersonalState = useCallback(async () => {
    const myGen = ++loadGenRef.current;
    if (retryTimerRef.current !== null) {
      window.clearTimeout(retryTimerRef.current);
      retryTimerRef.current = null;
    }
    const sess = await fetchAuthSession();
    if (myGen !== loadGenRef.current) return;
    if (sess.ok && sess.data?.authenticated) {
      setCsrfToken(sess.data.csrf_token);
    }
    const idRes = await fetchIdentitySnapshot();
    if (myGen !== loadGenRef.current) return;
    if (idRes.status === 401) {
      setAuthState('required');
      return;
    }
    if (!idRes.ok || !idRes.data) {
      // Transient 5xx/network failure: retry automatically instead of stranding in 'checking'.
      if (idRes.status === 0 || idRes.status >= 500) {
        retryTimerRef.current = window.setTimeout(() => {
          retryTimerRef.current = null;
          if (myGen === loadGenRef.current) void loadPersonalState();
        }, 4000);
      }
      return;
    }
    setIdentitySnap(idRes.data);

    const myJobsGen = ++jobsWriteGenRef.current;
    const jRes = await fetchJobsList();
    if (myGen !== loadGenRef.current) return;
    if (jRes.status === 401) {
      setAuthState('required');
      return;
    }
    if (jRes.ok && jRes.data && myJobsGen === jobsWriteGenRef.current) {
      setJobs(jRes.data.jobs);
      setReconciledOnBoot(jRes.data.reconciled_on_boot);
    }
    // Transition to 'ready' ONLY after initial snapshot + jobs fetch settle so a late HTTP jobs
    // response (including under React Strict Mode) can never overwrite a newer SSE snapshot/event.
    setAuthState('ready');
  }, []);

  useEffect(() => {
    void loadPersonalState();
    return () => {
      loadGenRef.current += 1;
      if (retryTimerRef.current !== null) {
        window.clearTimeout(retryTimerRef.current);
        retryTimerRef.current = null;
      }
    };
  }, [loadPersonalState]);

  useEffect(() => {
    if (authState !== 'ready') return;
    return subscribeJobEvents({
      onSnapshot: (snap) => {
        jobsWriteGenRef.current += 1;
        setJobs(snap.jobs);
        setReconciledOnBoot(snap.reconciled_on_boot);
      },
      onEvent: (ev) => {
        jobsWriteGenRef.current += 1;
        setJobs((prev) => {
          const idx = prev.findIndex((j) => j.id === ev.job.id);
          if (idx === -1) return [ev.job, ...prev];
          const next = prev.slice();
          next[idx] = ev.job;
          return next;
        });
      },
      onStatus: setSseConnected,
    });
  }, [authState]);

  const activeIdentity = previewIdentity ?? identitySnap?.identity ?? null;
  const activeIdentityName = activeIdentity?.name?.trim() || 'Alex';
  const activeJobsCount = useMemo(
    () => jobs.filter((j) => j.status === 'queued' || j.status === 'running').length,
    [jobs],
  );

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
  const started = alex.turns.length > 0;
  const inConversation = activeRoom === 'conversation';
  const docked = started || !inConversation;
  const busy = alex.presence.phase !== 'ready';
  const up = runtime.state === 'live' || runtime.state === 'degraded';
  const whisper = started || !inConversation ? null : PURPOSES.find((p) => p.id === considering) ?? null;

  useEffect(() => {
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
  }, []);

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
    [pushUrl, route.runId, route.version],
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
    setStreamOpen((v) => {
      const next = !v;
      try { localStorage.setItem(STREAM_KEY, next ? '1' : '0'); } catch { /* ignore */ }
      return next;
    });
  }, []);
  const toggleMenu = useCallback(() => setMenuOpen((v) => !v), []);
  const closeMenu = useCallback(() => setMenuOpen(false), []);
  const toggleTheme = useCallback(() => setTheme((t) => (t === 'day' ? 'night' : 'day')), []);
  const [votes, setVotes] = useState<Record<string, Vote>>({});
  const onVote = (id: string, vote: Vote) => setVotes(prev => ({...prev, [id]:vote}));
  useEffect(() => { if (!alex.turns.length) setVotes({}); }, [alex.turns.length]);
  const openVoice = useCallback(() => {
    if (dictating || !inConversation) return;
    setMicCheck(false);
    setVoicePhase('ready');
    setVoiceOpen(true);
  }, [dictating, inConversation]);
  const closeVoice = useCallback(() => setVoiceOpen(false), []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.altKey && !e.metaKey && !e.ctrlKey && e.code === 'KeyV') { e.preventDefault(); openVoice(); return; }
      const el = e.target;
      const typing = el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || (el instanceof HTMLElement && el.isContentEditable);
      if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
      if (inConversation && (e.key === 'j' || e.key === 'J')) toggleStream();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [inConversation, toggleStream, openVoice]);

  const orbState: OrbState = voiceOpen ? VOICE_ORB[voicePhase]
    : dictating ? 'listening'
    : alex.presence.phase === 'thinking' ? 'thinking'
    : alex.presence.phase === 'streaming' ? 'speaking'
    : connect.activity ? 'thinking'
    : 'rest';
  const doing = dictating ? 'Ouvindo' : alex.presence.label || connect.activity || '';

  return (
    <div className="stage" data-stream={inConversation && streamOpen ? '' : undefined} data-room={activeRoom}>
      <div className="room" data-started={docked ? '' : undefined} inert={voiceOpen}>
        <TopChrome
          runtime={runtime}
          started={docked}
          doing={doing}
          identityName={activeIdentityName}
          room={activeRoom}
          activeVersion={scoreVersion}
          menuOpen={menuOpen}
          onToggleMenu={toggleMenu}
          onSelectRoom={selectRoom}
          streamOpen={streamOpen}
          onToggleStream={toggleStream}
          theme={theme}
          onToggleTheme={toggleTheme}
          activeJobsCount={activeJobsCount}
          jobsOpen={jobsOpen}
          onToggleJobs={() => setJobsOpen((v) => !v)}
          onOpenIdentity={identitySnap ? () => setIdentityOpen(true) : undefined}
        />

        {inConversation ? (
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
                  {identitySnap && (
                    <button
                      type="button"
                      className="rfc-arrival-shape wake"
                      style={wake(1140)}
                      onClick={() => setIdentityOpen(true)}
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
                <Conversation turns={alex.turns} registry={registry}
                  feedback={id => votes[id] && <VoiceFeedback vote={votes[id]} change={v=>onVote(id,v)} />} />
              </ConnectContext.Provider>
            </JSONUIProvider>

            <Composer
              started={started}
              streaming={busy}
              generation={up ? runtime.health.gen_id : null}
              model={alex.model}
              onModel={alex.setModel}
              onSend={alex.send}
              onStop={alex.stop}
              onVoice={openVoice}
              onDictating={setDictating}
              onStartCx={() => alex.choosePurpose('cx')}
              onOpenConnect={alex.openConnect}
              onToggleStream={toggleStream}
              onReset={alex.startOver}
            />
          </main>
        ) : (
          <main className="studio-main">
            {activeRoom === 'guardiao' && <GuardiaoView />}
            {activeRoom === 'datasets' && (
              <DatasetsView
                onCountChange={setDatasetCount}
                onPracticeRun={(runId, epId) => navigateSimRun(runId, { focus: null, ep: epId ?? null, turn: null })}
              />
            )}
            {activeRoom === 'simworld' && (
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
            {activeRoom === 'scorecard' && (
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

      <AlexandriaDrawer
        open={menuOpen}
        room={activeRoom}
        datasetCount={datasetCount}
        guardPendingCount={guardPendingCount}
        activeVersion={scoreVersion}
        vaultReady={Boolean(connect.state?.vault.initialized)}
        onSelect={selectRoom}
        onClose={closeMenu}
      />

      <PatchStream open={inConversation && streamOpen} wire={alex.wire} />
      {voiceOpen && (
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
      {inConversation && !voiceOpen && (
        <AlexOrb
          state={orbState}
          anchor={voiceOpen ? 'voice' : docked ? 'dock' : 'hero'}
          level={level}
          pulse={alex.shimmer}
          customOrb={activeIdentity?.orb}
        />
      )}
      {identitySnap && (
        <MetamorphosisModal
          open={identityOpen}
          snapshot={identitySnap}
          csrfToken={csrfToken}
          onPreviewIdentity={setPreviewIdentity}
          onCommitted={(snap) => {
            setIdentitySnap(snap);
            setPreviewIdentity(null);
          }}
          onJobQueued={() => {
            setIdentityOpen(false);
            setJobsOpen(true);
            void fetchJobsList().then((r) => {
              if (r.ok && r.data) setJobs(r.data.jobs);
            });
          }}
          onClose={() => {
            setPreviewIdentity(null);
            setIdentityOpen(false);
          }}
        />
      )}
      <JobsDrawer
        open={jobsOpen}
        jobs={jobs}
        sseConnected={sseConnected}
        reconciledOnBoot={reconciledOnBoot}
        csrfToken={csrfToken}
        onClose={() => setJobsOpen(false)}
        onRefreshJobs={() => {
          void fetchJobsList().then((r) => {
            if (r.ok && r.data) {
              setJobs(r.data.jobs);
              setReconciledOnBoot(r.data.reconciled_on_boot);
            }
          });
        }}
      />
      {authState === 'required' && (
        <OwnerAuthGate
          onAuthenticated={(nextCsrf) => {
            setCsrfToken(nextCsrf);
            setAuthState('checking');
            void loadPersonalState();
          }}
        />
      )}
    </div>
  );
}
