import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { validateOntologyGraph, type BenchSuiteSummary, type OntologyGraph } from '../lib/job60Contract';
import {
  fetchBenchSuitesDoc,
  fetchOntologyGraph,
  fetchRunList,
  fetchScorecardsDoc,
  fetchSimRun,
  type RunListEntry,
} from '../lib/simworldApi';
import type { SimRun } from '../lib/simworldContract';
import { readUrlParam, replaceUrlParams } from '../lib/cityApi';
import { buildBoardModel, GaltonBoard, OutcomeJars, type BoardView } from './GaltonBoard';
import { ThesisArena } from './ThesisArena';
import { SimCityView } from './SimCityView';
import { XRayDrawer } from './XRayDrawer';

const SPEEDS = [1, 4, 16] as const;
const COMPACT_QUERY = '(max-width: 760px)';

/** As duas leituras da execução e a Cidade, que mostra a população em vez de uma execução. */
type RoomView = BoardView | 'city' | 'arena';

/** `?view=city` (ou um `?citizen=` direto) abre a Cidade; `?view=cascade` abre a Cascata. */
function initialView(): RoomView {
  const wanted = readUrlParam('view');
  if (wanted === 'arena') return 'arena';
  if (wanted === 'city' || readUrlParam('citizen')) return 'city';
  return wanted === 'cascade' ? 'cascade' : 'matrix';
}

function fmtClock(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, '0')}`;
}

function useCompact(): boolean {
  const [compact, setCompact] = useState(() => window.matchMedia(COMPACT_QUERY).matches);
  useEffect(() => {
    const mq = window.matchMedia(COMPACT_QUERY);
    const onChange = () => setCompact(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);
  return compact;
}

export interface SimWorldViewProps {
  runId: string | null;
  focusMetricId: string | null;
  selectedEpisodeId: string | null;
  selectedTurnIndex: number | null;
  initialTimeMs: number | null;
  frozen: boolean;
  devMode: boolean;
  onNavigateRun: (
    runId: string,
    opts?: { focus?: string | null; ep?: string | null; turn?: number | null },
  ) => void;
}

export function SimWorldView({
  runId,
  focusMetricId,
  selectedEpisodeId,
  selectedTurnIndex,
  initialTimeMs,
  frozen,
  devMode,
  onNavigateRun,
}: SimWorldViewProps) {
  const fixture = useMemo(() => new URLSearchParams(window.location.search).get('fixture') || undefined, []);
  const compact = useCompact();

  const [runs, setRuns] = useState<RunListEntry[]>([]);
  const [defaultRunId, setDefaultRunId] = useState<string | null>(null);
  const [suites, setSuites] = useState<BenchSuiteSummary[]>([]);
  const [suiteId, setSuiteId] = useState<string | null>(null);
  const [drill, setDrill] = useState<{ graphId: string; label: string } | null>(null);
  const [graph, setGraph] = useState<OntologyGraph | null>(null);
  const [run, setRun] = useState<SimRun | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [graphErrors, setGraphErrors] = useState<string[]>([]);

  const [view, setView] = useState<RoomView>(initialView);
  const [t, setT] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<(typeof SPEEDS)[number]>(4);
  const [activeBinId, setActiveBinId] = useState<string | null>(null);
  const [focus, setFocus] = useState<{ label: string; ids: string[] } | null>(null);

  const resolvedRunId = runId ?? defaultRunId;
  const graphId = drill?.graphId;

  // Sincroniza a visualização ao voltar/avançar no histórico do navegador sem sobrescrever a URL restaurada.
  useEffect(() => {
    const onPop = () => {
      const next = initialView();
      if (next === 'city' || next === 'arena') setPlaying(false);
      setView(next);
    };
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const selectView = (next: RoomView) => {
    if (next === 'city' || next === 'arena') setPlaying(false);
    setView(next);
    replaceUrlParams(next === 'city' ? { view: 'city' } : { view: next === 'matrix' ? null : next, citizen: null });
  };

  useEffect(() => {
    let alive = true;
    void fetchRunList()
      .then((doc) => {
        if (!alive) return;
        setRuns(doc.runs);
        setDefaultRunId(doc.default_run_id);
      })
      .catch((err) => alive && setError(err instanceof Error ? err.message : 'Não foi possível carregar as execuções.'));
    void fetchBenchSuitesDoc()
      .then((doc) => {
        if (!alive) return;
        setSuites(doc.suites);
        setSuiteId((cur) => cur ?? doc.suites[0]?.suite_id ?? null);
      })
      .catch(() => alive && setSuites([]));
    return () => {
      alive = false;
    };
  }, []);

  // O grafo e a execução andam juntos: mudar de execução, conjunto ou subgrafo recarrega os dois.
  useEffect(() => {
    if (!resolvedRunId) return;
    let alive = true;
    setLoading(true);
    void Promise.all([
      fetchOntologyGraph(undefined, fixture, graphId),
      fetchSimRun(resolvedRunId, { fixture, graphId, suite: suiteId ?? undefined }),
    ])
      .then(([nextGraph, nextRun]) => {
        if (!alive) return;
        const errs = validateOntologyGraph(nextGraph);
        setGraphErrors(errs);
        setGraph(nextGraph);
        setRun(nextRun);
        setError(null);
        setPlaying(false);
        setActiveBinId(null);
        setT(frozen && initialTimeMs !== null ? Math.min(initialTimeMs, nextRun.duration_ms) : nextRun.duration_ms);
      })
      .catch((err) => {
        if (!alive) return;
        setError(err instanceof Error ? err.message : 'Não foi possível carregar a simulação.');
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [resolvedRunId, suiteId, graphId, fixture, frozen, initialTimeMs]);

  // Conversas que derrubaram um indicador do Boletim (chegada por "Inspecionar no SimWorld").
  useEffect(() => {
    if (!focusMetricId || !resolvedRunId) {
      setFocus(null);
      return;
    }
    let alive = true;
    void fetchScorecardsDoc()
      .then((doc) => {
        if (!alive) return;
        const version = doc.versions.find((v) => v.run_id === resolvedRunId);
        const metric = version?.metrics.find((m) => m.metric_id === focusMetricId);
        setFocus(metric ? { label: metric.label, ids: metric.culprit_episode_ids } : null);
      })
      .catch(() => alive && setFocus(null));
    return () => {
      alive = false;
    };
  }, [focusMetricId, resolvedRunId]);

  // Reprodução: o relógio da execução avança `speed` vezes o tempo real.
  const lastTick = useRef<number | null>(null);
  useEffect(() => {
    if (!playing || !run) return;
    let raf = 0;
    lastTick.current = null;
    const step = (now: number) => {
      const prev = lastTick.current;
      if (prev === null || now - prev >= 90) {
        const dt = prev === null ? 0 : now - prev;
        lastTick.current = now;
        if (dt > 0) {
          setT((cur) => {
            const next = Math.min(run.duration_ms, cur + dt * speed);
            if (next >= run.duration_ms) setPlaying(false);
            return next;
          });
        }
      }
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [playing, run, speed]);

  const ready = Boolean(run && graph && run.graph_id === graph.graph_id && graphErrors.length === 0);
  const model = useMemo(() => (ready ? buildBoardModel(run!, graph!, t) : null), [ready, run, graph, t]);

  const highlight = useMemo(() => {
    if (!model) return null;
    if (activeBinId) {
      const jar = model.jars.find((j) => j.bin.id === activeBinId);
      return jar ? new Set(jar.episodeIds) : null;
    }
    return focus ? new Set(focus.ids) : null;
  }, [model, activeBinId, focus]);

  const openEpisode = useCallback(
    (epId: string | null, turn: number | null = null) => {
      if (!resolvedRunId) return;
      onNavigateRun(resolvedRunId, { focus: focusMetricId, ep: epId, turn });
    },
    [onNavigateRun, resolvedRunId, focusMetricId],
  );

  const siblings = useMemo(() => {
    if (!run) return [] as string[];
    const all = run.episodes.map((e) => e.episode_id);
    if (highlight && selectedEpisodeId && highlight.has(selectedEpisodeId)) return all.filter((id) => highlight.has(id));
    return all;
  }, [run, highlight, selectedEpisodeId]);
  const siblingIdx = selectedEpisodeId ? siblings.indexOf(selectedEpisodeId) : -1;

  const togglePlay = () => {
    if (!run) return;
    if (!playing && t >= run.duration_ms) setT(0);
    setPlaying((v) => !v);
  };

  const viewSwitch = (
    <div className="st-seg sw-views" role="group" aria-label="Visualização">
      <button type="button" className="st-seg-btn" aria-pressed={view === 'matrix'} onClick={() => selectView('matrix')}>
        Matriz 2D
      </button>
      <button type="button" className="st-seg-btn" aria-pressed={view === 'cascade'} onClick={() => selectView('cascade')}>
        Cascata
      </button>
      <button type="button" className="st-seg-btn" aria-pressed={view === 'city'} onClick={() => selectView('city')}>
        Cidade
      </button>
      <button type="button" className="st-seg-btn" aria-pressed={view === 'arena'} onClick={() => selectView('arena')}>
        Arena
      </button>
    </div>
  );

  if (view === 'arena') {
    return (
      <section className="sw-page" aria-label="SimWorld" data-view="arena">
        <div className="sw-bar">{viewSwitch}</div>
        <ThesisArena />
      </section>
    );
  }

  // A Cidade não depende da execução: abre mesmo sem simulação carregada e dispensa a reprodução.
  if (view === 'city') {
    return (
      <section className="sw-page" aria-label="SimWorld" data-view="city">
        <h1 className="sr-only">SimWorld · Cidade</h1>
        <div className="sw-bar">{viewSwitch}</div>
        <SimCityView />
      </section>
    );
  }

  if (error && !run) {
    return (
      <section className="st-page sw-page" aria-label="SimWorld">
        <div className="sw-bar">{viewSwitch}</div>
        <div className="st-state">
          <b>Não foi possível abrir a simulação</b>
          <span>{error}</span>
        </div>
      </section>
    );
  }

  if (graphErrors.length > 0) {
    return (
      <section className="st-page sw-page" aria-label="SimWorld">
        <div className="sw-bar">{viewSwitch}</div>
        <div className="st-state">
          <b>O mapa de etapas deste especialista está inconsistente</b>
          <span>A simulação fica fechada até o mapa ser corrigido.</span>
          {devMode && (
            <ul className="sw-dev-list">
              {graphErrors.map((e, i) => (
                <li key={i}>{e}</li>
              ))}
            </ul>
          )}
        </div>
      </section>
    );
  }

  const selectedEpisode = run && selectedEpisodeId ? run.episodes.find((e) => e.episode_id === selectedEpisodeId) : null;

  return (
    <section className="sw-page" aria-label="SimWorld" data-loading={loading ? '' : undefined}>
      <h1 className="sr-only">SimWorld</h1>

      <div className="sw-bar">
        {graph?.parent && (
          <button type="button" className="st-btn sw-back" onClick={() => setDrill(null)}>
            <span aria-hidden="true">‹</span> Voltar
          </button>
        )}
        {drill && (
          <span className="sw-crumb" data-content="">
            {drill.label}
          </span>
        )}

        <label className="sw-run">
          <span className="sr-only">Execução</span>
          <select
            data-content=""
            value={resolvedRunId ?? ''}
            onChange={(e) => onNavigateRun(e.target.value, { focus: null, ep: null, turn: null })}
          >
            {runs.map((r) => (
              <option key={r.run_id} value={r.run_id}>
                {r.label}
              </option>
            ))}
          </select>
        </label>

        {suites.length > 0 && (
          <div className="st-seg sw-suites" role="group" aria-label="Conjunto do Alex Bench">
            {suites.map((s) => (
              <button
                key={s.suite_id}
                type="button"
                className="st-seg-btn"
                data-suite={s.suite_id}
                aria-pressed={suiteId === s.suite_id}
                onClick={() => setSuiteId(s.suite_id)}
              >
                <span data-content="">{s.label}</span>
              </button>
            ))}
          </div>
        )}

        <div className="sw-play" role="group" aria-label="Reprodução">
          <button
            type="button"
            className="sw-play-btn"
            aria-label={playing ? 'Pausar' : 'Reproduzir'}
            disabled={!run || frozen}
            onClick={togglePlay}
          >
            <svg viewBox="0 0 16 16" aria-hidden="true">
              {playing ? <path d="M4.5 3h2.4v10H4.5zM9.1 3h2.4v10H9.1z" /> : <path d="M5 2.8v10.4L13 8z" />}
            </svg>
          </button>
          <div className="st-seg" role="group" aria-label="Velocidade">
            {SPEEDS.map((s) => (
              <button key={s} type="button" className="st-seg-btn st-num" aria-pressed={speed === s} onClick={() => setSpeed(s)}>
                {s}×
              </button>
            ))}
          </div>
          <button
            type="button"
            className="sw-reset"
            aria-label="Voltar ao início"
            disabled={!run}
            onClick={() => {
              setPlaying(false);
              setT(0);
            }}
          >
            <svg viewBox="0 0 16 16" aria-hidden="true">
              <path d="M3 8a5 5 0 1 0 1.6-3.7M3 2.5v2.4h2.4" />
            </svg>
          </button>
          <input
            className="sw-scrub"
            type="range"
            aria-label="Momento da execução"
            min={0}
            max={run?.duration_ms ?? 0}
            step={100}
            value={Math.round(t)}
            disabled={!run}
            onChange={(e) => {
              setPlaying(false);
              setT(Number(e.target.value));
            }}
          />
          <span className="sw-time st-num">
            {fmtClock(t)} / {fmtClock(run?.duration_ms ?? 0)}
          </span>
        </div>

        {viewSwitch}
      </div>

      {focus && resolvedRunId && (
        <p className="sw-focus">
          <span data-content="">{focus.label}</span>
          <span className="st-num">
            {focus.ids.length} {focus.ids.length === 1 ? 'conversa' : 'conversas'}
          </span>
          <button
            type="button"
            aria-label="Limpar destaque"
            onClick={() => onNavigateRun(resolvedRunId, { focus: null, ep: null, turn: null })}
          >
            ✕
          </button>
        </p>
      )}

      <div className="sw-board">
        {model && graph ? (
          <GaltonBoard
            graph={graph}
            model={model}
            view={view}
            compact={compact}
            highlight={highlight}
            selectedEpisodeId={selectedEpisodeId}
            onOpenEpisode={(epId) => openEpisode(epId)}
            onDrill={(subgraphId) => {
              const node = graph.nodes.find((n) => n.subgraph_id === subgraphId);
              setDrill({ graphId: subgraphId, label: node?.label ?? '' });
            }}
          />
        ) : (
          <div className="st-state">
            <span>Montando as conversas…</span>
          </div>
        )}
      </div>

      {model && (
        <OutcomeJars
          model={model}
          activeBinId={activeBinId}
          onToggleBin={(binId) => setActiveBinId((cur) => (cur === binId ? null : binId))}
        />
      )}

      {run && selectedEpisode && (
        <XRayDrawer
          mode="trace"
          run={run}
          episodeId={selectedEpisode.episode_id}
          turnIndex={selectedTurnIndex}
          contextLabel={focus && focus.ids.includes(selectedEpisode.episode_id) ? focus.label : null}
          position={siblingIdx >= 0 ? { index: siblingIdx, total: siblings.length } : null}
          onPrev={siblingIdx > 0 ? () => openEpisode(siblings[siblingIdx - 1]) : undefined}
          onNext={siblingIdx >= 0 && siblingIdx < siblings.length - 1 ? () => openEpisode(siblings[siblingIdx + 1]) : undefined}
          onClose={() => openEpisode(null)}
        />
      )}
    </section>
  );
}
