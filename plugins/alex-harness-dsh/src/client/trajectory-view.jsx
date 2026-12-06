// Real-time 5-lane Alex Trajectory view (Hear / Think / Speak / Act / Life).
// Reads `/api/alex-mind/stream` (read-only), renders the 5-lane timing overview,
// kind filter chips, turn header cards, step-by-step ledger, and timing + evidence inspector.
import { useEffect, useMemo, useReducer, useState } from 'react'
import { Dot, clockS } from './ui.jsx'
import { redactText } from '../redact.js'
import { DEFAULT_GROUPS, buildUnfoldTrajectory, filterTurns } from '../trajectory/adapter.mjs'
import { GROUPS, KINDS, LANES } from '../trajectory/taxonomy.mjs'
import { STATUS_EN, stateOf, timelineDetail } from '../trajectory/status.mjs'
import { ICONS } from '../trajectory/icons.generated.mjs'

const STATUS_LABELS = {
  complete: 'Completed',
  error: 'Failed',
  'unfold-pending': STATUS_EN['unfold.status.pending'],
  'unfold-cancelled': STATUS_EN['unfold.status.cancelled'],
  'unfold-unavailable': STATUS_EN['unfold.status.unavailable'],
  'unfold-other': STATUS_EN['unfold.status.other'],
  'unfold-observed': STATUS_EN['unfold.status.observed'],
}

function LucideIcon({ name, size = 12 }) {
  const nodes = ICONS[name]
  if (!nodes) return null
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {nodes.map(([tag, attrs], i) => {
        if (tag === 'path') return <path key={i} {...attrs} />
        if (tag === 'line') return <line key={i} {...attrs} />
        if (tag === 'circle') return <circle key={i} {...attrs} />
        if (tag === 'rect') return <rect key={i} {...attrs} />
        if (tag === 'polyline') return <polyline key={i} {...attrs} />
        return null
      })}
    </svg>
  )
}

const init = { rows: [], episodes: {}, link: null, stream: 'opening' }
function reduce(s, { event, data }) {
  switch (event) {
    case 'open': return { ...s, stream: 'open' }
    case 'error': return { ...s, stream: 'reconnecting' }
    case 'snapshot': return { ...s, rows: data.rows ?? [], episodes: Object.fromEntries((data.episodes ?? []).map((e) => [e.id, e])), link: data.link ?? null, stream: 'open' }
    case 'row': return { ...s, rows: [...s.rows, data].slice(-400) }
    case 'row-updated': return { ...s, rows: s.rows.map((r) => (r.id === data.id ? data : r)) }
    case 'evicted': return { ...s, rows: s.rows.filter((r) => r.id !== data.id) }
    case 'episode': return { ...s, episodes: { ...s.episodes, [data.id]: data } }
    case 'episode-removed': {
      const { [data.id]: _, ...rest } = s.episodes
      return { ...s, episodes: rest }
    }
    case 'merged': {
      const { [data.from]: _, ...rest } = s.episodes
      return { ...s, episodes: rest, rows: s.rows.map((r) => (r.episode === data.from ? { ...r, episode: data.into } : r)) }
    }
    case 'link': return { ...s, link: data }
    default: return s
  }
}

export function TrajectoryBody({ mindRoute = 'api/alex-mind', sessionId = null, rootSession = 'alex-root' } = {}) {
  const [s, dispatch] = useReducer(reduce, init)
  const [enabledGroups, setEnabledGroups] = useState(() => new Set(DEFAULT_GROUPS))
  const [selectedId, setSelectedId] = useState(null)

  const wrongSession = sessionId !== null && sessionId !== rootSession

  useEffect(() => {
    if (wrongSession) return undefined
    const es = new EventSource(new URL(`${mindRoute}/stream`, document.baseURI))
    for (const ev of ['snapshot', 'row', 'row-updated', 'evicted', 'episode', 'episode-removed', 'merged', 'link']) {
      es.addEventListener(ev, (e) => dispatch({ event: ev, data: JSON.parse(e.data) }))
    }
    es.onopen = () => dispatch({ event: 'open' })
    es.onerror = () => dispatch({ event: 'error' })
    return () => es.close()
  }, [mindRoute, wrongSession])

  const built = useMemo(() => buildUnfoldTrajectory({ rows: s.rows, episodes: s.episodes }), [s.rows, s.episodes])
  const visibleTurns = useMemo(() => filterTurns(built.turns, enabledGroups), [built.turns, enabledGroups])
  const allCells = useMemo(() => visibleTurns.flatMap((t) => t.groups.flatMap((g) => g.cells)), [visibleTurns])
  const selected = useMemo(() => allCells.find((c) => c.recordId === selectedId) ?? null, [allCells, selectedId])

  if (wrongSession) {
    return (
      <div data-alex="trajectory" className="alex-ui" style={{ padding: 16 }}>
        <div className="alex-card">
          <div className="alex-label">Alex Trajectory</div>
          <div style={{ opacity: 0.75 }}>This view shows the live 5-lane trajectory of the Alex session (<code>{rootSession}</code>). Upstream Trajectory remains available for other sessions.</div>
        </div>
      </div>
    )
  }

  const toggleGroup = (id) => {
    setEnabledGroups((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  return (
    <div data-alex="trajectory" className="alex-ui" style={{ padding: 10, fontSize: 12, overflow: 'auto', height: '100%' }}>
      {/* Live session strip */}
      <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6, marginBottom: 8, opacity: 0.85 }}>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <Dot tone={s.stream === 'open' ? 'ok' : 'warn'} pulse={s.stream === 'open'} />
          <strong>Alex Trajectory</strong> · {built.strip.turns} turns · {allCells.length} steps
        </span>
        <span className="alex-mono">
          {built.strip.avgFirstTextMs != null ? `avg first text ${Math.round(built.strip.avgFirstTextMs)} ms` : 'awaiting turns'}
          {built.strip.faults > 0 ? ` · ${built.strip.faults} faults` : ''}
        </span>
      </div>

      {/* Kind filter chips */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, marginBottom: 8 }}>
        {GROUPS.map((g) => {
          const on = enabledGroups.has(g.id)
          const count = built.counts[g.id] ?? 0
          return (
            <button
              key={g.id}
              type="button"
              onClick={() => toggleGroup(g.id)}
              style={{
                padding: '2px 7px',
                borderRadius: 999,
                fontSize: 11,
                cursor: 'pointer',
                border: '1px solid var(--alex-line)',
                background: on ? 'var(--alex-hover)' : 'transparent',
                opacity: on ? 1 : 0.45,
              }}
            >
              {g.label}{count > 0 ? ` (${count})` : ''}
            </button>
          )
        })}
      </div>

      {/* 5-lane sequence overview: Hear / Think / Speak / Act / Life */}
      <div className="alex-card" style={{ padding: '6px 8px' }}>
        <div className="alex-label" style={{ marginBottom: 4 }}>5-Lane Overview</div>
        {LANES.map((laneName, laneIdx) => {
          const dots = allCells.slice(-80).map((c, idx) => ({ c, idx })).filter(({ c }) => c.unfoldLane === laneIdx)
          return (
            <div key={laneName} style={{ display: 'grid', gridTemplateColumns: '44px 1fr', alignItems: 'center', gap: 6, height: 15 }}>
              <span style={{ fontSize: 10, opacity: 0.65 }}>{laneName}</span>
              <div style={{ position: 'relative', height: 10, background: 'var(--alex-soft)', borderRadius: 3 }}>
                {dots.map(({ c, idx }) => {
                  const total = Math.max(1, Math.min(80, allCells.length))
                  const leftPct = (idx / total) * 100
                  const k = KINDS[c.unfoldKind]
                  return (
                    <button
                      key={c.recordId}
                      type="button"
                      title={`${k?.label ?? c.unfoldKind}: ${redactText(String(c.text ?? '')).slice(0, 80)}`}
                      onClick={() => setSelectedId(c.recordId)}
                      style={{
                        position: 'absolute',
                        left: `${leftPct}%`,
                        top: 1,
                        width: c.unfoldSpan === 'measured' ? 8 : 5,
                        height: 8,
                        padding: 0,
                        border: selectedId === c.recordId ? '1px solid currentColor' : 'none',
                        borderRadius: 2,
                        cursor: 'pointer',
                        background: k?.color?.[1] ?? 'var(--alex-accent)',
                      }}
                    />
                  )
                })}
              </div>
            </div>
          )
        })}
      </div>

      {/* Turn-grouped step ledger */}
      {visibleTurns.length === 0 && (
        <div style={{ padding: 12, opacity: 0.65 }}>No trajectory steps observed yet. Send a prompt to Alex to watch all 5 lanes populate live.</div>
      )}
      {[...visibleTurns].reverse().map((sec, sIdx) => {
        const card = sec.turn != null ? built.cards.get(sec.turn) : null
        return (
          <div key={sec.unfoldEpisode ?? `sec-${sIdx}`} className="alex-card" style={{ padding: '6px 8px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4, fontSize: 11, opacity: 0.8 }}>
              <strong>{sec.turn != null ? `Turn ${sec.turn}${card?.label ? ` · ${card.label}` : ''}` : sec.groups[0]?.title ?? 'Between'}</strong>
              <span className="alex-mono">{sec.groups.reduce((n, g) => n + g.cells.length, 0)} steps</span>
            </div>
            {sec.groups.flatMap((g) => g.cells).map((cell) => {
              const k = KINDS[cell.unfoldKind]
              const st = stateOf(cell)
              const detail = timelineDetail(cell)
              const active = selectedId === cell.recordId
              return (
                <div
                  key={cell.recordId}
                  onClick={() => setSelectedId(cell.recordId)}
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'auto 1fr auto',
                    alignItems: 'center',
                    gap: 6,
                    padding: '4px 4px',
                    cursor: 'pointer',
                    borderTop: '1px solid var(--alex-line)',
                    background: active ? 'var(--alex-hover)' : 'transparent',
                  }}
                >
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 10, fontWeight: 600, color: k?.color?.[1] ?? 'inherit' }}>
                    <LucideIcon name={k?.icon} size={11} />
                    {k?.short ?? cell.unfoldKind}
                  </span>
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {redactText(String(cell.text ?? ''))}
                  </span>
                  <span className="alex-mono" style={{ opacity: 0.65, fontSize: 10 }}>
                    {detail.durationMs != null ? `${Math.round(detail.durationMs)} ms` : Number.isFinite(cell.startedAt) ? clockS(cell.startedAt) : STATUS_LABELS[st] ?? st}
                  </span>
                </div>
              )
            })}
          </div>
        )
      })}

      {/* Timing & Evidence Inspector */}
      {selected && (
        <div className="alex-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
            <div className="alex-label" style={{ marginBottom: 0 }}>Inspector · {KINDS[selected.unfoldKind]?.label ?? selected.unfoldKind}</div>
            <button type="button" onClick={() => setSelectedId(null)} style={{ fontSize: 11, cursor: 'pointer' }}>Close</button>
          </div>
          <div className="alex-row"><span>Status</span><span className="alex-mono">{STATUS_LABELS[stateOf(selected)] ?? stateOf(selected)}</span></div>
          <div className="alex-row"><span>Lane</span><span className="alex-mono">{LANES[selected.unfoldLane] ?? '—'}</span></div>
          {(selected.unfoldTiming ?? []).map((t, idx) => (
            <div className="alex-row" key={idx}>
              <span>{t.name}</span>
              <span className="alex-mono">{t.ms != null ? `${Math.round(t.ms)} ms (${t.clock ?? 'measured'})` : (t.why ?? 'not measured')}</span>
            </div>
          ))}
          <div style={{ marginTop: 6, fontSize: 11, opacity: 0.85, whiteSpace: 'pre-wrap' }}>{redactText(String(selected.text ?? ''))}</div>
        </div>
      )}
    </div>
  )
}
