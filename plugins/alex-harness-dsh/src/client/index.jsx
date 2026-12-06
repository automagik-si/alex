// @automagik/alex-harness-dsh, browser half.
//
// Unified DSH client bundle registering Alex Harness views without affecting other Bots:
// - Header tabs on the Alex Bot session (`alex-root`): Presence, Mind, Events, Setup, Status
// - Right-sidebar tabs:
//   * `alex.presence`  — Live Alex presence capsule (dust renderer + link/turn state)
//   * `alex.mind`      — Plain-sentence episode timeline + audit inspector + local suggestions
//   * `alex.events`    — Live protocol v2 event stream with client-side defense-in-depth redaction
//   * `alex.settings`  — Live Alex runtime config, TTFT / decode tok/s / KV-cache telemetry & model/thinking picker
//   * `alex.status`    — Adapter link, live model switcher, turn stats & latest capability candidate
// - Main sidebar panel:
//   * `alex.capabilities` — Benchmark-backed capability scorecard
import { Fragment, useCallback, useEffect, useId, useLayoutEffect, useMemo, useReducer, useRef, useState } from 'react'
import { BASE_CSS, Dot, Fold, ago, clock, clockS, guarded, useNow, useRemembered, useStyle } from './ui.jsx'
import { dustRenderer } from './dust-renderer.js'
import { TrajectoryBody } from './trajectory-view.jsx'
import { ANSWER_WITH_ZH } from './strings.js'
import { redactText } from '../redact.js'
import { grainBudget, presenceFacts, presenceWords, sceneFor } from '../avatar.js'
import { auditLoader, freshness } from '../mind-display.js'
import { captionOf, moments, nowLine } from '../moments.js'

export const PKG_ID = '@automagik/alex-harness-dsh'
export const TAB_IDS = {
  presence: `${PKG_ID}/presence`,
  mind: `${PKG_ID}/mind`,
  trajectory: `${PKG_ID}/trajectory`,
  events: `${PKG_ID}/events`,
  settings: `${PKG_ID}/settings`,
  status: `${PKG_ID}/status`,
}
export const TAB_KINDS = {
  presence: 'alex.presence',
  mind: 'alex.mind',
  trajectory: 'alex.trajectory',
  events: 'alex.events',
  settings: 'alex.settings',
  status: 'alex.status',
}
export const CAPABILITIES_PANEL_ID = 'alex.capabilities'

let ROOT_SESSION = 'alex-root'
let SESSION_ROUTE = 'api/alex-session'
let EVENTS_ROUTE = 'api/alex-events'
let PRESENCE_ROUTE = 'api/alex-presence'
let MIND_ROUTE = 'api/alex-mind'
let SETTINGS_ROUTE = 'api/alex-settings'
let CAPABILITIES_ROUTE = 'api/alex-capabilities'

export const inject = ['slots']

const ALEX_TABS = [
  { kind: TAB_KINDS.presence, label: 'Presence', title: 'Alex presence', icon: 'M12 4a8 8 0 1 0 0 16a8 8 0 1 0 0-16M9 11h.01M15 11h.01' },
  { kind: TAB_KINDS.mind, label: 'Mind', title: 'Alex Mind: episodes & audit', icon: 'M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01' },
  { kind: TAB_KINDS.trajectory, label: 'Trajectory', title: 'Alex 5-lane trajectory', icon: 'M3 6h6M3 12h12M3 18h18' },
  { kind: TAB_KINDS.events, label: 'Events', title: 'Alex protocol v2 events', icon: 'M3 12h4l3-7 4 14 3-7h4' },
  { kind: TAB_KINDS.settings, label: 'Setup', title: 'Alex setup & telemetry', icon: 'M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l-2-2' },
  { kind: TAB_KINDS.status, label: 'Status', title: 'Alex status & model picker', icon: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 11v5M12 8h.01' },
]

const TabIcon = ({ d }) => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={d} />
  </svg>
)

// Scoped strictly to Alex header controls & listening bubble — never touches other Bots' UI.
const ALEX_CSS = [
  '.bt-head .alex-tabs,.bt-head .alex-tab-btn,.bt-head [data-alex=trajectory-toggle]{pointer-events:auto}',
  '.alex-tabs{display:inline-flex;align-items:center;gap:2px}',
  '.alex-tabs .alex-tab-btn{display:inline-flex;align-items:center;gap:4px;width:auto;padding:0 7px;font-size:12px}',
  '.alex-tabs[data-compact] .alex-tab-word{display:none}',
  '.alex-tabs[data-compact] .alex-tab-btn{padding:0 5px}',
  '.alex-card{border:1px solid var(--border,#8884);border-radius:8px;padding:10px 12px;margin:8px 0}',
  '.alex-label{font-size:11px;opacity:.7;text-transform:uppercase;letter-spacing:.4px;margin-bottom:6px}',
  '.alex-row{display:flex;justify-content:space-between;gap:10px;font-size:12px;padding:2px 0;border-bottom:1px solid var(--border,#8881)}',
  '.alex-row:last-child{border-bottom:none}',
  '.alex-mono{font-family:var(--font-mono,monospace);word-break:break-all}',
  '.alex-select{background:var(--fill-secondary,#8882);color:inherit;border:1px solid var(--border,#8884);border-radius:6px;padding:4px 8px;font-size:12px}',
].join('\n')

function cleanRoute(r, fallback) {
  return typeof r === 'string' && r ? r.replace(/^\//, '').replace(/\/$/, '') : fallback
}

function makeTabButtons(open) {
  return function AlexHeaderTabs({ bot }) {
    const session = bot?.sessionId ?? bot?.id
    const ref = useRef(null)
    const full = useRef(0)
    const [compact, setCompact] = useState(false)
    useLayoutEffect(() => {
      const el = ref.current
      const head = el?.closest('.bt-head')
      if (!el || !head || typeof ResizeObserver === 'undefined') return undefined
      const fit = () => {
        if (!el.hasAttribute('data-compact')) full.current = el.getBoundingClientRect().width
        const others = [...head.children].filter((c) => c !== el && getComputedStyle(c).position !== 'absolute').reduce((w, c) => w + c.getBoundingClientRect().width, 0)
        const side = [...head.children].filter((c) => getComputedStyle(c).position === 'absolute').reduce((w, c) => Math.max(w, c.getBoundingClientRect().width), 0)
        setCompact(head.clientWidth < others + full.current + 2 * (side + 16))
      }
      const ro = new ResizeObserver(fit)
      ro.observe(head)
      fit()
      return () => ro.disconnect()
    }, [session])
    if (session !== ROOT_SESSION) return null
    return (
      <span ref={ref} className="alex-tabs" data-alex="header-tabs" data-compact={compact || undefined} role="group" aria-label="Alex Harness tabs">
        {ALEX_TABS.map((t) => (
          <button key={t.kind} type="button" className="bt-icon-btn alex-tab-btn" data-alex={`tab-${t.kind}`} title={t.title} aria-label={`Open ${t.title}`} onClick={() => open(t.kind)}>
            <TabIcon d={t.icon} />
            <span className="alex-tab-word">{t.label}</span>
          </button>
        ))}
      </span>
    )
  }
}

export async function apply(ctx) {
  const safeJson = async (url) => {
    try {
      const r = await fetch(url, { cache: 'no-store' })
      return r.ok ? await r.json() : null
    } catch { return null }
  }
  const [sessCfg, evCfg, mindCfg, setCfg, capCfg] = await Promise.all([
    safeJson('api/alex-session/config'),
    safeJson('api/alex-events/config'),
    safeJson('api/alex-mind/config'),
    safeJson('api/alex-settings/config'),
    safeJson('api/alex-capabilities/config'),
  ])
  if (sessCfg?.sessionId) ROOT_SESSION = sessCfg.sessionId
  SESSION_ROUTE = cleanRoute(sessCfg?.route, SESSION_ROUTE)
  EVENTS_ROUTE = cleanRoute(evCfg?.route, EVENTS_ROUTE)
  PRESENCE_ROUTE = cleanRoute(evCfg?.presenceRoute, PRESENCE_ROUTE)
  MIND_ROUTE = cleanRoute(mindCfg?.route, MIND_ROUTE)
  SETTINGS_ROUTE = cleanRoute(setCfg?.route, SETTINGS_ROUTE)
  CAPABILITIES_ROUTE = cleanRoute(capCfg?.route, CAPABILITIES_ROUTE)

  ctx.effect(() => {
    const el = document.createElement('style')
    el.id = 'alex-harness-styles'
    el.textContent = `${BASE_CSS}\n${ALEX_CSS}`
    document.head.append(el)
    return () => el.remove()
  }, 'alex-harness: styles')

  // Only auto-open alex-root in standalone Alex-only hosts; in normal Automagik keep user's navigation.
  if (sessCfg?.standalone === true) {
    ctx.inject(['uiWorkspace'], (sctx) => {
      sctx.effect(() => {
        let tries = 0
        let timer = null
        const attempt = () => {
          try { sctx.uiWorkspace.openSession(ROOT_SESSION); return } catch {}
          if (++tries < 60) timer = setTimeout(attempt, 250)
        }
        timer = setTimeout(attempt, 0)
        return () => clearTimeout(timer)
      }, 'alex-harness: open standalone root session')
    })
  }

  // Main sidebar entry for Capabilities scorecard.
  ctx.effect(() => ctx.slots.inject('main', () => ctx.slots.register(
    { name: 'main', key: CAPABILITIES_PANEL_ID },
    guarded('alex-capabilities', CapabilitiesPanel),
  )), 'alex-harness: capabilities panel')
  ctx.effect(() => ctx.slots.inject('sidebar.panellist', () => ctx.slots.register(
    { name: 'sidebar.panellist', id: CAPABILITIES_PANEL_ID, order: 50, label: () => 'Alex capabilities' },
    CapabilitiesIcon,
  )), 'alex-harness: capabilities sidebar entry')

  // Right-sidebar tabs (Presence, Mind, Trajectory, Events, Setup, Status).
  const TrajectoryTabBody = () => <TrajectoryBody mindRoute={MIND_ROUTE} rootSession={ROOT_SESSION} />
  const tabDefs = [
    { id: TAB_IDS.presence, kind: TAB_KINDS.presence, order: 90, title: 'Alex', desc: 'Live Alex presence', Body: PresenceBody },
    { id: TAB_IDS.mind, kind: TAB_KINDS.mind, order: 91, title: 'Mind', desc: 'Alex episodes and audit trail', Body: MindBody },
    { id: TAB_IDS.trajectory, kind: TAB_KINDS.trajectory, order: 92, title: 'Trajectory', desc: 'Alex 5-lane real-time trajectory ledger & timing overview', Body: TrajectoryTabBody },
    { id: TAB_IDS.events, kind: TAB_KINDS.events, order: 93, title: 'Events', desc: 'Alex protocol v2 live events', Body: EventsBody },
    { id: TAB_IDS.settings, kind: TAB_KINDS.settings, order: 94, title: 'Setup', desc: 'Alex runtime, auth & TTFT/cache telemetry', Body: SettingsBody },
    { id: TAB_IDS.status, kind: TAB_KINDS.status, order: 95, title: 'Status', desc: 'Alex model switcher & adapter link', Body: StatusBody },
  ]
  // Plain DSH conversation view slot for Alex Trajectory (upstream Trajectory stays untouched on all other sessions).
  ctx.effect(() => ctx.slots.inject('conversation.view', () => ctx.slots.register(
    { name: 'conversation.view', id: 'alex-trajectory', order: 5, label: () => 'Alex Trajectory' },
    guarded('alex-trajectory', ({ sessionId }) => <TrajectoryBody mindRoute={MIND_ROUTE} sessionId={sessionId ?? null} rootSession={ROOT_SESSION} />),
  )), 'alex-harness: trajectory conversation view')
  for (const t of tabDefs) {
    ctx.effect(() => ctx.slots.inject('sidebar.right.pane.tab', () => ctx.slots.register(
      { name: 'sidebar.right.pane.tab', key: t.id },
      guarded(t.kind, t.Body),
    )), `alex-harness: body ${t.kind}`)
    ctx.effect(() => ctx.slots.inject('sidebar.right.pane.tab.title', () => ctx.slots.register(
      { name: 'sidebar.right.pane.tab.title', key: t.id },
      ({ useTabInfo }) => <span>{useTabInfo().tab.title}</span>,
    )), `alex-harness: title ${t.kind}`)
  }

  ctx.inject(['sidebarRightTabs', 'sidebarRight'], (scope) => {
    for (const t of tabDefs) {
      scope.effect(() => scope.sidebarRightTabs.register({
        id: t.id,
        kind: t.kind,
        priority: 'extension',
        title: () => t.title,
        guide: [{ id: t.kind, order: t.order, title: () => `Alex ${t.title}`, description: () => t.desc }],
      }), `alex-harness: tab type ${t.kind}`)
    }
    const allKinds = new Set(Object.values(TAB_KINDS))
    scope.effect(() => () => {
      for (const tab of scope.sidebarRight.openTabs.getSnapshot()) {
        if (!allKinds.has(tab.kind)) continue
        try { scope.sidebarRight.closeIn(tab.sessionId, tab.tabId) } catch {}
      }
    }, 'alex-harness: close open tabs on unload')

    // Register Alex header buttons on the Bot surface when @automagik/bots-dsh is present.
    let omni = null
    try {
      const id = ['@automagik', 'bots-dsh', 'client'].join('/')
      omni = (typeof require === 'function' ? require(id) : null)?.omni ?? null
    } catch {}
    if (typeof omni?.addStrings === 'function') scope.effect(() => omni.addStrings(ANSWER_WITH_ZH), 'alex-harness: menu strings')
    if (omni?.headerButtons !== undefined) {
      scope.effect(() => omni.headerButtons.register({
        id: 'alex-tabs',
        order: 40,
        Component: makeTabButtons((kind) => {
          scope.sidebarRight.openTabIn(ROOT_SESSION, kind)
          if (scope.sidebarRight.isExpanded?.() === false) scope.sidebarRight.toggleExpanded?.()
        }),
      }), 'alex-harness: Bot header tab buttons')
    }
  })
}

// ── Live Model & Thinking Switcher Widget (shared by Status & Setup tabs) ──

function ModelPicker({ onPicked }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const load = useCallback(async () => {
    try {
      const r = await fetch(`${SESSION_ROUTE}/answer-with`, { cache: 'no-store' })
      if (r.ok) { setData(await r.json()); setErr(null) }
    } catch (e) { setErr(String(e?.message ?? e)) }
  }, [])
  useEffect(() => { void load() }, [load])

  const pick = async (payload) => {
    setBusy(true)
    setErr(null)
    try {
      const r = await fetch(`${SESSION_ROUTE}/answer-with`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const json = await r.json()
      if (!r.ok || json.ok === false) throw new Error(json.error ?? `HTTP ${r.status}`)
      await load()
      onPicked?.()
    } catch (e) {
      setErr(String(e?.message ?? e))
    } finally {
      setBusy(false)
    }
  }

  const menu = data?.menu
  const entries = menu?.entries ?? []
  const current = entries.find((e) => e.current) ?? entries[0]
  const levels = current?.levels ?? []
  if (!entries.length) {
    return (
      <div className="alex-card">
        <div className="alex-label">Model & Thinking</div>
        <div style={{ fontSize: 12, opacity: 0.7 }}>{menu?.error ?? 'Connecting to Alex daemon…'}</div>
      </div>
    )
  }
  return (
    <div className="alex-card" data-alex="model-picker">
      <div className="alex-label">Model & Thinking (live switch)</div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <select className="alex-select" disabled={busy} value={current?.id ?? ''} onChange={(e) => void pick({ id: e.target.value })}>
          {entries.map((entry) => <option key={entry.id} value={entry.id}>{entry.label} ({entry.id})</option>)}
        </select>
        {levels.length > 0 && (
          <select className="alex-select" disabled={busy} value={menu?.level ?? levels[0]?.id ?? ''} onChange={(e) => void pick({ effort: e.target.value })}>
            {levels.map((l) => <option key={l.id} value={l.id}>Thinking: {l.name}</option>)}
          </select>
        )}
      </div>
      {(err || menu?.error) && <div style={{ marginTop: 6, fontSize: 12, color: 'var(--danger,#c33)' }}>{err ?? menu.error}</div>}
    </div>
  )
}

// ── Status Tab ──

function StatusBody() {
  const [s, setS] = useState(null)
  const [err, setErr] = useState(null)
  const load = useCallback(async () => {
    try {
      const r = await fetch(`${SESSION_ROUTE}/status`, { cache: 'no-store' })
      if (!r.ok) throw new Error(`HTTP ${r.status}`)
      setS(await r.json())
      setErr(null)
    } catch (e) { setErr(String(e?.message ?? e)) }
  }, [])
  useEffect(() => { void load() }, [load])
  const link = s?.session?.adapter_link
  const agent = s?.owner?.agent
  const tel = s?.owner?.telemetry
  return (
    <div data-alex="status" style={{ padding: 10, fontSize: 13, overflow: 'auto', height: '100%' }}>
      <div style={{ display: 'flex', gap: 8, marginBottom: 6 }}>
        <button type="button" onClick={() => void load()}>Refresh</button>
      </div>
      {err && <div style={{ color: 'var(--danger,#c33)', marginBottom: 6 }}>Status error: {err}</div>}
      <ModelPicker onPicked={() => void load()} />
      <div className="alex-card">
        <div className="alex-label">Alex Daemon Link</div>
        <div className="alex-row"><span>Observer</span><span className="alex-mono">{link?.state ?? '—'}</span></div>
        <div className="alex-row"><span>Model</span><span className="alex-mono">{agent?.model ?? '—'} ({agent?.thinking ?? '—'})</span></div>
        <div className="alex-row"><span>Signed in</span><span className="alex-mono">{agent ? (agent.authenticated ? `yes (${agent.auth_source})` : 'no — run `alex login`') : '—'}</span></div>
        <div className="alex-row"><span>Session</span><span className="alex-mono">{link?.session_id ?? agent?.session_id ?? '—'}</span></div>
        <div className="alex-row"><span>Turns</span><span className="alex-mono">{tel?.turns ?? 0}</span></div>
        <div className="alex-row"><span>Last TTFT / speed</span><span className="alex-mono">{tel?.last_ttft_ms != null ? `${tel.last_ttft_ms} ms` : '—'} · {tel?.last_decode_tok_s > 0 ? `${Number(tel.last_decode_tok_s).toFixed(1)} tok/s` : '—'}</span></div>
      </div>
    </div>
  )
}

// ── Settings & Telemetry Tab ──

function SettingsBody() {
  const [snap, setSnap] = useState(null)
  const [stream, setStream] = useState('opening')
  const refresh = useCallback(async () => {
    try {
      const r = await fetch(SETTINGS_ROUTE, { cache: 'no-store' })
      if (r.ok) setSnap(await r.json())
    } catch {}
  }, [])
  useEffect(() => {
    const es = new EventSource(new URL(`${SETTINGS_ROUTE}/stream`, document.baseURI))
    es.addEventListener('settings', (e) => setSnap(JSON.parse(e.data)))
    es.onopen = () => setStream('live')
    es.onerror = () => setStream('reconnecting')
    return () => es.close()
  }, [])
  return (
    <div data-alex="settings" style={{ padding: 10, fontSize: 13, overflow: 'auto', height: '100%' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
        <span style={{ fontSize: 12, opacity: 0.7, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <Dot tone={stream === 'live' ? 'ok' : 'warn'} pulse={stream === 'live'} />
          stream: {stream}
        </span>
        <button type="button" onClick={() => void refresh()}>Refresh</button>
      </div>
      <ModelPicker onPicked={() => void refresh()} />
      {snap?.host_error && <div className="alex-card" style={{ color: 'var(--danger,#c33)' }}>{snap.host_error}</div>}
      {(snap?.sections ?? []).map((sec) => (
        <div className="alex-card" key={sec.id}>
          <div className="alex-label">{sec.title}</div>
          {sec.rows.map((r) => (
            <div className="alex-row" key={r.id}>
              <span style={{ opacity: 0.75 }}>{r.label}</span>
              <span className="alex-mono">{r.value === null || r.value === undefined ? '—' : String(r.value)}</span>
            </div>
          ))}
        </div>
      ))}
    </div>
  )
}

// ── Events Tab ──

const eventsInit = { rows: [], link: null, stream: 'opening', dropped: 0 }
function eventsReduce(s, { event, data }) {
  switch (event) {
    case 'open': return { ...s, stream: 'open' }
    case 'error': return { ...s, stream: 'reconnecting' }
    case 'snapshot': return { ...s, rows: data.rows ?? [], link: data.link ?? null, dropped: data.dropped ?? 0 }
    case 'added': return { ...s, rows: [...s.rows, data].slice(-300) }
    case 'updated': return { ...s, rows: s.rows.map((r) => (r.key === data.key ? { ...r, ...data } : r)) }
    case 'evicted': return { ...s, rows: s.rows.filter((r) => r.key !== data.key), dropped: s.dropped + 1 }
    case 'link': return { ...s, link: data }
    default: return s
  }
}

function fmtClockS(v) {
  const ms = typeof v === 'number' ? v : typeof v?.at === 'number' ? v.at : null
  return Number.isFinite(ms) ? clockS(ms) : ''
}

function EventsBody() {
  const [s, dispatch] = useReducer(eventsReduce, eventsInit)
  useEffect(() => {
    const es = new EventSource(new URL(`${EVENTS_ROUTE}/stream`, document.baseURI))
    for (const ev of ['snapshot', 'added', 'updated', 'evicted', 'link']) {
      es.addEventListener(ev, (e) => dispatch({ event: ev, data: JSON.parse(e.data) }))
    }
    es.onopen = () => dispatch({ event: 'open' })
    es.onerror = () => dispatch({ event: 'error' })
    return () => es.close()
  }, [])
  return (
    <div data-alex="events" style={{ padding: 10, fontSize: 12, overflow: 'auto', height: '100%' }}>
      <div style={{ marginBottom: 8, opacity: 0.75, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
        <Dot tone={s.link?.state === 'attached' ? 'ok' : 'warn'} pulse={s.link?.state === 'attached'} />
        {s.link?.state ?? 'connecting'} · {s.rows.length} events ({s.stream})
      </div>
      {[...s.rows].reverse().slice(0, 200).map((row) => (
        <div key={row.key ?? row.id} style={{ padding: '4px 0', borderBottom: '1px solid var(--border,#8881)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
            <strong>{row.name ?? row.wire}</strong>
            <span style={{ opacity: 0.6 }}>{fmtClockS(row.observed)}</span>
          </div>
          {row.summary && <div className="alex-mono" style={{ opacity: 0.85 }}>{redactText(row.summary)}</div>}
        </div>
      ))}
    </div>
  )
}

// ── Presence Tab (reusing Unfold's cosmic dust renderer) ──

function PresenceBody() {
  const canvasRef = useRef(null)
  const rendererRef = useRef(null)
  const [pres, setPres] = useState(null)
  const [stream, setStream] = useState('opening')
  useEffect(() => {
    const es = new EventSource(new URL(`${PRESENCE_ROUTE}/stream`, document.baseURI))
    es.addEventListener('presence', (e) => setPres(JSON.parse(e.data)))
    es.onopen = () => setStream('live')
    es.onerror = () => setStream('reconnecting')
    return () => es.close()
  }, [])
  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return undefined
    const reducedMotion = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches
    const renderer = dustRenderer(canvas, { reducedMotion, grains: grainBudget(220, 220) })
    rendererRef.current = renderer
    return () => {
      rendererRef.current = null
      renderer.dispose()
    }
  }, [])
  useEffect(() => {
    rendererRef.current?.draw(sceneFor(pres, null))
  }, [pres])
  const words = presenceWords(pres, null)
  const facts = presenceFacts(pres, null)
  return (
    <div data-alex="presence" className="alex-ui" style={{ padding: 12, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 10 }}>
      <canvas ref={canvasRef} width={220} height={220} style={{ width: 220, height: 220, borderRadius: 110, background: 'radial-gradient(circle, #181326 0%, #0d0a16 100%)' }} />
      <div style={{ fontWeight: 600, fontSize: 14 }}>Alex Harness</div>
      <div style={{ fontSize: 12, opacity: 0.75 }}>{words?.line ?? `stream: ${stream}`}</div>
      {facts.length > 0 && (
        <div className="alex-card" style={{ width: '100%' }}>
          {facts.map(([label, value], idx) => (
            <div className="alex-row" key={idx}>
              <span>{label}</span>
              <span className="alex-mono">{value}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

// ── Mind Tab (Episodes + Audit) ──

const mindInit = { rows: [], episodes: {}, link: null, stream: 'opening', lastStreamAt: null, heartbeatMs: 5000, offsetMs: 0 }
function mindReduce(s, { event, data, at }) {
  switch (event) {
    case 'open': return { ...s, stream: 'open', lastStreamAt: at }
    case 'error': return { ...s, stream: 'reconnecting' }
    case 'snapshot': return {
      ...s,
      rows: data.rows ?? [],
      episodes: Object.fromEntries((data.episodes ?? []).map((e) => [e.id, e])),
      link: data.link ?? null,
      heartbeatMs: data.heartbeat_ms ?? s.heartbeatMs,
      offsetMs: typeof data.at === 'number' ? data.at - at : s.offsetMs,
      stream: 'open',
      lastStreamAt: at,
    }
    case 'heartbeat-mind': return {
      ...s,
      link: data.link ?? s.link,
      offsetMs: typeof data.at === 'number' ? data.at - at : s.offsetMs,
      lastStreamAt: at,
    }
    case 'row': return { ...s, rows: [...s.rows, data].slice(-300), lastStreamAt: at }
    case 'row-updated': return { ...s, rows: s.rows.map((r) => (r.id === data.id ? data : r)), lastStreamAt: at }
    case 'episode': return { ...s, episodes: { ...s.episodes, [data.id]: data }, lastStreamAt: at }
    case 'link': return { ...s, link: data, lastStreamAt: at }
    default: return s
  }
}

function MindBody() {
  const [s, dispatch] = useReducer(mindReduce, mindInit)
  const [selected, setSelected] = useState(null)
  const [audit, setAudit] = useState(null)
  const loader = useMemo(() => auditLoader(async (id, signal) => {
    const r = await fetch(`${MIND_ROUTE}/event/${encodeURIComponent(id)}`, { signal, cache: 'no-store' })
    if (!r.ok) return { ok: false, error: `HTTP ${r.status}` }
    return { ok: true, body: await r.json() }
  }), [])
  useEffect(() => () => loader.cancel(), [loader])
  useEffect(() => {
    const es = new EventSource(new URL(`${MIND_ROUTE}/stream`, document.baseURI))
    for (const ev of ['snapshot', 'row', 'row-updated', 'episode', 'link', 'heartbeat-mind']) {
      es.addEventListener(ev, (e) => dispatch({ event: ev, data: JSON.parse(e.data), at: Date.now() }))
    }
    es.onopen = () => dispatch({ event: 'open', at: Date.now() })
    es.onerror = () => dispatch({ event: 'error', at: Date.now() })
    return () => es.close()
  }, [])
  const grouped = useMemo(() => moments(s.rows, s.episodes), [s.rows, s.episodes])
  const now = useNow(5000)
  const fresh = freshness({ stream: s.stream, lastStreamAt: s.lastStreamAt, heartbeatMs: s.heartbeatMs, offsetMs: s.offsetMs, link: s.link }, now)
  const line = nowLine(grouped, fresh, now + s.offsetMs)
  const openDetail = (id) => {
    setSelected(id)
    loader.select(id, setAudit)
  }
  return (
    <div data-alex="mind" className="alex-ui" style={{ padding: 10, fontSize: 12, overflow: 'auto', height: '100%' }}>
      <div style={{ marginBottom: 8, opacity: 0.75, display: 'inline-flex', alignItems: 'center', gap: 6 }}>
        <Dot tone={line.tone === 'accent' ? 'accent' : line.tone === 'warn' ? 'warn' : s.stream === 'open' ? 'ok' : 'warn'} pulse={Boolean(line.pulse)} />
        {line.text || `Alex Mind (${s.rows.length} rows)`}
      </div>
      {[...s.rows].reverse().slice(0, 150).map((row) => (
        <div key={row.id} onClick={() => openDetail(row.id)} style={{ padding: '5px 4px', cursor: 'pointer', borderBottom: '1px solid var(--border,#8881)', background: selected === row.id ? 'var(--fill-secondary,#8882)' : 'transparent' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
            <span>{redactText(row.sentence ?? captionOf(row) ?? row.kind)}</span>
            <span style={{ opacity: 0.55 }}>{Number.isFinite(row.observed_at) ? clock(row.observed_at) : ''}</span>
          </div>
        </div>
      ))}
      {audit && (
        <div className="alex-card">
          <div className="alex-label">Audit Record ({selected}) — {audit.state}</div>
          {audit.state === 'error'
            ? <div style={{ color: 'var(--danger,#c33)' }}>{audit.error}</div>
            : audit.state === 'ready'
              ? <pre className="alex-mono" style={{ fontSize: 11, whiteSpace: 'pre-wrap', margin: 0 }}>{JSON.stringify(audit.data, null, 2)}</pre>
              : <div style={{ opacity: 0.7 }}>Loading…</div>}
        </div>
      )}
    </div>
  )
}

// ── Capabilities Panel ──

function CapabilitiesIcon({ size = 16 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
      <rect x="2" y="2" width="5" height="5" rx="1" />
      <rect x="9" y="2" width="5" height="5" rx="1" />
      <rect x="2" y="9" width="5" height="5" rx="1" />
      <path d="M9.5 11.5l1.5 1.5 3-3" />
    </svg>
  )
}

function CapabilitiesPanel() {
  const [map, setMap] = useState(null)
  useEffect(() => {
    const es = new EventSource(new URL(`${CAPABILITIES_ROUTE}/stream`, document.baseURI))
    es.addEventListener('map', (e) => setMap(JSON.parse(e.data)))
    return () => es.close()
  }, [])
  return (
    <div data-alex="capabilities" style={{ height: '100%', overflow: 'auto', padding: '20px 24px', fontSize: 13 }}>
      <h1 style={{ fontSize: 20, margin: '0 0 6px' }}>Alex Harness Capabilities</h1>
      <div style={{ opacity: 0.7, marginBottom: 14 }}>Computed strictly from measured alex-bench scorecards and registry definitions.</div>
      {!map ? <div>Loading capability map…</div> : (
        <div className="alex-card">
          <div className="alex-row"><span>Latest run</span><span className="alex-mono">{map.latest_run ?? 'none yet'}</span></div>
          <div className="alex-row"><span>Runs indexed</span><span className="alex-mono">{map.runs ?? 0}</span></div>
          <div className="alex-row"><span>Entries</span><span className="alex-mono">{(map.entries ?? []).length}</span></div>
        </div>
      )}
    </div>
  )
}
