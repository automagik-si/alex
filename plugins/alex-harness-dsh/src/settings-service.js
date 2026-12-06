// Alex Harness live Settings & Telemetry service (revamped from unfold-settings-dsh).
// Surfaces real live Alex daemon facts (model, thinking, auth source masked, workspace,
// tools, TTFT, decode tok/s, prompt/cached/completion/reasoning tokens, context occupancy).
import { randomUUID } from 'node:crypto'
import { DEFAULTS as SSE, fetchStream, sseHub } from './sse.js'
import { redact } from './redact.js'

export const HOST_LEASE_MS = 15_000
export const STREAM_LEASE_MS = 15_000

function leaf(id, label, value, { basis = 'host', state = 'live', source = 'alex daemon /v1/status', observed_at = null, expires_at = null, note = null } = {}) {
  return { id, label, value, basis, state: value === undefined || value === null ? 'unknown' : state, source, observed_at, expires_at, note }
}

export function projectAlexSettings({ host, eventsLink, answerWith, now = Date.now(), leaseMs = HOST_LEASE_MS, streamLeaseMs = STREAM_LEASE_MS } = {}) {
  const ok = host?.ok === true && host.body && typeof host.body === 'object'
  const readAt = host?.read_at ?? null
  const fresh = ok && readAt !== null && now - readAt <= leaseMs
  const state = fresh ? 'live' : ok ? 'stale' : 'unknown'
  const exp = readAt !== null ? readAt + leaseMs : null
  const a = ok ? host.body.agent ?? {} : {}
  const t = ok ? host.body.telemetry ?? {} : {}
  const h = ok ? host.body.host ?? {} : {}
  const opts = { basis: 'host', state, observed_at: readAt, expires_at: exp }

  const cacheHitPct = t.prompt_tokens > 0 ? `${((t.cached_tokens / t.prompt_tokens) * 100).toFixed(1)}%` : null
  const ctxPct = t.context_window > 0 && t.estimated_context_tokens > 0
    ? `${t.estimated_context_tokens.toLocaleString('en-US')} / ${t.context_window.toLocaleString('en-US')} (${((t.estimated_context_tokens / t.context_window) * 100).toFixed(1)}%)`
    : t.context_window ? `0 / ${t.context_window.toLocaleString('en-US')}` : null

  return {
    at: now,
    stream_lease_ms: streamLeaseMs,
    host_error: host?.ok === false ? host.error : null,
    answer_with: answerWith ?? null,
    sections: [
      {
        id: 'runtime',
        title: 'Alex Harness Runtime',
        rows: [
          leaf('model', 'Active model', a.model, opts),
          leaf('thinking', 'Thinking level', a.thinking, opts),
          leaf('runtime_mode', 'Runtime mode', a.runtime_mode ?? h.runtime_mode ?? null, opts),
          leaf('sandbox', 'Sandbox boundary', a.sandbox ?? null, opts),
          leaf('backend', 'Backend', a.backend, opts),
          leaf('base_url', 'Gateway URL', a.base_url, opts),
          leaf('authenticated', 'Signed in', typeof a.authenticated === 'boolean' ? (a.authenticated ? `yes (${a.auth_source})` : 'no — run `alex login`') : null, opts),
          leaf('workspace', 'Workspace', a.workspace, opts),
          leaf('tools_enabled', 'Workspace tools', typeof a.tools_enabled === 'boolean' ? (a.tools_enabled ? 'enabled' : 'disabled') : null, opts),
          leaf('version', 'Alex version', a.version, opts),
          leaf('boot_id', 'Boot ID', a.boot_id, opts),
          leaf('session_id', 'Session ID', a.session_id, opts),
          leaf('observer_link', 'Observer link', eventsLink?.state ?? 'idle', { basis: 'events', state: eventsLink?.state === 'attached' ? 'live' : 'stale', source: 'alex-events observer', observed_at: now }),
        ],
      },
      {
        id: 'telemetry',
        title: 'Inference & Cache Telemetry',
        rows: [
          leaf('turns', 'Completed turns', t.turns, opts),
          leaf('last_ttft_ms', 'Last TTFT', t.last_ttft_ms != null ? `${t.last_ttft_ms} ms` : null, opts),
          leaf('last_decode_tok_s', 'Last decode speed', t.last_decode_tok_s > 0 ? `${Number(t.last_decode_tok_s).toFixed(1)} tok/s` : null, opts),
          leaf('prompt_tokens', 'Prompt tokens', t.prompt_tokens, opts),
          leaf('cached_tokens', 'KV-cached tokens', t.cached_tokens != null ? `${t.cached_tokens}${cacheHitPct ? ` (${cacheHitPct} hit)` : ''}` : null, opts),
          leaf('completion_tokens', 'Completion tokens', t.completion_tokens, opts),
          leaf('reasoning_tokens', 'Reasoning tokens', t.reasoning_tokens, opts),
          leaf('context_occupancy', 'Context occupancy', ctxPct, opts),
          leaf('uptime_ms', 'Daemon uptime', h.uptime_ms != null ? `${Math.round(h.uptime_ms / 1000)} s` : null, opts),
        ],
      },
    ],
  }
}

export function applySettings(ctx, config) {
  const route = config.settingsRoute || '/api/alex-settings'
  const leaseMs = config.leaseMs ?? HOST_LEASE_MS
  const heartbeatMs = config.heartbeatMs ?? 5_000
  const hub = sseHub(config.stream ?? SSE)
  const serving = { serving: randomUUID(), serving_started_at: Date.now() }
  const streamLeaseMs = heartbeatMs * 3

  let session = null
  let eventsLink = null
  let host = null
  let reading = null
  let rev = 0
  let lastContent = null

  const readHost = async () => {
    if (!session || typeof session.status !== 'function') return
    if (reading) return reading
    reading = (async () => {
      try {
        const st = await session.status()
        const owner = st?.owner
        if (owner && typeof owner === 'object' && !('unavailable' in owner)) {
          host = { body: owner, read_at: Date.now(), ok: true, error: null }
        } else {
          host = { ...(host ?? { body: null, read_at: null }), ok: false, error: String(owner?.unavailable ?? 'Alex daemon unavailable') }
        }
      } catch (err) {
        host = { ...(host ?? { body: null, read_at: null }), ok: false, error: String(err?.message ?? err) }
      } finally {
        reading = null
      }
    })()
    return reading
  }

  const service = {
    streams: hub,
    snapshot(now = Date.now()) {
      const view = redact(projectAlexSettings({
        host,
        eventsLink,
        answerWith: session?.answerWith?.menu?.() ?? null,
        now,
        leaseMs,
        streamLeaseMs,
      }))
      const { at, ...content } = view
      const text = JSON.stringify(content)
      const bumped = text !== lastContent
      if (bumped) {
        lastContent = text
        rev++
      }
      const out = { ...serving, rev, ...view }
      if (bumped) hub.send('settings', out, rev)
      return out
    },
    async refresh() {
      await readHost()
      return service.snapshot()
    },
  }

  let beat = null
  const tick = async () => {
    if (!hub.clients.size) {
      clearInterval(beat)
      beat = null
      return
    }
    const age = host?.read_at == null ? Infinity : Date.now() - host.read_at
    if (session && (!host?.ok || age >= leaseMs / 2)) await service.refresh()
    service.snapshot()
    hub.send('heartbeat', { at: Date.now(), ...serving, rev }, rev)
  }
  const opened = () => {
    if (beat || !heartbeatMs) return
    beat = setInterval(() => void tick(), heartbeatMs)
    beat.unref?.()
  }

  ctx.effect(() => ctx.provide('alexSettings', service), 'alex-settings: service')
  ctx.effect(() => () => {
    clearInterval(beat)
    beat = null
    hub.close('unloaded')
  }, 'alex-settings: streams')

  ctx.inject(['alexSession'], (sctx) => {
    sctx.effect(() => {
      session = sctx.alexSession
      void service.refresh()
      return () => { session = null }
    }, 'alex-settings: session binding')
  })

  ctx.inject(['alexEvents'], (sctx) => {
    sctx.effect(() => {
      const events = sctx.alexEvents
      eventsLink = events.snapshot?.().link ?? null
      const off = events.window.onChange((change, payload) => {
        if (change === 'link') eventsLink = payload
        if (hub.clients.size && (change === 'link' || change === 'added')) void service.refresh()
      })
      return () => { off(); eventsLink = null }
    }, 'alex-settings: events binding')
  })

  ctx.inject(['connection'], (sctx) => {
    sctx.effect(() => {
      const routes = [
        { path: '/api/alex-settings/config', methods: ['GET'], requestBody: 'buffered', fetch: async () => Response.json({ route }) },
        { path: route, methods: ['GET'], requestBody: 'buffered', fetch: async () => Response.json(await service.refresh()) },
        {
          path: `${route}/stream`,
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async (request) => {
            opened()
            const snap = await service.refresh()
            return fetchStream(hub, request, 'settings', snap, snap.rev)
          },
        },
      ]
      const disposers = routes.map((r) => sctx.connection.fetch.register(r))
      return () => Promise.all(disposers.map((d) => d()))
    }, 'alex-settings: routes')
  })

  return service
}
