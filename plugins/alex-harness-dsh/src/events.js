// Alex Harness live event window & presence service (revamped from unfold-events-dsh).
import { DEFAULTS as SSE, fetchStream, sseHub } from './sse.js'
import { DEFAULT_CATALOG, loadCatalog } from './catalog.js'
import { AgentdObserver } from './observer.js'
import { HOST_READ_MS, STREAM_HEARTBEAT_MS, initialPresence, nextDeadline, presence, view } from './presence.js'
import { fold, initialState, projectionDefinition } from './projection.js'
import { EventWindow, redactEnvelope } from './window.js'

export const SOURCE = {
  kind: 'alex-daemon-observer',
  host_frames: false,
  replay: false,
  lag_skips: true,
}

export function applyEvents(ctx, config, { runtime } = {}) {
  const route = config.eventsRoute || '/api/alex-events'
  const presenceRoute = config.presenceRoute || '/api/alex-presence'
  const catalog = loadCatalog(config.catalog || DEFAULT_CATALOG)
  const window = new EventWindow(catalog, { limit: config.eventsLimit ?? 2000 })
  const hub = sseHub(config.stream ?? SSE)
  let aggregates = initialState()
  let link = { state: 'idle', detail: null }
  const presenceHub = sseHub(config.stream ?? SSE)
  const pres = { state: initialPresence(Date.now()), view: null, text: '', rev: 0, timer: null }

  const feed = (input) => {
    const now = Date.now()
    pres.state = presence(pres.state, input, now)
    const v = view(pres.state, now)
    const text = JSON.stringify(v)
    if (text !== pres.text) {
      pres.view = v
      pres.text = text
      pres.rev += 1
      presenceHub.send('presence', v, pres.rev)
    }
    clearTimeout(pres.timer)
    const at = nextDeadline(pres.state, now)
    pres.timer = at === null ? null : setTimeout(() => feed({ type: 'tick' }), Math.max(0, at - now))
    pres.timer?.unref?.()
  }
  feed({ type: 'tick' })

  const service = {
    catalog,
    window,
    streams: hub,
    presenceStreams: presenceHub,
    ingest(env) {
      aggregates = fold(aggregates, env, catalog)
      feed({ type: 'event', d: catalog.describe(redactEnvelope(env, catalog.entry(env.kind))) })
      return window.push(env)
    },
    setLink(state, detail) {
      link = { state, detail: detail ?? null }
      feed({ type: 'link', state, detail })
      window.emit('link', link)
    },
    hostStatus(status) {
      feed({ type: 'host', status })
    },
    presence() {
      return { rev: pres.rev, view: pres.view }
    },
    snapshot() {
      return {
        rev: window.rev,
        rows: window.rows,
        aggregates,
        status: window.status,
        link,
        source: SOURCE,
        dropped: window.dropped,
        unknown: [...window.unknown],
        unknown_omitted: window.unknownOmitted,
      }
    },
  }

  ctx.effect(() => ctx.provide('alexEvents', service), 'alex-events: service')

  ctx.effect(() => {
    const off = window.onChange((change, payload, rev) => hub.send(change, payload, rev))
    const beat = setInterval(() => presenceHub.send('heartbeat', { at: Date.now(), rev: pres.rev }, pres.rev), STREAM_HEARTBEAT_MS)
    beat.unref?.()
    return () => {
      clearInterval(beat)
      off()
      hub.close('unloaded')
      presenceHub.close('unloaded')
      clearTimeout(pres.timer)
    }
  }, 'alex-events: streams')

  ctx.inject(['alexSession'], (sctx) => {
    sctx.effect(() => {
      let stopped = false
      const read = async () => {
        const st = await sctx.alexSession.status().catch(() => null)
        if (!stopped) service.hostStatus(st?.owner ?? null)
      }
      void read()
      const timer = setInterval(() => void read(), HOST_READ_MS)
      timer.unref?.()
      return () => {
        stopped = true
        clearInterval(timer)
      }
    }, 'alex-events: host status reads')
  })

  ctx.effect(() => {
    const observer = new AgentdObserver({
      producer: `alex-events-${Date.now().toString(16)}-${process.pid}`,
      onEnvelope: (env) => service.ingest(env),
      onState: (state, detail) => service.setLink(state, detail),
    }).start()
    const offReady = runtime?.onReady?.(() => observer.nudge())
    return () => {
      offReady?.()
      observer.stop()
    }
  }, 'alex-events: daemon observer')

  ctx.inject(['sessionProjections'], (sctx) => {
    void (async () => {
      try {
        await sctx.sessionProjections.register(projectionDefinition({ catalog }))
      } catch (error) {
        ctx.logger?.warn?.('alex-events: aggregates projection not registered: %s', error)
      }
    })()
  })

  ctx.inject(['connection'], (sctx) => {
    sctx.effect(() => {
      const routes = [
        { path: '/api/alex-events/config', methods: ['GET'], requestBody: 'buffered', fetch: async () => Response.json({ route, presenceRoute }) },
        { path: route, methods: ['GET'], requestBody: 'buffered', fetch: async () => Response.json(service.snapshot()) },
        {
          path: `${route}/stream`,
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async (request) => {
            const snap = service.snapshot()
            return fetchStream(hub, request, 'snapshot', snap, snap.rev)
          },
        },
        { path: presenceRoute, methods: ['GET'], requestBody: 'buffered', fetch: async () => Response.json(service.presence()) },
        {
          path: `${presenceRoute}/stream`,
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async (request) => {
            const p = service.presence()
            return fetchStream(presenceHub, request, 'presence', p.view, p.rev)
          },
        },
      ]
      const disposers = routes.map((r) => sctx.connection.fetch.register(r))
      return () => Promise.all(disposers.map((d) => d()))
    }, 'alex-events: routes')
  })

  return service
}
