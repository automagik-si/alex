// Alex Harness Mind stream service (revamped from unfold-mind-dsh).
// Consumes `alexEvents` (single observer) + optional daemon `journal.jsonl`,
// groups events into plain-sentence episodes, provides redacted audit detail
// and local append-only suggestions log.
import { join } from 'node:path'
import { DEFAULTS as SSE, fetchStream, sseHub } from './sse.js'
import { DEFAULT_CATALOG, loadDefinitions } from './definitions.js'
import { JsonlTail } from './journal.js'
import { MindStream } from './mind.js'
import { redact } from './redact.js'
import { SuggestionError, SuggestionLog } from './suggestions.js'

const OBSERVER = 'alex-events observer feed'
const json = (v, status = 200) => Response.json(redact(v), { status })

export function applyMind(ctx, config, { runtime } = {}) {
  const route = config.mindRoute || '/api/alex-mind'
  const limit = config.mindLimit ?? 1500
  const heartbeatMs = config.heartbeatMs ?? 5000
  const definitions = loadDefinitions({ catalog: config.catalog || DEFAULT_CATALOG })
  const mind = new MindStream({ limit })
  const dataDir = config.mindDataDir || join(process.env.DSH_HOME || process.cwd(), 'alex-mind')
  const suggestions = new SuggestionLog(dataDir)
  const hub = sseHub(config.stream ?? SSE)

  const sources = {
    agentd_feed: { state: 'starting', detail: 'binding to alex-events observer feed' },
    agentd_journal: { state: 'off', detail: 'waiting for alex daemon journal' },
  }

  let timer = null
  const arm = () => {
    clearTimeout(timer)
    const at = mind.nextDeadline()
    timer = at == null ? null : setTimeout(() => (mind.tick(), arm()), Math.max(0, at - Date.now()))
    timer?.unref?.()
  }

  const service = {
    mind,
    definitions,
    suggestions,
    streams: hub,
    sources,
    snapshot: () => ({
      ...mind.snapshot(),
      sources,
      suggestions: {
        count: suggestions.records.length,
        keys: [...suggestions.byKey.keys()],
        file: 'suggestions.jsonl in plugin data dir',
        damaged: suggestions.damaged,
      },
      heartbeat_ms: heartbeatMs,
      catalog_version: definitions.catalogVersion,
    }),
    detail: (id) => mind.detail(id, definitions),
    suggest: (body) => suggestions.append(body, Date.now(), mind.scopeContext(body?.scope?.episode)),
  }

  ctx.effect(() => ctx.provide('alexMind', service), 'alex-mind: service')

  ctx.effect(() => {
    const off = mind.onChange((change, payload, rev) => {
      hub.send(change, redact(payload), rev)
      if (change === 'link' || change === 'heartbeat') arm()
    })
    const beat = setInterval(() => {
      if (hub.clients.size) hub.send('heartbeat-mind', { at: Date.now(), rev: mind.rev, link: mind.linkView() }, mind.rev)
    }, heartbeatMs)
    beat.unref?.()
    return () => {
      off()
      clearInterval(beat)
      clearTimeout(timer)
      hub.close('unloaded')
    }
  }, 'alex-mind: streams')

  ctx.inject(['alexEvents'], (sctx) => {
    sctx.effect(() => {
      const events = sctx.alexEvents
      sources.agentd_feed = { state: 'bound', detail: 'alex-events window (read-only protocol v2 observer)' }
      const held = events.window.rows ?? []
      if (held.length) {
        for (const row of held) mind.agentd(row, { via: OBSERVER, history: true, preload: true })
      }
      const link = events.snapshot?.().link
      if (link) mind.setLink(link.state, link.detail)
      const off = events.window.onChange((change, payload) => {
        if (change === 'added') mind.agentd(payload, { via: OBSERVER })
        else if (change === 'updated') mind.agentdPatch(payload)
        else if (change === 'status' && payload?.wire) mind.agentd(payload, { via: OBSERVER })
        else if (change === 'link') mind.setLink(payload?.state ?? 'unknown', payload?.detail)
      })
      arm()
      return () => {
        off()
        sources.agentd_feed = { state: 'not loaded', detail: 'alex-events unloaded' }
        mind.setLink('unloaded', 'alex-events unloaded')
      }
    }, 'alex-mind: events binding')
  })

  // Tail daemon journal once runtime publishes its path (provides history across restarts).
  ctx.effect(() => {
    let tail = null
    const off = runtime?.onReady?.((ch) => {
      if (!ch?.journalFile) return
      tail = new JsonlTail(ch.journalFile, {
        backfillBytes: 256 * 1024,
        onRecord: (rec, at) => {
          if (rec && typeof rec === 'object' && rec.kind) {
            mind.agentd(rec, { via: 'alex daemon journal', process: rec.source === 'host' ? 'host' : 'alex-daemon', ...at })
          }
        },
        onNote: (type, msg) => {
          if (type === 'missing' || type === 'refused') sources.agentd_journal = { state: type, detail: msg }
        },
      }).start()
      if (tail.state === 'following') {
        sources.agentd_journal = { state: 'following', detail: `${ch.journalFile} (${tail.records} records backfilled)` }
      }
    })
    return () => {
      off?.()
      tail?.stop()
    }
  }, 'alex-mind: journal tail')

  ctx.inject(['connection'], (sctx) => {
    sctx.effect(() => {
      const routes = [
        { path: '/api/alex-mind/config', methods: ['GET'], requestBody: 'buffered', fetch: async () => json({ route }) },
        { path: route, methods: ['GET'], requestBody: 'buffered', fetch: async () => json(service.snapshot()) },
        {
          path: `${route}/stream`,
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async (request) => {
            const s = service.snapshot()
            return fetchStream(hub, request, 'snapshot', redact(s), s.rev)
          },
        },
        {
          path: `${route}/event`,
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async (request) => {
            const id = new URL(request.url).searchParams.get('id')
            const d = id && service.detail(id)
            return d ? json(d) : json({ error: `no retained row ${id ?? '(no id)'}` }, 404)
          },
        },
        {
          path: `${route}/suggestions`,
          methods: ['GET', 'POST'],
          requestBody: 'buffered',
          fetch: async (request) => {
            if (request.method === 'GET') {
              const episode = new URL(request.url).searchParams.get('episode') || undefined
              const list = episode ? suggestions.records.filter((r) => r.scope?.episode === episode) : suggestions.records
              return json({ suggestions: list, damaged: suggestions.damaged })
            }
            try {
              const body = await request.json()
              const saved = service.suggest(body)
              return json({ saved }, 201)
            } catch (err) {
              const status = err instanceof SuggestionError ? err.status : 400
              return json({ error: String(err?.message ?? err) }, status)
            }
          },
        },
      ]
      const disposers = routes.map((r) => sctx.connection.fetch.register(r))
      return () => Promise.all(disposers.map((d) => d()))
    }, 'alex-mind: routes')
  })

  return service
}
