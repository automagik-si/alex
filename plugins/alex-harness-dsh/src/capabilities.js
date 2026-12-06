// Alex Harness Capabilities scorecard service (revamped from unfold-capabilities-dsh).
import { watch } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { computeMap, loadRegistry, loadRuns, unconfiguredMap } from './capmap.js'
import { DEFAULTS as SSE, fetchStream, sseHub } from './sse.js'

const DEFAULT_REGISTRY = fileURLToPath(new URL('../capabilities/registry.json', import.meta.url))

export function applyCapabilities(ctx, config) {
  const route = config.capabilitiesRoute || '/api/alex-capabilities'
  const registryPath = config.registry || DEFAULT_REGISTRY
  const resultsPath = config.results || process.env.ALEX_BENCH_RESULTS || null
  const listeners = new Set()
  const hub = sseHub(config.stream ?? SSE)
  let current = null

  const service = {
    streams: hub,
    map: () => current,
    refresh() {
      try {
        current = registryPath ? computeMap(loadRegistry(registryPath), resultsPath ? loadRuns(resultsPath) : []) : unconfiguredMap()
      } catch {
        current = unconfiguredMap()
      }
      for (const listener of listeners) listener(current)
      return current
    },
    onChange(listener) {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
  }
  service.refresh()
  ctx.effect(() => ctx.provide('alexCapabilities', service), 'alex-capabilities: service')
  ctx.effect(() => {
    const off = service.onChange((map) => hub.send('map', map))
    return () => {
      off()
      hub.close('unloaded')
    }
  }, 'alex-capabilities: streams')

  if (config.watchCapabilities && resultsPath) {
    ctx.effect(() => {
      let timer = null
      const watcher = watch(resultsPath, { recursive: true }, () => {
        clearTimeout(timer)
        timer = setTimeout(() => service.refresh(), 250)
      })
      return () => {
        clearTimeout(timer)
        watcher.close()
      }
    }, 'alex-capabilities: watch results')
  }

  ctx.inject(['connection'], (sctx) => {
    sctx.effect(() => {
      const routes = [
        { path: '/api/alex-capabilities/config', methods: ['GET'], requestBody: 'buffered', fetch: async () => Response.json({ route }) },
        { path: route, methods: ['GET'], requestBody: 'buffered', fetch: async () => Response.json(service.map()) },
        {
          path: `${route}/refresh`,
          methods: ['POST'],
          requestBody: 'buffered',
          fetch: async () => {
            const map = service.refresh()
            return Response.json({ latest_run: map.latest_run, runs: map.runs })
          },
        },
        {
          path: `${route}/stream`,
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async (request) => fetchStream(hub, request, 'map', service.map()),
        },
      ]
      const disposers = routes.map((r) => sctx.connection.fetch.register(r))
      return () => Promise.all(disposers.map((d) => d()))
    }, 'alex-capabilities: routes')
  })

  return service
}
