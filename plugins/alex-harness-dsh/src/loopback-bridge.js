// Optional opt-in Loopback Bridge for Automagik / DSH (absorbed from unfold-bridge-dsh, OFF by default).
//
// When explicitly enabled (`config.bridge.enabled === true` or `ALEX_BRIDGE_ENABLED=1`), exposes
// DSH's own model routes on loopback `127.0.0.1` behind a per-start 32-byte random bearer key
// (published to 0600 endpoint.json) + explicit per-session event subscriptions + draft-only send
// (never sends any message without an explicit user tap over DSH's admitted /api/alex-bridge route).
import { createAssistantMessage } from '@deepseek-ai/dsh-llm'
import { randomBytes, randomUUID } from 'node:crypto'
import { basename } from 'node:path'
import { startBridge, takePort } from './bridge/bridge.js'
import { missingKeys } from './bridge/ready.js'
import { clientRoutes, promptWith } from './bridge/client-routes.js'
import { dshRoutes } from './bridge/dsh-routes.js'
import { endpointFile, removeEndpoint, takeStateDir, writeEndpoint } from './bridge/endpoint-file.js'
import { createWatch } from './bridge/watch.js'

export const VIEW_INJECT = ['sessionController', 'sessions', 'sessionTitle', 'workspaceRegistry', 'connection']
const LIST_TIMEOUT_MS = 10_000
const named = (globalThis[Symbol.for('alex-bridge.named')] ??= { stateDir: null, port: 0 })

function takeNamed(config = {}) {
  const stateDir = config.stateDir || takeStateDir()
  if (stateDir !== undefined && stateDir !== null) named.stateDir = stateDir
  const port = config.port || takePort()
  if (port !== undefined) named.port = port
  return named
}

export function applyLoopbackBridge(ctx, config = {}, env = process.env) {
  const bridgeCfg = config.bridge ?? {}
  const enabled = bridgeCfg.enabled === true || String(env.ALEX_BRIDGE_ENABLED ?? '').trim() === '1'
  if (!enabled) return { enabled: false }

  let routes
  const { stateDir, port } = takeNamed(bridgeCfg)

  ctx.inject(['llm'], (lctx) => {
    lctx.effect(() => {
      const key = randomBytes(32).toString('base64url')
      const file = endpointFile(env, undefined, stateDir)
      let stopped = false
      const running = startBridge({
        llm: lctx.llm,
        key,
        port: port || 0,
        assistant: createAssistantMessage,
        missingKeys: (providers) => missingKeys(lctx, providers),
        log: (line) => lctx.logger?.info?.('alex-bridge: %s', line),
        dsh: () => routes,
      }).then(async (bridge) => {
        if (stopped) return bridge.close().then(() => undefined)
        try {
          writeEndpoint(file, { port: bridge.port, key, pid: process.pid, started: Date.now() })
        } catch (error) {
          await bridge.close()
          throw error
        }
        lctx.logger?.info?.('alex-bridge: serving loopback endpoint on 127.0.0.1:%d', bridge.port)
        return bridge
      }).catch((error) => {
        lctx.logger?.warn?.('alex-bridge: not serving: %s', error?.message ?? error)
      })
      return async () => {
        stopped = true
        const bridge = await running
        removeEndpoint(file, key)
        await bridge?.close()
      }
    }, 'alex-bridge: loopback endpoint')
  })

  ctx.inject?.(VIEW_INJECT, (view) => {
    const log = (line) => view.logger?.info?.('alex-bridge: %s', line)
    const workspace = (sessionId, cwd) => {
      const all = view.workspaceRegistry.list?.() ?? []
      const found = all.find((w) => w.sessionIds?.includes?.(sessionId)) ?? (cwd ? all.find((w) => w.path === cwd) : undefined)
      return found?.title ?? (cwd ? basename(cwd) : '')
    }
    const watch = createWatch({
      names: {
        title: (session, sessionId) => {
          const live = session ?? view.sessions.get(sessionId)
          return live ? view.sessionTitle.get(live)?.title : undefined
        },
        workspace,
      },
      newId: randomUUID,
    })
    const refresh = async () => {
      try {
        watch.listed((await view.sessionController.list({}, AbortSignal.timeout(LIST_TIMEOUT_MS))).items)
      } catch (error) {
        log(`sessions list failed: ${error?.name ?? 'error'}`)
      }
    }
    view.on('session/event', (session, event) => watch.sessionEvent(session, event))
    view.on('agent/status', ({ agent, status }) => watch.agentStatus(agent?.id, status, agent?.session))
    view.on('agent/created', ({ agent }) => watch.agentCreated(agent?.id, agent?.session))
    view.on('agent/request-error', (payload, next) => {
      watch.requestError(payload?.agent?.id, payload?.failure?.code, payload?.agent?.session)
      return next()
    })
    view.effect(() => clientRoutes({
      watch,
      register: (route) => view.connection.fetch.register(route),
      prompt: promptWith(view.sessionController),
      log,
    }), 'alex-bridge: client routes')
    view.effect(() => {
      const served = dshRoutes({ watch, refresh })
      routes = served
      void refresh()
      return () => {
        if (routes === served) routes = undefined
        served.close()
      }
    }, 'alex-bridge: work view')
  })

  return { enabled: true }
}
