// @automagik/alex-harness-dsh: Unified Alex Harness plugin for Automagik / DeepSeek Harness.
//
// Revamped directly from weunfold/unfold@1738ef18 (unfold-dsh-v3.111.0) onto `automagik-si/alex`:
// - Single installable bundle (zero 7-copy SSE / redaction / catalog duplication!)
// - Auto-spawns & supervises local `alex daemon` (protocol v2 TCP observer + 0600 UDS control
//   socket with /submit, /cancel, /answer-with, /v1/status) — works inside ANY normal Automagik
//   instance with zero Unfold Desktop lock-in!
// - Registers the Alex Bot on `@automagik/bots-dsh` (`omniTeam`) with native model/thinking
//   picker (`alex-swarm`, `alex-fast`, `alex-eco`, `alex-vision`, `alex-voice`, `alex-free`, `alex`
//   × `off` / `low` / `high` / `xhigh`), without hijacking any other Automagik Bots!
// - Serves Session + Live View, Events + Presence, Mind (Episodes + Audit + Suggestions),
//   Settings (Live Runtime + TTFT / decode tok/s / KV-Cache Telemetry), and Capabilities.
import Schema from '@deepseek-ai/schemastery'
import { DEFAULTS as SSE } from './src/sse.js'
import { applySession } from './src/session.js'
import { applyEvents } from './src/events.js'
import { applyMind } from './src/mind-service.js'
import { applySettings, HOST_LEASE_MS } from './src/settings-service.js'
import { applyCapabilities } from './src/capabilities.js'
import { applyBot } from './src/bot.js'
import { applyLoopbackBridge } from './src/loopback-bridge.js'

export const name = 'alex-harness'
export const inject = ['agents', 'sessions']

export const Config = Schema.object({
  sessionId: Schema.string().default('alex-root').description('DSH session id owned by the Alex Bot'),
  title: Schema.string().default('Alex Harness').description('Workspace label for the Alex session'),
  binary: Schema.string().description('Optional explicit path to the `alex` CLI binary (auto-discovered on PATH / ~/.local/bin if unset)'),
  runtimeMode: Schema.union(['app-server', 'daemon']).default('app-server').description('Serverless-first ephemeral `app-server` (default) or optional persistent `daemon`'),
  listenAddr: Schema.string().description('Optional loopback HTTP listen address for OpenAI /v1/* SDK access (e.g. 127.0.0.1:0)'),
  workspaceDir: Schema.string().description('Workspace directory for Alex coding tools; defaults to <DSH_HOME>/alex-workspace'),
  runtimeDir: Schema.string().description('0700 runtime directory for alex app-server socket/token/observer; defaults to <DSH_HOME>/alex-runtime'),
  baseUrl: Schema.string().description('Optional override for Alex LLM gateway URL (default: https://llm.automagik.si/v1)'),
  model: Schema.string().description('Optional initial Alex model (default: alex-swarm)'),
  thinking: Schema.string().description('Optional initial thinking level: off | low | high | xhigh (default: high)'),
  enableTools: Schema.boolean().default(true).description('Enable Alex native workspace coding tools'),
  blockOtherSessions: Schema.boolean().default(false).description('Only set true in standalone Alex-only hosts; false lets all other Automagik Bots run normally'),
  route: Schema.string().default('/api/alex-session'),
  eventsRoute: Schema.string().default('/api/alex-events'),
  presenceRoute: Schema.string().default('/api/alex-presence'),
  mindRoute: Schema.string().default('/api/alex-mind'),
  settingsRoute: Schema.string().default('/api/alex-settings'),
  capabilitiesRoute: Schema.string().default('/api/alex-capabilities'),
  eventsLimit: Schema.natural().default(2000),
  mindLimit: Schema.natural().default(1500),
  leaseMs: Schema.natural().default(HOST_LEASE_MS),
  heartbeatMs: Schema.natural().default(5000),
  registry: Schema.string().description('Optional path to capability registry.json (defaults to bundled copy)'),
  results: Schema.string().description('Optional path to alex-bench results directory'),
  watchCapabilities: Schema.boolean().default(false),
  bridge: Schema.object({
    enabled: Schema.boolean().default(false).description('Opt-in loopback OpenAI bridge exposing DSH models + draft-only send (off by default)'),
    stateDir: Schema.string().description('Optional 0700 directory for bridge endpoint.json'),
    port: Schema.natural().default(0).description('Optional fixed loopback port (0 = ephemeral)'),
  }),
  stream: Schema.object({
    maxPendingBytes: Schema.natural().default(SSE.maxPendingBytes),
    maxPendingEvents: Schema.natural().default(SSE.maxPendingEvents),
    drainTimeoutMs: Schema.natural().default(SSE.drainTimeoutMs),
  }),
})

export function apply(ctx, rawConfig = {}, deps = {}) {
  const config = Config(rawConfig ?? {})
  const session = applySession(ctx, config, deps)
  const runtime = session.runtime
  applyEvents(ctx, config, { runtime })
  applyMind(ctx, config, { runtime })
  applySettings(ctx, config)
  applyCapabilities(ctx, config)
  applyBot(ctx, config)
  applyLoopbackBridge(ctx, config, deps.env ?? process.env)
}
