// Tests for Alex Bot registration (alex.json one-time record, ordinary vs AUTOMAGIK_HOST=alex,
// botModels + role hooks, keepAdoptedSession), opt-in Loopback Bridge, deduplicated EventWindow
// redaction, Capabilities scorecard, and client.js build parity.
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { ALEX_BOT_KIND, ALEX_SESSION_ID, installAlexBot } from '../src/bot.js'
import { loadCatalog } from '../src/catalog.js'
import { EventWindow } from '../src/window.js'
import { computeMap, loadRegistry } from '../src/capmap.js'
import { applyLoopbackBridge } from '../src/loopback-bridge.js'
import { applySession } from '../src/session.js'
import { projectionDefinition } from '../src/projection.js'
import { createWatch } from '../src/bridge/watch.js'
import { bundleClient } from '../scripts/build-client.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const PLUGIN_ROOT = join(HERE, '..')

function makeMockTeam(home, { mainExists = true, session } = {}) {
  const created = []
  const kept = []
  const disposers = []
  const modelHooks = new Map()
  const roleHooks = []
  const bots = mainExists ? { 'main-1': { id: 'main-1', kind: 'omni', name: 'Main' } } : {}
  const state = { bots, mainBotIds: mainExists ? ['main-1'] : [] }

  const ctx = {
    get: (k) => (k === 'alexSession' ? session : undefined),
    effect: (fn) => {
      const d = fn()
      if (typeof d === 'function') disposers.push(d)
    },
  }
  const team = {
    home,
    state,
    async load() {},
    readOnly() { return undefined },
    async bootstrap() {},
    botOf: (id) => state.bots[id],
    findBot: (name) => Object.values(state.bots).find((b) => b.name === name),
    async createBot(spec) {
      const bot = { id: spec.existingSessionId ?? `bot-${created.length + 1}`, ...spec }
      created.push(bot)
      state.bots[bot.id] = bot
      if (spec.main) state.mainBotIds.push(bot.id)
      return bot
    },
    async keepAdoptedSession(id) { kept.push(id) },
    hooks: {
      role(spec) {
        roleHooks.push(spec)
        return () => {}
      },
      botModels(kind, handler) {
        modelHooks.set(kind, handler)
        return () => modelHooks.delete(kind)
      },
    },
  }
  const rt = Object.assign(Object.create(team), { ctx })
  return { rt, team, created, kept, modelHooks, roleHooks, disposers }
}

test('installAlexBot creates Alex as main:false beside Main Bot, writes alex.json once, and registers botModels + role hooks', async () => {
  const home = mkdtempSync(join(tmpdir(), 'alex-bot-test-'))
  try {
    const picked = []
    const session = {
      sessionId: ALEX_SESSION_ID,
      ready: Promise.resolve(),
      answerWith: {
        menu: () => ({ current: 'alex-swarm', level: 'high', entries: [{ id: 'alex-swarm', label: 'Alex Swarm', current: true, levels: [{ id: 'high', name: 'High' }] }] }),
        pick: async (choice) => { picked.push(choice); return { ok: true } },
        read: async () => ({ current: 'alex-swarm' }),
      },
    }
    const { rt, team, created, modelHooks, roleHooks, disposers } = makeMockTeam(home, { mainExists: true, session })
    installAlexBot(rt, team, {})
    const bot = await rt.alexReady

    assert.equal(created.length, 1)
    assert.equal(bot.kind, ALEX_BOT_KIND)
    assert.equal(bot.main, false)
    assert.equal(bot.pickModel, false)
    assert.equal(bot.existingSessionId, ALEX_SESSION_ID)
    assert.equal(bot.role, 'Alex, inside DSH')
    assert.equal(existsSync(join(home, 'alex.json')), true)
    assert.equal(JSON.parse(readFileSync(join(home, 'alex.json'), 'utf8')).alexCreated, true)
    assert.equal(roleHooks.length, 1)
    assert.equal(roleHooks[0].id, 'alex')
    assert.equal(typeof roleHooks[0].prompt, 'string')
    assert.ok(roleHooks[0].prompt.includes('Alex'))
    assert.equal(roleHooks[0].instructions, undefined)
    assert.equal(modelHooks.has('alex'), true)
    assert.equal(modelHooks.get('alex').snapshot().current, 'alex-swarm')
    await modelHooks.get('alex').pick(bot, { id: 'alex-fast', effort: 'low' })
    assert.deepEqual(picked, [{ id: 'alex-fast', effort: 'low' }])

    // If user deletes Alex Bot, alex.json prevents recreation on next boot.
    delete team.state.bots[bot.id]
    const recreated = await rt.ensureAlex()
    assert.equal(recreated, undefined)
    assert.equal(created.length, 1)

    for (const d of disposers) d()
    assert.equal(modelHooks.has('alex'), false)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('installAlexBot leads as mainBotMaker only under AUTOMAGIK_HOST=alex', async () => {
  const home = mkdtempSync(join(tmpdir(), 'alex-bot-lead-'))
  try {
    const session = { sessionId: ALEX_SESSION_ID, ready: Promise.resolve() }
    const { rt, team, created } = makeMockTeam(home, { mainExists: false, session })
    installAlexBot(rt, team, { AUTOMAGIK_HOST: 'alex' })
    assert.equal(typeof team.mainBotMaker, 'function')
    const bot = await rt.alexReady
    assert.equal(created.length, 1)
    assert.equal(bot.main, true)
    assert.equal(bot.existingSessionId, ALEX_SESSION_ID)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('applyLoopbackBridge is strictly opt-in (off by default) and createWatch enforces draft-only send', () => {
  const res = applyLoopbackBridge({ inject: () => { throw new Error('must not inject when disabled') } }, {}, {})
  assert.deepEqual(res, { enabled: false })

  let idSeq = 0
  const watch = createWatch({ newId: () => `conn-${++idSeq}` })
  watch.listed([{ sessionId: 's1', cwd: '/tmp/demo' }])
  const { conn_id } = watch.connect([{
    id: 'sub-1',
    match: { session_ids: ['s1'] },
    kinds: ['status', 'turn_done'],
    added_by: 'alex',
  }])
  const draft = watch.register({
    conn_id,
    generation: 1,
    effect_id: 'eff-draft-1',
    token: '0123456789abcdef-draft-token',
    session_id: 's1',
    text: 'Draft reply awaiting user tap',
  })
  assert.equal(draft.effect_id, 'eff-draft-1')
  assert.equal(draft.session_id, 's1')
})

test('EventWindow redacts credentials split across streaming agent_delta chunks via shared redact.js', () => {
  const catalog = loadCatalog()
  const win = new EventWindow(catalog)
  const secret = ['sk-', 'proj-', 'AbCdEf1234567890XyZ987654'].join('')
  let seq = 0
  for (const part of ['Here is ', secret.slice(0, 9), secret.slice(9, 18), secret.slice(18), ' end.']) {
    win.push({
      v: 2,
      id: `d:${++seq}`,
      producer: 'alex-app-server',
      seq,
      t_ns: seq * 1000,
      source: 'guest',
      kind: 'agent_delta',
      response_id: 'r-secret',
      text: part,
    })
  }
  assert.equal(win.rows.length, 1)
  assert.doesNotMatch(win.rows[0].text, /AbCdEf1234567890XyZ987654/)
  assert.match(win.rows[0].text, /\[redacted\]/)
  assert.match(win.rows[0].text, /end\./)
})

test('capabilities registry loads cleanly into computeMap', () => {
  const reg = loadRegistry(join(PLUGIN_ROOT, 'capabilities', 'registry.json'))
  const map = computeMap(reg, [])
  assert.ok(map && typeof map === 'object')
  assert.equal(map.runs, 0)
})

test('committed client.js matches fresh esbuild output', async () => {
  const committed = readFileSync(join(PLUGIN_ROOT, 'client.js'), 'utf8')
  const fresh = await bundleClient()
  assert.equal(committed, fresh)
})

test('applySession logs and counts dropped voice items when agent.followup fails', async () => {
  const warnings = []
  const listeners = []
  const disposers = []
  const fakeAgent = {
    inbox: { nextTurn: [], nextStep: [] },
    session: { snapshotEvents: () => [] },
    async followup() {
      throw new Error('followup channel closed')
    },
  }
  const ctx = {
    logger: {
      info: () => {},
      warn: (m) => warnings.push(String(m)),
    },
    agents: new Map([['alex-root', fakeAgent]]),
    effect: (fn) => {
      const d = fn()
      if (typeof d === 'function') disposers.push(d)
    },
    on: () => {},
    inject: () => {},
    provide: () => () => {},
    get: () => undefined,
  }
  const bridge = {
    onChange: (cb) => {
      listeners.push(cb)
      return () => {}
    },
    start: () => {},
    stop: () => {},
    nudge: () => {},
    link: {},
    stats: {},
    voiceStats: {},
    ledger: { stats: {} },
    voiceTracks: new Map(),
  }
  const svc = applySession(
    ctx,
    { sessionId: 'alex-root' },
    {
      runtime: { start: async () => null, stop: async () => {} },
      host: { status: async () => ({ status: 503, body: {} }) },
      answerWith: { read: async () => null, menu: () => null, facts: null },
      bridge,
    },
  )
  try {
    for (const cb of listeners) {
      cb('voice-opened', { responseId: 'resp-1', decisionId: 'dec-1', heard: 'hello alex' })
    }
    await new Promise((r) => setTimeout(r, 50))
    assert.equal(svc.counters.voice_dropped, 1)
    assert.ok(
      warnings.some((w) => w.includes('followup channel closed')),
      `expected followup failure warning, got: ${JSON.stringify(warnings)}`,
    )
  } finally {
    for (const d of disposers) d()
  }
})

test('HostClient.mountsStatus reads redacted GET /v1/mounts/status and exposes no mount mutation methods', async () => {
  const { HostClient } = await import('../src/host-client.js')
  const http = await import('node:http')
  const { mkdtempSync, rmSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')

  assert.equal(typeof HostClient.prototype.mountsStatus, 'function')
  assert.equal(HostClient.prototype.mount, undefined)
  assert.equal(HostClient.prototype.unmount, undefined)
  assert.equal(HostClient.prototype.reloadMount, undefined)

  const dir = mkdtempSync(join(tmpdir(), 'alex-dsh-mounts-'))
  const sock = join(dir, 'control.sock')
  const seen = []
  const srv = http.createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, auth: req.headers.authorization })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(
      JSON.stringify({
        schema: 'alex.mount.v1',
        active_generation: 3,
        shadow_mode: false,
        mount_count: 1,
        egress_guard_active: true,
        mounts: [
          {
            id: 'sample-plugin',
            organ_id: 'sample-organ',
            publisher: 'sample-pub',
            release_sequence: 3,
            generation: 3,
            alive: true,
            draining: false,
            capabilities: ['tools', 'egress_guard'],
            tool_count: 2,
            route_count: 1,
            subject_count: 1,
            worker_count: 1,
            inflight: 0,
          },
        ],
      }),
    )
  })
  await new Promise((resolve) => srv.listen(sock, resolve))
  try {
    const client = new HostClient({ channel: () => ({ socket: sock, token: 'tok-test' }) })
    const res = await client.mountsStatus()
    assert.equal(res.ok, true)
    assert.equal(res.status, 200)
    assert.equal(res.body.schema, 'alex.mount.v1')
    assert.equal(res.body.active_generation, 3)
    assert.equal(res.body.egress_guard_active, true)
    assert.equal(res.body.mounts.length, 1)
    assert.deepEqual(seen, [{ method: 'GET', url: '/v1/mounts/status', auth: 'Bearer tok-test' }])
  } finally {
    await new Promise((resolve) => srv.close(resolve))
    rmSync(dir, { recursive: true, force: true })
  }
})

test('projectionDefinition and package engines satisfy DSH 0.3.0-rc.1 contract', () => {
  const pkg = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'package.json'), 'utf8'))
  assert.equal(pkg.engines?.dsh, '>=0.3.0-rc.1 <0.4.0-0')

  const def = projectionDefinition({ catalog: loadCatalog() })
  assert.equal(typeof def.key, 'string')
  assert.equal(Number.isSafeInteger(def.stateVersion) && def.stateVersion >= 0, true)
  const initial = def.init()
  assert.deepEqual(def.stateSchema.parse(initial), initial)
  assert.deepEqual(def.wire.viewSchema.parse(def.wire.view(initial)), initial)
  // Uninterested events must return the exact same state reference (DSH 0.3.0-rc.1 invariant).
  assert.equal(def.apply(initial, { type: 'other/event', data: {} }), initial)
})
