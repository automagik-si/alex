// Real cross-language E2E test: spawns the compiled Rust `alex app-server` binary via AlexRuntime
// against a local mock OpenAI SSE server and exercises the full unified plugin stack:
//   AlexRuntime (app-server) -> HostClient (0600 UDS + native OpenAI /v1/models, /v1/chat/completions,
//   /v1/responses + /v1/status + /v1/answer-with + /v1/cancel) -> AgentdObserver (protocol v2 TCP)
//   -> AnswerWith -> SessionBridge (stream + workspace tool + live Stop cancel)
//   -> EventWindow -> MindStream -> 5-Lane Trajectory (buildUnfoldTrajectory) -> projectAlexSettings
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { AlexRuntime, CHANNEL_SYMBOL } from '../src/runtime.js'
import { HostClient } from '../src/host-client.js'
import { AgentdObserver } from '../src/observer.js'
import { AnswerWith } from '../src/answer-with.js'
import { SessionBridge } from '../src/bridge.js'
import { loadCatalog } from '../src/catalog.js'
import { EventWindow } from '../src/window.js'
import { MindStream } from '../src/mind.js'
import { loadDefinitions } from '../src/definitions.js'
import { projectAlexSettings } from '../src/settings-service.js'
import { DEFAULT_GROUPS, buildUnfoldTrajectory, filterTurns } from '../src/trajectory/adapter.mjs'
import { stateOf } from '../src/trajectory/status.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = resolve(HERE, '..', '..', '..')

function findAlexBin() {
  const candidates = [
    process.env.ALEX_BIN,
    join(REPO_ROOT, 'target', 'debug', 'alex'),
    join(REPO_ROOT, 'target', 'release', 'alex'),
  ].filter(Boolean)
  for (const p of candidates) {
    if (existsSync(p)) return p
  }
  throw new Error(`compiled alex binary not found; tried: ${candidates.join(', ')}`)
}

function startMockLlmServer() {
  let reqCount = 0
  let cancelNotified = false
  const server = createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/v1/models') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ object: 'list', data: [] }))
      return
    }
    let raw = ''
    req.on('data', (c) => { raw += c })
    req.on('end', () => {
      reqCount++
      const body = JSON.parse(raw || '{}')
      const lastMsg = body.messages?.[body.messages.length - 1]
      const userText = typeof lastMsg?.content === 'string' ? lastMsg.content : ''

      // Slow streaming request for real Stop cancellation test.
      if (userText.includes('SLOW_STREAM_CANCEL')) {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
        const chunk = (delta) => `data: ${JSON.stringify({ id: 'slow-1', object: 'chat.completion.chunk', choices: [{ index: 0, delta, finish_reason: null }] })}\n\n`
        res.write(chunk({ content: 'Starting slow work...' }))
        const timer = setInterval(() => {
          if (res.writableEnded) return clearInterval(timer)
          res.write(chunk({ content: ' tick' }))
        }, 120)
        req.on('close', () => {
          cancelNotified = true
          clearInterval(timer)
        })
        return
      }

      // Workspace tool execution turn (step 1: call `write`, step 2: final answer).
      if (userText.includes('WRITE_ARTIFACT_FILE')) {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
        const tcChunk = {
          id: 'tc-1',
          object: 'chat.completion.chunk',
          choices: [{
            index: 0,
            delta: {
              role: 'assistant',
              reasoning_content: 'Writing the requested proof file.',
              tool_calls: [{
                index: 0,
                id: 'call_write_1',
                type: 'function',
                function: { name: 'write', arguments: JSON.stringify({ path: 'proof.txt', content: 'alex-plugin-e2e-ok\n' }) },
              }],
            },
            finish_reason: null,
          }],
        }
        const doneChunk = {
          id: 'tc-1',
          object: 'chat.completion.chunk',
          choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
          usage: { prompt_tokens: 120, completion_tokens: 24, prompt_tokens_details: { cached_tokens: 60 }, completion_tokens_details: { reasoning_tokens: 10 } },
        }
        res.write(`data: ${JSON.stringify(tcChunk)}\n\n`)
        res.write(`data: ${JSON.stringify(doneChunk)}\n\n`)
        res.write('data: [DONE]\n\n')
        res.end()
        return
      }

      // Normal / post-tool final response.
      const hadTool = body.messages?.some((m) => m.role === 'tool')
      const reply = hadTool ? 'Wrote proof.txt cleanly.' : `Echo from ${body.model}: ${userText.slice(0, 32)}`
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
      const c1 = {
        id: `c-${reqCount}`,
        object: 'chat.completion.chunk',
        choices: [{ index: 0, delta: { role: 'assistant', reasoning_content: 'Checking user prompt.', content: reply.slice(0, 8) }, finish_reason: null }],
      }
      const c2 = {
        id: `c-${reqCount}`,
        object: 'chat.completion.chunk',
        choices: [{ index: 0, delta: { content: reply.slice(8) }, finish_reason: null }],
      }
      const c3 = {
        id: `c-${reqCount}`,
        object: 'chat.completion.chunk',
        choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
        usage: { prompt_tokens: 200, completion_tokens: 18, prompt_tokens_details: { cached_tokens: 150 }, completion_tokens_details: { reasoning_tokens: 6 } },
      }
      res.write(`data: ${JSON.stringify(c1)}\n\n`)
      res.write(`data: ${JSON.stringify(c2)}\n\n`)
      res.write(`data: ${JSON.stringify(c3)}\n\n`)
      res.write('data: [DONE]\n\n')
      res.end()
    })
  })
  return new Promise((resolvePromise) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address()
      resolvePromise({
        url: `http://127.0.0.1:${port}/v1`,
        wasCancelled: () => cancelNotified,
        close: () => new Promise((r) => server.close(() => r())),
      })
    })
  })
}

test('full cross-language E2E against real Rust alex app-server', async () => {
  const alexBin = findAlexBin()
  const mock = await startMockLlmServer()
  const tmp = mkdtempSync(join(tmpdir(), 'alex-plugin-e2e-'))
  const workDir = join(tmp, 'workspace')
  const runtimeDir = join(tmp, 'runtime')

  const prevChannel = globalThis[CHANNEL_SYMBOL]
  delete globalThis[CHANNEL_SYMBOL]

  const runtime = new AlexRuntime({
    alexBin,
    runtimeMode: 'app-server',
    runtimeDir,
    workDir,
    model: 'alex-fast',
    effort: 'low',
    baseUrl: mock.url,
    apiKey: 'test-e2e-dummy-key',
    tools: true,
  })

  const catalog = loadCatalog()
  const win = new EventWindow(catalog)
  const mind = new MindStream()
  let observer = null
  let host = null
  let bridge = null

  try {
    const ch = await runtime.start()
    assert.equal(ch.managed, true)
    assert.equal(ch.mode, 'app-server')
    assert.equal(globalThis[CHANNEL_SYMBOL], ch)

    // 1. Verify fail-closed permissions on runtime dir & UDS/token/observer files.
    assert.equal(statSync(runtimeDir).mode & 0o777, 0o700)
    assert.equal(statSync(ch.tokenFile).mode & 0o777, 0o600)
    assert.equal(statSync(ch.observerFile).mode & 0o777, 0o600)
    assert.equal(statSync(ch.controlSocket).mode & 0o777, 0o600)

    // 2. Attach protocol v2 TCP observer and wait until `attached`.
    const states = []
    let resolveAttached
    const attached = new Promise((r) => { resolveAttached = r })
    win.onChange((change, payload) => {
      if (change === 'added') mind.agentd(payload, { via: 'alex-events observer feed' })
      else if (change === 'updated') mind.agentdPatch(payload)
    })
    observer = new AgentdObserver({
      producer: 'alex-e2e-observer',
      onEnvelope: (env) => {
        win.push(env)
      },
      onState: (state, detail) => {
        states.push({ state, detail })
        mind.setLink(state, detail)
        if (state === 'attached') resolveAttached()
      },
    }).start()
    observer.nudge()
    await Promise.race([
      attached,
      new Promise((_, rej) => setTimeout(() => rej(new Error(`observer never attached; states=${JSON.stringify(states)}`)), 5000)),
    ])

    // 3. Control & native OpenAI endpoints: /health, /v1/models (the model list), /v1/chat/completions, /v1/responses.
    host = new HostClient()
    const health = await host.health()
    assert.equal(health.ok, true)
    assert.equal(health.body.ok, true)
    assert.equal(health.body.runtime_mode, 'app-server')

    const modelsRes = await host.models()
    assert.equal(modelsRes.ok, true)
    const modelIds = modelsRes.body.data.map((m) => m.id)
    for (const id of ['alex', 'alex-eco', 'alex-free', 'alex-fast']) {
      assert.ok(modelIds.includes(id), `expected ${id} in /v1/models`)
    }

    const chatRes = await host.chatCompletions({
      model: 'alex-code',
      messages: [{ role: 'user', content: 'ping chat' }],
    })
    assert.equal(chatRes.ok, true)
    assert.equal(chatRes.body.object, 'chat.completion')
    assert.match(chatRes.body.choices[0].message.content, /Echo from alex-code: ping chat/)
    assert.equal(chatRes.body.choices[0].message.reasoning_content, 'Checking user prompt.')

    const respRes = await host.responses({
      model: 'alex-eco',
      input: 'ping responses',
    })
    assert.equal(respRes.ok, true)
    assert.equal(respRes.body.object, 'response')
    assert.equal(respRes.body.status, 'completed')
    assert.match(respRes.body.output_text, /Echo from alex-eco: ping responses/)

    // 4. AnswerWith model & thinking live switching.
    const aw = new AnswerWith({ host })
    await aw.read()
    const initialMenu = aw.menu()
    assert.equal(initialMenu.entries.find((e) => e.current)?.id, 'alex-fast')
    assert.equal(initialMenu.level, 'low')
    assert.ok(initialMenu.entries.length >= 4)
    const freeEntry = initialMenu.entries.find((e) => e.id === 'alex-free')
    assert.deepEqual(freeEntry.levels.map((l) => l.id), ['off', 'low', 'high'])
    const alexEntry = initialMenu.entries.find((e) => e.id === 'alex')
    assert.deepEqual(alexEntry.levels.map((l) => l.id), ['off', 'low', 'high', 'xhigh'])

    const picked = await aw.pick({ id: 'alex', effort: 'high' })
    assert.equal(picked.afterReply, false)
    assert.equal(aw.menu().entries.find((e) => e.current)?.id, 'alex')
    assert.equal(aw.menu().level, 'high')

    // 5. SessionBridge turn invoking workspace `write` tool & streaming final answer.
    bridge = new SessionBridge({ host }).start()
    bridge.nudge()
    const waitBridge = Date.now() + 5000
    while (bridge.link.state !== 'attached' && Date.now() < waitBridge) {
      await new Promise((r) => setTimeout(r, 25))
    }
    assert.equal(bridge.link.state, 'attached')

    const chunks1 = []
    let final1 = null
    for await (const ev of bridge.run('msg-write-1', 'Please WRITE_ARTIFACT_FILE right now')) {
      if (ev.type === 'delta') chunks1.push(ev.text)
      if (ev.type === 'final') final1 = ev
    }
    assert.equal(final1?.status, 'completed')
    assert.match(chunks1.join(''), /Wrote proof\.txt cleanly\./)
    assert.equal(readFileSync(join(workDir, 'proof.txt'), 'utf8'), 'alex-plugin-e2e-ok\n')

    // 6. Verify live status + telemetry projection!
    const status = await host.status()
    assert.equal(status.ok, true)
    assert.equal(status.body.agent.model, 'alex')
    assert.equal(status.body.agent.thinking, 'high')
    assert.equal(status.body.agent.runtime_mode, 'app-server')
    assert.equal(status.body.agent.authenticated, true)
    assert.ok(status.body.telemetry.turns >= 3)
    assert.ok(status.body.telemetry.prompt_tokens >= 200)
    assert.ok(status.body.telemetry.cached_tokens >= 150)

    const settings = projectAlexSettings({
      host: { ok: true, body: status.body, read_at: Date.now() },
      eventsLink: { state: 'attached' },
      answerWith: aw.menu(),
    })
    const rtSection = settings.sections.find((s) => s.id === 'runtime')
    assert.ok(rtSection.rows.some((r) => r.id === 'runtime_mode' && r.value === 'app-server'))
    const telSection = settings.sections.find((s) => s.id === 'telemetry')
    assert.ok(telSection.rows.some((r) => r.id === 'cached_tokens' && String(r.value).includes('hit')))

    // 7. Real Stop cancellation: abort slow streaming turn -> POST /v1/cancel -> cancelled!
    const ac = new AbortController()
    const chunks2 = []
    let final2 = null
    for await (const ev of bridge.run('msg-slow-cancel-2', 'SLOW_STREAM_CANCEL please', ac.signal)) {
      if (ev.type === 'delta') {
        chunks2.push(ev.text)
        if (chunks2.length === 1) setTimeout(() => ac.abort(), 50)
      }
      if (ev.type === 'final') final2 = ev
    }
    assert.ok(['cancelled', 'stop_unconfirmed'].includes(final2?.status), `expected cancelled on abort, got ${JSON.stringify(final2)}`)
    assert.ok(bridge.stats.cancels >= 1)

    // 8. Verify EventWindow + MindStream + 5-Lane Trajectory built cleanly from live app-server events!
    assert.ok(win.rows.length > 0)
    const mindSnap = mind.snapshot()
    assert.ok(mindSnap.rows.length > 0)
    assert.ok(mindSnap.episodes.length > 0)
    const detail = mind.detail(mindSnap.rows[0].id, loadDefinitions())
    assert.equal(detail.row.id, mindSnap.rows[0].id)

    const epMap = Object.fromEntries(mindSnap.episodes.map((e) => [e.id, e]))
    const traj = buildUnfoldTrajectory({ rows: mindSnap.rows, episodes: epMap })
    assert.ok(traj.turns.length > 0)
    const filtered = filterTurns(traj.turns, new Set(DEFAULT_GROUPS))
    const cells = filtered.flatMap((t) => t.groups.flatMap((g) => g.cells))
    assert.ok(cells.length > 0)
    assert.ok(cells.every((c) => typeof stateOf(c) === 'string'))
  } finally {
    bridge?.stop()
    observer?.stop()
    await runtime.stop()
    if (prevChannel !== undefined) globalThis[CHANNEL_SYMBOL] = prevChannel
    else delete globalThis[CHANNEL_SYMBOL]
    await mock.close()
    assert.equal(existsSync(join(runtimeDir, 'control.sock')), false, 'control.sock should be removed on clean app-server exit')
    assert.equal(existsSync(join(runtimeDir, 'observer.addr')), false, 'observer.addr should be removed on clean app-server exit')
    rmSync(tmp, { recursive: true, force: true })
  }
})
