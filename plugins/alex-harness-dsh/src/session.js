// Alex Harness session adapter for Automagik / DSH (revamped from unfold-session-dsh).
//
// Key upgrades over Unfold v3.111.0:
// - Works inside ANY normal Automagik instance (no Unfold Desktop preload required!).
//   Automatically spawns & supervises a private local `alex daemon` when no external
//   channel is present.
// - Coexists cleanly with all other Automagik Bots (`blockOtherSessions` is false by
//   default unless standalone `AUTOMAGIK_HOST=alex` mode is explicitly requested).
// - Real Stop button cancellation (`POST /cancel`) + live `GET /v1/status` telemetry
//   + live `GET/POST /answer-with` model & thinking switcher!
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import * as agentPkg from '@deepseek-ai/dsh-agent'
import * as llm from '@deepseek-ai/dsh-llm'
import { fetchStream, sseHub } from './sse.js'
import { SessionBridge } from './bridge.js'
import { LiveView } from './live.js'
import { HostClient } from './host-client.js'
import { AnswerWith } from './answer-with.js'
import { AlexRuntime } from './runtime.js'

export const VOICE_KEY = 'alex-voice-'
const MAX_VOICE_ITEMS = 64

export const isStandaloneAlexHost = (env = process.env) =>
  [env.AUTOMAGIK_HOST, env.AUTOMAGIK_PRELOAD].some((v) => String(v ?? '').trim().toLowerCase() === 'alex')

export const VOICE_MARKS = {
  cancelled: 'interrupted',
  incomplete: 'may be incomplete',
  unknown: 'outcome unknown',
  stop_unconfirmed: 'stop unconfirmed',
  interrupted: 'interrupted',
}

export function voiceFinalText(final) {
  const said = (final.text ?? '').trim()
  if (final.status === 'completed') return said
  const mark = VOICE_MARKS[final.status] ?? 'failed'
  return said ? `${said} *— ${mark}*` : `*${mark}*`
}

export function finalText(final) {
  if (final.voice) return voiceFinalText(final)
  const said = (final.text ?? '').trim()
  switch (final.status) {
    case 'completed':
      return said
    case 'cancelled':
      return `${said}${said ? '\n\n' : ''}[stopped]`
    case 'interrupted':
      return `${said}${said ? '\n\n' : ''}[interrupted: ${final.detail ?? 'Alex restarted before a result was recorded'}]`
    case 'rejected':
      return `[Alex refused this message: ${final.detail}]`
    case 'stop_unconfirmed':
      return `${said}${said ? '\n\n' : ''}[stopped locally; backend outcome is unknown]`
    case 'incomplete':
      return `${said}${said ? '\n\n' : ''}[possibly incomplete: ${final.detail}]`
    case 'unknown':
      return `${said}${said ? '\n\n' : ''}[outcome unknown: ${final.detail}]`
    case 'not_sent':
      return `[not sent: ${final.detail}]`
    case 'not_seen':
      return `[reply not seen: ${final.detail}]`
    default:
      return `${said}${said ? '\n\n' : ''}[failed: ${final.detail ?? 'no detail'}]`
  }
}

export const fromComposer = (message) =>
  message?.source?.kind === 'user' && typeof message.source.rpcId === 'string' && message.source.rpcId !== ''

export function voiceKeyOf(message) {
  const src = message?.source
  return src?.kind === 'user' && typeof src.rpcId === 'string' && src.rpcId.startsWith(VOICE_KEY) ? src.rpcId : null
}

function textOf(messages) {
  return messages
    .flatMap((m) => (Array.isArray(m.content) ? m.content : []))
    .filter((b) => b?.type === 'text' && typeof b.text === 'string')
    .map((b) => b.text)
    .join('\n')
    .trim()
}

export function voiceUserText(heard) {
  if (!heard || heard.noted) return null
  const said = (heard.text ?? '').trim()
  if (!said) return null
  return `${said}${heard.truncated && !said.endsWith('[…]') ? ' […]' : ''}`
}

export function heardNoteText(n) {
  const said = (n.text ?? '').trim()
  if (!said) return null
  return `${said}${n.truncated && !said.endsWith('[…]') ? ' […]' : ''}`
}

const NOT_COMPOSER = 'this message did not come from the composer, so it was not sent to Alex'
const NOT_SENT_STOPPED = 'the turn was stopped before this message was sent'

export function applySession(ctx, config, deps = {}) {
  const env = deps.env ?? process.env
  const ROOT = config.sessionId || 'alex-root'
  const route = config.route || '/api/alex-session'
  const standalone = isStandaloneAlexHost(env)
  const blockOtherSessions = config.blockOtherSessions === true || standalone
  const workspaceDir = config.workspaceDir || join(env.DSH_HOME || process.cwd(), 'alex-workspace')
  const runtimeDir = config.runtimeDir || join(env.DSH_HOME || process.cwd(), 'alex-runtime')

  const runtime = deps.runtime ?? new AlexRuntime({
    binary: config.binary,
    runtimeMode: config.runtimeMode || 'app-server',
    runtimeDir,
    workspaceDir,
    listenAddr: config.listenAddr,
    baseUrl: config.baseUrl,
    model: config.model,
    thinking: config.thinking,
    enableTools: config.enableTools !== false,
    allowUnauthenticated: config.allowUnauthenticated === true,
    env,
    log: (m) => ctx.logger?.info?.(m),
  })

  const host = deps.host ?? new HostClient()
  const bridge = deps.bridge ?? new SessionBridge({
    host,
    observer: deps.observer,
    log: (m) => ctx.logger?.info?.(m),
  })
  const answerWith = deps.answerWith ?? new AnswerWith({ host, log: (m) => ctx.logger?.info?.(m) })
  const rereadAnswer = () => { void answerWith.read().catch(() => {}) }

  let daemonError = null
  const daemonReady = (async () => {
    try {
      const ch = await runtime.start()
      bridge.nudge()
      rereadAnswer()
      return ch
    } catch (err) {
      daemonError = String(err?.message ?? err)
      ctx.logger?.warn?.('alex-harness: daemon startup failed: %s', daemonError)
      return null
    }
  })()

  ctx.effect(() => () => { void runtime.stop() }, 'alex-harness: managed daemon lifecycle')

  const PROMPT_MS = deps.promptMs ?? 5_000
  const counters = {
    not_composer: 0,
    llm_stream: 0,
    agent_request: 0,
    root_turns: 0,
    blocked_turns: 0,
    bubbles: 0,
    interrupted_bubbles: 0,
    voice_turns: 0,
    voice_notes: 0,
    voice_dropped: 0,
    voice_waiting: 0,
    drains: 0,
    not_sent: 0,
  }
  const revisions = new WeakMap()
  const turns = []

  const voice = { items: new Map(), chain: Promise.resolve(), controller: null }
  const log = (m) => ctx.logger?.info?.(m)
  const warn = (m) => (ctx.logger?.warn ? ctx.logger.warn(m) : log(m))
  const recordVoiceDrop = (item, err) => {
    if (item.state !== 'failed') {
      item.state = 'failed'
      counters.voice_dropped++
    }
    warn(`alex-session: voice item ${item.key} delivery failed (${err?.message ?? err})`)
  }
  const inSession = (agent, key) =>
    agent.inbox?.nextTurn?.some((m) => voiceKeyOf(m) === key) ||
    agent.inbox?.nextStep?.some((m) => voiceKeyOf(m) === key) ||
    agent.session?.snapshotEvents?.().some((e) => e.type === 'user/message' && voiceKeyOf(e.data) === key)

  async function deliver(item) {
    if (item.state !== 'pending' && item.state !== 'waiting') return
    const content = [{ type: 'text', text: item.text }]
    if (voice.controller?.prompt) {
      let timer
      try {
        await Promise.race([
          voice.controller.prompt({ requestId: item.key, sessionId: ROOT, mode: 'queue', content }, AbortSignal.timeout(PROMPT_MS)),
          new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`no answer in ${PROMPT_MS} ms`)), PROMPT_MS) }),
        ])
        item.state = 'queued'
        afterTurn(ctx.agents?.get?.(ROOT))
        return
      } catch (e) {
        log(`alex-session: voice item ${item.key} not queued via Session API (${e?.message ?? e})`)
      } finally {
        clearTimeout(timer)
      }
    }
    const agent = ctx.agents?.get?.(ROOT)
    if (agent) {
      try {
        if (!inSession(agent, item.key)) {
          await agent.followup(llm.createUserMessage({ content, source: { kind: 'user', rpcId: item.key } }))
        }
        item.state = 'queued'
        afterTurn(agent)
      } catch (e) {
        recordVoiceDrop(item, e)
      }
      return
    }
    if (item.state !== 'waiting') counters.voice_waiting++
    item.state = 'waiting'
  }

  function drain(agent) {
    const inbox = agent?.inbox
    if (!inbox || typeof agent.send !== 'function' || typeof inbox.remove !== 'function') return
    if (agent.status !== undefined && agent.status !== 'idle') return
    const target = inbox.nextTurn?.length ? 'next-turn' : inbox.nextStep?.length ? 'next-step' : null
    if (!target) return
    const last = (target === 'next-turn' ? inbox.nextTurn : inbox.nextStep).at(-1)
    if (!inbox.remove(last.id)) return
    counters.drains++
    agent.send(last, target, true)
  }
  const afterTurn = (agent) => {
    if (typeof agent?.whenIdle !== 'function') return
    void agent.whenIdle().then(() => setTimeout(() => drain(agent), 0))
  }
  const flushVoice = () => {
    for (const item of voice.items.values()) {
      if (item.state === 'waiting') {
        voice.chain = voice.chain.then(() => deliver(item)).catch((e) => recordVoiceDrop(item, e))
      }
    }
  }
  function offerVoice(item) {
    if (voice.items.has(item.key)) return
    item.state = 'pending'
    voice.items.set(item.key, item)
    while (voice.items.size > MAX_VOICE_ITEMS) {
      const [k, old] = voice.items.entries().next().value
      if (old.state === 'pending' || old.state === 'waiting') counters.voice_dropped++
      voice.items.delete(k)
    }
    voice.chain = voice.chain.then(() => deliver(item)).catch((e) => recordVoiceDrop(item, e))
  }

  const liveHub = sseHub()
  const live = new LiveView({ onChange: (v, rev) => liveHub.send('live', v, rev) })
  const beat = setInterval(() => { if (liveHub.clients.size) liveHub.send('beat', { at: Date.now() }, live.rev) }, 5000)
  beat.unref?.()
  ctx.effect(() => () => { clearInterval(beat); live.stop(); liveHub.close('unloaded') }, 'alex-session: live view')

  bridge.onChange((kind, data) => {
    if (kind === 'voice-live') live.input(data)
    else if (kind === 'voice-heard') live.input({ type: 'note' })
  })
  bridge.onChange((kind, data) => {
    if (kind === 'voice-opened') {
      offerVoice({ key: `${VOICE_KEY}r-${data.responseId}`, kind: 'reply', responseId: data.responseId, decisionId: data.decisionId, text: data.heard || '…' })
    } else if (kind === 'voice-heard') {
      const text = heardNoteText(data)
      if (text) offerVoice({ key: `${VOICE_KEY}h-${data.key}`.slice(0, 200), kind: 'note', text, note: data })
    }
  })

  ctx.on('agent/created', ({ agent }) => {
    if (agent?.id === ROOT) flushVoice()
  })

  ctx.effect(() => {
    const off = bridge.onChange?.((kind, link) => { if (kind === 'link' && link?.state === 'attached') rereadAnswer() })
    bridge.start()
    rereadAnswer()
    return () => {
      off?.()
      bridge.stop()
    }
  }, 'alex-session: bridge')

  ctx.on('agent/pre-step', async (payload, next) => {
    const { agent } = payload
    if (agent.session?.id !== ROOT && agent.id !== ROOT) {
      const subagent = agent.session?.header?.origin === 'subagent'
      if (blockOtherSessions && !subagent) {
        counters.blocked_turns++
        return { kind: 'reject' }
      }
      return next()
    }
    if (payload.messages.length === 0) return { kind: 'reject' }
    counters.root_turns++
    // Ensure managed daemon finished booting before submitting.
    await daemonReady
    for (const [i, m] of payload.messages.entries()) {
      const key = voiceKeyOf(m)
      const unit = { ...payload, messages: [m] }
      const notComposer = !key && !fromComposer(m)
      if (notComposer) counters.not_composer++
      const stopped = i > 0 && payload.signal?.aborted === true
      const notSent = key ? null : notComposer ? NOT_COMPOSER : stopped ? NOT_SENT_STOPPED : null
      await runTurn(agent, unit, key ? voiceItemFor(key) : null, i + 1, notSent)
    }
    return { kind: 'reject' }
  }, { prepend: true })

  function voiceItemFor(key) {
    const known = voice.items.get(key)
    if (known) return known
    if (key.startsWith(`${VOICE_KEY}r-`)) return { key, kind: 'reply', responseId: key.slice(VOICE_KEY.length + 2), decisionId: null, forgotten: true }
    return { key, kind: 'note', forgotten: true }
  }

  async function runTurn(agent, { messages, turn, signal }, spoken = null, step = 1, notSent = null) {
    const s = agent.session
    const text = spoken ? '' : textOf(messages.filter((m) => !voiceKeyOf(m)))
    const key = spoken ? null : `dsh-${messages[0].id}`
    const shownBefore = !spoken && messages.some((m) => s.snapshotEvents?.().some((e) => e.type === 'user/message' && e.data?.id === m.id))
    if (spoken) {
      counters[spoken.kind === 'reply' ? 'voice_turns' : 'voice_notes']++
      spoken.state = 'shown'
    }
    const record = spoken
      ? { voice: spoken.kind, key: spoken.key, responseId: spoken.responseId ?? null, decisionId: spoken.decisionId ?? null, turn, started: Date.now(), status: 'following', deltas: 0 }
      : { key, commandId: null, turn, chars: text.length, started: Date.now(), status: 'submitting', deltas: 0 }
    turns.push(record)
    if (turns.length > 200) turns.shift()

    const acc = new llm.AssistantStreamAccumulator()
    const asm = new llm.BlockAssembler()
    const attemptId = llm.LlmAttemptId(`${s.id}:alex:${turn}:${key ?? spoken.key}`)
    let index = 0
    let started = false
    const frame = (f) => {
      const r = (revisions.get(agent) ?? 0) + 1
      revisions.set(agent, r)
      agentPkg.emitAgentEvent(ctx, agent, 'agent/assistant-stream', { frame: { ...f, revision: r } })
    }
    const push = (chunk) => {
      const t = acc.push({ time: Date.now(), chunk })
      asm.push(t.chunk)
      frame({ type: 'chunk', attemptId, index: index++, time: t.time, chunk: t.chunk })
    }
    s.append('step/start', { turn, step })
    try {
      if (turn === 1 && step === 1) s.append('system/message', { turn, step, message: llm.createSystemMessage('') }, { surfaceOp: 'append' })
      if (!spoken && !shownBefore) {
        for (const m of messages) s.append('user/message', m, { surfaceOp: 'append' })
        await ctx.sessions.flush?.(s)
      }
      if (spoken?.kind === 'note') {
        s.append('user/message', messages[0], { surfaceOp: 'append' })
        record.status = 'shown'
        record.finished = Date.now()
        return
      }
      if (spoken) {
        const heard = bridge.voiceCommit({ responseId: spoken.responseId })
        record.heard = heard ? { utteranceId: heard.utteranceId, final: heard.final, chars: heard.text.length, adjacent: !!heard.adjacent } : null
        const said = voiceUserText(heard)
        if (said) s.append('user/message', llm.freezeMessage({ ...messages[0], content: [{ type: 'text', text: said }] }), { surfaceOp: 'append' })
      }
      frame({ type: 'start', attemptId, turn, step })
      started = true
      push({ type: 'block-start', index: 0, blockType: 'text' })
      let final = null
      if (notSent) counters.not_sent++
      const events = spoken
        ? bridge.runVoice(spoken.responseId, signal)
        : notSent
          ? (async function* () { yield { type: 'final', status: 'not_sent', text: '', detail: notSent } })()
          : shownBefore
            ? (async function* () { yield { type: 'final', status: 'unknown', text: '', detail: 'this message was handled before the session adapter restarted' } })()
            : bridge.run(key, text, signal)
      for await (const ev of events) {
        if (ev.type === 'admitted') {
          record.status = ev.command?.status
          record.commandId = ev.command?.command_id ?? null
        } else if (ev.type === 'delta') {
          record.deltas++
          push({ type: 'text-delta', index: 0, text: ev.text })
        } else if (ev.type === 'final') {
          final = ev
        }
      }
      record.status = final.status
      record.detail = final.detail ?? null
      record.responseId = final.responseId ?? null
      const body = spoken ? voiceFinalText(final) : finalText(final)
      const liveText = asm.interruptedBlocks().map((b) => b.text ?? '').join('')
      if (body.startsWith(liveText) && body.length > liveText.length) push({ type: 'text-delta', index: 0, text: body.slice(liveText.length) })
      const ok = final.status === 'completed'
      const content = body === '' ? [] : [{ type: 'text', text: body }]
      const modelLabel = answerWith.facts?.answering ?? 'alex-harness'
      if (ok && body !== '') {
        push({ type: 'block-end', index: 0, block: { type: 'text', text: body } })
        push({ type: 'finish', reason: { kind: 'stop' } })
      }
      const ev = content.length
        ? s.append(
            'assistant/message',
            {
              turn,
              step,
              stream: [...acc.snapshot()],
              message: llm.createAssistantMessage({ content, source: { provider: 'alex-harness', model: modelLabel } }),
              ...(ok ? {} : { interrupted: true }),
            },
            { surfaceOp: 'append' },
          )
        : s.append('assistant/attempt', { turn, step, stream: [...acc.snapshot()] })
      counters.bubbles += content.length ? 1 : 0
      if (!ok) counters.interrupted_bubbles++
      frame({ type: 'end', attemptId, index, outcome: { kind: 'committed', eventType: ev.type, seq: ev.seq } })
      record.finished = Date.now()
      rereadAnswer()
    } catch (e) {
      record.status = 'error'
      record.detail = String(e?.message ?? e)
      if (started) frame({ type: 'end', attemptId, index, outcome: { kind: 'abandoned' } })
      throw e
    } finally {
      afterTurn(agent)
      s.append('step/end', { turn, step })
      await ctx.sessions.flush?.(s)
    }
  }

  ctx.inject(['sessionController'], (sctx) => {
    sctx.effect(() => {
      voice.controller = sctx.sessionController
      flushVoice()
      return () => { voice.controller = null }
    }, 'alex-session: voice delivery')
  })

  let resolveRoot, rejectRoot
  const ready = new Promise((resolve, reject) => { resolveRoot = resolve; rejectRoot = reject })
  void ready.catch(() => {})
  let rootStopped = false
  ctx.effect(() => () => {
    rootStopped = true
    rejectRoot(new Error('alex-session: unloaded before root session preparation completed'))
  }, 'alex-session: root lifecycle')

  ctx.inject(['sessionController', 'workspaceRegistry'], (sctx) => {
    sctx.effect(() => {
      let active = true
      const stopped = () => rootStopped || !active
      void (async () => {
        try {
          const known = await sctx.get('sessionPersistence')?.stat?.(ROOT)
          if (stopped()) return
          if (known) { resolveRoot(); return }
          mkdirSync(workspaceDir, { recursive: true })
          const ws = await sctx.workspaceRegistry.create(workspaceDir, config.title || 'Alex Harness')
          if (stopped()) return
          await sctx.sessionController.create({ sessionId: ROOT, workspaceId: ws.id })
          if (stopped()) return
          resolveRoot()
        } catch (e) {
          if (stopped()) return
          ctx.logger?.warn?.(`alex-session: could not prepare root session: ${e?.message ?? e}`)
          rejectRoot(e)
        }
      })()
      return () => {
        active = false
        rejectRoot(new Error('alex-session: dependencies unloaded'))
      }
    }, 'alex-session: root session')
  })

  const service = {
    sessionId: ROOT,
    standalone,
    ready,
    runtime,
    daemonReady,
    host,
    bridge,
    answerWith,
    counters,
    turns,
    live,
    liveHub,
    async status() {
      const caps = ctx.get?.('alexCapabilities')?.map?.()
      const ownerRes = await host.status().catch(() => ({ status: 0, body: {} }))
      const owner = ownerRes.status === 200
        ? ownerRes.body
        : { unavailable: daemonError ?? 'Alex daemon is starting or not reachable' }
      return {
        session: { dsh_session_id: ROOT, adapter_link: { ...bridge.link }, stats: { ...bridge.stats } },
        owner,
        answer_with: answerWith.menu() ?? null,
        candidate: caps ? (caps.latest_measured_candidate ?? null) : { unavailable: 'capability map not loaded' },
        dsh: { model_calls: { llm_stream: counters.llm_stream, agent_request: counters.agent_request }, ...counters },
        voice: { ...bridge.voiceStats, transcripts: { ...bridge.ledger.stats }, open: bridge.voiceTracks.size, items: voice.items.size },
        live: { view: live.published(), rev: live.rev, clients: liveHub.clients.size },
        turns: turns.slice(-20),
      }
    },
  }

  ctx.effect(() => ctx.provide('alexSession', service), 'alex-session: service')

  ctx.inject(['connection'], (sctx) => {
    sctx.effect(() => {
      const routes = [
        {
          path: '/api/alex-session/config',
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async () => Response.json({ enabled: true, standalone, sessionId: ROOT, route }),
        },
        {
          path: `${route}/live`,
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async (request) => fetchStream(liveHub, request, 'snapshot', live.published(), live.rev),
        },
        {
          path: `${route}/status`,
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async () => Response.json(await service.status()),
        },
        {
          path: `${route}/answer-with`,
          methods: ['GET', 'POST'],
          requestBody: 'buffered',
          fetch: async (request) => {
            if (request.method === 'GET') {
              await answerWith.read().catch(() => {})
              return Response.json({ menu: answerWith.menu() ?? null, facts: answerWith.facts })
            }
            try {
              const body = await request.json()
              const res = await answerWith.pick({ id: body?.id ?? body?.choice, effort: body?.effort, ack: body?.ack })
              return Response.json({ ok: true, ...res, menu: answerWith.menu() ?? null })
            } catch (err) {
              return Response.json({ ok: false, error: String(err?.message ?? err) }, { status: 400 })
            }
          },
        },
        {
          path: `${route}/v1/models`,
          methods: ['GET'],
          requestBody: 'buffered',
          fetch: async () => {
            const r = await host.models()
            return Response.json(r.body, { status: r.status || 503 })
          },
        },
        {
          path: `${route}/v1/chat/completions`,
          methods: ['POST'],
          requestBody: 'buffered',
          fetch: async (request) => {
            try {
              const body = await request.json()
              const r = await host.chatCompletions(body)
              return Response.json(r.body, { status: r.status || 503 })
            } catch (err) {
              return Response.json({ error: { message: String(err?.message ?? err), type: 'invalid_request_error' } }, { status: 400 })
            }
          },
        },
        {
          path: `${route}/v1/responses`,
          methods: ['POST'],
          requestBody: 'buffered',
          fetch: async (request) => {
            try {
              const body = await request.json()
              const r = await host.responses(body)
              return Response.json(r.body, { status: r.status || 503 })
            } catch (err) {
              return Response.json({ error: { message: String(err?.message ?? err), type: 'invalid_request_error' } }, { status: 400 })
            }
          },
        },
        {
          path: `${route}/cancel`,
          methods: ['POST'],
          requestBody: 'buffered',
          fetch: async () => {
            const r = await host.cancel()
            return Response.json(r.body, { status: r.status || 503 })
          },
        },
        {
          path: `${route}/call`,
          methods: ['GET', 'POST'],
          requestBody: 'buffered',
          fetch: async (request) => request.method === 'GET'
            ? Response.json({ unavailable: 'voice calls require alex-voice audio devices', at: Date.now() })
            : Response.json({ error: 'voice calls require alex-voice audio devices' }, { status: 503 }),
        },
        {
          path: `${route}/mute`,
          methods: ['POST'],
          requestBody: 'buffered',
          fetch: async () => Response.json({ error: 'mute requires an active voice call' }, { status: 503 }),
        },
      ]
      const disposers = routes.map((r) => sctx.connection.fetch.register(r))
      return () => Promise.all(disposers.map((d) => d()))
    }, 'alex-session: routes')
  })

  return service
}
