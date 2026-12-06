// SessionBridge: connects Automagik DSH's Alex session to `alex daemon` via
// HostClient (UDS control socket) + AgentdObserver (protocol v2 NDJSON TCP stream).
//
// Improvements over Unfold v3.111.0:
// - Real Stop button cancellation (`POST /cancel`) instead of local-only stop deadline!
// - `nudge()` support so observers connect immediately when managed `alex daemon` boots!
// - Clean support for both standalone and normal Automagik instances.
import { AgentdObserver, readObserverFile } from './observer.js'
import { readChannel, refusedText, validTurnId } from './host-client.js'
import { Ring, VoiceLedger } from './voice.js'

const TERMINAL = new Set(['completed', 'cancelled', 'failed', 'interrupted', 'rejected'])
const EARLY_MAX = 512
const SENT_MAX = 1024

const NOT_REACHED = {
  no_channel: 'Alex daemon is starting or not running yet',
  no_session: 'Alex daemon has not announced its session id yet',
  unreachable: 'Alex daemon control socket is not reachable',
  peer: 'Alex daemon refused this peer connection',
  closed: 'Alex daemon closed the control connection before reading the request',
}
const UNKNOWN = {
  transport: 'the connection to Alex daemon failed after the message was written',
  unreadable: 'Alex daemon answered 200 in an unexpected format',
  too_large: 'Alex daemon answer exceeded the size cap',
}

const sleep = (ms, signal) =>
  new Promise((resolve) => {
    if (signal?.aborted) return resolve()
    const t = setTimeout(resolve, ms)
    signal?.addEventListener('abort', () => { clearTimeout(t); resolve() }, { once: true })
  })

export class Track {
  constructor(commandId) {
    this.commandId = commandId
    this.responseId = null
    this.text = ''
    this.queue = []
    this.final = null
    this.acked = false
    this.gap = false
    this.terminalSeen = null
    this.wake = null
  }

  push(ev) {
    this.queue.push(ev)
    this.wake?.()
  }

  finish(final) {
    if (this.final) return
    this.final = final
    this.wake?.()
  }

  next() {
    if (this.queue.length || this.final || this.terminalSeen) return Promise.resolve()
    return new Promise((resolve) => { this.wake = () => { this.wake = null; resolve() } })
  }
}

export class SessionBridge {
  constructor({ host, log = () => {}, observer, address, timing = {} } = {}) {
    this.host = host
    this.log = log
    this.timing = {
      stopMs: 5000,
      typedIdleMs: 180_000,
      gapWaitMs: 12_750,
      voiceIdleMs: 30_000,
      voiceGapWaitMs: 12_750,
      voiceOpen: 16,
      ...timing,
    }
    this.tracks = new Map()
    this.submitting = new Set()
    this.byResponse = new Map()
    this.early = []
    this.sent = new Map()
    this.link = { state: 'idle', boot_id: null, session_id: null, command_generation: null, backend: null, attaches: 0 }
    this.stats = { submits: 0, admissions: 0, not_sent: 0, rejected: 0, unknown: 0, already_handled: 0, early_adopted: 0, gaps: 0, cancels: 0 }
    this.voiceTracks = new Map()
    this.voiceDecisions = new Map()
    this.voiceSeen = new Ring(256)
    this.voiceStats = { decisions: 0, opened: 0, duplicates: 0, unattributed: 0, superseded: 0, evicted: 0, incomplete: 0 }
    this.liveSeen = new Ring(512)
    this.ledger = new VoiceLedger({ timing: timing.voice, onNote: (n) => this.emit('voice-heard', n) })
    this.observer = observer ?? null
    this.address = address ?? (() => readObserverFile(readChannel()?.observerFile))
    this.listeners = new Set()
    this.unloaded = new Promise((resolve) => { this.unload = resolve })
  }

  start() {
    this.observer ??= new AgentdObserver({
      address: this.address,
      producer: `alex-session-${Date.now().toString(16)}-${process.pid}`,
      onEnvelope: (env) => this.ingest(env),
      onState: (state, detail) => this.onLink(state, detail),
    })
    this.observer.start()
    return this
  }

  nudge() {
    this.observer?.nudge?.()
  }

  stop() {
    this.observer?.stop()
    this.ledger.stop()
    for (const t of [...this.submitting, ...this.tracks.values(), ...this.voiceTracks.values()]) {
      t.finish({ status: 'unknown', text: t.text, detail: 'the Alex session adapter was unloaded before a result arrived', voice: t.voice })
    }
    this.unload()
  }

  onChange(fn) {
    this.listeners.add(fn)
    return () => this.listeners.delete(fn)
  }

  emit(kind, data) {
    for (const fn of this.listeners) fn(kind, data)
  }

  onLink(state, detail) {
    const was = this.link.state
    this.link.state = state
    this.link.detail = detail ?? null
    const typed = [...this.submitting, ...this.tracks.values()]
    if (state === 'attached') {
      this.link.attaches++
      for (const t of typed) {
        if (t.final) continue
        if (!t.gap) this.stats.gaps++
        t.gap = true
        t.lastEventAt = Date.now()
        t.wake?.()
      }
      for (const t of this.voiceTracks.values()) {
        if (t.final) continue
        if (!t.gap) this.stats.gaps++
        t.gap = true
        t.gapDeadline = Date.now() + this.timing.voiceGapWaitMs
        t.wake?.()
      }
    } else if (was === 'attached') {
      for (const t of typed) if (!t.final) t.gap = true
      for (const t of this.voiceTracks.values()) {
        if (t.final) continue
        t.gap = true
        t.gapDeadline = Date.now() + this.timing.voiceGapWaitMs
      }
    }
    this.emit('link', { ...this.link })
  }

  ingest(env) {
    switch (env.kind) {
      case 'hello':
        this.link.boot_id = env.boot_id
        this.link.session_id = env.instance?.session_id ?? null
        this.link.command_generation = env.command_generation ?? null
        this.link.backend = env.backend ?? null
        break
      case 'command_admitted': {
        this.link.command_generation = Math.max(this.link.command_generation ?? 0, env.generation)
        const t = this.tracks.get(env.command_id)
        if (!t) {
          this.keepEarly(env)
          break
        }
        this.adopt(t, env)
        break
      }
      case 'decision':
        if (typeof env.policy === 'string' && env.policy.startsWith('provider:') && env.id) {
          this.voiceStats.decisions++
          this.voiceDecisions.set(env.id, { decisionId: env.decision_id ?? null, utteranceId: env.utterance_id ?? null, policy: env.policy })
          if (this.voiceDecisions.size > 64) this.voiceDecisions.delete(this.voiceDecisions.keys().next().value)
        }
        break
      case 'response_started': {
        const t = this.tracks.get(env.request_id)
        if (!t) {
          this.keepEarly(env)
          this.openVoice(env)
          break
        }
        t.responseId = env.response_id
        t.lastEventAt = Date.now()
        this.byResponse.set(env.response_id, t)
        break
      }
      case 'agent_delta': {
        const t = this.byResponse.get(env.response_id)
        if (!t) this.keepEarly(env)
        if (!t || t.final) break
        if (t.voice && this.replayed(t, env)) break
        t.text += env.text
        t.lastEventAt = Date.now()
        t.push({ type: 'delta', text: env.text })
        break
      }
      case 'agent_done': {
        const t = this.byResponse.get(env.response_id)
        if (!t) this.keepEarly(env)
        if (!t || t.final) break
        t.terminalSeen = { status: env.status, responseId: env.response_id }
        if (t.voice && !t.gap) t.finish({ status: env.status, text: t.text, responseId: env.response_id, voice: t.voice })
        t.wake?.()
        break
      }
      case 'provider_signal': {
        const t = env.response_id ? this.voiceTracks.get(env.response_id) : null
        if (t && !t.final) t.voice.signals.push(env.signal)
        const speech = env.signal === 'voice_activity_start' || env.signal === 'voice_activity_end'
        if (speech && (!env.id || this.liveSeen.add(env.id))) {
          if (env.signal === 'voice_activity_start') this.ledger.voiceStart()
          this.emit('voice-live', { type: env.signal === 'voice_activity_start' ? 'speech-start' : 'speech-end', responseId: env.response_id ?? null })
        }
        break
      }
      case 'input_transcript':
        if (this.ledger.transcript(env) === true) this.emit('voice-live', { type: 'heard', text: this.ledger.heardText() })
        break
      default:
    }
  }

  adopt(t, c) {
    if (c.response_id && !t.responseId) {
      t.responseId = c.response_id
      this.byResponse.set(c.response_id, t)
    }
    if (TERMINAL.has(c.status) && c.status !== 'completed') {
      t.finish({ status: c.status, text: t.text, detail: c.detail ?? null, responseId: c.response_id ?? t.responseId })
    }
  }

  keepEarly(env) {
    this.early.push(env)
    if (this.early.length > EARLY_MAX) this.early.shift()
  }

  adoptEarly(t) {
    const responses = new Set()
    const mine = []
    this.early = this.early.filter((env) => {
      const own =
        env.kind === 'command_admitted' ? env.command_id === t.commandId
          : env.kind === 'response_started' ? env.request_id === t.commandId
            : responses.has(env.response_id)
      if (own && env.kind === 'response_started') responses.add(env.response_id)
      if (own) mine.push(env)
      return !own
    })
    this.stats.early_adopted += mine.length
    for (const env of mine) this.ingest(env)
  }

  openVoice(env) {
    const rid = env.response_id
    if (typeof rid !== 'string') return
    const decision = env.cause ? this.voiceDecisions.get(env.cause) : undefined
    const utteranceId = env.utterance_id ?? decision?.utteranceId ?? null
    if (!decision && !env.utterance_id) {
      this.voiceStats.unattributed++
      return
    }
    if (this.voiceTracks.has(rid) || !this.voiceSeen.add(rid)) {
      this.voiceStats.duplicates++
      return
    }
    for (const o of this.voiceTracks.values()) {
      if (o.final || o.terminalSeen) continue
      this.voiceStats.superseded++
      o.superseded = true
      o.wake?.()
    }
    const t = new Track(`voice:${rid}`)
    t.responseId = rid
    t.lastEventAt = Date.now()
    t.voice = { responseId: rid, decisionId: decision?.decisionId ?? null, decisionEvent: env.cause ?? null, utteranceId, policy: decision?.policy ?? null, requestId: env.request_id ?? null, signals: [] }
    this.voiceTracks.set(rid, t)
    this.byResponse.set(rid, t)
    this.voiceStats.opened++
    this.ledger.pin({ responseId: rid, utteranceId })
    while (this.voiceTracks.size > this.timing.voiceOpen) {
      const [oldId, old] = this.voiceTracks.entries().next().value
      old.finish({ status: 'unknown', text: old.text, detail: 'too many spoken replies were open at once', voice: old.voice })
      this.dropVoice(oldId)
      this.voiceStats.evicted++
    }
    this.emit('voice-opened', { ...t.voice, heard: this.ledger.peek(rid) })
    this.emit('voice-live', { type: 'reply', responseId: rid })
  }

  replayed(t, env) {
    if (typeof env.producer !== 'string' || !Number.isInteger(env.seq)) return false
    t.lastSeq ??= new Map()
    if (env.seq <= (t.lastSeq.get(env.producer) ?? -1)) {
      this.voiceStats.duplicates++
      return true
    }
    t.lastSeq.set(env.producer, env.seq)
    return false
  }

  dropVoice(rid) {
    const t = this.voiceTracks.get(rid)
    this.voiceTracks.delete(rid)
    if (t && this.byResponse.get(rid) === t) this.byResponse.delete(rid)
  }

  reconcileVoice(t) {
    if (t.closed || t.final) return
    this.voiceStats.incomplete++
    const end = t.terminalSeen?.status ?? null
    t.finish({
      status: 'incomplete',
      text: t.text,
      detail: end
        ? `the live stream had a gap; the reply ended (${end}), so this text may be incomplete`
        : 'the live stream had a gap and the end of this spoken reply was not seen',
      responseId: t.responseId,
      voice: t.voice,
    })
  }

  async *runVoice(responseId, signal) {
    const t = this.voiceTracks.get(responseId)
    if (!t || t.following) {
      yield { type: 'final', status: 'unknown', text: '', detail: t ? 'this spoken reply is already shown' : 'this spoken reply is no longer followed', voice: t?.voice ?? { responseId } }
      return
    }
    t.following = true
    let stopDeadline = null
    let hitDeadline
    const deadline = new Promise((resolve) => { hitDeadline = resolve })
    const stopNow = () => {
      if (stopDeadline !== null) return
      stopDeadline = Date.now() + this.timing.stopMs
      setTimeout(hitDeadline, this.timing.stopMs)
      if (typeof this.host?.cancel === 'function') {
        this.stats.cancels++
        void this.host.cancel({ responseId }).catch(() => {})
      }
      t.wake?.()
    }
    const STOPPED = Symbol('stopped')
    const raced = (p) => Promise.race([p, deadline.then(() => STOPPED), this.unloaded.then(() => STOPPED)])
    const unconfirmed = () =>
      t.finish({ status: 'stop_unconfirmed', text: t.text, detail: 'local stop requested; no backend terminal within the stop deadline', responseId, voice: t.voice })
    const onAbort = () => stopNow()
    signal?.addEventListener('abort', onAbort, { once: true })
    if (signal?.aborted) stopNow()
    try {
      for (;;) {
        while (t.queue.length) yield t.queue.shift()
        if (t.final) break
        const now = Date.now()
        if (stopDeadline !== null && now >= stopDeadline) { unconfirmed(); continue }
        if (t.superseded && !t.terminalSeen) {
          this.voiceStats.incomplete++
          t.finish({ status: 'incomplete', text: t.text, detail: 'a later spoken reply started before this one ended', responseId, voice: t.voice })
          continue
        }
        if (t.gap && (t.terminalSeen || now >= (t.gapDeadline ?? 0))) { this.reconcileVoice(t); continue }
        if (now - t.lastEventAt >= this.timing.voiceIdleMs) {
          this.voiceStats.incomplete++
          t.finish({ status: 'incomplete', text: t.text, detail: 'spoken reply timed out waiting for completion', responseId, voice: t.voice })
          continue
        }
        const timers = new AbortController()
        const waits = [t.next(), sleep(Math.max(0, t.lastEventAt + this.timing.voiceIdleMs - now), timers.signal)]
        if (stopDeadline !== null) waits.push(sleep(Math.max(0, stopDeadline - now), timers.signal))
        if (t.gap && t.gapDeadline) waits.push(sleep(Math.max(0, t.gapDeadline - now), timers.signal))
        const woke = await raced(Promise.race(waits))
        timers.abort()
        if (woke === STOPPED && !t.final) unconfirmed()
        t.wake = null
      }
      yield { type: 'final', ...t.final, voice: t.voice }
    } finally {
      t.closed = true
      signal?.removeEventListener('abort', onAbort)
      this.dropVoice(responseId)
    }
  }

  voiceCommit(voice) {
    return this.ledger.commit({ responseId: voice.responseId })
  }

  async *run(key, text, signal) {
    const handled = this.sent.get(key)
    if (handled) {
      this.stats.already_handled++
      yield { type: 'final', status: 'unknown', text: '', detail: `this message was already handled (${handled}); it is never sent again` }
      return
    }
    const session = this.link.session_id ?? 'alex-root'
    this.sent.set(key, 'being sent')
    while (this.sent.size > SENT_MAX) this.sent.delete(this.sent.keys().next().value)
    const t = new Track(null)
    if (this.link.state !== 'attached') {
      t.gap = true
      this.stats.gaps++
    }
    t.lastEventAt = Date.now()
    this.submitting.add(t)
    let stopDeadline = null
    let hitDeadline
    const deadline = new Promise((resolve) => { hitDeadline = resolve })
    const stopNow = () => {
      if (stopDeadline !== null) return
      stopDeadline = Date.now() + this.timing.stopMs
      setTimeout(hitDeadline, this.timing.stopMs)
      if (typeof this.host?.cancel === 'function') {
        this.stats.cancels++
        void this.host.cancel({ turnId: t.commandId, responseId: t.responseId }).catch(() => {})
      }
      t.wake?.()
    }
    const STOPPED = Symbol('stopped')
    const raced = (p) => Promise.race([p, deadline.then(() => STOPPED), this.unloaded.then(() => STOPPED)])
    const unconfirmed = () =>
      t.finish({ status: 'stop_unconfirmed', text: t.text, detail: 'stopped locally; no backend end arrived within the stop deadline', responseId: t.responseId })
    const onAbort = () => stopNow()
    signal?.addEventListener('abort', onAbort, { once: true })
    try {
      if (signal?.aborted) {
        this.stats.not_sent++
        this.sent.set(key, 'not sent: stopped first')
        t.finish({ status: 'not_sent', text: '', detail: 'the turn was stopped before this message was sent' })
      } else {
        this.stats.submits++
        const r = await raced(this.host.submit(session, text))
        if (r === STOPPED) {
          this.sent.set(key, 'stopped while being sent')
          if (!t.final) unconfirmed()
        } else if (r.status === 200 && r.body?.accepted === true && validTurnId(r.body.turn_id)) {
          t.commandId = r.body.turn_id
          if (typeof r.body.response_id === 'string' && r.body.response_id) {
            t.responseId = r.body.response_id
            this.byResponse.set(t.responseId, t)
          }
          t.lastEventAt = Date.now()
          this.sent.set(key, `sent as ${t.commandId}`)
          this.submitting.delete(t)
          this.tracks.set(t.commandId, t)
          this.stats.admissions++
          yield { type: 'admitted', command: { command_id: t.commandId, status: 'admitted' }, duplicate: false }
          this.adoptEarly(t)
        } else if (r.status === 200) {
          this.stats.unknown++
          this.sent.set(key, 'accepted response had no usable command id')
          t.finish({ status: 'unknown', text: '', detail: UNKNOWN.unreadable })
        } else if (r.body?.sent === 'unknown') {
          this.stats.unknown++
          this.sent.set(key, 'lost after it was written')
          t.finish({ status: 'unknown', text: '', detail: UNKNOWN[r.body.error] ?? UNKNOWN.transport })
        } else {
          this.stats.not_sent++
          const why = r.body?.refused ? refusedText(r.body.refused) : NOT_REACHED[r.body?.error] ?? `Alex daemon answered ${r.status}`
          this.sent.set(key, `not sent: ${r.body?.refused ?? r.body?.error ?? r.status}`)
          this.log(`alex-harness: message was not sent (${r.body?.refused ?? r.body?.error ?? r.status})`)
          t.finish({ status: 'not_sent', text: '', detail: why })
        }
      }
      for (;;) {
        while (t.queue.length) yield t.queue.shift()
        if (t.final) break
        const now = Date.now()
        if (stopDeadline !== null && now >= stopDeadline) { unconfirmed(); continue }
        if (t.terminalSeen) {
          if (!t.gap) t.finish({ status: t.terminalSeen.status, text: t.text, responseId: t.terminalSeen.responseId })
          else t.finish({ status: 'incomplete', text: t.text, detail: `the live stream had a gap; the reply ended (${t.terminalSeen.status}), so this reply may be incomplete`, responseId: t.responseId })
          continue
        }
        const attached = this.link.state === 'attached'
        if (t.gap && attached && now - t.lastEventAt >= this.timing.gapWaitMs) {
          t.finish({ status: 'incomplete', text: t.text, detail: `the live stream had a gap and no event arrived for ${Math.round(this.timing.gapWaitMs / 1000)} s`, responseId: t.responseId })
          continue
        }
        const idle = t.commandId && (!t.gap || !attached) && stopDeadline === null
        if (idle && now - t.lastEventAt >= this.timing.typedIdleMs) {
          const quiet = `no event arrived for ${Math.round(this.timing.typedIdleMs / 1000)} s`
          if (t.text) t.finish({ status: 'incomplete', text: t.text, detail: `the reply stopped: ${quiet}`, responseId: t.responseId })
          else t.finish({ status: 'not_seen', text: '', detail: `Alex took this message (${t.commandId}), but ${quiet}`, responseId: t.responseId })
          continue
        }
        const timers = new AbortController()
        const waits = [t.next(), sleep(Math.max(0, t.lastEventAt + this.timing.typedIdleMs - now), timers.signal)]
        if (stopDeadline !== null) waits.push(sleep(Math.max(0, stopDeadline - now), timers.signal))
        if (t.gap && attached) waits.push(sleep(Math.max(0, t.lastEventAt + this.timing.gapWaitMs - now), timers.signal))
        const woke = await raced(Promise.race(waits))
        timers.abort()
        if (woke === STOPPED && !t.final) unconfirmed()
        t.wake = null
      }
      yield { type: 'final', ...t.final }
    } finally {
      t.closed = true
      signal?.removeEventListener('abort', onAbort)
      this.submitting.delete(t)
      if (t.commandId) this.tracks.delete(t.commandId)
      if (t.responseId) this.byResponse.delete(t.responseId)
    }
  }
}
