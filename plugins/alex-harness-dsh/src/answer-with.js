// Alex model & thinking-level menu for Automagik's Bot team (`team.hooks.botModels`).
//
// Reads live options from `alex daemon` (`GET /answer-with`) and pushes picks
// (`POST /answer-with { choice?, effort?, ack? }`) cleanly with zero hardcoded drift.
import { refusedText } from './host-client.js'

const LEVEL_NAMES = {
  auto: 'Auto',
  off: 'Off',
  minimal: 'Low',
  low: 'Low',
  medium: 'High',
  high: 'High',
  xhigh: 'XHigh',
  max: 'XHigh',
}
const PENDING_MS = 150_000

const sentence = (code) => {
  const text = refusedText(code)
  return text.charAt(0).toUpperCase() + text.slice(1)
}
const str = (value) => (typeof value === 'string' && value !== '' ? value : null)

export function cleanFacts(body) {
  if (body === null || typeof body !== 'object' || !Array.isArray(body.options)) return null
  const options = body.options.flatMap((o) => {
    const id = str(o?.id)
    if (id === null || !['mac', 'direct', 'automagik'].includes(o.where)) return []
    const perLevels = Array.isArray(o.levels) ? o.levels.filter((l) => str(l) !== null) : null
    return [{
      id,
      name: str(o.name) ?? id,
      where: o.where,
      provider: str(o.provider),
      memories: o.memories === true,
      confirm: o.confirm === true,
      efforts: o.efforts === true,
      levels: perLevels,
    }]
  })
  const levels = Array.isArray(body.effort?.levels) ? body.effort.levels.filter((id) => str(id) !== null) : []
  return {
    rev: Number.isInteger(body.rev) ? body.rev : null,
    chosen: str(body.chosen),
    answering: str(body.answering),
    why: str(body.why),
    effort: { chosen: str(body.effort?.chosen), levels },
    options,
  }
}

const privacyOf = (o) =>
  o.where === 'mac' ? { kind: 'local', device: 'Local' }
    : o.where === 'direct' ? { kind: 'direct', provider: o.provider ?? 'Automagik Cloud', ...(o.memories ? { memories: true } : {}) }
      : { kind: 'relay', provider: o.provider ?? o.name, via: 'Alex Harness' }

/** Convert daemon facts into Automagik `bots-dsh` host-models.js Menu shape. */
export function menuOf(facts, { pending = null, error = null } = {}) {
  if (!facts) return error ? { entries: [], error } : undefined
  const sharedLevels = facts.effort.levels.map((id) => ({ id, name: LEVEL_NAMES[id] ?? id }))
  const entries = facts.options.map((o) => {
    const optLevels = o.levels?.length
      ? o.levels.map((id) => ({ id, name: LEVEL_NAMES[id] ?? id }))
      : sharedLevels
    return {
      id: o.id,
      label: o.name,
      group: 'Alex Harness',
      ...(o.efforts && optLevels.length > 0 ? { levels: optLevels } : {}),
      privacy: privacyOf(o),
      ...(o.confirm ? { confirm: true } : {}),
      ...(o.id === facts.chosen ? { current: true } : {}),
      ...(o.id === facts.answering ? { answering: true } : {}),
    }
  })
  const answeringName = facts.options.find((o) => o.id === facts.answering)?.name
  const status = pending && pending.choice === facts.chosen && facts.answering !== facts.chosen ? { kind: 'after-reply' }
    : facts.answering === facts.chosen || facts.chosen === null ? undefined
      : facts.why && answeringName ? { kind: 'fallback', answering: answeringName }
        : { kind: 'switching' }
  return {
    entries,
    ...(facts.effort.chosen ? { level: facts.effort.chosen } : {}),
    ...(status ? { status } : {}),
    ...(error ? { error } : facts.why ? { error: facts.why } : {}),
  }
}

export class AnswerWith {
  constructor({ host, log = () => {}, refused = sentence, now = Date.now } = {}) {
    this.host = host
    this.log = log
    this.refused = refused
    this.now = now
    this.facts = null
    this.error = null
    this.pending = null
    this.reading = null
    this.stats = { reads: 0, picks: 0, failed: 0 }
  }

  menu() {
    if (this.pending && this.now() - this.pending.at > PENDING_MS) this.pending = null
    return menuOf(this.facts, { pending: this.pending, error: this.error })
  }

  read() {
    this.reading ??= (async () => {
      try {
        this.stats.reads++
        const r = await this.host.answerWith()
        const facts = r.status === 200 ? cleanFacts(r.body) : null
        if (facts) {
          this.facts = facts
          this.error = null
          if (this.pending && (facts.answering === this.pending.choice || facts.chosen !== this.pending.choice)) this.pending = null
        } else {
          this.stats.failed++
          if (r.status !== 0) this.log(`alex-harness: answer-with read refused (${r.body?.refused ?? r.body?.error ?? r.status})`)
          this.error = r.status === 0 ? 'Alex daemon is starting or not reachable right now' : 'Alex model list could not be read right now'
        }
      } finally {
        this.reading = null
      }
      return this.facts
    })()
    return this.reading
  }

  async pick({ id, effort, ack } = {}) {
    this.stats.picks++
    const r = await this.host.chooseAnswer({ choice: id, effort, ack })
    if (r.status !== 200) {
      const code = r.body?.refused ?? r.body?.error ?? String(r.status)
      this.log(`alex-harness: answer-with pick refused (${code})`)
      await this.read().catch(() => {})
      throw new Error(r.status === 0 && r.body?.sent === 'unknown' ? 'The pick may not have reached Alex; open the menu again to see' : this.refused(code))
    }
    if (typeof id === 'string' && r.body?.after_reply === true) this.pending = { choice: id, at: this.now() }
    await this.read()
    return { afterReply: r.body?.after_reply === true }
  }
}
