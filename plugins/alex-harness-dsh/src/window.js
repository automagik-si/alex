// The event pane's model: a bounded window of rows over the live stream. Text and audio
// packets of one message coalesce into one row that grows in place, so the pane shows facts,
// never raw samples. Closing the pane drops listeners only; the window keeps ingesting.
//
// Every collection is bounded on its own: rows by `limit`; a coalesced row keeps counters,
// first/last ids and a sample of `idSample` ids, never every chunk id; `byId` holds only the
// sampled and last ids of retained rows; `effects` lists row keys (not chunk ids), at most
// `effectsPerCause` per cause and only for retained rows, and is pruned on eviction.
//
// Reply text is redacted before it is cut to its tail: the raw joined text of a growing text row
// is kept privately (`raw`, never on the row, never emitted), bounded by RAW_MAX and cut only at
// a safe boundary, and the shown tail is taken from its redaction. A credential split across
// deltas, or by the tail cut, is never shown in part.

import { YAML_KEY, collectionKeep, nameText, redact, redactText, yamlBlockEnd } from './redact.js'

export { collectionKeep, nameText, redact, redactText }

const TEXT_TAIL = 240
const RAW_MAX = 16 * 1024
// A reply's unfinished last line is held whole, from its first character, up to LINE_MAX characters
// (#406 Design A), twice the bound as Mind holds twice its keep; a longer one is withheld from its
// first character and kept as its head, a pad for what was dropped and its last LINE_TAIL characters.
const LINE_MAX = 2 * RAW_MAX
const LINE_TAIL = 4 * 1024
const OVER_PAD = ' '.repeat(4096)
const LINE_END = /\r\n|\n|\r(?=[\s\S])/g
// A line longer than LINE_MAX: a run of characters with no line end in it. A delta without one
// has nothing for `oversize` to cut, so `feed` keeps its lines as written. A single pass: an
// unanchored `{LINE_MAX+1}` search is quadratic on a long line that is merely short (it retries
// the whole run from every character), which the 80k timing rows caught.
function longLine(s) {
  let last = -1
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c === 10 || c === 13) last = i
    else if (i - last > LINE_MAX) return true
  }
  return false
}
const CAUSES_PER_ROW = 4
const PRODUCERS_MAX = 256
const UNKNOWN_MAX = 32

export class EventWindow {
  constructor(catalog, { limit = 2000, idSample = 8, effectsPerCause = 64 } = {}) {
    this.catalog = catalog
    this.limit = limit
    this.idSample = idSample
    this.effectsPerCause = effectsPerCause
    this.rows = []
    this.byId = new Map() // event id -> row (first, sampled and last ids of retained rows)
    this.effects = new Map() // cause id -> { keys: Set<row key>, omitted }
    this.open = new Map() // `${name}:${coalesce}` -> retained row still growing
    this.producers = new Map() // producer -> highest evicted seq, to explain unresolved causes
    this.status = null // latest ephemeral status report (heartbeat)
    this.dropped = 0
    this.unknown = new Set()
    this.unknownOmitted = 0
    this.rev = 0
    this.listeners = new Set()
    this.raw = new Map() // row key -> raw joined text, open text rows only (private)
    this.orphan = new Map() // row key -> what is still arriving after a dropped head: {token} | {quote} | {line}
    this.line = new Map() // row key -> its unfinished last line, held whole: {open} | {head, tail} once oversize (private)
  }

  onChange(listener) {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  push(env) {
    // Every field this window emits (rows, patches, status, hence the /api/unfold-events snapshot
    // and SSE frames) is redacted at intake, BEFORE the envelope is described: key-aware (a
    // secret-named key is masked wherever it nests) and with the shared credential patterns, so
    // the summary is rendered and clipped from already-redacted inputs and no clip can cut a
    // credential into an unrecognised fragment. A reply's text
    // deltas are the exception: their raw join is kept privately and redacted whole (see `raw`),
    // so a credential split across deltas is caught.
    const reply = this.catalog.entry(env.kind)?.name === 'message_text_added'
    const d = this.catalog.describe(reply ? env : redactEnvelope(env, this.catalog.entry(env.kind)))
    if (!d.known && !this.unknown.has(d.wire)) {
      if (this.unknown.size < UNKNOWN_MAX) this.unknown.add(d.wire)
      else this.unknownOmitted++
    }
    if (this.catalog.entry(d.wire)?.ephemeral) {
      this.status = d
      return this.emit('status', d)
    }
    this.seen(d.producer)
    const openKey = d.coalesce ? `${d.name}:${d.coalesce}` : null
    const growing = openKey ? this.open.get(openKey) : null
    if (growing) {
      this.absorb(growing, d)
      this.link(growing, d.cause)
      return this.emit('updated', patch(growing))
    }
    const row = newRow(d)
    if (row.text !== undefined) {
      const text = row.text
      this.raw.set(row.key, '')
      this.feed(row, text)
      // The emitted row carries no unredacted reply text either: its other fields key-aware, its
      // first delta redacted, and its summary the redacted tail (never a clipped raw prefix). The
      // text is redacted once, as a growing buffer: the key-aware pass skips it (blanked in place,
      // so the fields keep their order), since its result would be replaced.
      row.fields = { ...redact({ ...row.fields, text: '' }), text: redactText(String(row.fields.text ?? ''), true) }
      row.summary = row.text
    }
    this.rows.push(row)
    this.byId.set(d.id, row)
    this.link(row, d.cause)
    if (openKey) this.open.set(openKey, row)
    if (d.name === 'message_finished') this.closeMessage(d.fields.response_id)
    const closes = this.catalog.entry(d.wire)?.closes // an end event closes its stream's growing row
    if (closes) this.open.delete(`${this.catalog.entry(closes).name}:${d.coalesce ?? d.fields.stream_id}`)
    this.emit('added', row)
    this.trim()
    return row
  }

  /**
   * Rows from `id` back through its causes, as far as the window reaches. `unresolved` names
   * the first ancestor the window cannot show and why: evicted from the window, missing from
   * a producer it has seen (lost or skipped), or never observed at all (the live observer
   * stream omits admitted host frames, so a guest event's trigger is often one of these).
   */
  chain(id) {
    const rows = []
    const seen = new Set()
    let next = id
    for (let row = this.byId.get(next); row && !seen.has(row.key); row = this.byId.get(next)) {
      seen.add(row.key)
      rows.push(row)
      next = row.cause
    }
    const unresolved = next && !this.byId.has(next) ? { id: next, reason: this.gap(next) } : null
    return { rows, unresolved }
  }

  /** Retained rows caused directly by `id` (`effects.get(id).omitted` counts the capped rest). */
  causedBy(id) {
    const entry = this.effects.get(id)
    return entry ? [...entry.keys].map((key) => this.byId.get(key)).filter(Boolean) : []
  }

  gap(id) {
    const s = String(id)
    const cut = s.lastIndexOf(':')
    const producer = cut > 0 ? s.slice(0, cut) : null
    const seq = Number(s.slice(cut + 1))
    if (!producer || !this.producers.has(producer)) return 'not_observed'
    return seq <= this.producers.get(producer) ? 'evicted' : 'missing'
  }

  seen(producer) {
    if (typeof producer !== 'string') return
    if (!this.producers.has(producer)) this.producers.set(producer, -1)
    if (this.producers.size > PRODUCERS_MAX) this.producers.delete(this.producers.keys().next().value)
  }

  link(row, cause) {
    if (!cause || row.causes.includes(cause)) return
    if (row.causes.length >= CAUSES_PER_ROW) return void row.causes_omitted++
    const entry = this.effects.get(cause) ?? { keys: new Set(), omitted: 0 }
    if (entry.keys.size >= this.effectsPerCause) {
      entry.omitted++
      row.causes_omitted++
    } else {
      entry.keys.add(row.key)
      row.causes.push(cause)
    }
    this.effects.set(cause, entry)
  }

  absorb(row, d) {
    if (row.ids.length < this.idSample) {
      row.ids.push(d.id)
    } else {
      row.ids_omitted++
      if (row.last_id !== row.key && !row.ids.includes(row.last_id)) this.byId.delete(row.last_id)
    }
    this.byId.set(d.id, row)
    row.last_id = d.id
    row.count++
    row.last_t_ns = d.t_ns
    row.seq_last = d.seq
    if (row.audio) {
      addAudio(row.audio, d.fields)
      row.summary = `${row.audio.chunks} audio chunks, ${Math.round(row.audio.ms)} ms`
    }
    if (row.text !== undefined) this.take(row, String(d.fields.text ?? ''))
  }

  /** A text delta: what a dropped head still withholds is discarded, the rest fed to the row. */
  take(row, add) {
    const pending = this.orphan.get(row.key)
    if (pending?.opaque) return this.show(row)
    if (pending?.quote) {
      // Inside a quoted credential value whose key was dropped: withhold everything up to and
      // including its UNESCAPED closing quote, however many deltas that takes; a backslash that
      // ended the previous delta escapes this delta's first character.
      const { close, escaped } = closingQuote(add, 0, pending.quote, pending.escaped)
      if (close >= 0) this.orphan.delete(row.key)
      else this.orphan.set(row.key, { quote: pending.quote, escaped })
      add = close < 0 ? '' : add.slice(close + 1)
    } else if (pending?.line) {
      // The dropped head was a name's first part (a colon followed it): the rest of its line is a
      // value it could have named, withheld to the line's end, however many deltas that takes.
      const breakAt = add.search(/[\r\n]/)
      if (breakAt < 0) add = ''
      else {
        this.orphan.delete(row.key)
        add = add.slice(breakAt)
      }
    } else if (pending) {
      // A run whose context was dropped is still arriving: discard any leading blanks and the
      // next whole token (it may span deltas), so its value can never be shown orphaned.
      const head = add.match(/^\s*\S*/)[0]
      const rest = add.slice(head.length)
      if (/^\s*:/.test(add) || head.endsWith(':')) {
        // A colon right after the dropped token makes it a name's first part (#406 F-B): its line
        // holds that name's value, so the rest of the line is withheld to its end.
        const breakAt = rest.search(/[\r\n]/)
        if (breakAt < 0) {
          this.orphan.set(row.key, { line: true })
          add = ''
        } else {
          this.orphan.delete(row.key)
          add = rest.slice(breakAt)
        }
      } else if (!rest) add = '' // the token is still arriving
      else {
        this.orphan.delete(row.key) // the token ended (whitespace follows): the rest is prose
        add = rest
      }
    }
    this.feed(row, add)
  }

  /**
   * The reply's text is held in two parts (#406 Design A): `raw`, the committed text, which ends at
   * a line terminator (\n, \r\n, or a \r with something after it), and `line`, the unfinished last
   * line, held whole from its first character and carried across deltas, however many it comes in.
   * A delta with no terminator is only appended to it; at a terminator the lines it completed join
   * the committed text and only then does the 16 KiB bound cut it, so the bound never starts inside
   * the open line and what is kept depends on the text alone, not on where the deltas were split.
   * An open line longer than LINE_MAX is withheld from its first character, fail-closed, with no text
   * in its place until its terminator; it is then committed as its first LINE_MAX characters, a
   * 4 KiB blank run for what was dropped and its last LINE_TAIL characters, so the rules read it as
   * a cut-padded line. Every line that long is committed that way, however it arrived.
   */
  feed(row, add) {
    const held = this.line.get(row.key) ?? { open: '' }
    const over = held.head !== undefined
    // A \r at the end of the open line may be a CRLF's first half: it ends its line only once
    // something other than \n follows it.
    const crEnds = (over ? held.tail : held.open).endsWith('\r') && add !== '' && add[0] !== '\n'
    LINE_END.lastIndex = 0
    const first = crEnds ? null : LINE_END.exec(add)
    if (!crEnds && !first) {
      if (over) held.tail = `${held.tail}${add}`.slice(-LINE_TAIL)
      else {
        held.open = `${held.open}${add}`
        if (held.open.length > LINE_MAX) Object.assign(held, { head: held.open.slice(0, LINE_MAX), tail: held.open.slice(-LINE_TAIL), open: '' })
      }
      this.line.set(row.key, held)
      return this.show(row)
    }
    const stop = crEnds ? 0 : first.index + first[0].length
    let done = over ? `${held.head}${OVER_PAD}${`${held.tail}${add.slice(0, crEnds ? 0 : first.index)}`.slice(-LINE_TAIL)}${crEnds ? '' : first[0]}` : oversize(`${held.open}${add.slice(0, stop)}`)
    let pos = stop
    // A delta of many short lines is one slice, not one per line: with the first line short and
    // no line longer than LINE_MAX after it, every line is kept as written, so the last line end
    // is all `feed` needs (#406's fast budget: 40k blank lines cost one scan).
    if (!over && !crEnds && held.open.length + first.index <= LINE_MAX && !longLine(add)) {
      pos = lastLineEnd(add, stop)
      done += add.slice(stop, pos)
    } else {
      LINE_END.lastIndex = stop
      for (let m; (m = LINE_END.exec(add)); pos = m.index + m[0].length) done += oversize(add.slice(pos, m.index + m[0].length))
    }
    const { raw, orphan } = boundRaw(`${this.raw.get(row.key) ?? ''}${done}`)
    this.raw.set(row.key, raw)
    this.line.set(row.key, { open: '' })
    // The rest of the delta is the new open line; when the cut dropped a head whose value is still
    // arriving, the rest is read as what it withholds first.
    if (orphan) {
      this.orphan.set(row.key, orphan)
      return this.take(row, add.slice(pos))
    }
    return this.feed(row, add.slice(pos))
  }

  /** The shown text: the committed text and the open line; an oversize one is withheld, no text. */
  show(row) {
    const held = this.line.get(row.key)
    const raw = this.raw.get(row.key) ?? ''
    row.text = shownTail(held?.head !== undefined ? raw : `${raw}${held?.open ?? ''}`)
    row.summary = row.text
  }

  closeMessage(responseId) {
    for (const [key, row] of this.open) {
      if (row.fields.response_id !== responseId) continue
      this.open.delete(key)
      this.raw.delete(row.key)
      this.orphan.delete(row.key)
      this.line.delete(row.key)
    }
  }

  trim() {
    while (this.rows.length > this.limit) this.evict(this.rows.shift())
  }

  evict(old) {
    this.dropped++
    for (const id of [old.key, ...old.ids, old.last_id]) if (this.byId.get(id) === old) this.byId.delete(id)
    for (const [key, row] of this.open) if (row === old) this.open.delete(key)
    this.raw.delete(old.key)
    this.orphan.delete(old.key)
    this.line.delete(old.key)
    for (const cause of old.causes) {
      const entry = this.effects.get(cause)
      entry?.keys.delete(old.key)
      if (entry && !entry.keys.size) this.effects.delete(cause)
    }
    if (typeof old.producer === 'string' && Number.isFinite(old.seq_last)) {
      this.producers.set(old.producer, Math.max(this.producers.get(old.producer) ?? -1, old.seq_last))
    }
    this.emit('evicted', { key: old.key })
  }

  emit(change, payload) {
    this.rev++
    for (const listener of this.listeners) listener(change, payload, this.rev)
    return payload
  }
}

function newRow(d) {
  const row = { ...d, key: d.id, ids: [d.id], ids_omitted: 0, last_id: d.id, count: 1, last_t_ns: d.t_ns, seq_last: d.seq, causes: [], causes_omitted: 0 }
  if (d.media) {
    row.audio = { ...audioOf(d.fields), first_chunk: num(d.fields.chunk), last_chunk: num(d.fields.chunk), sample_start: num(d.fields.sample_offset), sample_end: null, gaps: 0 }
    row.audio.sample_end = row.audio.sample_start === null ? null : row.audio.sample_start + row.audio.bytes / 2
    row.fields = { ...d.fields, data: undefined } // the pane counts samples; it never holds them
  }
  if (d.name === 'message_text_added') row.text = String(d.fields.text ?? '')
  return row
}

function addAudio(a, fields) {
  const chunk = audioOf(fields)
  const offset = num(fields.sample_offset)
  const index = num(fields.chunk)
  if ((offset !== null && a.sample_end !== null && offset !== a.sample_end) || (index !== null && a.last_chunk !== null && index !== a.last_chunk + 1)) a.gaps++
  a.chunks++
  a.bytes += chunk.bytes
  a.ms += chunk.ms
  if (index !== null) a.last_chunk = index
  if (offset !== null) a.sample_end = offset + chunk.bytes / 2
}

/** What changed in a coalesced row: a bounded delta, so a long reply never re-sends the row. */
export function patch(row) {
  const out = { key: row.key, count: row.count, last_id: row.last_id, last_t_ns: row.last_t_ns, seq_last: row.seq_last, summary: row.summary, ids_omitted: row.ids_omitted }
  if (row.audio) out.audio = row.audio
  if (row.text !== undefined) out.text = row.text
  return out
}

export function audioOf(fields) {
  const b64 = String(fields.data ?? '')
  const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0
  const bytes = Math.max(0, Math.floor((b64.length * 3) / 4) - pad)
  const rate = Number(fields.sample_rate) || 0
  return { chunks: 1, bytes, ms: rate ? (bytes / 2 / rate) * 1000 : 0, sample_rate: rate }
}

const num = (x) => (Number.isFinite(x) ? x : null)

// Redaction primitives imported from ./redact.js (single source of truth).

// The envelope's own stamps (catalog.js ENVELOPE_KEYS): protocol identities, never redacted.
const ENVELOPE = new Set(['v', 'id', 'producer', 'seq', 't_ns', 'source', 'cause', 'received', 'observed', 'kind'])

/** An envelope with every payload field redacted (key-aware), its stamps kept. A media chunk's
 * base64 `data` is kept as it is: it is only counted (audioOf) and never held or emitted. */
export function redactEnvelope(env, entry) {
  const out = {}
  for (const [k, v] of Object.entries(env)) out[k] = ENVELOPE.has(k) || (entry?.media && k === 'data') ? v : redact(v, k)
  return out
}

/** The shown text: the redaction of the whole joined (still growing) text, THEN its tail. */
function shownTail(raw) {
  return redactText(raw, true).slice(-TEXT_TAIL)
}

// A credential keyword or assignment right before a cut would leave its value orphaned.
// Tested on the text before the cut with its trailing whitespace removed, so a long blank run
// between a keyword and its value cannot hide the keyword. Anchors and tags after a colon count on
// the colon's line only, as in SECRET_TEXT. A key line whose value comes on a later line (#396),
// then the blank, comment, anchor and tag lines or the block indicator under it, counts too: when
// the text before the cut ends on such a line, the cut is read as openKeyLine reads one.
const CONTEXT_BEFORE = /(?:\b(?:Bearer|Basic)|[:=]["']?|:[ \t]*(?:[&!][^\s"'`]*[ \t]+)?[&!][^\s"'`]*)$/i
const LATER_LINE_BEFORE = /(?:^|[\r\n])[ \t]*[#&!>|][^\r\n]*$|:(?:[ \t]+[&!][^\s"'`]*){0,2}[ \t]+#[^\r\n]*$/
function contextBefore(raw, cut) {
  const before = raw.slice(0, cut).trimEnd()
  return CONTEXT_BEFORE.test(before.slice(-64)) || (LATER_LINE_BEFORE.test(before.slice(-256)) && openKeyLine(`${before}\n`, RAW_MAX) !== null)
}

// A key line still waiting for its value or block indicator (`password:`, `password: &a`,
// `password: &a !!str`, a comment after them or not), then a blank run on that line. When a cut
// lands in the run, the line is kept with the run cut to one space, so the indicator and a block's
// lines that arrive next are read under their key; the bare last word (`&a`) would lose it.
// A key line whose value comes on a later line (#396) is kept the same way when the cut lands in
// the lines under it: blank lines, comment lines, lines of anchors and tags alone and a block
// indicator line, the last two more indented than the key, then the line the cut is in (blank, a
// comment, anchors and tags or an indicator, then a blank run). The key line is kept, then its
// anchor, tag and indicator lines, each indented one more than the key; the blank and comment lines
// between are dropped, as they never hold the value, and the line the cut is in is kept as it reads
// (a blank run cut to the key's indent and one more), so the value that arrives next is still read
// under its key. A line ends at \n, \r\n or a lone \r; up to 64 lines and 4 KiB above it are read,
// a blank run at the cut not counted against the 4 KiB (it is the cut's padding, not text).
const KEY_LINE_OPEN = /:[ \t]*(?:[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)*)?(?:[ \t]+#[^\r\n]*)?$/
// An explicit key's colon line with a block indicator on it (`: |`, `: &a >-`, a comment after them).
const EX_COLON = /^[ \t]*:[ \t]*(?:[&!][^\s"'`]*[ \t]+){0,2}[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*$/
const PROPERTY_LINE = /^[ \t]+[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)?(?:[ \t]+#[^\r\n]*)?$/
const INDICATOR_LINE = /^[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?$/
const SKIPPED_LINE = /^[ \t]*(?:#[^\r\n]*)?$/
function openKeyLine(raw, max) {
  let end = raw.length
  while (end > 0 && raw[end - 1] !== '\n' && raw[end - 1] !== '\r') end--
  const last = raw.slice(end)
  const line = last.trimEnd()
  // An explicit key (#406): a `? name` line is a key line, and a `:` line at its indent right under
  // it is kept with it, so the value that arrives under the `:` line is still read under its name.
  // A list item's `- ? name` keeps the same way: its marker reaches the `:` line's column.
  const keyOf = (colon, key) => {
    const indent = /^[ \t]*/.exec(colon)[0]
    const list = /^[ \t]*-[ \t]+$/.test(key?.slice(0, indent.length) ?? '')
    return colon[indent.length] === ':' && key?.[indent.length] === '?' && (list || key.startsWith(indent)) && /^[ \t]/.test(key.slice(indent.length + 1)) && key.length + colon.length < max / 2 ? `${key}\n` : ''
  }
  const lineAbove = () => {
    const from = Math.max(0, end - 4096)
    const ls = raw.slice(from, end).split(/\r\n|\r|\n/)
    ls.pop()
    return ls.length > 1 || (ls.length === 1 && from === 0) ? ls.at(-1).trimEnd() : undefined
  }
  const parentsOf = (child, lines) => {
    let indent = /^[ \t]*/.exec(child)[0].length, size = child.length, out = ''
    for (let i = lines.length - 1; i >= 0 && lines.length - i <= 64; i--) {
      const parent = lines[i].trimEnd(), lead = /^[ \t]*/.exec(parent)[0].length
      if (!parent || SKIPPED_LINE.test(parent) || lead >= indent) continue
      if (!KEY_LINE_OPEN.test(parent.slice(-256)) || size + parent.length >= max / 2) break
      out = `${parent}\n${out}`; size += parent.length + 1; indent = lead
    }
    return out
  }
  if (line.length < max && (KEY_LINE_OPEN.test(line.slice(-256)) || EX_COLON.test(line) || /^[ \t]*(?:-[ \t]+)?\?[ \t]/.test(line))) {
    const above = end > 0 ? lineAbove() : undefined
    // A credential parent's plain child still needs its parent after a pad is cut.
    // Keeping an ordinary parent is harmless and preserves the same bounded context.
    const parent = parentsOf(line, raw.slice(Math.max(0, end - 4096), end).split(/\r\n|\r|\n/).slice(0, -1))
    return `${parent}${above ? keyOf(line, above) : ''}${line} `
  }
  const under = (l) => PROPERTY_LINE.test(l.slice(-256)) || INDICATOR_LINE.test(l.slice(-256))
  if (end === 0 || (line && !SKIPPED_LINE.test(line) && !under(line))) return null
  // A blank run at the cut is the cut's padding, not text: the read starts 4 KiB back from the last
  // text, not from the run, so a key or question line before a pad longer than the read is still read.
  let blank = 0
  while (end - blank > 0 && (raw[end - blank - 1] === ' ' || raw[end - blank - 1] === '\t' || raw[end - blank - 1] === '\r' || raw[end - blank - 1] === '\n')) blank++
  const start = Math.max(0, end - blank - 4096)
  const lines = raw.slice(start, end).split(/\r\n|\r|\n/)
  lines.pop() // the empty text after the last line break
  const kept = []
  for (let i = lines.length - 1; i >= 0 && lines.length - i <= 64; i--) {
    const above = lines[i].trimEnd()
    if (SKIPPED_LINE.test(above)) continue
    if (under(above)) {
      kept.unshift(above)
      continue
    }
    if (i === 0 && start > 0) return null // cut by the 4 KiB read: not a whole line
    const indent = /^[ \t]*/.exec(above)[0]
    // A `? name` line (#406 FAIL 3) is a key line too: a pad between it and its `:` line drops the
    // `:` line with the rest of the text, and the question line is what the value arrives under.
    if (above.length >= max / 2 || !(KEY_LINE_OPEN.test(above.slice(-256)) || EX_COLON.test(above.slice(-256)) || /^[ \t]*(?:-[ \t]+)?\?[ \t]/.test(above))) return null
    const deeper = (l) => l.startsWith(indent) && /^[ \t]/.test(l.slice(indent.length))
    if (!kept.every(deeper) || (line && !SKIPPED_LINE.test(line) && !deeper(line))) return null
    const cutLine = !line ? last.slice(0, indent.length + 1) : SKIPPED_LINE.test(line) ? `${line} ` : `${indent} ${line.trimStart()} `
    const key = parentsOf(above, lines.slice(0, i)) + keyOf(above, i > 1 || (i === 1 && start === 0) ? lines[i - 1].trimEnd() : undefined)
    const out = [`${key}${above}`, ...kept.map((l) => `${indent} ${l.trimStart()}`), cutLine].join('\n')
    return out.length < max ? out : null
  }
  return null
}

// Where a quoted credential value opens (the quoted forms of SECRET_TEXT): a trim never cuts
// inside one, since whitespace within quotes is not a boundary, and only an unescaped
// quote ends one. Each match ends at its opening quote; a value on a later line (#396) is matched
// from the start of its key line.
const QUOTED_SECRET = [
  /\b[A-Z0-9_]+=(?<=(?:TOKEN|SECRET|PASSWORD|API_KEY|APIKEY)[A-Z0-9_]*=)(["'`])/g,
  /(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)["']?\s*[:=]\s*(?!(?:[&!][^\s"'`]*[ \t]+){3})(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(["'`])/gi, // any prefix
  /(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)["']?\s*[:=]\s*(?!(?:[&!][^\s"'`]*[ \t]+){3})(?:(?<=:[ \t]*)(?:[&!][^\s"'`]*[ \t]+){1,2})?(["'`])/g, // camelCase
  /(?:^|(?<=[\r\n]))(?=[^\r\n]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)|[ \t]*\?[ \t][^\r\n]*(?:\r?\n|\r(?!\n))[ \t]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?=([ \t]*))\1[^\r\n#]*?(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)(?:["']?[ \t]*:|["']?[ \t]*(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*\?[ \t][^\r\n]*)(?:\r?\n|\r(?!\n))\1:)(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?|\1[ \t]+[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)?(?:[ \t]+#[^\r\n]*)?[ \t]*)(?=[\r\n]|$))*(?:\r?\n|\r(?!\n))\1[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}(?![ \t&!#\r\n]|[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?=[\r\n]|$)|(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:[^\r\n: \t]|[ \t]+(?=[^\r\n: \t#]))+)[ \t]*:(?:[ \t]|(?=[\r\n]|$)))(["'`])/gi, // on a later line (#396)
  /(?:^|(?<=[\r\n]))(?=[^\r\n]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$)|[ \t]*\?[ \t][^\r\n]*(?:\r?\n|\r(?!\n))[ \t]*:(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:[\r\n]|$))(?=([ \t]*))\1[^\r\n#]*?(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)(?:["']?[ \t]*:|["']?[ \t]*(?=[\r\n])(?<=(?:^|[\r\n])[ \t]*\?[ \t][^\r\n]*)(?:\r?\n|\r(?!\n))\1:)(?:[ \t]+[&!][^\s"'`]*){0,2}(?:[ \t]+#[^\r\n]*)?[ \t]*(?:(?:\r?\n|\r(?!\n))(?:[ \t]*(?:#[^\r\n]*)?|\1[ \t]+[&!][^\s"'`]*(?:[ \t]+[&!][^\s"'`]*)?(?:[ \t]+#[^\r\n]*)?[ \t]*)(?=[\r\n]|$))*(?:\r?\n|\r(?!\n))\1[ \t]+(?:[&!][^\s"'`]*[ \t]+){0,2}(?![ \t&!#\r\n]|[>|][-+0-9]*(?:[ \t]*#[^\r\n]*)?[ \t]*(?=[\r\n]|$)|(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:[^\r\n: \t]|[ \t]+(?=[^\r\n: \t#]))+)[ \t]*:(?:[ \t]|(?=[\r\n]|$)))(["'`])/g, // on a later line, camelCase
]


// Where JSON inside a JSON string opens a credential value (`{\"password\": \"`), as in SECRET_TEXT,
// and where it ends: its escaped closing quote (its own escapes doubled), a bare quote that ends
// the outer string, or the end of the text while it is open.
const ESCAPED_SECRET = [
  /(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z0-9]+[_-])*(?:passphrase|passw(?:or)?d|pass|secret(?:[_-](?:access[_-])?key)?|token|api[_-]?key|private[_-]?key|authorization)\\"\s*:\s*\\"/gi,
  /(?=[A-Za-z0-9])(?:(?<![A-Za-z0-9_-])|(?<=(?<![A-Za-z0-9_-])-{1,2})|(?<=\\[nrt]))(?:[A-Za-z][a-z0-9]*(?![a-z0-9])(?:[A-Z][a-z0-9]*(?![a-z0-9]))*?(?:Token|Secret(?:(?:Access)?Key)?|Passw(?:or)?d|Passphrase|Pass|ApiKey|PrivateKey|Authorization)|(?:api|private)Key)\\"\s*:\s*\\"/g,
]
const ESCAPED_END = /(?:[^\\"]|\\[^\\"]|\\\\(?:\\[\s\S]|\\$|[^\\]|$)|\\$)*(\\"|"|$)/y

/**
 * The first UNESCAPED `quote` in `s` from `from` (JSON escapes: `\"` and `\\` do not end a
 * value). `escaped`: the character at `from` is escaped by a backslash that came before it (one
 * that ended the previous delta). Returns the index (-1 if none) and whether `s` ends mid-escape.
 */
function closingQuote(s, from, quote, escaped = false) {
  for (let i = from; i < s.length; i++) {
    if (escaped) escaped = false
    else if (s[i] === '\\') escaped = true
    else if (s[i] === quote) return { close: i, escaped: false }
  }
  return { close: -1, escaped }
}

/**
 * A `:` at the start of a line (past blanks that are never a line end): the only place the last
 * two YAML key rules can find the colon their lookahead requires, so a text without one skips
 * them (in `[quotedSpans]`).
 */
const COLON_LINE = /(?:^|[\r\n])[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*:/
// Any quote a quoted credential value can open with: the gate of the quoted-span scan.
const QUOTE = /["'`]/

/**
 * Quoted credential spans and YAML blocks in `raw`: {start, end, closed, quote, escaped}, and for a
 * block what to `keep` while it is open; an open one runs to the end.
 */
function quotedSpans(raw) {
  const spans = []
  // Every quoted rule's match ends at its opening quote, so a text without one skips all four:
  // a block of plain lines has nothing for them to find, and the scan is the whole cost there.
  if (QUOTE.test(raw)) for (const re of QUOTED_SECRET) {
    for (const m of raw.matchAll(re)) {
      const quote = m[0].slice(-1) // the match ends at its opening quote
      const { close, escaped } = closingQuote(raw, m.index + m[0].length, quote)
      spans.push({ start: m.index, end: close < 0 ? raw.length : close + 1, closed: close >= 0, quote, escaped })
    }
  }
  if (raw.includes('\\"')) for (const re of ESCAPED_SECRET) {
    for (const m of raw.matchAll(re)) {
      const open = m.index + m[0].length
      ESCAPED_END.lastIndex = open
      const closed = ESCAPED_END.exec(raw)[1] !== ''
      // An open one keeps its key and opening quote, and the escape it ends inside.
      let run = 0
      while (!closed && raw.length - run > open && raw[raw.length - 1 - run] === '\\') run++
      spans.push({ start: m.index, open, end: ESCAPED_END.lastIndex, closed, quote: '"', escaped: false, keep: closed ? undefined : `${raw.slice(m.index, open)}${'\\'.repeat(run % 4)}` })
    }
  }
  if (/:[\x00-\x09\x0B\x0C\x0E-\x20\x7F-\xA0\xAD\u061C\u1680\u180E\u2000-\u200F\u2028-\u202F\u205F-\u2064\u3000\uFEFF]*[&!>|]/.test(raw)) for (const [rule, re] of YAML_KEY.entries()) {
    // The last two rules read an explicit key (`? name`, then its `:` line): their lookahead
    // finds a `:` at the start of a line (past blanks) or matches nothing, so a text without one
    // skips them. Each looks ahead from every line start it can (a lone \r with text after it
    // too), and a block key line's blank lines are what it walks, so the skip is what keeps a
    // 40k-blank-line block's scan off the per-line cost (#406's fast budget).
    if (rule > 1 && !COLON_LINE.test(raw)) continue
    re.lastIndex = 0
    for (let m = re.exec(raw); m; m = re.exec(raw)) {
      const start = m.index + m[1].length
      const at = m.index + m[0].length
      const end = (re.lastIndex = yamlBlockEnd(raw, at, m[2]))
      // An open block keeps its key line (for an indicator on a later line, the lines down to it), its
      // blank run dropped, and a fresh block line, so the rest arrives under its key, after the
      // block's own line end. A text that ends mid-line (on a stray \r or \n too) keeps an indented
      // line, and one that ends on a CRLF's \r keeps the \r, so either next delta stays in it.
      const eol = end === at ? '\n' : raw.startsWith('\r\n', at) ? '\r\n' : raw[at]
      const keep = `${raw.slice(start, at).trimEnd()}${eol}${raw.endsWith(eol) ? '' : `${m[2]} ${eol === '\r\n' && raw.endsWith('\r') ? '\r' : ''}`}`
      spans.push({ start, end, closed: end < raw.length, quote: null, escaped: false, keep })
    }
  }
  return spans
}

/**
 * Bound the private raw text to RAW_MAX by dropping its head, cutting only after whitespace,
 * never inside a quoted credential value and never between a credential keyword and its value,
 * so what is kept starts with a whole token whose context is kept too. When no such cut exists,
 * nothing of the head is kept and `orphan` tells the caller what to withhold as it keeps arriving:
 * `{quote}` the rest of an open quoted value up to its closing quote, `{token}` the rest of an
 * unbroken run (never an orphaned value).
 */
/**
 * Where a pad's reading stops: its end, or past its line's terminator when the pad fills its line
 * (a blank line the cut padded, read as the blank line it is, so no blank line is kept for it).
 */
function padLineEnd(raw, pad) {
  const end = pad.index + pad[0].length
  if (pad.index > 0 && !/[\r\n]/.test(raw[pad.index - 1])) return end
  return raw.startsWith('\r\n', end) ? end + 2 : /[\r\n]/.test(raw[end] ?? '') ? end + 1 : end
}

/** A completed line longer than LINE_MAX, as an oversize open line is committed. */
function oversize(line) {
  const body = line.replace(/(?:\r\n|\n|\r)$/, '')
  return body.length > LINE_MAX ? `${body.slice(0, LINE_MAX)}${OVER_PAD}${body.slice(-LINE_TAIL)}${line.slice(body.length)}` : line
}

/**
 * The end of the last line terminator in `s` at or after `from`, read backwards: a \n, or a \r
 * with something after it (a \r\n pair ends after its \n). A lone \r at the very end of `s` is a
 * line still arriving, not one, so it is skipped.
 */
function lastLineEnd(s, from) {
  for (let i = s.length - 1; i >= from; i--) {
    const c = s.charCodeAt(i)
    if (c === 10) return i + 1
    if (c === 13 && i + 1 < s.length) return s.charCodeAt(i + 1) === 10 ? i + 2 : i + 1
  }
  return from
}

function boundRaw(text) {
  // Names read without their invisible characters (#348), as redactText reads them, so the spans
  // and the context before a cut are found under `pass\u200bword: ` too.
  let raw = nameText(text)
  if (raw.length <= RAW_MAX) return { raw, orphan: null }
  const collection = collectionKeep(raw, RAW_MAX)
  if (collection?.opaque) return { raw: '', orphan: { opaque: true } }
  if (collection) raw = collection.raw
  if (raw.length <= RAW_MAX) return { raw, orphan: null }
  const spans = quotedSpans(raw)
  let cut = raw.length - RAW_MAX
  // A cut before or inside a pad (a blank run as long as the keep) keeps the open key line before it
  // and drops the pad, as a cut in the blank run that ends a key line does below (#406 Design A):
  // a key line padded past the bound (`? name`, `- ? name`, `name:` and a pad) still names the
  // value that arrives on the lines under it, whatever the split of the deltas that crossed the
  // bound (a 1-character delta first cuts inside the `? name` itself).
  for (const pad of raw.matchAll(/(?<![ \t])[ \t]{4096,}/g)) {
    if (cut >= pad.index + pad[0].length) continue
    const end = padLineEnd(raw, pad)
    const key = openKeyLine(raw.slice(0, end), RAW_MAX)
    const kept = key === null ? null : `${key}${raw.slice(end)}`
    if (kept !== null && kept.length <= RAW_MAX) return { raw: kept, orphan: null }
    // A cut on the pad's own line that keeps no key line: the line came whole (an open line is
    // held to its terminator) and is a cut-padded line now, hidden whole as the rules hide one, so
    // the rest of it goes with the pad and the lines after it are read as written. A quoted value
    // that runs on past the line's end is left to the span rules below, which withhold it.
    const lineStart = Math.max(raw.lastIndexOf('\n', pad.index - 1), raw.lastIndexOf('\r', pad.index - 1)) + 1
    if (cut >= lineStart) {
      const next = raw.slice(pad.index + pad[0].length).search(/\r\n|\n|\r/)
      const after = next < 0 ? raw.length : pad.index + pad[0].length + next
      if (!spans.some((sp) => sp.start < after && (!sp.closed || sp.end > after))) {
        return { raw: next < 0 ? '' : raw.slice(raw.startsWith('\r\n', after) ? after + 2 : after + 1), orphan: null }
      }
    }
    break
  }
  for (let i = 0; i < 8; i++) {
    const inside = spans.find((sp) => sp.start < cut && cut < sp.end)
    if (inside && !inside.closed) return inside.keep !== undefined ? { raw: inside.keep, orphan: null } : { raw: '', orphan: { quote: inside.quote, escaped: inside.escaped } }
    if (inside) cut = inside.end // past the closed value, whose key is dropped with it
    const ws = raw.slice(cut).search(/\s/)
    if (ws < 0) return { raw: '', orphan: { token: true } }
    cut += ws
    const next = raw.slice(cut).search(/\S/)
    if (next < 0) {
      // Only whitespace is left after the cut: keep an open key line, or else the last word, so
      // a key or a keyword such as "Bearer" still precedes what the next delta brings.
      const line = openKeyLine(raw, RAW_MAX)
      if (line !== null) return { raw: line, orphan: null }
      const lastAt = raw.search(/(?<!\S)\S+\s*$/)
      const last = lastAt < 0 ? '' : raw.slice(lastAt)
      // A word inside a quoted value the cut skipped is that value, dropped with its key.
      if (lastAt >= 0 && spans.some((sp) => sp.start <= lastAt && lastAt < sp.end)) return { raw: '', orphan: null }
      return last.length <= RAW_MAX ? { raw: last, orphan: null } : { raw: '', orphan: { token: true } }
    }
    cut += next
    if (!contextBefore(raw, cut) && !spans.some((sp) => sp.start < cut && cut < sp.end)) return { raw: raw.slice(cut), orphan: null }
  }
  return { raw: '', orphan: { token: true } }
}
