// Read-only protocol v2 NDJSON observer attachment to `alex daemon` / `alex-agentd`.
//
// Reads the loopback address from `observerFile` (a 0600 file holding `127.0.0.1:<port>`).
// Reconnects with bounded backoff when the socket closes or the daemon restarts.
import { readFileSync } from 'node:fs'
import net from 'node:net'
import { readChannel } from './runtime.js'

export const PROTOCOL_VERSION = 2
export const MAX_FRAME = 64 * 1024
const BACKOFF_MS = [200, 500, 1000, 2000, 5000]
const LOOPBACK = /^(?:127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|\[::1\]):(\d{1,5})$/

/**
 * Parse a literal loopback `host:port` from `observerFile`.
 * Returns `{ host, port }`, `{ absent }`, or `{ refused }`.
 */
export function readObserverFile(path) {
  if (!path) return { absent: 'no observer channel published yet (Alex daemon is starting)' }
  let text
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if (err.code === 'ENOENT') return { absent: 'observer address is not published yet (Alex daemon is starting)' }
    return { refused: `observer file cannot be read (${err.code ?? err.message})` }
  }
  const line = text.replace(/\r?\n$/, '').trim()
  const m = LOOPBACK.exec(line)
  const port = m ? Number(m[1]) : 0
  if (!m || port < 1 || port > 65535) {
    return { refused: `observer file holds ${JSON.stringify(line.slice(0, 64))}, not a literal loopback address with a port` }
  }
  const host = line.slice(0, line.lastIndexOf(':')).replace(/^\[(.*)\]$/, '$1')
  return { host, port }
}

export class AgentdObserver {
  constructor({ observerFile, address, onEnvelope, onState = () => {}, producer } = {}) {
    this.observerFile = observerFile ?? null
    this.address = address ?? (() => readObserverFile(this.observerFile ?? readChannel()?.observerFile))
    this.onEnvelope = onEnvelope
    this.onState = onState
    this.producer = producer ?? `alex-dsh-${Date.now().toString(16)}-${process.pid}`
    this.origin = process.hrtime.bigint()
    this.seq = 0
    this.attempt = 0
    this.state = 'idle'
    this.rejected = 0
    this.socket = null
    this.timer = null
    this.stopped = true
  }

  start() {
    this.stopped = false
    this.connect()
    return this
  }

  /** Re-trigger connection immediately (e.g. once managed daemon publishes observer.addr). */
  nudge() {
    if (this.stopped || this.socket) return
    clearTimeout(this.timer)
    this.timer = null
    this.attempt = 0
    this.connect()
  }

  stop() {
    this.stopped = true
    clearTimeout(this.timer)
    this.timer = null
    this.socket?.destroy()
    this.socket = null
    this.setState('stopped')
  }

  now() {
    return Number(process.hrtime.bigint() - this.origin)
  }

  setState(state, detail) {
    this.state = state
    this.onState(state, detail)
  }

  connect() {
    const at = this.address()
    if (!at || at.absent) return this.retry('unpublished', at?.absent ?? 'waiting for Alex daemon')
    if (at.refused) return this.retry('refused', at.refused)
    this.setState('connecting', `${at.host.includes(':') ? `[${at.host}]` : at.host}:${at.port}`)
    const socket = net.connect({ host: at.host, port: at.port })
    this.socket = socket
    let buf = Buffer.alloc(0)
    let phase = 'hello'
    socket.on('data', (chunk) => {
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk
      let nl
      while ((nl = buf.indexOf(0x0a)) >= 0) {
        const frame = buf.subarray(0, nl)
        buf = buf.subarray(nl + 1)
        if (frame.length > MAX_FRAME) return this.oversize(socket, frame.length)
        phase = this.frame(socket, frame.toString('utf8'), phase)
        if (socket.destroyed) return
      }
      if (buf.length > MAX_FRAME) this.oversize(socket, buf.length)
    })
    socket.on('error', (err) => this.setState('error', err.message))
    socket.on('close', () => {
      if (this.socket === socket) this.socket = null
      if (!this.stopped) this.retry()
    })
  }

  oversize(socket, bytes) {
    this.rejected++
    socket.destroy(new Error(`frame of ${bytes} bytes exceeds ${MAX_FRAME}`))
  }

  frame(socket, line, phase) {
    const t_ns = this.now()
    let env
    try {
      env = JSON.parse(line)
    } catch {
      this.rejected++
      return phase
    }
    if (!env || typeof env !== 'object' || Array.isArray(env) || env.v !== PROTOCOL_VERSION || env.source !== 'guest') {
      this.rejected++
      return phase
    }
    env.observed = { by: this.producer, t_ns }
    if (phase === 'hello') {
      if (env.kind !== 'hello') {
        socket.destroy(new Error(`expected hello, got ${env.kind}`))
        return phase
      }
      socket.write(this.attach())
      phase = 'ready'
    } else if (phase === 'ready' && env.kind === 'ready' && env.attachment_id === this.attachmentId) {
      if (env.role !== 'observer') {
        socket.destroy(new Error(`asked for observer, granted ${env.role}`))
        return phase
      }
      this.attempt = 0
      this.setState('attached', env.role)
      phase = 'stream'
    }
    this.onEnvelope?.(env)
    return phase
  }

  attach() {
    this.seq++
    this.attachmentId = `${this.producer}-a${this.seq}`
    const env = {
      v: PROTOCOL_VERSION,
      id: `${this.producer}:${this.seq}`,
      producer: this.producer,
      seq: this.seq,
      t_ns: this.now(),
      source: 'host',
      kind: 'attach',
      protocol: PROTOCOL_VERSION,
      attachment_id: this.attachmentId,
      role: 'observer',
    }
    return `${JSON.stringify(env)}\n`
  }

  retry(state = 'waiting', detail) {
    const delay = BACKOFF_MS[Math.min(this.attempt++, BACKOFF_MS.length - 1)]
    this.setState(state, state === 'waiting' ? delay : detail)
    this.timer = setTimeout(() => this.connect(), delay)
    this.timer.unref?.()
  }
}
