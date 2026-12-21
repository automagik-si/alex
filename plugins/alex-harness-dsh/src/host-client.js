// Authenticated Unix-domain-socket HTTP/1.1 client to `alex app-server` / `alex daemon`.
//
// Native OpenAI-compatible + control verbs:
//   GET  /v1/models                               -> 200 { object: 'list', data: [...] }
//   POST /v1/chat/completions                     -> 200 OpenAI chat.completion JSON
//   POST /v1/responses                            -> 200 OpenAI response JSON
//   POST /submit       { session, text }          -> 200 { accepted: true, turn_id, response_id }
//   POST /v1/cancel    { turn_id?, response_id? } -> 200 { cancelled: bool }
//   GET  /v1/answer-with                          -> 200 { rev, chosen, answering, why, effort, options }
//   POST /v1/answer-with { choice?, effort?, ack? } -> 200 { rev, after_reply }
//   GET  /v1/status                               -> 200 { ok, agent, telemetry, host }
//   GET  /v1/mounts/status                        -> 200 { schema, active_generation, shadow_mode, mount_count, egress_guard_active, mounts } (read-only redacted)
//   GET  /health                                  -> 200 { ok, runtime_mode, sandbox, boot_id, session_id, observer_addr }
import http from 'node:http'
import { readChannel } from './runtime.js'

export { readChannel }
export const validTurnId = (id) => typeof id === 'string' && id.trim().length > 0

const REFUSED = {
  request: 'Alex app-server could not read the request',
  not_found: 'Alex app-server does not support this route',
  token: 'Alex app-server refused this instance bearer token',
  body: 'the message was empty or exceeded the maximum length',
  session: 'the message targeted a different Alex session',
  unauthenticated: 'Alex is not signed in yet — run `alex login` in a terminal to sign in with Automagik ID',
  unavailable: 'Alex is not ready to accept turns right now',
  not_offered: 'Alex does not offer that model or thinking level',
  needs_ack: 'Alex needs confirmation before switching to that model',
}
const MAX_ANSWER = 4 * 1024 * 1024

export const refusedText = (code) => REFUSED[code] ?? `Alex app-server answered ${code}`

export class HostClient {
  #channel
  constructor({ channel = readChannel, timeoutMs = 15_000 } = {}) {
    this.#channel = channel
    this.timeoutMs = timeoutMs
    this.agent = new http.Agent({ keepAlive: false })
  }

  submit(session, text) {
    const c = this.#channel()
    if (!c?.socket || !c?.token) return Promise.resolve({ status: 0, body: { error: 'no_channel', sent: false } })
    if (typeof session !== 'string' || session === '') return Promise.resolve({ status: 0, body: { error: 'no_session', sent: false } })
    const data = Buffer.from(JSON.stringify({ session, text }))
    return this.#request('POST', '/submit', data, (code, body) => {
      if (code !== 200) return { ...body, sent: false }
      if (body?.accepted !== true || !validTurnId(body.turn_id)) return { ...body, error: 'unreadable', sent: 'unknown' }
      return body
    })
  }

  models() {
    return this.#call('GET', '/v1/models')
  }

  chatCompletions(payload) {
    return this.#call('POST', '/v1/chat/completions', { ...payload, stream: false })
  }

  responses(payload) {
    return this.#call('POST', '/v1/responses', { ...payload, stream: false })
  }

  cancel({ turnId, responseId } = {}) {
    const payload = {}
    if (typeof turnId === 'string' && turnId) payload.turn_id = turnId
    if (typeof responseId === 'string' && responseId) payload.response_id = responseId
    return this.#call('POST', '/v1/cancel', payload)
  }

  answerWith() {
    return this.#call('GET', '/v1/answer-with')
  }

  chooseAnswer(pick) {
    const body = {}
    if (typeof pick?.choice === 'string') body.choice = pick.choice
    if (typeof pick?.effort === 'string') body.effort = pick.effort
    if (pick?.ack === true) body.ack = true
    if (body.choice === undefined && body.effort === undefined) {
      return Promise.resolve({ ok: false, status: 400, body: { refused: 'body', sent: false } })
    }
    return this.#call('POST', '/v1/answer-with', body)
  }

  status() {
    return this.#call('GET', '/v1/status')
  }

  /**
   * Read-only redacted status of hot-mounted Rust plugins (`alex.mount.v1`).
   * Intentionally exposes NO mount/reload/unmount mutation verbs to DSH UI.
   */
  mountsStatus() {
    return this.#call('GET', '/v1/mounts/status')
  }

  health() {
    return this.#call('GET', '/health')
  }

  #call(method, path, json) {
    const data = json === undefined ? null : Buffer.from(JSON.stringify(json))
    return this.#request(method, path, data, (code, body) => (code === 200 ? body : { ...body, sent: false }))
  }

  #request(method, path, data, normalize) {
    const c = this.#channel()
    if (!c?.socket || !c?.token) return Promise.resolve({ status: 0, body: { error: 'no_channel', sent: false } })
    return new Promise((resolve) => {
      let written = false
      let done = false
      const finish = (r) => {
        if (done) return
        done = true
        resolve(r)
      }
      const headers = {
        host: 'alex',
        authorization: `Bearer ${c.token}`,
        ...(data ? { 'content-type': 'application/json', 'content-length': data.length } : {}),
      }
      const req = http.request({ agent: this.agent, socketPath: c.socket, method, path, headers, timeout: this.timeoutMs }, (res) => {
        const chunks = []
        let size = 0
        res.on('data', (b) => {
          size += b.length
          if (size > MAX_ANSWER) {
            finish({ status: 0, body: { error: 'too_large', sent: 'unknown' } })
            return req.destroy()
          }
          chunks.push(b)
        })
        res.on('end', () => {
          let body
          try {
            body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
          } catch {
            body = { error: 'unparseable' }
          }
          if (body === null || typeof body !== 'object' || Array.isArray(body)) body = { error: 'unparseable' }
          finish({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, body: normalize(res.statusCode, body) })
        })
        res.on('error', () => finish({ status: 0, body: { error: 'transport', sent: 'unknown' } }))
      })
      req.on('timeout', () => req.destroy(new Error('timeout')))
      req.on('error', (e) => {
        const code = e.code?.startsWith('HPE_') ? 'peer' : e.code === 'EPIPE' ? 'closed' : e.code === 'ENOENT' || e.code === 'ECONNREFUSED' ? 'unreachable' : 'transport'
        finish({ ok: false, status: 0, body: { error: code, sent: code === 'transport' && written ? 'unknown' : false } })
      })
      req.on('finish', () => { written = true })
      req.end(data ?? undefined)
    })
  }

  toJSON() {
    return { endpoint: 'unix socket (alex daemon)', timeoutMs: this.timeoutMs }
  }
}
