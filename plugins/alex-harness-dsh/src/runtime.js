// Self-managed `alex app-server` (serverless-first, optional `alex daemon`) runtime for Automagik.
//
// If an external launcher already populated `globalThis[Symbol.for('alex.channel')]` with
// `{ socket, token, observerFile }`, adopts it cleanly. Otherwise spawns and supervises a
// private per-instance `alex app-server` (or optional `alex daemon`) in
// `<DSH_HOME>/alex-runtime/` (mode 0700) with:
//   - per-start random bearer token (`token`, mode 0600; never leaked to tool child envs)
//   - authenticated UDS control + OpenAI `/v1/*` socket (`control.sock`, mode 0600)
//   - protocol v2 NDJSON TCP observer address (`observer.addr`, mode 0600)
//   - `--lifeline-stdin` so the process exits cleanly when Automagik exits (zero orphans).
import { spawn } from 'node:child_process'
import { accessSync, constants, existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import http from 'node:http'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'

export const ALEX_CHANNEL = Symbol.for('alex.channel')
export const CHANNEL_SYMBOL = ALEX_CHANNEL

export function readChannel() {
  const c = globalThis[ALEX_CHANNEL]
  if (!c || typeof c !== 'object') return null
  const str = (v) => (typeof v === 'string' && v !== '' ? v : null)
  return {
    socket: str(c.socket),
    token: str(c.token),
    tokenFile: str(c.tokenFile),
    observerFile: str(c.observerFile),
    journalFile: str(c.journalFile),
    listenAddr: str(c.listenAddr),
    mode: str(c.mode) ?? 'app-server',
    managed: c.managed === true,
  }
}

function isExecutable(path) {
  try {
    if (!statSync(path).isFile()) return false
    accessSync(path, constants.X_OK)
    return true
  } catch {
    return false
  }
}

export function findAlexBinary({ configured, env = process.env, home = homedir() } = {}) {
  const candidates = [
    configured,
    env.ALEX_BIN,
    env.ALEX_HARNESS_BIN,
  ].filter((v) => typeof v === 'string' && v.trim() !== '')
  for (const c of candidates) {
    const p = c.startsWith('~/') ? join(home, c.slice(2)) : c
    if (isExecutable(p)) return p
  }
  const pathDirs = String(env.PATH ?? '').split(delimiter).filter(Boolean)
  const extraDirs = [
    join(home, '.local', 'bin'),
    join(home, '.cargo', 'bin'),
    '/opt/homebrew/bin',
    '/usr/local/bin',
    '/usr/bin',
  ]
  for (const dir of [...new Set([...pathDirs, ...extraDirs])]) {
    for (const bin of ['alex', 'alex-harness']) {
      const p = join(dir, bin)
      if (isExecutable(p)) return p
    }
  }
  return null
}

function probeHealth(socketPath, token, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const req = http.request(
      {
        socketPath,
        method: 'GET',
        path: '/health',
        headers: { host: 'alex', authorization: `Bearer ${token}` },
        timeout: timeoutMs,
      },
      (res) => {
        res.resume()
        res.on('end', () => resolve(res.statusCode === 200))
      },
    )
    req.on('error', () => resolve(false))
    req.on('timeout', () => {
      req.destroy()
      resolve(false)
    })
    req.end()
  })
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * Manages the local `alex app-server` (or optional `alex daemon`) lifecycle for a DSH host.
 * If an external launcher already published `Symbol.for('alex.channel')`, adopts it without spawning.
 */
export class AlexRuntime {
  constructor({
    binary,
    alexBin,
    runtimeMode = 'app-server',
    runtimeDir,
    workspaceDir,
    workDir,
    listenAddr,
    baseUrl,
    apiKey,
    model,
    thinking,
    effort,
    enableTools = true,
    tools,
    allowUnauthenticated = false,
    startupTimeoutMs = 10_000,
    env = process.env,
    log = () => {},
  } = {}) {
    this.binary = binary ?? alexBin ?? null
    this.runtimeMode = runtimeMode === 'daemon' ? 'daemon' : 'app-server'
    this.runtimeDir = runtimeDir ?? join(env.DSH_HOME || join(homedir(), '.local/share/alex'), 'alex-runtime')
    this.workspaceDir = workspaceDir ?? workDir ?? join(env.DSH_HOME || process.cwd(), 'alex-workspace')
    this.listenAddr = listenAddr ?? null
    this.baseUrl = baseUrl ?? null
    this.apiKey = apiKey ?? null
    this.model = model ?? null
    this.thinking = thinking ?? effort ?? null
    this.enableTools = tools !== undefined ? tools !== false : enableTools !== false
    this.allowUnauthenticated = allowUnauthenticated === true
    this.startupTimeoutMs = startupTimeoutMs
    this.env = env
    this.log = log
    this.child = null
    this.channel = null
    this.stderr = ''
    this.stopped = false
    this.ownsChannel = false
    this.listeners = new Set()
  }

  onReady(fn) {
    if (this.channel) {
      fn(this.channel)
      return () => {}
    }
    this.listeners.add(fn)
    return () => this.listeners.delete(fn)
  }

  async start() {
    const external = readChannel()
    if (external?.socket && external?.token && external?.observerFile && !external.managed) {
      this.channel = external
      this.ownsChannel = false
      for (const fn of this.listeners) fn(external)
      this.listeners.clear()
      return external
    }

    const bin = findAlexBinary({ configured: this.binary, env: this.env })
    if (!bin) {
      throw new Error('alex binary not found on PATH or ~/.local/bin (install with https://github.com/automagik-si/alex)')
    }

    mkdirSync(this.runtimeDir, { recursive: true, mode: 0o700 })
    mkdirSync(this.workspaceDir, { recursive: true })

    const socket = join(this.runtimeDir, 'control.sock')
    const tokenFile = join(this.runtimeDir, 'token')
    const observerFile = join(this.runtimeDir, 'observer.addr')
    const journalFile = join(this.runtimeDir, 'journal.jsonl')

    const args = [
      this.runtimeMode,
      '--runtime-dir', this.runtimeDir,
      '--socket', socket,
      '--token-file', tokenFile,
      '--observer-file', observerFile,
      '--cwd', this.workspaceDir,
      '--lifeline-stdin',
    ]
    if (this.listenAddr) args.push('--listen', this.listenAddr)
    if (this.baseUrl) args.push('--base-url', this.baseUrl)
    if (this.model) args.push('--model', this.model)
    if (this.thinking) args.push('--thinking', this.thinking)
    if (!this.enableTools) args.push('--no-tools')
    if (this.allowUnauthenticated) args.push('--allow-unauthenticated')

    const childEnv = this.apiKey ? { ...this.env, AUTOMAGIK_LLM_API_KEY: this.apiKey } : this.env
    const child = spawn(bin, args, {
      cwd: this.workspaceDir,
      env: childEnv,
      stdio: ['pipe', 'ignore', 'pipe'],
      windowsHide: true,
    })
    this.child = child
    child.stderr?.setEncoding('utf8')
    child.stderr?.on('data', (chunk) => {
      this.stderr = (this.stderr + chunk).slice(-4000)
    })

    let exited = null
    child.once('exit', (code, sig) => {
      exited = { code, sig }
      if (this.child === child) this.child = null
    })
    child.once('error', (err) => {
      exited = { error: err }
    })

    const deadline = Date.now() + this.startupTimeoutMs
    while (!this.stopped && Date.now() < deadline) {
      if (exited) {
        const tail = this.stderr.trim().split('\n').slice(-3).join(' ')
        throw new Error(`alex daemon exited during startup (${exited.error?.message ?? exited.sig ?? exited.code})${tail ? `: ${tail}` : ''}`)
      }
      if (existsSync(socket) && existsSync(tokenFile) && existsSync(observerFile)) {
        let token = ''
        try { token = readFileSync(tokenFile, 'utf8').trim() } catch {}
        if (token.length >= 32 && await probeHealth(socket, token)) {
          const ch = Object.freeze({ socket, controlSocket: socket, token, tokenFile, observerFile, journalFile, listenAddr: this.listenAddr, mode: this.runtimeMode, managed: true })
          this.channel = ch
          this.ownsChannel = true
          Object.defineProperty(globalThis, ALEX_CHANNEL, { value: ch, configurable: true, writable: true })
          this.log(`alex-harness: ${this.runtimeMode} ready (pid ${child.pid})`)
          for (const fn of this.listeners) fn(ch)
          this.listeners.clear()
          return ch
        }
      }
      await sleep(50)
    }

    await this.stop()
    throw new Error(`alex daemon did not become healthy within ${this.startupTimeoutMs} ms${this.stderr ? `: ${this.stderr.trim().slice(-240)}` : ''}`)
  }

  async stop() {
    this.stopped = true
    const child = this.child
    this.child = null
    if (this.ownsChannel && globalThis[ALEX_CHANNEL] === this.channel) {
      delete globalThis[ALEX_CHANNEL]
    }
    this.channel = null
    if (!child || child.exitCode !== null || child.signalCode !== null) return
    await new Promise((resolve) => {
      let settled = false
      const done = () => {
        if (settled) return
        settled = true
        clearTimeout(hard)
        resolve()
      }
      child.once('exit', done)
      try { child.stdin?.end() } catch {}
      try { child.kill('SIGTERM') } catch {}
      const hard = setTimeout(() => {
        try { child.kill('SIGKILL') } catch {}
        done()
      }, 2000)
      hard.unref?.()
    })
  }
}
