/**
 * The Connect bridge (server/connectBridge.ts), typed. Everything here is
 * read-only discovery or a write into this machine's own Alex Vault; no secret
 * is ever returned by the bridge, and none is kept by this module.
 */

export interface VaultEntry {
  reference: string;
  group_id: string;
  kind: string;
  version: number;
  epoch: number;
  suite: string;
  readable: boolean;
  masked_preview: string;
  dest_binding: string | null;
  binding_mode: string;
  recipient_count: number;
  updated_at: number;
}

export interface VaultKdf { algorithm: string; calibrated_ms: number; iterations: number; memory_kib: number; parallelism: number }

export interface VaultSnapshot {
  initialized: boolean;
  suite: string;
  vaultId?: string | null;
  epoch?: number;
  counter: number;
  deviceFactorBound?: boolean;
  kdf?: VaultKdf | null;
  signingPksHash?: string | null;
  entryCount: number;
  standards: string[];
  entries: VaultEntry[];
}

export interface SuggestedRepo { nameWithOwner: string; isPrivate: boolean; description: string }

export interface ConnectedRepo {
  nameWithOwner: string;
  isPrivate: boolean;
  defaultBranch: string;
  description: string;
  connectedAt: string;
  readOnly: true;
}

/** A data point connected through Step II. The bridge keeps references and masked previews only. */
export interface ConnectedSource {
  id: string;
  label: string;
  host: string | null;
  refs: string[];
  maskedPreviews: Record<string, string>;
  connectedAt: string;
  readOnly: true;
}

/** One of Alex's own plugins, as the bridge enabled it. Names, sizes and timings only. */
export interface EnabledPluginReceipt {
  id: string;
  name: string;
  kind: 'plugin' | 'skill';
  reason: string;
  binary: string;
  sizeLabel: string;
  status: 'active' | 'ready';
  elapsedMs: number;
  detail: string;
  enabledAt: string;
}

export interface ExploreStep {
  id: string;
  label: string;
  status: 'running' | 'done' | 'error';
  detail: string;
  elapsedMs?: number;
}

export interface ExploreProcessItem {
  name: string;
  runtime: 'docker' | 'systemd' | 'process';
  port: string | null;
  addr: string | null;
  cwd: string | null;
  hasEnv: boolean;
}

export interface ExploreCredentialSource {
  path: string;
  kind: 'env_file' | 'docker_env' | 'local_endpoint';
  keys: string[];
}

export interface ExploreDiscoveredService {
  id: string;
  label: string;
  ports: string[];
  runtimes: string[];
  instances: string[];
  credentialSources: ExploreCredentialSource[];
  hasCredentials: boolean;
  localEndpoint: string | null;
}

export interface ExploreReport {
  target: string;
  hostname: string;
  os: string;
  uptime: string;
  depth: 'standard' | 'deep';
  runtimesDetected: string[];
  processCount: number;
  containerCount: number;
  unitCount: number;
  services: ExploreDiscoveredService[];
  otherProcesses: ExploreProcessItem[];
  deepExtras?: { composeFiles: string[]; proxyHosts: string[]; pm2Apps: string[] };
  exploredAt: string;
  elapsedMs: number;
}

export interface ExploreSshResult {
  ok: true;
  report: ExploreReport;
  source: ConnectedSource;
  connectedSources: ConnectedSource[];
  vault: VaultSnapshot;
}

export interface SshSealReceipt {
  id: string;
  label: string;
  host: string | null;
  refCount: number;
  refs: string[];
  maskedPreviews: Record<string, string>;
}

export interface SshSealResult {
  ok: true;
  sealed: SshSealReceipt[];
  needsManual: string[];
  connectedSources: ConnectedSource[];
  vault: VaultSnapshot;
  elapsedMs: number;
}

export interface HostState {
  github: { authenticated: boolean; account: string | null; scopes: string[]; suggestedRepos: SuggestedRepo[] };
  arca: { installed: boolean };
  voice: { engine: string; lanes: string[] };
  connectedRepos: ConnectedRepo[];
  /** Older bridges may not send these yet. */
  connectedSources?: ConnectedSource[];
  /** Alex's own read-only SSH key, made in its sandbox. Public half and commands only; null if it could not be made. */
  ssh?: SshGrant | null;
  enabledPlugins?: EnabledPluginReceipt[];
  sshTarget?: string | null;
  lastExplore?: ExploreReport | null;
}

export interface SshGrant {
  publicKey: string;
  fingerprint: string;
  /** One line that appends the public key to the server's authorized_keys. */
  installCommand: string;
  /** One line that removes it again. */
  revokeCommand: string;
}

/** What one SSH test found: names of services only, never a value read off the server. */
export interface SshConnectResult {
  ok: true;
  hostname: string;
  os: string;
  discovered: string[];
  elapsedMs: number;
  source: ConnectedSource;
  connectedSources: ConnectedSource[];
  vault: VaultSnapshot;
}

/** `user@host`, `host` or `user@host:2222`: the same shape the bridge accepts. */
export const RE_SSH_TARGET = /^(?:[A-Za-z0-9._-]{1,64}@)?[A-Za-z0-9._-]{1,192}(?::\d{1,5})?$/;

export interface EnablePluginsRequest {
  plugins: string[];
  origin?: string;
  sources?: string[];
  reasons?: Record<string, string>;
}

export interface EnablePluginsResult {
  ok: true;
  tool: string;
  args: { plugins: string[]; origin?: string; sources?: string[] };
  elapsedMs: number;
  enabled: EnabledPluginReceipt[];
  enabledPlugins: EnabledPluginReceipt[];
}

export interface ConnectState { vault: VaultSnapshot; host: HostState }

export interface RepoResult { ok: boolean; connectedRepos: ConnectedRepo[]; verified: ConnectedRepo[]; errors: { repo: string; error: string }[] }

/** Same shapes the bridge enforces, so a bad field is caught before anything is sent. */
export const RE_NAMESPACE = /^[a-z][a-z0-9_-]{0,31}$/;
export const RE_KEY = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/;
export const RE_HOST = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const RE_REPO = /^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,100}$/;

/** `owner/repo`, a GitHub URL, or a clone URL → `owner/repo`, or null. */
export function repoSlug(input: string): string | null {
  const slug = input
    .trim()
    .replace(/^git@github\.com:/i, '')
    .replace(/^(?:https?:\/\/)?(?:www\.)?github\.com\//i, '')
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '')
    .split(/[?#]/)[0]
    .split('/')
    .slice(0, 2)
    .join('/');
  return RE_REPO.test(slug) ? slug : null;
}

export class ConnectError extends Error {
  constructor(message: string, readonly status: number) { super(message); this.name = 'ConnectError'; }
}

const BASE = '/_alex/connect';

async function call<T>(method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      signal,
      cache: 'no-store',
      headers: body === undefined ? undefined : { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    throw new ConnectError('A ponte de conexão não está acessível daqui.', 0);
  }
  let data: unknown = null;
  try { data = await res.json(); } catch { /* an empty or non-JSON answer is handled below */ }
  // The repos endpoint answers 422 with a full result when nothing verified.
  if (!res.ok && !(res.status === 422 && data && typeof data === 'object' && 'connectedRepos' in data)) {
    const message = data && typeof data === 'object' && 'error' in data && typeof data.error === 'string' ? data.error : `Resposta da ponte de conexão (${res.status})`;
    throw new ConnectError(message, res.status);
  }
  return data as T;
}

export const fetchConnectState = (signal?: AbortSignal) => call<ConnectState>('GET', '/state', undefined, signal);
export const connectRepos = (repos: string[]) => call<RepoResult>('POST', '/repos', { repos });
export const disconnectRepo = (repo: string) => call<{ ok: true; connectedRepos: ConnectedRepo[] }>('DELETE', '/repos', { repo });

/** Alex's public key and the two commands around it, made on first ask. */
export const fetchSshKey = () => call<{ ok: true } & SshGrant>('GET', '/ssh/key');
/** Test SSH with Alex's own key, then list what runs there. The target is sealed as `ssh/target`. */
export const connectSsh = (target: string) => call<SshConnectResult>('POST', '/ssh/connect', { target });

/**
 * Phase 1 (read-only metadata only): stream a delegated Explore task over SSH.
 * Emits live SSE `step` updates and resolves with the structured `ExploreReport`.
 * Zero secret values are ever read or returned by this endpoint.
 */
export async function exploreSshStream(options: {
  target?: string;
  depth?: 'standard' | 'deep';
  onStep?: (step: ExploreStep) => void;
  signal?: AbortSignal;
}): Promise<ExploreSshResult> {
  let res: Response;
  try {
    res = await fetch(`${BASE}/ssh/explore`, {
      method: 'POST',
      signal: options.signal,
      cache: 'no-store',
      headers: { 'content-type': 'application/json', accept: 'text/event-stream' },
      body: JSON.stringify({
        ...(options.target ? { target: options.target } : {}),
        ...(options.depth ? { depth: options.depth } : {}),
      }),
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    throw new ConnectError('A ponte de conexão não está acessível daqui.', 0);
  }

  if (!res.ok) {
    let message = `A inspeção falhou (${res.status})`;
    try {
      const parsed = (await res.json()) as { error?: string };
      if (parsed?.error) message = parsed.error;
    } catch {
      // ignore non-json
    }
    throw new ConnectError(message, res.status);
  }

  if (!res.body) {
    throw new ConnectError('O fluxo de inspeção retornou resposta vazia.', 500);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let finalResult: ExploreSshResult | null = null;
  let streamError: string | null = null;

  const consumeBlock = (block: string) => {
    let eventName = 'message';
    const dataLines: string[] = [];
    for (const rawLine of block.split(/\r?\n/)) {
      if (rawLine.startsWith('event:')) eventName = rawLine.slice(6).trim();
      else if (rawLine.startsWith('data:')) dataLines.push(rawLine.slice(5).trim());
    }
    if (!dataLines.length) return;
    const rawJson = dataLines.join('\n');
    try {
      const payload = JSON.parse(rawJson) as Record<string, unknown>;
      if (eventName === 'step') {
        options.onStep?.(payload as unknown as ExploreStep);
      } else if (eventName === 'done') {
        finalResult = payload as unknown as ExploreSshResult;
      } else if (eventName === 'error') {
        streamError = typeof payload.error === 'string' ? payload.error : 'A inspeção SSH falhou.';
      }
    } catch {
      // ignore malformed frame
    }
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split(/\r?\n\r?\n/);
      buffer = parts.pop() ?? '';
      for (const part of parts) {
        if (part.trim()) consumeBlock(part);
      }
    }
    if (buffer.trim()) consumeBlock(buffer);
  } finally {
    reader.releaseLock();
  }

  if (streamError) throw new ConnectError(streamError, 422);
  if (!finalResult) throw new ConnectError('O fluxo de inspeção terminou antes de retornar o relatório.', 500);
  return finalResult;
}

/**
 * Phase 2 (explicit user consent only): seal credentials for selected discovered
 * services directly SSH -> Alex Vault on the bridge. Returns masked refs only.
 */
export const sealDiscoveredServices = (services: string[], target?: string) =>
  call<SshSealResult>('POST', '/ssh/seal', target ? { services, target } : { services });

export interface SourceTarget { id: string; label: string; destHost?: string }
export interface SourceField { key: string; value: string }

/**
 * Connect one data point: the bridge seals every field into the vault, binds
 * them to the host it finds in a URL or DSN field (or `destHost`), and returns a
 * receipt of references and masked previews. Values are scrubbed from any error.
 */
export async function connectSourceFields(
  target: SourceTarget,
  fields: SourceField[],
): Promise<{ ok: true; source: ConnectedSource; connectedSources: ConnectedSource[]; vault: VaultSnapshot }> {
  try {
    const { id, label, destHost } = target;
    return await call('POST', '/source', destHost ? { id, label, destHost, fields } : { id, label, fields });
  } catch (err) {
    throw scrub(err, fields.map((f) => f.value));
  }
}

export const disconnectSourceById = (id: string) => call<{ ok: true; connectedSources: ConnectedSource[] }>('DELETE', '/source', { id });

/** The tool call Alex makes on himself: `runtime.enable_plugins`. Plugin ids and reasons only. */
export const enablePlugins = (request: EnablePluginsRequest) => call<EnablePluginsResult>('POST', '/plugins/enable', request);

function scrub(err: unknown, secrets: string[]): unknown {
  if (!(err instanceof ConnectError)) return err;
  let message = err.message;
  for (const s of secrets) {
    if (s.length >= 4) message = message.split(s).join('•••');
    const t = s.trim();
    if (t.length >= 4 && t !== s) message = message.split(t).join('•••');
  }
  return new ConnectError(message, err.status);
}
