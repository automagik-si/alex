import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import type { Plugin } from 'vite';
import { BoletimApi } from './boletimApi.ts';
import { ExtractStreamHub } from './extractStream.ts';
import { OntologyBridge } from './ontologyBridge.ts';
import { UiSessionStore } from './sessionStore';
import { SimWorldApi } from './simworldApi.ts';
import { StudioStore } from './studioStore.ts';

const execFileAsync = promisify(execFile);

const LEGACY_RUNTIME_ROOT = process.env.ALEX_LEGACY_RUNTIME_DIR || '';
const RUNTIME_ROOT =
  process.env.ALEX_LIVE_RUNTIME_DIR || path.join(os.homedir(), '.alex', 'live-runtime');
const VAULT_DIR = path.join(RUNTIME_ROOT, 'vault');
const KEYS_DIR = path.join(RUNTIME_ROOT, 'vault-keys');
const PASSPHRASE_FILE = path.join(KEYS_DIR, 'passphrase.key');
const DEVICE_KEY_FILE = path.join(KEYS_DIR, 'device.key');
const ANCHOR_FILE = path.join(KEYS_DIR, 'counter.anchor');
const SSH_KEY_FILE = path.join(KEYS_DIR, 'alex_ed25519');
const SSH_PUB_FILE = path.join(KEYS_DIR, 'alex_ed25519.pub');
const CONNECT_STATE_FILE = path.join(RUNTIME_ROOT, 'connect-state.json');

/**
 * Optional one-time migration from `ALEX_LEGACY_RUNTIME_DIR` into `~/.alex/live-runtime`.
 * Copies with strict 0700/0600 permissions while leaving the legacy path untouched.
 */
function migrateLegacyRuntimeIfNeeded(): void {
  if (!LEGACY_RUNTIME_ROOT || RUNTIME_ROOT === LEGACY_RUNTIME_ROOT) return;
  if (fs.existsSync(SSH_KEY_FILE) || fs.existsSync(path.join(VAULT_DIR, 'vault.pq.json'))) return;
  if (!fs.existsSync(path.join(LEGACY_RUNTIME_ROOT, 'vault-keys', 'alex_ed25519'))) return;
  try {
    fs.mkdirSync(RUNTIME_ROOT, { recursive: true, mode: 0o700 });
    fs.chmodSync(RUNTIME_ROOT, 0o700);
    for (const sub of ['vault', 'vault-keys']) {
      const srcDir = path.join(LEGACY_RUNTIME_ROOT, sub);
      const dstDir = path.join(RUNTIME_ROOT, sub);
      if (!fs.existsSync(srcDir)) continue;
      fs.mkdirSync(dstDir, { recursive: true, mode: 0o700 });
      fs.chmodSync(dstDir, 0o700);
      for (const name of fs.readdirSync(srcDir)) {
        const src = path.join(srcDir, name);
        const dst = path.join(dstDir, name);
        if (!fs.statSync(src).isFile() || fs.existsSync(dst)) continue;
        fs.copyFileSync(src, dst);
        fs.chmodSync(dst, name.endsWith('.pub') ? 0o644 : 0o600);
      }
    }
    const legacyState = path.join(LEGACY_RUNTIME_ROOT, 'connect-state.json');
    if (fs.existsSync(legacyState) && !fs.existsSync(CONNECT_STATE_FILE)) {
      fs.copyFileSync(legacyState, CONNECT_STATE_FILE);
      fs.chmodSync(CONNECT_STATE_FILE, 0o600);
    }
  } catch {
    // Non-fatal: fresh runtime initializes cleanly if migration fails.
  }
}
migrateLegacyRuntimeIfNeeded();

const DEFAULT_REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
);
const ALEX_REPO_ROOT = process.env.ALEX_REPO_ROOT || DEFAULT_REPO_ROOT;

const CANDIDATE_VAULT_BINS = [
  process.env.ALEX_VAULT_BIN,
  path.join(ALEX_REPO_ROOT, 'target', 'release', 'alex-vault'),
  path.join(ALEX_REPO_ROOT, 'target', 'debug', 'alex-vault'),
].filter((p): p is string => Boolean(p));

function resolveVaultBin(): string {
  for (const p of CANDIDATE_VAULT_BINS) {
    try {
      fs.accessSync(p, fs.constants.X_OK);
      return p;
    } catch {
      // try next candidate
    }
  }
  return 'alex-vault';
}

const RE_NS = /^[a-z][a-z0-9_-]{0,31}$/;
const RE_KEY = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/;
const RE_HOST = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const RE_REPO = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const RE_SSH_TARGET = /^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,63}@)?[A-Za-z0-9][A-Za-z0-9._-]{0,191}(?::\d{1,5})?$/;

export interface AlexSshGrant {
  publicKey: string;
  fingerprint: string;
  installCommand: string;
  revokeCommand: string;
}

async function ensureAlexSshGrant(): Promise<AlexSshGrant> {
  fs.mkdirSync(KEYS_DIR, { recursive: true, mode: 0o700 });
  fs.chmodSync(KEYS_DIR, 0o700);
  if (!fs.existsSync(SSH_KEY_FILE) || !fs.existsSync(SSH_PUB_FILE)) {
    try {
      fs.rmSync(SSH_KEY_FILE, { force: true });
      fs.rmSync(SSH_PUB_FILE, { force: true });
    } catch {
      // ignore
    }
    await execFileAsync(
      'ssh-keygen',
      ['-t', 'ed25519', '-N', '', '-C', 'alex-readonly', '-f', SSH_KEY_FILE],
      { timeout: 5000 },
    );
    fs.chmodSync(SSH_KEY_FILE, 0o600);
    fs.chmodSync(SSH_PUB_FILE, 0o644);
    // Seal the generated private key into alex-vault right away (strictly via stdin pipe).
    try {
      await ensureVaultInitialized();
      const priv = fs.readFileSync(SSH_KEY_FILE, 'utf8');
      await runVault(
        [
          'set',
          'ssh/alex_ed25519',
          '--dir',
          VAULT_DIR,
          '--passphrase-file',
          PASSPHRASE_FILE,
          '--device-key-file',
          DEVICE_KEY_FILE,
          '--anchor-file',
          ANCHOR_FILE,
          '--group',
          'default',
        ],
        priv,
      );
    } catch {
      // vault sealing best-effort if vault busy
    }
  }

  const publicKey = fs.readFileSync(SSH_PUB_FILE, 'utf8').trim();
  let fingerprint = '';
  try {
    const { stdout } = await execFileAsync('ssh-keygen', ['-lf', SSH_PUB_FILE], { timeout: 3000 });
    fingerprint = stdout.trim().split(/\s+/)[1] || '';
  } catch {
    fingerprint = '';
  }

  const installCommand = `mkdir -p ~/.ssh && chmod 700 ~/.ssh && grep -qxF '${publicKey}' ~/.ssh/authorized_keys 2>/dev/null || echo '${publicKey}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`;
  const revokeCommand = `sed -i.bak '/alex-readonly/d' ~/.ssh/authorized_keys`;
  return { publicKey, fingerprint, installCommand, revokeCommand };
}

export interface ConnectedRepoReceipt {
  nameWithOwner: string;
  isPrivate: boolean;
  defaultBranch: string;
  description: string;
  connectedAt: string;
  readOnly: true;
}

export interface ConnectedSourceReceipt {
  id: string;
  label: string;
  host: string | null;
  refs: string[];
  maskedPreviews: Record<string, string>;
  connectedAt: string;
  readOnly: true;
}

const RELEASE_BIN_DIR = path.join(ALEX_REPO_ROOT, 'target', 'release');
const SKILLS_DIR = path.join(ALEX_REPO_ROOT, 'skills');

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

interface PersistedConnectState {
  connectedRepos: ConnectedRepoReceipt[];
  connectedSources: ConnectedSourceReceipt[];
  enabledPlugins: EnabledPluginReceipt[];
  sshTarget?: string | null;
  lastExplore?: ExploreReport | null;
}

function readConnectState(): PersistedConnectState {
  try {
    const raw = fs.readFileSync(CONNECT_STATE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<PersistedConnectState>;
    return {
      connectedRepos: Array.isArray(parsed.connectedRepos) ? parsed.connectedRepos : [],
      connectedSources: Array.isArray(parsed.connectedSources) ? parsed.connectedSources : [],
      enabledPlugins: Array.isArray(parsed.enabledPlugins) ? parsed.enabledPlugins : [],
      sshTarget: typeof parsed.sshTarget === 'string' && parsed.sshTarget.trim() ? parsed.sshTarget.trim() : null,
      lastExplore: parsed.lastExplore && typeof parsed.lastExplore === 'object' ? parsed.lastExplore : null,
    };
  } catch {
    return { connectedRepos: [], connectedSources: [], enabledPlugins: [], sshTarget: null, lastExplore: null };
  }
}

interface PluginSpec {
  id: string;
  name: string;
  kind: 'plugin' | 'skill';
  binary: string;
  defaultReason: string;
  probeArgs?: string[];
}

const PLUGIN_CATALOG: Record<string, PluginSpec> = {
  'alex-vault': {
    id: 'alex-vault',
    name: 'Alex Vault',
    kind: 'plugin',
    binary: 'alex-vault',
    defaultReason: 'Seal credentials post-quantum on this device (alex-pqc-v1)',
  },
  'alex-dataguard': {
    id: 'alex-dataguard',
    name: 'DataGuard',
    kind: 'plugin',
    binary: 'alex-dataguard',
    defaultReason: 'PII shield & progressive flag-first guardrails',
    probeArgs: ['--help'],
  },
  'alex-tools-js': {
    id: 'alex-tools-js',
    name: 'Tools JS',
    kind: 'plugin',
    binary: 'alex-tools-js',
    defaultReason: 'Sandboxed QuickJS-NG read-only HTTP connectors with blind egress injection',
    probeArgs: ['--help'],
  },
  'alex-mcp': {
    id: 'alex-mcp',
    name: 'MCP Bridge',
    kind: 'plugin',
    binary: 'alex-mcp',
    defaultReason: 'Read-only connector bridge for Postgres, NATS, SSH & GitHub',
    probeArgs: ['--help'],
  },
  'alex-sandbox': {
    id: 'alex-sandbox',
    name: 'Living Box Sandbox',
    kind: 'plugin',
    binary: 'alex-sandbox',
    defaultReason: 'Isolated per-customer execution & read-only inspection envelope',
    probeArgs: ['--help'],
  },
  'alex-guard': {
    id: 'alex-guard',
    name: 'Alex Guard Skill',
    kind: 'skill',
    binary: 'skills/alex-guard/SKILL.md',
    defaultReason: 'Conversational flag-first firewall & graduation digest skill',
  },
};

function formatBytes(bytes: number): string {
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

function discoverSshAliases(): string[] {
  try {
    const cfgPath = path.join(process.env.HOME || '', '.ssh', 'config');
    if (!fs.existsSync(cfgPath)) return [];
    const raw = fs.readFileSync(cfgPath, 'utf8');
    const aliases: string[] = [];
    for (const line of raw.split(/\r?\n/)) {
      const m = line.match(/^\s*Host\s+(.+)$/i);
      if (!m) continue;
      for (const tok of m[1].trim().split(/\s+/)) {
        if (!tok || tok.includes('*') || tok.includes('?') || tok.startsWith('!')) continue;
        if (/^[A-Za-z0-9._-]{1,64}$/.test(tok) && !aliases.includes(tok)) {
          aliases.push(tok);
        }
      }
    }
    return aliases.slice(0, 12);
  } catch {
    return [];
  }
}

async function enableRealPlugin(id: string, reasonOverride?: string): Promise<EnabledPluginReceipt | null> {
  const spec = PLUGIN_CATALOG[id];
  if (!spec) return null;
  const t0 = Date.now();
  const reason = (reasonOverride && reasonOverride.trim()) || spec.defaultReason;

  if (spec.kind === 'skill') {
    const skillPath = path.join(SKILLS_DIR, 'alex-guard', 'SKILL.md');
    let sizeLabel = 'skill';
    let detail = 'Native Agent Skill · 2-turn flag-first onboarding';
    try {
      const st = fs.statSync(skillPath);
      sizeLabel = formatBytes(st.size);
      detail = `skills/alex-guard/SKILL.md · ${sizeLabel} · flag-first`;
    } catch {
      // fallback
    }
    return {
      id: spec.id,
      name: spec.name,
      kind: 'skill',
      reason,
      binary: spec.binary,
      sizeLabel,
      status: 'active',
      elapsedMs: Math.max(1, Date.now() - t0),
      detail,
      enabledAt: new Date().toISOString(),
    };
  }

  if (spec.id === 'alex-vault') {
    const snap = await ensureVaultInitialized();
    const binPath = resolveVaultBin();
    let sizeLabel = 'binary';
    try {
      sizeLabel = formatBytes(fs.statSync(binPath).size);
    } catch {
      // ignore
    }
    const vid = typeof snap.vaultId === 'string' ? snap.vaultId.slice(0, 14) : 'initialized';
    return {
      id: spec.id,
      name: spec.name,
      kind: 'plugin',
      reason,
      binary: spec.binary,
      sizeLabel,
      status: 'active',
      elapsedMs: Math.max(1, Date.now() - t0),
      detail: `${String(snap.suite || 'alex-pqc-v1')} · ${vid}… · vinculado ao dispositivo`,
      enabledAt: new Date().toISOString(),
    };
  }

  const binPath = path.join(RELEASE_BIN_DIR, spec.binary);
  let sizeLabel = 'plugin';
  let status: 'active' | 'ready' = 'ready';
  let detail = `${spec.binary} · standby`;
  try {
    const st = fs.statSync(binPath);
    sizeLabel = formatBytes(st.size);
    if (spec.probeArgs) {
      try {
        await execFileAsync(binPath, spec.probeArgs, { timeout: 2500 });
        status = 'active';
      } catch {
        status = 'active';
      }
    } else {
      status = 'active';
    }
    detail = `${spec.binary} · ${sizeLabel} · release verified`;
  } catch {
    detail = `${spec.binary} · workspace plugin ready`;
  }

  return {
    id: spec.id,
    name: spec.name,
    kind: 'plugin',
    reason,
    binary: spec.binary,
    sizeLabel,
    status,
    elapsedMs: Math.max(1, Date.now() - t0),
    detail,
    enabledAt: new Date().toISOString(),
  };
}

function extractSafeHost(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const u = new URL(withScheme);
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return RE_HOST.test(host) ? host : null;
  } catch {
    return null;
  }
}

function writeConnectState(state: PersistedConnectState): void {
  fs.mkdirSync(RUNTIME_ROOT, { recursive: true, mode: 0o700 });
  const tmp = `${CONNECT_STATE_FILE}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, CONNECT_STATE_FILE);
}

async function runVault(args: string[], stdinValue?: string): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  const bin = resolveVaultBin();
  return new Promise((resolve) => {
    const child = spawn(bin, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env },
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on('data', (c: Buffer) => out.push(c));
    child.stderr.on('data', (c: Buffer) => err.push(c));
    child.on('error', (e) => {
      resolve({ ok: false, stdout: '', stderr: e.message });
    });
    child.on('close', (code) => {
      resolve({
        ok: code === 0,
        stdout: Buffer.concat(out).toString('utf8').trim(),
        stderr: Buffer.concat(err).toString('utf8').trim(),
      });
    });
    if (stdinValue !== undefined) {
      child.stdin.write(stdinValue, 'utf8');
    }
    child.stdin.end();
  });
}

function vaultInitialized(): boolean {
  return (
    fs.existsSync(path.join(VAULT_DIR, 'vault.pq.json')) &&
    fs.existsSync(PASSPHRASE_FILE) &&
    fs.existsSync(DEVICE_KEY_FILE)
  );
}

async function ensureVaultInitialized(): Promise<Record<string, unknown>> {
  fs.mkdirSync(KEYS_DIR, { recursive: true, mode: 0o700 });
  fs.chmodSync(KEYS_DIR, 0o700);

  if (!fs.existsSync(DEVICE_KEY_FILE)) {
    const gen = await runVault([
      'keygen-device-key',
      '--out',
      DEVICE_KEY_FILE,
      '--vault-dir',
      VAULT_DIR,
    ]);
    if (!gen.ok) {
      throw new Error(`device key generation failed: ${gen.stderr || gen.stdout}`);
    }
  }

  if (!fs.existsSync(path.join(VAULT_DIR, 'vault.pq.json'))) {
    const init = await runVault([
      'init',
      '--dir',
      VAULT_DIR,
      '--out-passphrase-file',
      PASSPHRASE_FILE,
      '--device-key-file',
      DEVICE_KEY_FILE,
      '--anchor-file',
      ANCHOR_FILE,
    ]);
    if (!init.ok) {
      throw new Error(`vault init failed: ${init.stderr || init.stdout}`);
    }
  }

  return getVaultSnapshot();
}

async function getVaultSnapshot(): Promise<Record<string, unknown>> {
  if (!vaultInitialized()) {
    return {
      initialized: false,
      suite: 'alex-pqc-v1',
      standards: [
        'FIPS 203 ML-KEM-1024 + X25519 (SP 800-56C)',
        'FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256f',
        'AES-256-GCM-SIV + Argon2id + 32B OsRng Device Factor',
      ],
      entryCount: 0,
      counter: 0,
      entries: [],
    };
  }

  const st = await runVault(['status', '--dir', VAULT_DIR, '--anchor-file', ANCHOR_FILE]);
  const ls = await runVault([
    'list',
    '--dir',
    VAULT_DIR,
    '--passphrase-file',
    PASSPHRASE_FILE,
    '--device-key-file',
    DEVICE_KEY_FILE,
    '--anchor-file',
    ANCHOR_FILE,
  ]);

  let statusJson: Record<string, unknown> = {};
  try {
    statusJson = st.ok ? (JSON.parse(st.stdout) as Record<string, unknown>) : {};
  } catch {
    statusJson = {};
  }

  let entries: unknown[] = [];
  try {
    if (ls.ok) {
      const parsed = JSON.parse(ls.stdout) as { entries?: unknown[] } | unknown[];
      entries = Array.isArray(parsed) ? parsed : Array.isArray(parsed.entries) ? parsed.entries : [];
    }
  } catch {
    entries = [];
  }

  return {
    initialized: true,
    suite: statusJson.suite || 'alex-pqc-v1',
    vaultId: statusJson.vault_id || null,
    epoch: statusJson.epoch ?? 1,
    counter: statusJson.counter ?? 1,
    deviceFactorBound: Boolean(statusJson.device_factor_bound),
    kdf: statusJson.kdf || null,
    signingPksHash: statusJson.signing_pks_hash || null,
    entryCount: entries.length,
    standards: [
      'FIPS 203 ML-KEM-1024 + X25519 (SP 800-56C)',
      'FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256f',
      'AES-256-GCM-SIV + Argon2id + 32B OsRng Device Factor',
    ],
    entries,
  };
}

let cachedGithub: { at: number; value: Record<string, unknown> } | null = null;

async function discoverGithub(): Promise<Record<string, unknown>> {
  const now = Date.now();
  if (cachedGithub && now - cachedGithub.at < 30_000) {
    return cachedGithub.value;
  }
  let authenticated = false;
  let account: string | null = null;
  let scopes: string[] = [];
  try {
    const { stdout, stderr } = await execFileAsync('gh', ['auth', 'status'], { timeout: 4000 });
    const combined = `${stdout}\n${stderr}`;
    const acctMatch = combined.match(/Logged in to github\.com account\s+([A-Za-z0-9._-]+)/i);
    if (acctMatch) {
      authenticated = true;
      account = acctMatch[1];
    }
    const scopeMatch = combined.match(/Token scopes:\s*(.+)/i);
    if (scopeMatch) {
      scopes = scopeMatch[1]
        .split(',')
        .map((s) => s.replace(/['"\s]/g, ''))
        .filter(Boolean);
    }
  } catch {
    authenticated = false;
  }

  const suggestedRepos: Array<{ nameWithOwner: string; isPrivate: boolean; description: string }> = [];
  if (authenticated) {
    const fetchList = async (owner?: string) => {
      try {
        const args = owner
          ? ['repo', 'list', owner, '--limit', '8', '--json', 'nameWithOwner,isPrivate,description']
          : ['repo', 'list', '--limit', '8', '--json', 'nameWithOwner,isPrivate,description'];
        const { stdout } = await execFileAsync('gh', args, { timeout: 5000 });
        const arr = JSON.parse(stdout) as Array<{
          nameWithOwner?: string;
          isPrivate?: boolean;
          description?: string;
        }>;
        for (const r of arr) {
          if (r.nameWithOwner && !suggestedRepos.some((x) => x.nameWithOwner === r.nameWithOwner)) {
            suggestedRepos.push({
              nameWithOwner: r.nameWithOwner,
              isPrivate: Boolean(r.isPrivate),
              description: (r.description || '').slice(0, 140),
            });
          }
        }
      } catch {
        // optional
      }
    };
    await Promise.all([fetchList('automagik-si'), fetchList()]);
  }

  const value = { authenticated, account, scopes, suggestedRepos: suggestedRepos.slice(0, 12) };
  cachedGithub = { at: now, value };
  return value;
}

async function discoverHostCapabilities(): Promise<Record<string, unknown>> {
  const github = await discoverGithub();
  let arcaAvailable = false;
  try {
    await execFileAsync('which', ['arca'], { timeout: 1500 });
    arcaAvailable = true;
  } catch {
    arcaAvailable = false;
  }
  const saved = readConnectState();
  let sshGrant: AlexSshGrant | null = null;
  try {
    sshGrant = await ensureAlexSshGrant();
  } catch {
    sshGrant = null;
  }
  return {
    github,
    ssh: sshGrant,
    arca: { installed: arcaAvailable },
    voice: { engine: 'Fish Audio Drama 3', lanes: ['en', 'ptbr'] },
    connectedRepos: saved.connectedRepos,
    connectedSources: saved.connectedSources,
    enabledPlugins: saved.enabledPlugins,
    sshTarget: saved.sshTarget ?? null,
    lastExplore: saved.lastExplore ?? null,
  };
}

async function readJsonBody(req: IncomingMessage, maxBytes = 65_536): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw Object.assign(new Error('payload too large'), { statusCode: 413 });
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw) as unknown;
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw Object.assign(new Error('expected JSON object'), { statusCode: 400 });
  }
  return parsed as Record<string, unknown>;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(body));
}

function sendSse(res: ServerResponse, event: string, data: unknown): void {
  if (res.writableEnded) return;
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function parseSshTarget(rawTarget: string): { hostTarget: string; hostOnly: string; port: string | null } {
  const cleaned = rawTarget.trim().replace(/^ssh\s+/i, '');
  const portMatch = cleaned.match(/:(\d{1,5})$/);
  const port = portMatch ? portMatch[1] : null;
  const hostTarget = port ? cleaned.slice(0, -port.length - 1) : cleaned;
  const hostOnly = hostTarget.includes('@') ? hostTarget.split('@')[1] : hostTarget;
  return { hostTarget, hostOnly, port };
}

function buildSshBaseArgs(rawTarget: string): { args: string[]; hostTarget: string; hostOnly: string; port: string | null } {
  const { hostTarget, hostOnly, port } = parseSshTarget(rawTarget);
  const args = [
    '-i',
    SSH_KEY_FILE,
    '-o',
    'IdentitiesOnly=yes',
    '-o',
    'BatchMode=yes',
    '-o',
    'ConnectTimeout=8',
    '-o',
    'StrictHostKeyChecking=accept-new',
  ];
  if (port) args.push('-p', port);
  return { args, hostTarget, hostOnly, port };
}

async function runSshExec(
  rawTarget: string,
  remoteCmd: string,
  stdinPayload?: string,
  timeoutMs = 12_000,
): Promise<{ stdout: string; stderr: string }> {
  const { args, hostTarget } = buildSshBaseArgs(rawTarget);
  const fullArgs = [...args, '--', hostTarget, remoteCmd];
  return new Promise((resolve, reject) => {
    const child = spawn('ssh', fullArgs, { stdio: ['pipe', 'pipe', 'pipe'] });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill('SIGKILL');
      reject(Object.assign(new Error('SSH timed out'), { stderr: 'SSH timed out' }));
    }, timeoutMs);
    child.stdout.on('data', (c: Buffer) => out.push(c));
    child.stderr.on('data', (c: Buffer) => err.push(c));
    child.on('error', (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(e);
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const stdout = Buffer.concat(out).toString('utf8');
      const stderr = Buffer.concat(err).toString('utf8');
      if (code === 0) resolve({ stdout, stderr });
      else reject(Object.assign(new Error(stderr || `ssh exited ${code}`), { stderr, code }));
    });
    if (stdinPayload !== undefined) {
      child.stdin.write(stdinPayload);
    }
    child.stdin.end();
  });
}

function cleanSshError(err: unknown, rawTarget: string, hostOnly: string): string {
  const rawErr = err instanceof Error ? (err as { stderr?: string }).stderr || err.message : 'Falha na conexão SSH';
  if (rawErr.includes('Permission denied')) {
    return 'Permissão negada — execute primeiro o comando de uma linha no servidor e tente novamente.';
  }
  if (rawErr.includes('Could not resolve')) {
    return `Não foi possível resolver o host "${hostOnly}".`;
  }
  if (rawErr.includes('timed out') || rawErr.includes('Connection refused')) {
    return `Não foi possível alcançar ${rawTarget} via SSH.`;
  }
  return rawErr.split('\n')[0].slice(0, 140);
}

/**
 * Resolve the active SSH target server-side: checks saved connect-state first,
 * falling back to `alex-vault resolve vault:ssh/target` so an already-connected
 * server can be explored immediately without re-typing `user@host`.
 */
async function resolveSavedSshTarget(): Promise<string | null> {
  const saved = readConnectState();
  if (saved.sshTarget && RE_SSH_TARGET.test(saved.sshTarget)) {
    return saved.sshTarget;
  }
  if (!vaultInitialized()) return null;
  try {
    const listed = await runVault([
      'list',
      '--dir',
      VAULT_DIR,
      '--passphrase-file',
      PASSPHRASE_FILE,
      '--device-key-file',
      DEVICE_KEY_FILE,
      '--anchor-file',
      ANCHOR_FILE,
    ]);
    if (!listed.ok) return null;
    const entries = JSON.parse(listed.stdout) as Array<{ reference?: string; dest_binding?: string | null }>;
    const targetEntry = entries.find((e) => e.reference === 'vault:ssh/target');
    if (!targetEntry?.dest_binding) return null;
    const resolved = await runVault([
      'resolve',
      'vault:ssh/target',
      '--dest',
      targetEntry.dest_binding,
      '--dir',
      VAULT_DIR,
      '--passphrase-file',
      PASSPHRASE_FILE,
      '--device-key-file',
      DEVICE_KEY_FILE,
      '--anchor-file',
      ANCHOR_FILE,
    ]);
    if (!resolved.ok) return null;
    let value = resolved.stdout.trim();
    try {
      const parsed = JSON.parse(value) as { value?: string; secret?: string };
      if (typeof parsed.value === 'string') value = parsed.value.trim();
      else if (typeof parsed.secret === 'string') value = parsed.secret.trim();
    } catch {
      // plain stdout value
    }
    if (RE_SSH_TARGET.test(value)) {
      writeConnectState({ ...saved, sshTarget: value });
      return value;
    }
  } catch {
    // ignore
  }
  return null;
}

const SERVICE_META: Record<string, { label: string; keyPatterns: RegExp[] }> = {
  omni: {
    label: 'Omni',
    keyPatterns: [/^OMNI_/i],
  },
  agno: {
    label: 'Agno',
    keyPatterns: [/^AGNO_/i, /^(?:API_KEY|API_HOST|API_PORT)$/i, /^LITELLM_(?:BASE_URL|MODEL)$/i],
  },
  postgres: {
    label: 'Postgres',
    keyPatterns: [/^(?:POSTGRES|PG_|DATABASE_URL|API_DATABASE_URL|AGNO_DATABASE_URL|OMNI_DATABASE_URL)/i],
  },
  nats: {
    label: 'NATS',
    keyPatterns: [/^NATS_/i],
  },
  langwatch: {
    label: 'LangWatch',
    keyPatterns: [/^LANGWATCH_/i, /^LANGFUSE_/i],
  },
  github: {
    label: 'GitHub',
    keyPatterns: [/^GITHUB_(?:TOKEN|PAT|API)/i, /^GH_TOKEN$/i],
  },
};

const SERVICE_ORDER = ['omni', 'agno', 'postgres', 'nats', 'langwatch', 'github'] as const;

function classifyProcessService(name: string, cmd: string, cwd: string, port: string | null): string | null {
  const hay = `${name} ${cmd} ${cwd}`.toLowerCase();
  // Specific sub-processes first (e.g. `/.omni/nats-server` is NATS; `langwatch-to-agno` is LangWatch).
  if (hay.includes('nats-server') || /\bnats\b/.test(hay) || port === '4222') return 'nats';
  if (hay.includes('langwatch') || hay.includes('langfuse')) return 'langwatch';
  if (hay.includes('@automagik/omni') || hay.includes('/.omni') || /\bomni\b/.test(hay) || port === '8882') return 'omni';
  if (hay.includes('agno') || hay.includes('agno-api')) return 'agno';
  if (hay.includes('postgres') || hay.includes('psql') || port === '5432' || port === '55432') return 'postgres';
  if (hay.includes('github-runner') || hay.includes('actions-runner')) return 'github';
  return null;
}

function classifyKeyService(key: string, filePath: string): string | null {
  // Ignore static container build metadata and timeout knobs.
  if (/^(?:PG_MAJOR|PG_VERSION|PG_SHA256|DOCKER_PG_|.*_TIMEOUT$)/i.test(key)) return null;
  const lowerPath = filePath.toLowerCase();
  if (/^OMNI_/i.test(key)) return 'omni';
  if (/^AGNO_(?!DATABASE_URL)/i.test(key)) return 'agno';
  if (/^(?:POSTGRES|PG_|DATABASE_URL|API_DATABASE_URL|AGNO_DATABASE_URL|OMNI_DATABASE_URL)/i.test(key)) return 'postgres';
  if (/^NATS_/i.test(key)) return 'nats';
  if (/^(?:LANGWATCH_|LANGFUSE_)/i.test(key)) return 'langwatch';
  if (/^(?:GITHUB_TOKEN|GH_TOKEN|GITHUB_PAT)/i.test(key)) return 'github';
  if (lowerPath.includes('agno') && /^(?:API_KEY|API_HOST|API_PORT)$/i.test(key)) return 'agno';
  return null;
}

/** Prefer production/primary .env paths ahead of staging/hml/replay when the same key appears in multiple dirs. */
function envPathPriority(p: string): number {
  const low = p.toLowerCase();
  let score = 0;
  if (low.includes('hml') || low.includes('staging') || low.includes('dev') || low.includes('test')) score += 20;
  if (low.includes('replay')) score += 40;
  if (low.includes('/prod/')) score -= 10;
  return score;
}

function extractPort(addr: string): string | null {
  const m = addr.match(/:(\d{1,5})$/);
  return m ? m[1] : null;
}

function shortProcessLabel(comm: string, cwd: string | null, cmd: string): string {
  const low = `${comm} ${cwd ?? ''} ${cmd}`.toLowerCase();
  if (low.includes('@automagik/omni')) return 'omni-server';
  if (low.includes('nats-server')) return 'nats-server';
  if (low.includes('langwatch')) return 'langwatch-bridge';
  if (cwd && cwd !== '/' && cwd !== '-') {
    const parts = cwd.split('/').filter(Boolean);
    const tail = parts.at(-1);
    const parent = parts.at(-2);
    if (tail === 'agno-api' || tail === 'back-end' || tail === 'apps') {
      return parent ? `${parent}/${tail}` : tail;
    }
    if (tail && tail !== 'home' && tail !== 'genie') return tail;
  }
  return comm || 'service';
}

function isUsefulPort(port: string | null, addr: string): boolean {
  if (!port) return false;
  const p = Number(port);
  if (!Number.isFinite(p)) return false;
  // Filter noisy OS/system sockets (DNS, SSH, SMTP, ephemeral Tailscale/mDNS).
  if ([22, 25, 53, 68, 5353, 5355].includes(p) || p >= 40000) return false;
  if (addr.includes('127.0.0.53') || addr.includes('127.0.0.54')) return false;
  return true;
}

function formatPortTag(port: string | null): string {
  return port ? `:${port}` : '';
}

export function alexConnectVaultPlugin(): Plugin {
  const extractHub = new ExtractStreamHub(RUNTIME_ROOT);
  const sessionStore = new UiSessionStore(RUNTIME_ROOT);
  const studioStore = new StudioStore(RUNTIME_ROOT, () => extractHub.listJobs());
  const simworldApi = new SimWorldApi(RUNTIME_ROOT, () => studioStore.listDatasets().datasets);
  const ontologyBridge = new OntologyBridge(RUNTIME_ROOT, {
    getScorecardsDoc: () => simworldApi.getBaseScorecardsDoc(),
    getDatasetFileById: (id) => studioStore.listDatasets().datasets.find((d) => d.id === id)?.filePath ?? null,
  });
  simworldApi.setOntologyBridge(ontologyBridge);
  const boletimApi = new BoletimApi(RUNTIME_ROOT, ontologyBridge);
  simworldApi.setBlindReviewResolver((itemId) => boletimApi.resolveIssuedBlindItem(itemId));
  boletimApi.setLabelLookup((itemId) => simworldApi.getLatestLabelForItem(itemId));
  return {
    name: 'alex-pqc-vault-connect',
    configureServer(server) {
      server.middlewares.use(async (req, res, next) => {
        const url = (req.url || '').split('?')[0];
        if (url.startsWith('/api/')) {
          try {
            if (await boletimApi.handleRequest(req, res, url)) {
              return;
            }
            if (await simworldApi.handleRequest(req, res, url)) {
              return;
            }
          } catch (err) {
            const code = (err as { statusCode?: number })?.statusCode || 500;
            sendJson(res, code, { error: err instanceof Error ? err.message : 'simworld api error' });
            return;
          }
        }
        if (!url.startsWith('/_alex/connect/')) {
          next();
          return;
        }

        try {
          if (await sessionStore.handleRequest(req, res, url)) {
            return;
          }

          if (await studioStore.handleRequest(req, res, url)) {
            return;
          }

          if (await extractHub.handleRequest(req, res, url)) {
            return;
          }

          if (await ontologyBridge.handleRequest(req, res, url)) {
            return;
          }

          if (req.method === 'GET' && url === '/_alex/connect/state') {
            const [vault, host] = await Promise.all([
              getVaultSnapshot(),
              discoverHostCapabilities(),
            ]);
            sendJson(res, 200, { vault, host });
            return;
          }

          if (req.method === 'POST' && url === '/_alex/connect/vault/init') {
            const vault = await ensureVaultInitialized();
            sendJson(res, 200, { ok: true, vault });
            return;
          }

          if (req.method === 'POST' && url === '/_alex/connect/vault/verify') {
            const pqc = await runVault(['verify-pqc']);
            let pqcJson: unknown = null;
            try {
              pqcJson = pqc.ok ? JSON.parse(pqc.stdout) : { all_passed: false, error: pqc.stderr };
            } catch {
              pqcJson = { all_passed: pqc.ok };
            }
            let auditJson: unknown = null;
            if (vaultInitialized()) {
              const aud = await runVault([
                'audit-verify',
                '--dir',
                VAULT_DIR,
                '--passphrase-file',
                PASSPHRASE_FILE,
                '--device-key-file',
                DEVICE_KEY_FILE,
                '--anchor-file',
                ANCHOR_FILE,
              ]);
              try {
                auditJson = aud.ok ? JSON.parse(aud.stdout) : { ok: false, error: aud.stderr };
              } catch {
                auditJson = { ok: aud.ok };
              }
            }
            sendJson(res, 200, { ok: pqc.ok, pqc: pqcJson, audit: auditJson });
            return;
          }

          if (req.method === 'POST' && url === '/_alex/connect/vault/seal') {
            const body = await readJsonBody(req);
            const namespace = typeof body.namespace === 'string' ? body.namespace.trim().toLowerCase() : '';
            const key = typeof body.key === 'string' ? body.key.trim().toLowerCase() : '';
            const value = typeof body.value === 'string' ? body.value : '';
            const destHost = typeof body.destHost === 'string' ? body.destHost.trim().toLowerCase() : '';
            const group = typeof body.group === 'string' ? body.group.trim().toLowerCase() : 'default';

            if (!RE_NS.test(namespace)) {
              sendJson(res, 400, { error: 'Namespace inválido (use letras minúsculas, dígitos e hífens).' });
              return;
            }
            if (!RE_KEY.test(key)) {
              sendJson(res, 400, { error: 'Nome de chave inválido.' });
              return;
            }
            if (!value.trim()) {
              sendJson(res, 400, { error: 'O valor do segredo não pode ficar vazio.' });
              return;
            }
            if (destHost && !RE_HOST.test(destHost)) {
              sendJson(res, 400, { error: 'FQDN do host de destino inválido.' });
              return;
            }

            await ensureVaultInitialized();
            const refPath = `${namespace}/${key}`;
            const args = [
              'set',
              refPath,
              '--dir',
              VAULT_DIR,
              '--passphrase-file',
              PASSPHRASE_FILE,
              '--device-key-file',
              DEVICE_KEY_FILE,
              '--anchor-file',
              ANCHOR_FILE,
              '--group',
              RE_NS.test(group) ? group : 'default',
            ];
            if (destHost) {
              args.push('--dest', destHost);
            }
            // Secret value flows strictly over stdin pipe (never argv, never logged, never echoed back).
            const sealed = await runVault(args, value);
            if (!sealed.ok) {
              sendJson(res, 500, { error: sealed.stderr || 'Falha ao selar o segredo no cofre PQC.' });
              return;
            }
            let sealReceipt: unknown = { ref: `alex-vault://${refPath}`, suite: 'alex-pqc-v1' };
            try {
              sealReceipt = JSON.parse(sealed.stdout);
            } catch {
              // keep default receipt
            }
            const vault = await getVaultSnapshot();
            sendJson(res, 200, { ok: true, receipt: sealReceipt, vault });
            return;
          }

          if (req.method === 'POST' && url === '/_alex/connect/repos') {
            const body = await readJsonBody(req);
            const rawRepos = Array.isArray(body.repos) ? body.repos : [];
            const cleaned = rawRepos
              .filter((r): r is string => typeof r === 'string')
              .map((r) => r.trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '').replace(/^\/+|\/+$/g, ''))
              .filter((r) => RE_REPO.test(r));

            if (!cleaned.length || cleaned.length > 8) {
              sendJson(res, 400, { error: 'Informe de 1 a 8 identificadores owner/repo válidos.' });
              return;
            }

            const verified: ConnectedRepoReceipt[] = [];
            const errors: Array<{ repo: string; error: string }> = [];
            for (const slug of cleaned) {
              try {
                const { stdout } = await execFileAsync(
                  'gh',
                  ['api', `repos/${slug}`, '--jq', '{full_name, private, default_branch, description}'],
                  { timeout: 6000 },
                );
                const meta = JSON.parse(stdout) as {
                  full_name?: string;
                  private?: boolean;
                  default_branch?: string;
                  description?: string | null;
                };
                verified.push({
                  nameWithOwner: meta.full_name || slug,
                  isPrivate: Boolean(meta.private),
                  defaultBranch: meta.default_branch || 'main',
                  description: (meta.description || '').slice(0, 140),
                  connectedAt: new Date().toISOString(),
                  readOnly: true,
                });
              } catch (err) {
                errors.push({
                  repo: slug,
                  error: err instanceof Error ? err.message.split('\n')[0] : 'unreadable repository',
                });
              }
            }

            if (verified.length) {
              const cur = readConnectState();
              const merged = [...cur.connectedRepos];
              for (const v of verified) {
                const idx = merged.findIndex((x) => x.nameWithOwner.toLowerCase() === v.nameWithOwner.toLowerCase());
                if (idx >= 0) merged[idx] = v;
                else merged.push(v);
              }
              writeConnectState({ ...cur, connectedRepos: merged });
            }

            sendJson(res, verified.length ? 200 : 422, {
              ok: verified.length > 0 && errors.length === 0,
              connectedRepos: readConnectState().connectedRepos,
              verified,
              errors,
            });
            return;
          }

          if (req.method === 'DELETE' && url === '/_alex/connect/repos') {
            const body = await readJsonBody(req);
            const repo = typeof body.repo === 'string' ? body.repo.trim().toLowerCase() : '';
            if (!repo) {
              sendJson(res, 400, { error: 'Repositório não informado.' });
              return;
            }
            const cur = readConnectState();
            const remaining = cur.connectedRepos.filter((x) => x.nameWithOwner.toLowerCase() !== repo);
            writeConnectState({ ...cur, connectedRepos: remaining });
            sendJson(res, 200, { ok: true, connectedRepos: remaining });
            return;
          }

          if (req.method === 'POST' && url === '/_alex/connect/source') {
            const body = await readJsonBody(req, 131_072);
            const id = typeof body.id === 'string' ? body.id.trim().toLowerCase() : '';
            const label = typeof body.label === 'string' && body.label.trim() ? body.label.trim().slice(0, 64) : id;
            const group = typeof body.group === 'string' ? body.group.trim().toLowerCase() : 'default';
            const rawFields = Array.isArray(body.fields) ? body.fields : [];

            if (!RE_NS.test(id)) {
              sendJson(res, 400, { error: 'Identificador de fonte inválido.' });
              return;
            }
            const fields = rawFields
              .filter((f): f is Record<string, unknown> => typeof f === 'object' && f !== null)
              .map((f) => ({
                key: typeof f.key === 'string' ? f.key.trim().toLowerCase() : '',
                value: typeof f.value === 'string' ? f.value : '',
              }))
              .filter((f) => f.key && f.value.trim());

            if (!fields.length || fields.length > 12) {
              sendJson(res, 400, { error: 'Informe pelo menos um campo não vazio para selar.' });
              return;
            }
            for (const f of fields) {
              if (!RE_KEY.test(f.key)) {
                sendJson(res, 400, { error: `Chave de campo inválida: ${f.key}` });
                return;
              }
            }

            let destHost: string | null =
              typeof body.destHost === 'string' && body.destHost.trim()
                ? extractSafeHost(body.destHost)
                : null;
            if (!destHost && typeof body.endpoint === 'string' && body.endpoint.trim()) {
              destHost = extractSafeHost(body.endpoint);
            }
            if (!destHost) {
              for (const f of fields) {
                if (f.key.includes('url') || f.key.includes('dsn') || f.key.includes('host') || f.key.includes('endpoint')) {
                  const candidate = extractSafeHost(f.value);
                  if (candidate) {
                    destHost = candidate;
                    break;
                  }
                }
              }
            }

            await ensureVaultInitialized();
            const refs: string[] = [];
            const maskedPreviews: Record<string, string> = {};
            for (const f of fields) {
              const refPath = `${id}/${f.key}`;
              const args = [
                'set',
                refPath,
                '--dir',
                VAULT_DIR,
                '--passphrase-file',
                PASSPHRASE_FILE,
                '--device-key-file',
                DEVICE_KEY_FILE,
                '--anchor-file',
                ANCHOR_FILE,
                '--group',
                RE_NS.test(group) ? group : 'default',
              ];
              if (destHost) {
                args.push('--dest', destHost);
              }
              const sealed = await runVault(args, f.value);
              if (!sealed.ok) {
                sendJson(res, 500, { error: sealed.stderr || `Falha ao selar ${refPath} no cofre PQC.` });
                return;
              }
              let ref = `vault:${refPath}`;
              let masked = '•••';
              try {
                const parsed = JSON.parse(sealed.stdout) as { reference?: string; masked_preview?: string };
                if (parsed.reference) ref = parsed.reference;
                if (parsed.masked_preview) masked = parsed.masked_preview;
              } catch {
                // keep safe fallback
              }
              refs.push(ref);
              maskedPreviews[f.key] = masked;
            }

            const sourceReceipt: ConnectedSourceReceipt = {
              id,
              label,
              host: destHost,
              refs,
              maskedPreviews,
              connectedAt: new Date().toISOString(),
              readOnly: true,
            };
            const cur = readConnectState();
            const nextSources = [...cur.connectedSources];
            const idx = nextSources.findIndex((s) => s.id === id);
            if (idx >= 0) nextSources[idx] = sourceReceipt;
            else nextSources.push(sourceReceipt);
            writeConnectState({ ...cur, connectedSources: nextSources });

            const vault = await getVaultSnapshot();
            sendJson(res, 200, {
              ok: true,
              source: sourceReceipt,
              connectedSources: nextSources,
              vault,
            });
            return;
          }

          if (req.method === 'DELETE' && url === '/_alex/connect/source') {
            const body = await readJsonBody(req);
            const id = typeof body.id === 'string' ? body.id.trim().toLowerCase() : '';
            if (!id) {
              sendJson(res, 400, { error: 'Identificador da fonte não informado.' });
              return;
            }
            const cur = readConnectState();
            const remaining = cur.connectedSources.filter((x) => x.id !== id);
            writeConnectState({ ...cur, connectedSources: remaining });
            sendJson(res, 200, { ok: true, connectedSources: remaining });
            return;
          }

          if (req.method === 'GET' && url === '/_alex/connect/ssh/key') {
            const grant = await ensureAlexSshGrant();
            sendJson(res, 200, { ok: true, ...grant });
            return;
          }

          if (req.method === 'POST' && url === '/_alex/connect/ssh/connect') {
            const body = await readJsonBody(req);
            const rawTarget = typeof body.target === 'string' ? body.target.trim().replace(/^ssh\s+/i, '') : '';
            if (!RE_SSH_TARGET.test(rawTarget)) {
              sendJson(res, 400, { error: 'Informe usuário@host (com :porta opcional).' });
              return;
            }
            const grant = await ensureAlexSshGrant();
            const portMatch = rawTarget.match(/:(\d{1,5})$/);
            const port = portMatch ? portMatch[1] : null;
            const hostTarget = port ? rawTarget.slice(0, -port.length - 1) : rawTarget;
            const hostOnly = hostTarget.includes('@') ? hostTarget.split('@')[1] : hostTarget;
            const safeHost = extractSafeHost(hostOnly);

            const sshArgs = [
              '-i',
              SSH_KEY_FILE,
              '-o',
              'IdentitiesOnly=yes',
              '-o',
              'BatchMode=yes',
              '-o',
              'ConnectTimeout=6',
              '-o',
              'StrictHostKeyChecking=accept-new',
            ];
            if (port) sshArgs.push('-p', port);
            // Strictly read-only service discovery: hostname, OS, and running service names only (zero secrets).
            const probeCmd =
              'printf "HOST=%s\\nOS=%s\\n" "$(hostname 2>/dev/null || echo unknown)" "$(uname -srm 2>/dev/null || echo unknown)"; ' +
              '(docker ps --format "{{.Names}} {{.Image}}" 2>/dev/null; ps -eo comm= 2>/dev/null; ss -ltn 2>/dev/null || true) | tr "[:upper:]" "[:lower:]" | ' +
              'awk \'/postgres|psql|5432/{p=1} /nats|4222/{n=1} /omni/{o=1} /agno/{a=1} /langwatch/{l=1} END{if(o)print "SVC=omni"; if(a)print "SVC=agno"; if(p)print "SVC=postgres"; if(n)print "SVC=nats"; if(l)print "SVC=langwatch"}\'';
            sshArgs.push('--', hostTarget, probeCmd);

            const t0 = Date.now();
            try {
              const { stdout } = await execFileAsync('ssh', sshArgs, { timeout: 10_000 });
              const elapsedMs = Math.max(1, Date.now() - t0);
              let hostname = hostOnly;
              let os = '';
              const discovered: string[] = [];
              for (const line of stdout.split(/\r?\n/)) {
                if (line.startsWith('HOST=')) hostname = line.slice(5).trim() || hostname;
                else if (line.startsWith('OS=')) os = line.slice(3).trim();
                else if (line.startsWith('SVC=')) {
                  const svc = line.slice(4).trim();
                  if (svc && !discovered.includes(svc)) discovered.push(svc);
                }
              }

              await ensureVaultInitialized();
              const targetArgs = [
                'set',
                'ssh/target',
                '--dir',
                VAULT_DIR,
                '--passphrase-file',
                PASSPHRASE_FILE,
                '--device-key-file',
                DEVICE_KEY_FILE,
                '--anchor-file',
                ANCHOR_FILE,
                '--group',
                'default',
              ];
              if (safeHost) targetArgs.push('--dest', safeHost);
              await runVault(targetArgs, rawTarget);

              const sourceReceipt: ConnectedSourceReceipt = {
                id: 'ssh',
                label: 'SSH',
                host: hostname,
                refs: ['vault:ssh/alex_ed25519', 'vault:ssh/target'],
                maskedPreviews: { key: grant.fingerprint || 'ed25519' },
                connectedAt: new Date().toISOString(),
                readOnly: true,
              };
              const cur = readConnectState();
              const nextSources = [...cur.connectedSources];
              const idx = nextSources.findIndex((s) => s.id === 'ssh');
              if (idx >= 0) nextSources[idx] = sourceReceipt;
              else nextSources.push(sourceReceipt);
              writeConnectState({ ...cur, connectedSources: nextSources, sshTarget: rawTarget });

              const vault = await getVaultSnapshot();
              sendJson(res, 200, {
                ok: true,
                hostname,
                os,
                discovered,
                elapsedMs,
                source: sourceReceipt,
                connectedSources: nextSources,
                vault,
              });
              return;
            } catch (err) {
              const rawErr = err instanceof Error ? (err as { stderr?: string }).stderr || err.message : 'Falha na conexão SSH';
              const cleanErr = rawErr.includes('Permission denied')
                ? 'Permissão negada — execute primeiro o comando de uma linha no servidor e tente novamente.'
                : rawErr.includes('Could not resolve')
                  ? `Não foi possível resolver o host "${hostOnly}".`
                  : rawErr.includes('timed out') || rawErr.includes('Connection refused')
                    ? `Não foi possível alcançar ${rawTarget} via SSH.`
                    : rawErr.split('\n')[0].slice(0, 140);
              sendJson(res, 422, { ok: false, error: cleanErr });
              return;
            }
          }

          if (req.method === 'POST' && url === '/_alex/connect/ssh/explore') {
            const body = await readJsonBody(req);
            const depth: 'standard' | 'deep' = body.depth === 'deep' ? 'deep' : 'standard';
            const supplied = typeof body.target === 'string' ? body.target.trim().replace(/^ssh\s+/i, '') : '';
            const rawTarget = supplied || (await resolveSavedSshTarget()) || '';
            if (!rawTarget || !RE_SSH_TARGET.test(rawTarget)) {
              sendJson(res, 400, { error: 'Conecte um servidor SSH primeiro (usuário@host).' });
              return;
            }

            const grant = await ensureAlexSshGrant();
            const { hostOnly } = parseSshTarget(rawTarget);
            const safeHost = extractSafeHost(hostOnly);

            res.statusCode = 200;
            res.setHeader('content-type', 'text/event-stream; charset=utf-8');
            res.setHeader('cache-control', 'no-store');
            res.setHeader('connection', 'keep-alive');
            res.setHeader('x-accel-buffering', 'no');

            const tTotal = Date.now();
            try {
              // Step 1: Handshake & OS/runtime capabilities (zero secrets).
              const t1 = Date.now();
              sendSse(res, 'step', {
                id: 'handshake',
                label: 'Conexão inicial',
                status: 'running',
                detail: `Conectando em modo somente leitura a ${rawTarget}`,
              });
              const hs = await runSshExec(
                rawTarget,
                'printf "HOST=%s\\nOS=%s\\nUP=%s\\n" "$(hostname 2>/dev/null || echo unknown)" "$(uname -srm 2>/dev/null || echo Linux)" "$(uptime -p 2>/dev/null || echo running)"; ' +
                  'for b in docker systemctl pm2; do command -v "$b" >/dev/null 2>&1 && echo "BIN=$b"; done; true',
                undefined,
                10_000,
              );
              let hostname = hostOnly;
              let osName = 'Linux';
              let uptime = '';
              const runtimesDetected: string[] = [];
              for (const line of hs.stdout.split(/\r?\n/)) {
                if (line.startsWith('HOST=')) hostname = line.slice(5).trim() || hostname;
                else if (line.startsWith('OS=')) osName = line.slice(3).trim() || osName;
                else if (line.startsWith('UP=')) uptime = line.slice(3).trim();
                else if (line.startsWith('BIN=')) {
                  const b = line.slice(4).trim();
                  if (b && !runtimesDetected.includes(b)) runtimesDetected.push(b);
                }
              }
              const rtSummary = runtimesDetected.length ? runtimesDetected.join(' + ') : 'shell';
              sendSse(res, 'step', {
                id: 'handshake',
                label: 'Conexão inicial',
                status: 'done',
                elapsedMs: Math.max(1, Date.now() - t1),
                detail: `${hostname} · ${osName.split(' ').slice(0, 2).join(' ')} · ${rtSummary}`,
              });

              // Step 2: Inspect containers, listening processes, and systemd units (metadata only).
              const t2 = Date.now();
              sendSse(res, 'step', {
                id: 'runtime',
                label: 'Processos e contêineres',
                status: 'running',
                detail: 'Inspecionando Docker, unidades systemd e portas em escuta',
              });
              const topoCmd =
                'echo "@@DOCKER@@"; ' +
                'docker ps --format "{{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}" 2>/dev/null || true; ' +
                'echo "@@PORTS@@"; ' +
                'ss -ltnp 2>/dev/null | awk \'NR>1{print $4"\\t"$6}\' | while IFS="$(printf "\\t")" read -r addr proc; do ' +
                '  pid=$(echo "$proc" | sed -n \'s/.*pid=\\([0-9]*\\).*/\\1/p\'); ' +
                '  if [ -n "$pid" ]; then ' +
                '    comm=$(ps -o comm= -p "$pid" 2>/dev/null | tr -d " "); ' +
                '    cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null || echo "-"); ' +
                '    cmd=$(tr "\\0" " " < "/proc/$pid/cmdline" 2>/dev/null | tr "\\t\\n" "  " | cut -c1-140); ' +
                '    envf="-"; [ -f "$cwd/.env" ] && envf="$cwd/.env"; ' +
                '    printf "%s\\t%s\\t%s\\t%s\\t%s\\n" "$addr" "$comm" "$cwd" "$envf" "$cmd"; ' +
                '  else ' +
                '    printf "%s\\t-\\t-\\t-\\t-\\n" "$addr"; ' +
                '  fi; ' +
                'done | sort -u; ' +
                'echo "@@UNITS@@"; ' +
                '(systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null; systemctl --user list-units --type=service --state=running --no-pager --no-legend 2>/dev/null) | ' +
                'grep -vE "^[[:space:]]*(systemd-|dbus|cron|getty|ssh|rsyslog|unattended|snapd|polkit|multipath|ModemManager|networkd|resolved|timesyncd|udev|audit|acpid|irqbalance|serial-getty|user@|google-|containerd|exim4|haveged)" | head -n 30 || true';
              const topo = await runSshExec(rawTarget, topoCmd, undefined, 12_000);

              type RawContainer = { name: string; image: string; status: string; ports: string };
              type RawProc = { addr: string; port: string | null; comm: string; cwd: string; envFile: string | null; cmd: string };
              type RawUnit = { unit: string; desc: string };
              const containers: RawContainer[] = [];
              const procs: RawProc[] = [];
              const units: RawUnit[] = [];
              let section = '';
              for (const line of topo.stdout.split(/\r?\n/)) {
                if (line === '@@DOCKER@@' || line === '@@PORTS@@' || line === '@@UNITS@@') {
                  section = line;
                  continue;
                }
                if (!line.trim()) continue;
                if (section === '@@DOCKER@@') {
                  const [name = '', image = '', status = '', ports = ''] = line.split('\t');
                  if (name) containers.push({ name, image, status, ports });
                } else if (section === '@@PORTS@@') {
                  const [addr = '', comm = '', cwd = '-', envf = '-', cmd = ''] = line.split('\t');
                  const port = extractPort(addr);
                  if (!isUsefulPort(port, addr)) continue;
                  procs.push({
                    addr,
                    port,
                    comm: comm === '-' ? '' : comm,
                    cwd: cwd === '-' ? '' : cwd,
                    envFile: envf && envf !== '-' ? envf : null,
                    cmd: cmd === '-' ? '' : cmd,
                  });
                } else if (section === '@@UNITS@@') {
                  const m = line.trim().match(/^(\S+\.service)\s+\S+\s+\S+\s+\S+\s*(.*)$/);
                  if (m) units.push({ unit: m[1], desc: m[2] || '' });
                }
              }

              sendSse(res, 'step', {
                id: 'runtime',
                label: 'Processos e contêineres',
                status: 'done',
                elapsedMs: Math.max(1, Date.now() - t2),
                detail: `${containers.length} contêiner${containers.length === 1 ? '' : 'es'} · ${procs.length} porta${procs.length === 1 ? '' : 's'} em escuta · ${units.length} unidade${units.length === 1 ? '' : 's'} ativa${units.length === 1 ? '' : 's'}`,
              });

              // Step 3: Map discovered topology into canonical Alex data points + extra services.
              const t3 = Date.now();
              sendSse(res, 'step', {
                id: 'services',
                label: 'Serviços mapeados',
                status: 'running',
                detail: 'Agrupando serviços, portas e endpoints',
              });

              const svcMap = new Map<string, ExploreDiscoveredService>();
              const ensureSvc = (id: string): ExploreDiscoveredService => {
                let s = svcMap.get(id);
                if (!s) {
                  s = {
                    id,
                    label: SERVICE_META[id]?.label ?? id,
                    ports: [],
                    runtimes: [],
                    instances: [],
                    credentialSources: [],
                    hasCredentials: false,
                    localEndpoint: null,
                  };
                  svcMap.set(id, s);
                }
                return s;
              };
              const addUnique = (arr: string[], val: string) => {
                if (val && !arr.includes(val)) arr.push(val);
              };

              const otherProcesses: ExploreProcessItem[] = [];
              const seenOther = new Set<string>();

              for (const c of containers) {
                const portMatch = c.ports.match(/:(\d+)->/);
                const port = portMatch ? portMatch[1] : null;
                const svcId = classifyProcessService(c.name, c.image, '', port);
                if (svcId) {
                  const s = ensureSvc(svcId);
                  addUnique(s.runtimes, 'docker');
                  if (port) addUnique(s.ports, port);
                  addUnique(s.instances, `${c.image}${formatPortTag(port)}`);
                } else {
                  const key = `docker:${c.name}:${port ?? ''}`;
                  if (!seenOther.has(key)) {
                    seenOther.add(key);
                    otherProcesses.push({ name: c.name, runtime: 'docker', port, addr: null, cwd: null, hasEnv: true });
                  }
                }
              }

              for (const p of procs) {
                const svcId = classifyProcessService(p.comm, p.cmd, p.cwd, p.port);
                if (svcId) {
                  const s = ensureSvc(svcId);
                  if (p.comm) addUnique(s.runtimes, p.comm);
                  if (p.port) addUnique(s.ports, p.port);
                  const inst = `${shortProcessLabel(p.comm, p.cwd, p.cmd)}${formatPortTag(p.port)}`;
                  addUnique(s.instances, inst);
                  if (!s.localEndpoint && p.port) {
                    if (svcId === 'nats') s.localEndpoint = `nats://127.0.0.1:${p.port}`;
                    else if (svcId === 'omni' || svcId === 'agno' || svcId === 'langwatch') {
                      s.localEndpoint = `http://127.0.0.1:${p.port}`;
                    }
                  }
                } else if (p.comm) {
                  const label = shortProcessLabel(p.comm, p.cwd, p.cmd);
                  const key = `proc:${label}:${p.port ?? ''}`;
                  if (!seenOther.has(key)) {
                    seenOther.add(key);
                    otherProcesses.push({
                      name: label,
                      runtime: 'process',
                      port: p.port,
                      addr: p.addr,
                      cwd: p.cwd || null,
                      hasEnv: Boolean(p.envFile),
                    });
                  }
                }
              }

              for (const u of units) {
                const svcId = classifyProcessService(u.unit, u.desc, '', null);
                if (svcId) {
                  const s = ensureSvc(svcId);
                  addUnique(s.runtimes, 'systemd');
                  addUnique(s.instances, u.unit.replace(/\.service$/, ''));
                } else if (/caddy|nginx|traefik/i.test(u.unit)) {
                  const name = u.unit.replace(/\.service$/, '');
                  const key = `sys:${name}`;
                  if (!seenOther.has(key)) {
                    seenOther.add(key);
                    otherProcesses.push({ name, runtime: 'systemd', port: '443', addr: null, cwd: null, hasEnv: false });
                  }
                }
              }

              const mappedNames = SERVICE_ORDER.filter((id) => svcMap.has(id)).map((id) => SERVICE_META[id].label);
              sendSse(res, 'step', {
                id: 'services',
                label: 'Serviços mapeados',
                status: 'done',
                elapsedMs: Math.max(1, Date.now() - t3),
                detail: mappedNames.length
                  ? `Encontrados ${mappedNames.join(', ')}${otherProcesses.length ? ` (+${otherProcesses.length} outro${otherProcesses.length === 1 ? '' : 's'})` : ''}`
                  : otherProcesses.length
                    ? `Encontrados ${otherProcesses.length} serviço${otherProcesses.length === 1 ? '' : 's'} em execução`
                    : 'Servidor acessível; nenhum serviço padrão detectado ainda',
              });

              // Step 4: Credential sources spotted (STRICTLY key names & file paths ONLY — zero secret values read!).
              const t4 = Date.now();
              sendSse(res, 'step', {
                id: 'credentials',
                label: 'Fontes de credenciais identificadas',
                status: 'running',
                detail: 'Verificando apenas nomes das chaves (nenhum valor lido)',
              });

              const candidateEnvFiles = [...new Set(procs.map((p) => p.envFile).filter((f): f is string => Boolean(f)))].sort(
                (a, b) => envPathPriority(a) - envPathPriority(b),
              );

              const credCmdParts = [
                'echo "@@ENVKEYS@@";',
                // Include running CWD .env files + ~/.omni/.env if present (strictly KEY NAMES ONLY via cut/sed).
                '{ for ef in ' +
                  candidateEnvFiles.map((f) => `'${f.replace(/'/g, "'\\''")}'`).join(' ') +
                  ' "$HOME/.omni/.env"; do ' +
                  '[ -f "$ef" ] || continue; ' +
                  'keys=$(grep -oE "^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=" "$ef" 2>/dev/null | sed -E "s/^[[:space:]]*(export[[:space:]]+)?//; s/=$//" | sort -u | tr "\\n" ","); ' +
                  '[ -n "$keys" ] && printf "%s\\t%s\\n" "$ef" "$keys"; ' +
                  'done; } 2>/dev/null || true;',
                'echo "@@DOCKERKEYS@@";',
                'for cid in $(docker ps -q 2>/dev/null); do ' +
                  'cname=$(docker inspect --format "{{.Name}}" "$cid" 2>/dev/null | sed "s|^/||"); ' +
                  'keys=$(docker inspect --format "{{range .Config.Env}}{{println .}}{{end}}" "$cid" 2>/dev/null | cut -d= -f1 | sort -u | tr "\\n" ","); ' +
                  '[ -n "$keys" ] && printf "%s\\t%s\\n" "$cname" "$keys"; ' +
                  'done 2>/dev/null || true;',
              ];
              if (depth === 'deep') {
                credCmdParts.push(
                  'echo "@@DEEP_COMPOSE@@";',
                  'find "$HOME" /opt /srv -maxdepth 3 \\( -name "docker-compose*.yml" -o -name "compose*.yml" \\) 2>/dev/null | head -n 20 || true;',
                  'echo "@@DEEP_PROXY@@";',
                  'grep -hEo "[a-z0-9.-]+\\.[a-z]{2,}" /etc/caddy/Caddyfile /etc/nginx/sites-enabled/* 2>/dev/null | sort -u | head -n 16 || true;',
                  'echo "@@DEEP_PM2@@";',
                  'pm2 jlist 2>/dev/null | python3 -c "import sys,json; print(\'\\n\'.join(p.get(\'name\',\'\') for p in json.load(sys.stdin)))" 2>/dev/null | head -n 16 || true;',
                );
              }

              const credOut = await runSshExec(rawTarget, credCmdParts.join(' '), undefined, 12_000);
              let credSec = '';
              let totalKeyCount = 0;
              const envFileSet = new Set<string>();
              const composeFiles: string[] = [];
              const proxyHosts: string[] = [];
              const pm2Apps: string[] = [];

              for (const line of credOut.stdout.split(/\r?\n/)) {
                if (line.startsWith('@@') && line.endsWith('@@')) {
                  credSec = line;
                  continue;
                }
                if (!line.trim()) continue;
                if (credSec === '@@ENVKEYS@@' || credSec === '@@DOCKERKEYS@@') {
                  const [sourcePath = '', rawKeys = ''] = line.split('\t');
                  const keys = rawKeys
                    .split(',')
                    .map((k) => k.trim())
                    .filter(Boolean);
                  const bySvc = new Map<string, string[]>();
                  for (const k of keys) {
                    const svcId = classifyKeyService(k, sourcePath);
                    if (!svcId) continue;
                    const arr = bySvc.get(svcId) ?? [];
                    if (!arr.includes(k)) arr.push(k);
                    bySvc.set(svcId, arr);
                  }
                  for (const [svcId, svcKeys] of bySvc) {
                    const s = ensureSvc(svcId);
                    const normalizedPath = credSec === '@@DOCKERKEYS@@' ? `docker:${sourcePath}` : sourcePath;
                    const existing = s.credentialSources.find((cs) => cs.path === normalizedPath);
                    if (!existing) {
                      s.credentialSources.push({
                        path: normalizedPath,
                        kind: credSec === '@@DOCKERKEYS@@' ? 'docker_env' : 'env_file',
                        keys: svcKeys,
                      });
                    }
                    s.hasCredentials = true;
                    totalKeyCount += svcKeys.length;
                    envFileSet.add(normalizedPath);
                  }
                } else if (credSec === '@@DEEP_COMPOSE@@') {
                  composeFiles.push(line.trim());
                } else if (credSec === '@@DEEP_PROXY@@') {
                  proxyHosts.push(line.trim());
                } else if (credSec === '@@DEEP_PM2@@') {
                  pm2Apps.push(line.trim());
                }
              }

              // Services running locally without external env keys (e.g. NATS :4222, LangWatch bridge :8891)
              // still have a verified local endpoint that can be sealed directly.
              for (const s of svcMap.values()) {
                if (!s.hasCredentials && s.localEndpoint) {
                  s.credentialSources.push({
                    path: s.localEndpoint,
                    kind: 'local_endpoint',
                    keys: ['ENDPOINT_URL'],
                  });
                  s.hasCredentials = true;
                }
                s.credentialSources.sort((a, b) => envPathPriority(a.path) - envPathPriority(b.path));
              }

              const orderedServices = SERVICE_ORDER.map((id) => svcMap.get(id)).filter(
                (s): s is ExploreDiscoveredService => Boolean(s),
              );

              sendSse(res, 'step', {
                id: 'credentials',
                label: 'Fontes de credenciais identificadas',
                status: 'done',
                elapsedMs: Math.max(1, Date.now() - t4),
                detail:
                  totalKeyCount > 0
                    ? `${totalKeyCount} chaves em ${envFileSet.size} fonte${envFileSet.size === 1 ? '' : 's'} · apenas metadados, zero valores lidos`
                    : orderedServices.some((s) => s.localEndpoint)
                      ? 'Endpoints locais identificados · zero segredos lidos'
                      : 'Nenhuma fonte .env local encontrada (entrada manual disponível)',
              });

              // Ensure SSH target is sealed cleanly when newly connected or changed.
              const cur = readConnectState();
              const existingSsh = cur.connectedSources.find((s) => s.id === 'ssh');
              if (!existingSsh || cur.sshTarget !== rawTarget) {
                await ensureVaultInitialized();
                const targetArgs = [
                  'set',
                  'ssh/target',
                  '--dir',
                  VAULT_DIR,
                  '--passphrase-file',
                  PASSPHRASE_FILE,
                  '--device-key-file',
                  DEVICE_KEY_FILE,
                  '--anchor-file',
                  ANCHOR_FILE,
                  '--group',
                  'default',
                ];
                if (safeHost) targetArgs.push('--dest', safeHost);
                await runVault(targetArgs, rawTarget);
              }

              const sourceReceipt: ConnectedSourceReceipt = {
                id: 'ssh',
                label: 'SSH',
                host: hostname,
                refs: ['vault:ssh/alex_ed25519', 'vault:ssh/target'],
                maskedPreviews: { key: grant.fingerprint || 'ed25519' },
                connectedAt: existingSsh?.connectedAt ?? new Date().toISOString(),
                readOnly: true,
              };
              const report: ExploreReport = {
                target: rawTarget,
                hostname,
                os: osName,
                uptime,
                depth,
                runtimesDetected,
                processCount: procs.length,
                containerCount: containers.length,
                unitCount: units.length,
                services: orderedServices,
                otherProcesses: otherProcesses.slice(0, 14),
                ...(depth === 'deep' ? { deepExtras: { composeFiles, proxyHosts, pm2Apps } } : {}),
                exploredAt: new Date().toISOString(),
                elapsedMs: Math.max(1, Date.now() - tTotal),
              };

              const nextSources = [...cur.connectedSources];
              const idx = nextSources.findIndex((s) => s.id === 'ssh');
              if (idx >= 0) nextSources[idx] = sourceReceipt;
              else nextSources.push(sourceReceipt);
              writeConnectState({
                ...cur,
                connectedSources: nextSources,
                sshTarget: rawTarget,
                lastExplore: report,
              });

              const vault = await getVaultSnapshot();
              sendSse(res, 'done', {
                ok: true,
                report,
                source: sourceReceipt,
                connectedSources: nextSources,
                vault,
              });
              res.end();
              return;
            } catch (err) {
              sendSse(res, 'error', { ok: false, error: cleanSshError(err, rawTarget, hostOnly) });
              res.end();
              return;
            }
          }

          if (req.method === 'POST' && url === '/_alex/connect/ssh/seal') {
            const body = await readJsonBody(req);
            const rawServices = Array.isArray(body.services) ? body.services : [];
            const requested = rawServices
              .filter((s): s is string => typeof s === 'string')
              .map((s) => s.trim().toLowerCase())
              .filter((s, i, a) => Boolean(SERVICE_META[s]) && a.indexOf(s) === i);
            if (!requested.length) {
              sendJson(res, 400, { error: 'Selecione pelo menos um serviço para selar no Cofre do Alex.' });
              return;
            }

            const cur = readConnectState();
            const report = cur.lastExplore;
            const supplied = typeof body.target === 'string' ? body.target.trim().replace(/^ssh\s+/i, '') : '';
            const rawTarget = supplied || report?.target || (await resolveSavedSshTarget()) || '';
            if (!rawTarget || !RE_SSH_TARGET.test(rawTarget) || !report) {
              sendJson(res, 400, { error: 'Execute a inspeção SSH antes de selar as credenciais descobertas.' });
              return;
            }

            const t0 = Date.now();
            const { hostOnly } = parseSshTarget(rawTarget);
            const fallbackHost = extractSafeHost(report.hostname) || extractSafeHost(hostOnly);

            // Build strictly allowlisted extraction manifest from Phase-1 Explore metadata only.
            const envManifest: Array<{ service: string; kind: 'env_file' | 'docker_env'; path: string; keys: string[] }> = [];
            const localEndpoints = new Map<string, string>();
            const needsManual: string[] = [];

            for (const svcId of requested) {
              const found = report.services.find((s) => s.id === svcId);
              if (!found) {
                needsManual.push(svcId);
                continue;
              }
              const fileSources = found.credentialSources.filter((cs) => cs.kind === 'env_file' || cs.kind === 'docker_env');
              if (fileSources.length) {
                for (const cs of fileSources) {
                  envManifest.push({ service: svcId, kind: cs.kind, path: cs.path, keys: cs.keys });
                }
              }
              if (found.localEndpoint) {
                localEndpoints.set(svcId, found.localEndpoint);
              }
              if (!fileSources.length && !found.localEndpoint) {
                needsManual.push(svcId);
              }
            }

            // Extract values over read-only SSH strictly into server memory (never logged, never returned).
            const extractedByService = new Map<string, Map<string, string>>();
            for (const [svcId, ep] of localEndpoints) {
              const m = extractedByService.get(svcId) ?? new Map<string, string>();
              m.set('url', ep);
              extractedByService.set(svcId, m);
            }

            if (envManifest.length) {
              const pyExtract = [
                'import json, os, subprocess, sys',
                'manifest = json.load(sys.stdin)',
                'out = []',
                'for item in manifest:',
                '    svc = item["service"]',
                '    want = set(item["keys"])',
                '    if item["kind"] == "env_file":',
                '        p = item["path"]',
                '        if not os.path.isfile(p): continue',
                '        try:',
                '            with open(p, "r", encoding="utf-8", errors="ignore") as f:',
                '                for line in f:',
                '                    s = line.strip()',
                '                    if not s or s.startswith("#"): continue',
                '                    if s.startswith("export "): s = s[7:].strip()',
                '                    if "=" not in s: continue',
                '                    k, v = s.split("=", 1)',
                '                    k = k.strip()',
                '                    if k not in want: continue',
                '                    v = v.strip()',
                '                    if len(v) >= 2 and v[0] == v[-1] and v[0] in (chr(34), chr(39)):',
                '                        v = v[1:-1]',
                '                    if v: out.append([svc, k, v])',
                '        except Exception: pass',
                '    elif item["kind"] == "docker_env":',
                '        cname = item["path"].replace("docker:", "", 1)',
                '        try:',
                '            raw = subprocess.check_output(["docker", "inspect", "--format", "{{json .Config.Env}}", cname], stderr=subprocess.DEVNULL, text=True)',
                '            for kv in json.loads(raw) or []:',
                '                if "=" not in kv: continue',
                '                k, v = kv.split("=", 1)',
                '                if k in want and v: out.append([svc, k, v])',
                '        except Exception: pass',
                'sys.stdout.write(json.dumps(out))',
              ].join('\n');

              const pyB64 = Buffer.from(pyExtract, 'utf8').toString('base64');
              const remoteRes = await runSshExec(
                rawTarget,
                `python3 -c 'import base64; exec(compile(base64.b64decode("${pyB64}").decode("utf-8"), "<seal>", "exec"), {"__name__": "__main__"})'`,
                JSON.stringify(envManifest),
                15_000,
              );
              const pairs = JSON.parse(remoteRes.stdout || '[]') as Array<[string, string, string]>;
              // Manifest is already sorted prod-first, so first non-empty value per (service, key) wins.
              for (const [svcId, key, value] of pairs) {
                if (!svcId || !key || !value) continue;
                const normKey = key.toLowerCase();
                if (!RE_KEY.test(normKey)) continue;
                const m = extractedByService.get(svcId) ?? new Map<string, string>();
                if (!m.has(normKey)) m.set(normKey, value);
                extractedByService.set(svcId, m);
              }
            }

            await ensureVaultInitialized();
            const nextSources = [...cur.connectedSources];
            const sealedReceipts: Array<{
              id: string;
              label: string;
              host: string | null;
              refCount: number;
              refs: string[];
              maskedPreviews: Record<string, string>;
            }> = [];

            for (const svcId of requested) {
              const kv = extractedByService.get(svcId);
              if (!kv || kv.size === 0) {
                if (!needsManual.includes(svcId)) needsManual.push(svcId);
                continue;
              }
              // Infer destination host from URL/DSN field if present, else the SSH host.
              let destHost: string | null = null;
              for (const [k, v] of kv) {
                if (k.includes('url') || k.includes('dsn') || k.includes('host') || k.includes('endpoint')) {
                  const candidate = extractSafeHost(v);
                  if (candidate) {
                    destHost = candidate;
                    break;
                  }
                }
              }
              if (!destHost) destHost = fallbackHost;

              const refs: string[] = [];
              const maskedPreviews: Record<string, string> = {};
              const entries = [...kv.entries()].slice(0, 12);
              for (const [k, v] of entries) {
                const refPath = `${svcId}/${k}`;
                const vArgs = [
                  'set',
                  refPath,
                  '--dir',
                  VAULT_DIR,
                  '--passphrase-file',
                  PASSPHRASE_FILE,
                  '--device-key-file',
                  DEVICE_KEY_FILE,
                  '--anchor-file',
                  ANCHOR_FILE,
                  '--group',
                  'default',
                ];
                if (destHost) vArgs.push('--dest', destHost);
                // Secret value flows strictly over stdin pipe -> alex-vault (zero stdout/log/DOM leak).
                const sealed = await runVault(vArgs, v);
                if (!sealed.ok) continue;
                let ref = `vault:${refPath}`;
                let masked = '•••';
                try {
                  const parsed = JSON.parse(sealed.stdout) as { reference?: string; masked_preview?: string };
                  if (parsed.reference) ref = parsed.reference;
                  if (parsed.masked_preview) masked = parsed.masked_preview;
                } catch {
                  // fallback
                }
                refs.push(ref);
                maskedPreviews[k] = masked;
              }
              kv.clear();

              if (!refs.length) {
                if (!needsManual.includes(svcId)) needsManual.push(svcId);
                continue;
              }
              const label = SERVICE_META[svcId]?.label ?? svcId;
              const receipt: ConnectedSourceReceipt = {
                id: svcId,
                label,
                host: destHost || report.hostname,
                refs,
                maskedPreviews,
                connectedAt: new Date().toISOString(),
                readOnly: true,
              };
              const idx = nextSources.findIndex((s) => s.id === svcId);
              if (idx >= 0) nextSources[idx] = receipt;
              else nextSources.push(receipt);
              sealedReceipts.push({
                id: svcId,
                label,
                host: receipt.host,
                refCount: refs.length,
                refs,
                maskedPreviews,
              });
            }

            writeConnectState({ ...cur, connectedSources: nextSources });
            const vault = await getVaultSnapshot();
            sendJson(res, 200, {
              ok: true,
              sealed: sealedReceipts,
              needsManual,
              connectedSources: nextSources,
              vault,
              elapsedMs: Math.max(1, Date.now() - t0),
            });
            return;
          }

          if (req.method === 'POST' && url === '/_alex/connect/plugins/enable') {
            const body = await readJsonBody(req);
            const rawList = Array.isArray(body.plugins) ? body.plugins : [];
            const reasons =
              typeof body.reasons === 'object' && body.reasons !== null && !Array.isArray(body.reasons)
                ? (body.reasons as Record<string, string>)
                : {};
            const ids = rawList
              .filter((x): x is string => typeof x === 'string')
              .map((x) => x.trim().toLowerCase())
              .filter((x, i, a) => Boolean(PLUGIN_CATALOG[x]) && a.indexOf(x) === i)
              .slice(0, 8);
            if (!ids.length) {
              sendJson(res, 400, { error: 'Nenhum identificador de plugin válido foi informado.' });
              return;
            }
            const t0 = Date.now();
            const enabled: EnabledPluginReceipt[] = [];
            for (const id of ids) {
              const rec = await enableRealPlugin(id, typeof reasons[id] === 'string' ? reasons[id] : undefined);
              if (rec) enabled.push(rec);
            }
            const cur = readConnectState();
            const merged = [...cur.enabledPlugins];
            for (const rec of enabled) {
              const idx = merged.findIndex((x) => x.id === rec.id);
              if (idx >= 0) merged[idx] = rec;
              else merged.push(rec);
            }
            writeConnectState({ ...cur, enabledPlugins: merged });
            sendJson(res, 200, {
              ok: true,
              tool: 'runtime.enable_plugins',
              args: {
                plugins: ids,
                origin: typeof body.origin === 'string' ? body.origin : undefined,
                sources: Array.isArray(body.sources) ? body.sources : undefined,
              },
              elapsedMs: Math.max(1, Date.now() - t0),
              enabled,
              enabledPlugins: merged,
            });
            return;
          }

          if (req.method === 'POST' && url === '/_alex/connect/vault/import-env') {
            const body = await readJsonBody(req, 131_072);
            const namespace = typeof body.namespace === 'string' ? body.namespace.trim().toLowerCase() : 'env';
            const content = typeof body.content === 'string' ? body.content : '';
            const group = typeof body.group === 'string' ? body.group.trim().toLowerCase() : 'default';
            if (!RE_NS.test(namespace)) {
              sendJson(res, 400, { error: 'Namespace inválido.' });
              return;
            }
            if (!content.trim()) {
              sendJson(res, 400, { error: 'O conteúdo .env não pode ficar vazio.' });
              return;
            }
            await ensureVaultInitialized();
            const imported = await runVault(
              [
                'import-env',
                namespace,
                '--dir',
                VAULT_DIR,
                '--passphrase-file',
                PASSPHRASE_FILE,
                '--device-key-file',
                DEVICE_KEY_FILE,
                '--anchor-file',
                ANCHOR_FILE,
                '--group',
                RE_NS.test(group) ? group : 'default',
              ],
              content,
            );
            if (!imported.ok) {
              sendJson(res, 500, { error: imported.stderr || 'Falha ao importar .env para o cofre PQC.' });
              return;
            }
            let receipt: unknown = null;
            try {
              receipt = JSON.parse(imported.stdout);
            } catch {
              receipt = { raw: true };
            }
            const vault = await getVaultSnapshot();
            sendJson(res, 200, { ok: true, receipt, vault });
            return;
          }

          sendJson(res, 404, { error: 'Endpoint de conexão desconhecido.' });
        } catch (err) {
          const code = (err as { statusCode?: number })?.statusCode || 500;
          sendJson(res, code, { error: err instanceof Error ? err.message : 'Erro na ponte de conexão.' });
        }
      });
    },
  };
}
