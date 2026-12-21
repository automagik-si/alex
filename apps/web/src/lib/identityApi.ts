/**
 * RFC 0007 single-origin API client for:
 * - Owner HttpOnly session auth (`/_alex/auth/{session,login,logout}`)
 * - Git-versioned Identity Repo (`/_alex/identity`, `/_alex/identity/revert`)
 * - Unified alex-jobs + live SSE (`/_alex/jobs*`)
 * - Coding-agent adapters + loopback OAuth relay (`/_alex/agents*`)
 *
 * Strictly zero tokens in URL query parameters or `localStorage`.
 */

export interface PaletteSeed {
  bg: string;
  fg: string;
  accent: string;
}

export interface IdentityManifest {
  schema: string;
  name: string;
  tagline: string;
  creator: { handle: string };
  night: PaletteSeed;
  day: PaletteSeed;
  orb: [string, string];
  tui: string;
}

export interface VoiceConfig {
  provider: string;
  base_model_sha: string;
  adapter_sha256: string | null;
  consent_ref: string | null;
  sample_rate_hz: number;
}

export interface IdentitySnapshot {
  identity: IdentityManifest;
  soul: string;
  voice: VoiceConfig;
  head_sha: string | null;
  commit_count: number;
  has_custom_pet: boolean;
}

export type JobKind =
  | 'agent.install'
  | 'pet.studio'
  | 'voice.train'
  | 'code.delegate'
  | 'simworld.eval'
  | 'diagnose.incident';

export type JobStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';

export interface AlexJob {
  id: string;
  kind: JobKind;
  status: JobStatus;
  title: string;
  stage?: string | null;
  progress_pct?: number | null;
  external_job_id?: string | null;
  terminal_id?: string | null;
  error?: string | null;
  metadata?: Record<string, unknown>;
  created_at_ms: number;
  updated_at_ms: number;
  finished_at_ms?: number | null;
}

export interface JobEventFrame {
  seq: number;
  event: string;
  ts_utc_ms: number;
  job: AlexJob;
}

export interface JobsSnapshotFrame {
  seq: number;
  jobs: AlexJob[];
  reconciled_on_boot: number;
}

export type CodingAgentId = 'claude' | 'codex' | 'agy';

export interface DiscoveredModel {
  id: string;
  efforts?: string[];
}

export interface AgentStatus {
  id: CodingAgentId;
  display_name: string;
  installed: boolean;
  signed_in?: boolean;
  binary_path?: string | null;
  version?: string | null;
  auth_home: string;
  native_cli_controls: boolean;
  models: DiscoveredModel[];
}

export interface AuthSessionState {
  authenticated: boolean;
  auth_method: 'cookie' | 'bearer' | 'api_key' | 'none';
  csrf_token?: string;
  expires_at_ms?: number;
}

export interface AuthMethodsResponse {
  automagik_id: {
    enabled: boolean;
    issuer: string;
    client_id: string;
    start_path?: string;
    claim_pending?: boolean;
  };
  owner_token: {
    enabled: boolean;
  };
}

export const DEFAULT_IDENTITY: IdentityManifest = {
  schema: 'alex.identity.v1',
  name: 'Alex',
  tagline: 'Open intelligence, shaped by you',
  creator: { handle: 'owner' },
  night: { bg: '#0f0d0c', fg: '#ebe6da', accent: '#d9b45a' },
  day: { bg: '#faf7f0', fg: '#302820', accent: '#805814' },
  orb: ['#e6c088', '#cf9478'],
  tui: '#d9b45a',
};

export const DEFAULT_VOICE_CONFIG: VoiceConfig = {
  provider: 'openbmb/VoxCPM2',
  base_model_sha: '7936080b41163874f38610f46f438e2c0757f9fd',
  adapter_sha256: null,
  consent_ref: null,
  sample_rate_hz: 48000,
};

export interface CuratedPalette {
  id: string;
  label: string;
  night: PaletteSeed;
  day: PaletteSeed;
  orb: [string, string];
  tui: string;
}

export const CURATED_PALETTES: CuratedPalette[] = [
  {
    id: 'alexandria-gold',
    label: 'Alexandria Gold',
    night: { bg: '#0f0d0c', fg: '#ebe6da', accent: '#d9b45a' },
    day: { bg: '#faf7f0', fg: '#302820', accent: '#805814' },
    orb: ['#e6c088', '#cf9478'],
    tui: '#d9b45a',
  },
  {
    id: 'aegean-slate',
    label: 'Aegean Night',
    night: { bg: '#0b1116', fg: '#e6eff5', accent: '#7ec4cf' },
    day: { bg: '#f4f8fa', fg: '#172936', accent: '#1b6476' },
    orb: ['#8bd0db', '#6fa4c7'],
    tui: '#7ec4cf',
  },
  {
    id: 'sage-parchment',
    label: 'Botanical Sage',
    night: { bg: '#0e1310', fg: '#e7efe8', accent: '#9cc5a1' },
    day: { bg: '#f5f8f4', fg: '#1d2d22', accent: '#2f6a3f' },
    orb: ['#a9d1ad', '#d4b475'],
    tui: '#9cc5a1',
  },
  {
    id: 'copper-nocturne',
    label: 'Rose Copper',
    night: { bg: '#130e0e', fg: '#f0e6e2', accent: '#e09a80' },
    day: { bg: '#fbf6f3', fg: '#331f1b', accent: '#8c3f2b' },
    orb: ['#e8a88c', '#d8b46c'],
    tui: '#e09a80',
  },
];

export interface CuratedPetPreset {
  id: string;
  name: string;
  character: string;
  ink: string;
  note: string;
  glyph: string;
}

export const CURATED_PETS: CuratedPetPreset[] = [
  {
    id: 'owl-gold',
    name: 'Alex Owl',
    character: 'owl',
    ink: 'gold',
    note: 'Default companion · attentive and serene',
    glyph: '🦉',
  },
  {
    id: 'fox-copper',
    name: 'Copper Fox',
    character: 'fox',
    ink: 'copper',
    note: 'automagik-pets preset · quick and observant',
    glyph: '🦊',
  },
  {
    id: 'cat-aegean',
    name: 'Library Cat',
    character: 'cat',
    ink: 'aegean',
    note: 'automagik-pets preset · calm night watch',
    glyph: '🐈‍⬛',
  },
  {
    id: 'octopus-ivory',
    name: 'Parallel Octo',
    character: 'octopus',
    ink: 'ivory',
    note: 'automagik-pets preset · multi-tasking builder',
    glyph: '🐙',
  },
];

/**
 * 60 balanced studio prompts (RFC 0007 §3.3 — Beat 3 guided 50–70 prompt VoxCPM2 LoRA recorder).
 * Covers conversational warmth, crisp numbers, questions, pauses, and steady cadence.
 */
export const GUIDED_VOICE_PROMPTS: string[] = [
  'Good morning. Everything is ready whenever you want to start.',
  'I checked the logs and the last three builds finished with zero warnings.',
  'Take a breath; we can break this down one calm step at a time.',
  'Could you confirm if you want the compact summary or the full table?',
  'The deploy succeeded at fourteen thirty-two with two hundred milliseconds latency.',
  'Let me hold that thought while I inspect the repository diff first.',
  'Notice how the quiet gold accent stays legible in both night and daylight.',
  'Forty-eight kilohertz audio keeps subtle warmth without adding harshness.',
  'Should I run the verification suite now or wait for your review?',
  'Every portable identity change lands as a single reversible Git commit.',
  'I will keep credentials strictly outside the repository at all times.',
  'Two tasks are running in parallel; you can watch either one live.',
  'Would you like me to take over the terminal or stay in observe mode?',
  'The weather cleared after noon, leaving crisp air over the avenue.',
  'Please pause for two seconds if you need a moment to read the result.',
  'Zero errors were found across sixty-four unit tests and four integration checks.',
  'When the training job finishes, the GPU instance tears down automatically.',
  'Tell me what feels natural and what feels a little too formal.',
  'I remember your preference for direct answers that lead with the evidence.',
  'Let us compare option one and option two side by side before choosing.',
  'The archive digest matches byte for byte, so we can proceed safely.',
  'Sometimes the simplest design is the one that removes three extra clicks.',
  'Your backup snapshot completed in twelve seconds with verified checksums.',
  'If anything looks unexpected, click revert and we are right back where we started.',
  'How does this pacing sound when reading a longer technical explanation?',
  'I kept the drawer closed so the conversation stays spacious and calm.',
  'Seven files changed, ninety-two lines added, and zero new dependencies.',
  'We can revisit the palette anytime without losing a single note or workflow.',
  'A steady voice makes complex debugging feel much lighter late at night.',
  'Check the port binding, confirm health status, and then open the stream.',
  'That sounds like a strong direction; I am queuing the background build now.',
  'Here is the short version: both reviewers approved the latest commit.',
  'Listen closely for crisp consonants and smooth transitions between phrases.',
  'Three hundred eighty-four frames composed cleanly into one sprite sheet.',
  'No tokens are ever placed in query strings or browser local storage.',
  'I will notify you softly as soon as the voice adapter finishes training.',
  'Can we try that sentence once more with a warmer, slightly slower rhythm?',
  'Everything inside the runtime folder survives container upgrades intact.',
  'The contrast ratio is seven point four to one, well above accessibility targets.',
  'You are always in control—nothing executes without clear visibility.',
  'Let us draft a crisp release note covering the highlights in four bullets.',
  'After five seconds of room silence, the microphone gate calibrates automatically.',
  'I spotted a subtle race condition and added a regression test to lock it down.',
  'Would you prefer English, Portuguese, or switching naturally between both?',
  'The queue is clear; ready for your next question whenever you are.',
  'Good tools stay quiet until they have something genuinely helpful to show.',
  'Let me check whether the service is healthy before opening the live view.',
  'One hundred percent of recorded items matched the exact schema bounds.',
  'We can pause right here and resume from the exact same prompt later.',
  'Thank you—that take had clean signal-to-noise ratio and zero clipping.',
  'Now imagine greeting a friend who just walked into your studio.',
  'Now read a careful warning: never share private keys or session cookies.',
  'Almost done—just a few more natural sentences to capture your cadence.',
  'I love how clean this architecture feels when every layer has one job.',
  'Checking numbers: zero, one, two, three, four, five, six, seven, eight, nine.',
  'Dates and times: December thirteenth, twenty twenty-six, nine fifteen in the morning.',
  'Short replies: Sure. Got it. On it now. Done. Looks great.',
  'Questions with lift: Ready to ship? Want to inspect the diff? Shall we test it?',
  'Steady closing: Everything is saved, verified, and ready for the next chapter.',
  'Welcome home. I am here whenever you want to build something remarkable together.',
];

export function parseHexRgb(hex: string): [number, number, number] | null {
  const clean = hex.trim().replace(/^#/, '');
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) return null;
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function channelLuminance(c: number): number {
  const v = c / 255;
  return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
}

export function contrastRatio(hexA: string, hexB: string): number | null {
  const a = parseHexRgb(hexA);
  const b = parseHexRgb(hexB);
  if (!a || !b) return null;
  const la = 0.2126 * channelLuminance(a[0]) + 0.7152 * channelLuminance(a[1]) + 0.0722 * channelLuminance(a[2]);
  const lb = 0.2126 * channelLuminance(b[0]) + 0.7152 * channelLuminance(b[1]) + 0.0722 * channelLuminance(b[2]);
  const hi = Math.max(la, lb);
  const lo = Math.min(la, lb);
  return (hi + 0.05) / (lo + 0.05);
}

const DARK_BUTTON_INK = '#171209';
const LIGHT_BUTTON_INK = '#f8f1e3';

/** Choose dark or light button ink for highest WCAG contrast against `accentHex`. */
export function bestButtonInk(accentHex: string): string {
  const dark = contrastRatio(DARK_BUTTON_INK, accentHex) ?? 0;
  const light = contrastRatio(LIGHT_BUTTON_INK, accentHex) ?? 0;
  return dark >= light ? DARK_BUTTON_INK : LIGHT_BUTTON_INK;
}

/** Contrast ratio of the rendered primary button label (`--accent-ink`) on `accentHex`. */
export function bestButtonInkContrast(accentHex: string): number {
  const ink = bestButtonInk(accentHex);
  return contrastRatio(ink, accentHex) ?? 0;
}

/** Encode mono Float32 PCM samples (`-1..1`) into a standard 16-bit PCM WAV Blob. */
export function encodeMonoPcm16Wav(samples: ArrayLike<number>, sampleRate: number): Blob {
  if (!Number.isFinite(sampleRate) || sampleRate < 8000 || sampleRate > 192000) {
    throw new RangeError(`Unsupported PCM WAV sample rate: ${sampleRate}`);
  }
  const validatedRate = Math.round(sampleRate);
  const numSamples = samples.length;
  const buffer = new ArrayBuffer(44 + numSamples * 2);
  const view = new DataView(buffer);
  const writeStr = (offset: number, s: string) => {
    for (let i = 0; i < s.length; i += 1) view.setUint8(offset + i, s.charCodeAt(i));
  };
  writeStr(0, 'RIFF');
  view.setUint32(4, 36 + numSamples * 2, true);
  writeStr(8, 'WAVE');
  writeStr(12, 'fmt ');
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, 1, true); // mono
  view.setUint32(24, validatedRate, true);
  view.setUint32(28, validatedRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  writeStr(36, 'data');
  view.setUint32(40, numSamples * 2, true);
  let offset = 44;
  for (let i = 0; i < numSamples; i += 1) {
    const s = Math.max(-1, Math.min(1, samples[i]));
    view.setInt16(offset, s < 0 ? s * 0x8000 : s * 0x7fff, true);
    offset += 2;
  }
  return new Blob([buffer], { type: 'audio/wav' });
}

/**
 * Extract `{ port, path, state }` from either:
 * 1) an OAuth authorization URL whose `redirect_uri` points to `http://127.0.0.1:<port><path>` / `localhost`
 *    and includes `state=...`, OR
 * 2) a direct loopback callback URL (`http://127.0.0.1:<port><path>?...&state=...`).
 */
export function parseLoopbackOAuthParams(
  rawUrl: string,
): { port: number; path: string; state: string } | null {
  try {
    const outer = new URL(rawUrl.trim());
    const state = outer.searchParams.get('state')?.trim() ?? '';
    const redirectParam = outer.searchParams.get('redirect_uri')?.trim();
    const target = redirectParam ? new URL(redirectParam) : outer;
    if (target.protocol !== 'http:') return null;
    const host = target.hostname.toLowerCase();
    if (host !== '127.0.0.1' && host !== 'localhost') return null;
    const port = Number(target.port);
    if (!Number.isInteger(port) || port < 1024 || port > 65535) return null;
    const path = target.pathname || '/';
    if (!path.startsWith('/') || !state) return null;
    return { port, path, state };
  } catch {
    return null;
  }
}

/** Apply the active `alex.identity.v1` palette dynamically onto CSS tokens so web + orb stay unified. */
export function applyIdentityToDocument(identity: IdentityManifest, theme: 'night' | 'day'): void {
  const root = document.documentElement;
  const seed = theme === 'day' ? identity.day : identity.night;
  const bgRgb = parseHexRgb(seed.bg);
  const fgRgb = parseHexRgb(seed.fg);
  const accentRgb = parseHexRgb(seed.accent);

  root.style.setProperty('--ground', seed.bg);
  root.style.setProperty('--text', seed.fg);
  root.style.setProperty('--gold', seed.accent);
  root.style.setProperty('--gold-ink', seed.accent);
  root.style.setProperty('--rfc7-btn-ink', bestButtonInk(seed.accent));
  root.style.setProperty('--orb-gold', identity.orb[0]);
  root.style.setProperty('--orb-rose', identity.orb[1]);

  if (bgRgb) root.style.setProperty('--ground-rgb', `${bgRgb[0]} ${bgRgb[1]} ${bgRgb[2]}`);
  if (fgRgb) root.style.setProperty('--text-rgb', `${fgRgb[0]} ${fgRgb[1]} ${fgRgb[2]}`);
  if (accentRgb) {
    root.style.setProperty('--gold-rgb', `${accentRgb[0]} ${accentRgb[1]} ${accentRgb[2]}`);
    root.style.setProperty('--gold-line', `rgba(${accentRgb[0]}, ${accentRgb[1]}, ${accentRgb[2]}, 0.45)`);
  }
}

async function apiJson<T>(
  path: string,
  opts: {
    method?: string;
    body?: unknown;
    csrfToken?: string;
    headers?: Record<string, string>;
  } = {},
): Promise<{ ok: boolean; status: number; data?: T; error?: string }> {
  const headers: Record<string, string> = { ...opts.headers };
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  if (opts.csrfToken) headers['X-Alex-Csrf'] = opts.csrfToken;
  try {
    const res = await fetch(path, {
      method: opts.method ?? 'GET',
      credentials: 'same-origin',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const text = await res.text();
    let parsed: Record<string, unknown> | undefined;
    try {
      parsed = text ? (JSON.parse(text) as Record<string, unknown>) : undefined;
    } catch {
      parsed = undefined;
    }
    if (!res.ok) {
      const msg =
        (typeof parsed?.error === 'string' && parsed.error) ||
        (typeof (parsed?.error as { message?: string } | undefined)?.message === 'string' &&
          (parsed?.error as { message?: string }).message) ||
        `HTTP ${res.status}`;
      return { ok: false, status: res.status, error: msg };
    }
    return { ok: true, status: res.status, data: parsed as T };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: err instanceof Error ? err.message : 'network error',
    };
  }
}

export const fetchAuthSession = () => apiJson<AuthSessionState>('/_alex/auth/session');

export const fetchAuthMethods = () => apiJson<AuthMethodsResponse>('/_alex/auth/methods');

const DEFAULT_OIDC_START_PATH = '/_alex/auth/oidc/start';

export function startAutomagikIdLogin(startPath?: string) {
  const raw = typeof startPath === 'string' ? startPath : '';
  const candidate = raw.trim();
  let path = DEFAULT_OIDC_START_PATH;
  if (
    candidate.startsWith('/') &&
    !candidate.startsWith('//') &&
    !/[\u0000-\u001f\u007f\\]/.test(raw)
  ) {
    try {
      const resolved = new URL(candidate, window.location.origin);
      if (
        resolved.origin === window.location.origin &&
        resolved.pathname.startsWith('/_alex/auth/') &&
        resolved.pathname !== '/_alex/auth/'
      ) {
        path = `${resolved.pathname}${resolved.search}`;
      }
    } catch {
      path = DEFAULT_OIDC_START_PATH;
    }
  }
  return apiJson<{ authorize_url: string }>(path, {
    headers: { Accept: 'application/json' },
  });
}

export const loginOwnerToken = (token: string) =>
  apiJson<{ authenticated: boolean; csrf_token?: string; expires_at_ms?: number }>(
    '/_alex/auth/login',
    { method: 'POST', body: { token } },
  );

export const logoutOwnerSession = (csrfToken?: string) =>
  apiJson<{ authenticated: boolean }>('/_alex/auth/logout', { method: 'POST', csrfToken });

export const fetchIdentitySnapshot = () => apiJson<IdentitySnapshot>('/_alex/identity');

export const updateIdentitySnapshot = (
  payload: {
    identity: IdentityManifest;
    soul?: string;
    voice?: VoiceConfig;
    commit_message?: string;
  },
  csrfToken?: string,
) => apiJson<IdentitySnapshot>('/_alex/identity', { method: 'PUT', body: payload, csrfToken });

export const revertIdentitySnapshot = (csrfToken?: string) =>
  apiJson<IdentitySnapshot>('/_alex/identity/revert', { method: 'POST', csrfToken });

export const fetchJobsList = () =>
  apiJson<{ jobs: AlexJob[]; reconciled_on_boot: number }>('/_alex/jobs');

export const fetchAlexJob = (jobId: string) =>
  apiJson<{ job: AlexJob }>(`/_alex/jobs/${encodeURIComponent(jobId)}`);

export const createAlexJob = (
  payload: {
    kind: JobKind;
    title: string;
    stage?: string;
    metadata?: Record<string, unknown>;
  },
  csrfToken?: string,
) => apiJson<{ job: AlexJob }>('/_alex/jobs', { method: 'POST', body: payload, csrfToken });

export const cancelAlexJob = (jobId: string, csrfToken?: string) =>
  apiJson<{ job: AlexJob }>(`/_alex/jobs/${encodeURIComponent(jobId)}/cancel`, {
    method: 'POST',
    csrfToken,
  });

export const fetchCodingAgents = () => apiJson<{ agents: AgentStatus[] }>('/_alex/agents');

export const installCodingAgent = (agent: CodingAgentId, csrfToken?: string) =>
  apiJson<{ job: AlexJob }>(`/_alex/agents/${agent}/install`, { method: 'POST', csrfToken });

export const startCodingAgentLogin = (agent: CodingAgentId, csrfToken?: string) =>
  apiJson<{ job: AlexJob; terminal_ws_path: string }>(`/_alex/agents/${agent}/login`, {
    method: 'POST',
    csrfToken,
  });

export const discoverCodingAgentModels = (agent: CodingAgentId, csrfToken?: string) =>
  apiJson<{ agent: CodingAgentId; models: DiscoveredModel[] }>(`/_alex/agents/${agent}/discover`, {
    method: 'POST',
    csrfToken,
  });

export const delegateCodingTask = (
  agent: CodingAgentId,
  payload: { prompt: string; model?: string; effort?: string; title?: string },
  csrfToken?: string,
) =>
  apiJson<{ job: AlexJob; terminal_ws_path: string }>(`/_alex/agents/${agent}/delegate`, {
    method: 'POST',
    body: payload,
    csrfToken,
  });

export const registerAgentOAuthRelay = (
  agent: CodingAgentId,
  payload: { port: number; path: string; state: string; job_id?: string },
  csrfToken?: string,
) =>
  apiJson<{ relay_id: string; expires_at_ms: number }>(
    `/_alex/agents/${agent}/oauth-relay/register`,
    { method: 'POST', body: payload, csrfToken },
  );

export const completeAgentOAuthRelay = (
  agent: CodingAgentId,
  payload: { relay_id: string; redirect_url: string },
  csrfToken?: string,
) =>
  apiJson<{ relayed: boolean; upstream_status: number }>(
    `/_alex/agents/${agent}/oauth-relay/complete`,
    { method: 'POST', body: payload, csrfToken },
  );

/** Subscribe to live `GET /_alex/jobs/events` SSE with monotonic cursor deduplication. */
export function subscribeJobEvents(handlers: {
  onSnapshot: (snap: JobsSnapshotFrame) => void;
  onEvent: (ev: JobEventFrame) => void;
  onStatus?: (connected: boolean) => void;
}): () => void {
  let closed = false;
  let es: EventSource | null = null;
  let reconnectTimer: number | null = null;
  let backoffMs = 1000;
  let lastSeq = 0;

  const connect = () => {
    if (closed) return;
    es = new EventSource('/_alex/jobs/events', { withCredentials: true });
    es.onopen = () => {
      backoffMs = 1000;
      handlers.onStatus?.(true);
    };
    es.addEventListener('snapshot', (e: MessageEvent) => {
      try {
        const snap = JSON.parse(String(e.data)) as JobsSnapshotFrame;
        if (typeof snap.seq === 'number') lastSeq = snap.seq;
        handlers.onSnapshot(snap);
      } catch {
        /* ignore malformed frame */
      }
    });
    for (const evType of ['job.created', 'job.updated', 'job.completed', 'job.failed', 'job.cancelled']) {
      es.addEventListener(evType, (e: MessageEvent) => {
        try {
          const ev = JSON.parse(String(e.data)) as JobEventFrame;
          if (typeof ev.seq === 'number') {
            if (ev.seq <= lastSeq) return;
            lastSeq = ev.seq;
          }
          handlers.onEvent(ev);
        } catch {
          /* ignore malformed frame */
        }
      });
    }
    es.onerror = () => {
      handlers.onStatus?.(false);
      es?.close();
      es = null;
      if (!closed) {
        reconnectTimer = window.setTimeout(connect, backoffMs);
        backoffMs = Math.min(backoffMs * 2, 15000);
      }
    };
  };

  connect();
  return () => {
    closed = true;
    if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
    es?.close();
  };
}
