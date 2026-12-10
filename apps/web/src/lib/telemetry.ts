/**
 * Turn telemetry: what one streamed reply really cost us, in dollars and in
 * physical energy. The constants and formulas are Alexandria's published
 * receipts (`alexandria/open.json`, `apps/landing/functions/api/alexandria/chat.js`);
 * keep them identical so the strip under a reply matches the Open Books.
 */

/** Datacenter overhead on top of measured GPU draw. */
export const PUE_OVERHEAD = 1.15;
/** Brazilian grid carbon intensity. */
export const BR_GRID_GCO2E_PER_KWH = 90;

export interface RoutePrice {
  /** USD per 1M input tokens. */
  input: number;
  /** USD per 1M output tokens. */
  output: number;
  /** USD per 1M tokens at the published 3:1 input:output blend. */
  blended: number;
  /** Wh per 1M output tokens, measured at the GPU. */
  whPer1mOut: number;
  /** Physical roofline efficiency of the route, in percent. */
  siliconEffPct: number;
}

const ALEX: RoutePrice = { input: 0.023221, output: 0.046587, blended: 0.0291, whPer1mOut: 14.45, siliconEffPct: 65.1 };
const TALK: RoutePrice = { input: 0.02763, output: 0.125517, blended: 0.0521, whPer1mOut: 109.96, siliconEffPct: 22.7 };
const CODE: RoutePrice = { input: 0.018817, output: 0.347315, blended: 0.1009, whPer1mOut: 188.61, siliconEffPct: 48.5 };
const VISION: RoutePrice = { input: 0.058294, output: 0.428677, blended: 0.1509, whPer1mOut: 209.86, siliconEffPct: 13.6 };

export const ROUTE_PRICES: Readonly<Record<string, RoutePrice>> = Object.freeze({
  alex: ALEX,
  'alex-eco': ALEX,
  'alex-talk': TALK,
  'alex-voice': TALK,
  'alex-fast': CODE,
  'alex-code': CODE,
  'alex-vision': VISION,
});

export const DEFAULT_ROUTE = 'alex';

/** The verified price of a route; anything unknown is priced as `alex`. */
export const priceFor = (route: string): RoutePrice => ROUTE_PRICES[route.trim().toLowerCase()] ?? ALEX;

// ---------------------------------------------------------------------------
// Locale
// ---------------------------------------------------------------------------
export type Locale = 'en-US' | 'pt-BR';

const PT_DIACRITICS_RE = /[ãõçáéíóúâêôà]/gi;
const PT_CUES_RE = /\b(?:ol[aá]|oi|tudo\s+bem|voc[eê]s?|fale|fala|portugu[eê]s|brasil(?:eiro)?|obrigad[oa]|por\s+favor|como|onde|quando|porque|por\s+que|quais|qual|pode|posso|quero|preciso|explic[ae]|fazer|falar|mensagem|imagem|foto|pre[cç]o|energia|custo|quanto|custa|muito|tamb[eé]m|aqui|agora|isso|ess[ae]|est[ae]|n[aã]o|sim|ent[aã]o|beleza|valeu|cara|opa|salve|massa|bora|t[aá]|t[oô]|pra|pro|comigo|sobre|l[aâ]mpada)\b/gi;
const EN_CUES_RE = /\b(?:hello|hi|hey|what|how|why|where|when|which|please|thanks?|can\s+you|could|would|should|explain|tell\s+me|this|that|these|those|with|from|about|your|you|fast|price|cost|energy|image|picture|photo|voice|speak|english|tokens|build|write|code|switch)\b/gi;

/** Brazilian Portuguese when the person writes in it (accents and common words), US English otherwise. */
export function detectLocale(text: string, fallback: Locale = 'en-US'): Locale {
  const sample = text.trim();
  if (!sample) return fallback;
  if (/\b(?:switch\s+to\s+english|speak\s+(?:in\s+)?english|in\s+english)\b/i.test(sample)) return 'en-US';
  if (/\b(?:em\s+portugu[eê]s|fale\s+comigo\s+em\s+portugu[eê]s|portugu[eê]s)\b/i.test(sample)) return 'pt-BR';
  const pt = (sample.match(PT_DIACRITICS_RE)?.length ?? 0) * 2 + (sample.match(PT_CUES_RE)?.length ?? 0);
  const en = sample.match(EN_CUES_RE)?.length ?? 0;
  if (pt > en) return 'pt-BR';
  if (en > pt) return 'en-US';
  return fallback;
}

// ---------------------------------------------------------------------------
// One turn
// ---------------------------------------------------------------------------
export interface PhysicsEquivalents {
  led_9w_seconds: number;
  human_brain_20w_seconds: number;
  wifi_router_6w_seconds: number;
  smartphone_battery_pct: number;
  lift_1kg_meters: number;
}

/** What the stream itself measured. */
export interface StreamMeasure {
  /** Model the person asked for. */
  requested: string;
  /** Model the runtime said answered, if it said. */
  served: string | null;
  locale: Locale;
  /** From the runtime's `usage`; null when it sent none. */
  promptTokens: number | null;
  completionTokens: number | null;
  cachedTokens: number | null;
  promptChars: number;
  contentChars: number;
  reasoningChars: number;
  deltaChunks: number;
  firstTokenMs: number | null;
  elapsedMs: number;
}

export interface TurnTelemetry {
  /** The route that answered, and the one it is priced and shown as. */
  route: string;
  locale: Locale;
  promptTokens: number | null;
  /** Prompt tokens used in the math: the runtime's count, or chars / 4. */
  effectivePromptTokens: number;
  completionTokens: number;
  /** True when the runtime sent no usage and tokens were estimated from characters. */
  estimated: boolean;
  cachedTokens: number | null;
  promptChars: number;
  contentChars: number;
  deltaChunks: number;
  firstTokenMs: number | null;
  elapsedMs: number;
  genMs: number;
  tokPerS: number;
  price: RoutePrice;
  /** What this exact turn cost us, in USD. Never zero-rounded to "free". */
  realCostUsd: number;
  energyWh: number;
  energyMwh: number;
  energyJoules: number;
  co2MgBr: number;
  physics: PhysicsEquivalents;
}

/** The answering route: the served name when it is one of ours, else the requested one. */
function routeOf(requested: string, served: string | null): string {
  const s = served?.trim().toLowerCase();
  if (s && s.startsWith('alex')) return s;
  return requested.trim().toLowerCase() || DEFAULT_ROUTE;
}

export function computeTelemetry(m: StreamMeasure): TurnTelemetry {
  const route = routeOf(m.requested, m.served);
  const price = priceFor(route);
  const estimated = m.completionTokens === null;
  const completionTokens = m.completionTokens ?? (m.contentChars + m.reasoningChars > 0 ? Math.max(1, Math.round((m.contentChars + m.reasoningChars) / 4)) : 0);
  const { firstTokenMs, elapsedMs } = m;

  const genMs = firstTokenMs !== null && elapsedMs > firstTokenMs && completionTokens > 1 ? elapsedMs - firstTokenMs : elapsedMs;
  const tokPerS = completionTokens > 0 && genMs > 0 ? +(completionTokens / (genMs / 1000)).toFixed(1) : 0;
  const effectivePromptTokens = m.promptTokens ?? Math.max(1, Math.round(m.promptChars / 4));
  const cachedPromptTokens = m.cachedTokens !== null ? Math.min(effectivePromptTokens, Math.max(0, m.cachedTokens)) : 0;
  const uncachedPromptTokens = effectivePromptTokens - cachedPromptTokens;
  const realCostUsd = +(((uncachedPromptTokens + 0.1 * cachedPromptTokens) * price.input + completionTokens * price.output) / 1e6).toFixed(8);
  const energyWh = +(((completionTokens + 0.35 * effectivePromptTokens) / 1e6) * price.whPer1mOut * PUE_OVERHEAD).toFixed(6);
  const energyMwh = +(energyWh * 1000).toFixed(2);
  const energyJoules = +(energyWh * 3600).toFixed(2);
  const co2MgBr = +((energyWh / 1000) * BR_GRID_GCO2E_PER_KWH * 1000).toFixed(2);

  return {
    route,
    locale: m.locale,
    promptTokens: m.promptTokens,
    effectivePromptTokens,
    completionTokens,
    estimated,
    cachedTokens: m.cachedTokens,
    promptChars: m.promptChars,
    contentChars: m.contentChars,
    deltaChunks: m.deltaChunks,
    firstTokenMs: firstTokenMs === null ? null : Math.round(firstTokenMs),
    elapsedMs: Math.round(elapsedMs),
    genMs: Math.round(genMs),
    tokPerS,
    price,
    realCostUsd,
    energyWh,
    energyMwh,
    energyJoules,
    co2MgBr,
    physics: {
      led_9w_seconds: +(energyJoules / 9).toFixed(1),
      human_brain_20w_seconds: +(energyJoules / 20).toFixed(1),
      wifi_router_6w_seconds: +(energyJoules / 6).toFixed(1),
      smartphone_battery_pct: +((energyWh / 15) * 100).toFixed(4),
      lift_1kg_meters: +(energyJoules / 9.80665).toFixed(1),
    },
  };
}

// ---------------------------------------------------------------------------
// The strip
// ---------------------------------------------------------------------------
export const formatTokPerS = (n: number): string => `${n >= 10 ? Math.round(n) : n.toFixed(1)} tok/s`;
export const formatLatency = (ms: number): string => (ms >= 10_000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`);
export const formatUnitPrice = (p: RoutePrice): string => `$${p.blended.toFixed(4)}/1M`;
export const formatEnergyMwh = (mwh: number): string => `${mwh < 1 ? mwh.toFixed(2) : mwh.toFixed(1)} mWh`;
/** The real cost of a turn to us, with enough decimals to never read as zero. */
export const formatRealCostUsd = (usd: number): string => `$${usd.toFixed(usd < 0.0001 ? 6 : usd < 0.01 ? 5 : 4)}`;

/** The six fields of the strip, in order: route, speed, latency, unit price, energy, real cost. */
export function telemetryFields(t: TurnTelemetry): { key: string; text: string; title: string }[] {
  return [
    { key: 'route', text: t.route, title: 'Rota que respondeu' },
    { key: 'speed', text: formatTokPerS(t.tokPerS), title: `${t.completionTokens}${t.estimated ? ' (estimado)' : ''} tokens de saída decodificados em ${t.genMs} ms` },
    { key: 'latency', text: formatLatency(t.elapsedMs), title: t.firstTokenMs === null ? 'Tempo total desta resposta' : `Tempo total · primeiro token após ${t.firstTokenMs} ms` },
    { key: 'price', text: formatUnitPrice(t.price), title: `Preço combinado da rota por 1M tokens · $${t.price.input}/1M entrada · $${t.price.output}/1M saída` },
    { key: 'energy', text: formatEnergyMwh(t.energyMwh), title: `${t.energyJoules} J de energia de GPU com PUE ${PUE_OVERHEAD} · ${t.co2MgBr} mg CO₂e na rede brasileira` },
    { key: 'cost', text: formatRealCostUsd(t.realCostUsd), title: `Custo real deste turno · ${t.effectivePromptTokens} entrada${t.cachedTokens ? ` (${t.cachedTokens} em cache @ 0,1×)` : ''} + ${t.completionTokens} saída` },
  ];
}

// ---------------------------------------------------------------------------
// The closing note
// ---------------------------------------------------------------------------
export const ENERGY_NOTE_ANGLES = [
  'led_9w_seconds',
  'human_brain_20w_seconds',
  'wifi_router_6w_seconds',
  'lift_1kg_meters',
  'silicon_eff_pct',
  'energy_joules',
] as const;

export const ENERGY_NOTE_SYSTEM_EN =
  'You are Alex. Given ONLY the raw JSON telemetry from the reply you just generated, write one short, original closing sentence (12-26 words, plain text, no markdown, no bullets, no emojis, no greeting) reflecting on the physical energy, cost, speed, silicon efficiency, or carbon footprint of this turn. Ground it in one or two exact numbers from the JSON — favor the suggested_angle metric when natural (from physics_equivalents or top-level telemetry). Vary your phrasing and perspective every time (everyday physics, conservation of energy, quiet curiosity, or silicon optimization headroom). Never repeat a fixed slogan or template, never invent numbers outside the JSON, and never mention any GPU model name.';

export const ENERGY_NOTE_SYSTEM_PT_BR =
  'Você é o Aléx. A partir APENAS do JSON bruto de telemetria da resposta que você acabou de gerar, escreva uma única frase curta e original de fechamento (12-26 palavras, texto puro, sem markdown, sem bullets, sem emojis, sem saudação) comentando a energia física, custo, velocidade, eficiência no silício ou pegada de carbono deste turno. Use um ou dois números exatos do JSON — dê preferência à métrica em suggested_angle quando soar natural (de physics_equivalents ou da telemetria principal). Varie o estilo e o ângulo a cada turno (física do cotidiano, conservação de energia, curiosidade ou margem de otimização no silício). Nunca repita fórmula pronta, nunca invente números fora do JSON e nunca cite nomes de GPUs.';

export const energyNoteSystem = (locale: Locale): string => (locale === 'pt-BR' ? ENERGY_NOTE_SYSTEM_PT_BR : ENERGY_NOTE_SYSTEM_EN);

function pickAngle(): (typeof ENERGY_NOTE_ANGLES)[number] {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return ENERGY_NOTE_ANGLES[buf[0] % ENERGY_NOTE_ANGLES.length];
}

/** The raw JSON the closing note is written from: measured numbers only, a fresh angle each turn. */
export function energyNoteStats(t: TurnTelemetry) {
  return {
    locale: t.locale,
    persona: t.locale === 'pt-BR' ? 'Aléx' : 'Alex',
    route: t.route,
    suggested_angle: pickAngle(),
    completion_tokens: t.completionTokens,
    prompt_tokens: t.effectivePromptTokens,
    tok_per_s: t.tokPerS,
    ttft_ms: t.firstTokenMs,
    elapsed_ms: t.elapsedMs,
    energy_wh: t.energyWh,
    energy_mwh: t.energyMwh,
    energy_joules: t.energyJoules,
    wh_per_1m_out: t.price.whPer1mOut,
    real_cost_usd: t.realCostUsd,
    co2_mg_br: t.co2MgBr,
    silicon_eff_pct: t.price.siliconEffPct,
    silicon_headroom_pct: +(100 - t.price.siliconEffPct).toFixed(1),
    physics_equivalents: t.physics,
  };
}

export const ENERGY_NOTE_MAX_CHARS = 240;

/** One clean sentence, or null: no thinking, no markdown, no quotes, no JSON, no runaway length. */
export function sanitizeEnergyNote(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let text = raw
    .replace(/<think>[\s\S]*?<\/think>/gi, ' ')
    .replace(/<think>[\s\S]*$/i, '')
    .replace(/[*`_#]+/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^[“”"'«»]+|[“”"'«»]+$/g, '')
    .trim();
  if (text.length < 12) return null;
  if (text.startsWith('{') || text.startsWith('[')) return null;
  if (text.length > ENERGY_NOTE_MAX_CHARS) {
    const cut = text.slice(0, ENERGY_NOTE_MAX_CHARS);
    const sentenceEnd = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('? '), cut.lastIndexOf('! '));
    if (sentenceEnd >= 40) {
      text = cut.slice(0, sentenceEnd + 1).trim();
    } else {
      const space = cut.lastIndexOf(' ');
      text = `${(space > 40 ? cut.slice(0, space) : cut).trim()}…`;
    }
  }
  return text || null;
}
