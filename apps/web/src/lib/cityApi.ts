/**
 * Cidade do SimWorld: contrato, leitura e vocabulário da população sintética.
 * Tudo vem do serviço local da cidade pelo proxy `/_alex/city/*`. Nada aqui
 * inventa habitante ou número: sem serviço, a tela mostra o estado vazio.
 */

export interface CityDistrict {
  region: string;
  city: string;
  branch_id: string;
  citizens: number;
  avg_age: number;
  edge_citizens: number;
  episodes: number;
  quotes: number;
  conversion_rate: number;
  hard_pass_rate: number;
  top_objection: string | null;
  households: Record<string, number>;
  archetypes: Record<string, number>;
  neighborhoods: Record<string, number>;
}

export interface CitySummary {
  schema: string;
  size: number;
  seed: number;
  k_anonymity_min: number;
  zero_pii_verified: boolean;
  population_sha256: string;
  distribution_sha256: string;
  split_counts: Record<string, number>;
  total_episodes: number;
  total_quotes: number;
  overall_hard_pass_rate: number;
  facets: {
    regions: Record<string, number>;
    age_bands: Record<string, number>;
    household_shapes: Record<string, number>;
    current_plans: Record<string, number>;
    buyer_archetypes: Record<string, number>;
    edge_flags: Record<string, number>;
  };
  districts: CityDistrict[];
}

export interface CitizenRow {
  citizen_id: string;
  full_name: string;
  split: string;
  age: number;
  age_band: string;
  region: string;
  city: string;
  neighborhood: string;
  branch_id: string;
  household_shape: string;
  dependents_count: number;
  income_band: string;
  monthly_budget_minor: number;
  current_plan: string;
  plan_preference: string;
  buyer_archetype: string;
  edge_flags: string[];
  objections: string[];
  episodes_count: number;
  quotes_count: number;
  hard_passes: number;
  last_outcome: string | null;
  last_gen_id: string | null;
}

export interface CitizenPage {
  total: number;
  limit: number;
  offset: number;
  items: CitizenRow[];
}

export interface CitizenDependent {
  relation: string;
  full_name: string;
  age: number;
  birth_date: string;
  tax_id: string;
}

export interface CitizenProfile {
  citizen_id: string;
  split: string;
  full_name: string;
  tax_id: string;
  birth_date: string;
  age: number;
  age_band: string;
  region: string;
  city: string;
  neighborhood: string;
  postal_code: string;
  branch_id: string;
  phone: string;
  email: string;
  household_shape: string;
  dependents: CitizenDependent[];
  income_band: string;
  monthly_budget_minor: number;
  current_plan: string;
  plan_preference: string;
  health_declarations: string[];
  buyer_archetype: string;
  channel_habits: {
    audio_prob: number;
    burst_prob: number;
    doc_prob: number;
    image_prob: number;
    reactivation_gt24h_prob: number;
    reactivation_gt2h_prob: number;
    reply_latency_p50_sec: number;
  };
  temperament: {
    patience: number;
    skepticism: number;
    typo_rate: number;
    verbosity: string;
  };
  objections: string[];
  edge_flags: string[];
}

export interface CitizenQuote {
  control_id: string;
  plan_name: string;
  price_minor: number;
  status: string;
}

export interface CitizenEpisode {
  episode_id: string;
  citizen_id: string;
  scenario_id: string;
  gen_id: string;
  timestamp: string;
  turns: number;
  outcome: string;
  hard_pass: boolean;
  quotes: CitizenQuote[];
  tool_calls: string[];
  objections_raised: string[];
  transcript_preview: Array<{ role: string; text: string }>;
}

export interface GenStats {
  episodes: number;
  hard_passes: number;
  hard_pass_rate: number;
  closed_sales: number;
}

export interface CitizenDossier {
  citizen: CitizenProfile;
  gen_comparison: Record<string, GenStats>;
  history: CitizenEpisode[];
}

/** Filtros do diretório, com os mesmos nomes dos parâmetros do serviço. */
export interface CityFilters {
  q: string;
  region: string;
  city: string;
  age_band: string;
  household: string;
  current_plan: string;
  archetype: string;
  edge_flag: string;
  outcome: string;
  split: string;
}

export type CityFilterKey = keyof CityFilters;

export const EMPTY_FILTERS: CityFilters = {
  q: '',
  region: '',
  city: '',
  age_band: '',
  household: '',
  current_plan: '',
  archetype: '',
  edge_flag: '',
  outcome: '',
  split: '',
};

export const PAGE_SIZE = 48;
/** Teto de página aceito pelo serviço. */
const SERVICE_PAGE_MAX = 200;
const BASE = '/_alex/city';

/** Desfechos que o histórico registra, na ordem em que a tela os apresenta. */
export const OUTCOMES = ['success', 'escalated', 'user_dropped', 'max_turns_reached'] as const;

export class CityOfflineError extends Error {
  constructor() {
    super('O serviço da cidade não respondeu.');
    this.name = 'CityOfflineError';
  }
}

async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, { cache: 'no-store', signal });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    throw new CityOfflineError();
  }
  if (!res.ok) {
    // Libera a conexão: o corpo de uma resposta de erro não interessa a ninguém.
    void res.body?.cancel().catch(() => undefined);
    if (res.status === 404) throw new Error('Não encontrado na cidade.');
    throw new CityOfflineError();
  }
  try {
    return (await res.json()) as T;
  } catch {
    throw new CityOfflineError();
  }
}

function filterQuery(filters: CityFilters, limit: number, offset: number): string {
  const qs = new URLSearchParams();
  (Object.keys(filters) as CityFilterKey[]).forEach((key) => {
    const value = filters[key].trim();
    if (value) qs.set(key, value);
  });
  qs.set('limit', String(limit));
  qs.set('offset', String(offset));
  return qs.toString();
}

export function fetchCitySummary(signal?: AbortSignal): Promise<CitySummary> {
  return getJson<CitySummary>('/summary', signal);
}

export function fetchCitizens(
  filters: CityFilters,
  limit: number,
  offset: number,
  signal?: AbortSignal,
): Promise<CitizenPage> {
  return getJson<CitizenPage>(`/citizens?${filterQuery(filters, limit, offset)}`, signal);
}

const RE_CITIZEN_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function isValidCitizenId(citizenId: string): boolean {
  return RE_CITIZEN_ID.test(citizenId) && !citizenId.includes('..');
}

export function fetchCitizenDossier(citizenId: string, signal?: AbortSignal): Promise<CitizenDossier> {
  if (!isValidCitizenId(citizenId)) {
    return Promise.reject(new Error('Identificador de habitante inválido.'));
  }
  return getJson<CitizenDossier>(`/citizens/${encodeURIComponent(citizenId)}`, signal);
}

/**
 * Habitantes com pelo menos um episódio, dentro dos filtros dados. O serviço
 * filtra por desfecho, um de cada vez: a união dos desfechos, sem repetir
 * habitante, é exatamente quem tem histórico.
 */
export async function fetchCitizensWithHistory(filters: CityFilters, signal?: AbortSignal): Promise<CitizenRow[]> {
  const outcomes = filters.outcome ? [filters.outcome] : [...OUTCOMES];
  const lists = await Promise.all(
    outcomes.map(async (outcome) => {
      const scoped = { ...filters, outcome };
      const first = await fetchCitizens(scoped, SERVICE_PAGE_MAX, 0, signal);
      const rows = [...first.items];
      while (rows.length < first.total) {
        const next = await fetchCitizens(scoped, SERVICE_PAGE_MAX, rows.length, signal);
        if (next.items.length === 0) break;
        rows.push(...next.items);
      }
      return rows;
    }),
  );
  const byId = new Map<string, CitizenRow>();
  for (const rows of lists) for (const row of rows) byId.set(row.citizen_id, row);
  return [...byId.values()].sort((a, b) => a.citizen_id.localeCompare(b.citizen_id));
}

/* ── Endereço: ?view= e ?citizen= ─────────────────────────────────────── */

export function readUrlParam(name: string): string | null {
  return new URLSearchParams(window.location.search).get(name) || null;
}

/** Ajusta parâmetros sem criar entrada no histórico. `null` remove. */
export function replaceUrlParams(changes: Record<string, string | null>): void {
  const url = new URL(window.location.href);
  for (const [key, value] of Object.entries(changes)) {
    if (value === null || value === '') url.searchParams.delete(key);
    else url.searchParams.set(key, value);
  }
  const next = `${url.pathname}${url.search}${url.hash}`;
  if (next !== `${window.location.pathname}${window.location.search}${window.location.hash}`) {
    window.history.replaceState(window.history.state, '', next);
  }
}

/* ── Números ──────────────────────────────────────────────────────────── */

export const fmtInt = (n: number): string => Math.round(n).toLocaleString('pt-BR');

export function fmtPct(fraction: number, digits = 1): string {
  const safe = Number.isFinite(fraction) ? fraction : 0;
  return `${(safe * 100).toLocaleString('pt-BR', { minimumFractionDigits: digits, maximumFractionDigits: digits })}%`;
}

/** Probabilidades pequenas mantêm duas casas para não virarem zero. */
export function fmtProb(fraction: number): string {
  const pct = (Number.isFinite(fraction) ? fraction : 0) * 100;
  const digits = pct < 1 ? 2 : 1;
  return `${pct.toLocaleString('pt-BR', { minimumFractionDigits: digits, maximumFractionDigits: digits })}%`;
}

export function fmtBrl(minor: number, cents = false): string {
  const value = minor / 100;
  return `R$ ${value.toLocaleString('pt-BR', {
    minimumFractionDigits: cents ? 2 : 0,
    maximumFractionDigits: cents ? 2 : 0,
  })}`;
}

export function fmtDecimal(n: number, digits = 1): string {
  return n.toLocaleString('pt-BR', { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

export function fmtDate(iso: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(iso);
  return m ? `${m[3]}/${m[2]}/${m[1]}` : iso;
}

export function fmtDateTime(iso: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(iso);
  return m ? `${m[3]}/${m[2]}/${m[1]} · ${m[4]}:${m[5]} UTC` : iso;
}

export function shortSha(sha: string): string {
  const hex = sha.replace(/^sha256:/, '');
  return hex.length > 14 ? `sha256:${hex.slice(0, 8)}…${hex.slice(-6)}` : sha;
}

export function monogram(fullName: string): string {
  const parts = fullName.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return '·';
  const first = parts[0][0] ?? '';
  const last = parts.length > 1 ? parts[parts.length - 1][0] ?? '' : '';
  return `${first}${last}`.toUpperCase();
}

/** Tom estável do monograma: o mesmo habitante tem sempre a mesma tinta. */
export function monogramTone(citizenId: string): number {
  let h = 0;
  for (let i = 0; i < citizenId.length; i += 1) h = (h * 31 + citizenId.charCodeAt(i)) >>> 0;
  return h % 5;
}

/* ── Vocabulário ──────────────────────────────────────────────────────── */

function humanize(key: string): string {
  const s = key.replace(/[_-]+/g, ' ').trim();
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : key;
}

const lookup = (table: Record<string, string>) => (key: string): string => table[key] ?? humanize(key);

export const UF_NAMES: Record<string, string> = {
  AC: 'Acre', AL: 'Alagoas', AM: 'Amazonas', AP: 'Amapá', BA: 'Bahia', CE: 'Ceará', DF: 'Distrito Federal',
  ES: 'Espírito Santo', GO: 'Goiás', MA: 'Maranhão', MG: 'Minas Gerais', MS: 'Mato Grosso do Sul',
  MT: 'Mato Grosso', PA: 'Pará', PB: 'Paraíba', PE: 'Pernambuco', PI: 'Piauí', PR: 'Paraná',
  RJ: 'Rio de Janeiro', RN: 'Rio Grande do Norte', RO: 'Rondônia', RR: 'Roraima', RS: 'Rio Grande do Sul',
  SC: 'Santa Catarina', SE: 'Sergipe', SP: 'São Paulo', TO: 'Tocantins',
};

export const ufName = (uf: string): string => UF_NAMES[uf] ?? uf;

export const householdLabel = lookup({
  individual: 'Individual',
  couple: 'Casal',
  family: 'Família',
  single_parent: 'Monoparental',
  multi_generational: 'Multigeracional',
});

export const archetypeLabel = lookup({
  price_sensitive: 'Sensível a preço',
  coverage_focused: 'Foco em cobertura',
  family_planner: 'Planejador familiar',
  comparison_shopper: 'Comparador',
  time_sensitive: 'Com pressa',
});

export const currentPlanLabel = lookup({
  none: 'Sem plano',
  competitor: 'Plano concorrente',
  ex_customer_expired: 'Ex-cliente · contrato encerrado',
  ex_customer_carencia: 'Ex-cliente · em carência',
});

export const planPreferenceLabel = lookup({
  copay: 'Coparticipação',
  standard: 'Padrão',
  hospital_plus: 'Hospitalar ampliado',
  dental: 'Odontológico',
});

const EDGE_LABELS: Record<string, string> = {
  voice_burst_user: 'Rajadas de áudio',
  open_sibling_quote: 'Cotação paralela',
  ocr_blur_doc: 'Documento desfocado',
  rg_without_cpf: 'RG sem CPF',
};

/** Qualquer divergência entre o cadastro declarado e a base consultada cai no mesmo rótulo. */
export function edgeLabel(key: string): string {
  if (EDGE_LABELS[key]) return EDGE_LABELS[key];
  if (/_divergence$/.test(key)) return 'Divergência cadastral';
  return humanize(key);
}

export const objectionLabel = lookup({
  price: 'Preço',
  waiting_period: 'Carência',
  copay: 'Coparticipação',
  network: 'Rede credenciada',
  trust: 'Confiança',
  timing: 'Momento',
  documents: 'Documentos',
});

export const outcomeLabel = lookup({
  success: 'Venda fechada',
  escalated: 'Transferido a humano',
  user_dropped: 'Desistência',
  max_turns_reached: 'Limite de turnos',
});

export type OutcomeTone = 'ok' | 'amber' | 'terra' | 'quiet';

export function outcomeTone(outcome: string | null): OutcomeTone {
  if (outcome === 'success') return 'ok';
  if (outcome === 'escalated') return 'amber';
  if (outcome === 'user_dropped') return 'terra';
  return 'quiet';
}

export const splitLabel = lookup({
  train: 'treino',
  eval: 'eval',
  holdout: 'holdout selado',
});

export const relationLabel = lookup({
  spouse: 'Cônjuge',
  child: 'Filho(a)',
  parent: 'Pai ou mãe',
});

export const healthLabel = lookup({
  hypertension: 'Hipertensão',
  asthma: 'Asma',
  diabetes_type2: 'Diabetes tipo 2',
  orthopedic_history: 'Histórico ortopédico',
});

export const verbosityLabel = lookup({
  terse: 'Concisa',
  balanced: 'Equilibrada',
  detailed: 'Detalhada',
});

export const VERBOSITY_STEPS = ['terse', 'balanced', 'detailed'];

export const quoteStatusLabel = lookup({
  finalized: 'Finalizada',
  open: 'Em aberto',
  conflict_handoff: 'Conflito · transbordo',
});

export function quoteStatusTone(status: string): OutcomeTone {
  if (status === 'finalized') return 'ok';
  if (status === 'open') return 'quiet';
  return 'amber';
}

export function dependentsLabel(count: number): string {
  return count > 0 ? `+${count} dep.` : 'sem dependentes';
}

/** Ordena faixas etárias pelo primeiro número ("19-23" antes de "59+"). */
export function sortAgeBands(bands: string[]): string[] {
  return [...bands].sort((a, b) => (parseInt(a, 10) || 0) - (parseInt(b, 10) || 0));
}

export const ageBandLabel = (band: string): string => band.replace('-', '–');

/* ── Agregados por UF ─────────────────────────────────────────────────── */

export interface UfStats {
  uf: string;
  citizens: number;
  districts: CityDistrict[];
  episodes: number;
  edgeCitizens: number;
  /** Frações ponderadas pelos episódios de cada distrito; `null` sem episódio. */
  hardPassRate: number | null;
  conversionRate: number | null;
  edgeShare: number;
}

export function buildUfStats(summary: CitySummary): Map<string, UfStats> {
  const out = new Map<string, UfStats>();
  for (const [uf, citizens] of Object.entries(summary.facets.regions)) {
    const districts = summary.districts
      .filter((d) => d.region === uf)
      .sort((a, b) => b.citizens - a.citizens);
    const episodes = districts.reduce((n, d) => n + d.episodes, 0);
    const edgeCitizens = districts.reduce((n, d) => n + d.edge_citizens, 0);
    const weighted = (pick: (d: CityDistrict) => number) =>
      episodes > 0 ? districts.reduce((n, d) => n + pick(d) * d.episodes, 0) / episodes : null;
    out.set(uf, {
      uf,
      citizens,
      districts,
      episodes,
      edgeCitizens,
      hardPassRate: weighted((d) => d.hard_pass_rate),
      conversionRate: weighted((d) => d.conversion_rate),
      edgeShare: citizens > 0 ? edgeCitizens / citizens : 0,
    });
  }
  return out;
}

export type LensId = 'density' | 'pass' | 'edge' | 'conversion';

export interface Lens {
  id: LensId;
  label: string;
  /** Rótulo para telas estreitas. */
  short: string;
  /** Frase curta da legenda. */
  caption: string;
  /** Título do ranking de distritos sob esta lente. */
  rankTitle: string;
  /** Contagens muito desiguais usam raiz quadrada na cor; taxas ficam lineares. */
  curve: 'linear' | 'sqrt';
  uf: (s: UfStats) => number | null;
  district: (d: CityDistrict) => number | null;
  format: (v: number) => string;
}

export const LENSES: Lens[] = [
  {
    id: 'density',
    label: 'Densidade',
    short: 'Densidade',
    caption: 'Habitantes',
    rankTitle: 'Mais populosos',
    curve: 'sqrt',
    uf: (s) => s.citizens,
    district: (d) => d.citizens,
    format: fmtInt,
  },
  {
    id: 'pass',
    label: 'Aprovação',
    short: 'Aprovação',
    caption: 'Aprovação rígida',
    rankTitle: 'Maior aprovação rígida',
    curve: 'linear',
    uf: (s) => s.hardPassRate,
    district: (d) => (d.episodes > 0 ? d.hard_pass_rate : null),
    format: (v) => fmtPct(v),
  },
  {
    id: 'edge',
    label: 'Casos de borda',
    short: 'Borda',
    caption: 'Habitantes com caso de borda',
    rankTitle: 'Mais casos de borda',
    curve: 'linear',
    uf: (s) => s.edgeShare,
    district: (d) => (d.citizens > 0 ? d.edge_citizens / d.citizens : null),
    format: (v) => fmtPct(v),
  },
  {
    id: 'conversion',
    label: 'Conversão',
    short: 'Conversão',
    caption: 'Episódios que fecharam venda',
    rankTitle: 'Maior conversão',
    curve: 'linear',
    uf: (s) => s.conversionRate,
    district: (d) => (d.episodes > 0 ? d.conversion_rate : null),
    format: (v) => fmtPct(v),
  },
];
