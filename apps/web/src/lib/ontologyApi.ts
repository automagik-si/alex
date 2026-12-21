import type {
  GuardActionLabel,
  GuardChatResponse,
  GuardProposal,
  GuardProposalKind,
  GuardStatusLabel,
  GuardTableRow,
  GuardTestVerdict,
} from './job60Contract.ts';
import type { PromotionLock4Tuple, ScorecardsDoc, StewardMode } from './simworldContract.ts';

export type {
  GuardActionLabel,
  GuardChatResponse,
  GuardProposal,
  GuardProposalKind,
  GuardStatusLabel,
  GuardTableRow,
  GuardTestVerdict,
};

export type GuardActionPt = GuardActionLabel;
export type GuardStatusPt = GuardStatusLabel;
export type GuardTestResult = GuardTestVerdict;
export type GuardChatFilter = NonNullable<GuardChatResponse['filter']>;

export interface GuardTableResponse {
  ok: boolean;
  rows: GuardTableRow[];
  total_count: number;
  filtered_count: number;
  revision_sha256: string;
  pending_proposals: GuardProposal[];
  agent_display_name: string | null;
  schema_version: string | null;
}

export interface GuardChatRequest {
  message: string;
  history?: Array<{ role: 'user' | 'assistant'; text: string }>;
  attachment?: { filename: string; content: string };
  revision_sha256?: string;
}

export interface GuardApplyResponse {
  ok: boolean;
  applied: boolean;
  stale?: boolean;
  error?: string;
  row?: GuardTableRow;
  rows?: GuardTableRow[];
  revision_sha256?: string;
}

export type StewardState =
  | 'track'
  | 'propose'
  | 'auto'
  | 'endorsed'
  | 'discussing'
  | 'dismissed'
  | 'needs_decision';

export interface KpiImpactSummary {
  support_count: number;
  support_pct: number;
  outcome_shift_text: string;
  mi_bits: number;
  p_value: number;
  cramer_v: number;
  kappa: number;
}

export interface LinguistInboxCard {
  schema: 'alex.ontology.inbox.v1';
  card_id: string;
  candidate_id: string;
  agent_id: string;
  steward_state: StewardState;
  title: string;
  plain_summary: string;
  target_taxonomy: string;
  parent_variant: string;
  parent_label?: string;
  proposed_variant_id: string;
  proposed_version: string;
  examples: string[];
  kpi_impact: KpiImpactSummary;
  rejections: number;
  discussion_notes: string[];
}

export interface OntologyConfig {
  staged_dirs?: string[];
  allowed_data_roots?: string[];
  simworld_drops_dir?: string;
  schema_path?: string;
  state_dir?: string;
}

export interface OntologyTaxonomyVariantSummary {
  id: string;
  label: string;
  keywords: string[];
}

export interface RuntimeOntologySchemaSummary {
  version: string;
  domain: string;
  agent_id: string;
  agent_display_name: string;
  rules_count: number;
  scoped_rules_count: number;
  counts_by_kind: Record<GuardRuleKind, number>;
  counts_by_scope: Record<GuardRoleScope, number>;
  metrics_count: number;
  inner_vetoes_count: number;
  core_kpis_count: number;
  taxonomies_count: number;
  taxonomies: Array<{ id: string; label: string; variants_count: number }>;
  stage_variants?: OntologyTaxonomyVariantSummary[];
  friction_variants?: OntologyTaxonomyVariantSummary[];
  metrics_preview: Array<{
    name: string;
    label_ui: string;
    ring: 'inner' | 'outer';
    metric_type: string;
    target?: number | null;
  }>;
}

export interface OntologyState {
  ok: boolean;
  ontology_semver: string;
  ontology_backward_compat_base: string;
  steward_mode: StewardMode;
  promotion_lock: PromotionLock4Tuple | null;
  pinned_ontology_view: string;
  available_views?: string[];
  cards: LinguistInboxCard[];
  staged_stats?: Record<string, unknown> | null;
  staged_receipt?: Record<string, unknown> | null;
  funnel_baseline?: Record<string, unknown> | null;
  schema_summary?: RuntimeOntologySchemaSummary | null;
  config?: OntologyConfig;
}

export type LinguistCardAction = 'endorse' | 'discuss' | 'dismiss';

export interface OntologyActionReceipt {
  ok: boolean;
  card: LinguistInboxCard;
  ontology_semver: string;
  steward_mode: StewardMode;
  promotion_lock: PromotionLock4Tuple | null;
  message: string;
}

export interface OntologyDiscoverResult {
  ok: boolean;
  cards: LinguistInboxCard[];
  added: number;
  dataset_id?: string | null;
  message: string;
}

export interface OntologyReprojectResult {
  ok: boolean;
  ontology_view: string;
  scorecards: ScorecardsDoc;
  message: string;
}

export type GuardRuleKind = 'preserve' | 'ground_from_tool' | 'redact' | 'policy_checks';
export type GuardRuleSource = 'auto_suggested' | 'natural_language_pt_br' | 'manual' | 'csv_batch';
export type GuardRuleStatus = 'active' | 'proposed' | 'dismissed';
export type GuardRoleScope = 'any' | 'assistant_only' | 'user_only';

export interface GuardRule {
  id: string;
  kind: GuardRuleKind;
  source: GuardRuleSource;
  role_scope?: GuardRoleScope;
  readonly?: boolean;
  term: string;
  term_or_description: string;
  human_label: string;
  description: string;
  status: GuardRuleStatus;
  since?: string | null;
  title: string;
  target_field?: string | null;
  tool_source?: string | null;
  active: boolean;
  created_at: string;
  updated_at: string;
}

export interface GuardRulesPageResult {
  ok: boolean;
  rules: GuardRule[];
  total: number;
  filtered_total: number;
  page: number;
  page_size: number;
  total_pages: number;
  counts_by_kind: Record<GuardRuleKind, number>;
  counts_by_scope: Record<GuardRoleScope, number>;
  agent_display_name: string | null;
  schema_version: string | null;
}

export interface GuardRuleParseResult {
  ok: boolean;
  saved: boolean;
  rule: GuardRule;
  message: string;
}

export interface GuardRuleImportResult {
  ok: boolean;
  added: number;
  rules: GuardRule[];
  message: string;
}

export class OntologyApiError extends Error {
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'OntologyApiError';
    this.status = status;
  }
}

const ONTOLOGY_BASE = '/_alex/connect/ontology';

async function requestJson<T>(method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown): Promise<T> {
  const res = await fetch(`${ONTOLOGY_BASE}${path}`, {
    method,
    cache: 'no-store',
    credentials: 'same-origin',
    headers: body === undefined ? undefined : { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (!res.ok) {
    const errMsg =
      data && typeof data.error === 'string'
        ? data.error
        : data && typeof data.message === 'string'
          ? data.message
          : `Falha ao falar com o Guardião (${res.status}).`;
    throw new OntologyApiError(errMsg, res.status);
  }
  return data as T;
}

export const fetchOntologyState = (): Promise<OntologyState> => requestJson<OntologyState>('GET', '/state');

export const updateOntologyConfig = (
  config: OntologyConfig,
): Promise<{ ok: boolean; config: OntologyConfig; message: string }> =>
  requestJson('POST', '/config', config);

export const fetchOntologyInbox = (): Promise<{ ok: boolean; cards: LinguistInboxCard[] }> =>
  requestJson('GET', '/inbox');

export const submitOntologyCardAction = (
  cardId: string,
  action: LinguistCardAction,
  note?: string,
): Promise<OntologyActionReceipt> =>
  requestJson('POST', `/inbox/${encodeURIComponent(cardId)}/action`, note !== undefined ? { action, note } : { action });

export const triggerOntologyDiscover = (opts?: {
  dataset_id?: string;
  file_path?: string;
}): Promise<OntologyDiscoverResult> => requestJson('POST', '/discover', opts ?? {});

export const reprojectOntologyScorecards = (ontologyView: string): Promise<OntologyReprojectResult> =>
  requestJson('POST', '/reproject', { ontology_view: ontologyView });

export const fetchGuardRules = (params?: {
  kind?: GuardRuleKind | 'all';
  role_scope?: GuardRoleScope | 'all';
  q?: string;
  page?: number;
  limit?: number;
}): Promise<GuardRulesPageResult> => {
  const sp = new URLSearchParams();
  if (params?.kind && params.kind !== 'all') sp.set('kind', params.kind);
  if (params?.role_scope && params.role_scope !== 'all') sp.set('role_scope', params.role_scope);
  if (params?.q && params.q.trim()) sp.set('q', params.q.trim());
  if (params?.page && params.page > 0) sp.set('page', String(params.page));
  if (params?.limit && params.limit > 0) sp.set('limit', String(params.limit));
  const qs = sp.toString();
  return requestJson<GuardRulesPageResult>('GET', qs ? `/guard-rules?${qs}` : '/guard-rules');
};

export const createGuardRule = (input: {
  kind: GuardRuleKind;
  source?: GuardRuleSource;
  role_scope?: GuardRoleScope;
  title: string;
  description: string;
  term?: string;
  human_label?: string;
  status?: GuardRuleStatus;
  target_field?: string | null;
  tool_source?: string | null;
  active?: boolean;
}): Promise<{ ok: boolean; rule: GuardRule; rules: GuardRule[]; message: string }> =>
  requestJson('POST', '/guard-rules', input);

export const updateGuardRuleStatus = (
  id: string,
  status: GuardRuleStatus,
): Promise<{ ok: boolean; rule: GuardRule; rules: GuardRule[]; message: string }> =>
  requestJson('POST', `/guard-rules/${encodeURIComponent(id)}/status`, { status });

export const parseGuardRulePrompt = (
  prompt: string,
  opts?: { save?: boolean },
): Promise<GuardRuleParseResult> =>
  requestJson('POST', '/guard-rules/parse', { prompt, save: opts?.save ?? true });

export const importGuardRulesBatch = (
  text: string,
  defaultKind?: GuardRuleKind,
): Promise<GuardRuleImportResult> =>
  requestJson('POST', '/guard-rules/import', defaultKind ? { text, default_kind: defaultKind } : { text });

export const deleteGuardRule = (
  id: string,
): Promise<{ ok: boolean; rules: GuardRule[]; message: string }> =>
  requestJson('DELETE', `/guard-rules/${encodeURIComponent(id)}`);

/* ============================================================================
 * Guardião v2 — Clean-Slate Table, Chat & Proposal Application API
 * ============================================================================ */

export const fetchGuardTable = (params?: {
  action?: string;
  status?: string;
  q?: string;
  limit?: number;
}): Promise<GuardTableResponse> => {
  const sp = new URLSearchParams();
  if (params?.action && params.action.trim()) sp.set('action', params.action.trim());
  if (params?.status && params.status.trim()) sp.set('status', params.status.trim());
  if (params?.q && params.q.trim()) sp.set('q', params.q.trim());
  if (params?.limit && params.limit > 0) sp.set('limit', String(params.limit));
  const qs = sp.toString();
  return requestJson<GuardTableResponse>('GET', qs ? `/guard-table?${qs}` : '/guard-table');
};

export async function sendGuardChat(
  payload: GuardChatRequest,
): Promise<{ status: number; data: GuardChatResponse & { error?: string } }> {
  const res = await fetch(`${ONTOLOGY_BASE}/guard-chat`, {
    method: 'POST',
    cache: 'no-store',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const parsed = (await res.json().catch(() => null)) as (GuardChatResponse & { error?: string }) | null;
  if (parsed && typeof parsed === 'object') {
    return {
      status: res.status,
      data: {
        ok: typeof parsed.ok === 'boolean' ? parsed.ok : res.ok,
        reply:
          typeof parsed.reply === 'string' && parsed.reply.trim()
            ? parsed.reply
            : typeof parsed.error === 'string' && parsed.error.trim()
              ? parsed.error
              : `Erro ao falar com o Guardião (${res.status}).`,
        proposal: parsed.proposal,
        test_result: parsed.test_result,
        filter: parsed.filter,
        error: parsed.error,
      },
    };
  }
  return {
    status: res.status,
    data: {
      ok: false,
      reply: `Não foi possível processar a mensagem (${res.status}).`,
      error: `HTTP ${res.status}`,
    },
  };
}

export async function applyGuardProposal(payload: {
  proposal_id: string;
  proposal_sha256: string;
}): Promise<{ status: number; data: GuardApplyResponse }> {
  const res = await fetch(`${ONTOLOGY_BASE}/guard-proposals/apply`, {
    method: 'POST',
    cache: 'no-store',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const parsed = (await res.json().catch(() => null)) as GuardApplyResponse | null;
  if (parsed && typeof parsed === 'object') {
    return {
      status: res.status,
      data: {
        ok: typeof parsed.ok === 'boolean' ? parsed.ok : res.ok,
        applied: typeof parsed.applied === 'boolean' ? parsed.applied : false,
        stale: parsed.stale,
        error: parsed.error,
        row: parsed.row,
        rows: parsed.rows,
        revision_sha256: parsed.revision_sha256,
      },
    };
  }
  return {
    status: res.status,
    data: {
      ok: false,
      applied: false,
      error: `Não foi possível aplicar a proposta (${res.status}).`,
    },
  };
}
