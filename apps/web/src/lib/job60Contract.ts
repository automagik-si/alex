/**
 * Frozen Job 60 + 60B Clean-Slate Contracts & Pure Validators/Projectors.
 *
 * Customer-neutral schemas shared across server APIs and UI components:
 * 1. `ontology.graph/v1` — Vertical Gravity Galton Board static graph + pure `graphAt(run, graph, t)`.
 * 2. `TurnTrace` + `alex.label/v1` — X-Ray Provenance Envelope & Post-RLHF Blind Calibration.
 * 3. `boletim.metrics/v1` — Metrics 3.0 Business Scorecard with strict 4-population isolation.
 * 4. Guardião v2 — 4-column table + chat-driven proposal/test contracts with `proposal_sha256` lock.
 */

export type Iso = string;
export type Sha256 = string;
export type Ms = number;

export interface NamedLabel {
  id: string;
  label: string;
}

/* ============================================================================
 * 1. `ontology.graph/v1` — Galton Board Static Graph & Pure Frame Projector
 * ============================================================================ */

export type Attribution =
  | 'agent_gap'
  | 'by_design'
  | 'safety'
  | 'customer'
  | 'infra'
  | 'other';

export interface ForkReason {
  id: string;
  label: string;
  attribution: Attribution;
}

export type ForkKind = 'finish' | 'skip' | 'back' | 'exit';

export interface GraphNode {
  id: string;
  label: string;
  boundary_before?: NamedLabel;
  subgraph_id?: string;
}

export interface GraphFork {
  id: string;
  kind: ForkKind;
  label: string;
  /** Node IDs, `'*'` (every peg — exit only), or `['@entry']` (before first peg). */
  from: string[] | '*';
  to: { node: string } | { bin: string };
  /** Required when `kind === 'exit'`; must match an entry in `OntologyGraph.lanes`. */
  lane?: string;
  reasons?: ForkReason[];
}

export type BinKind = 'won' | 'gap' | 'handoff' | 'closed' | 'open' | 'excluded';

export interface GraphBinValueSpec {
  metric_id: string;
  label: string;
  unit: 'money' | 'count' | 'seconds';
  currency?: string;
}

export interface GraphBin {
  id: string;
  label: string;
  kind: BinKind;
  better: 'more' | 'less' | 'neutral';
  value?: GraphBinValueSpec;
}

export interface OntologyGraph {
  schema: 'ontology.graph/v1';
  specialist_id: string;
  ontology_semver: string;
  graph_id: string;
  parent?: { graph_id: string; node_id: string };
  nodes: GraphNode[];
  lanes: NamedLabel[];
  forks: GraphFork[];
  bins: GraphBin[];
  /** Optional server-provided prior-version fill percentage per bin id (comparable runs only). */
  prev_bins?: Record<string, { version: string; pct: number }>;
  /** Minimum sample threshold for showing `%` and spreads (default 30). */
  small_sample_min?: number;
}

export type TurnPos = { node: string; sub?: string } | { bin: string };

/* ============================================================================
 * 2. X-Ray Provenance Envelope (`TurnTrace`) & Post-RLHF Blind Calibration
 * ============================================================================ */

export type GuardEngineAction = 'allow' | 'mask' | 'rewrite' | 'block' | 'escalate';

export interface TurnTraceGuard {
  action: GuardEngineAction;
  engine: NamedLabel;
  rule?: NamedLabel;
  ms?: number;
  /** Rewrite/mask only; MUST arrive already masked by DataGuard. */
  before_text?: string;
}

export interface TurnTraceRouter {
  path: NamedLabel[];
  reason?: NamedLabel;
  ms?: number;
}

export interface TurnTraceModelTier {
  tier: 'fast' | 'specialist' | 'escalation';
  model?: string;
  tokens_in?: number;
  tokens_out?: number;
  cost?: { amount_micros: number; currency: 'USD' | 'BRL' };
}

export interface TurnTraceDelegation {
  from: NamedLabel;
  to: NamedLabel;
  kind: 'agent' | 'human';
  reason?: ForkReason;
}

export interface TurnTraceTool {
  id: string;
  label: string;
  ok: boolean;
  ms?: number;
  detail_ref?: string;
}

export interface TurnTrace {
  guard?: TurnTraceGuard;
  router?: TurnTraceRouter;
  model_tier?: TurnTraceModelTier;
  delegation?: TurnTraceDelegation;
  tools?: TurnTraceTool[];
}

export interface BenchSuiteSummary {
  suite_id: string;
  label: string;
  epoch: number;
  sha256: Sha256;
  approved: boolean;
}

export interface BenchSuitesDoc {
  schema: 'simworld.ui/v1';
  agent: string;
  suites: BenchSuiteSummary[];
}

export interface FailureModesDoc {
  schema: 'simworld.ui/v1';
  modes: NamedLabel[];
}

export type CalibrationTarget = 'calibration' | 'ontology' | 'rlvr' | 'bench' | 'guardiao';

export interface LabelRequest {
  item_id?: string;
  run_id: string | null;
  episode_id: string;
  turn_index: number | null;
  vote: 'up' | 'down';
  tag_id: string | null;
  promote_to_bench?: boolean;
  ms_to_vote?: number;
  context_sha256: Sha256;
}

export interface CalibrationRecord extends LabelRequest {
  schema: 'alex.label/v1';
  label_id: string;
  created_at: Iso;
  reviewer: string;
  source: 'sim' | 'prod';
  blind: boolean;
  agent_version: string;
  ontology_semver: string;
  split?: 'train' | 'dev';
  targets: CalibrationTarget[];
}

export interface BlindReviewConversation {
  item_id: string;
  episode_id: string;
  context_sha256: Sha256;
  turns: Array<{
    turn_index: number;
    speaker: 'persona' | 'agent';
    text: string;
    offset_s?: number;
  }>;
  existing_label?: CalibrationRecord | null;
}

/* ============================================================================
 * 3. `boletim.metrics/v1` — Metrics 3.0 Business Scorecard (4 Populations)
 * ============================================================================ */

export type PopulationKind =
  | 'arrival_cohort'
  | 'anchor_cohort'
  | 'period_events'
  | 'reversal_window';

export interface Population {
  id: string;
  kind: PopulationKind;
  label: string;
  window: { from: Iso; to: Iso };
  maturation_days: number | null;
  matured: boolean;
  n: number;
}

export type BoletimMetricUnit =
  | 'count'
  | 'pct'
  | 'money'
  | 'money_per_month'
  | 'seconds'
  | 'one_in_n';

export interface BoletimMetricValue {
  id: string;
  label: string;
  population_id: string;
  unit: BoletimMetricUnit;
  value: number | null;
  missing_reason?: string;
  n: number;
  better: 'more' | 'less' | 'neutral';
  band?: { p10: number; p50: number; p90: number; days: number };
  source: 'event' | 'classifier';
  calibration?: { precision: number; recall: number; n_blind: number; at: Iso };
}

export interface DropAction {
  from: string;
  to: string;
  from_label?: string;
  to_label?: string;
  lost: number;
  population_id: string;
}

export interface FunnelRow {
  node: string;
  label?: string;
  population_id: string;
  n: number;
  skipped_in: number;
  losses?: Array<{ reason: ForkReason; n: number }>;
}

export interface FunnelBlock {
  rows: FunnelRow[];
}

export interface EndingSlice {
  id: string;
  label: string;
  n: number;
  better: 'more' | 'less' | 'neutral';
  excluded_from_conversion: boolean;
  reasons?: Array<{ reason: ForkReason; n: number }>;
  origins?: Array<{ origin: NamedLabel; n: number }>;
}

export interface EndingsBlock {
  population_id: string;
  slices: EndingSlice[];
}

export interface RoleSplitRow {
  role: NamedLabel;
  token_share: number;
  cost?: { amount_micros: number; currency: string };
  latency_ms: { avg: number; p90: number };
}

export interface RoleSplitBlock {
  population_id: string;
  rows: RoleSplitRow[];
}

export interface ReviewBlock {
  pending: number;
  items: Array<{ item_id: string }>;
  satisfaction_metric_id?: string;
}

export interface BoletimDoc {
  schema: 'boletim.metrics/v1';
  specialist_id: string;
  specialist_label?: string;
  ontology_semver: string;
  generated_at: Iso;
  week_label?: string;
  available_weeks?: Array<{ id: string; label: string }>;
  config: {
    small_sample_min: number;
    endings_slices: number;
    currency: string;
    band_min_days: number;
    calibration_min_precision: number;
    tz: string;
  };
  populations: Population[];
  hero: string[];
  weekly_actions: DropAction[];
  funnel: FunnelBlock | null;
  endings: EndingsBlock | null;
  roles: RoleSplitBlock | null;
  review: ReviewBlock | null;
  metrics: Record<string, BoletimMetricValue>;
}

/* ============================================================================
 * 4. Guardião v2 — 4-Column Table & Chat-Driven Proposal Contracts
 * ============================================================================ */

export type GuardActionLabel =
  | 'Manter'
  | 'Bloquear'
  | 'Avisar'
  | 'Ocultar'
  | 'Chamar humano';

export type GuardStatusLabel =
  | 'Ativa'
  | 'Em teste'
  | 'Proposta'
  | 'Desligada'
  | 'Fixa';

export interface GuardTableRow {
  id: string;
  name: string;
  rule: string;
  action: GuardActionLabel;
  status: GuardStatusLabel;
  kind: 'preserve' | 'ground_from_tool' | 'redact' | 'policy_checks';
  wanted_mode: 'allow' | 'flag' | 'alarm' | 'mask' | 'block' | 'escalate';
  effective_mode: 'allow' | 'flag' | 'alarm' | 'mask' | 'block' | 'escalate';
  role_scope: 'any' | 'assistant_only' | 'user_only';
  readonly: boolean;
  term: string;
  revision_sha256: Sha256;
  proposal_id?: string;
}

export type GuardProposalKind = 'create' | 'update' | 'disable' | 'batch';

export interface GuardProposal {
  proposal_id: string;
  proposal_sha256: Sha256;
  kind: GuardProposalKind;
  target_rule_id?: string;
  name: string;
  rule: string;
  previous_rule?: string;
  action: GuardActionLabel;
  rule_kind: 'preserve' | 'ground_from_tool' | 'redact' | 'policy_checks';
  wanted_mode: 'allow' | 'flag' | 'alarm' | 'mask' | 'block' | 'escalate';
  role_scope: 'any' | 'assistant_only' | 'user_only';
  term: string;
  /** Only populated when actually computed by server over dev set; never invented. */
  impact_text?: string;
  /** Populated for `batch` proposals. */
  batch?: {
    new_count: number;
    existing_count: number;
    rows: Array<{
      name: string;
      rule: string;
      action: GuardActionLabel;
      status: GuardStatusLabel;
      term: string;
      rule_kind: 'preserve' | 'ground_from_tool' | 'redact' | 'policy_checks';
      role_scope: 'any' | 'assistant_only' | 'user_only';
    }>;
  };
}

export interface GuardTestVerdict {
  /** Always masked before returning or persisting in thread. */
  masked_phrase: string;
  verdict: 'pass' | 'mask' | 'block' | 'escalate';
  summary_text: string;
  matched_rule_name?: string;
}

export interface GuardChatResponse {
  ok: boolean;
  reply: string;
  proposal?: GuardProposal;
  test_result?: GuardTestVerdict;
  filter?: {
    label: string;
    action?: GuardActionLabel;
    status?: GuardStatusLabel;
    query?: string;
  } | null;
}

/* ============================================================================
 * 5. Pure Validators & `graphAt(run, graph, t)` Frame Projector
 * ============================================================================ */

export interface GaltonTurnLike {
  i: number;
  speaker: 'persona' | 'agent';
  text: string;
  start_ms: number;
  end_ms: number;
  stage_id: string;
  pos?: TurnPos;
  via_fork?: string;
  via_reason?: string;
  paused?: boolean;
  fail?: boolean;
  trace?: TurnTrace;
  offset_s?: number;
}

export interface GaltonEpisodeLike {
  ep_id: string;
  persona_id: string;
  outcome_id: string;
  flag: string | null;
  start_ms: number;
  end_ms: number;
  turns: GaltonTurnLike[];
  /** Optional simulated value (e.g. quoted minor units) for `GraphBin.value`. */
  value_minor?: number;
}

export interface GaltonRunLike {
  run_id: string;
  episodes: GaltonEpisodeLike[];
  personas: Array<{ persona_id: string; display_name: string }>;
}

export interface GraphFramePeg {
  node: string;
  active: string[];
  paused: number;
  returned: number;
}

export interface GraphFrameLane {
  lane: string;
  by_node: Record<string, { n: number; agent_gap: number; episode_ids: string[] }>;
}

export interface GraphFrameBin {
  bin: string;
  n: number;
  agent_gap: number;
  episode_ids: string[];
  values?: number[];
}

export interface GraphFrameCard {
  state: 'running' | 'passed' | 'failed' | 'unscored';
  line: string;
}

export interface GraphFrame {
  pegs: GraphFramePeg[];
  lanes: GraphFrameLane[];
  bins: GraphFrameBin[];
  cards: Record<string, GraphFrameCard>;
}

const RE_RAW_ID_OR_BRACES = /^[a-z0-9_]+$|[{}\[\]()]/;

/** Rejects raw snake_case identifiers or brace artifacts in user-facing labels (incl. tools). */
export function isBadUiLabel(label: string): boolean {
  const t = label.trim();
  if (!t) return true;
  if (RE_RAW_ID_OR_BRACES.test(t) && (t.includes('_') || /[{}\[\]()]/.test(t))) return true;
  return false;
}

/** Validates static `ontology.graph/v1` structural invariants (Job 60B §1.2). */
export function validateOntologyGraph(graph: OntologyGraph): string[] {
  const errs: string[] = [];
  if (graph.schema !== 'ontology.graph/v1') {
    errs.push(`schema inválido: esperado ontology.graph/v1`);
  }
  if (!Array.isArray(graph.nodes) || graph.nodes.length === 0) {
    errs.push('grafo precisa de ao menos 1 nó na espinha');
  }
  if (!Array.isArray(graph.lanes) || graph.lanes.length > 2) {
    errs.push(`máximo de 2 lanes de saída permitido (recebido ${graph.lanes?.length ?? 0})`);
  }
  if (!Array.isArray(graph.bins) || graph.bins.length < 3 || graph.bins.length > 5) {
    errs.push(`bins devem ter entre 3 e 5 entradas (recebido ${graph.bins?.length ?? 0})`);
  }

  const nodeIds = new Set<string>();
  for (const n of graph.nodes ?? []) {
    if (!n.id || nodeIds.has(n.id)) errs.push(`node id duplicado ou vazio: "${n.id}"`);
    nodeIds.add(n.id);
    if (isBadUiLabel(n.label)) errs.push(`node label inválido: "${n.label}"`);
  }

  const laneIds = new Set<string>();
  for (const l of graph.lanes ?? []) {
    if (!l.id || laneIds.has(l.id)) errs.push(`lane id duplicado ou vazio: "${l.id}"`);
    laneIds.add(l.id);
  }

  const binIds = new Set<string>();
  let hasWonBin = false;
  for (const b of graph.bins ?? []) {
    if (!b.id || binIds.has(b.id)) errs.push(`bin id duplicado ou vazio: "${b.id}"`);
    binIds.add(b.id);
    if (b.kind === 'won') hasWonBin = true;
    if (b.value && /receita/i.test(b.value.label)) {
      errs.push(`bin "${b.id}" não pode usar "receita" em value.label`);
    }
  }
  if (!hasWonBin) errs.push('grafo precisa de ao menos 1 bin com kind="won"');

  const lastNodeId = graph.nodes?.[graph.nodes.length - 1]?.id;
  let hasLastFinish = false;
  const forkIds = new Set<string>();

  for (const f of graph.forks ?? []) {
    if (!f.id || forkIds.has(f.id)) errs.push(`fork id duplicado ou vazio: "${f.id}"`);
    forkIds.add(f.id);

    if (f.from === '*') {
      if (f.kind !== 'exit') errs.push(`fork "${f.id}": from="*" permitido apenas para kind="exit"`);
    } else if (Array.isArray(f.from)) {
      for (const src of f.from) {
        if (src !== '@entry' && !nodeIds.has(src)) {
          errs.push(`fork "${f.id}": origem desconhecida "${src}"`);
        }
      }
    } else {
      errs.push(`fork "${f.id}": campo from inválido`);
    }

    if ('node' in f.to) {
      if (!nodeIds.has(f.to.node)) errs.push(`fork "${f.id}": destino node desconhecido "${f.to.node}"`);
      if (f.kind === 'finish' || f.kind === 'exit') {
        errs.push(`fork "${f.id}": ${f.kind} deve apontar para bin, não node`);
      }
    } else if ('bin' in f.to) {
      if (!binIds.has(f.to.bin)) errs.push(`fork "${f.id}": destino bin desconhecido "${f.to.bin}"`);
      if (f.kind === 'skip' || f.kind === 'back') {
        errs.push(`fork "${f.id}": ${f.kind} deve apontar para node, não bin`);
      }
    }

    if (f.kind === 'exit') {
      if (!f.lane || !laneIds.has(f.lane)) {
        errs.push(`fork "${f.id}": kind="exit" exige lane válida`);
      }
    }

    if (f.kind === 'finish' && lastNodeId && Array.isArray(f.from) && f.from.includes(lastNodeId)) {
      hasLastFinish = true;
    }
  }

  if (lastNodeId && !hasLastFinish) {
    errs.push(`grafo exige um fork kind="finish" partindo do último nó "${lastNodeId}"`);
  }

  return errs;
}

/** Validates recorded run transitions against declared `ontology.graph/v1` edges (Job 60B §1.2). */
export function validateRunTransitions(run: GaltonRunLike, graph: OntologyGraph): string[] {
  const errs: string[] = [];
  const nodeIndex = new Map<string, number>();
  graph.nodes.forEach((n, idx) => nodeIndex.set(n.id, idx));
  const forkById = new Map<string, GraphFork>();
  graph.forks.forEach((f) => forkById.set(f.id, f));
  const binIds = new Set(graph.bins.map((b) => b.id));

  for (const ep of run.episodes) {
    let prevNode: string | null = null;
    for (const tr of ep.turns) {
      const pos: TurnPos | null = tr.pos ?? (nodeIndex.has(tr.stage_id) ? { node: tr.stage_id } : null);
      if (!pos) continue;

      if ('node' in pos) {
        if (!nodeIndex.has(pos.node)) {
          errs.push(`ep "${ep.ep_id}" turno ${tr.i}: nó desconhecido "${pos.node}"`);
          continue;
        }
        if (prevNode === null || prevNode === pos.node) {
          prevNode = pos.node;
          continue;
        }
        const prevIdx = nodeIndex.get(prevNode)!;
        const curIdx = nodeIndex.get(pos.node)!;
        if (curIdx === prevIdx + 1) {
          prevNode = pos.node;
          continue;
        }
        // Must match a declared skip/back fork
        const declared = tr.via_fork
          ? forkById.get(tr.via_fork)
          : graph.forks.find(
              (f) =>
                (f.kind === 'skip' || f.kind === 'back') &&
                'node' in f.to &&
                f.to.node === pos.node &&
                Array.isArray(f.from) &&
                f.from.includes(prevNode!),
            );
        if (
          !declared ||
          !('node' in declared.to) ||
          declared.to.node !== pos.node ||
          (declared.from !== '*' && !declared.from.includes(prevNode))
        ) {
          errs.push(
            `ep "${ep.ep_id}" turno ${tr.i}: transição não declarada "${prevNode}" → "${pos.node}"`,
          );
        }
        prevNode = pos.node;
      } else if ('bin' in pos) {
        if (!binIds.has(pos.bin)) {
          errs.push(`ep "${ep.ep_id}" turno ${tr.i}: bin desconhecido "${pos.bin}"`);
          continue;
        }
        const origin = prevNode ?? '@entry';
        const declared = tr.via_fork
          ? forkById.get(tr.via_fork)
          : graph.forks.find(
              (f) =>
                (f.kind === 'finish' || f.kind === 'exit') &&
                'bin' in f.to &&
                f.to.bin === pos.bin &&
                (f.from === '*' || f.from.includes(origin)),
            );
        if (
          !declared ||
          !('bin' in declared.to) ||
          declared.to.bin !== pos.bin ||
          (declared.from !== '*' && !declared.from.includes(origin))
        ) {
          errs.push(
            `ep "${ep.ep_id}" turno ${tr.i}: saída não declarada "${origin}" → bin "${pos.bin}"`,
          );
        }
      }
    }
  }

  return errs;
}

/**
 * Pure frame projector `graphAt(run, graph, t)` (Job 60B §1.3).
 * Never assigns stages by turn position; ignores undeclared transitions gracefully on live runs.
 */
export function graphAt(run: GaltonRunLike, graph: OntologyGraph, t: Ms): GraphFrame {
  const nodeIds = new Set(graph.nodes.map((n) => n.id));
  const nodeIndex = new Map<string, number>();
  graph.nodes.forEach((n, idx) => nodeIndex.set(n.id, idx));
  const forkById = new Map<string, GraphFork>();
  graph.forks.forEach((f) => forkById.set(f.id, f));
  const binById = new Map<string, GraphBin>();
  graph.bins.forEach((b) => binById.set(b.id, b));

  const pegMap = new Map<string, GraphFramePeg>();
  for (const n of graph.nodes) {
    pegMap.set(n.id, { node: n.id, active: [], paused: 0, returned: 0 });
  }

  const laneMap = new Map<string, GraphFrameLane>();
  for (const l of graph.lanes) {
    laneMap.set(l.id, { lane: l.id, by_node: {} });
  }

  const binMap = new Map<string, GraphFrameBin>();
  for (const b of graph.bins) {
    binMap.set(b.id, {
      bin: b.id,
      n: 0,
      agent_gap: 0,
      episode_ids: [],
      values: b.value ? [] : undefined,
    });
  }

  const cards: Record<string, GraphFrameCard> = {};
  const firstNodeId = graph.nodes[0]?.id ?? '';
  const openBin = graph.bins.find((b) => b.kind === 'open');
  const wonBin = graph.bins.find((b) => b.kind === 'won');
  const gapBin = graph.bins.find((b) => b.kind === 'gap');

  const reasonAttr = (fork: GraphFork | undefined, reasonId?: string): Attribution => {
    if (!fork || !reasonId || !fork.reasons) return 'other';
    return fork.reasons.find((r) => r.id === reasonId)?.attribution ?? 'other';
  };

  // Preserve stable episode order by start_ms so cards never jump while playing.
  const ordered = [...run.episodes].sort((a, b) => a.start_ms - b.start_ms);

  for (const ep of ordered) {
    let curNode: string = firstNodeId;
    let curBin: string | null = null;
    let exitNode: string | null = null;
    let exitLane: string | null = null;
    let exitIsAgentGap = false;
    let isPaused = false;
    let returnedToNode: string | null = null;
    let lastVisibleTurn: GaltonTurnLike | null = null;
    let sawFail = false;

    for (const tr of ep.turns) {
      if (tr.start_ms > t) break;
      lastVisibleTurn = tr;
      if (tr.fail) sawFail = true;
      isPaused = Boolean(tr.paused);

      const pos: TurnPos | null = tr.pos ?? (nodeIds.has(tr.stage_id) ? { node: tr.stage_id } : null);
      if (!pos) continue;

      if ('node' in pos) {
        if (!nodeIds.has(pos.node)) continue;
        if (pos.node === curNode) continue;
        const prevIdx = nodeIndex.get(curNode) ?? 0;
        const nextIdx = nodeIndex.get(pos.node) ?? 0;
        if (nextIdx === prevIdx + 1) {
          curNode = pos.node;
          curBin = null;
        } else {
          const fork = tr.via_fork
            ? forkById.get(tr.via_fork)
            : graph.forks.find(
                (f) =>
                  (f.kind === 'skip' || f.kind === 'back') &&
                  'node' in f.to &&
                  f.to.node === pos.node &&
                  Array.isArray(f.from) &&
                  f.from.includes(curNode),
              );
          if (fork && 'node' in fork.to && fork.to.node === pos.node) {
            if (fork.kind === 'back') returnedToNode = pos.node;
            curNode = pos.node;
            curBin = null;
          }
          // Undeclared transition: hold at last valid peg (Job 60B §1.2 live rule).
        }
      } else if ('bin' in pos && binById.has(pos.bin)) {
        const origin = lastVisibleTurn.i === 0 ? '@entry' : curNode;
        const fork = tr.via_fork
          ? forkById.get(tr.via_fork)
          : graph.forks.find(
              (f) =>
                (f.kind === 'finish' || f.kind === 'exit') &&
                'bin' in f.to &&
                f.to.bin === pos.bin &&
                (f.from === '*' || f.from.includes(origin) || f.from.includes(curNode)),
            );
        if (fork && 'bin' in fork.to && fork.to.bin === pos.bin) {
          curBin = pos.bin;
          exitNode = curNode;
          exitLane = fork.kind === 'exit' ? fork.lane ?? null : null;
          exitIsAgentGap = sawFail || reasonAttr(fork, tr.via_reason) === 'agent_gap';
        }
      }
    }

    // If episode has ended by `t` without an explicit terminal bin turn, place cleanly into a declared bin.
    const ended = t >= ep.end_ms;
    if (ended && !curBin) {
      if (isPaused && openBin) {
        curBin = openBin.id;
      } else if (sawFail && gapBin) {
        curBin = gapBin.id;
        exitIsAgentGap = true;
      } else if (wonBin && curNode === graph.nodes[graph.nodes.length - 1]?.id) {
        curBin = wonBin.id;
      } else if (openBin) {
        curBin = openBin.id;
      }
    }

    const state: GraphFrameCard['state'] = sawFail
      ? 'failed'
      : ended
        ? curBin && binById.get(curBin)?.kind === 'won'
          ? 'passed'
          : curBin && binById.get(curBin)?.kind === 'gap'
            ? 'failed'
            : 'unscored'
        : 'running';

    const line =
      sawFail && ep.flag
        ? ep.flag
        : lastVisibleTurn
          ? lastVisibleTurn.speaker === 'agent'
            ? `Alex: ${lastVisibleTurn.text}`
            : lastVisibleTurn.text
          : '';

    cards[ep.ep_id] = { state, line };

    if (returnedToNode) {
      const rPeg = pegMap.get(returnedToNode);
      if (rPeg) rPeg.returned += 1;
    }

    if (curBin) {
      const b = binMap.get(curBin);
      if (b) {
        b.n += 1;
        if (exitIsAgentGap || state === 'failed') b.agent_gap += 1;
        b.episode_ids.push(ep.ep_id);
        if (b.values && typeof ep.value_minor === 'number' && Number.isFinite(ep.value_minor)) {
          b.values.push(ep.value_minor);
        }
      }
      if (exitLane && exitNode) {
        const lane = laneMap.get(exitLane);
        if (lane) {
          const entry = lane.by_node[exitNode] ?? { n: 0, agent_gap: 0, episode_ids: [] };
          entry.n += 1;
          if (exitIsAgentGap) entry.agent_gap += 1;
          entry.episode_ids.push(ep.ep_id);
          lane.by_node[exitNode] = entry;
        }
      }
    } else if (curNode) {
      const peg = pegMap.get(curNode);
      if (peg) {
        if (isPaused) {
          peg.paused += 1;
        }
        peg.active.push(ep.ep_id);
      }
    }
  }

  return {
    pegs: graph.nodes.map((n) => pegMap.get(n.id)!),
    lanes: graph.lanes.map((l) => laneMap.get(l.id)!),
    bins: graph.bins.map((b) => binMap.get(b.id)!),
    cards,
  };
}

/** Validates `boletim.metrics/v1` structural & population invariants (Job 60B §4 Gate #8). */
export function validateBoletimDoc(doc: BoletimDoc): string[] {
  const errs: string[] = [];
  if (doc.schema !== 'boletim.metrics/v1') {
    errs.push('schema inválido: esperado boletim.metrics/v1');
  }
  const popById = new Map<string, Population>();
  const seenKinds = new Set<PopulationKind>();
  for (const p of doc.populations ?? []) {
    if (popById.has(p.id)) errs.push(`population_id duplicado: "${p.id}"`);
    popById.set(p.id, p);
    if (seenKinds.has(p.kind)) errs.push(`population kind repetido: "${p.kind}"`);
    seenKinds.add(p.kind);
  }

  if ((doc.hero?.length ?? 0) > 5) {
    errs.push(`hero excede o limite de 5 números (${doc.hero.length})`);
  }
  if ((doc.weekly_actions?.length ?? 0) > 3) {
    errs.push(`weekly_actions excede o limite de 3 linhas (${doc.weekly_actions.length})`);
  }

  for (const [id, m] of Object.entries(doc.metrics ?? {})) {
    if (!popById.has(m.population_id)) {
      errs.push(`métrica "${id}": population_id desconhecido "${m.population_id}"`);
    }
    if (m.source === 'classifier' && !m.calibration) {
      errs.push(`métrica de classificador "${id}" exige campo calibration`);
    }
    if (/receita contratada|% negativ|negativas/i.test(m.label)) {
      errs.push(`rótulo proibido na métrica "${id}": "${m.label}"`);
    }
  }

  for (const hId of doc.hero ?? []) {
    if (!doc.metrics[hId]) errs.push(`hero referencia métrica ausente: "${hId}"`);
  }

  for (const act of doc.weekly_actions ?? []) {
    if (!popById.has(act.population_id)) {
      errs.push(`weekly_action referencia population_id ausente: "${act.population_id}"`);
    }
  }

  if (doc.funnel) {
    for (const row of doc.funnel.rows) {
      if (!popById.has(row.population_id)) {
        errs.push(`funnel row "${row.node}" referencia population_id ausente "${row.population_id}"`);
      }
    }
  }

  if (doc.endings) {
    const pop = popById.get(doc.endings.population_id);
    if (!pop) {
      errs.push(`endings referencia population_id ausente "${doc.endings.population_id}"`);
    } else {
      if (doc.endings.slices.length !== doc.config.endings_slices) {
        errs.push(
          `endings precisa de exatamente ${doc.config.endings_slices} fatias (recebido ${doc.endings.slices.length})`,
        );
      }
      const sum = doc.endings.slices.reduce((acc, s) => acc + s.n, 0);
      if (sum !== pop.n) {
        errs.push(`soma das fatias de endings (${sum}) difere do total da população (${pop.n})`);
      }
    }
  }

  if (doc.roles && !popById.has(doc.roles.population_id)) {
    errs.push(`roles referencia population_id ausente "${doc.roles.population_id}"`);
  }

  return errs;
}

/** Format pt-BR decimal comma numbers cleanly (never raw dot decimals). */
export function fmtPtNumber(n: number, decimals = 1): string {
  return n.toLocaleString('pt-BR', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });
}

export function fmtPtMoneyMinor(minorUnits: number, currency = 'BRL'): string {
  const major = minorUnits / 100;
  return major.toLocaleString('pt-BR', {
    style: 'currency',
    currency,
    minimumFractionDigits: Math.abs(major - Math.round(major)) < 0.005 ? 0 : 2,
    maximumFractionDigits: Math.abs(major - Math.round(major)) < 0.005 ? 0 : 2,
  });
}

export function fmtMicrosCost(amountMicros: number, currency: string): string {
  const major = amountMicros / 1_000_000;
  const prefix = currency === 'BRL' ? 'R$' : 'US$';
  return `${prefix} ${major.toLocaleString('pt-BR', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;
}
