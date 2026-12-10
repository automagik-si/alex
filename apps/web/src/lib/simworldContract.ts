/**
 * Frozen UI Contract: simworld.ui/v1 (Lab Job 58B — Shaka + Edison 58A).
 * Additive optional fields only. Producers validate strictly; UI reads tolerantly.
 * Zero dev traces, zero raw tool JSON, zero holdout content ever enters this contract.
 */

import type {
  BenchSuitesDoc,
  BenchSuiteSummary,
  BlindReviewConversation,
  BoletimDoc,
  CalibrationRecord,
  FailureModesDoc,
  LabelRequest,
  NamedLabel,
  OntologyGraph,
  TurnPos,
  TurnTrace,
  TurnTraceTool,
} from './job60Contract.ts';

export type {
  BenchSuitesDoc,
  BenchSuiteSummary,
  BlindReviewConversation,
  BoletimDoc,
  CalibrationRecord,
  FailureModesDoc,
  LabelRequest,
  OntologyGraph,
  TurnPos,
  TurnTrace,
  TurnTraceTool,
};

/** Alias preserved for callers referring to `OntologyGraph` as `OntologyGraphDoc`. */
export type OntologyGraphDoc = OntologyGraph;
/** Alias preserved for callers referring to `CalibrationRecord` as `AlexLabelRecord`. */
export type AlexLabelRecord = CalibrationRecord;

export interface TurnToolDetailResponse {
  run_id: string;
  episode_id?: string;
  turn_index: number;
  tool_index: number;
  tool_label: string;
  args_masked: Record<string, unknown>;
  result_masked: Record<string, unknown>;
  latency_ms: number;
  status: 'ok' | 'error';
  masked_by: 'dataguard';
}

export interface BlindReviewTurn {
  turn_index: number;
  idx: number;
  speaker: 'persona' | 'agent';
  text: string;
  offset_s?: number;
  day_gap_label?: string;
}

export interface BlindReviewItem extends Omit<BlindReviewConversation, 'turns'> {
  turns: BlindReviewTurn[];
  failure_modes: NamedLabel[];
  blind: true;
}

export type Ms = number; // integer milliseconds
export type Iso = string; // ISO-8601 UTC
export type Sha256 = string; // lowercase 64-char hex
export type Version = string; // "MAJOR.MINOR.BUILD", /^\d+\.\d+\.\d+$/
export type Split = 'train' | 'dev' | 'holdout'; // holdout NEVER appears in any UI document

export interface Label {
  id: string;
  label: string;
}

export interface Doc {
  schema: 'simworld.ui/v1';
  generated_at: Iso;
}

// ── View 1: Lesson Books — GET /api/datasets ──────────────────────────
export interface DatasetsDoc extends Doc {
  datasets: DatasetSummary[];
}

export interface DatasetSummary {
  dataset_id: string;
  title: string;
  blurb: string;
  kind: 'scenarios' | 'coached';
  locale: string;
  modality: 'text' | 'voice';
  counts: {
    scenarios: number;
    personas: number;
    episodes: number;
    coached_ready: number;
  };
  splits: {
    train: number;
    dev: number;
    holdout: number; // counts only; holdout contents NEVER sent
  };
  pii: {
    status: 'synthetic' | 'scrubbed';
    scrubber: string;
  };
  sample_personas: PersonaCard[]; // <= 3
  latest_run_id: string | null;
  updated_at: Iso;
}

export interface PersonaCard {
  persona_id: string;
  persona_sha256: Sha256;
  display_name: string; // synthetic only, e.g. "Dona Marta, 62"
  summary: string;
}

// ── View 2: SimWorld — GET /api/runs/:run_id ──────────────────────────
export interface SimRun extends Doc {
  run_id: string;
  dataset_id: string;
  agent: {
    name: string;
    version: Version;
    build_sha: string;
  };
  split: 'train' | 'dev';
  locale: string;
  modality: 'text' | 'voice';
  stages: Label[];
  outcomes: (Label & { tone: 'good' | 'bad' | 'neutral' })[];
  habit_tags: Label[];
  personas: PersonaCard[];
  duration_ms: Ms;
  episodes: Episode[]; // 12..64
  suite_id?: string;
  ontology_version?: string;
  graph_id?: string;
  prev_bin_counts?: Record<string, { version: string; count: number; total: number }>;
}

export interface Episode {
  episode_id: string;
  pair_key: string; // `${scenario}|${persona_id}|${actor_model}|${seed}`
  scenario: Label;
  persona_id: string;
  actor_model: string;
  seed: number;
  start_ms: Ms;
  end_ms: Ms;
  status: 'passed' | 'failed' | 'not_scored';
  outcome_id: string;
  flag: string | null; // <= 4 plain words when failed
  first_fail_turn: number | null;
  audio: EpisodeAudio | null; // null = text dataset
  turns: Turn[];
  coached: boolean;
  debug_url?: string; // ?dev=1 only
  value_minor?: number;
  final_bin?: string;
}

export interface EpisodeAudio {
  status: 'ok' | 'missing';
  url: string | null;
  duration_ms: Ms;
  sha256: Sha256 | null;
  trainable: boolean; // false if TTS license bars training (Drama 3)
}

export interface TurnWord {
  from: number;
  to: number;
  start_ms: Ms;
  end_ms: Ms;
}

export interface TurnPeaks {
  hz: 50;
  b64: string;
}

export interface TurnTool {
  id?: string;
  label: string;
  ok: boolean;
  ms?: number;
  detail_ref?: string;
}

export interface Turn {
  i: number;
  speaker: 'agent' | 'persona';
  text: string;
  start_ms: Ms;
  end_ms: Ms;
  words?: TurnWord[];
  peaks?: TurnPeaks;
  tools?: TurnTool[];
  stage_id: string;
  trust: number | null; // 0..1 sim-internal trust
  fail: { reason: string } | null;
  context_sha256: Sha256;
  pos?: TurnPos;
  via_fork?: string;
  via_reason?: string;
  paused?: boolean;
  offset_s?: number;
  trace?: TurnTrace;
}

// ── View 3: Scorecard — GET /api/scorecards?agent=alex ────────────────
export type StewardMode = 'track' | 'propose' | 'auto';

export interface PromotionLock4Tuple {
  harness_gen: string;
  weights_semver: string;
  ontology_semver: string;
  ontology_backward_compat_base: string;
  holdout_sha256: string;
  steward_mode?: StewardMode;
  inner_ring_v0_pass?: boolean;
  shadow_extensions?: string[];
}

export interface ComparisonCoordinate {
  holdout_sha256: string;
  ontology_view: string;
}

export interface ScorecardsDoc extends Doc {
  agent: string;
  versions: ScorecardVersion[]; // oldest -> newest
  pinned_ontology_view?: string;
  comparison_coordinate?: ComparisonCoordinate;
}

export interface ScorecardVersion {
  version: Version;
  scorecard_sha256: Sha256;
  created_at: Iso;
  run_id: string;
  watch_set: {
    dataset_id: string;
    sha256: Sha256;
    pair_keys: string[];
  };
  baseline: Version | null;
  exam: {
    passed: boolean;
    n: number;
  } | null; // verdict only; no holdout episodes or transcripts
  overall: Metric;
  metrics: Metric[]; // primary ones first; UI shows <= 6
  promotion_lock?: PromotionLock4Tuple;
  pinned_ontology_view?: string;
}

export interface Metric {
  metric_id: string;
  label: string;
  kind: 'meter' | 'gate';
  unit: 'pct' | 'seconds' | 'count';
  value: number | null;
  target: number | null;
  better: 'higher' | 'lower';
  primary: boolean;
  n: number;
  n_paired: number;
  delta: number | null;
  ci95: [number, number] | null;
  dipped: boolean;
  culprit_episode_ids: string[];
  culprit_turn_index: Record<string, number>;
  ring?: 'inner' | 'outer';
  stale?: boolean;
  missing_reason?: string | null;
  cadence_seconds?: number | null;
  ontology_version?: string | null;
}

// ── Write: POST /api/coach-actions ────────────────────────────────────
export interface LinguistCoachAction {
  schema: 'simworld.ui/v1';
  action_id: string;
  created_at: Iso;
  coach: string; // pseudonymous handle only
  run_id: string;
  episode_id: string;
  turn_index: number;
  agent_version: Version;
  split: 'train' | 'dev';
  kind: 'rewrite' | 'restore_baseline' | 'not_an_issue';
  habit_tags: string[];
  context: { speaker: 'agent' | 'persona'; text: string }[];
  context_sha256: Sha256;
  rejected: string;
  chosen: string | null;
  chosen_from: { version: Version; episode_id: string } | null;
  note: string | null;
  has_tools_in_context: boolean;
}

export interface CoachReceipt {
  accepted: boolean;
  export: 'sft+dpo' | 'sft' | 'none';
  message: string;
}

// ── Pure Contract Helpers & Validators ────────────────────────────────

const RE_VERSION = /^(\d+)\.(\d+)\.(\d+)$/;
const RE_ONT_SEMVER = /^(?:ont-)?(\d+)\.(\d+)\.(\d+)$/i;
const RE_SHA256 = /^[a-f0-9]{64}$/;
const RE_HOLDOUT_SHA256 = /^(?:sha256:)?[a-f0-9]{64}$/;
const RE_BAD_LABEL = /^[a-z_]+$|[{}()]/;

export interface OntSemver {
  major: number;
  minor: number;
  patch: number;
}

/** Parse `"1.3.0"` or `"ont-1.3.0"` into `{ major, minor, patch }`, or `null` if invalid. */
export function parseOntSemver(raw: string | null | undefined): OntSemver | null {
  if (typeof raw !== 'string') return null;
  const m = RE_ONT_SEMVER.exec(raw.trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
  };
}

/** Numeric comparison between parsed ontology semvers. */
export function compareOntSemver(a: OntSemver, b: OntSemver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  return a.patch - b.patch;
}

function normalizeHoldoutSha256(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  return trimmed.startsWith('sha256:') ? trimmed.slice(7) : trimmed;
}

export interface StepLinePoint {
  version: Version;
  value: number | null;
  comparable: boolean;
  dipped?: boolean;
  holdoutSha256?: string | null;
  ontologySemver?: string | null;
  ontologyBackwardCompatBase?: string | null;
}

export interface ComputedStepPoint extends StepLinePoint {
  idx: number;
  unit: Metric['unit'];
  stale: boolean;
  missingReason: string | null;
}

export interface ComputedStepSegment {
  fromIdx: number;
  toIdx: number;
  fromVersion: Version;
  toVersion: Version;
  dipped: boolean;
}

/**
 * Continuity non-join invariant for MetricStepLine:
 * Refuses to join a segment if either endpoint is null/non-comparable,
 * if `holdout_sha256` changed between versions, or across an unbridged major ontology break.
 */
export function shouldJoinMetricSegment(prevPoint: StepLinePoint, curPoint: StepLinePoint): boolean {
  if (prevPoint.value === null || curPoint.value === null || !curPoint.comparable) {
    return false;
  }
  const prevHoldout = normalizeHoldoutSha256(prevPoint.holdoutSha256);
  const curHoldout = normalizeHoldoutSha256(curPoint.holdoutSha256);
  if (prevHoldout && curHoldout && prevHoldout !== curHoldout) {
    return false;
  }
  const prevVer = parseOntSemver(prevPoint.ontologySemver);
  const curVer = parseOntSemver(curPoint.ontologySemver);
  if (prevVer && curVer && curVer.major !== prevVer.major) {
    const compatBase = parseOntSemver(curPoint.ontologyBackwardCompatBase);
    if (!compatBase || compatBase.major > prevVer.major || compareOntSemver(compatBase, prevVer) > 0) {
      return false;
    }
  }
  return true;
}

/**
 * Extract step-line points and valid joined segments from ordered `ScorecardVersion[]`.
 */
export function computeStepLineSegments(
  versions: ScorecardVersion[],
  metricId: string,
): { points: ComputedStepPoint[]; segments: ComputedStepSegment[] } {
  const points: ComputedStepPoint[] = versions.map((v, idx) => {
    const m = v.metrics.find((x) => x.metric_id === metricId) ?? (v.overall.metric_id === metricId ? v.overall : undefined);
    const val = m ? m.value : null;
    return {
      idx,
      version: v.version,
      value: val,
      unit: m?.unit ?? 'pct',
      dipped: Boolean(m?.dipped),
      comparable: Boolean(m && val !== null && m.delta !== null),
      holdoutSha256: v.promotion_lock?.holdout_sha256 ?? null,
      ontologySemver: v.promotion_lock?.ontology_semver ?? m?.ontology_version ?? v.pinned_ontology_view ?? null,
      ontologyBackwardCompatBase: v.promotion_lock?.ontology_backward_compat_base ?? null,
      stale: Boolean(m?.stale),
      missingReason: m?.missing_reason ?? null,
    };
  });

  const segments: ComputedStepSegment[] = [];
  for (let i = 1; i < points.length; i += 1) {
    const prev = points[i - 1];
    const cur = points[i];
    if (shouldJoinMetricSegment(prev, cur)) {
      segments.push({
        fromIdx: i - 1,
        toIdx: i,
        fromVersion: prev.version,
        toVersion: cur.version,
        dipped: Boolean(cur.dipped),
      });
    }
  }
  return { points, segments };
}

/** Numeric semver triple compare (1.0.10 > 1.0.9). Never string sort versions. */
export function compareVersion(a: Version, b: Version): number {
  const ma = RE_VERSION.exec(a);
  const mb = RE_VERSION.exec(b);
  if (!ma || !mb) return a.localeCompare(b);
  for (let i = 1; i <= 3; i += 1) {
    const diff = Number(ma[i]) - Number(mb[i]);
    if (diff !== 0) return diff;
  }
  return 0;
}

/** Decode base64 uint8 peaks cleanly in browser or JS runtimes without Node globals. */
export function decodePeaksB64(b64: string): Uint8Array {
  const bin = globalThis.atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * UI & producer §2.1 invariants check on a loaded SimRun.
 * Returns an array of violation descriptions (empty = valid).
 */
export function validateSimRunInvariants(run: SimRun): string[] {
  const errors: string[] = [];
  if (!run || run.schema !== 'simworld.ui/v1') {
    errors.push('Unsupported schema version');
    return errors;
  }
  // Hard holdout barrier
  if ((run.split as string) === 'holdout' || (run.split !== 'train' && run.split !== 'dev')) {
    errors.push(`Forbidden split "${String(run.split)}" in UI document`);
  }
  if (!RE_VERSION.test(run.agent?.version ?? '')) {
    errors.push(`Invalid agent version "${run.agent?.version}"`);
  }
  if (!Number.isInteger(run.duration_ms) || run.duration_ms <= 0) {
    errors.push('duration_ms must be a positive integer');
  }

  const stageIds = new Set<string>();
  for (const st of run.stages ?? []) {
    stageIds.add(st.id);
    if (RE_BAD_LABEL.test(st.label)) {
      errors.push(`Stage label fails zero-jargon lint: "${st.label}"`);
    }
  }
  const outcomeIds = new Set<string>();
  for (const oc of run.outcomes ?? []) {
    outcomeIds.add(oc.id);
    if (RE_BAD_LABEL.test(oc.label)) {
      errors.push(`Outcome label fails zero-jargon lint: "${oc.label}"`);
    }
  }
  for (const tag of run.habit_tags ?? []) {
    if (RE_BAD_LABEL.test(tag.label)) {
      errors.push(`Habit tag label fails zero-jargon lint: "${tag.label}"`);
    }
  }
  const personaIds = new Set((run.personas ?? []).map((p) => p.persona_id));

  const epIds = new Set<string>();
  for (const ep of run.episodes ?? []) {
    if (epIds.has(ep.episode_id)) {
      errors.push(`Duplicate episode_id "${ep.episode_id}"`);
    }
    epIds.add(ep.episode_id);
    if (!personaIds.has(ep.persona_id)) {
      errors.push(`Episode "${ep.episode_id}" references missing persona "${ep.persona_id}"`);
    }
    if (!outcomeIds.has(ep.outcome_id)) {
      errors.push(`Episode "${ep.episode_id}" references missing outcome "${ep.outcome_id}"`);
    }
    if (RE_BAD_LABEL.test(ep.scenario.label)) {
      errors.push(`Scenario label fails zero-jargon lint: "${ep.scenario.label}"`);
    }
    if (!Number.isInteger(ep.start_ms) || !Number.isInteger(ep.end_ms) || ep.start_ms < 0 || ep.end_ms < ep.start_ms) {
      errors.push(`Episode "${ep.episode_id}" has non-monotonic run times`);
    }
    if (ep.end_ms > run.duration_ms) {
      errors.push(`Episode "${ep.episode_id}" exceeds run duration_ms`);
    }
    if (ep.first_fail_turn !== null && (ep.first_fail_turn < 0 || ep.first_fail_turn >= ep.turns.length)) {
      errors.push(`Episode "${ep.episode_id}" first_fail_turn out of range`);
    }

    let prevStart = -1;
    for (let idx = 0; idx < ep.turns.length; idx += 1) {
      const turn = ep.turns[idx];
      if (turn.i !== idx) {
        errors.push(`Episode "${ep.episode_id}" turn index mismatch: turn.i=${turn.i} vs ${idx}`);
      }
      if (!Number.isInteger(turn.start_ms) || !Number.isInteger(turn.end_ms) || turn.start_ms < 0 || turn.end_ms < turn.start_ms) {
        errors.push(`Episode "${ep.episode_id}" turn ${idx} has invalid timestamps`);
      }
      if (turn.start_ms < prevStart) {
        errors.push(`Episode "${ep.episode_id}" turn ${idx} start_ms is not monotonic`);
      }
      prevStart = turn.start_ms;
      if (!stageIds.has(turn.stage_id)) {
        errors.push(`Episode "${ep.episode_id}" turn ${idx} unknown stage_id "${turn.stage_id}"`);
      }
      if (!RE_SHA256.test(turn.context_sha256)) {
        errors.push(`Episode "${ep.episode_id}" turn ${idx} invalid context_sha256`);
      }
      if (turn.trust !== null && (turn.trust < 0 || turn.trust > 1)) {
        errors.push(`Episode "${ep.episode_id}" turn ${idx} trust out of [0, 1]`);
      }
      if (turn.tools) {
        for (const tl of turn.tools) {
          if (RE_BAD_LABEL.test(tl.label)) {
            errors.push(`Episode "${ep.episode_id}" turn ${idx} tool label fails lint: "${tl.label}"`);
          }
        }
      }
      if (turn.trace?.tools) {
        for (const tl of turn.trace.tools) {
          if (RE_BAD_LABEL.test(tl.label)) {
            errors.push(`Episode "${ep.episode_id}" turn ${idx} trace tool label fails lint: "${tl.label}"`);
          }
        }
      }
      if (turn.trace?.guard?.engine?.label && RE_BAD_LABEL.test(turn.trace.guard.engine.label)) {
        errors.push(`Episode "${ep.episode_id}" turn ${idx} trace guard label fails lint: "${turn.trace.guard.engine.label}"`);
      }
      if (turn.trace?.router?.path) {
        for (const node of turn.trace.router.path) {
          if (RE_BAD_LABEL.test(node.label)) {
            errors.push(`Episode "${ep.episode_id}" turn ${idx} trace router label fails lint: "${node.label}"`);
          }
        }
      }
      if (turn.peaks) {
        if (turn.peaks.hz !== 50) {
          errors.push(`Episode "${ep.episode_id}" turn ${idx} peaks hz must be 50`);
        }
        const raw = decodePeaksB64(turn.peaks.b64);
        const expected = Math.max(1, Math.round((turn.end_ms - turn.start_ms) / 20));
        if (Math.abs(raw.length - expected) > Math.max(2, Math.ceil(expected * 0.08))) {
          errors.push(
            `Episode "${ep.episode_id}" turn ${idx} peaks length ${raw.length} mismatches expected ~${expected}`,
          );
        }
      }
    }
  }

  return errors;
}

/** Validate ScorecardsDoc invariants (optionally cross-checking culprit IDs against loaded runs). */
export function validateScorecardsInvariants(
  doc: ScorecardsDoc,
  runsById?: Record<string, SimRun>,
): string[] {
  const errors: string[] = [];
  if (!doc || doc.schema !== 'simworld.ui/v1') {
    errors.push('Unsupported scorecard schema');
    return errors;
  }
  const seenVersions = new Set<string>();
  for (let i = 0; i < (doc.versions ?? []).length; i += 1) {
    const v = doc.versions[i];
    if (!RE_VERSION.test(v.version)) {
      errors.push(`Invalid scorecard version "${v.version}"`);
    }
    if (seenVersions.has(v.version)) {
      errors.push(`Duplicate scorecard version "${v.version}"`);
    }
    seenVersions.add(v.version);
    if (i > 0 && compareVersion(doc.versions[i - 1].version, v.version) >= 0) {
      errors.push(`Versions not ordered oldest -> newest around "${v.version}"`);
    }
    if (!RE_SHA256.test(v.scorecard_sha256)) {
      errors.push(`Version "${v.version}" invalid scorecard_sha256`);
    }
    if (v.promotion_lock && !RE_HOLDOUT_SHA256.test(v.promotion_lock.holdout_sha256)) {
      errors.push(`Version "${v.version}" invalid promotion_lock.holdout_sha256`);
    }
    const allMetrics = [v.overall, ...(v.metrics ?? [])];
    const run = runsById?.[v.run_id];
    const epMap = run ? new Map(run.episodes.map((e) => [e.episode_id, e])) : null;

    for (const m of allMetrics) {
      if (RE_BAD_LABEL.test(m.label)) {
        errors.push(`Metric "${m.metric_id}" label fails zero-jargon lint: "${m.label}"`);
      }
      if (m.value === null && (m.delta !== null || m.ci95 !== null || m.dipped)) {
        errors.push(`Version "${v.version}" metric "${m.metric_id}" null value must not report delta, ci95, or dipped`);
      }
      if (m.n_paired < 30 && (m.delta !== null || m.ci95 !== null || m.dipped)) {
        errors.push(`Version "${v.version}" metric "${m.metric_id}" violates n_paired < 30 comparability rule`);
      }
      for (const epId of m.culprit_episode_ids ?? []) {
        if (epMap) {
          const ep = epMap.get(epId);
          if (!ep) {
            errors.push(`Version "${v.version}" metric "${m.metric_id}" culprit "${epId}" missing in run "${v.run_id}"`);
          } else {
            const turnIdx = m.culprit_turn_index[epId];
            if (typeof turnIdx !== 'number' || turnIdx < 0 || turnIdx >= ep.turns.length) {
              errors.push(`Version "${v.version}" metric "${m.metric_id}" invalid culprit_turn_index for "${epId}"`);
            }
          }
        }
      }
    }
  }
  return errors;
}

// ── Single Pure Rendering Function: stageAt(run, t) ───────────────────

export type TrustBucket = 'high' | 'mid' | 'low';

export interface DyadSnapshot {
  episodeId: string;
  index: number;
  row: number;
  sub: number;
  stageId: string;
  stageIndex: number;
  waiting: boolean;
  completed: boolean;
  trust: number;
  trustBucket: TrustBucket;
  speaking: 'agent' | 'persona' | 'both' | null;
  activeTurnIndex: number;
  toolLabel: string | null;
  toolOk: boolean;
  failedNow: boolean;
  notScored: boolean;
  coached: boolean;
  flag: string | null;
  outcomeTone: 'good' | 'bad' | 'neutral';
  /** Compact comparison key so rAF only commits React state when something visible changes. */
  signature: string;
}

export interface StageFrame {
  t: Ms;
  dyads: DyadSnapshot[];
  stageCounts: number[];
  practicingCount: number;
  flowingCount: number;
  needsCoachingCount: number;
  resolvedCount: number;
  notScoredCount: number;
}

export function trustToBucket(trust: number | null): TrustBucket {
  const v = trust === null ? 0.72 : trust;
  if (v >= 0.66) return 'high';
  if (v >= 0.38) return 'mid';
  return 'low';
}

/**
 * Pure deterministic stage evaluator used for BOTH live playback (1x/4x/16x)
 * and timeline scrubbing / ?t=&freeze=1 deterministic captures.
 * Zero Date.now(), zero Math.random().
 */
export function stageAt(run: SimRun, rawT: Ms): StageFrame {
  const t = Math.max(0, Math.min(run.duration_ms, Math.round(rawT)));
  const stageIndexById = new Map<string, number>();
  run.stages.forEach((s, idx) => stageIndexById.set(s.id, idx));
  const outcomeToneById = new Map<string, 'good' | 'bad' | 'neutral'>();
  run.outcomes.forEach((o) => outcomeToneById.set(o.id, o.tone));

  const stageCounts = new Array<number>(run.stages.length).fill(0);
  const dyads: DyadSnapshot[] = new Array(run.episodes.length);

  let practicingCount = 0;
  let flowingCount = 0;
  let needsCoachingCount = 0;
  let resolvedCount = 0;
  let notScoredCount = 0;

  const useTwoSubs = run.episodes.length > 32;

  for (let idx = 0; idx < run.episodes.length; idx += 1) {
    const ep = run.episodes[idx];
    const row = useTwoSubs ? idx % 32 : idx;
    const sub = useTwoSubs ? Math.floor(idx / 32) : 0;
    const epT = t - ep.start_ms;
    const waiting = epT < 0;
    const completed = t >= ep.end_ms;
    const notScored = ep.status === 'not_scored';
    const outcomeTone = outcomeToneById.get(ep.outcome_id) ?? 'neutral';

    let stageId = run.stages[0]?.id ?? 'opening';
    let trust = 0.74;
    let activeTurnIndex = 0;
    let agentSpeaking = false;
    let personaSpeaking = false;
    let toolLabel: string | null = null;
    let toolOk = true;

    if (!waiting && ep.turns.length > 0) {
      // Binary search last turn whose start_ms <= epT
      let lo = 0;
      let hi = ep.turns.length - 1;
      let latest = 0;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (ep.turns[mid].start_ms <= epT) {
          latest = mid;
          lo = mid + 1;
        } else {
          hi = mid - 1;
        }
      }
      activeTurnIndex = latest;
      const latestTurn = ep.turns[latest];
      stageId = latestTurn.stage_id;
      if (latestTurn.trust !== null) {
        trust = latestTurn.trust;
      } else {
        // Carry back most recent non-null trust
        for (let k = latest - 1; k >= 0; k -= 1) {
          if (ep.turns[k].trust !== null) {
            trust = ep.turns[k].trust as number;
            break;
          }
        }
      }

      if (!completed) {
        // Check active speaking windows around latest (handles voice barge-in overlap)
        const scanStart = Math.max(0, latest - 2);
        const scanEnd = Math.min(ep.turns.length - 1, latest + 1);
        for (let k = scanStart; k <= scanEnd; k += 1) {
          const tr = ep.turns[k];
          if (epT >= tr.start_ms && epT <= tr.end_ms) {
            if (tr.speaker === 'agent') agentSpeaking = true;
            else personaSpeaking = true;
          }
          // 900ms plain-verb tool ripple on agent turns
          if (tr.tools && tr.tools.length > 0) {
            const elapsed = epT - tr.start_ms;
            if (elapsed >= 0 && elapsed <= 900) {
              const firstTool = tr.tools[0];
              toolLabel = firstTool.label;
              toolOk = firstTool.ok;
            }
          }
        }
      }
    }

    const stageIndex = stageIndexById.get(stageId) ?? 0;
    stageCounts[stageIndex] = (stageCounts[stageIndex] ?? 0) + 1;

    // Failure flips on at the failing turn's start_ms
    let failedNow = false;
    if (ep.status === 'failed') {
      if (ep.first_fail_turn !== null && ep.turns[ep.first_fail_turn]) {
        failedNow = !waiting && epT >= ep.turns[ep.first_fail_turn].start_ms;
      } else {
        failedNow = completed;
      }
    }

    const speaking: DyadSnapshot['speaking'] =
      agentSpeaking && personaSpeaking
        ? 'both'
        : agentSpeaking
          ? 'agent'
          : personaSpeaking
            ? 'persona'
            : null;

    const trustBucket = failedNow ? 'low' : trustToBucket(trust);

    if (notScored) {
      notScoredCount += 1;
    } else if (failedNow && !ep.coached) {
      needsCoachingCount += 1;
    } else if (completed && outcomeTone === 'good') {
      resolvedCount += 1;
      flowingCount += 1;
    } else {
      flowingCount += 1;
    }
    if (!waiting && !completed) {
      practicingCount += 1;
    }

    const signature = `${stageIndex}|${trustBucket}|${speaking ?? '-'}|${toolLabel ?? ''}|${failedNow ? 1 : 0}|${completed ? 1 : 0}|${ep.coached ? 1 : 0}`;

    dyads[idx] = {
      episodeId: ep.episode_id,
      index: idx,
      row,
      sub,
      stageId,
      stageIndex,
      waiting,
      completed,
      trust,
      trustBucket,
      speaking,
      activeTurnIndex,
      toolLabel,
      toolOk,
      failedNow,
      notScored,
      coached: ep.coached,
      flag: failedNow ? ep.flag : null,
      outcomeTone,
      signature,
    };
  }

  return {
    t,
    dyads,
    stageCounts,
    practicingCount,
    flowingCount,
    needsCoachingCount,
    resolvedCount,
    notScoredCount,
  };
}

// ── Deterministic Client-Side Word Diff for Split-Take Replay ─────────

export interface DiffSpan {
  text: string;
  kind: 'same' | 'added' | 'removed';
}

/**
 * Pure LCS word-level diff between Take A (baseline) and Take B (candidate).
 * Zero stats — purely highlights phrased changes in Split-Take Replay.
 */
export function diffWords(baselineText: string, candidateText: string): {
  takeA: DiffSpan[];
  takeB: DiffSpan[];
} {
  const a = baselineText.split(/(\s+)/).filter((s) => s.length > 0);
  const b = candidateText.split(/(\s+)/).filter((s) => s.length > 0);
  const m = a.length;
  const n = b.length;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i].toLowerCase() === b[j].toLowerCase()) {
        dp[i][j] = 1 + dp[i + 1][j + 1];
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const takeA: DiffSpan[] = [];
  const takeB: DiffSpan[] = [];
  const pushSpan = (list: DiffSpan[], text: string, kind: DiffSpan['kind']) => {
    const last = list[list.length - 1];
    if (last && last.kind === kind) {
      last.text += text;
    } else {
      list.push({ text, kind });
    }
  };

  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i].toLowerCase() === b[j].toLowerCase()) {
      pushSpan(takeA, a[i], 'same');
      pushSpan(takeB, b[j], 'same');
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      pushSpan(takeA, a[i], 'removed');
      i += 1;
    } else {
      pushSpan(takeB, b[j], 'added');
      j += 1;
    }
  }
  while (i < m) {
    pushSpan(takeA, a[i], 'removed');
    i += 1;
  }
  while (j < n) {
    pushSpan(takeB, b[j], 'added');
    j += 1;
  }

  return { takeA, takeB };
}

/**
 * Find how many leading turns share identical raw `context_sha256` between two
 * paired episodes. Turns align strictly while `context_sha256` matches (Shaka 58B §0.5).
 */
export function findDivergenceTurn(takeA: Episode, takeB: Episode): number {
  const limit = Math.min(takeA.turns.length, takeB.turns.length);
  for (let i = 0; i < limit; i += 1) {
    if (takeA.turns[i].context_sha256 !== takeB.turns[i].context_sha256) {
      // Context at turn i already differs -> divergence occurred at turn i - 1
      return Math.max(0, i - 1);
    }
    if (takeA.turns[i].speaker === 'agent' && takeA.turns[i].text !== takeB.turns[i].text) {
      return i;
    }
  }
  return Math.max(0, limit - 1);
}
