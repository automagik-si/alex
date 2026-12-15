/**
 * RFC 0008 PR 8C — Proprioception & Autonomous Self-Diagnose client + pure state machine.
 *
 * Strictly zero tokens in URL query parameters or `localStorage`; all mutations use
 * `credentials: 'same-origin'` + `X-Alex-Csrf`.
 */

import type { AlexJob, JobEventFrame, JobsSnapshotFrame } from './identityApi';

export interface MicVadStage {
  start_ms: number | null;
  end_ms: number | null;
  rms_dbfs?: number | null;
  snr_db?: number | null;
  clip_pct?: number | null;
  echo_gate_drops?: number | null;
  vad_eos_wait_ms?: number | null;
  false_barge_ins?: number | null;
  measurement_source?: 'browser' | 'server' | string | null;
}

export interface SttStage {
  start_ms: number | null;
  end_ms: number | null;
  audio_ms?: number | null;
  stt_ms?: number | null;
  http_status?: number | null;
  retries?: number | null;
  empty_transcript?: boolean | null;
  model_alias?: string | null;
}

export interface DataGuardStage {
  start_ms: number | null;
  end_ms: number | null;
  system1_ms?: number | null;
  verdict?: string | null;
  blocked?: boolean | null;
}

export interface LlmStage {
  start_ms: number | null;
  end_ms: number | null;
  ttft_ms?: number | null;
  llm_ms?: number | null;
  decode_tok_s?: number | null;
  reasoning_tokens?: number | null;
  kv_hit_rate?: number | null;
  base_model?: string | null;
  route_tier?: string | null;
  http_status?: number | null;
  retries?: number | null;
}

export interface TtsStage {
  start_ms: number | null;
  end_ms: number | null;
  tts_ttfb_ms?: number | null;
  tts_total_ms?: number | null;
  audio_duration_ms?: number | null;
  rtf?: number | null;
  sample_rate_hz?: number | null;
  model_alias?: string | null;
  http_status?: number | null;
  chunks_dropped?: number | null;
  retries?: number | null;
}

export interface TransportStage {
  ws_rtt_ms?: number | null;
  playback_underruns?: number | null;
  reconnects?: number | null;
}

export interface VoiceTurnRecord {
  seq: number;
  ts_ms: number;
  turn_t0_monotonic_ms: number;
  principal_id: string;
  session_id: string;
  turn_id: string;
  provenance?: unknown;
  mic_vad: MicVadStage;
  stt: SttStage;
  dataguard: DataGuardStage;
  llm: LlmStage;
  tts: TtsStage;
  transport: TransportStage;
  late_fault?: boolean;
  late_fault_code?: string | null;
}

export interface IncidentSnapshot {
  incident_id: string;
  fault_fingerprint: string;
  seq: number;
  ts_ms: number;
  principal_id: string;
  session_id: string;
  turn_id?: string | null;
  subsystem: string;
  primary_code: string;
  http_status?: number | null;
  model_route?: string | null;
  metrics_summary: string;
  late_fault: boolean;
}

export interface FlightRecorderSnapshot {
  schema?: string;
  boot_utc_ms?: number;
  snapshot_max_incident_seq?: number;
  seq?: number;
  voice_turns: VoiceTurnRecord[];
  incidents: IncidentSnapshot[];
  errors?: Array<{
    seq: number;
    ts_ms: number;
    subsystem: string;
    code: string;
    http_status?: number | null;
    retries?: number;
  }>;
}

export interface FlightRecorderEvent {
  seq: number;
  ts_ms: number;
  event: string;
  principal_id?: string;
  session_id?: string;
  payload: Record<string, unknown>;
}

export type DiagnoseMode = 'off' | 'confirm' | 'auto';
export type RepoVisibility = 'public' | 'private' | 'unknown';
export type TargetRepoClass = 'harness' | 'agent_repo';

export interface DiagnosePolicy {
  schema: string;
  mode: DiagnoseMode;
  proactive_fault_notice: boolean;
  auto_trigger_workflow: boolean;
  allow_external_provider_analysis: boolean;
  browser_audio_telemetry_opt_in: boolean;
  engine_preference: string[];
  pinned_harness_repo: string;
  pinned_agent_repo: string | null;
  include_proposed_diff_public: boolean;
  include_proposed_diff_private: boolean;
  max_diagnose_runs_per_day: number;
  max_issues_per_day: number;
  dedup_comment_cooldown_s: number;
  max_wall_s?: number;
  max_tokens?: number;
}

export interface SuspectedLocation {
  file: string;
  line?: number | null;
  reason?: string;
}

export interface ApprovalPreview {
  job_id: string;
  incident_id: string;
  fault_fingerprint: string;
  approval_token: string;
  payload_sha256: string;
  target_repo: string;
  target_repo_class: TargetRepoClass;
  operation: string;
  sanitized_title: string;
  sanitized_body: string;
  has_proposed_diff: boolean;
  expires_at_ms: number;
}

export interface ApprovalPublishResult {
  job: AlexJob;
  outcome: string;
  target_repo?: string | null;
  visibility?: RepoVisibility | null;
  issue_number?: number | null;
  issue_url?: string | null;
  local_only: boolean;
  local_report_path?: string | null;
}

export type DiagnoseStepId = 'snapshot' | 'analyzing' | 'sanitization' | 'publish' | 'terminal';

export type DiagnoseOutcomeKind =
  | 'queued'
  | 'running'
  | 'awaiting_approval'
  | 'completed'
  | 'cancelled'
  | 'timed_out'
  | 'privacy_blocked'
  | 'approval_expired'
  | 'publish_failed'
  | 'failed';

export interface DiagnosePhaseInfo {
  activeStep: DiagnoseStepId;
  outcome: DiagnoseOutcomeKind;
  isTerminal: boolean;
  engine: string;
  maxWallS: number;
  mode: string;
  label: string;
}

export interface WaterfallStageBar {
  id: 'mic_vad' | 'stt' | 'dataguard' | 'llm' | 'tts' | 'transport';
  label: string;
  startMs: number | null;
  endMs: number | null;
  durationMs: number | null;
  leftPct: number;
  widthPct: number;
  measured: boolean;
  status: 'healthy' | 'slow' | 'fault' | 'unmeasured';
  summary: string;
}

export interface WaterfallLayout {
  totalSpanMs: number;
  hasMeasuredTimeline: boolean;
  overallStatus: 'healthy' | 'slow' | 'fault';
  stages: WaterfallStageBar[];
}

export interface DiagnosticsStoreState {
  bootUtcMs: number | null;
  lastFlightSeq: number;
  lastJobSeq: number;
  connected: boolean;
  disconnectedCount: number;
  voiceTurns: VoiceTurnRecord[];
  incidents: IncidentSnapshot[];
  diagnoseJobs: AlexJob[];
}

export function createDiagnosticsState(): DiagnosticsStoreState {
  return {
    bootUtcMs: null,
    lastFlightSeq: 0,
    lastJobSeq: 0,
    connected: false,
    disconnectedCount: 0,
    voiceTurns: [],
    incidents: [],
    diagnoseJobs: [],
  };
}

function mergeVoiceTurn(list: VoiceTurnRecord[], incoming: VoiceTurnRecord): VoiceTurnRecord[] {
  const next = list.filter((t) => t.turn_id !== incoming.turn_id);
  next.unshift(incoming);
  next.sort((a, b) => b.seq - a.seq);
  return next.slice(0, 20);
}

function mergeIncident(list: IncidentSnapshot[], incoming: IncidentSnapshot): IncidentSnapshot[] {
  const next = list.filter((i) => i.incident_id !== incoming.incident_id);
  next.unshift(incoming);
  next.sort((a, b) => b.seq - a.seq);
  return next.slice(0, 16);
}

function mergeDiagnoseJob(list: AlexJob[], job: AlexJob): AlexJob[] {
  if (job.kind !== 'diagnose.incident') return list;
  const next = list.filter((j) => j.id !== job.id);
  next.unshift(job);
  next.sort((a, b) => b.updated_at_ms - a.updated_at_ms);
  return next.slice(0, 32);
}

function parseLateIncidentMetrics(summary: string | undefined): {
  playback_underruns?: number;
  ws_rtt_ms?: number;
} {
  if (typeof summary !== 'string' || !summary) return {};
  const out: { playback_underruns?: number; ws_rtt_ms?: number } = {};
  const uMatch = summary.match(/(?:playback_)?underruns\s*=\s*(\d+)/i);
  if (uMatch) out.playback_underruns = Number(uMatch[1]);
  const rMatch = summary.match(/ws_rtt_ms\s*=\s*(\d+(?:\.\d+)?)/i);
  if (rMatch) out.ws_rtt_ms = Number(rMatch[1]);
  return out;
}

function reconcileTurnLateFaults(
  turns: VoiceTurnRecord[],
  incidents: IncidentSnapshot[],
  prevTurns: VoiceTurnRecord[],
): VoiceTurnRecord[] {
  const prevById = new Map(prevTurns.map((t) => [t.turn_id, t]));
  const lateByTurn = new Map<string, IncidentSnapshot>();
  for (const inc of incidents) {
    if (inc.late_fault && inc.turn_id && !lateByTurn.has(inc.turn_id)) {
      lateByTurn.set(inc.turn_id, inc);
    }
  }
  return turns.map((vt) => {
    const safeTransport: TransportStage = vt.transport ?? {};
    const inc = lateByTurn.get(vt.turn_id);
    const prev = prevById.get(vt.turn_id);
    if (!inc && !vt.late_fault && !prev?.late_fault) {
      return vt.transport ? vt : { ...vt, transport: safeTransport };
    }
    const parsed = inc ? parseLateIncidentMetrics(inc.metrics_summary) : {};
    const underruns =
      safeTransport.playback_underruns ??
      parsed.playback_underruns ??
      prev?.transport?.playback_underruns;
    const wsRtt =
      safeTransport.ws_rtt_ms ??
      parsed.ws_rtt_ms ??
      prev?.transport?.ws_rtt_ms;
    return {
      ...vt,
      late_fault: true,
      late_fault_code: inc?.primary_code ?? vt.late_fault_code ?? prev?.late_fault_code ?? null,
      transport: {
        ...safeTransport,
        ...(underruns !== undefined ? { playback_underruns: underruns } : {}),
        ...(wsRtt !== undefined ? { ws_rtt_ms: wsRtt } : {}),
      },
    };
  });
}

export function applyFlightSnapshot(
  state: DiagnosticsStoreState,
  snap: FlightRecorderSnapshot,
): DiagnosticsStoreState {
  // Detect daemon/recorder restart via `boot_utc_ms` change: reset cursor + cached flight records
  // so fresh low-sequence events after restart are never dropped as stale replays!
  const incomingBoot =
    typeof snap.boot_utc_ms === 'number' && Number.isFinite(snap.boot_utc_ms)
      ? snap.boot_utc_ms
      : null;
  const restarted =
    incomingBoot !== null && state.bootUtcMs !== null && incomingBoot !== state.bootUtcMs;
  const baseSeq = restarted ? 0 : state.lastFlightSeq;
  const prevTurns = restarted ? [] : state.voiceTurns;
  const prevIncidents = restarted ? [] : state.incidents;

  // Backend `GET /_alex/flight-recorder` and SSE `event: snapshot` emit `snapshot_max_incident_seq`
  // as the incident-event SSE cursor. Never advance `lastFlightSeq` using `vt.seq`, which lives on
  // a separate counter and can outpace concurrent incident seqs and silently drop `fault.*` events!
  const snapCursor =
    typeof snap.snapshot_max_incident_seq === 'number' &&
    Number.isFinite(snap.snapshot_max_incident_seq)
      ? snap.snapshot_max_incident_seq
      : typeof snap.seq === 'number' && Number.isFinite(snap.seq)
        ? snap.seq
        : 0;
  let maxSeq = Math.max(baseSeq, snapCursor);
  let turns = [...prevTurns];
  for (const vt of snap.voice_turns ?? []) {
    if (vt && typeof vt.turn_id === 'string') {
      turns = mergeVoiceTurn(turns, vt);
    }
  }
  let incidents = [...prevIncidents];
  for (const inc of snap.incidents ?? []) {
    if (inc && typeof inc.incident_id === 'string') {
      maxSeq = Math.max(maxSeq, inc.seq ?? 0);
      incidents = mergeIncident(incidents, inc);
    }
  }
  turns = reconcileTurnLateFaults(turns, incidents, prevTurns);
  return {
    ...state,
    bootUtcMs: incomingBoot ?? state.bootUtcMs,
    lastFlightSeq: maxSeq,
    voiceTurns: turns,
    incidents,
  };
}

export function applyFlightEvent(
  state: DiagnosticsStoreState,
  ev: FlightRecorderEvent,
): DiagnosticsStoreState {
  if (typeof ev.seq !== 'number' || !Number.isFinite(ev.seq)) return state;
  // Replay cursor deduplication: strictly ignore duplicate or out-of-order seq <= cursor!
  if (ev.seq <= state.lastFlightSeq) return state;

  let voiceTurns = state.voiceTurns;
  let incidents = state.incidents;
  const payload = ev.payload ?? {};

  if (ev.event === 'voice.turn' && payload.turn && typeof payload.turn === 'object') {
    voiceTurns = mergeVoiceTurn(voiceTurns, payload.turn as VoiceTurnRecord);
    voiceTurns = reconcileTurnLateFaults(voiceTurns, incidents, state.voiceTurns);
  } else if (ev.event === 'fault.detected' || ev.event === 'fault.late') {
    const inc = payload.incident as IncidentSnapshot | undefined;
    if (inc && typeof inc.incident_id === 'string') {
      incidents = mergeIncident(incidents, inc);
      if ((ev.event === 'fault.late' || inc.late_fault) && inc.turn_id) {
        const parsed = parseLateIncidentMetrics(inc.metrics_summary);
        const underruns =
          typeof payload.playback_underruns === 'number'
            ? payload.playback_underruns
            : parsed.playback_underruns;
        const rtt =
          typeof payload.ws_rtt_ms === 'number' ? payload.ws_rtt_ms : parsed.ws_rtt_ms;
        voiceTurns = voiceTurns.map((vt) =>
          vt.turn_id === inc.turn_id
            ? {
                ...vt,
                late_fault: true,
                late_fault_code: inc.primary_code,
                transport: {
                  ...(vt.transport ?? {}),
                  playback_underruns:
                    underruns !== undefined ? underruns : vt.transport?.playback_underruns,
                  ws_rtt_ms: rtt !== undefined ? rtt : vt.transport?.ws_rtt_ms,
                },
              }
            : vt,
        );
      }
    }
  }

  return {
    ...state,
    lastFlightSeq: ev.seq,
    voiceTurns,
    incidents,
  };
}

export function applyJobsSnapshot(
  state: DiagnosticsStoreState,
  snap: JobsSnapshotFrame,
): DiagnosticsStoreState {
  const diagJobs = (snap.jobs ?? [])
    .filter((j) => j.kind === 'diagnose.incident')
    .sort((a, b) => b.updated_at_ms - a.updated_at_ms)
    .slice(0, 32);
  return {
    ...state,
    lastJobSeq: Math.max(state.lastJobSeq, snap.seq ?? 0),
    diagnoseJobs: diagJobs,
  };
}

export function applyJobEvent(
  state: DiagnosticsStoreState,
  ev: JobEventFrame,
): DiagnosticsStoreState {
  if (typeof ev.seq !== 'number' || ev.seq <= state.lastJobSeq) return state;
  return {
    ...state,
    lastJobSeq: ev.seq,
    diagnoseJobs: mergeDiagnoseJob(state.diagnoseJobs, ev.job),
  };
}

export function markDiagnosticsDisconnected(state: DiagnosticsStoreState): DiagnosticsStoreState {
  return {
    ...state,
    connected: false,
    disconnectedCount: state.disconnectedCount + 1,
  };
}

export function recoverDiagnosticsAfterDisconnect(
  state: DiagnosticsStoreState,
  flightSnap?: FlightRecorderSnapshot | null,
  jobsSnap?: JobsSnapshotFrame | null,
): DiagnosticsStoreState {
  let next: DiagnosticsStoreState = { ...state, connected: true };
  if (flightSnap) {
    next = applyFlightSnapshot(next, flightSnap);
  }
  if (jobsSnap) {
    next = applyJobsSnapshot(next, jobsSnap);
  }
  return next;
}

export function deriveDiagnosePhase(job: AlexJob): DiagnosePhaseInfo {
  const meta = (job?.metadata && typeof job.metadata === 'object' ? job.metadata : {}) as Record<string, unknown>;
  const outcomeRaw = typeof meta.outcome === 'string' ? meta.outcome : '';
  const engine = typeof meta.engine === 'string' && meta.engine ? meta.engine : 'alex-code';
  const mode = typeof meta.mode === 'string' && meta.mode ? meta.mode : 'confirm';
  const maxWallS = typeof meta.max_wall_s === 'number' && Number.isFinite(meta.max_wall_s) && meta.max_wall_s > 0 ? meta.max_wall_s : 120;
  const stageLower = typeof job?.stage === 'string' ? job.stage.toLowerCase() : '';

  // Always prioritize terminal `job.status` over stale `metadata.outcome` (e.g. a job cancelled
  // while `awaiting_approval` retains its prior metadata key on disk!).
  let outcome: DiagnoseOutcomeKind;
  if (job?.status === 'cancelled' || outcomeRaw === 'cancelled') {
    outcome = 'cancelled';
  } else if (job?.status === 'succeeded') {
    outcome = 'completed';
  } else if (job?.status === 'failed') {
    if (outcomeRaw === 'privacy_blocked') outcome = 'privacy_blocked';
    else if (outcomeRaw === 'approval_expired') outcome = 'approval_expired';
    else if (outcomeRaw === 'publish_failed') outcome = 'publish_failed';
    else if (outcomeRaw === 'timed_out') outcome = 'timed_out';
    else outcome = 'failed';
  } else if (outcomeRaw === 'awaiting_approval') {
    outcome = 'awaiting_approval';
  } else if (outcomeRaw === 'privacy_blocked') {
    outcome = 'privacy_blocked';
  } else if (outcomeRaw === 'approval_expired') {
    outcome = 'approval_expired';
  } else if (outcomeRaw === 'publish_failed') {
    outcome = 'publish_failed';
  } else if (outcomeRaw === 'timed_out') {
    outcome = 'timed_out';
  } else if (outcomeRaw === 'completed') {
    outcome = 'completed';
  } else if (outcomeRaw === 'failed') {
    outcome = 'failed';
  } else if (job?.status === 'queued') {
    outcome = 'queued';
  } else {
    outcome = 'running';
  }

  const isTerminal =
    outcome === 'completed' ||
    outcome === 'cancelled' ||
    outcome === 'timed_out' ||
    outcome === 'privacy_blocked' ||
    outcome === 'approval_expired' ||
    outcome === 'publish_failed' ||
    outcome === 'failed';

  let activeStep: DiagnoseStepId = 'snapshot';
  if (isTerminal) {
    activeStep = 'terminal';
  } else if (outcome === 'awaiting_approval' || stageLower.includes('filing') || stageLower.includes('approval')) {
    activeStep = 'publish';
  } else if (stageLower.includes('sanitiz')) {
    activeStep = 'sanitization';
  } else if (stageLower.includes('analyz') || job.status === 'running') {
    activeStep = 'analyzing';
  }

  const labels: Record<DiagnoseOutcomeKind, string> = {
    queued: 'Queued',
    running:
      typeof job?.stage === 'string' && job.stage.trim()
        ? job.stage
        : `Analyzing (${engine})`,
    awaiting_approval: 'Awaiting Owner Approval',
    completed: meta.local_only === true ? 'Completed (Local Only)' : 'Completed',
    cancelled: 'Cancelled',
    timed_out: 'Timed Out',
    privacy_blocked: 'Privacy Blocked',
    approval_expired: 'Approval Expired',
    publish_failed: 'Publish Failed',
    failed: 'Failed',
  };

  return {
    activeStep,
    outcome,
    isTerminal,
    engine,
    maxWallS,
    mode,
    label: labels[outcome],
  };
}

/**
 * Compute proportional overlapping Gantt bars for all 6 voice waterfall stages (RFC 0008 §4.1 & §7).
 * Missing `[start_ms, end_ms]` measurements explicitly stay `measured: false` (`n/a`), never synthetic `0 ms`.
 */
export function computeWaterfallLayout(turn: VoiceTurnRecord): WaterfallLayout {
  const intervals: Array<{ start: number | null; end: number | null }> = [
    { start: turn.mic_vad?.start_ms ?? null, end: turn.mic_vad?.end_ms ?? null },
    { start: turn.stt?.start_ms ?? null, end: turn.stt?.end_ms ?? null },
    { start: turn.dataguard?.start_ms ?? null, end: turn.dataguard?.end_ms ?? null },
    { start: turn.llm?.start_ms ?? null, end: turn.llm?.end_ms ?? null },
    { start: turn.tts?.start_ms ?? null, end: turn.tts?.end_ms ?? null },
  ];

  let maxEnd = 0;
  let hasMeasuredTimeline = false;
  for (const iv of intervals) {
    if (iv.start !== null && iv.end !== null && iv.end >= iv.start) {
      hasMeasuredTimeline = true;
      maxEnd = Math.max(maxEnd, iv.end);
    }
  }
  const totalSpanMs = Math.max(1, maxEnd);

  const mkBar = (
    id: WaterfallStageBar['id'],
    label: string,
    startMs: number | null,
    endMs: number | null,
    status: WaterfallStageBar['status'],
    summary: string,
  ): WaterfallStageBar => {
    const measured = startMs !== null && endMs !== null && endMs >= startMs;
    if (!measured) {
      return {
        id,
        label,
        startMs: null,
        endMs: null,
        durationMs: null,
        leftPct: 0,
        widthPct: 0,
        measured: false,
        status: status === 'fault' ? 'fault' : 'unmeasured',
        summary: summary || 'n/a',
      };
    }
    const durationMs = Math.max(0, endMs - startMs);
    const leftPct = Math.min(100, Math.max(0, (startMs / totalSpanMs) * 100));
    const rawWidth = (durationMs / totalSpanMs) * 100;
    const widthPct = Math.min(100 - leftPct, Math.max(2, rawWidth));
    return {
      id,
      label,
      startMs,
      endMs,
      durationMs,
      leftPct,
      widthPct,
      measured: true,
      status,
      summary,
    };
  };

  // Stage 1: Mic/VAD
  const micFault =
    (turn.mic_vad?.echo_gate_drops ?? 0) >= 3 || (turn.mic_vad?.clip_pct ?? 0) > 2.0;
  const micSlow = (turn.mic_vad?.vad_eos_wait_ms ?? 0) > 1200;
  const micStatus: WaterfallStageBar['status'] = micFault
    ? 'fault'
    : micSlow
      ? 'slow'
      : turn.mic_vad?.start_ms != null && turn.mic_vad?.end_ms != null
        ? 'healthy'
        : 'unmeasured';
  const micSummary =
    typeof turn.mic_vad?.rms_dbfs === 'number' && Number.isFinite(turn.mic_vad.rms_dbfs)
      ? `${turn.mic_vad.rms_dbfs.toFixed(1)} dBFS`
      : typeof turn.mic_vad?.measurement_source === 'string' && turn.mic_vad.measurement_source
        ? `${turn.mic_vad.measurement_source}`
        : 'n/a';

  // Stage 2: STT
  const sttFault =
    (turn.stt?.http_status ?? 200) >= 400 ||
    (turn.stt?.stt_ms ?? 0) > 3500 ||
    (turn.stt?.retries ?? 0) >= 2;
  const sttSlow = (turn.stt?.stt_ms ?? 0) > 1500;
  const sttStatus: WaterfallStageBar['status'] = sttFault
    ? 'fault'
    : sttSlow
      ? 'slow'
      : turn.stt?.start_ms != null && turn.stt?.end_ms != null
        ? 'healthy'
        : 'unmeasured';
  const sttSummary =
    turn.stt?.stt_ms != null
      ? `${turn.stt.stt_ms} ms${turn.stt.http_status ? ` · HTTP ${turn.stt.http_status}` : ''}`
      : 'n/a';

  // Stage 3: DataGuard
  const dgFault = turn.dataguard?.blocked === true;
  const dgSlow = (turn.dataguard?.system1_ms ?? 0) > 500;
  const dgStatus: WaterfallStageBar['status'] = dgFault
    ? 'fault'
    : dgSlow
      ? 'slow'
      : turn.dataguard?.start_ms != null && turn.dataguard?.end_ms != null
        ? 'healthy'
        : 'unmeasured';
  const dgSummary =
    typeof turn.dataguard?.system1_ms === 'number' && Number.isFinite(turn.dataguard.system1_ms)
      ? `${turn.dataguard.system1_ms.toFixed(0)} ms${turn.dataguard.verdict ? ` · ${turn.dataguard.verdict}` : ''}`
      : 'n/a';

  // Stage 4: LLM
  const llmFault =
    (turn.llm?.http_status ?? 200) >= 500 ||
    (turn.llm?.ttft_ms ?? 0) > 4000 ||
    (turn.llm?.reasoning_tokens ?? 0) > 250;
  const llmSlow = (turn.llm?.ttft_ms ?? 0) > 1500 || (turn.llm?.llm_ms ?? 0) > 3000;
  const llmStatus: WaterfallStageBar['status'] = llmFault
    ? 'fault'
    : llmSlow
      ? 'slow'
      : turn.llm?.start_ms != null && turn.llm?.end_ms != null
        ? 'healthy'
        : 'unmeasured';
  const llmSummary =
    turn.llm?.ttft_ms != null
      ? `TTFT ${turn.llm.ttft_ms} ms`
      : turn.llm?.llm_ms != null
        ? `${turn.llm.llm_ms} ms`
        : 'n/a';

  // Stage 5: TTS
  const ttsFault =
    (turn.tts?.http_status ?? 200) >= 400 ||
    (turn.tts?.rtf ?? 0) > 0.95 ||
    (turn.tts?.tts_ttfb_ms ?? 0) > 3000;
  const ttsSlow = (turn.tts?.rtf ?? 0) > 0.65 || (turn.tts?.tts_ttfb_ms ?? 0) > 1200;
  const ttsStatus: WaterfallStageBar['status'] = ttsFault
    ? 'fault'
    : ttsSlow
      ? 'slow'
      : turn.tts?.start_ms != null && turn.tts?.end_ms != null
        ? 'healthy'
        : 'unmeasured';
  const ttsSummary =
    typeof turn.tts?.rtf === 'number' && Number.isFinite(turn.tts.rtf)
      ? `RTF ${turn.tts.rtf.toFixed(2)}${turn.tts.http_status ? ` · HTTP ${turn.tts.http_status}` : ''}`
      : typeof turn.tts?.tts_total_ms === 'number' && Number.isFinite(turn.tts.tts_total_ms)
        ? `${turn.tts.tts_total_ms} ms`
        : 'n/a';

  // Stage 6: Playback / WS Transport (anchored at end of TTS if measured, else explicit n/a!)
  const tpUnderruns = turn.transport?.playback_underruns ?? null;
  const tpRtt = turn.transport?.ws_rtt_ms ?? null;
  const tpFault = turn.late_fault === true || (tpUnderruns ?? 0) >= 2;
  const tpSlow = (tpRtt ?? 0) > 350 || (tpUnderruns ?? 0) === 1;
  const tpHasMetric = tpUnderruns !== null || tpRtt !== null;
  const tpStart =
    tpHasMetric && turn.tts?.start_ms != null ? turn.tts.start_ms : null;
  const tpEnd =
    tpHasMetric && turn.tts?.end_ms != null ? Math.max(turn.tts.end_ms, tpStart ?? 0) : null;
  const tpStatus: WaterfallStageBar['status'] = tpFault
    ? 'fault'
    : tpSlow
      ? 'slow'
      : tpHasMetric
        ? 'healthy'
        : 'unmeasured';
  const tpParts: string[] = [];
  if (tpRtt !== null) tpParts.push(`RTT ${tpRtt} ms`);
  if (tpUnderruns !== null) tpParts.push(`${tpUnderruns} underrun${tpUnderruns === 1 ? '' : 's'}`);
  const tpSummary = tpParts.length > 0 ? tpParts.join(' · ') : 'n/a';

  const stages: WaterfallStageBar[] = [
    mkBar('mic_vad', 'Mic / VAD', turn.mic_vad?.start_ms ?? null, turn.mic_vad?.end_ms ?? null, micStatus, micSummary),
    mkBar('stt', 'STT', turn.stt?.start_ms ?? null, turn.stt?.end_ms ?? null, sttStatus, sttSummary),
    mkBar('dataguard', 'DataGuard', turn.dataguard?.start_ms ?? null, turn.dataguard?.end_ms ?? null, dgStatus, dgSummary),
    mkBar('llm', 'LLM', turn.llm?.start_ms ?? null, turn.llm?.end_ms ?? null, llmStatus, llmSummary),
    mkBar('tts', 'TTS', turn.tts?.start_ms ?? null, turn.tts?.end_ms ?? null, ttsStatus, ttsSummary),
    mkBar('transport', 'Playback / WS', tpStart, tpEnd, tpStatus, tpSummary),
  ];

  const overallStatus: WaterfallLayout['overallStatus'] = stages.some((s) => s.status === 'fault')
    ? 'fault'
    : stages.some((s) => s.status === 'slow')
      ? 'slow'
      : 'healthy';

  return {
    totalSpanMs,
    hasMeasuredTimeline,
    overallStatus,
    stages,
  };
}

async function reqJson<T>(
  path: string,
  init: RequestInit & { csrfToken?: string } = {},
): Promise<{ ok: boolean; status: number; data?: T; error?: string }> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (init.csrfToken) {
    headers.set('X-Alex-Csrf', init.csrfToken);
  }
  try {
    const res = await fetch(path, {
      ...init,
      headers,
      credentials: 'same-origin',
    });
    const text = await res.text();
    let parsed: unknown;
    try {
      parsed = text ? JSON.parse(text) : undefined;
    } catch {
      parsed = undefined;
    }
    if (!res.ok) {
      const msg =
        parsed && typeof parsed === 'object' && 'error' in parsed
          ? String((parsed as { error: unknown }).error)
          : `HTTP ${res.status}`;
      return { ok: false, status: res.status, error: msg };
    }
    return { ok: true, status: res.status, data: parsed as T };
  } catch (err) {
    return { ok: false, status: 0, error: err instanceof Error ? err.message : 'Network error' };
  }
}

export async function fetchFlightRecorder() {
  return reqJson<FlightRecorderSnapshot>('/_alex/flight-recorder');
}

export async function fetchDiagnosePolicy() {
  return reqJson<{ policy: DiagnosePolicy }>('/_alex/diagnose/policy');
}

export async function updateDiagnosePolicy(policy: DiagnosePolicy, csrfToken?: string) {
  return reqJson<{ policy: DiagnosePolicy }>('/_alex/diagnose/policy', {
    method: 'PUT',
    body: JSON.stringify(policy),
    csrfToken,
  });
}

export async function triggerDiagnoseRun(incidentId?: string, csrfToken?: string) {
  return reqJson<{ workflow: Record<string, unknown> }>('/_alex/diagnose/run', {
    method: 'POST',
    body: JSON.stringify(incidentId ? { incident_id: incidentId } : {}),
    csrfToken,
  });
}

export async function fetchJobApprovalPreview(jobId: string) {
  return reqJson<{ approval: ApprovalPreview }>(
    `/_alex/jobs/${encodeURIComponent(jobId)}/approval`,
  );
}

export async function approveDiagnoseJob(
  jobId: string,
  payload: { approval_token: string; payload_sha256: string; target_repo: string },
  csrfToken?: string,
) {
  return reqJson<{ result: ApprovalPublishResult }>(
    `/_alex/jobs/${encodeURIComponent(jobId)}/approve`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
      csrfToken,
    },
  );
}

export function subscribeFlightRecorderEvents(handlers: {
  onSnapshot: (snap: FlightRecorderSnapshot) => void;
  onEvent: (ev: FlightRecorderEvent) => void;
  onConnectionChange?: (connected: boolean) => void;
}): () => void {
  if (typeof EventSource === 'undefined') {
    return () => {};
  }
  const es = new EventSource('/_alex/flight-recorder/events', { withCredentials: true });
  es.addEventListener('open', () => {
    handlers.onConnectionChange?.(true);
  });
  es.addEventListener('snapshot', (e) => {
    try {
      handlers.onSnapshot(JSON.parse((e as MessageEvent).data) as FlightRecorderSnapshot);
    } catch {
      /* ignore malformed frame */
    }
  });
  for (const name of ['voice.turn', 'fault.detected', 'fault.late']) {
    es.addEventListener(name, (e) => {
      try {
        const raw = JSON.parse((e as MessageEvent).data) as FlightRecorderEvent;
        handlers.onEvent({ ...raw, event: raw.event || name });
      } catch {
        /* ignore malformed frame */
      }
    });
  }
  es.addEventListener('error', () => {
    handlers.onConnectionChange?.(false);
  });
  return () => es.close();
}
