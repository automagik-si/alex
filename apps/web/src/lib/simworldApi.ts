import type {
  AlexLabelRecord,
  BenchSuitesDoc,
  BenchSuiteSummary,
  BlindReviewItem,
  BoletimDoc,
  CoachReceipt,
  DatasetsDoc,
  FailureModesDoc,
  LabelRequest,
  LinguistCoachAction,
  OntologyGraphDoc,
  ScorecardsDoc,
  SimRun,
  TurnToolDetailResponse,
} from './simworldContract';

export interface RunListEntry {
  run_id: string;
  label: string;
  badge: string;
  source: 'live_dataset' | 'watch_set' | 'practice';
  episode_count: number;
  modality: 'text' | 'voice';
}

export async function fetchRunList(): Promise<{ runs: RunListEntry[]; default_run_id: string }> {
  const res = await fetch('/api/runs', { cache: 'no-store' });
  if (!res.ok) throw new Error('Não foi possível carregar as execuções de prática.');
  return (await res.json()) as { runs: RunListEntry[]; default_run_id: string };
}

export async function fetchLessonBooks(): Promise<DatasetsDoc> {
  const res = await fetch('/api/datasets', { cache: 'no-store' });
  if (!res.ok) throw new Error('Não foi possível carregar os conjuntos de dados.');
  return (await res.json()) as DatasetsDoc;
}

export async function fetchSimRun(
  runId: string,
  opts?: { fixture?: string; graphId?: string; suite?: string },
): Promise<SimRun> {
  const qs = new URLSearchParams();
  if (opts?.fixture) qs.set('fixture', opts.fixture);
  if (opts?.graphId) qs.set('graph_id', opts.graphId);
  if (opts?.suite) qs.set('suite', opts.suite);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  const res = await fetch(`/api/runs/${encodeURIComponent(runId)}${suffix}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`Não foi possível carregar a execução de prática (${res.status}).`);
  return (await res.json()) as SimRun;
}

export async function fetchScorecardsDoc(agent = 'alex', ontologyView?: string): Promise<ScorecardsDoc> {
  const qs = new URLSearchParams({ agent });
  if (ontologyView) qs.set('ontology_view', ontologyView);
  const res = await fetch(`/api/scorecards?${qs.toString()}`, { cache: 'no-store' });
  if (!res.ok) throw new Error('Não foi possível carregar o Scorecard.');
  return (await res.json()) as ScorecardsDoc;
}

export async function submitCoachAction(action: LinguistCoachAction): Promise<CoachReceipt> {
  const res = await fetch('/api/coach-actions', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(action),
  });
  const body = (await res.json().catch(() => null)) as CoachReceipt | null;
  if (body && typeof body.accepted === 'boolean') return body;
  return {
    accepted: false,
    export: 'none',
    message: 'Não foi possível salvar sua anotação agora.',
  };
}

export async function fetchOntologyGraph(
  agent?: string,
  fixture?: string,
  graphId?: string,
): Promise<OntologyGraphDoc> {
  const qs = new URLSearchParams();
  if (agent) qs.set('agent', agent);
  if (fixture) qs.set('fixture', fixture);
  if (graphId) qs.set('graph_id', graphId);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  const res = await fetch(`/api/graph${suffix}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`Não foi possível carregar as etapas (${res.status}).`);
  return (await res.json()) as OntologyGraphDoc;
}

export async function fetchBenchSuitesDoc(agent?: string): Promise<BenchSuitesDoc> {
  const qs = new URLSearchParams();
  if (agent) qs.set('agent', agent);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  const res = await fetch(`/api/bench/suites${suffix}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`Não foi possível carregar os conjuntos de avaliação (${res.status}).`);
  return (await res.json()) as BenchSuitesDoc;
}

export async function fetchBenchSuites(agent?: string): Promise<BenchSuiteSummary[]> {
  const doc = await fetchBenchSuitesDoc(agent);
  return doc.suites ?? [];
}

export async function fetchFailureModes(agent?: string, fixture?: string): Promise<FailureModesDoc> {
  const qs = new URLSearchParams();
  if (agent) qs.set('agent', agent);
  if (fixture) qs.set('fixture', fixture);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  const res = await fetch(`/api/failure-modes${suffix}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`Não foi possível carregar os modos de falha (${res.status}).`);
  return (await res.json()) as FailureModesDoc;
}

export async function fetchToolDetail(detailRef: string): Promise<TurnToolDetailResponse> {
  const url = detailRef.startsWith('/') ? detailRef : `/${detailRef}`;
  const res = await fetch(url, { cache: 'no-store' });
  if (!res.ok) throw new Error(`Não foi possível carregar os detalhes da ferramenta (${res.status}).`);
  return (await res.json()) as TurnToolDetailResponse;
}

export async function fetchRunLabels(runId: string): Promise<AlexLabelRecord[]> {
  const qs = new URLSearchParams({ run_id: runId });
  const res = await fetch(`/api/labels?${qs.toString()}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`Não foi possível carregar os rótulos salvos (${res.status}).`);
  const body = (await res.json()) as { labels?: AlexLabelRecord[] };
  return body.labels ?? [];
}

export type CalibrationLabelPayload = LabelRequest & {
  ideal_reply?: string | null;
};

export async function submitCalibrationLabel(
  payload: CalibrationLabelPayload,
): Promise<AlexLabelRecord> {
  const res = await fetch('/api/labels', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const body = (await res.json().catch(() => null)) as (AlexLabelRecord & { error?: string }) | null;
  if (!res.ok || !body || !body.label_id) {
    throw new Error(body?.error || `Não foi possível salvar a classificação (${res.status}).`);
  }
  return body;
}

export interface CalibrationLabelPatch {
  tag_id?: string | null;
  promote_to_bench?: boolean;
  ideal_reply?: string | null;
}

export async function patchCalibrationLabel(
  labelId: string,
  patch: CalibrationLabelPatch,
): Promise<AlexLabelRecord> {
  const res = await fetch(`/api/labels/${encodeURIComponent(labelId)}`, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(patch),
  });
  const body = (await res.json().catch(() => null)) as (AlexLabelRecord & { error?: string }) | null;
  if (!res.ok || !body || !body.label_id) {
    throw new Error(body?.error || `Não foi possível atualizar a classificação (${res.status}).`);
  }
  return body;
}

export async function fetchBoletimDoc(params?: {
  agent?: string;
  week?: string;
  fixture?: string;
}): Promise<BoletimDoc> {
  const qs = new URLSearchParams();
  if (params?.agent) qs.set('agent', params.agent);
  if (params?.week) qs.set('week', params.week);
  if (params?.fixture) qs.set('fixture', params.fixture);
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  const res = await fetch(`/api/boletim${suffix}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`Não foi possível carregar o boletim (${res.status}).`);
  return (await res.json()) as BoletimDoc;
}

export async function fetchBlindReviewItem(itemId: string): Promise<BlindReviewItem> {
  const res = await fetch(`/api/review/${encodeURIComponent(itemId)}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`Não foi possível carregar a conversa de revisão (${res.status}).`);
  return (await res.json()) as BlindReviewItem;
}
