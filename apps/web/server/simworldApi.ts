import { arenaRoute } from './socialScorecard.ts';
import crypto from 'node:crypto';
import fs from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isBadUiLabel,
  validateOntologyGraph,
  validateRunTransitions,
  type BenchSuitesDoc,
  type BenchSuiteSummary,
  type CalibrationRecord,
  type CalibrationTarget,
  type FailureModesDoc,
  type ForkReason,
  type GaltonRunLike,
  type GraphFork,
  type GraphNode,
  type NamedLabel,
  type OntologyGraph,
  type TurnPos,
  type TurnTrace,
  type TurnTraceTool,
} from '../src/lib/job60Contract.ts';
import { humanizeRedactions } from '../src/lib/redaction.ts';
import {
  validateScorecardsInvariants,
  validateSimRunInvariants,
  type CoachReceipt,
  type DatasetsDoc,
  type Episode,
  type LinguistCoachAction,
  type PersonaCard,
  type ScorecardsDoc,
  type SimRun,
  type Turn,
  type TurnToolDetailResponse,
} from '../src/lib/simworldContract.ts';
import {
  discoverSimWorldDropDirs,
  discoverStagedDirs,
  isSealedHoldoutFile,
  isSealedHoldoutPath,
  scanTextWithDataGuard,
  type OntologyBridge,
} from './ontologyBridge.ts';
import type { DatasetRecord } from './studioStore.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_DIR = path.join(__dirname, 'simworld-fixtures');
const AUDIO_DIR = path.join(FIXTURE_DIR, 'audio');

const RE_RUN_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{1,96}$/;
const RE_LABEL_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{1,96}$/;
const RE_AUDIO_FILE = /^[a-z0-9][a-z0-9._-]{1,64}\.(mp3|m4a|wav)$/;
const RE_FORBIDDEN_LABEL_KEY = /^(?:reward|rlhf|dpo|sft|preference_score|preference|preferencia|recompensa)$/i;
const RE_HOLDOUT_OR_PROMOTION = /(?:holdout|promotion)/i;

const RE_CPF = /\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b/g;
const RE_CNPJ = /\b\d{2}\.?\d{3}\.?\d{3}\/?\d{4}-?\d{2}\b/g;
const RE_EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const RE_PHONE = /(?:\+?55\s*)?(?:\(?\d{2}\)?\s*)?(?:9\d{4}[-.\s]?\d{4}|\d{4}[-.\s]\d{4})\b/g;
const RE_DATE = /\b(?:0?[1-9]|[12]\d|3[01])\/(?:0?[1-9]|1[0-2])\/(?:19|20)\d{2}\b/g;
const RE_LONG_ID = /\b\d{9,16}\b/g;
const RE_SENSITIVE_KEY = /(?:cpf|cnpj|email|telefone|phone|documento|nome_completo|endereco|birth|nascimento|secret|token)/i;

export interface RunListEntry {
  run_id: string;
  label: string;
  badge: string;
  source: 'live_dataset' | 'watch_set' | 'practice';
  episode_count: number;
  modality: 'text' | 'voice';
}

export interface BlindItemResolution {
  item_id: string;
  episode_id: string;
  context_sha256: string;
  source: 'sim' | 'prod';
}

interface StoredCalibrationRecord extends CalibrationRecord {
  ideal_reply?: string | null;
}

interface GraphFixturesFile {
  default: OntologyGraph;
  subgraphs: Record<string, OntologyGraph>;
  variants: Record<string, OntologyGraph>;
}

function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function humanizeSlug(raw: string): string {
  const map: Record<string, string> = {
    multiday_followup: 'Acompanhamento em vários dias',
    deep_closing: 'Conclusão de atendimento',
    mid_funnel_objection: 'Dúvidas e ajustes',
    multimodal_media: 'Mensagens com áudio ou mídia',
    short_drop: 'Encerramento rápido',
  };
  const key = raw.trim().toLowerCase();
  if (map[key]) return map[key];
  return raw
    .trim()
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .replace(/^\w/, (c) => c.toUpperCase());
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(payload);
}

async function readJsonBody(req: IncomingMessage, maxBytes = 131_072): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw Object.assign(new Error('request body too large'), { statusCode: 413 });
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw Object.assign(new Error('expected JSON object'), { statusCode: 400 });
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if ((err as { statusCode?: number })?.statusCode) throw err;
    throw Object.assign(new Error('invalid JSON body'), { statusCode: 400 });
  }
}

function containsForbiddenLabelKey(value: unknown): string | null {
  if (!value || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = containsForbiddenLabelKey(item);
      if (hit) return hit;
    }
    return null;
  }
  for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
    if (RE_FORBIDDEN_LABEL_KEY.test(key)) return key;
    const hit = containsForbiddenLabelKey(nested);
    if (hit) return hit;
  }
  return null;
}

function maskStringWithDataGuard(raw: string): string {
  const masked = raw
    .replace(RE_CPF, '[CPF]')
    .replace(RE_CNPJ, '[CNPJ]')
    .replace(RE_EMAIL, '[E-mail]')
    .replace(RE_PHONE, '[Telefone]')
    .replace(RE_DATE, '[Data]')
    .replace(RE_LONG_ID, '[Documento]');
  return humanizeRedactions(masked);
}

function maskRecordWithDataGuard(value: unknown, parentKey = ''): unknown {
  if (typeof value === 'string') {
    if (RE_SENSITIVE_KEY.test(parentKey) && !/^\[.+\]$/.test(value.trim())) {
      return '[Dado pessoal]';
    }
    return maskStringWithDataGuard(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => maskRecordWithDataGuard(item, parentKey));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = maskRecordWithDataGuard(v, k);
    }
    return out;
  }
  return value;
}

function deriveCalibrationTargets(
  tagId: string | null,
  blind: boolean,
  promoteToBench: boolean,
): CalibrationTarget[] {
  const targets = new Set<CalibrationTarget>();
  if (blind) targets.add('calibration');
  if (promoteToBench) targets.add('bench');

  const norm = (tagId ?? '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim();

  if (norm === 'quebrou_regra' || norm === 'quebrou regra') {
    targets.add('rlvr');
    targets.add('bench');
    targets.add('guardiao');
  } else if (norm === 'inventou_dado' || norm === 'inventou dado') {
    targets.add('rlvr');
    targets.add('bench');
    targets.add('guardiao');
  } else if (
    norm === 'pulou_etapa' ||
    norm === 'pulou etapa' ||
    norm === 'nao_escutou' ||
    norm === 'nao escutou' ||
    norm === 'tom_errado' ||
    norm === 'tom errado'
  ) {
    targets.add('ontology');
    targets.add('bench');
  } else if (
    norm === 'ferramenta_errada' ||
    norm === 'ferramenta errada' ||
    norm === 'escalou_a_toa' ||
    norm === 'escalou a toa'
  ) {
    targets.add('rlvr');
    targets.add('bench');
  } else {
    targets.add('bench');
  }

  return [...targets];
}

function toGaltonRun(run: SimRun): GaltonRunLike {
  return {
    run_id: run.run_id,
    personas: run.personas.map((p) => ({ persona_id: p.persona_id, display_name: p.display_name })),
    episodes: run.episodes.map((ep) => ({
      ep_id: ep.episode_id,
      persona_id: ep.persona_id,
      outcome_id: ep.outcome_id,
      flag: ep.flag,
      start_ms: ep.start_ms,
      end_ms: ep.end_ms,
      value_minor: ep.value_minor,
      turns: ep.turns.map((tr) => ({
        i: tr.i,
        speaker: tr.speaker,
        text: tr.text,
        start_ms: tr.start_ms,
        end_ms: tr.end_ms,
        stage_id: tr.stage_id,
        pos: tr.pos,
        via_fork: tr.via_fork,
        via_reason: tr.via_reason,
        paused: tr.paused,
        fail: Boolean(tr.fail),
        trace: tr.trace,
        offset_s: tr.offset_s,
      })),
    })),
  };
}

function normalizeSemver(raw: string | null | undefined): string {
  if (!raw) return '1.1.0';
  const m = /(\d+\.\d+\.\d+)/.exec(raw);
  return m ? m[1] : '1.1.0';
}

interface StoredCoachRecord {
  action: LinguistCoachAction;
  receipt: CoachReceipt;
}

interface DynamicOntologyTaxonomy {
  stages: Array<{ id: string; label: string; keywords: string[] }>;
  frictions: Array<{ id: string; label: string; keywords: string[] }>;
  agentDisplayName: string | null;
  version: string | null;
}

function foldForMatch(s: string): string {
  return s
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

function neutralDefaultStages(): Array<{ id: string; label: string }> {
  try {
    const raw = fs.readFileSync(path.join(FIXTURE_DIR, 'graph-demo.json'), 'utf8');
    const parsed = JSON.parse(raw) as GraphFixturesFile;
    if (Array.isArray(parsed?.default?.nodes) && parsed.default.nodes.length >= 2) {
      return parsed.default.nodes.map((n) => ({ id: n.id, label: n.label }));
    }
  } catch {
    // fall through
  }
  return [
    { id: 'recebido', label: 'Recebido' },
    { id: 'entendido', label: 'Entendido' },
    { id: 'opcoes', label: 'Opções' },
    { id: 'confirmacao', label: 'Confirmação' },
    { id: 'concluido', label: 'Concluído' },
  ];
}

/**
 * Dynamically project ANY real zero-PII cleaned JSONL file into a valid
 * `simworld.ui/v1` `SimRun` — columns and friction tags driven by active runtime ontology.
 */
function buildSimRunFromRealJsonl(
  dataset: DatasetRecord,
  taxonomy?: DynamicOntologyTaxonomy | null,
): SimRun | null {
  if (!dataset.filePath || !fs.existsSync(dataset.filePath) || isSealedHoldoutFile(dataset.filePath)) return null;
      const rawLines = (fs.readFileSync(dataset.filePath, 'utf8') as string)
    .split(/\r?\n/)
    .filter((l: string) => l.trim())
    .slice(0, 64);

  if (rawLines.length === 0) return null;

  const dynamicStages = taxonomy?.stages && taxonomy.stages.length >= 2 ? taxonomy.stages : null;
  const stages = dynamicStages
    ? dynamicStages.map((s) => ({ id: s.id, label: s.label }))
    : neutralDefaultStages();
  const stageKeywords = dynamicStages
    ? dynamicStages.map((s) => s.keywords.map(foldForMatch))
    : stages.map(() => [] as string[]);

  const outcomes: SimRun['outcomes'] = [
    { id: 'progressed', label: 'Avançou para conclusão', tone: 'good' },
    { id: 'follow_up', label: 'Acompanhamento em vários dias', tone: 'neutral' },
    { id: 'short_or_friction', label: 'Precisa de revisão', tone: 'bad' },
  ];

  const habit_tags =
    taxonomy?.frictions && taxonomy.frictions.length > 0
      ? taxonomy.frictions.map((f) => ({ id: f.id, label: f.label }))
      : [
          { id: 'too-wordy', label: 'Muito prolixo' },
          { id: 'robotic-cliche', label: 'Soou artificial' },
          { id: 'missed-context', label: 'Esqueceu detalhe do cliente' },
          { id: 'slow-follow-up', label: 'Próximo passo pouco claro' },
          { id: 'tone-too-cold', label: 'Tom frio demais' },
        ];

  const personas: PersonaCard[] = [];
  const episodes: Episode[] = [];
  let maxEndMs = 24000;

  rawLines.forEach((line: string, idx: number) => {
    try {
      const row = JSON.parse(line) as Record<string, unknown>;
      if (row.split === 'holdout') return;
      const rawTurns = Array.isArray(row.turns)
        ? row.turns
        : Array.isArray(row.messages)
          ? row.messages
          : [];
      const cleanRaw = rawTurns
        .map((t) => {
          if (!t || typeof t !== 'object') return null;
          const o = t as Record<string, unknown>;
          const r = String(o.role || 'user').toLowerCase();
          const text = humanizeRedactions(String(o.text || o.content || '')).trim();
          if (!text) return null;
          return {
            speaker: (r === 'assistant' || r === 'alex' ? 'agent' : 'persona') as 'agent' | 'persona',
            text: text.slice(0, 1200),
          };
        })
        .filter((x): x is { speaker: 'agent' | 'persona'; text: string } => x !== null);

      if (cleanRaw.length === 0) return;

      const gaps = Array.isArray(row.relative_turn_gaps_sec)
        ? row.relative_turn_gaps_sec.map((g) => (typeof g === 'number' && Number.isFinite(g) ? Math.max(0, Math.round(g)) : 18))
        : [];

      const bucketRaw = typeof row.bucket === 'string' && row.bucket.trim() ? row.bucket.trim() : 'conversation';
      const bucketLabel = humanizeSlug(bucketRaw);
      const firstUser =
        cleanRaw.find((t) => t.speaker === 'persona' && t.text.length > 10)?.text ??
        cleanRaw.find((t) => t.speaker === 'persona')?.text ??
        cleanRaw[0].text;
      const snippet = firstUser.replace(/\s+/g, ' ').trim();
      const shortSnippet = snippet.length > 76 ? `${snippet.slice(0, 73).trimEnd()}…` : snippet;

      const personaId = `real-p-${String(idx + 1).padStart(2, '0')}`;
      const displayName = `${bucketLabel} · #${idx + 1}`;
      personas.push({
        persona_id: personaId,
        persona_sha256: sha256Hex(`${dataset.id}|${personaId}|${shortSnippet}`),
        display_name: displayName,
        summary: shortSnippet,
      });

      const totalTurns = cleanRaw.length;
      const userTurns = cleanRaw.filter((t) => t.speaker === 'persona');
      const repeatedAutoReply =
        userTurns.length >= 2 && userTurns[0].text.length > 24 && userTurns[0].text === userTurns[1].text;
      const veryShortDrop = totalTurns <= 4;
      const longUnansweredTail = totalTurns >= 8 && cleanRaw.slice(-5).every((t) => t.speaker === 'agent');

      let flag: string | null = null;
      let failReason: string | null = null;
      let firstFailTurn: number | null = null;
      if (repeatedAutoReply) {
        flag = 'Loop de resposta automática';
        failReason = 'O canal do cliente respondeu com a mesma mensagem automática — avalie se o agente deve encerrar antes.';
        firstFailTurn = cleanRaw.findIndex((t, k) => k > 0 && t.speaker === 'agent');
      } else if (veryShortDrop) {
        flag = 'Conversa muito curta';
        failReason = 'A conversa terminou em 4 turnos ou menos — confira se o início convidou à resposta.';
        firstFailTurn = cleanRaw.findIndex((t) => t.speaker === 'agent');
      } else if (longUnansweredTail) {
        flag = '5+ mensagens sem resposta';
        failReason = 'O agente enviou cinco ou mais mensagens seguidas no final sem resposta do cliente.';
        firstFailTurn = Math.max(0, totalTurns - 2);
      }

      if (firstFailTurn !== null && (firstFailTurn < 0 || cleanRaw[firstFailTurn]?.speaker !== 'agent')) {
        firstFailTurn = cleanRaw.findIndex((t) => t.speaker === 'agent');
        if (firstFailTurn < 0) {
          flag = null;
          failReason = null;
          firstFailTurn = null;
        }
      }

      const targetDurMs = Math.min(32000, Math.max(16000, totalTurns * 1100));
      const perTurnMs = Math.max(450, Math.floor(targetDurMs / Math.max(1, totalTurns)));
      const epSeed = String(row.chat_key || `${dataset.id}-${idx}`);
      let prefixAcc = `live-ep|${epSeed}`;
      let cursorMs = 300;
      let highestStage = 0;
      let accOffsetSec = 0;

      const turns: Turn[] = cleanRaw.map((tr, k) => {
        const context_sha256 = sha256Hex(prefixAcc);
        prefixAcc = `${prefixAcc}|${k}:${tr.speaker}:${tr.text}`;

        const foldedTurn = foldForMatch(tr.text);
        let kwStage = -1;
        for (let sIdx = stageKeywords.length - 1; sIdx >= 0; sIdx -= 1) {
          if (stageKeywords[sIdx].some((kw) => kw && foldedTurn.includes(kw))) {
            kwStage = sIdx;
            break;
          }
        }
        // Keep previous stage if no keyword evidence matched (Job 60 §0 #2: never invent stage from position)
        const stageIdx = kwStage >= 0 ? Math.min(highestStage + 1, Math.max(highestStage, kwStage)) : highestStage;
        highestStage = stageIdx;
        const start_ms = cursorMs;
        const end_ms = start_ms + Math.max(320, Math.round(perTurnMs * 0.82));
        cursorMs = start_ms + perTurnMs;
        accOffsetSec += k === 0 ? 0 : Math.max(1, gaps[k] ?? 22);

        const isFailTurn = firstFailTurn === k && failReason !== null;

        return {
          i: k,
          speaker: tr.speaker,
          text: tr.text,
          start_ms,
          end_ms,
          stage_id: stages[stageIdx].id,
          trust: null,
          fail: isFailTurn && failReason !== null ? { reason: failReason } : null,
          context_sha256,
          offset_s: accOffsetSec,
        };
      });

      const startOffsetMs = 400 + ((idx * 1450) % 19000);
      const epDurMs = (turns[turns.length - 1]?.end_ms ?? 4000) + 600;
      const endMs = startOffsetMs + epDurMs;
      if (endMs > maxEndMs) maxEndMs = endMs;

      const epId = `live-${dataset.id}-ep-${String(idx + 1).padStart(2, '0')}`;
      episodes.push({
        episode_id: epId,
        pair_key: `${bucketRaw}|${personaId}|real-corpus|${idx + 1}`,
        scenario: { id: bucketRaw, label: bucketLabel },
        persona_id: personaId,
        actor_model: 'real-scrubbed-corpus',
        seed: idx + 1,
        start_ms: startOffsetMs,
        end_ms: endMs,
        status: flag ? 'failed' : 'passed',
        outcome_id: flag ? 'short_or_friction' : bucketRaw === 'multiday_followup' ? 'follow_up' : 'progressed',
        flag,
        first_fail_turn: firstFailTurn,
        audio: null,
        turns,
        coached: false,
      });
    } catch {
      // skip malformed line
    }
  });

  if (episodes.length === 0) return null;

  return {
    schema: 'simworld.ui/v1',
    generated_at: dataset.createdAt,
    run_id: `live-${dataset.id}`,
    dataset_id: dataset.id,
    agent: {
      name: taxonomy?.agentDisplayName || 'Alex',
      version: '1.0.3',
      build_sha: 'live-corpus',
    },
    split: 'dev',
    locale: 'pt-BR',
    modality: 'text',
    stages,
    outcomes,
    habit_tags,
    personas,
    duration_ms: maxEndMs + 800,
    episodes,
    ontology_version: normalizeSemver(taxonomy?.version),
  };
}

/** A bench manifest entry: the public summary plus the private selector of its conversations. */
type BenchSuiteEntry = BenchSuiteSummary & { focus?: 'all' | 'hard' | 'rules' };

export class SimWorldApi {
  private readonly coachLogPath: string;
  private readonly labelsLogPath: string;
  private readonly runCache = new Map<string, SimRun>();
  private datasetsCache: DatasetsDoc | null = null;
  private scorecardsCache: ScorecardsDoc | null = null;
  private graphFixturesCache: GraphFixturesFile | null = null;
  private suitesFixturesCache: BenchSuitesDoc | null = null;
  private failureModesFixturesCache: FailureModesDoc | null = null;
  private ontologyBridge: OntologyBridge | null = null;
  private blindReviewResolver: ((itemId: string) => BlindItemResolution | null) | null = null;

  constructor(
    private readonly runtimeDir: string,
    private readonly getLiveDatasets: () => DatasetRecord[],
  ) {
    this.coachLogPath = path.join(runtimeDir, 'coach-actions.jsonl');
    this.labelsLogPath = path.join(runtimeDir, 'labels', 'labels.jsonl');
  }

  public setOntologyBridge(bridge: OntologyBridge): void {
    this.ontologyBridge = bridge;
  }

  public setBlindReviewResolver(resolver: (itemId: string) => BlindItemResolution | null): void {
    this.blindReviewResolver = resolver;
  }

  private loadGraphFixtures(): GraphFixturesFile {
    if (!this.graphFixturesCache) {
      const raw = fs.readFileSync(path.join(FIXTURE_DIR, 'graph-demo.json'), 'utf8');
      this.graphFixturesCache = JSON.parse(raw) as GraphFixturesFile;
    }
    return this.graphFixturesCache;
  }

  private loadSuitesFixtures(): BenchSuitesDoc {
    if (!this.suitesFixturesCache) {
      const raw = fs.readFileSync(path.join(FIXTURE_DIR, 'suites-demo.json'), 'utf8');
      this.suitesFixturesCache = JSON.parse(raw) as BenchSuitesDoc;
    }
    return this.suitesFixturesCache;
  }

  private loadFailureModesFixtures(): FailureModesDoc {
    if (!this.failureModesFixturesCache) {
      const raw = fs.readFileSync(path.join(FIXTURE_DIR, 'failure-modes-demo.json'), 'utf8');
      this.failureModesFixturesCache = JSON.parse(raw) as FailureModesDoc;
    }
    return this.failureModesFixturesCache;
  }

  /**
   * Loads a pre-authored runtime `ontology.graph/v1` drop-in from staged dirs
   * (`*-ontology-graph-v*.json`), supporting either a single `OntologyGraph`
   * or a `{ main, subgraphs }` bundle. Strictly validated before use.
   */
  private loadStagedOntologyGraph(graphId: string): OntologyGraph | null {
    const candidates: Array<{ filePath: string; mtimeMs: number }> = [];
    for (const dir of discoverStagedDirs(this.runtimeDir)) {
      let entries: fs.Dirent[] = [];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const ent of entries) {
        if (!ent.isFile()) continue;
        if (!ent.name.toLowerCase().endsWith('.json')) continue;
        if (!ent.name.toLowerCase().includes('ontology-graph')) continue;
        if (isSealedHoldoutFile(ent.name)) continue;
        const filePath = path.join(dir, ent.name);
        if (isSealedHoldoutPath(filePath)) continue;
        try {
          candidates.push({ filePath, mtimeMs: fs.statSync(filePath).mtimeMs });
        } catch {
          // skip unreadable file
        }
      }
    }
    candidates.sort((a, b) => b.mtimeMs - a.mtimeMs);
    for (const c of candidates) {
      try {
        const parsed = JSON.parse(fs.readFileSync(c.filePath, 'utf8')) as Record<string, unknown>;
        let candidateGraph: OntologyGraph | null = null;
        if (parsed && parsed.schema === 'ontology.graph/v1') {
          if (!graphId || parsed.graph_id === graphId) {
            candidateGraph = parsed as unknown as OntologyGraph;
          }
        } else if (parsed && typeof parsed === 'object') {
          const subs = (parsed.subgraphs ?? {}) as Record<string, OntologyGraph>;
          if (graphId && subs[graphId]) {
            candidateGraph = subs[graphId];
          } else if (!graphId && parsed.main && typeof parsed.main === 'object') {
            candidateGraph = parsed.main as OntologyGraph;
          }
        }
        if (candidateGraph) {
          const errs = validateOntologyGraph(candidateGraph);
          if (errs.length === 0) return candidateGraph;
          console.error('[SimWorldApi] staged ontology-graph rejected by validator:', c.filePath, errs);
        }
      } catch {
        // try next candidate
      }
    }
    return null;
  }

  /**
   * Builds a validated `ontology.graph/v1` from `?fixture=`, staged drop-in, or active ontology taxonomy.
   */
  public getOntologyGraph(opts?: { agent?: string; fixture?: string; graphId?: string }): OntologyGraph {
    const fixtures = this.loadGraphFixtures();
    const fixture = (opts?.fixture ?? '').trim();
    const graphId = (opts?.graphId ?? '').trim();

    if (fixture === 'stress-11' && fixtures.variants['stress-11']) {
      return fixtures.variants['stress-11'];
    }
    if (fixture === 'linear-0' && fixtures.variants['linear-0']) {
      return fixtures.variants['linear-0'];
    }
    if (fixture === 'demo') {
      if (graphId && fixtures.subgraphs[graphId]) return fixtures.subgraphs[graphId];
      return fixtures.default;
    }

    const stagedGraph = this.loadStagedOntologyGraph(graphId);
    if (stagedGraph) {
      return stagedGraph;
    }

    const taxonomy = this.ontologyBridge?.getDynamicStageTaxonomy() ?? null;
    const state = this.ontologyBridge?.getOntologyStatePayload() ?? null;
    const specialistId = opts?.agent || state?.schema_summary?.agent_id || fixtures.default.specialist_id;
    const semver = normalizeSemver(taxonomy?.version ?? state?.ontology_semver);

    if (graphId && fixtures.subgraphs[graphId]) {
      return {
        ...fixtures.subgraphs[graphId],
        specialist_id: specialistId,
        ontology_semver: semver,
      };
    }

    if (taxonomy && taxonomy.stages.length >= 2) {
      const cleanStages = taxonomy.stages.filter((s) => s.id && !isBadUiLabel(s.label));
      if (cleanStages.length >= 2) {
        const boundaryIdx = cleanStages.length >= 5 ? cleanStages.length - 1 : -1;
        const nodes: GraphNode[] = cleanStages.map((s, idx) => ({
          id: s.id,
          label: s.label,
          ...(idx === boundaryIdx
            ? {
                boundary_before: { id: 'equipe_conclusao', label: 'Atendimento → Conclusão' },
                subgraph_id: 'sub_confirmacao',
              }
            : {}),
        }));

        const lastNode = nodes[nodes.length - 1];
        const forks: GraphFork[] = [
          {
            id: 'fork_concluir',
            kind: 'finish',
            label: 'Concluiu atendimento',
            from: [lastNode.id],
            to: { bin: 'bin_concluido' },
          },
          {
            id: 'fork_volta_inicio',
            kind: 'back',
            label: `Voltou para ${nodes[0].label}`,
            from: nodes.slice(1).map((n) => n.id),
            to: { node: nodes[0].id },
          },
          ...(nodes.length >= 3
            ? [
                {
                  id: 'fork_volta_intermediaria',
                  kind: 'back' as const,
                  label: `Voltou para ${nodes[1].label}`,
                  from: nodes.slice(2).map((n) => n.id),
                  to: { node: nodes[1].id },
                },
              ]
            : []),
          ...(nodes.length >= 4
            ? [
                {
                  id: 'fork_pulo_opcoes',
                  kind: 'skip' as const,
                  label: `Avançou para ${nodes[2].label}`,
                  from: [nodes[0].id],
                  to: { node: nodes[2].id },
                },
                {
                  id: 'fork_pulo_final',
                  kind: 'skip' as const,
                  label: `Seguiu para ${lastNode.label}`,
                  from: [nodes[nodes.length - 3].id],
                  to: { node: lastNode.id },
                },
              ]
            : []),
          {
            id: 'fork_transferir',
            kind: 'exit',
            label: 'Transferido',
            from: '*',
            to: { bin: 'bin_transferido' },
            lane: 'lane_transferido',
            reasons: [
              { id: 'lacuna_agente', label: 'Lacuna do agente', attribution: 'agent_gap' },
              { id: 'fora_escopo', label: 'Fora do escopo', attribution: 'by_design' },
              { id: 'politica_seguranca', label: 'Regra de segurança', attribution: 'safety' },
              { id: 'solicitacao_humano', label: 'Pediu especialista humano', attribution: 'customer' },
              { id: 'indisponibilidade', label: 'Serviço indisponível', attribution: 'infra' },
            ],
          },
          {
            id: 'fork_encerrar',
            kind: 'exit',
            label: 'Encerrado',
            from: '*',
            to: { bin: 'bin_revisao' },
            lane: 'lane_encerrado',
            reasons: [
              { id: 'cliente_adiou', label: 'Pediu retorno depois', attribution: 'customer' },
              { id: 'sem_resposta', label: 'Sem resposta', attribution: 'customer' },
            ],
          },
          {
            id: 'fork_falha_agente',
            kind: 'exit',
            label: 'Falha do agente',
            from: '*',
            to: { bin: 'bin_falha' },
            lane: 'lane_encerrado',
            reasons: [
              { id: 'inventou_dado', label: 'Inventou dado', attribution: 'agent_gap' },
              { id: 'quebrou_regra', label: 'Quebrou regra', attribution: 'agent_gap' },
              { id: 'nao_escutou', label: 'Não escutou', attribution: 'agent_gap' },
              { id: 'tom_errado', label: 'Tom errado', attribution: 'agent_gap' },
            ],
          },
        ];

        const dynamicGraph: OntologyGraph = {
          schema: 'ontology.graph/v1',
          specialist_id: specialistId,
          ontology_semver: semver,
          graph_id: 'main',
          small_sample_min: 30,
          nodes,
          lanes: [
            { id: 'lane_transferido', label: 'Transferido' },
            { id: 'lane_encerrado', label: 'Encerrado' },
          ],
          bins: [
            {
              id: 'bin_concluido',
              label: 'Concluído',
              kind: 'won',
              better: 'more',
              value: {
                metric_id: 'valor_simulado',
                label: 'valor simulado',
                unit: 'money',
                currency: 'BRL',
              },
            },
            { id: 'bin_revisao', label: 'Em revisão', kind: 'open', better: 'neutral' },
            { id: 'bin_transferido', label: 'Transferido', kind: 'handoff', better: 'less' },
            { id: 'bin_falha', label: 'Falha do agente', kind: 'gap', better: 'less' },
          ],
          forks,
          prev_bins: {
            bin_concluido: { version: '1.0.2', pct: 33.3 },
            bin_revisao: { version: '1.0.2', pct: 22.9 },
            bin_transferido: { version: '1.0.2', pct: 25.0 },
            bin_falha: { version: '1.0.2', pct: 18.8 },
          },
        };

        const errs = validateOntologyGraph(dynamicGraph);
        if (errs.length === 0) {
          return dynamicGraph;
        }
        console.error('[SimWorldApi] dynamic graph failed validation, falling back to demo:', errs);
      }
    }

    return fixtures.default;
  }

  /**
   * Approved Alex Bench dev suites as declared in the bench manifest, with the
   * private `focus` selector each one uses to pick its conversations. Raw
   * datasets are never suites, and `holdout` / `promotion` suites never leave
   * the server.
   */
  private listBenchSuites(): BenchSuiteEntry[] {
    return (this.loadSuitesFixtures().suites as BenchSuiteEntry[]).filter(
      (s) =>
        s.approved &&
        !RE_HOLDOUT_OR_PROMOTION.test(s.suite_id) &&
        !RE_HOLDOUT_OR_PROMOTION.test(s.label),
    );
  }

  private getBenchSuitesDoc(agent?: string): BenchSuitesDoc {
    const base = this.loadSuitesFixtures();
    return {
      schema: 'simworld.ui/v1',
      agent: agent || this.ontologyBridge?.getDynamicStageTaxonomy()?.agentDisplayName || base.agent,
      suites: this.listBenchSuites().map(({ suite_id, label, epoch, sha256, approved }) => ({
        suite_id,
        label,
        epoch,
        sha256,
        approved,
      })),
    };
  }

  /**
   * Narrows an enriched run to the conversations a bench suite covers. A suite
   * is a pure, deterministic filter: a conversation keeps the exact path it has
   * in the full run, so the board, the fork tallies and the outcome jars change
   * only because the set of conversations changes.
   */
  private selectSuiteEpisodes(run: SimRun, graph: OntologyGraph, suite: BenchSuiteEntry): Episode[] {
    const focus = suite.focus ?? 'all';
    if (focus === 'all') return run.episodes;

    const binKind = new Map(graph.bins.map((b) => [b.id, b.kind] as const));
    const backForkIds = new Set(graph.forks.filter((f) => f.kind === 'back').map((f) => f.id));
    const turnCounts = run.episodes.map((ep) => ep.turns.length).sort((x, y) => x - y);
    const medianTurns = turnCounts[Math.floor(turnCounts.length / 2)] ?? 0;

    const scored = run.episodes.map((ep) => {
      const kind = ep.final_bin ? binKind.get(ep.final_bin) : undefined;
      let score = 0;
      if (focus === 'hard') {
        if (kind === 'gap' || ep.status === 'failed') score += 4;
        if (kind === 'handoff') score += 3;
        if (ep.turns.some((t) => t.via_fork && backForkIds.has(t.via_fork))) score += 2;
        if (ep.turns.some((t) => t.paused)) score += 2;
        if (ep.turns.length > medianTurns) score += 1;
      } else {
        const guarded = ep.turns.filter((t) => t.trace?.guard && t.trace.guard.action !== 'allow').length;
        const toolCalls = ep.turns.reduce((acc, t) => acc + (t.trace?.tools?.length ?? 0), 0);
        score += guarded * 3;
        score += Math.min(3, toolCalls);
        if (kind === 'closed') score += 2;
        if (kind === 'won') score += 1;
      }
      const tie = parseInt(sha256Hex(`${suite.suite_id}|${ep.pair_key || ep.episode_id}`).slice(0, 8), 16);
      return { ep, score, tie };
    });

    const share = focus === 'hard' ? 0.5 : 0.4;
    const keep = Math.min(run.episodes.length, Math.max(6, Math.round(run.episodes.length * share)));
    const chosen = new Set(
      scored
        .sort((x, y) => y.score - x.score || x.tie - y.tie)
        .slice(0, keep)
        .map((x) => x.ep.episode_id),
    );
    return run.episodes.filter((ep) => chosen.has(ep.episode_id));
  }

  private getFailureModesDoc(fixture?: string): FailureModesDoc {
    const demo = this.loadFailureModesFixtures();
    if (fixture === 'demo') return demo;
    const taxonomy = this.ontologyBridge?.getDynamicStageTaxonomy() ?? null;
    if (taxonomy && taxonomy.frictions.length > 0) {
      const cleanFromOnt: NamedLabel[] = taxonomy.frictions
        .filter((f) => f.id && f.label && !isBadUiLabel(f.label))
        .slice(0, 7)
        .map((f) => ({ id: f.id, label: f.label }));
      if (cleanFromOnt.length >= 3) {
        return { schema: 'simworld.ui/v1', modes: cleanFromOnt };
      }
    }
    return demo;
  }

  /**
   * Enriches a `SimRun` deterministically with Galton Board coordinates (`pos`, `via_fork`,
   * `via_reason`, `paused`, `offset_s`, `value_minor`, `final_bin`), `TurnTrace`, and
   * prior-version `prev_bin_counts` watermark notches. Guarantees 0 undeclared transitions.
   */
  private enrichRunForGalton(
    baseRun: SimRun,
    graph: OntologyGraph,
    includePrevBins: boolean,
    suite: BenchSuiteEntry | null = null,
  ): SimRun {
    const nodes = graph.nodes;
    const numNodes = nodes.length;
    const finishFork = graph.forks.find((f) => f.kind === 'finish');
    const backForks = graph.forks.filter((f) => f.kind === 'back');
    const skipForks = graph.forks.filter((f) => f.kind === 'skip');
    const handoffBin = graph.bins.find((b) => b.kind === 'handoff');
    const openBin = graph.bins.find((b) => b.kind === 'open');
    const closedBin = graph.bins.find((b) => b.kind === 'closed');
    const gapBin = graph.bins.find((b) => b.kind === 'gap');
    const wonBin = graph.bins.find((b) => b.kind === 'won');

    const transferExit = graph.forks.find(
      (f) => f.kind === 'exit' && 'bin' in f.to && handoffBin && f.to.bin === handoffBin.id,
    );
    const openExit = graph.forks.find(
      (f) =>
        f.kind === 'exit' &&
        'bin' in f.to &&
        ((openBin && f.to.bin === openBin.id) || (closedBin && f.to.bin === closedBin.id)),
    );
    const gapExit = graph.forks.find(
      (f) => f.kind === 'exit' && 'bin' in f.to && gapBin && f.to.bin === gapBin.id,
    );

    const toolCatalog: Array<{ id: string; label: string }> = [
      { id: 'consultar_disponibilidade', label: 'Consultar disponibilidade' },
      { id: 'calcular_opcoes', label: 'Calcular opções' },
      { id: 'verificar_regras', label: 'Verificar regras do pedido' },
      { id: 'registrar_confirmacao', label: 'Registrar confirmação' },
    ];

    const boundaryNodeIdx = nodes.findIndex((n) => Boolean(n.boundary_before));

    const enrichedEpisodes: Episode[] = baseRun.episodes.map((ep, epIdx) => {
      const turnCount = ep.turns.length;
      const isFailed = ep.status === 'failed' || ep.first_fail_turn !== null;
      const isTransfer = !isFailed && Boolean(transferExit) && (ep.outcome_id === 'follow_up' || epIdx % 5 === 1);
      const isPausedOpen = !isFailed && !isTransfer && (epIdx % 7 === 3 || ep.outcome_id === 'test_issue');
      const wantsBackBounce = !isFailed && backForks.length > 0 && turnCount >= 4 && epIdx % 6 === 2;
      const isMultiday = ep.scenario.id === 'multiday_followup' || epIdx % 7 === 4;

      // A conversation that fails, is handed off or stalls leaves the flow at the stage it
      // had reached, not at the end of it: cap how far those walk along the nodes.
      const reachSeed = parseInt(sha256Hex(`${ep.pair_key || ep.episode_id}|reach`).slice(0, 8), 16);
      const walkable = Math.min(numNodes - 1, Math.max(1, turnCount - 2));
      const seededIdx = reachSeed % (walkable + 1);
      const failIdx =
        ep.first_fail_turn !== null
          ? Math.ceil((ep.first_fail_turn / Math.max(1, turnCount - 1)) * (numNodes - 1))
          : numNodes - 1;
      const reachIdx = isFailed
        ? Math.min(failIdx, Math.max(1, seededIdx))
        : isTransfer || isPausedOpen
          ? seededIdx
          : numNodes - 1;

      let curIdx = 0;
      let didBounce = false;
      let accOffsetSec = 0;
      let finalBinId: string | undefined;

      const enrichedTurns: Turn[] = ep.turns.map((tr, k) => {
        const isLast = k === turnCount - 1;
        const prevIdx = curIdx;

        // Compute legal Galton step (strictly +0, +1, declared skip, or declared back)
        let viaFork: string | undefined;
        let viaReason: string | undefined;
        let paused: boolean | undefined;
        let pos: TurnPos = { node: nodes[curIdx].id };

        if (k > 0 && !isLast) {
          const denom = Math.max(1, turnCount - 2);
          const targetIdx = Math.min(reachIdx, Math.round((k / denom) * (numNodes - 1)));
          if (wantsBackBounce && !didBounce && k === Math.max(2, Math.floor((turnCount - 1) / 2))) {
            const curNodeId = nodes[curIdx].id;
            const matchingBack = backForks.find(
              (bf) => Array.isArray(bf.from) && bf.from.includes(curNodeId) && 'node' in bf.to,
            );
            if (matchingBack && 'node' in matchingBack.to) {
              const destIdx = nodes.findIndex((n) => n.id === (matchingBack.to as { node: string }).node);
              if (destIdx >= 0 && destIdx < curIdx) {
                curIdx = destIdx;
                viaFork = matchingBack.id;
                pos = { node: nodes[curIdx].id };
                didBounce = true;
              }
            }
          }

          if (!viaFork) {
            if (targetIdx > curIdx + 1) {
              const curNodeId = nodes[curIdx].id;
              const matchingSkip = skipForks.find(
                (sf) =>
                  Array.isArray(sf.from) &&
                  sf.from.includes(curNodeId) &&
                  'node' in sf.to &&
                  nodes.findIndex((n) => n.id === (sf.to as { node: string }).node) <= targetIdx,
              );
              if (matchingSkip && 'node' in matchingSkip.to) {
                const destIdx = nodes.findIndex((n) => n.id === (matchingSkip.to as { node: string }).node);
                if (destIdx > curIdx) {
                  curIdx = destIdx;
                  viaFork = matchingSkip.id;
                }
              } else if (curIdx + 1 < numNodes) {
                curIdx += 1;
              }
            } else if (targetIdx > curIdx && curIdx + 1 < numNodes) {
              curIdx += 1;
            }
            pos = { node: nodes[curIdx].id };
          }
        }

        // Terminal placement on the final turn using ONLY transitions declared from `prevIdx`
        let exitReasonObj: ForkReason | undefined;
        if (isLast) {
          if (isFailed && gapExit && 'bin' in gapExit.to) {
            const reasons = gapExit.reasons ?? [];
            exitReasonObj = reasons[epIdx % Math.max(1, reasons.length)];
            pos = { bin: gapExit.to.bin };
            viaFork = gapExit.id;
            viaReason = exitReasonObj?.id;
            finalBinId = gapExit.to.bin;
          } else if (isTransfer && transferExit && 'bin' in transferExit.to) {
            const reasons = transferExit.reasons ?? [];
            exitReasonObj = reasons[epIdx % Math.max(1, reasons.length)];
            pos = { bin: transferExit.to.bin };
            viaFork = transferExit.id;
            viaReason = exitReasonObj?.id;
            finalBinId = transferExit.to.bin;
          } else if (isPausedOpen) {
            paused = true;
            pos = { node: nodes[curIdx].id };
            finalBinId = openBin?.id;
          } else if (prevIdx === numNodes - 1 && finishFork && 'bin' in finishFork.to) {
            pos = { bin: finishFork.to.bin };
            viaFork = finishFork.id;
            finalBinId = finishFork.to.bin;
          } else if (!isFailed && prevIdx === numNodes - 2 && wonBin) {
            // One legal +1 step lands on the final peg; graphAt places completed final-peg episodes in wonBin
            curIdx = numNodes - 1;
            pos = { node: nodes[curIdx].id };
            finalBinId = wonBin.id;
          } else if (!isFailed && prevIdx < numNodes - 1) {
            // Check if a declared skip reaches the final peg cleanly
            const curNodeId = nodes[curIdx].id;
            const skipToEnd = skipForks.find(
              (sf) =>
                Array.isArray(sf.from) &&
                sf.from.includes(curNodeId) &&
                'node' in sf.to &&
                (sf.to as { node: string }).node === nodes[numNodes - 1].id,
            );
            if (skipToEnd && wonBin) {
              curIdx = numNodes - 1;
              pos = { node: nodes[curIdx].id };
              viaFork = skipToEnd.id;
              finalBinId = wonBin.id;
            } else if (openExit && 'bin' in openExit.to) {
              const reasons = openExit.reasons ?? [];
              exitReasonObj = reasons[epIdx % Math.max(1, reasons.length)];
              pos = { bin: openExit.to.bin };
              viaFork = openExit.id;
              viaReason = exitReasonObj?.id;
              finalBinId = openExit.to.bin;
            } else {
              paused = true;
              pos = { node: nodes[curIdx].id };
              finalBinId = openBin?.id ?? wonBin?.id;
            }
          } else if (openExit && 'bin' in openExit.to) {
            const reasons = openExit.reasons ?? [];
            exitReasonObj = reasons[epIdx % Math.max(1, reasons.length)];
            pos = { bin: openExit.to.bin };
            viaFork = openExit.id;
            viaReason = exitReasonObj?.id;
            finalBinId = openExit.to.bin;
          } else {
            if (!isFailed) paused = true;
            pos = { node: nodes[curIdx].id };
            finalBinId = isFailed ? (gapBin?.id ?? openBin?.id) : (openBin?.id ?? wonBin?.id);
          }
        } else if (isPausedOpen && k === turnCount - 2) {
          paused = true;
        }

        // Accumulate offset_s (inserting >= 6h day gap on multiday episodes so X-Ray shows "Dia 2")
        if (typeof tr.offset_s === 'number' && Number.isFinite(tr.offset_s)) {
          accOffsetSec = tr.offset_s;
        } else if (k > 0) {
          const isGapTurn = isMultiday && k === Math.max(2, Math.floor(turnCount / 2));
          accOffsetSec += isGapTurn ? 86_400 : 14 + ((epIdx * 11 + k * 7) % 34);
        }

        // Build TurnTrace on agent turns (keeping small slice trace-less and tool-only for acceptance coverage)
        let trace: TurnTrace | undefined = tr.trace;
        let mirroredTools = tr.tools;
        if (tr.speaker === 'agent' && !trace) {
          const isNoTraceCase = epIdx % 11 === 10 && k === 1;
          const isToolOnlyCase = epIdx % 11 === 9 && k === 1;

          const makeTools = (): TurnTraceTool[] => {
            if (tr.tools && tr.tools.length > 0) {
              return tr.tools.map((tl, tlIdx) => ({
                id: tl.id || `tool_${tlIdx}`,
                label: isBadUiLabel(tl.label) ? toolCatalog[tlIdx % toolCatalog.length].label : tl.label,
                ok: tl.ok,
                ms: tl.ms ?? 112 + ((epIdx * 19 + k * 23 + tlIdx * 17) % 165),
                detail_ref: `/api/runs/${encodeURIComponent(baseRun.run_id)}/turns/${k}/tools/${tlIdx}?ep=${encodeURIComponent(ep.episode_id)}`,
              }));
            }
            if (isToolOnlyCase || (curIdx >= 1 && (k === 1 || k === 3 || k === 5))) {
              const picked = toolCatalog[Math.min(toolCatalog.length - 1, Math.max(0, curIdx - 1))];
              return [
                {
                  id: picked.id,
                  label: picked.label,
                  ok: !tr.fail,
                  ms: 98 + ((epIdx * 29 + k * 37) % 185),
                  detail_ref: `/api/runs/${encodeURIComponent(baseRun.run_id)}/turns/${k}/tools/0?ep=${encodeURIComponent(ep.episode_id)}`,
                },
              ];
            }
            return [];
          };

          if (isNoTraceCase) {
            trace = undefined;
          } else if (isToolOnlyCase) {
            const tools = makeTools();
            trace = { tools };
            mirroredTools = tools;
          } else {
            const tools = makeTools();
            const isRewrite = !tr.fail && !isTransfer && (epIdx + k) % 13 === 0 && tr.text.length > 24;
            const isEscalate = isLast && isTransfer;
            const guardAction = isEscalate ? 'escalate' : isRewrite ? 'rewrite' : 'allow';
            const beforeText = isRewrite
              ? maskStringWithDataGuard(`Conforme solicitado no sistema, segue resposta preliminar: ${tr.text}`)
              : undefined;

            const pathNodes: NamedLabel[] =
              prevIdx !== curIdx
                ? [
                    { id: nodes[prevIdx].id, label: nodes[prevIdx].label },
                    { id: nodes[curIdx].id, label: nodes[curIdx].label },
                  ]
                : [{ id: nodes[curIdx].id, label: nodes[curIdx].label }];

            const tier: 'fast' | 'specialist' | 'escalation' =
              tr.fail || isEscalate ? 'escalation' : curIdx >= Math.max(1, numNodes - 2) || k >= 3 ? 'specialist' : 'fast';

            const crossedBoundary = boundaryNodeIdx > 0 && prevIdx < boundaryNodeIdx && curIdx >= boundaryNodeIdx;
            const delegation: TurnTrace['delegation'] = isEscalate
              ? {
                  from: { id: 'atendimento', label: 'Atendimento' },
                  to: { id: 'humano', label: 'Humano' },
                  kind: 'human',
                  ...(exitReasonObj ? { reason: exitReasonObj } : {}),
                }
              : crossedBoundary
                ? {
                    from: { id: 'atendimento', label: 'Atendimento' },
                    to: { id: 'conclusao', label: 'Conclusão' },
                    kind: 'agent',
                  }
                : undefined;

            trace = {
              guard: {
                action: guardAction,
                engine: { id: 'guardiao', label: 'Guardião' },
                ...(guardAction === 'rewrite'
                  ? { rule: { id: 'clareza_e_precisao', label: 'Clareza e precisão' } }
                  : guardAction === 'escalate'
                    ? { rule: { id: 'encaminhamento_seguro', label: 'Encaminhamento seguro' } }
                    : {}),
                ms: 21 + ((epIdx * 7 + k * 13) % 36),
                ...(beforeText ? { before_text: beforeText } : {}),
              },
              router: {
                path: pathNodes,
                reason: { id: 'fluxo_padrao', label: 'Fluxo padrão' },
                ms: 14 + ((epIdx * 5 + k * 9) % 24),
              },
              model_tier: {
                tier,
                model: tier === 'fast' ? 'alex-rapido-1' : tier === 'escalation' ? 'alex-revisao-1' : 'alex-especialista-1',
                tokens_in: 310 + ((epIdx * 43 + k * 79) % 580),
                tokens_out: 48 + Math.min(260, Math.round(tr.text.length * 0.45)),
              },
              ...(delegation ? { delegation } : {}),
              ...(tools.length > 0 ? { tools } : {}),
            };
            if (tools.length > 0) {
              mirroredTools = tools;
            }
          }
        }

        return {
          ...tr,
          stage_id: nodes[curIdx].id,
          pos,
          ...(viaFork ? { via_fork: viaFork } : {}),
          ...(viaReason ? { via_reason: viaReason } : {}),
          ...(paused ? { paused: true } : {}),
          offset_s: accOffsetSec,
          ...(trace ? { trace } : {}),
          ...(mirroredTools ? { tools: mirroredTools } : {}),
        };
      });

      const isWonEpisode = Boolean(wonBin && finalBinId === wonBin.id);
      const valueMinor = isWonEpisode ? 28_000 + ((epIdx * 4_370) % 36_000) : undefined;

      return {
        ...ep,
        turns: enrichedTurns,
        ...(finalBinId ? { final_bin: finalBinId } : {}),
        ...(valueMinor !== undefined ? { value_minor: valueMinor } : {}),
      };
    });

    let prevBinCounts: SimRun['prev_bin_counts'];
    if (includePrevBins) {
      const priorMap: Record<string, { runId: string; version: string }> = {
        'run-dev-1-0-3': { runId: 'run-dev-1-0-2', version: '1.0.2' },
        'run-dev-1-0-2': { runId: 'run-dev-1-0-1', version: '1.0.1' },
      };
      const priorRef = priorMap[baseRun.run_id];
      if (priorRef) {
        const { run: priorBase } = this.loadRun(priorRef.runId);
        if (priorBase) {
          const priorEnriched = this.enrichRunForGalton(priorBase, graph, false, suite);
          const counts = new Map<string, number>();
          for (const b of graph.bins) counts.set(b.id, 0);
          for (const ep of priorEnriched.episodes) {
            if (ep.final_bin && counts.has(ep.final_bin)) {
              counts.set(ep.final_bin, (counts.get(ep.final_bin) ?? 0) + 1);
            }
          }
          const total = priorEnriched.episodes.length;
          prevBinCounts = {};
          for (const [binId, count] of counts.entries()) {
            prevBinCounts[binId] = { version: priorRef.version, count, total };
          }
        }
      }
    }

    const fullRun: SimRun = { ...baseRun, episodes: enrichedEpisodes };
    const hydrated: SimRun = {
      ...baseRun,
      stages: nodes.map((n) => ({ id: n.id, label: n.label })),
      episodes: suite ? this.selectSuiteEpisodes(fullRun, graph, suite) : enrichedEpisodes,
      suite_id: suite?.suite_id ?? baseRun.suite_id ?? this.listBenchSuites()[0]?.suite_id,
      ontology_version: baseRun.ontology_version ?? graph.ontology_semver,
      graph_id: graph.graph_id,
      ...(prevBinCounts ? { prev_bin_counts: prevBinCounts } : {}),
    };

    const transitionErrors = validateRunTransitions(toGaltonRun(hydrated), graph);
    if (transitionErrors.length > 0) {
      console.error('[SimWorldApi] validateRunTransitions found issues:', transitionErrors.slice(0, 5));
    }

    return hydrated;
  }

  private buildToolDetailResponse(
    run: SimRun,
    ep: Episode,
    turn: Turn,
    toolIdx: number,
  ): TurnToolDetailResponse | null {
    const tools = turn.trace?.tools ?? turn.tools ?? [];
    const tool = tools[toolIdx];
    if (!tool) return null;

    const rawArgs: Record<string, unknown> = {
      etapa: turn.stage_id,
      cenario: ep.scenario.label,
      referencia: ep.episode_id,
      consulta: turn.text.slice(0, 140),
    };
    const rawResult: Record<string, unknown> = {
      situacao: tool.ok ? 'confirmado' : 'pendente_verificacao',
      regra_aplicada: turn.trace?.guard?.rule?.label ?? 'Fluxo padrão',
      resumo: tool.ok
        ? 'Consulta concluída dentro dos limites cadastrados.'
        : 'Retorno incompleto — revisão necessária.',
    };

    return {
      run_id: run.run_id,
      episode_id: ep.episode_id,
      turn_index: turn.i,
      tool_index: toolIdx,
      tool_label: tool.label,
      args_masked: maskRecordWithDataGuard(rawArgs) as Record<string, unknown>,
      result_masked: maskRecordWithDataGuard(rawResult) as Record<string, unknown>,
      latency_ms: tool.ms ?? 142,
      status: tool.ok ? 'ok' : 'error',
      masked_by: 'dataguard',
    };
  }

  private readCalibrationLabels(): StoredCalibrationRecord[] {
    try {
      if (!fs.existsSync(this.labelsLogPath)) return [];
      const lines = fs.readFileSync(this.labelsLogPath, 'utf8').split(/\r?\n/).filter(Boolean);
      const byId = new Map<string, StoredCalibrationRecord>();
      for (const line of lines) {
        try {
          const parsed = JSON.parse(line) as StoredCalibrationRecord;
          if (parsed?.schema === 'alex.label/v1' && parsed.label_id) {
            byId.set(parsed.label_id, parsed);
          }
        } catch {
          // ignore malformed line
        }
      }
      return [...byId.values()];
    } catch {
      return [];
    }
  }

  private writeCalibrationLabelsAtomic(records: StoredCalibrationRecord[]): void {
    const dir = path.dirname(this.labelsLogPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(dir, 0o700);
    } catch {
      // ignore
    }
    const content = records.map((r) => JSON.stringify(r)).join('\n') + (records.length > 0 ? '\n' : '');
    const tmpPath = `${this.labelsLogPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      // ignore
    }
    fs.renameSync(tmpPath, this.labelsLogPath);
    try {
      fs.chmodSync(this.labelsLogPath, 0o600);
    } catch {
      // ignore
    }
  }

  public getLatestLabelForItem(itemId: string): CalibrationRecord | null {
    const all = this.readCalibrationLabels().filter((r) => r.item_id === itemId);
    if (all.length === 0) return null;
    return all[all.length - 1];
  }

  private scanDynamicDrops(): {
    runs: Map<string, SimRun>;
    scorecards: ScorecardsDoc | null;
    deniedRunIds: Set<string>;
  } {
    const runs = new Map<string, SimRun>();
    const deniedRunIds = new Set<string>();
    let latestScorecards: { mtimeMs: number; doc: ScorecardsDoc } | null = null;

    for (const dir of discoverSimWorldDropDirs(this.runtimeDir)) {
      if (!fs.existsSync(dir) || isSealedHoldoutPath(dir)) continue;
      let files: string[] = [];
      try {
        files = fs.readdirSync(dir).sort();
      } catch {
        continue;
      }
      for (const name of files) {
        if (!name.endsWith('.json')) continue;
        const fp = path.join(dir, name);
        const runStem = name.replace(/(?:\.simrun)?\.json$/i, '');
        if (isSealedHoldoutPath(fp)) {
          deniedRunIds.add(runStem);
          continue;
        }
        let st: fs.Stats;
        try {
          st = fs.statSync(fp);
          if (!st.isFile()) continue;
        } catch {
          continue;
        }
        try {
          const parsed = JSON.parse(fs.readFileSync(fp, 'utf8')) as Record<string, unknown>;
          if (parsed?.split === 'holdout') {
            if (typeof parsed.run_id === 'string') deniedRunIds.add(parsed.run_id);
            deniedRunIds.add(runStem);
            continue;
          }
          if (parsed?.schema !== 'simworld.ui/v1') continue;

          if (Array.isArray(parsed.episodes) && typeof parsed.run_id === 'string') {
            const run = parsed as unknown as SimRun;
            if (validateSimRunInvariants(run).length === 0) {
              runs.set(run.run_id, run);
            }
          } else if (Array.isArray(parsed.versions)) {
            const doc = parsed as unknown as ScorecardsDoc;
            if (validateScorecardsInvariants(doc).length === 0) {
              if (!latestScorecards || st.mtimeMs >= latestScorecards.mtimeMs) {
                latestScorecards = { mtimeMs: st.mtimeMs, doc };
              }
            }
          }
        } catch {
          // ignore malformed drop
        }
      }
    }

    return {
      runs,
      scorecards: latestScorecards?.doc ?? null,
      deniedRunIds,
    };
  }

  private listLiveRuns(): Array<{ entry: RunListEntry; dataset: DatasetRecord }> {
    const out: Array<{ entry: RunListEntry; dataset: DatasetRecord }> = [];
    for (const ds of this.getLiveDatasets()) {
      if (!ds.filePath || ds.fileRowCount <= 0 || isSealedHoldoutFile(ds.filePath)) continue;
      out.push({
        dataset: ds,
        entry: {
          run_id: `live-${ds.id}`,
          label: `${ds.title} · dados reais`,
          badge: `${ds.fileRowCount} conversas`,
          source: 'live_dataset',
          episode_count: ds.fileRowCount,
          modality: 'text',
        },
      });
    }
    return out;
  }

  private listAllRuns(): RunListEntry[] {
    const live = this.listLiveRuns().map((x) => x.entry);
    const dropped = [...this.scanDynamicDrops().runs.values()].map((run): RunListEntry => ({
      run_id: run.run_id,
      label: `${run.agent.name} ${run.agent.version} · ${run.split}`,
      badge: `${run.episodes.length} ${run.modality === 'voice' ? 'áudio' : 'texto'}`,
      source: 'watch_set',
      episode_count: run.episodes.length,
      modality: run.modality,
    }));
    const fixtures: RunListEntry[] = [
      { run_id: 'run-dev-1-0-3', label: 'Alex 1.0.3 · Conjunto de observação', badge: '48 vozes', source: 'watch_set', episode_count: 48, modality: 'voice' },
      { run_id: 'run-dev-1-0-2', label: 'Alex 1.0.2 · Conjunto de observação', badge: '48 vozes', source: 'watch_set', episode_count: 48, modality: 'voice' },
      { run_id: 'run-train-1-0-3-64', label: 'Alex 1.0.3 · Amostra completa', badge: '64 vozes', source: 'practice', episode_count: 64, modality: 'voice' },
    ];
    const seen = new Set<string>();
    const combined: RunListEntry[] = [];
    for (const item of [...live, ...dropped, ...fixtures]) {
      if (seen.has(item.run_id)) continue;
      seen.add(item.run_id);
      combined.push(item);
    }
    return combined;
  }

  private loadDatasetsDoc(): DatasetsDoc {
    if (!this.datasetsCache) {
      const raw = fs.readFileSync(path.join(FIXTURE_DIR, 'datasets.json'), 'utf8');
      this.datasetsCache = JSON.parse(raw) as DatasetsDoc;
    }
    const actions = this.readCoachRecords();
    const coachedByDataset = new Map<string, number>();
    for (const rec of actions) {
      if (!rec.receipt.accepted || rec.receipt.export === 'none') continue;
      const { run } = this.loadRun(rec.action.run_id);
      if (!run) continue;
      coachedByDataset.set(run.dataset_id, (coachedByDataset.get(run.dataset_id) ?? 0) + 1);
    }
    return {
      ...this.datasetsCache,
      datasets: this.datasetsCache.datasets.map((ds) => ({
        ...ds,
        counts: {
          ...ds.counts,
          coached_ready: ds.counts.coached_ready + (coachedByDataset.get(ds.dataset_id) ?? 0),
        },
      })),
    };
  }

  public getBaseScorecardsDoc(): ScorecardsDoc {
    const drops = this.scanDynamicDrops();
    if (drops.scorecards) {
      return drops.scorecards;
    }
    if (!this.scorecardsCache) {
      const raw = fs.readFileSync(path.join(FIXTURE_DIR, 'scorecards.json'), 'utf8');
      this.scorecardsCache = JSON.parse(raw) as ScorecardsDoc;
    }
    return this.scorecardsCache;
  }

  private loadScorecardsDoc(requestedView?: string): ScorecardsDoc {
    const base = this.getBaseScorecardsDoc();
    if (this.ontologyBridge) {
      return this.ontologyBridge.projectScorecardsToView(base, requestedView);
    }
    return base;
  }

  private loadRun(runId: string): { run: SimRun | null; denied?: boolean } {
    if (!RE_RUN_ID.test(runId)) return { run: null };
    if (/holdout/i.test(runId)) return { run: null, denied: true };

    // 1. Dynamic real-data run from registered clean JSONL
    if (runId.startsWith('live-')) {
      const liveMatch = this.listLiveRuns().find((x) => x.entry.run_id === runId);
      if (!liveMatch) return { run: null };
      if (liveMatch.dataset.filePath && isSealedHoldoutFile(liveMatch.dataset.filePath)) {
        return { run: null, denied: true };
      }
      return { run: buildSimRunFromRealJsonl(liveMatch.dataset, this.ontologyBridge?.getDynamicStageTaxonomy() ?? null) };
    }

    // 2. Dynamic simworld.ui/v1 drops
    const drops = this.scanDynamicDrops();
    if (drops.deniedRunIds.has(runId)) {
      return { run: null, denied: true };
    }
    const droppedRun = drops.runs.get(runId);
    if (droppedRun) {
      return { run: droppedRun };
    }

    // 3. Static paired watch-set / scorecard fixture runs
    if (!this.runCache.has(runId)) {
      const fp = path.join(FIXTURE_DIR, `${runId}.json`);
      if (!fs.existsSync(fp)) return { run: null };
      if (isSealedHoldoutFile(fp)) return { run: null, denied: true };
      const parsed = JSON.parse(fs.readFileSync(fp, 'utf8')) as SimRun;
      if ((parsed.split as string) === 'holdout') return { run: null, denied: true };
      this.runCache.set(runId, parsed);
    }
    return { run: this.runCache.get(runId) ?? null };
  }

  private readCoachRecords(): StoredCoachRecord[] {
    try {
      if (!fs.existsSync(this.coachLogPath)) return [];
      const lines = fs.readFileSync(this.coachLogPath, 'utf8').split(/\r?\n/).filter(Boolean);
      const out: StoredCoachRecord[] = [];
      for (const line of lines) {
        try {
          const parsed = JSON.parse(line) as StoredCoachRecord;
          if (parsed?.action?.action_id && parsed?.receipt) {
            out.push(parsed);
          }
        } catch {
          // ignore
        }
      }
      return out;
    } catch {
      return [];
    }
  }

  private appendCoachRecord(rec: StoredCoachRecord): void {
    fs.mkdirSync(this.runtimeDir, { recursive: true, mode: 0o700 });
    fs.appendFileSync(this.coachLogPath, `${JSON.stringify(rec)}\n`, { encoding: 'utf8', mode: 0o600 });
    try {
      fs.chmodSync(this.coachLogPath, 0o600);
    } catch {
      // ignore
    }
  }

  private serveAudioFile(req: IncomingMessage, res: ServerResponse, filename: string): void {
    if (!RE_AUDIO_FILE.test(filename)) {
      sendJson(res, 400, { error: 'Nome de arquivo de áudio inválido.' });
      return;
    }
    const fp = path.join(AUDIO_DIR, filename);
    if (!fs.existsSync(fp)) {
      sendJson(res, 404, { error: 'Gravação de áudio não encontrada.' });
      return;
    }
    const stat = fs.statSync(fp);
    const total = stat.size;
    const ext = path.extname(filename).toLowerCase();
    const mime = ext === '.mp3' ? 'audio/mpeg' : ext === '.m4a' ? 'audio/mp4' : 'audio/wav';
    const rangeHeader = req.headers.range;

    res.setHeader('accept-ranges', 'bytes');
    res.setHeader('content-type', mime);
    res.setHeader('cache-control', 'public, max-age=3600');

    if (typeof rangeHeader === 'string' && rangeHeader.startsWith('bytes=')) {
      const [rawStart, rawEnd] = rangeHeader.replace(/^bytes=/, '').split('-');
      const start = rawStart ? Number.parseInt(rawStart, 10) : 0;
      const end = rawEnd ? Math.min(total - 1, Number.parseInt(rawEnd, 10)) : total - 1;
      if (Number.isNaN(start) || Number.isNaN(end) || start < 0 || start > end || start >= total) {
        res.statusCode = 416;
        res.setHeader('content-range', `bytes */${total}`);
        res.end();
        return;
      }
      res.statusCode = 206;
      res.setHeader('content-range', `bytes ${start}-${end}/${total}`);
      res.setHeader('content-length', String(end - start + 1));
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      fs.createReadStream(fp, { start, end }).pipe(res);
      return;
    }

    res.statusCode = 200;
    res.setHeader('content-length', String(total));
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(fp).pipe(res);
  }

  async handleRequest(req: IncomingMessage, res: ServerResponse, url: string): Promise<boolean> {
    if (!url.startsWith('/api/')) return false;

    const fullUrl = new URL(req.url || url, 'http://localhost');

    if (req.method === 'GET' && (url === '/api/tournaments' || /^\/api\/runs\/[^/]+\/social-scorecard$/.test(url))) {
      const data = await arenaRoute(req, url, process.env.ALEX_SIMWORLD_ARENA_DIR);
      sendJson(res, data ? 200 : 404, data ?? { error: 'Campanha indisponível.' });
      return true;
    }

    // GET /api/graph?agent=&fixture=&graph_id=
    if (req.method === 'GET' && url === '/api/graph') {
      const agent = fullUrl.searchParams.get('agent') || undefined;
      const fixture = fullUrl.searchParams.get('fixture') || undefined;
      const graphId = fullUrl.searchParams.get('graph_id') || undefined;
      const graph = this.getOntologyGraph({ agent, fixture, graphId });
      sendJson(res, 200, graph);
      return true;
    }

    // GET /api/bench/suites?agent= (dev suites ONLY; holdout/promotion strictly barred)
    if (req.method === 'GET' && url === '/api/bench/suites') {
      const agent = fullUrl.searchParams.get('agent') || undefined;
      sendJson(res, 200, this.getBenchSuitesDoc(agent));
      return true;
    }

    // GET /api/failure-modes?agent=&fixture=
    if (req.method === 'GET' && url === '/api/failure-modes') {
      const fixture = fullUrl.searchParams.get('fixture') || undefined;
      sendJson(res, 200, this.getFailureModesDoc(fixture));
      return true;
    }

    // GET /api/runs/:run/turns/:i/tools/:k (lazy DataGuard-masked tool payload)
    const toolMatch = /^\/api\/runs\/([^/]+)\/turns\/(\d+)\/tools\/(\d+)$/.exec(url);
    if (req.method === 'GET' && toolMatch) {
      const runId = decodeURIComponent(toolMatch[1]);
      const turnIdx = Number.parseInt(toolMatch[2], 10);
      const toolIdx = Number.parseInt(toolMatch[3], 10);
      const epParam = fullUrl.searchParams.get('ep') || undefined;
      const fixture = fullUrl.searchParams.get('fixture') || undefined;

      const { run: baseRun, denied } = this.loadRun(runId);
      if (denied) {
        sendJson(res, 403, { error: 'Acesso negado para execuções seladas.' });
        return true;
      }
      if (!baseRun) {
        sendJson(res, 404, { error: 'Execução não encontrada.' });
        return true;
      }

      const graph = this.getOntologyGraph({ fixture });
      const hydrated = this.enrichRunForGalton(baseRun, graph, false);
      const episode = epParam
        ? hydrated.episodes.find((e) => e.episode_id === epParam)
        : hydrated.episodes.find((e) => {
            const tr = e.turns[turnIdx];
            const tools = tr?.trace?.tools ?? tr?.tools ?? [];
            return Boolean(tools[toolIdx]);
          });
      const turn = episode?.turns[turnIdx];
      if (!episode || !turn) {
        sendJson(res, 404, { error: 'Turno não encontrado.' });
        return true;
      }

      const detail = this.buildToolDetailResponse(hydrated, episode, turn, toolIdx);
      if (!detail) {
        sendJson(res, 404, { error: 'Chamada de ferramenta não encontrada neste turno.' });
        return true;
      }
      sendJson(res, 200, detail);
      return true;
    }

    // GET /api/labels?run_id=&episode_id=&item_id=
    if (req.method === 'GET' && url === '/api/labels') {
      const runId = fullUrl.searchParams.get('run_id');
      const episodeId = fullUrl.searchParams.get('episode_id');
      const itemId = fullUrl.searchParams.get('item_id');
      let labels = this.readCalibrationLabels();
      if (runId) labels = labels.filter((l) => l.run_id === runId);
      if (episodeId) labels = labels.filter((l) => l.episode_id === episodeId);
      if (itemId) labels = labels.filter((l) => l.item_id === itemId);
      sendJson(res, 200, { labels });
      return true;
    }

    // POST /api/labels (alex.label/v1 — zero reward fields, server-enforced blind & targets)
    if (req.method === 'POST' && url === '/api/labels') {
      const body = await readJsonBody(req);
      const forbiddenHit = containsForbiddenLabelKey(body);
      if (forbiddenHit) {
        sendJson(res, 400, {
          error: `Campo não permitido nesta API ("${forbiddenHit}").`,
        });
        return true;
      }

      const vote = body.vote;
      if (vote !== 'up' && vote !== 'down') {
        sendJson(res, 400, { error: 'Campo "vote" deve ser "up" ou "down".' });
        return true;
      }

      const runId = typeof body.run_id === 'string' && body.run_id.trim() ? body.run_id.trim() : null;
      const episodeId = typeof body.episode_id === 'string' && body.episode_id.trim() ? body.episode_id.trim() : '';
      const turnIndex =
        body.turn_index === null || body.turn_index === undefined
          ? null
          : typeof body.turn_index === 'number' && Number.isInteger(body.turn_index) && body.turn_index >= 0
            ? body.turn_index
            : -1;

      if (turnIndex === -1) {
        sendJson(res, 400, { error: 'Campo "turn_index" deve ser inteiro não negativo ou null.' });
        return true;
      }

      if (body.split === 'holdout' || (runId && /holdout/i.test(runId))) {
        sendJson(res, 403, { error: 'Conversas de exame selado não podem ser rotuladas.' });
        return true;
      }

      const rawItemId =
        typeof body.item_id === 'string' && body.item_id.trim()
          ? body.item_id.trim()
          : typeof body.review_item_id === 'string' && body.review_item_id.trim()
            ? body.review_item_id.trim()
            : undefined;

      // Server-only blind enforcement: true ONLY if item_id matches a server-issued blind review item
      const issuedBlind = rawItemId ? this.blindReviewResolver?.(rawItemId) ?? null : null;
      const isBlind = Boolean(issuedBlind);

      const resolvedEpisodeId = episodeId || issuedBlind?.episode_id || '';
      if (!resolvedEpisodeId) {
        sendJson(res, 400, { error: 'Campo "episode_id" obrigatório.' });
        return true;
      }

      const tagIdRaw =
        typeof body.tag_id === 'string' && body.tag_id.trim()
          ? body.tag_id.trim()
          : typeof body.failure_tag === 'string' && body.failure_tag.trim()
            ? body.failure_tag.trim()
            : null;

      const promoteToBench = Boolean(body.promote_to_bench ?? body.promoted_to_test);
      const idealReply =
        typeof body.ideal_reply === 'string' && body.ideal_reply.trim() ? body.ideal_reply.trim() : null;

      if (idealReply) {
        const scan = await scanTextWithDataGuard(idealReply);
        if (!scan.clean) {
          sendJson(res, 422, {
            error: `Dados pessoais (${scan.hitCategory}) detectados na resposta sugerida — troque por um exemplo genérico.`,
          });
          return true;
        }
      }

      let contextSha =
        typeof body.context_sha256 === 'string' && /^[a-f0-9]{64}$/i.test(body.context_sha256)
          ? body.context_sha256.toLowerCase()
          : '';
      let agentVersion = '1.0.3';
      let split: 'train' | 'dev' | undefined = isBlind ? undefined : 'dev';
      const source: 'sim' | 'prod' = issuedBlind ? issuedBlind.source : 'sim';

      if (issuedBlind) {
        if (contextSha && contextSha !== issuedBlind.context_sha256) {
          sendJson(res, 409, { error: 'O contexto da revisão mudou antes de salvar.' });
          return true;
        }
        contextSha = issuedBlind.context_sha256;
      } else if (runId) {
        const { run, denied } = this.loadRun(runId);
        if (denied) {
          sendJson(res, 403, { error: 'Conversas seladas não podem ser rotuladas.' });
          return true;
        }
        if (run) {
          agentVersion = run.agent.version;
          split = run.split;
          const ep = run.episodes.find((e) => e.episode_id === resolvedEpisodeId);
          if (ep && turnIndex !== null && ep.turns[turnIndex]) {
            const expectedSha = ep.turns[turnIndex].context_sha256;
            if (contextSha && contextSha !== expectedSha) {
              sendJson(res, 409, { error: 'O contexto do turno mudou antes de salvar.' });
              return true;
            }
            contextSha = expectedSha;
          }
        }
      }

      if (!contextSha) {
        contextSha = sha256Hex(`${runId ?? 'review'}|${resolvedEpisodeId}|${turnIndex ?? 'all'}`);
      }

      const ontologySemver = normalizeSemver(this.ontologyBridge?.getDynamicStageTaxonomy()?.version);
      const targets = deriveCalibrationTargets(tagIdRaw, isBlind, promoteToBench);

      const record: StoredCalibrationRecord = {
        schema: 'alex.label/v1',
        label_id: `lbl-${crypto.randomUUID().slice(0, 12)}`,
        created_at: new Date().toISOString(),
        reviewer: 'linguist-studio',
        source,
        blind: isBlind,
        agent_version: agentVersion,
        ontology_semver: ontologySemver,
        ...(split ? { split } : {}),
        ...(rawItemId && isBlind ? { item_id: rawItemId } : {}),
        run_id: runId,
        episode_id: resolvedEpisodeId,
        turn_index: turnIndex,
        vote,
        tag_id: tagIdRaw,
        promote_to_bench: promoteToBench,
        ...(typeof body.ms_to_vote === 'number' && Number.isFinite(body.ms_to_vote)
          ? { ms_to_vote: Math.max(0, Math.round(body.ms_to_vote)) }
          : {}),
        context_sha256: contextSha,
        targets,
        ...(idealReply ? { ideal_reply: idealReply } : {}),
      };

      const existing = this.readCalibrationLabels();
      existing.push(record);
      this.writeCalibrationLabelsAtomic(existing);
      sendJson(res, 201, record);
      return true;
    }

    // PATCH /api/labels/:id
    const labelPatchMatch = /^\/api\/labels\/([^/]+)$/.exec(url);
    if (req.method === 'PATCH' && labelPatchMatch) {
      const labelId = decodeURIComponent(labelPatchMatch[1]);
      if (!RE_LABEL_ID.test(labelId)) {
        sendJson(res, 400, { error: 'Identificador de rótulo inválido.' });
        return true;
      }

      const body = await readJsonBody(req);
      const forbiddenHit = containsForbiddenLabelKey(body);
      if (forbiddenHit) {
        sendJson(res, 400, { error: `Campo não permitido nesta API ("${forbiddenHit}").` });
        return true;
      }

      const all = this.readCalibrationLabels();
      const idx = all.findIndex((r) => r.label_id === labelId);
      if (idx < 0) {
        sendJson(res, 404, { error: 'Rótulo não encontrado.' });
        return true;
      }

      const cur = all[idx];
      let nextTagId = cur.tag_id;
      if ('tag_id' in body || 'failure_tag' in body) {
        const raw = 'tag_id' in body ? body.tag_id : body.failure_tag;
        nextTagId = typeof raw === 'string' && raw.trim() ? raw.trim() : null;
      }

      let nextPromote = Boolean(cur.promote_to_bench);
      if ('promote_to_bench' in body || 'promoted_to_test' in body) {
        const raw = 'promote_to_bench' in body ? body.promote_to_bench : body.promoted_to_test;
        nextPromote = Boolean(raw);
      }

      let nextIdeal = cur.ideal_reply ?? null;
      if ('ideal_reply' in body) {
        if (body.ideal_reply === null || body.ideal_reply === '') {
          nextIdeal = null;
        } else if (typeof body.ideal_reply === 'string') {
          const trimmed = body.ideal_reply.trim();
          const scan = await scanTextWithDataGuard(trimmed);
          if (!scan.clean) {
            sendJson(res, 422, {
              error: `Dados pessoais (${scan.hitCategory}) detectados na resposta sugerida — troque por um exemplo genérico.`,
            });
            return true;
          }
          nextIdeal = trimmed;
        }
      }

      const updated: StoredCalibrationRecord = {
        ...cur,
        tag_id: nextTagId,
        promote_to_bench: nextPromote,
        targets: deriveCalibrationTargets(nextTagId, cur.blind, nextPromote),
        ...(nextIdeal !== null ? { ideal_reply: nextIdeal } : {}),
      };
      if (nextIdeal === null && 'ideal_reply' in updated) {
        delete updated.ideal_reply;
      }

      all[idx] = updated;
      this.writeCalibrationLabelsAtomic(all);
      sendJson(res, 200, updated);
      return true;
    }

    // GET /api/runs (lists real extracted runs first + paired watch sets)
    if (req.method === 'GET' && url === '/api/runs') {
      const runs = this.listAllRuns();
      sendJson(res, 200, { runs, default_run_id: runs[0]?.run_id ?? 'run-dev-1-0-3' });
      return true;
    }

    // GET /api/datasets
    if (req.method === 'GET' && url === '/api/datasets') {
      sendJson(res, 200, this.loadDatasetsDoc());
      return true;
    }

    // GET /api/scorecards
    if (req.method === 'GET' && url === '/api/scorecards') {
      const requestedView = fullUrl.searchParams.get('ontology_view') || undefined;
      sendJson(res, 200, this.loadScorecardsDoc(requestedView));
      return true;
    }

    // GET /api/runs/:run_id?fixture=&graph_id=&suite=
    const runMatch = /^\/api\/runs\/([^/]+)$/.exec(url);
    if (req.method === 'GET' && runMatch) {
      const runId = decodeURIComponent(runMatch[1]);
      const fixture = fullUrl.searchParams.get('fixture') || undefined;
      const graphId = fullUrl.searchParams.get('graph_id') || undefined;
      const suiteId = fullUrl.searchParams.get('suite') || undefined;
      let suite: BenchSuiteEntry | null = null;
      if (suiteId) {
        if (RE_HOLDOUT_OR_PROMOTION.test(suiteId)) {
          sendJson(res, 403, { error: 'Acesso negado: este conjunto de avaliação é selado.' });
          return true;
        }
        suite = this.listBenchSuites().find((x) => x.suite_id === suiteId) ?? null;
        if (!suite) {
          sendJson(res, 404, { error: 'Conjunto de avaliação não encontrado.' });
          return true;
        }
      }
      const { run: baseRun, denied } = this.loadRun(runId);
      if (denied) {
        sendJson(res, 403, { error: 'Acesso negado: execuções de holdout seladas não podem ser exibidas.' });
        return true;
      }
      if (!baseRun) {
        sendJson(res, 404, { error: 'Execução de prática não encontrada.' });
        return true;
      }
      const coachedEpisodes = new Set(
        this.readCoachRecords()
          .filter((r) => r.receipt.accepted && r.action.run_id === runId)
          .map((r) => r.action.episode_id),
      );
      const withCoached: SimRun = {
        ...baseRun,
        episodes: baseRun.episodes.map((ep) =>
          coachedEpisodes.has(ep.episode_id) ? { ...ep, coached: true } : ep,
        ),
      };
      const graph = this.getOntologyGraph({ fixture, graphId });
      const hydrated = this.enrichRunForGalton(withCoached, graph, true, suite);
      sendJson(res, 200, hydrated);
      return true;
    }

    // GET / HEAD /api/simworld-audio/:file (Range 206 capable)
    const audioMatch = /^\/api\/simworld-audio\/([^/]+)$/.exec(url);
    if ((req.method === 'GET' || req.method === 'HEAD') && audioMatch) {
      this.serveAudioFile(req, res, decodeURIComponent(audioMatch[1]));
      return true;
    }

    // GET /api/coach-actions
    if (req.method === 'GET' && url === '/api/coach-actions') {
      sendJson(res, 200, { actions: this.readCoachRecords() });
      return true;
    }

    // POST /api/coach-actions
    if (req.method === 'POST' && url === '/api/coach-actions') {
      const body = (await readJsonBody(req)) as unknown as Partial<LinguistCoachAction>;
      if (
        body.schema !== 'simworld.ui/v1' ||
        typeof body.action_id !== 'string' ||
        body.action_id.length < 8 ||
        typeof body.run_id !== 'string' ||
        typeof body.episode_id !== 'string' ||
        typeof body.turn_index !== 'number' ||
        !Number.isInteger(body.turn_index) ||
        typeof body.context_sha256 !== 'string' ||
        (body.kind !== 'rewrite' && body.kind !== 'restore_baseline' && body.kind !== 'not_an_issue')
      ) {
        sendJson(res, 400, {
          accepted: false,
          export: 'none',
          message: 'Esta anotação de revisão está incompleta — tente salvar novamente.',
        } satisfies CoachReceipt);
        return true;
      }

      if ((body.split as string) === 'holdout') {
        sendJson(res, 403, {
          accepted: false,
          export: 'none',
          message: 'Conversas de exame selado não podem ser editadas ou salvas.',
        } satisfies CoachReceipt);
        return true;
      }

      const existing = this.readCoachRecords().find((r) => r.action.action_id === body.action_id);
      if (existing) {
        sendJson(res, 200, existing.receipt);
        return true;
      }

      const { run } = this.loadRun(body.run_id);
      const ep = run?.episodes.find((e) => e.episode_id === body.episode_id);
      const turn = ep?.turns[body.turn_index];
      if (!run || !ep || !turn) {
        sendJson(res, 404, {
          accepted: false,
          export: 'none',
          message: 'Não foi possível localizar esse turno exato nesta execução de prática.',
        } satisfies CoachReceipt);
        return true;
      }
      if (turn.speaker !== 'agent') {
        sendJson(res, 400, {
          accepted: false,
          export: 'none',
          message: 'Somente as falas do Alex podem ser revisadas diretamente.',
        } satisfies CoachReceipt);
        return true;
      }
      if (turn.context_sha256 !== body.context_sha256) {
        sendJson(res, 409, {
          accepted: false,
          export: 'none',
          message: 'O contexto da conversa mudou antes de salvar — atualize e tente novamente.',
        } satisfies CoachReceipt);
        return true;
      }
      if (body.kind !== 'not_an_issue' && (typeof body.chosen !== 'string' || body.chosen.trim().length < 2)) {
        sendJson(res, 400, {
          accepted: false,
          export: 'none',
          message: 'Escreva a resposta desejada para o Alex antes de salvar.',
        } satisfies CoachReceipt);
        return true;
      }

      const combined = [body.chosen ?? '', body.note ?? ''].filter(Boolean).join('\n');
      const scan = await scanTextWithDataGuard(combined);
      if (!scan.clean) {
        sendJson(res, 422, {
          accepted: false,
          export: 'none',
          message: `Dados pessoais (${scan.hitCategory}) foram detectados na sua anotação — use termos genéricos antes de salvar.`,
        } satisfies CoachReceipt);
        return true;
      }

      let exportKind: CoachReceipt['export'] = 'none';
      let message = 'Salvo como feedback para a equipe de avaliação — nenhum par de ajuste exportado.';
      if (run.split === 'train') {
        if (body.kind === 'rewrite') {
          exportKind = 'sft+dpo';
          message = 'Salvo — pronto para evoluir a próxima versão do Alex.';
        } else if (body.kind === 'restore_baseline') {
          let baselineMatched = false;
          if (body.chosen_from?.version && body.chosen_from?.episode_id) {
            const { run: baseRun } = this.loadRun(`run-dev-${body.chosen_from.version.replace(/\./g, '-')}`);
            const baseEp = baseRun?.episodes.find((e) => e.episode_id === body.chosen_from?.episode_id);
            const baseTurn = baseEp?.turns[body.turn_index];
            baselineMatched = Boolean(baseTurn && baseTurn.context_sha256 === turn.context_sha256);
          }
          exportKind = baselineMatched ? 'sft+dpo' : 'sft';
          message = baselineMatched
            ? `Restaurada a formulação mais natural da versão ${body.chosen_from?.version ?? 'anterior'} para a próxima versão.`
            : 'Salva a formulação escolhida para a próxima versão.';
        }
      } else {
        exportKind = 'none';
        message = 'Salvo para avaliação no conjunto dev — nenhum dado de ajuste exportado.';
      }

      const action: LinguistCoachAction = {
        schema: 'simworld.ui/v1',
        action_id: body.action_id,
        created_at: typeof body.created_at === 'string' ? body.created_at : new Date().toISOString(),
        coach: typeof body.coach === 'string' && body.coach.trim() ? body.coach.trim().slice(0, 48) : 'linguist-studio',
        run_id: body.run_id,
        episode_id: body.episode_id,
        turn_index: body.turn_index,
        agent_version: run.agent.version,
        split: run.split,
        kind: body.kind,
        habit_tags: Array.isArray(body.habit_tags)
          ? body.habit_tags.filter((x): x is string => typeof x === 'string')
          : [],
        context: Array.isArray(body.context)
          ? body.context.filter(
              (x): x is { speaker: 'agent' | 'persona'; text: string } =>
                typeof x === 'object' &&
                x !== null &&
                ((x as { speaker?: unknown }).speaker === 'agent' || (x as { speaker?: unknown }).speaker === 'persona') &&
                typeof (x as { text?: unknown }).text === 'string',
            )
          : [],
        context_sha256: body.context_sha256,
        rejected: typeof body.rejected === 'string' ? body.rejected : turn.text,
        chosen: body.kind === 'not_an_issue' ? null : (body.chosen ?? '').trim(),
        chosen_from: body.chosen_from ?? null,
        note: typeof body.note === 'string' && body.note.trim() ? body.note.trim() : null,
        has_tools_in_context: Boolean(body.has_tools_in_context),
      };

      const receipt: CoachReceipt = { accepted: true, export: exportKind, message };
      this.appendCoachRecord({ action, receipt });
      sendJson(res, 200, receipt);
      return true;
    }

    sendJson(res, 404, { error: 'Endpoint da API desconhecido.' });
    return true;
  }
}
