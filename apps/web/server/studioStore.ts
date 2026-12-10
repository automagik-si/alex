import fs from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';
import type { ExtractJobRecord } from './extractStream.ts';
import {
  discoverAllowedDataRoots,
  discoverStagedDirs,
  isSealedHoldoutFile,
  isSealedHoldoutPath,
} from './ontologyBridge.ts';
import { countRedactionMarkers, humanizeRedactions } from '../src/lib/redaction.ts';

export interface DatasetFolder {
  id: string;
  name: string;
  builtIn: boolean;
}

export interface DatasetPreviewMessage {
  role: 'person' | 'alex' | 'tool';
  text: string;
  gapSec?: number;
}

export interface DatasetPreviewItem {
  id: string;
  title: string;
  bucket: string | null;
  bucketLabel: string | null;
  outcome: 'closed_deal' | 'resolved' | 'follow_up';
  turns: number;
  detailsRemoved: number;
  messages: DatasetPreviewMessage[];
}

export interface DatasetRecord {
  id: string;
  title: string;
  sourceLabel: string;
  folderId: string;
  createdAt: string;
  status: 'ready' | 'reading' | 'paused' | 'stopped';
  conversations: number;
  people: number;
  closedDeals: number;
  cleanSaved: number;
  fileRowCount: number;
  detailsRemoved: number;
  heldBack: number;
  buckets: Record<string, number>;
  fileSizeBytes: number;
  simRunId: string | null;
  filePath: string | null;
}

interface PersistedDatasetsMeta {
  schema: 'alex.datasets.meta.v1';
  folders: DatasetFolder[];
  assignments: Record<string, string>;
  files?: Record<string, string>;
}

const DEFAULT_FOLDERS: DatasetFolder[] = [
  { id: 'ready', name: 'Pronto para aprender', builtIn: true },
  { id: 'testing', name: 'Salvo para testes', builtIn: true },
  { id: 'archive', name: 'Arquivo', builtIn: true },
];

const RE_FOLDER_ID = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const RE_DATASET_ID = /^[A-Za-z0-9._-]{1,80}$/;

function slugify(name: string): string {
  const base = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 24);
  return base || `folder-${Date.now().toString(36).slice(-4)}`;
}

function humanizeBucket(raw: string): string {
  const map: Record<string, string> = {
    multiday_followup: 'Acompanhamento em vários dias',
    deep_closing: 'Conclusão aprofundada',
    mid_funnel_objection: 'Dúvidas e objeções',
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

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  if (res.writableEnded) return;
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(payload));
}

async function readJson(req: IncomingMessage, maxBytes = 65_536): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const raw of req) {
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    total += buf.length;
    if (total > maxBytes) throw Object.assign(new Error('body too large'), { statusCode: 413 });
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  const parsed = JSON.parse(text);
  return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
    ? (parsed as Record<string, unknown>)
    : {};
}

function countMasks(text: string): number {
  return countRedactionMarkers(text);
}

function inspectJsonlSummary(filePath: string): {
  rowCount: number;
  buckets: Record<string, number>;
  maskCount: number;
  sizeBytes: number;
} {
  try {
    if (isSealedHoldoutFile(filePath)) return { rowCount: 0, buckets: {}, maskCount: 0, sizeBytes: 0 };
    const st = fs.statSync(filePath);
    if (!st.isFile()) return { rowCount: 0, buckets: {}, maskCount: 0, sizeBytes: 0 };
    const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/).filter((l) => l.trim());
    const buckets: Record<string, number> = {};
    let maskCount = 0;
    for (const line of lines) {
      try {
        const row = JSON.parse(line) as Record<string, unknown>;
        if (row.split === 'holdout') continue;
        if (typeof row.bucket === 'string' && row.bucket.trim()) {
          const b = row.bucket.trim();
          buckets[b] = (buckets[b] ?? 0) + 1;
        }
        const turns = Array.isArray(row.turns)
          ? row.turns
          : Array.isArray(row.messages)
            ? row.messages
            : [];
        for (const t of turns) {
          if (t && typeof t === 'object') {
            const txt = String((t as Record<string, unknown>).text || (t as Record<string, unknown>).content || '');
            maskCount += countMasks(txt);
          }
        }
      } catch {
        // skip malformed line
      }
    }
    return { rowCount: lines.length, buckets, maskCount, sizeBytes: st.size };
  } catch {
    return { rowCount: 0, buckets: {}, maskCount: 0, sizeBytes: 0 };
  }
}

export class StudioStore {
  private readonly metaFile: string;
  private readonly datasetsDir: string;
  private meta: PersistedDatasetsMeta;

  constructor(
    private readonly runtimeRoot: string,
    private readonly getExtractJobs: () => ExtractJobRecord[],
  ) {
    this.metaFile = path.join(runtimeRoot, 'datasets-meta.json');
    this.datasetsDir = path.join(runtimeRoot, 'datasets');
    this.meta = this.loadMeta();
  }

  private ensureDir(): void {
    fs.mkdirSync(this.runtimeRoot, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.runtimeRoot, 0o700);
    } catch {
      // non-fatal
    }
  }

  private loadMeta(): PersistedDatasetsMeta {
    try {
      if (fs.existsSync(this.metaFile)) {
        const parsed = JSON.parse(fs.readFileSync(this.metaFile, 'utf8')) as Partial<PersistedDatasetsMeta>;
        const folders: DatasetFolder[] = [...DEFAULT_FOLDERS];
        if (Array.isArray(parsed.folders)) {
          for (const f of parsed.folders) {
            if (
              f &&
              typeof f.id === 'string' &&
              RE_FOLDER_ID.test(f.id) &&
              typeof f.name === 'string' &&
              f.name.trim() &&
              !folders.some((x) => x.id === f.id)
            ) {
              folders.push({ id: f.id, name: f.name.trim().slice(0, 32), builtIn: false });
            }
          }
        }
        const assignments: Record<string, string> = {};
        if (parsed.assignments && typeof parsed.assignments === 'object') {
          for (const [k, v] of Object.entries(parsed.assignments)) {
            if (RE_DATASET_ID.test(k) && typeof v === 'string' && folders.some((f) => f.id === v)) {
              assignments[k] = v;
            }
          }
        }
        const files: Record<string, string> = {};
        if (parsed.files && typeof parsed.files === 'object') {
          for (const [k, v] of Object.entries(parsed.files)) {
            if (RE_DATASET_ID.test(k) && typeof v === 'string') files[k] = v;
          }
        }
        return { schema: 'alex.datasets.meta.v1', folders, assignments, files };
      }
    } catch {
      // fall back to defaults
    }
    return { schema: 'alex.datasets.meta.v1', folders: [...DEFAULT_FOLDERS], assignments: {}, files: {} };
  }

  private saveMeta(): void {
    this.ensureDir();
    const tmp = `${this.metaFile}.tmp.${process.pid}.${Date.now()}`;
    fs.writeFileSync(tmp, JSON.stringify(this.meta, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.metaFile);
  }

  /** Reload meta from disk if updated externally (e.g. CLI register). */
  private refreshMeta(): void {
    this.meta = this.loadMeta();
  }

  /** Lists ONLY real extracted & on-disk clean datasets — zero hardcoded placeholder rows. */
  public listDatasets(): { datasets: DatasetRecord[]; skippedFailedCount: number } {
    this.refreshMeta();
    const out: DatasetRecord[] = [];
    const seen = new Set<string>();
    const seenPaths = new Set<string>();
    const canonPath = (fp: string): string => {
      try {
        return fs.realpathSync(fp);
      } catch {
        return path.resolve(fp);
      }
    };
    let skippedFailedCount = 0;

    // 1. Live & persisted extraction jobs from ExtractStreamHub
    for (const j of this.getExtractJobs()) {
      seen.add(j.jobId);
      const status: DatasetRecord['status'] =
        j.progress.status === 'COMPLETED'
          ? 'ready'
          : j.progress.status === 'FAILED'
            ? 'stopped'
            : j.progress.status === 'PAUSED_PROTECTING_VM' || j.progress.status === 'THROTTLED'
              ? 'paused'
              : 'reading';
      const registeredFile = this.meta.files?.[j.jobId];
      const candidateFile =
        registeredFile && fs.existsSync(registeredFile)
          ? registeredFile
          : path.join(this.datasetsDir, `${j.jobId}.jsonl`);
      if (fs.existsSync(candidateFile) && isSealedHoldoutFile(candidateFile)) {
        continue;
      }
      const hasFile = fs.existsSync(candidateFile);
      const cleanSaved = j.summary?.clean_written ?? j.progress.cleanWritten;

      // Hide stopped/failed 0-row runs from the primary dataset list (count them quietly instead)
      if (status === 'stopped' && cleanSaved === 0 && !hasFile) {
        skippedFailedCount += 1;
        continue;
      }

      const fileStats = hasFile
        ? inspectJsonlSummary(candidateFile)
        : { rowCount: 0, buckets: {}, maskCount: 0, sizeBytes: 0 };

      if (hasFile) seenPaths.add(canonPath(candidateFile));
      const fallbackTitle = hasFile
        ? humanizeBucket(path.basename(candidateFile, path.extname(candidateFile)))
        : 'Conjunto limpo';

      out.push({
        id: j.jobId,
        title: j.label && j.label.trim() ? j.label.trim() : fallbackTitle,
        sourceLabel:
          j.progress.tier === 'tier_a_replica_or_snapshot' ? 'Cópia de segurança' : 'Leitura ao vivo segura',
        folderId: this.meta.assignments[j.jobId] ?? 'ready',
        createdAt: j.updatedAt || j.startedAt,
        status,
        conversations: j.summary?.conversations_found ?? fileStats.rowCount,
        people: j.summary?.unique_leads ?? 0,
        closedDeals: j.summary?.closed_deals ?? 0,
        cleanSaved: Math.max(cleanSaved, fileStats.rowCount),
        fileRowCount: fileStats.rowCount,
        detailsRemoved: Math.max(j.summary?.pii_masked ?? j.progress.piiMasked, fileStats.maskCount),
        heldBack: j.summary?.canary_blocked ?? j.progress.canaryBlocked,
        buckets: fileStats.buckets,
        fileSizeBytes: fileStats.sizeBytes,
        simRunId: hasFile && fileStats.rowCount > 0 ? `live-${j.jobId}` : null,
        filePath: hasFile ? candidateFile : null,
      });
    }

    // 2. Clean zero-PII JSONL files saved under runtime datasets & dynamically discovered staged dirs
    for (const dir of discoverStagedDirs(this.runtimeRoot)) {
      try {
        if (!fs.existsSync(dir) || isSealedHoldoutPath(dir)) continue;
        for (const name of fs.readdirSync(dir)) {
          if (!/\.(?:jsonl|ndjson)$/i.test(name)) continue;
          const id = name.replace(/\.(?:jsonl|ndjson)$/i, '');
          if (!RE_DATASET_ID.test(id) || seen.has(id)) continue;
          const full = path.join(dir, name);
          if (isSealedHoldoutFile(full)) continue;
          const resolved = canonPath(full);
          if (seenPaths.has(resolved)) continue;
          const st = fs.statSync(full);
          if (!st.isFile()) continue;
          const fileStats = inspectJsonlSummary(full);
          if (fileStats.rowCount === 0) continue;
          seen.add(id);
          seenPaths.add(resolved);
          out.push({
            id,
            title: humanizeBucket(id),
            sourceLabel: 'Arquivo limpo local',
            folderId: this.meta.assignments[id] ?? 'ready',
            createdAt: st.mtime.toISOString(),
            status: 'ready',
            conversations: fileStats.rowCount,
            people: 0,
            closedDeals: 0,
            cleanSaved: fileStats.rowCount,
            fileRowCount: fileStats.rowCount,
            detailsRemoved: fileStats.maskCount,
            heldBack: 0,
            buckets: fileStats.buckets,
            fileSizeBytes: fileStats.sizeBytes,
            simRunId: `live-${id}`,
            filePath: full,
          });
        }
      } catch {
        // non-fatal
      }
    }

    // 3. Any directly registered clean JSONL files in datasets-meta.json not matched to a job above
    for (const [id, fp] of Object.entries(this.meta.files ?? {})) {
      if (seen.has(id) || !fp || !fs.existsSync(fp)) continue;
      if (isSealedHoldoutFile(fp)) continue;
      const resolved = canonPath(fp);
      if (seenPaths.has(resolved)) continue;
      const st = fs.statSync(fp);
      if (!st.isFile()) continue;
      const fileStats = inspectJsonlSummary(fp);
      if (fileStats.rowCount === 0) continue;
      seen.add(id);
      seenPaths.add(resolved);
      out.push({
        id,
        title: humanizeBucket(path.basename(fp, path.extname(fp))),
        sourceLabel: 'Arquivo limpo',
        folderId: this.meta.assignments[id] ?? 'ready',
        createdAt: st.mtime.toISOString(),
        status: 'ready',
        conversations: fileStats.rowCount,
        people: 0,
        closedDeals: 0,
        cleanSaved: fileStats.rowCount,
        fileRowCount: fileStats.rowCount,
        detailsRemoved: fileStats.maskCount,
        heldBack: 0,
        buckets: fileStats.buckets,
        fileSizeBytes: fileStats.sizeBytes,
        simRunId: `live-${id}`,
        filePath: fp,
      });
    }

    return {
      datasets: out.sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
      skippedFailedCount,
    };
  }

  private previewDataset(id: string): { items: DatasetPreviewItem[]; buckets: Record<string, number>; denied?: boolean } {
    const registeredFp = this.meta.files?.[id];
    if (registeredFp && isSealedHoldoutFile(registeredFp)) {
      return { items: [], buckets: {}, denied: true };
    }
    const { datasets } = this.listDatasets();
    const rec = datasets.find((d) => d.id === id);
    if (!rec || !rec.filePath || !fs.existsSync(rec.filePath)) {
      return { items: [], buckets: {} };
    }
    if (isSealedHoldoutFile(rec.filePath)) {
      return { items: [], buckets: {}, denied: true };
    }
    try {
      const lines = fs
        .readFileSync(rec.filePath, 'utf8')
        .split(/\r?\n/)
        .filter((l) => l.trim())
        .slice(0, 60);
      const parsed: DatasetPreviewItem[] = [];
      const buckets: Record<string, number> = {};

      for (let i = 0; i < lines.length; i++) {
        try {
          const row = JSON.parse(lines[i]) as Record<string, unknown>;
          if (row.split === 'holdout') continue;
          const rawMsgs = Array.isArray(row.messages)
            ? row.messages
            : Array.isArray(row.turns)
              ? row.turns
              : [];
          const rawGaps = Array.isArray(row.relative_turn_gaps_sec) ? row.relative_turn_gaps_sec : null;
          let maskHits = 0;
          const messages: DatasetPreviewMessage[] = rawMsgs
            .map((m, msgIdx) => {
              if (!m || typeof m !== 'object') return null;
              const o = m as Record<string, unknown>;
              const r = String(o.role || 'person').toLowerCase();
              const rawText = String(o.content || o.text || '');
              const text = humanizeRedactions(rawText).slice(0, 800);
              if (!text.trim()) return null;
              maskHits += countMasks(text);
              const gapVal = rawGaps?.[msgIdx];
              const gapSec =
                typeof gapVal === 'number' && Number.isFinite(gapVal) ? gapVal : undefined;
              return {
                role: r === 'assistant' || r === 'alex' ? 'alex' : r === 'tool' ? 'tool' : 'person',
                text,
                ...(gapSec !== undefined ? { gapSec } : {}),
              } as DatasetPreviewMessage;
            })
            .filter((x): x is DatasetPreviewMessage => x !== null);

          if (!messages.length) continue;

          const rawBucket = typeof row.bucket === 'string' && row.bucket.trim() ? row.bucket.trim() : null;
          if (rawBucket) buckets[rawBucket] = (buckets[rawBucket] ?? 0) + 1;

          // Natural title from first meaningful user message instead of generic "Conversation #1"
          const firstUser =
            messages.find((m) => m.role === 'person' && m.text.trim().length > 10)?.text ??
            messages.find((m) => m.role === 'person')?.text ??
            messages[0].text;
          const compactTitle = firstUser.replace(/\s+/g, ' ').trim();
          const title =
            typeof row.title === 'string' && row.title.trim()
              ? row.title.trim()
              : compactTitle.length > 68
                ? `${compactTitle.slice(0, 65).trimEnd()}…`
                : compactTitle;

          parsed.push({
            id: String(row.id || row.chat_key || `item-${i + 1}`),
            title,
            bucket: rawBucket,
            bucketLabel: rawBucket ? humanizeBucket(rawBucket) : null,
            outcome: row.closed_deal || rawBucket === 'deep_closing' ? 'closed_deal' : rawBucket === 'multiday_followup' ? 'follow_up' : 'resolved',
            turns: messages.length,
            detailsRemoved: Math.max(Number(row.pii_masked || 0) || 0, maskHits),
            messages,
          });
        } catch {
          // skip malformed row
        }
      }
      return { items: parsed, buckets };
    } catch {
      return { items: [], buckets: {} };
    }
  }

  private buildDownloadJsonl(id: string): { filename: string; content: string; denied?: boolean } | null {
    const registeredFp = this.meta.files?.[id];
    if (registeredFp && isSealedHoldoutFile(registeredFp)) {
      return { filename: '', content: '', denied: true };
    }
    const { datasets } = this.listDatasets();
    const rec = datasets.find((d) => d.id === id);
    if (!rec || !rec.filePath || !fs.existsSync(rec.filePath)) return null;
    if (isSealedHoldoutFile(rec.filePath)) {
      return { filename: '', content: '', denied: true };
    }
    const safeSlug = id.replace(/[^A-Za-z0-9._-]/g, '-');
    return {
      filename: `${safeSlug}.jsonl`,
      content: fs.readFileSync(rec.filePath, 'utf8'),
    };
  }

  async handleRequest(req: IncomingMessage, res: ServerResponse, url: string): Promise<boolean> {
    if (req.method === 'GET' && url === '/_alex/connect/datasets') {
      const { datasets, skippedFailedCount } = this.listDatasets();
      sendJson(res, 200, {
        ok: true,
        folders: this.meta.folders,
        datasets,
        skippedFailedCount,
      });
      return true;
    }

    if (req.method === 'POST' && url === '/_alex/connect/datasets/folders') {
      const body = await readJson(req);
      const rawName = typeof body.name === 'string' ? body.name.trim().slice(0, 32) : '';
      if (!rawName) {
        sendJson(res, 400, { error: 'O nome da pasta é obrigatório.' });
        return true;
      }
      if (this.meta.folders.length >= 24) {
        sendJson(res, 400, { error: 'Limite de pastas atingido.' });
        return true;
      }
      let id = slugify(rawName);
      let n = 2;
      while (this.meta.folders.some((f) => f.id === id)) {
        id = `${slugify(rawName).slice(0, 20)}-${n++}`;
      }
      const folder: DatasetFolder = { id, name: rawName, builtIn: false };
      this.meta.folders.push(folder);
      this.saveMeta();
      sendJson(res, 200, { ok: true, folder, folders: this.meta.folders });
      return true;
    }

    if (req.method === 'POST' && url === '/_alex/connect/datasets/move') {
      const body = await readJson(req);
      const datasetId = typeof body.datasetId === 'string' ? body.datasetId.trim() : '';
      const folderId = typeof body.folderId === 'string' ? body.folderId.trim() : '';
      if (!RE_DATASET_ID.test(datasetId) || !this.meta.folders.some((f) => f.id === folderId)) {
        sendJson(res, 400, { error: 'Identificador de conjunto ou pasta inválido.' });
        return true;
      }
      this.meta.assignments[datasetId] = folderId;
      this.saveMeta();
      sendJson(res, 200, { ok: true, datasetId, folderId });
      return true;
    }

    if (req.method === 'POST' && url === '/_alex/connect/datasets/register') {
      const body = await readJson(req);
      const datasetId = typeof body.datasetId === 'string' ? body.datasetId.trim() : '';
      const filePath = typeof body.filePath === 'string' ? body.filePath.trim() : '';
      if (!RE_DATASET_ID.test(datasetId) || !filePath || !/\.(?:jsonl|ndjson|json)$/i.test(filePath)) {
        sendJson(res, 400, { error: 'Informe um datasetId válido e um caminho .jsonl/.json.' });
        return true;
      }
      if (isSealedHoldoutPath(filePath)) {
        sendJson(res, 403, { error: 'Acesso negado: arquivos de holdout selados não podem ser registrados.' });
        return true;
      }
      const resolved = fs.existsSync(filePath) ? fs.realpathSync(filePath) : path.resolve(filePath);
      if (isSealedHoldoutFile(resolved)) {
        sendJson(res, 403, { error: 'Acesso negado: conteúdo ou permissão de holdout selado.' });
        return true;
      }
      const allowedRoots = discoverAllowedDataRoots(this.runtimeRoot);
      if (
        !allowedRoots.some((root) => resolved === root || resolved.startsWith(`${root}${path.sep}`)) ||
        !fs.existsSync(resolved) ||
        !fs.statSync(resolved).isFile()
      ) {
        sendJson(res, 400, { error: 'Arquivo do conjunto não encontrado em um diretório limpo permitido.' });
        return true;
      }
      this.meta.files = this.meta.files ?? {};
      this.meta.files[datasetId] = resolved;
      this.saveMeta();
      sendJson(res, 200, { ok: true, datasetId, filePath: resolved });
      return true;
    }

    const previewMatch = /^\/_alex\/connect\/datasets\/([^/]+)\/preview$/.exec(url);
    if (req.method === 'GET' && previewMatch) {
      const id = decodeURIComponent(previewMatch[1]);
      if (!RE_DATASET_ID.test(id)) {
        sendJson(res, 400, { error: 'Identificador de conjunto inválido.' });
        return true;
      }
      const { items, buckets, denied } = this.previewDataset(id);
      if (denied) {
        sendJson(res, 403, { error: 'Acesso negado: arquivos de holdout selados não podem ser visualizados.' });
        return true;
      }
      sendJson(res, 200, { ok: true, id, items, buckets });
      return true;
    }

    const downloadMatch = /^\/_alex\/connect\/datasets\/([^/]+)\/download$/.exec(url);
    if (req.method === 'GET' && downloadMatch) {
      const id = decodeURIComponent(downloadMatch[1]);
      if (!RE_DATASET_ID.test(id)) {
        sendJson(res, 400, { error: 'Identificador de conjunto inválido.' });
        return true;
      }
      const file = this.buildDownloadJsonl(id);
      if (file?.denied) {
        sendJson(res, 403, { error: 'Acesso negado: arquivos de holdout selados não podem ser baixados.' });
        return true;
      }
      if (!file) {
        sendJson(res, 404, { error: 'Arquivo limpo do conjunto ainda não anexado.' });
        return true;
      }
      res.statusCode = 200;
      res.setHeader('content-type', 'application/x-ndjson; charset=utf-8');
      res.setHeader('content-disposition', `attachment; filename="${file.filename}"`);
      res.setHeader('cache-control', 'no-store');
      res.end(file.content);
      return true;
    }

    return false;
  }
}
