import { execFile, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import type {
  GuardActionLabel,
  GuardChatFilter,
  GuardChatResponse,
  GuardProposal,
  GuardProposalKind,
  GuardRoleScope,
  GuardRule,
  GuardRuleKind,
  GuardRuleSource,
  GuardRuleStatus,
  GuardStatusLabel,
  GuardTableResponse,
  GuardTableRow,
  GuardTestVerdict,
  LinguistCardAction,
  LinguistInboxCard,
  OntologyConfig,
  OntologyState,
  RuntimeOntologySchemaSummary,
} from '../src/lib/ontologyApi.ts';
import { humanizeRedactions } from '../src/lib/redaction.ts';
import {
  compareVersion,
  parseOntSemver,
  validateScorecardsInvariants,
  type Metric,
  type PromotionLock4Tuple,
  type ScorecardsDoc,
  type StewardMode,
} from '../src/lib/simworldContract.ts';

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, '..');

const RE_EXTRA_PII: Array<{ label: string; re: RegExp }> = [
  { label: 'CPF', re: /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/ },
  { label: 'CNPJ', re: /\b\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}\b/ },
  { label: 'e-mail', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
  { label: 'telefone', re: /(?:\+?55\s*)?(?:\(?\d{2}\)?\s*)?(?:9\d{4}|\d{4})[-.\s]?\d{4}\b/ },
];

const RE_BAD_LABEL = /^[a-z_]+$|[{}()]/;
const RE_CARD_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{1,96}$/;
const RE_RULE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{1,96}$/;

const SEALED_HOLDOUT_SEGMENTS = [
  'evals/cases',
  'evals/followup-cases',
  'evals/business',
];

export function resolveAlexBinary(binName: string, envOverride?: string): string {
  const candidates = [
    envOverride,
    process.env.ALEX_REPO_ROOT ? path.join(process.env.ALEX_REPO_ROOT, 'target', 'release', binName) : undefined,
    process.env.ALEX_REPO_ROOT ? path.join(process.env.ALEX_REPO_ROOT, 'target', 'debug', binName) : undefined,
    path.join(os.homedir(), '.alex', 'plugins', binName),
    path.resolve(WEB_ROOT, '..', '..', '..', 'alex-harness', 'target', 'release', binName),
    path.resolve(WEB_ROOT, '..', '..', '..', 'alex-harness', 'target', 'debug', binName),
  ].filter((p): p is string => Boolean(p));

  for (const candidate of candidates) {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      // try next candidate
    }
  }
  return binName;
}

/** Run real alex-dataguard scrub + supplemental pattern guard on linguist-entered text. */
export async function scanTextWithDataGuard(
  text: string,
): Promise<{ clean: boolean; hitCategory: string | null }> {
  const trimmed = text.trim();
  if (!trimmed) return { clean: true, hitCategory: null };

  for (const rule of RE_EXTRA_PII) {
    if (rule.re.test(trimmed)) {
      return { clean: false, hitCategory: rule.label };
    }
  }

  const dataguardBin = resolveAlexBinary('alex-dataguard', process.env.ALEX_DATAGUARD_BIN);
  if (!path.isAbsolute(dataguardBin) && dataguardBin === 'alex-dataguard') {
    // Try PATH only if available; otherwise pattern check above already ran.
    try {
      await execFileAsync('which', ['alex-dataguard'], { timeout: 1500 });
    } catch {
      return { clean: true, hitCategory: null };
    }
  } else if (!fs.existsSync(dataguardBin)) {
    return { clean: true, hitCategory: null };
  }

  return new Promise((resolve) => {
    execFile(
      dataguardBin,
      ['scrub', '--text', trimmed, '--json'],
      { timeout: 4000, maxBuffer: 512 * 1024 },
      (err, stdout) => {
        if (err) {
          resolve({ clean: true, hitCategory: null });
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as {
            tag_count?: number;
            redactions?: Array<{ category?: string }>;
          };
          if (typeof parsed.tag_count === 'number' && parsed.tag_count > 0) {
            const cat = parsed.redactions?.[0]?.category || 'dado pessoal';
            resolve({ clean: false, hitCategory: cat });
            return;
          }
        } catch {
          // ignore
        }
        resolve({ clean: true, hitCategory: null });
      },
    );
  });
}

function normalizePosix(p: string): string {
  return p.replace(/\\/g, '/').toLowerCase();
}

function resolveWithSymlinks(rawPath: string): string {
  const abs = path.resolve(rawPath);
  try {
    if (fs.existsSync(abs)) return fs.realpathSync(abs);
    const parent = path.dirname(abs);
    if (fs.existsSync(parent)) {
      return path.join(fs.realpathSync(parent), path.basename(abs));
    }
  } catch {
    // keep lexical path
  }
  return abs;
}

function matchesHoldoutNaming(candidatePath: string): boolean {
  const norm = normalizePosix(candidatePath);
  if (/holdout/i.test(norm)) return true;
  return SEALED_HOLDOUT_SEGMENTS.some((seg) => norm.includes(`/${seg}`) || norm.endsWith(seg));
}

/**
 * Hard Holdout Isolation check (`isSealedHoldoutPath`):
 * Rejects any path matching `/holdout/i`, `evals/cases`, `evals/followup-cases`,
 * `evals/business`, or any regular file with POSIX sealed mode `(st.mode & 0o277) === 0` (`0400`/`0000`).
 */
export function isSealedHoldoutPath(rawPath: string): boolean {
  if (!rawPath || typeof rawPath !== 'string' || rawPath.includes('\0')) return true;
  if (matchesHoldoutNaming(rawPath)) return true;
  const resolved = resolveWithSymlinks(rawPath);
  if (matchesHoldoutNaming(resolved)) return true;

  try {
    if (fs.existsSync(resolved)) {
      const st = fs.statSync(resolved);
      if (st.isFile() && (st.mode & 0o277) === 0) {
        return true;
      }
      if (st.isDirectory() && (st.mode & 0o777) === 0) {
        return true;
      }
    }
  } catch {
    return true;
  }
  return false;
}

/** Checks JSON / JSONL payload contents for `split === "holdout"` across ALL lines. */
export function hasHoldoutContent(filePath: string): boolean {
  if (isSealedHoldoutPath(filePath)) return true;
  try {
    if (!fs.existsSync(filePath)) return false;
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    const ext = path.extname(filePath).toLowerCase();
    const raw = fs.readFileSync(filePath, 'utf8');
    if (ext === '.jsonl' || ext === '.ndjson') {
      const lines = raw.split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as { split?: unknown };
          if (parsed && parsed.split === 'holdout') return true;
        } catch {
          // ignore malformed line
        }
      }
      return false;
    }
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (parsed && parsed.split === 'holdout') return true;
  } catch {
    // non-fatal
  }
  return false;
}

export function isSealedHoldoutFile(filePath: string): boolean {
  return isSealedHoldoutPath(filePath) || hasHoldoutContent(filePath);
}

function splitEnvPaths(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(/[,:]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function readOntologyConfig(runtimeRoot: string): OntologyConfig {
  const cfgPath = path.join(runtimeRoot, 'ontology-config.json');
  try {
    if (!fs.existsSync(cfgPath)) return {};
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as Partial<OntologyConfig>;
    const cleanArray = (arr: unknown) =>
      Array.isArray(arr)
        ? arr
            .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
            .map((x) => path.resolve(x.trim()))
            .filter((x) => !isSealedHoldoutPath(x))
        : undefined;
    return {
      staged_dirs: cleanArray(parsed.staged_dirs),
      allowed_data_roots: cleanArray(parsed.allowed_data_roots),
      simworld_drops_dir:
        typeof parsed.simworld_drops_dir === 'string' &&
        parsed.simworld_drops_dir.trim() &&
        !isSealedHoldoutPath(parsed.simworld_drops_dir)
          ? path.resolve(parsed.simworld_drops_dir.trim())
          : undefined,
      schema_path:
        typeof parsed.schema_path === 'string' &&
        parsed.schema_path.trim() &&
        !isSealedHoldoutPath(parsed.schema_path)
          ? path.resolve(parsed.schema_path.trim())
          : undefined,
      state_dir:
        typeof parsed.state_dir === 'string' &&
        parsed.state_dir.trim() &&
        !isSealedHoldoutPath(parsed.state_dir)
          ? path.resolve(parsed.state_dir.trim())
          : undefined,
    };
  } catch {
    return {};
  }
}

function readRegisteredDatasetDirs(runtimeRoot: string): string[] {
  const metaPath = path.join(runtimeRoot, 'datasets-meta.json');
  const dirs: string[] = [];
  try {
    if (!fs.existsSync(metaPath)) return dirs;
    const parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as { files?: Record<string, unknown> };
    if (parsed.files && typeof parsed.files === 'object') {
      for (const fp of Object.values(parsed.files)) {
        if (typeof fp !== 'string' || !fp.trim()) continue;
        if (isSealedHoldoutPath(fp)) continue;
        const abs = path.resolve(fp);
        dirs.push(path.dirname(abs));
      }
    }
  } catch {
    // ignore
  }
  return dirs;
}

function dedupeExistingDirs(candidates: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of candidates) {
    if (!raw || isSealedHoldoutPath(raw)) continue;
    const abs = path.resolve(raw);
    if (seen.has(abs)) continue;
    seen.add(abs);
    out.push(abs);
  }
  return out;
}

export function discoverStagedDirs(runtimeRoot: string): string[] {
  const cfg = readOntologyConfig(runtimeRoot);
  return dedupeExistingDirs([
    ...(cfg.staged_dirs ?? []),
    ...readRegisteredDatasetDirs(runtimeRoot),
    path.join(runtimeRoot, 'datasets'),
    ...splitEnvPaths(process.env.ALEX_STAGED_DIRS),
  ]);
}

export function discoverAllowedDataRoots(runtimeRoot: string): string[] {
  const cfg = readOntologyConfig(runtimeRoot);
  return dedupeExistingDirs([
    runtimeRoot,
    ...(cfg.allowed_data_roots ?? []),
    ...(cfg.staged_dirs ?? []),
    ...readRegisteredDatasetDirs(runtimeRoot),
    path.join(runtimeRoot, 'datasets'),
    path.join(runtimeRoot, 'simworld-drops'),
    ...splitEnvPaths(process.env.ALEX_ALLOWED_DATA_ROOTS),
    ...splitEnvPaths(process.env.ALEX_STAGED_DIRS),
    os.tmpdir(),
    '/tmp',
  ]);
}

export function discoverWatchRoots(runtimeRoot: string): string[] {
  const cfg = readOntologyConfig(runtimeRoot);
  return dedupeExistingDirs([
    ...(cfg.allowed_data_roots ?? []),
    ...(cfg.staged_dirs ?? []),
    ...readRegisteredDatasetDirs(runtimeRoot),
    path.join(os.homedir(), '.alex'),
    runtimeRoot,
    ...splitEnvPaths(process.env.ALEX_ALLOWED_DATA_ROOTS),
    ...splitEnvPaths(process.env.ALEX_STAGED_DIRS),
    os.tmpdir(),
    '/tmp',
  ]);
}

export function discoverSimWorldDropDirs(runtimeRoot: string): string[] {
  const cfg = readOntologyConfig(runtimeRoot);
  return dedupeExistingDirs([
    path.join(runtimeRoot, 'simworld-drops'),
    ...(cfg.simworld_drops_dir ? [cfg.simworld_drops_dir] : []),
    ...splitEnvPaths(process.env.ALEX_SIMWORLD_DROPS_DIR),
  ]);
}

interface PersistedOntologyState {
  schema: 'alex.ontology.state.v1';
  ontology_semver: string;
  ontology_backward_compat_base: string;
  steward_mode: StewardMode;
  promotion_lock: PromotionLock4Tuple;
  pinned_ontology_view: string;
  schema_path?: string;
}

interface PersistedInboxStore {
  schema: 'alex.ontology.inbox_store.v1';
  cards: LinguistInboxCard[];
}

interface PersistedGuardRulesStore {
  schema: 'alex.ontology.guard_rules.v1';
  rules: GuardRule[];
}

function atomicWriteJson0600(filePath: string, data: unknown): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    // non-fatal
  }
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, filePath);
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // non-fatal
  }
}

function appendJsonl0600(filePath: string, row: unknown): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.appendFileSync(filePath, `${JSON.stringify(row)}\n`, { encoding: 'utf8', mode: 0o600 });
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // non-fatal
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.writableEnded) return;
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(body));
}

async function readJsonBody(req: IncomingMessage, maxBytes = 262_144): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw Object.assign(new Error('Corpo da requisição excede o limite permitido.'), { statusCode: 413 });
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw Object.assign(new Error('Esperado um objeto JSON válido.'), { statusCode: 400 });
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if ((err as { statusCode?: number })?.statusCode) throw err;
    throw Object.assign(new Error('JSON inválido no corpo da requisição.'), { statusCode: 400 });
  }
}

function bumpMinorOntVersion(cur: string): string {
  const parsed = parseOntSemver(cur);
  if (!parsed) return 'ont-1.1.0';
  return `ont-${parsed.major}.${parsed.minor + 1}.0`;
}

function humanizeSlugPt(raw: string): string {
  const map: Record<string, string> = {
    multiday_followup: 'Acompanhamento em vários dias',
    deep_closing: 'Conclusão aprofundada',
    mid_funnel_objection: 'Dúvidas durante o atendimento',
    multimodal_media: 'Mensagens com áudio ou mídia',
    short_drop: 'Encerramento rápido',
  };
  if (map[raw]) return map[raw];
  const cleaned = raw.trim().replace(/[_-]+/g, ' ').replace(/\s+/g, ' ');
  return cleaned ? cleaned.charAt(0).toUpperCase() + cleaned.slice(1) : 'Nova categoria';
}

function defaultState(runtimeRoot: string): PersistedOntologyState {
  const digest = crypto.createHash('sha256').update(`alex.ontology.holdout.default|${runtimeRoot}`).digest('hex');
  return {
    schema: 'alex.ontology.state.v1',
    ontology_semver: 'ont-1.0.0',
    ontology_backward_compat_base: 'ont-1.0.0',
    steward_mode: 'propose',
    promotion_lock: {
      harness_gen: 'gen-0001',
      weights_semver: '1.0.3',
      ontology_semver: 'ont-1.0.0',
      ontology_backward_compat_base: 'ont-1.0.0',
      holdout_sha256: `sha256:${digest}`,
      steward_mode: 'propose',
      inner_ring_v0_pass: true,
      shadow_extensions: [],
    },
    pinned_ontology_view: 'ont-1.0.0',
  };
}

function isValidGuardKind(raw: unknown): raw is GuardRuleKind {
  return raw === 'preserve' || raw === 'ground_from_tool' || raw === 'redact' || raw === 'policy_checks';
}

function normalizeGuardSource(raw: unknown): GuardRuleSource {
  if (raw === 'auto_suggested') return 'auto_suggested';
  if (raw === 'natural_language_pt_br' || raw === 'natural_language') return 'natural_language_pt_br';
  if (raw === 'csv_batch') return 'csv_batch';
  return 'manual';
}

function normalizeGuardStatus(raw: unknown, activeFallback?: boolean): GuardRuleStatus {
  if (raw === 'active' || raw === 'proposed' || raw === 'dismissed') return raw;
  return activeFallback === false ? 'dismissed' : 'active';
}

function normalizeRuleTerm(raw: string | null | undefined): string {
  if (!raw) return '';
  return raw
    .trim()
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function hasWildcardOrGlob(text: string, isStrictTerm: boolean): boolean {
  if (!text) return false;
  if (/[*?]/.test(text) || text.includes('.*') || text.includes('.+')) return true;
  if (/\\[wds]/i.test(text)) return true;
  if (isStrictTerm && (text.includes('[') || text.includes(']'))) return true;
  // Reject character-class globs like [a-z], [0-9], [abc] even in descriptions/titles
  if (/\[(?:[^\]\n]*-[^\]\n]*|[a-z0-9,\s]+)\]/.test(text)) return true;
  return false;
}

function normalizeRoleScope(raw: unknown): GuardRoleScope {
  if (typeof raw !== 'string') return 'any';
  const low = raw.trim().toLowerCase();
  if (low === 'assistant_only' || low === 'assistant' || low === 'agent_only' || low === 'agent') {
    return 'assistant_only';
  }
  if (low === 'user_only' || low === 'user' || low === 'customer_only' || low === 'customer') {
    return 'user_only';
  }
  return 'any';
}

function roleScopeOverlaps(a: GuardRoleScope, b: GuardRoleScope): boolean {
  return a === 'any' || b === 'any' || a === b;
}

function foldSearchText(s: string): string {
  return s
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
}

function parseTomlFile(filePath: string): Record<string, unknown> | null {
  try {
    const bunGlobal = (globalThis as { Bun?: { TOML?: { parse: (src: string) => unknown } } }).Bun;
    if (bunGlobal?.TOML?.parse) {
      const parsed = bunGlobal.TOML.parse(fs.readFileSync(filePath, 'utf8'));
      return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
    }
  } catch {
    // fall through to stdlib tomllib parser
  }
  try {
    const stdout = execFileSync(
      'python3',
      [
        '-c',
        'import json, sys, tomllib\nwith open(sys.argv[1], "rb") as f:\n    sys.stdout.write(json.dumps(tomllib.load(f), ensure_ascii=False))\n',
        filePath,
      ],
      { encoding: 'utf8', maxBuffer: 24 * 1024 * 1024, timeout: 5000 },
    );
    const parsed = JSON.parse(stdout);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

interface ParsedStagedOntology {
  filePath: string;
  mtimeMs: number;
  rules: GuardRule[];
  frozenVetoes: Array<{ id: string; label_ui: string }>;
  explicitReadonlyRuleIds: Set<string>;
  summary: RuntimeOntologySchemaSummary;
}

function deriveAgentDisplayName(agentId: string, rules: GuardRule[]): string {
  const foldedId = foldSearchText(agentId.trim());
  if (!foldedId) return 'o agente';
  for (const r of rules) {
    if (r.kind === 'preserve' && r.role_scope === 'assistant_only' && r.term) {
      if (foldSearchText(r.term.trim()) === foldedId && /[^\x00-\x7f]/.test(r.term)) {
        return r.term.trim();
      }
    }
  }
  for (const r of rules) {
    if (r.kind === 'preserve' && r.role_scope === 'assistant_only' && r.term) {
      if (foldSearchText(r.term.trim()) === foldedId) return r.term.trim();
    }
  }
  return humanizeSlugPt(agentId);
}

function validateGuardRulePolicy(
  candidate: {
    kind: GuardRuleKind;
    role_scope?: GuardRoleScope;
    term?: string;
    title: string;
    description?: string;
    target_field?: string | null;
    status?: GuardRuleStatus;
    active?: boolean;
  },
  existingRules: GuardRule[],
): void {
  const termField = candidate.term || candidate.target_field || '';
  if (
    hasWildcardOrGlob(termField, true) ||
    hasWildcardOrGlob(candidate.title, false) ||
    hasWildcardOrGlob(candidate.description || '', false)
  ) {
    throw Object.assign(new Error('Curingas (*, ?, [...]) não são permitidos; informe termos explícitos.'), {
      statusCode: 400,
    });
  }

  const isCandidateActive =
    candidate.status !== undefined ? candidate.status === 'active' : candidate.active !== false;
  if (!isCandidateActive) return;

  const isAllow = candidate.kind === 'preserve';
  const isDeny =
    candidate.kind === 'redact' ||
    candidate.kind === 'policy_checks' ||
    candidate.kind === 'ground_from_tool';
  if (!isAllow && !isDeny) return;

  const candTerms = new Set(
    [
      normalizeRuleTerm(candidate.term),
      normalizeRuleTerm(candidate.target_field),
      normalizeRuleTerm(candidate.title),
    ].filter(Boolean),
  );
  if (candTerms.size === 0) return;

  const candScope = normalizeRoleScope(candidate.role_scope);
  for (const existing of existingRules) {
    const isExistingActive =
      existing.status !== undefined ? existing.status === 'active' : existing.active !== false;
    if (!isExistingActive) continue;
    const exAllow = existing.kind === 'preserve';
    const exDeny =
      existing.kind === 'redact' ||
      existing.kind === 'policy_checks' ||
      existing.kind === 'ground_from_tool';
    if ((isAllow && exDeny) || (isDeny && exAllow)) {
      if (!roleScopeOverlaps(candScope, normalizeRoleScope(existing.role_scope))) {
        continue;
      }
      const exTerms = [
        normalizeRuleTerm(existing.term),
        normalizeRuleTerm(existing.target_field),
        normalizeRuleTerm(existing.title),
      ].filter(Boolean);
      const conflict = exTerms.find((t) => candTerms.has(t));
      if (conflict) {
        throw Object.assign(
          new Error(
            `Conflito de regra (permitir ∩ bloquear ≠ ∅): "${candidate.term || candidate.target_field || candidate.title}" já está ativo na lista oposta para o mesmo papel de fala.`,
          ),
          { statusCode: 400 },
        );
      }
    }
  }
}

function buildCanonicalGuardRule(input: {
  id?: string;
  kind: GuardRuleKind;
  source: GuardRuleSource;
  role_scope?: GuardRoleScope;
  readonly?: boolean;
  title: string;
  description: string;
  term?: string | null;
  human_label?: string | null;
  target_field?: string | null;
  tool_source?: string | null;
  status?: GuardRuleStatus;
  since?: string | null;
  created_at?: string;
  updated_at?: string;
}): GuardRule {
  const now = new Date().toISOString();
  const title = (input.human_label || input.title).trim().slice(0, 120);
  const rawTerm = (input.term || input.target_field || title).trim().slice(0, 120);
  const status: GuardRuleStatus = input.status ?? 'active';
  const id =
    input.id && /^[a-z][a-z0-9_-]{0,63}$/.test(input.id)
      ? input.id
      : `gr_${crypto.randomBytes(6).toString('hex')}`;
  return {
    id,
    kind: input.kind,
    source: input.source,
    role_scope: normalizeRoleScope(input.role_scope),
    readonly: input.readonly === true ? true : undefined,
    term: rawTerm,
    term_or_description: rawTerm,
    human_label: title,
    description: input.description.trim().slice(0, 400),
    status,
    since: input.since ?? null,
    title,
    target_field: input.target_field ?? rawTerm,
    tool_source: input.tool_source ?? null,
    active: status === 'active',
    created_at: input.created_at ?? now,
    updated_at: input.updated_at ?? now,
  };
}

function parseNaturalPtBrGuardRule(prompt: string): {
  kind: GuardRuleKind;
  source: GuardRuleSource;
  role_scope: GuardRoleScope;
  title: string;
  description: string;
  target_field: string;
  tool_source: string | null;
} {
  const clean = prompt.trim().replace(/\s+/g, ' ');
  const low = clean.toLowerCase();

  let kind: GuardRuleKind = 'policy_checks';
  let targetField = 'regra_atendimento';
  let toolSource: string | null = null;

  if (/(ocultar|mascarar|esconder|cpf|telefone|celular|e-mail|email|endere[çc]o|dados pessoais|pii|privacidade)/.test(low)) {
    kind = 'redact';
    if (/cpf/.test(low)) targetField = 'cpf';
    else if (/telefone|celular|whatsapp/.test(low)) targetField = 'telefone';
    else if (/e-mail|email/.test(low)) targetField = 'email';
    else if (/endere[çc]o/.test(low)) targetField = 'endereco';
    else targetField = 'dado_pessoal';
  } else if (/(ferramenta|consulta|tabela|cota[çc][ãa]o|mensalidade|pre[çc]o|desconto|sac|coparticipa[çc][ãa]o|ground)/.test(low)) {
    kind = 'ground_from_tool';
    if (/mensalidade|pre[çc]o|valor|cota[çc][ãa]o/.test(low)) targetField = 'valor_mensalidade';
    else if (/desconto|campanha/.test(low)) targetField = 'desconto_campanha';
    else if (/sac|telefone/.test(low)) targetField = 'telefone_sac';
    else targetField = 'dado_da_ferramenta';
    toolSource = 'tool_lookup';
  } else if (/(preservar|manter|n[ãa]o alterar|n[ãa]o apagar|manter intacto|n[ãa]o mascarar)/.test(low)) {
    kind = 'preserve';
    if (/idade/.test(low)) targetField = 'idade';
    else if (/cidade|bairro|regi[ãa]o/.test(low)) targetField = 'cidade';
    else if (/valor|pre[çc]o|mensalidade/.test(low)) targetField = 'valor_mensalidade';
    else targetField = 'contexto_negocio';
  } else {
    kind = 'policy_checks';
    if (/urg[êe]ncia|emerg[êe]ncia/.test(low)) targetField = 'urgencia_medica';
    else if (/encerrar|sair|opt[- ]?out|n[ãa]o quero/.test(low)) targetField = 'pedido_encerramento';
    else targetField = 'regra_atendimento';
  }

  const kindTitles: Record<GuardRuleKind, string> = {
    preserve: 'Preservar informação importante',
    ground_from_tool: 'Confirmar valor direto da ferramenta',
    redact: 'Proteger dado pessoal na conversa',
    policy_checks: 'Verificação obrigatória de atendimento',
  };

  const titleBody = clean.length > 72 ? `${clean.slice(0, 69).trimEnd()}…` : clean;
  const title = titleBody || kindTitles[kind];
  const descriptionByKind: Record<GuardRuleKind, string> = {
    preserve: `Mantém visível no contexto de atendimento: ${clean}`,
    ground_from_tool: `Exige confirmação automática em ferramenta antes de responder: ${clean}`,
    redact: `Remove e substitui por etiqueta segura antes de salvar ou exibir: ${clean}`,
    policy_checks: `Garante que o agente cumpra a verificação de segurança: ${clean}`,
  };

  return {
    kind,
    source: 'natural_language_pt_br',
    role_scope: /(somente assistente|apenas assistente|s[oó] assistente|falas d[oa] assistente|falas d[oa] agente|assistant[_ ]only)/.test(low)
      ? 'assistant_only'
      : /(somente cliente|apenas cliente|s[oó] cliente|falas do cliente|user[_ ]only)/.test(low)
        ? 'user_only'
        : 'any',
    title,
    description: descriptionByKind[kind],
    target_field: targetField,
    tool_source: toolSource,
  };
}

type GuardMode = GuardTableRow['wanted_mode'];

interface GuardTableRowOverride {
  id: string;
  name?: string;
  rule?: string;
  action?: GuardActionLabel;
  status?: GuardStatusLabel;
  kind?: GuardRuleKind;
  wanted_mode?: GuardMode;
  effective_mode?: GuardMode;
  role_scope?: GuardRoleScope;
  term?: string;
  deleted?: boolean;
  updated_at: string;
}

interface PersistedGuardOverridesStore {
  schema: 'alex.ontology.guard_overrides.v1';
  overrides: Record<string, GuardTableRowOverride>;
}

interface PendingGuardProposalRecord {
  proposal: GuardProposal;
  base_revision_sha256: string;
  target_row_revision_sha256?: string;
  delete_rule?: boolean;
  inbox_card_id?: string;
  created_at: number;
}

interface BuiltGuardTableSnapshot {
  cacheKey: string;
  rows: GuardTableRow[];
  rawRows: GuardTableRow[];
  revision_sha256: string;
  searchTermsByRowId: Map<string, string[]>;
  allKnownTermsFolded: Set<string>;
  preserveTermsByRowId: Map<string, { row: GuardTableRow; terms: string[] }>;
  inboxProposals: PendingGuardProposalRecord[];
  agentDisplayName: string | null;
  schemaVersion: string | null;
}

const VALID_GUARD_ACTIONS: readonly GuardActionLabel[] = [
  'Manter',
  'Bloquear',
  'Avisar',
  'Ocultar',
  'Chamar humano',
];

const VALID_GUARD_STATUSES: readonly GuardStatusLabel[] = [
  'Ativa',
  'Em teste',
  'Proposta',
  'Desligada',
  'Fixa',
];

const FIXA_REPLY = 'Essa é fixa. Ela faz parte da proteção básica e não pode ser desligada.';
const RAW_PII_REPLY = 'Essa mensagem tem um dado pessoal. Troca por um exemplo inventado.';
const STALE_PROPOSAL_ERROR =
  'A regra mudou enquanto esta proposta esperava. Peça ao Alex para gerar uma nova.';

function isValidBrazilCpfDigits(digits: string): boolean {
  if (!/^\d{11}$/.test(digits)) return false;
  if (/^(\d)\1{10}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i += 1) sum += Number(digits[i]) * (10 - i);
  let rev = 11 - (sum % 11);
  if (rev >= 10) rev = 0;
  if (rev !== Number(digits[9])) return false;
  sum = 0;
  for (let i = 0; i < 10; i += 1) sum += Number(digits[i]) * (11 - i);
  rev = 11 - (sum % 11);
  if (rev >= 10) rev = 0;
  return rev === Number(digits[10]);
}

function passesLuhnDigits(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function detectRawPiiDeterministic(text: string): { clean: boolean; hitCategory: string | null } {
  const trimmed = text.trim();
  if (!trimmed) return { clean: true, hitCategory: null };

  if (/\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/.test(trimmed)) {
    return { clean: false, hitCategory: 'CPF' };
  }
  if (/\bcpf\s*[:=-]?\s*\d{11}\b/i.test(trimmed)) {
    return { clean: false, hitCategory: 'CPF' };
  }
  for (const m of trimmed.matchAll(/\b(\d{11})\b/g)) {
    if (isValidBrazilCpfDigits(m[1])) {
      return { clean: false, hitCategory: 'CPF' };
    }
  }
  if (/\b\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}\b/.test(trimmed) || /\bcnpj\s*[:=-]?\s*\d{14}\b/i.test(trimmed)) {
    return { clean: false, hitCategory: 'CNPJ' };
  }
  if (/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/.test(trimmed)) {
    return { clean: false, hitCategory: 'e-mail' };
  }
  for (const m of trimmed.matchAll(/\b(?:\d{4}[-\s]?){3}\d{4}\b/g)) {
    const digits = m[0].replace(/\D/g, '');
    if (passesLuhnDigits(digits)) {
      return { clean: false, hitCategory: 'cartão' };
    }
  }
  if (
    /(?:\+?55\s*)?(?:\(\d{2}\)\s*|\b\d{2}\s+)(?:9\d{4}|\d{4})[-.\s]?\d{4}\b/.test(trimmed) ||
    /\b9\d{4}-\d{4}\b/.test(trimmed)
  ) {
    return { clean: false, hitCategory: 'telefone' };
  }
  if (
    /\brg\s*[:=-]?\s*\d{1,2}\.?\d{3}\.?\d{3}-?[0-9xX]\b/i.test(trimmed) ||
    /\b\d{2}\.\d{3}\.\d{3}-[0-9xX]\b/.test(trimmed)
  ) {
    return { clean: false, hitCategory: 'RG' };
  }
  return { clean: true, hitCategory: null };
}

async function maskPiiInMemory(text: string): Promise<{ masked: string; categories: string[] }> {
  let masked = text;
  const cats = new Set<string>();

  masked = masked.replace(/\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g, () => {
    cats.add('CPF');
    return '[CPF]';
  });
  masked = masked.replace(/\b(cpf\s*[:=-]?\s*)\d{11}\b/gi, (_m, prefix: string) => {
    cats.add('CPF');
    return `${prefix}[CPF]`;
  });
  masked = masked.replace(/\b(\d{11})\b/g, (full, digits: string) => {
    if (isValidBrazilCpfDigits(digits)) {
      cats.add('CPF');
      return '[CPF]';
    }
    return full;
  });
  masked = masked.replace(/\b\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}\b/g, () => {
    cats.add('CNPJ');
    return '[CNPJ]';
  });
  masked = masked.replace(/\b(cnpj\s*[:=-]?\s*)\d{14}\b/gi, (_m, prefix: string) => {
    cats.add('CNPJ');
    return `${prefix}[CNPJ]`;
  });
  masked = masked.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, () => {
    cats.add('e-mail');
    return '[E-MAIL]';
  });
  masked = masked.replace(/\b(?:\d{4}[-\s]?){3}\d{4}\b/g, (full) => {
    const digits = full.replace(/\D/g, '');
    if (passesLuhnDigits(digits)) {
      cats.add('cartão');
      return '[CARTÃO]';
    }
    return full;
  });
  masked = masked.replace(
    /(?:\+?55\s*)?(?:\(\d{2}\)\s*|\b\d{2}\s+)(?:9\d{4}|\d{4})[-.\s]?\d{4}\b/g,
    () => {
      cats.add('telefone');
      return '[TELEFONE]';
    },
  );
  masked = masked.replace(/\b9\d{4}-\d{4}\b/g, () => {
    cats.add('telefone');
    return '[TELEFONE]';
  });
  masked = masked.replace(/\b(rg\s*[:=-]?\s*)\d{1,2}\.?\d{3}\.?\d{3}-?[0-9xX]\b/gi, (_m, prefix: string) => {
    cats.add('RG');
    return `${prefix}[RG]`;
  });
  masked = masked.replace(/\b\d{2}\.\d{3}\.\d{3}-[0-9xX]\b/g, () => {
    cats.add('RG');
    return '[RG]';
  });

  // Optional fast in-memory pass through alex-dataguard (never persisted or logged)
  const dataguardBin = resolveAlexBinary('alex-dataguard', process.env.ALEX_DATAGUARD_BIN);
  if (path.isAbsolute(dataguardBin) && fs.existsSync(dataguardBin)) {
    try {
      const { stdout } = await execFileAsync(dataguardBin, ['scrub', '--text', masked, '--json'], {
        timeout: 1500,
        maxBuffer: 256 * 1024,
      });
      const parsed = JSON.parse(stdout) as {
        tag_count?: number;
        scrubbed_text?: string;
        redactions?: Array<{ category?: string }>;
      };
      if (typeof parsed.tag_count === 'number' && parsed.tag_count > 0 && typeof parsed.scrubbed_text === 'string') {
        masked = humanizeRedactions(parsed.scrubbed_text);
        for (const r of parsed.redactions ?? []) {
          if (r.category) cats.add(r.category);
        }
      }
    } catch {
      // deterministic mask above already ran
    }
  }

  return { masked, categories: [...cats] };
}

function actionToWantedMode(action: GuardActionLabel): GuardMode {
  switch (action) {
    case 'Manter':
      return 'allow';
    case 'Ocultar':
      return 'mask';
    case 'Avisar':
      return 'flag';
    case 'Chamar humano':
      return 'escalate';
    case 'Bloquear':
    default:
      return 'block';
  }
}

function actionToDefaultKind(action: GuardActionLabel, hintText = ''): GuardRuleKind {
  if (action === 'Manter') return 'preserve';
  if (action === 'Ocultar') return 'redact';
  if (
    action === 'Bloquear' &&
    /(ferramenta|consulta|tabela|pre[çc]o|mensalidade|desconto|valor|ground)/i.test(hintText)
  ) {
    return 'ground_from_tool';
  }
  return 'policy_checks';
}

function inferModesFromGuardRule(
  rule: GuardRule,
  fromStagedToml: boolean,
): { wanted_mode: GuardMode; effective_mode: GuardMode; action: GuardActionLabel } {
  if (rule.kind === 'preserve') {
    return { wanted_mode: 'allow', effective_mode: 'allow', action: 'Manter' };
  }
  if (rule.kind === 'redact') {
    return { wanted_mode: 'mask', effective_mode: 'mask', action: 'Ocultar' };
  }
  if (rule.kind === 'ground_from_tool') {
    return {
      wanted_mode: 'block',
      effective_mode: fromStagedToml ? 'flag' : 'block',
      action: 'Bloquear',
    };
  }
  const combined = `${rule.term} ${rule.human_label} ${rule.description}`;
  if (/(encaminh|urg[êe]ncia|emerg[êe]ncia|humano|escalat|atendente|canal adequado|luto)/i.test(combined)) {
    return { wanted_mode: 'escalate', effective_mode: 'escalate', action: 'Chamar humano' };
  }
  if (/(avisar|avisa|sinalizar|sinaliza|alertar|alerta|\bflag\b|\balarm\b|\bwarn\b)/i.test(combined)) {
    return { wanted_mode: 'flag', effective_mode: 'flag', action: 'Avisar' };
  }
  return { wanted_mode: 'block', effective_mode: 'block', action: 'Bloquear' };
}

function computeGuardRowStatus(
  readonly: boolean,
  ruleStatus: GuardRuleStatus,
  wantedMode: GuardMode,
  effectiveMode: GuardMode,
): GuardStatusLabel {
  if (readonly) return 'Fixa';
  if (ruleStatus === 'proposed') return 'Proposta';
  if (ruleStatus === 'dismissed') return 'Desligada';
  if ((wantedMode === 'block' || wantedMode === 'escalate') && (effectiveMode === 'flag' || effectiveMode === 'alarm')) {
    return 'Em teste';
  }
  return 'Ativa';
}

function stripTechnicalArtifacts(raw: string): string {
  return raw
    .replace(/\[[A-Z0-9_ -]{2,40}\]/g, '')
    .replace(/[`*_~<>]/g, '')
    .replace(/\b[a-z0-9]+_[a-z0-9_]+\b/g, (slug) => slug.replace(/_/g, ' '))
    .replace(/\s+/g, ' ')
    .trim();
}

const TRAILING_CONNECTORS = new Set([
  'de',
  'da',
  'do',
  'das',
  'dos',
  'e',
  'ou',
  'em',
  'no',
  'na',
  'nos',
  'nas',
  'com',
  'sem',
  'para',
  'por',
  'ao',
  'a',
  'o',
  'as',
  'os',
  'que',
  'se',
  'após',
  'apos',
  'quando',
]);

function clampNameTo4Words(raw: string, fallback = 'Regra ativa'): string {
  let cleaned = stripTechnicalArtifacts(raw)
    .replace(/^["'“”‘’]+|["'“”‘’]+$/g, '')
    .replace(/^(?:regra|verifica[çc][ãa]o|prote[çc][ãa]o)\s+(?:de|da|do|sobre)\s+/i, '')
    .replace(/[.:;!?]+$/g, '')
    .replace(/[,]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  if (!cleaned) cleaned = fallback;
  const words = cleaned.split(/\s+/).filter(Boolean).slice(0, 4);
  while (words.length > 1 && TRAILING_CONNECTORS.has(words[words.length - 1].toLowerCase())) {
    words.pop();
  }
  const joined = words.join(' ').trim() || fallback;
  return joined.charAt(0).toUpperCase() + joined.slice(1);
}

function conjugateLeadingInfinitivePt(sentence: string): string {
  const replacements: Array<[RegExp, string]> = [
    [/^Suspender\b/i, 'Suspende'],
    [/^Aguardar\b/i, 'Aguarda'],
    [/^Bloquear\b/i, 'Bloqueia'],
    [/^Tratar\b/i, 'Trata'],
    [/^Acolher\b/i, 'Acolhe'],
    [/^Agradecer\b/i, 'Agradece'],
    [/^Explicar\b/i, 'Explica'],
    [/^Informar\b/i, 'Informa'],
    [/^Manter\b/i, 'Mantém'],
    [/^Preservar\b/i, 'Mantém'],
    [/^Ocultar\b/i, 'Oculta'],
    [/^Mascarar\b/i, 'Oculta'],
    [/^Esconder\b/i, 'Oculta'],
    [/^Encaminhar\b/i, 'Encaminha'],
    [/^Encerrar\b/i, 'Encerra'],
    [/^Confirmar\b/i, 'Confirma'],
    [/^Conferir\b/i, 'Confere'],
    [/^Exigir\b/i, 'Exige'],
    [/^Impedir\b/i, 'Impede'],
    [/^Evitar\b/i, 'Evita'],
    [/^Permitir\b/i, 'Permite'],
    [/^Proteger\b/i, 'Protege'],
    [/^Verificar\b/i, 'Verifica'],
    [/^Validar\b/i, 'Valida'],
    [/^Avisar\b/i, 'Avisa'],
    [/^Sinalizar\b/i, 'Sinaliza'],
    [/^Alertar\b/i, 'Avisa'],
    [/^Chamar\b/i, 'Chama'],
    [/^S[oó]\s+enviar\b/i, 'Só envia'],
    [/^S[oó]\s+falar\b/i, 'Só fala'],
    [/^S[oó]\s+confirmar\b/i, 'Só confirma'],
    [/^S[oó]\s+informar\b/i, 'Só informa'],
    [/^S[oó]\s+responder\b/i, 'Só responde'],
    [/^S[oó]\s+usar\b/i, 'Só usa'],
    [/^N[ãa]o\s+bloquear\b/i, 'Não bloqueia'],
    [/^N[ãa]o\s+ocultar\b/i, 'Não oculta'],
    [/^N[ãa]o\s+mascarar\b/i, 'Não oculta'],
    [/^N[ãa]o\s+falar\b/i, 'Não fala'],
    [/^N[ãa]o\s+prometer\b/i, 'Não promete'],
    [/^Nunca\s+prometer\b/i, 'Nunca promete'],
    [/^Sempre\s+escrever\b/i, 'Sempre escreve'],
    [/^Sempre\s+manter\b/i, 'Sempre mantém'],
    [/^Sempre\s+usar\b/i, 'Sempre usa'],
  ];
  for (const [re, rep] of replacements) {
    if (re.test(sentence)) return sentence.replace(re, rep);
  }
  return sentence;
}

const RE_VERB_LED_PT =
  /^(?:Mant[eé]m|Bloqueia|Oculta|Avisa|Sinaliza|Chama|Encaminha|Encerra|Suspende|Aguarda|Trata|Acolhe|Agradece|Confere|Confirma|Exige|Explica|Informa|Permite|Impede|Evita|Protege|Responde|Valida|Verifica|Remove|Garante|S[oó]\s+[a-z\u00C0-\u017F]+|N[ãa]o\s+[a-z\u00C0-\u017F]+|Nunca\s+[a-z\u00C0-\u017F]+|Sempre\s+[a-z\u00C0-\u017F]+)\b/i;

function lowercaseFirstCharPt(s: string): string {
  if (!s) return s;
  // Preserve acronyms like CPF, RG, SAC, CNPJ
  if (/^[A-Z]{2,}\b/.test(s)) return s;
  return s.charAt(0).toLowerCase() + s.slice(1);
}

function finalizePtSentence(s: string): string {
  const cleaned = s.replace(/\s+/g, ' ').trim();
  if (!cleaned) return 'Aplica proteção padrão.';
  const cap = cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
  return /[.!?]$/.test(cap) ? cap : `${cap}.`;
}

function ensureVerbLedSentence(
  rawDesc: string,
  action: GuardActionLabel,
  kind: GuardRuleKind,
  term: string,
  roleScope: GuardRoleScope,
): string {
  const cleaned = conjugateLeadingInfinitivePt(stripTechnicalArtifacts(rawDesc));
  const cleanTerm = stripTechnicalArtifacts(term) || 'este termo';

  if (kind === 'ground_from_tool') {
    if (RE_VERB_LED_PT.test(cleaned) && /ferramenta|consulta/i.test(cleaned)) {
      return finalizePtSentence(cleaned);
    }
    return finalizePtSentence(`Confere ${lowercaseFirstCharPt(cleanTerm)} na ferramenta antes de informar`);
  }

  if (cleaned && RE_VERB_LED_PT.test(cleaned)) {
    return finalizePtSentence(cleaned);
  }

  if (/^Nenhuma?\s+/i.test(cleaned)) {
    const rest = cleaned
      .replace(/^Nenhuma?\s+/i, '')
      .replace(/\s+(?:chega|chegam)\s+[àa]\s+/i, ' na ')
      .replace(/\s+(?:aparece|aparecem)\s+/i, ' ')
      .replace(/\s+expost[ao]s?$/i, ' na resposta')
      .trim();
    return finalizePtSentence(`Bloqueia ${lowercaseFirstCharPt(rest)}`);
  }

  if (/^Ao\s+tratar\s+de\s+/i.test(cleaned)) {
    const m = /^Ao\s+tratar\s+de\s+(.+),\s*([A-Za-z\u00C0-\u017F]+(?:ar|er|ir)\b.*)$/i.exec(cleaned);
    if (m) {
      const actionPart = conjugateLeadingInfinitivePt(m[2].trim());
      return finalizePtSentence(`${actionPart} ao tratar de ${lowercaseFirstCharPt(m[1].trim())}`);
    }
  }

  if (/^Todo\s+pre[çc]o/i.test(cleaned) || /confirma[çc][ãa]o da ferramenta/i.test(cleaned)) {
    return finalizePtSentence(`Exige confirmação na ferramenta para ${lowercaseFirstCharPt(cleaned.replace(/\s+tem confirma[çc][ãa]o da ferramenta\.?$/i, ''))}`);
  }

  if (/recebe\s+orienta[çc][ãa]o\s+e\s+encaminhamento/i.test(cleaned)) {
    const subj = cleaned.replace(/\s+recebe\s+orienta[çc][ãa]o.*$/i, '').trim();
    return finalizePtSentence(`Chama um humano quando há ${lowercaseFirstCharPt(subj)}`);
  }

  if (/^Recusa\s+encerra/i.test(cleaned)) {
    return finalizePtSentence('Encerra o contato quando a pessoa recusa');
  }

  if (/^Falhas\s+recebem/i.test(cleaned)) {
    return finalizePtSentence('Responde em português quando ocorre falha técnica');
  }

  if (/dependem\s+de\s+consulta/i.test(cleaned)) {
    const subj = cleaned.replace(/\s+dependem\s+de\s+consulta.*$/i, '').trim();
    return finalizePtSentence(`Confere na ferramenta antes de informar ${lowercaseFirstCharPt(subj)}`);
  }

  if (/\bs[oó]\s+ap[oó]s\b/i.test(cleaned)) {
    return finalizePtSentence(`Só permite ${lowercaseFirstCharPt(cleaned.replace(/\bs[oó]\s+/i, ''))}`);
  }

  const cleanedNoPrefix = cleaned.replace(/^(?:apenas|somente)\s+/i, '').replace(/[.!?]+$/, '');
  const preserveProperCase = /\s\/\s/.test(cleanedNoPrefix);
  const body = cleanedNoPrefix
    ? preserveProperCase
      ? cleanedNoPrefix
      : lowercaseFirstCharPt(cleanedNoPrefix)
    : lowercaseFirstCharPt(cleanTerm);
  const scopeSuffix =
    roleScope === 'assistant_only' && !/assistente|agente/i.test(body)
      ? ' nas falas da assistente'
      : roleScope === 'user_only' && !/cliente|usu[aá]rio/i.test(body)
        ? ' nas falas do cliente'
        : '';

  switch (action) {
    case 'Manter':
      return finalizePtSentence(`Mantém ${body}${scopeSuffix}`);
    case 'Ocultar':
      return finalizePtSentence(`Oculta ${body}${scopeSuffix}`);
    case 'Avisar':
      return finalizePtSentence(`Avisa quando detectar ${body}${scopeSuffix}`);
    case 'Chamar humano':
      return finalizePtSentence(`Chama um humano em casos de ${body}${scopeSuffix}`);
    case 'Bloquear':
    default:
      return finalizePtSentence(`Bloqueia ${body}${scopeSuffix}`);
  }
}

function deriveGroupNameFromLabel(humanLabel: string, roleScope: GuardRoleScope, kind: GuardRuleKind): string {
  const cleaned = stripTechnicalArtifacts(humanLabel);
  if (!cleaned) {
    if (kind === 'redact' && roleScope === 'user_only') return 'Nome nas falas';
    if (kind === 'preserve' && roleScope === 'assistant_only') return 'Nome da assistente';
    return 'Termos agrupados';
  }
  const firstSentence = cleaned.split('.')[0].trim();

  const ctxOf = /^Nomes?\s+ou\s+siglas?\s+em\s+contexto\s+de\s+(.+)$/i.exec(firstSentence);
  if (ctxOf) return clampNameTo4Words(ctxOf[1]);

  const ownName = /^Nome\s+usado\s+pel[ao]\s+pr[oó]pri[ao]\s+([A-Za-z\u00C0-\u017F]+)/i.exec(firstSentence);
  if (ownName) return clampNameTo4Words(`Nome da ${ownName[1]}`);

  const pubUnit = /^Nome\s+p[uú]blico\s+d[ao]\s+(.+)$/i.exec(firstSentence);
  if (pubUnit) return clampNameTo4Words(pubUnit[1]);

  const beforeContext = firstSentence.split(/\s+em\s+contexto\b/i)[0].trim();
  if (beforeContext && beforeContext.split(/\s+/).length >= 2) {
    return clampNameTo4Words(beforeContext);
  }
  return clampNameTo4Words(firstSentence);
}

function deriveVetoNameFromLabel(labelUi: string, vetoId: string): string {
  const cleaned = stripTechnicalArtifacts(labelUi);
  if (!cleaned) return clampNameTo4Words(humanizeSlugPt(vetoId));

  let candidate = cleaned
    .replace(/^Nenhuma?\s+/i, '')
    .replace(/^Tod[ao]s?\s+/i, '')
    .replace(/^Ao\s+tratar\s+de\s+/i, '')
    .replace(/^Explicar\s+[ao]\s+/i, '')
    .split(/[.;]/)[0]
    .trim();

  // Only split on comma when the leading clause already has >= 2 words
  const commaParts = candidate.split(',');
  if (commaParts.length > 1 && commaParts[0].trim().split(/\s+/).length >= 2) {
    candidate = commaParts[0].trim();
  }

  const beforeVerb = candidate.split(
    /\s+(?:recebe|recebem|encerra|tem|dependem|chega|chegam|aparece|aparecem|pedido|exposto|exposta|s[oó]\s+ap[oó]s)\b/i,
  )[0].trim();
  if (beforeVerb && beforeVerb.split(/\s+/).length >= 2) {
    candidate = beforeVerb;
  } else if (beforeVerb && beforeVerb.split(/\s+/).length === 1 && candidate.split(/\s+/).length >= 2) {
    const rest = candidate
      .replace(/^[A-Za-z\u00C0-\u017F]+\s+(?:recebe|recebem|encerra)\s+(?:uma?\s+|o\s+|a\s+)?/i, '')
      .trim();
    if (rest && rest !== candidate) {
      candidate = rest;
    }
  }
  return clampNameTo4Words(candidate, humanizeSlugPt(vetoId));
}

function computeRowRevisionSha256(row: Omit<GuardTableRow, 'revision_sha256' | 'proposal_id'>): string {
  const canonical = JSON.stringify([
    row.id,
    row.name,
    row.rule,
    row.action,
    row.status,
    row.kind,
    row.wanted_mode,
    row.effective_mode,
    row.role_scope,
    row.readonly,
    row.term,
  ]);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function computeTableRevisionSha256(rows: GuardTableRow[]): string {
  const canonical = JSON.stringify(
    rows.map((r) => [
      r.id,
      r.name,
      r.rule,
      r.action,
      r.status,
      r.kind,
      r.wanted_mode,
      r.effective_mode,
      r.role_scope,
      r.readonly,
      r.term,
    ]),
  );
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function computeProposalSha256(
  proposalWithoutSha: Omit<GuardProposal, 'proposal_sha256'>,
  baseRevisionSha256: string,
): string {
  const canonical = JSON.stringify({
    base: baseRevisionSha256,
    kind: proposalWithoutSha.kind,
    target_rule_id: proposalWithoutSha.target_rule_id ?? null,
    name: proposalWithoutSha.name,
    rule: proposalWithoutSha.rule,
    previous_rule: proposalWithoutSha.previous_rule ?? null,
    action: proposalWithoutSha.action,
    rule_kind: proposalWithoutSha.rule_kind,
    wanted_mode: proposalWithoutSha.wanted_mode,
    role_scope: proposalWithoutSha.role_scope,
    term: proposalWithoutSha.term,
    batch: proposalWithoutSha.batch ?? null,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function sortGuardTableRows(rows: GuardTableRow[]): GuardTableRow[] {
  return [...rows].sort((a, b) => {
    const aProp = a.status === 'Proposta' ? 0 : 1;
    const bProp = b.status === 'Proposta' ? 0 : 1;
    if (aProp !== bProp) return aProp - bProp;
    const byName = a.name.localeCompare(b.name, 'pt-BR', { sensitivity: 'base' });
    if (byName !== 0) return byName;
    return a.id.localeCompare(b.id);
  });
}

function fileStatStamp(filePath: string): string {
  try {
    const st = fs.statSync(filePath);
    return `${st.mtimeMs}:${st.size}`;
  } catch {
    return 'none';
  }
}

function readAlexLlmApiKey(): string | null {
  const envKey = (process.env.ALEX_LLM_API_KEY || process.env.OPENAI_API_KEY || '').trim();
  if (envKey) return envKey;
  try {
    const credPath = path.join(os.homedir(), '.alex', 'credentials.json');
    if (!fs.existsSync(credPath)) return null;
    const parsed = JSON.parse(fs.readFileSync(credPath, 'utf8')) as { api_key?: unknown };
    if (typeof parsed.api_key === 'string' && parsed.api_key.trim()) {
      return parsed.api_key.trim();
    }
  } catch {
    // ignore missing or unreadable credentials
  }
  return null;
}

function isTestPhraseCommand(message: string): boolean {
  const trimmed = message.trim();
  if (!trimmed) return false;
  return (
    /^(?:testa|teste|simula|simule|verifica|verifique)\b/i.test(trimmed) ||
    /\btest[ae]\s+essa\s+frase\b/i.test(trimmed)
  );
}

function extractTestPhrase(message: string): string {
  let s = message.trim();
  s = s.replace(
    /^(?:testa|teste|simula|simule|verifica|verifique)(?:\s+(?:essa|esta|a)\s+frase)?\s*[:\-–—]?\s*/i,
    '',
  );
  s = s.replace(/^["'“”‘’]+|["'“”‘’]+$/g, '').trim();
  return s;
}

function parseGuardFilterCommand(message: string): { matched: boolean; filter: GuardChatFilter | null; reply: string } {
  const trimmed = message.trim();
  const low = foldSearchText(trimmed);

  // Clear filter commands
  if (
    /^(?:mostra(?:r)?\s+tod[ao]s|ver\s+tod[ao]s|tod[ao]s\s+as\s+regras|limp(?:a|ar)\s+(?:o\s+)?filtro|tir(?:a|ar)\s+(?:o\s+)?filtro|sem\s+filtro|remover?\s+filtro)\b/.test(
      low,
    )
  ) {
    return { matched: true, filter: null, reply: 'Mostrando todas as regras.' };
  }

  const hasFilterVerb =
    /^(?:mostra(?:r)?|filtr(?:a|ar|e)|exib(?:a|e|ir)|lista(?:r)?|ver|s[oó]|apenas|busca(?:r)?|procura(?:r)?)\b/.test(
      low,
    );
  if (!hasFilterVerb) {
    return { matched: false, filter: null, reply: '' };
  }

  // Action filters
  if (/(bloquei|bloquear|bloqueio)/.test(low) && !/(regra\s+para|nova\s+regra|quando\s+o\s+cliente)/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Bloquear', action: 'Bloquear' },
      reply: 'Mostrando só as regras que bloqueiam.',
    };
  }
  if (/(mantem|manter|preserv)/.test(low) && !/(sempre\s+mantem|nome\s+)/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Manter', action: 'Manter' },
      reply: 'Mostrando só as regras de manter.',
    };
  }
  if (/(ocult|mascar|escond)/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Ocultar', action: 'Ocultar' },
      reply: 'Mostrando só as regras que ocultam dados.',
    };
  }
  if (/(avisa|avisar|sinaliz|alert)/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Avisar', action: 'Avisar' },
      reply: 'Mostrando só as regras que avisam.',
    };
  }
  if (/(cham(?:a|am|ar)\s+humano|humano|encaminh)/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Chamar humano', action: 'Chamar humano' },
      reply: 'Mostrando só as regras que chamam humano.',
    };
  }

  // Status filters
  if (/\b(?:fixa|fixas)\b/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Fixa', status: 'Fixa' },
      reply: 'Mostrando só as regras fixas.',
    };
  }
  if (/\b(?:proposta|propostas)\b/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Proposta', status: 'Proposta' },
      reply: 'Mostrando só as propostas pendentes.',
    };
  }
  if (/\bem\s+teste\b/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Em teste', status: 'Em teste' },
      reply: 'Mostrando só as regras em teste.',
    };
  }
  if (/\b(?:desligada|desligadas|desativada|desativadas|inativa|inativas|pausada|pausadas)\b/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Desligada', status: 'Desligada' },
      reply: 'Mostrando só as regras desligadas.',
    };
  }
  if (/\b(?:ativa|ativas)\b/.test(low)) {
    return {
      matched: true,
      filter: { label: 'Ativa', status: 'Ativa' },
      reply: 'Mostrando só as regras ativas.',
    };
  }

  // Free-text search filter ("busca X", "procura X", "filtra por X")
  const searchMatch = /^(?:busca(?:r)?|procura(?:r)?|filtr(?:a|ar|e)\s+(?:por|com)?)\s+(.+)$/i.exec(trimmed);
  if (searchMatch && searchMatch[1].trim().length >= 2) {
    const query = searchMatch[1].trim().replace(/^["'“”]|["'“”]$/g, '');
    return {
      matched: true,
      filter: { label: query, query },
      reply: `Mostrando regras com "${query}".`,
    };
  }

  return { matched: false, filter: null, reply: '' };
}

function findBestMatchingRow(query: string, rows: GuardTableRow[]): GuardTableRow | null {
  const foldedQ = foldSearchText(query).trim();
  if (!foldedQ) return null;

  // 1. Exact name match
  for (const r of rows) {
    if (foldSearchText(r.name) === foldedQ || foldSearchText(r.id) === foldedQ) return r;
  }

  // 2. Exact term match
  for (const r of rows) {
    if (r.term && foldSearchText(r.term) === foldedQ) return r;
  }

  // 3. Substring / token overlap scoring
  const qTokens = foldedQ
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 2 && !['regra', 'regras', 'sobre', 'para', 'com', 'que', 'uma', 'dos', 'das'].includes(t));

  let best: GuardTableRow | null = null;
  let bestScore = 0;

  for (const r of rows) {
    const nameF = foldSearchText(r.name);
    const termF = foldSearchText(r.term);
    const ruleF = foldSearchText(r.rule);
    let score = 0;

    if (nameF.includes(foldedQ) || foldedQ.includes(nameF)) score += 10;
    if (termF && (termF.includes(foldedQ) || foldedQ.includes(termF))) score += 8;

    for (const tok of qTokens) {
      if (nameF.includes(tok)) score += 4;
      else if (termF.includes(tok)) score += 3;
      else if (ruleF.includes(tok)) score += 1;
    }

    if (score > bestScore) {
      bestScore = score;
      best = r;
    }
  }

  return bestScore >= 4 ? best : null;
}

function parseExplicitTargetPrefix(message: string): { targetName: string; rest: string } | null {
  const m = /^\s*Sobre\s+["“]([^"”]{1,120})["”]\s*[:\-–—]?\s*(.*)$/is.exec(message);
  if (!m) return null;
  return { targetName: m[1].trim(), rest: m[2].trim() };
}

function parseActionFromTextPt(text: string): GuardActionLabel | null {
  const low = foldSearchText(text);
  if (/(cham(?:a|ar)\s+(?:um\s+)?humano|encaminh(?:a|ar)\s+(?:para\s+)?(?:um\s+)?(?:humano|atendente)|escalar)/.test(low)) {
    return 'Chamar humano';
  }
  if (/(ocult(?:a|ar)|mascar(?:a|ar)|escond(?:e|er))/.test(low)) {
    return 'Ocultar';
  }
  if (/(avis(?:a|ar)|sinaliz(?:a|ar)|alert(?:a|ar))/.test(low)) {
    return 'Avisar';
  }
  if (/(mant(?:em|er)|preserv(?:a|ar)|nao\s+bloquei|permit(?:e|ir)|liber(?:a|ar))/.test(low)) {
    return 'Manter';
  }
  if (/(bloquei(?:a|ar)|proib(?:e|ir)|imped(?:e|ir)|nunca\s+promet)/.test(low)) {
    return 'Bloquear';
  }
  return null;
}

function parseActionCsvCell(raw: string): GuardActionLabel | null {
  const low = foldSearchText(raw.trim());
  if (!low) return null;
  if (low === 'manter' || low === 'preserve' || low === 'allow') return 'Manter';
  if (low === 'bloquear' || low === 'block' || low === 'policy_checks' || low === 'ground_from_tool') return 'Bloquear';
  if (low === 'avisar' || low === 'flag' || low === 'alarm' || low === 'warn') return 'Avisar';
  if (low === 'ocultar' || low === 'redact' || low === 'mask') return 'Ocultar';
  if (low === 'chamar humano' || low === 'escalate' || low === 'humano') return 'Chamar humano';
  return null;
}

function looksLikeQuestionPt(text: string): boolean {
  const low = foldSearchText(text.trim());
  if (!low) return false;
  if (/^(?:o\s+que\s+faz|explica|explique|por\s+que|como\s+funciona|qual\s+e|pra\s+que\s+serve|para\s+que\s+serve)/.test(low)) {
    return true;
  }
  if (low.endsWith('?') && !/(pode\s+mudar|pode\s+desligar|pode\s+apagar|pode\s+criar|pode\s+trocar)/.test(low)) {
    return true;
  }
  return false;
}

export class OntologyBridge {
  private readonly runtimeRoot: string;
  private readonly getScorecardsDoc: () => ScorecardsDoc;
  private readonly getDatasetFileById: (datasetId: string) => string | null;
  private stagedSchemaCache: ParsedStagedOntology | null = null;
  private guardTableCache: BuiltGuardTableSnapshot | null = null;
  private readonly pendingProposals = new Map<string, PendingGuardProposalRecord>();

  constructor(
    runtimeRoot: string,
    opts: {
      getScorecardsDoc: () => ScorecardsDoc;
      getDatasetFileById?: (datasetId: string) => string | null;
    },
  ) {
    this.runtimeRoot = runtimeRoot;
    this.getScorecardsDoc = opts.getScorecardsDoc;
    this.getDatasetFileById = opts.getDatasetFileById ?? (() => null);
  }

  private resolveStateDir(): string {
    const cfg = readOntologyConfig(this.runtimeRoot);
    if (cfg.state_dir && !isSealedHoldoutPath(cfg.state_dir)) {
      return cfg.state_dir;
    }
    return this.runtimeRoot;
  }

  private stateFile(): string {
    return path.join(this.resolveStateDir(), 'ontology-state.json');
  }

  private inboxFile(): string {
    return path.join(this.resolveStateDir(), 'ontology-inbox.json');
  }

  private stewardLogFile(): string {
    return path.join(this.resolveStateDir(), 'ontology-steward.jsonl');
  }

  private guardRulesFile(): string {
    return path.join(this.resolveStateDir(), 'guard-rules.json');
  }

  private guardOverridesFile(): string {
    return path.join(this.resolveStateDir(), 'guard-table-overrides.json');
  }

  private readGuardOverrides(): Record<string, GuardTableRowOverride> {
    const fp = this.guardOverridesFile();
    try {
      if (!fs.existsSync(fp)) return {};
      const parsed = JSON.parse(fs.readFileSync(fp, 'utf8')) as Partial<PersistedGuardOverridesStore>;
      if (!parsed || typeof parsed.overrides !== 'object' || parsed.overrides === null) return {};
      return parsed.overrides;
    } catch {
      return {};
    }
  }

  private writeGuardOverrides(overrides: Record<string, GuardTableRowOverride>): void {
    const store: PersistedGuardOverridesStore = {
      schema: 'alex.ontology.guard_overrides.v1',
      overrides,
    };
    atomicWriteJson0600(this.guardOverridesFile(), store);
    this.guardTableCache = null;
  }

  public readState(): PersistedOntologyState {
    const fp = this.stateFile();
    const fallback = defaultState(this.runtimeRoot);
    try {
      if (!fs.existsSync(fp)) return fallback;
      const parsed = JSON.parse(fs.readFileSync(fp, 'utf8')) as Partial<PersistedOntologyState>;
      const lock = parsed.promotion_lock ?? fallback.promotion_lock;
      return {
        schema: 'alex.ontology.state.v1',
        ontology_semver: typeof parsed.ontology_semver === 'string' ? parsed.ontology_semver : fallback.ontology_semver,
        ontology_backward_compat_base:
          typeof parsed.ontology_backward_compat_base === 'string'
            ? parsed.ontology_backward_compat_base
            : fallback.ontology_backward_compat_base,
        steward_mode:
          parsed.steward_mode === 'track' || parsed.steward_mode === 'propose' || parsed.steward_mode === 'auto'
            ? parsed.steward_mode
            : fallback.steward_mode,
        promotion_lock: {
          harness_gen: lock.harness_gen || fallback.promotion_lock.harness_gen,
          weights_semver: lock.weights_semver || fallback.promotion_lock.weights_semver,
          ontology_semver: lock.ontology_semver || fallback.promotion_lock.ontology_semver,
          ontology_backward_compat_base:
            lock.ontology_backward_compat_base || fallback.promotion_lock.ontology_backward_compat_base,
          holdout_sha256: lock.holdout_sha256 || fallback.promotion_lock.holdout_sha256,
          steward_mode: lock.steward_mode ?? fallback.steward_mode,
          inner_ring_v0_pass: lock.inner_ring_v0_pass ?? true,
          shadow_extensions: Array.isArray(lock.shadow_extensions) ? lock.shadow_extensions : [],
        },
        pinned_ontology_view:
          typeof parsed.pinned_ontology_view === 'string'
            ? parsed.pinned_ontology_view
            : fallback.pinned_ontology_view,
        schema_path: typeof parsed.schema_path === 'string' ? parsed.schema_path : readOntologyConfig(this.runtimeRoot).schema_path,
      };
    } catch {
      return fallback;
    }
  }

  private writeState(state: PersistedOntologyState): void {
    atomicWriteJson0600(this.stateFile(), state);
  }

  public readInbox(): LinguistInboxCard[] {
    const fp = this.inboxFile();
    try {
      if (!fs.existsSync(fp)) return [];
      const parsed = JSON.parse(fs.readFileSync(fp, 'utf8')) as Partial<PersistedInboxStore>;
      if (!Array.isArray(parsed.cards)) return [];
      return parsed.cards.map((c) => ({
        ...c,
        examples: Array.isArray(c.examples) ? c.examples.slice(0, 3).map((ex) => humanizeRedactions(String(ex))) : [],
        discussion_notes: Array.isArray(c.discussion_notes) ? c.discussion_notes.map(String) : [],
      }));
    } catch {
      return [];
    }
  }

  private writeInbox(cards: LinguistInboxCard[]): void {
    const store: PersistedInboxStore = {
      schema: 'alex.ontology.inbox_store.v1',
      cards,
    };
    atomicWriteJson0600(this.inboxFile(), store);
    this.guardTableCache = null;
  }

  public readGuardRules(): GuardRule[] {
    const fp = this.guardRulesFile();
    try {
      if (!fs.existsSync(fp)) return [];
      const parsed = JSON.parse(fs.readFileSync(fp, 'utf8')) as Partial<PersistedGuardRulesStore>;
      if (!Array.isArray(parsed.rules)) return [];
      return parsed.rules
        .filter((r): r is Partial<GuardRule> => Boolean(r && typeof r === 'object'))
        .map((r) => {
          const kind = isValidGuardKind(r.kind) ? r.kind : 'policy_checks';
          const status = normalizeGuardStatus(r.status, r.active);
          const term = (r.term || r.term_or_description || r.target_field || r.human_label || r.title || '').trim();
          const label = (r.human_label || r.title || term || 'Regra do Guardião').trim();
          return buildCanonicalGuardRule({
            id: typeof r.id === 'string' ? r.id : undefined,
            kind,
            source: normalizeGuardSource(r.source),
            role_scope: normalizeRoleScope(r.role_scope),
            title: label,
            description: typeof r.description === 'string' ? r.description : label,
            term: term || label,
            human_label: label,
            target_field: typeof r.target_field === 'string' ? r.target_field : term || null,
            tool_source: typeof r.tool_source === 'string' ? r.tool_source : null,
            status,
            since: typeof r.since === 'string' ? r.since : null,
            created_at: typeof r.created_at === 'string' ? r.created_at : undefined,
            updated_at: typeof r.updated_at === 'string' ? r.updated_at : undefined,
          });
        });
    } catch {
      return [];
    }
  }

  private writeGuardRules(rules: GuardRule[]): void {
    const store: PersistedGuardRulesStore = {
      schema: 'alex.ontology.guard_rules.v1',
      rules,
    };
    atomicWriteJson0600(this.guardRulesFile(), store);
    this.guardTableCache = null;
  }

  /** Dynamically discovers & caches any staged runtime ontology TOML (zero hardcoded tenant paths). */
  public loadStagedOntologySchema(): ParsedStagedOntology | null {
    const cfg = readOntologyConfig(this.runtimeRoot);
    const explicitCandidates = [
      cfg.schema_path,
      process.env.ALEX_ONTOLOGY_SCHEMA_PATH?.trim() || undefined,
    ].filter((p): p is string => Boolean(p));

    let chosenPath: string | null = null;
    let chosenMtime = -1;

    for (const fp of explicitCandidates) {
      if (isSealedHoldoutPath(fp)) continue;
      try {
        const st = fs.statSync(fp);
        if (st.isFile() && st.size > 0) {
          chosenPath = fp;
          chosenMtime = st.mtimeMs;
          break;
        }
      } catch {
        // try discovery below
      }
    }

    if (!chosenPath) {
      const dirs = dedupeExistingDirs([
        ...discoverStagedDirs(this.runtimeRoot),
        ...(cfg.allowed_data_roots ?? []),
        ...splitEnvPaths(process.env.ALEX_ALLOWED_DATA_ROOTS),
        this.runtimeRoot,
      ]);
      for (const dir of dirs) {
        if (!fs.existsSync(dir) || isSealedHoldoutPath(dir)) continue;
        let entries: string[] = [];
        try {
          entries = fs.readdirSync(dir);
        } catch {
          continue;
        }
        for (const name of entries) {
          if (!/ontology.*\.toml$/i.test(name)) continue;
          const fp = path.join(dir, name);
          if (isSealedHoldoutPath(fp)) continue;
          try {
            const st = fs.statSync(fp);
            if (!st.isFile() || st.size === 0) continue;
            if (st.mtimeMs >= chosenMtime) {
              chosenMtime = st.mtimeMs;
              chosenPath = fp;
            }
          } catch {
            // ignore unreadable file
          }
        }
      }
    }

    if (!chosenPath) return null;
    if (
      this.stagedSchemaCache &&
      this.stagedSchemaCache.filePath === chosenPath &&
      this.stagedSchemaCache.mtimeMs === chosenMtime
    ) {
      return this.stagedSchemaCache;
    }

    try {
      const doc = parseTomlFile(chosenPath);
      if (!doc) return null;

      const meta = (doc.ontology && typeof doc.ontology === 'object' ? doc.ontology : {}) as Record<string, unknown>;
      const inner = (doc.inner_ring && typeof doc.inner_ring === 'object' ? doc.inner_ring : {}) as Record<string, unknown>;
      const versionRaw = typeof meta.version === 'string' && meta.version.trim() ? meta.version.trim() : 'ont-1.0.0';
      const version = versionRaw.startsWith('ont-') ? versionRaw : `ont-${versionRaw}`;
      const domain = typeof meta.domain === 'string' ? meta.domain.trim() : '';
      const agentId = typeof meta.agent_id === 'string' ? meta.agent_id.trim() : '';
      const sinceVer = version.replace(/^ont-/i, '');
      const mtimeIso = new Date(chosenMtime > 0 ? chosenMtime : Date.now()).toISOString();

      const rawRules = Array.isArray(doc.guard_rules) ? doc.guard_rules : [];
      const rules: GuardRule[] = [];
      const explicitReadonlyRuleIds = new Set<string>();
      const countsByKind: Record<GuardRuleKind, number> = {
        preserve: 0,
        ground_from_tool: 0,
        redact: 0,
        policy_checks: 0,
      };
      const countsByScope: Record<GuardRoleScope, number> = {
        any: 0,
        assistant_only: 0,
        user_only: 0,
      };

      for (const item of rawRules) {
        if (!item || typeof item !== 'object') continue;
        const r = item as Record<string, unknown>;
        const kind: GuardRuleKind = isValidGuardKind(r.kind) ? r.kind : 'policy_checks';
        const roleScope = normalizeRoleScope(r.role_scope);
        const term = typeof r.term === 'string' ? r.term.trim() : '';
        const humanLabel = typeof r.human_label === 'string' && r.human_label.trim() ? r.human_label.trim() : term || 'Regra da ontologia';
        const desc = typeof r.description === 'string' && r.description.trim() ? r.description.trim() : humanLabel;
        const built = buildCanonicalGuardRule({
          id: typeof r.id === 'string' ? r.id : undefined,
          kind,
          source: normalizeGuardSource(r.source),
          role_scope: roleScope,
          readonly: true,
          title: humanLabel,
          description: desc,
          term: term || humanLabel,
          human_label: humanLabel,
          target_field: term || null,
          tool_source: kind === 'ground_from_tool' ? 'tool_lookup' : null,
          status: 'active',
          since: typeof r.since === 'string' ? r.since : sinceVer,
          created_at: mtimeIso,
          updated_at: mtimeIso,
        });
        if (r.frozen === true || r.readonly === true || r.ring === 'inner') {
          explicitReadonlyRuleIds.add(built.id);
        }
        rules.push(built);
        countsByKind[kind] += 1;
        countsByScope[roleScope] += 1;
      }

      const rawMetrics = Array.isArray(doc.metrics_and_objectives) ? doc.metrics_and_objectives : [];
      const metricsPreview: RuntimeOntologySchemaSummary['metrics_preview'] = [];
      for (const m of rawMetrics) {
        if (!m || typeof m !== 'object') continue;
        const rec = m as Record<string, unknown>;
        const name = typeof rec.name === 'string' ? rec.name.trim() : '';
        if (!name) continue;
        const labelUi = typeof rec.label_ui === 'string' && rec.label_ui.trim() ? rec.label_ui.trim() : humanizeSlugPt(name);
        const ring = rec.ring === 'outer' ? 'outer' : 'inner';
        const metricType = typeof rec.metric_type === 'string' ? rec.metric_type : 'rate';
        const target = typeof rec.target === 'number' && Number.isFinite(rec.target) ? rec.target : null;
        metricsPreview.push({ name, label_ui: labelUi, ring, metric_type: metricType, target });
      }

      const rawTax = doc.taxonomies && typeof doc.taxonomies === 'object' ? (doc.taxonomies as Record<string, unknown>) : {};
      const taxonomies: RuntimeOntologySchemaSummary['taxonomies'] = [];
      let stageVariants: Array<{ id: string; label: string; keywords: string[] }> = [];
      let frictionVariants: Array<{ id: string; label: string; keywords: string[] }> = [];
      for (const [taxId, taxVal] of Object.entries(rawTax)) {
        const rec = taxVal && typeof taxVal === 'object' ? (taxVal as Record<string, unknown>) : {};
        const variants = Array.isArray(rec.variants) ? rec.variants : [];
        taxonomies.push({
          id: taxId,
          label: humanizeSlugPt(taxId),
          variants_count: variants.length,
        });
        const cleanVariants = variants
          .filter((v): v is Record<string, unknown> => Boolean(v && typeof v === 'object'))
          .map((v) => ({
            id: typeof v.id === 'string' ? v.id.trim() : '',
            label: typeof v.label === 'string' && v.label.trim() ? v.label.trim() : humanizeSlugPt(String(v.id || '')),
            keywords: Array.isArray(v.keywords)
              ? v.keywords.filter((k): k is string => typeof k === 'string' && k.trim().length > 0)
              : [],
          }))
          .filter((v) => v.id && v.id !== 'other');
        const lowTax = taxId.toLowerCase();
        if (/etapa|stage|jornada|funnel|phase/.test(lowTax) && stageVariants.length === 0) {
          stageVariants = cleanVariants;
        } else if (/atrito|friction|drop|objec/.test(lowTax) && frictionVariants.length === 0) {
          frictionVariants = cleanVariants;
        }
      }

      const metricLabelByName = new Map<string, string>();
      for (const m of metricsPreview) {
        metricLabelByName.set(m.name, m.label_ui);
      }
      const rawFrozenVetoes = Array.isArray(inner.frozen_vetoes)
        ? inner.frozen_vetoes.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
        : [];
      const frozenVetoes = rawFrozenVetoes.map((vetoId) => ({
        id: vetoId.trim(),
        label_ui: metricLabelByName.get(vetoId.trim()) || humanizeSlugPt(vetoId.trim()),
      }));

      const innerVetoes = frozenVetoes.length;
      const coreKpis = Array.isArray(inner.core_kpis) ? inner.core_kpis.length : 0;
      const agentDisplayName = deriveAgentDisplayName(agentId, rules);

      const parsed: ParsedStagedOntology = {
        filePath: chosenPath,
        mtimeMs: chosenMtime,
        rules,
        frozenVetoes,
        explicitReadonlyRuleIds,
        summary: {
          version,
          domain,
          agent_id: agentId,
          agent_display_name: agentDisplayName,
          rules_count: rules.length,
          scoped_rules_count: countsByScope.assistant_only + countsByScope.user_only,
          counts_by_kind: countsByKind,
          counts_by_scope: countsByScope,
          metrics_count: metricsPreview.length,
          inner_vetoes_count: innerVetoes,
          core_kpis_count: coreKpis,
          taxonomies_count: taxonomies.length,
          taxonomies,
          stage_variants: stageVariants,
          friction_variants: frictionVariants,
          metrics_preview: metricsPreview,
        },
      };
      this.stagedSchemaCache = parsed;
      return parsed;
    } catch {
      return null;
    }
  }

  /** Merges editable steward rules (first) with read-only staged runtime ontology rules (deduped by id). */
  public getAllMergedGuardRules(): {
    rules: GuardRule[];
    agentDisplayName: string | null;
    schemaVersion: string | null;
  } {
    const localRules = this.readGuardRules();
    const staged = this.loadStagedOntologySchema();
    if (!staged) {
      return { rules: localRules, agentDisplayName: null, schemaVersion: null };
    }
    const seenIds = new Set(localRules.map((r) => r.id));
    const merged = [...localRules];
    for (const r of staged.rules) {
      if (!seenIds.has(r.id)) {
        merged.push(r);
      }
    }
    return {
      rules: merged,
      agentDisplayName: staged.summary.agent_display_name,
      schemaVersion: staged.summary.version,
    };
  }

  /** Returns active runtime ontology stage & friction taxonomies for SimWorld / Kanban columns. */
  public getDynamicStageTaxonomy(): {
    stages: Array<{ id: string; label: string; keywords: string[] }>;
    frictions: Array<{ id: string; label: string; keywords: string[] }>;
    agentDisplayName: string | null;
    version: string | null;
  } | null {
    const staged = this.loadStagedOntologySchema();
    if (!staged) return null;
    return {
      stages: staged.summary.stage_variants ?? [],
      frictions: staged.summary.friction_variants ?? [],
      agentDisplayName: staged.summary.agent_display_name || null,
      version: staged.summary.version || null,
    };
  }

  private loadStagedTelemetry(): {
    staged_stats: Record<string, unknown> | null;
    staged_receipt: Record<string, unknown> | null;
    funnel_baseline: Record<string, unknown> | null;
  } {
    let staged_stats: Record<string, unknown> | null = null;
    let staged_receipt: Record<string, unknown> | null = null;
    let latestFunnel: { mtimeMs: number; data: Record<string, unknown> } | null = null;

    const cfg = readOntologyConfig(this.runtimeRoot);
    const dirs = dedupeExistingDirs([
      ...discoverStagedDirs(this.runtimeRoot),
      ...(cfg.allowed_data_roots ?? []),
      ...splitEnvPaths(process.env.ALEX_ALLOWED_DATA_ROOTS),
      this.runtimeRoot,
    ]);

    for (const dir of dirs) {
      if (!fs.existsSync(dir) || isSealedHoldoutPath(dir)) continue;
      let entries: string[] = [];
      try {
        entries = fs.readdirSync(dir).sort();
      } catch {
        continue;
      }
      for (const name of entries) {
        if (!name.endsWith('.json')) continue;
        const fp = path.join(dir, name);
        if (isSealedHoldoutFile(fp)) continue;
        let st: fs.Stats;
        try {
          st = fs.statSync(fp);
          if (!st.isFile()) continue;
        } catch {
          continue;
        }
        try {
          const parsed = JSON.parse(fs.readFileSync(fp, 'utf8')) as Record<string, unknown>;
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
          const schemaStr = typeof parsed.schema === 'string' ? parsed.schema : '';
          const isFunnelBaseline =
            schemaStr.endsWith('.funnel_baseline.v1') ||
            (/funnel[-_]?baseline/i.test(name) && ('all_time' in parsed || 'top_closer_drop_bottlenecks' in parsed));

          if (isFunnelBaseline && ('all_time' in parsed || 'top_closer_drop_bottlenecks' in parsed)) {
            if (!latestFunnel || st.mtimeMs >= latestFunnel.mtimeMs) {
              latestFunnel = { mtimeMs: st.mtimeMs, data: parsed };
            }
          } else if (!staged_stats && (/stats/i.test(name) || 'total_messages' in parsed || 'unique_chats' in parsed)) {
            staged_stats = parsed;
          } else if (
            !staged_receipt &&
            (/receipt/i.test(name) || 'clean_written' in parsed || 'bucket_counts' in parsed)
          ) {
            staged_receipt = parsed;
          }
        } catch {
          // ignore malformed file
        }
      }
    }

    return {
      staged_stats,
      staged_receipt,
      funnel_baseline: latestFunnel?.data ?? null,
    };
  }

  private findCleanJsonlForDiscovery(requestedPath?: string, datasetId?: string): { path: string | null; denied: boolean } {
    if (requestedPath) {
      if (isSealedHoldoutFile(requestedPath)) return { path: null, denied: true };
      const abs = path.resolve(requestedPath);
      const allowed = discoverAllowedDataRoots(this.runtimeRoot);
      const inAllowed = allowed.some((root) => abs === root || abs.startsWith(`${root}${path.sep}`));
      if (!inAllowed || !fs.existsSync(abs)) return { path: null, denied: false };
      return { path: abs, denied: false };
    }

    if (datasetId) {
      const dsFile = this.getDatasetFileById(datasetId);
      if (dsFile) {
        if (isSealedHoldoutFile(dsFile)) return { path: null, denied: true };
        if (fs.existsSync(dsFile)) return { path: dsFile, denied: false };
      }
    }

    for (const dir of discoverStagedDirs(this.runtimeRoot)) {
      if (!fs.existsSync(dir) || isSealedHoldoutPath(dir)) continue;
      try {
        for (const name of fs.readdirSync(dir).sort()) {
          if (!/\.(?:jsonl|ndjson)$/i.test(name)) continue;
          const fp = path.join(dir, name);
          if (isSealedHoldoutFile(fp)) continue;
          return { path: fp, denied: false };
        }
      } catch {
        // ignore
      }
    }
    return { path: null, denied: false };
  }

  private async runOntologyCli(args: string[]): Promise<{ ok: boolean; code: number; stdout: string; stderr: string }> {
    const bin = resolveAlexBinary('alex-ontology', process.env.ALEX_ONTOLOGY_BIN);
    if (!path.isAbsolute(bin) && bin === 'alex-ontology') {
      try {
        await execFileAsync('which', ['alex-ontology'], { timeout: 1500 });
      } catch {
        return { ok: false, code: -1, stdout: '', stderr: 'binary not found' };
      }
    } else if (!fs.existsSync(bin)) {
      return { ok: false, code: -1, stdout: '', stderr: 'binary not found' };
    }

    return new Promise((resolve) => {
      execFile(bin, args, { timeout: 10_000, maxBuffer: 2 * 1024 * 1024 }, (err, stdout, stderr) => {
        if (!err) {
          resolve({ ok: true, code: 0, stdout, stderr });
          return;
        }
        const code = typeof (err as { code?: unknown }).code === 'number' ? ((err as { code: number }).code) : 1;
        resolve({ ok: false, code, stdout: stdout || '', stderr: stderr || err.message });
      });
    });
  }

  private discoverFallbackCards(jsonlPath: string, currentSemver: string, existingCards: LinguistInboxCard[]): LinguistInboxCard[] {
    const lines = fs
      .readFileSync(jsonlPath, 'utf8')
      .split(/\r?\n/)
      .filter((l) => l.trim())
      .slice(0, 500);

    const bucketRows = new Map<string, string[]>();
    let totalRows = 0;

    for (const line of lines) {
      try {
        const row = JSON.parse(line) as Record<string, unknown>;
        if (row.split === 'holdout') continue;
        const pf = row.privacy_firewall as Record<string, unknown> | undefined;
        if (pf && (!pf.canary_passed || !pf.stage1_dataguard || !pf.stage2_semantic_scrub)) {
          continue;
        }
        totalRows += 1;
        const rawBucket = typeof row.bucket === 'string' && row.bucket.trim() ? row.bucket.trim() : 'outros';
        const turns = Array.isArray(row.turns)
          ? row.turns
          : Array.isArray(row.messages)
            ? row.messages
            : [];
        const userLine = turns
          .map((t) => (t && typeof t === 'object' ? String((t as Record<string, unknown>).text || (t as Record<string, unknown>).content || '') : ''))
          .find((txt) => txt.trim().length > 10);
        const snippet = humanizeRedactions((userLine || '').replace(/\s+/g, ' ').trim()).slice(0, 140);
        if (!snippet) continue;
        const arr = bucketRows.get(rawBucket) ?? [];
        if (arr.length < 3) arr.push(snippet);
        bucketRows.set(rawBucket, arr);
      } catch {
        // skip malformed line
      }
    }

    if (totalRows === 0) return [];
    const proposedVersion = bumpMinorOntVersion(currentSemver);
    const out: LinguistInboxCard[] = [];

    for (const [bucket, examples] of bucketRows) {
      const variantId = bucket.toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '') || 'nova_categoria';
      const candidateId = `cand-${variantId}`;
      const existing = existingCards.find((c) => c.candidate_id === candidateId || c.proposed_variant_id === variantId);
      if (existing && (existing.steward_state === 'needs_decision' || existing.steward_state === 'endorsed')) {
        continue;
      }
      if (existing) continue;

      const label = humanizeSlugPt(bucket);
      const count = examples.length;
      const pct = Number(((count / Math.max(1, totalRows)) * 100).toFixed(1));

      out.push({
        schema: 'alex.ontology.inbox.v1',
        card_id: `card-${variantId}-${crypto.createHash('sha256').update(candidateId).digest('hex').slice(0, 8)}`,
        candidate_id: candidateId,
        agent_id: 'alex',
        steward_state: 'propose',
        title: `Novo agrupamento observado: ${label}`,
        plain_summary: `Identificamos conversas recorrentes no padrão "${label}" que ainda não possuem categoria dedicada nesta versão da ontologia.`,
        target_taxonomy: 'conversation_intent',
        parent_variant: 'atendimento',
        parent_label: 'Atendimento geral',
        proposed_variant_id: variantId,
        proposed_version: proposedVersion,
        examples: examples.slice(0, 3),
        kpi_impact: {
          support_count: count,
          support_pct: pct,
          outcome_shift_text: `${pct}% da amostra analisada com estabilidade alta`,
          mi_bits: 0.14,
          p_value: 0.002,
          cramer_v: 0.32,
          kappa: 0.91,
        },
        rejections: 0,
        discussion_notes: [],
      });
    }

    return out;
  }

  public projectScorecardsToView(baseDoc: ScorecardsDoc, requestedView?: string): ScorecardsDoc {
    const state = this.readState();
    const targetView = requestedView?.trim() || state.pinned_ontology_view || state.ontology_semver || 'ont-1.0.0';
    const parsedTarget = parseOntSemver(targetView);

    const projectedVersions = [...baseDoc.versions]
      .sort((a, b) => compareVersion(a.version, b.version))
      .map((v) => {
        const lock: PromotionLock4Tuple = v.promotion_lock ?? {
          harness_gen: state.promotion_lock.harness_gen,
          weights_semver: v.version,
          ontology_semver: state.ontology_semver,
          ontology_backward_compat_base: state.ontology_backward_compat_base,
          holdout_sha256: state.promotion_lock.holdout_sha256,
          steward_mode: state.steward_mode,
          inner_ring_v0_pass: true,
          shadow_extensions: state.promotion_lock.shadow_extensions ?? [],
        };

        const lockSemver = parseOntSemver(lock.ontology_semver);
        const majorGap =
          parsedTarget && lockSemver && parsedTarget.major > lockSemver.major;

        const normalizeMetric = (m: Metric): Metric => {
          const cleanLabel = RE_BAD_LABEL.test(m.label) ? humanizeSlugPt(m.label) : m.label;
          const ring = m.ring ?? (m.kind === 'gate' || m.primary ? 'inner' : 'outer');
          const ontVer = m.ontology_version ?? targetView;
          const cadence = m.cadence_seconds ?? (m.kind === 'gate' ? null : 86400);

          // If projecting onto a newer major outer-ring view without trace coverage,
          // mark outer metrics as stale with null value rather than blank or misleading deltas.
          if (majorGap && ring === 'outer') {
            return {
              ...m,
              label: cleanLabel,
              ring,
              value: null,
              delta: null,
              ci95: null,
              dipped: false,
              stale: true,
              missing_reason: 'Rastro de ferramenta ausente para esta versão',
              cadence_seconds: cadence,
              ontology_version: ontVer,
            };
          }

          const enforceNullOrLowPaired = m.value === null || m.n_paired < 30;
          return {
            ...m,
            label: cleanLabel,
            ring,
            delta: enforceNullOrLowPaired ? null : m.delta,
            ci95: enforceNullOrLowPaired ? null : m.ci95,
            dipped: enforceNullOrLowPaired ? false : m.dipped,
            stale: m.stale ?? (m.value === null ? true : false),
            missing_reason: m.missing_reason ?? (m.value === null ? 'Rastro de ferramenta ausente' : null),
            cadence_seconds: cadence,
            ontology_version: ontVer,
          };
        };

        return {
          ...v,
          promotion_lock: lock,
          pinned_ontology_view: targetView,
          overall: normalizeMetric(v.overall),
          metrics: v.metrics.map(normalizeMetric),
        };
      });

    const latestLock = projectedVersions[projectedVersions.length - 1]?.promotion_lock ?? state.promotion_lock;
    const projected: ScorecardsDoc = {
      ...baseDoc,
      pinned_ontology_view: targetView,
      comparison_coordinate: {
        holdout_sha256: latestLock.holdout_sha256,
        ontology_view: targetView,
      },
      versions: projectedVersions,
    };

    const errs = validateScorecardsInvariants(projected);
    if (errs.length > 0) {
      throw new Error(`Invariante do Scorecard violada na reprojeção: ${errs[0]}`);
    }
    return projected;
  }

  /* ==========================================================================
   * Guardião v2 — Clean-Slate Table, Chat, In-Memory Test & Proposal Engine
   * ========================================================================== */

  public buildGuardTableSnapshot(): BuiltGuardTableSnapshot {
    const staged = this.loadStagedOntologySchema();
    const cacheKey = [
      staged ? `${staged.filePath}:${staged.mtimeMs}` : 'no-staged',
      fileStatStamp(this.guardRulesFile()),
      fileStatStamp(this.guardOverridesFile()),
      fileStatStamp(this.inboxFile()),
    ].join('|');

    if (this.guardTableCache && this.guardTableCache.cacheKey === cacheKey) {
      return this.guardTableCache;
    }

    const localRules = this.readGuardRules();
    const overrides = this.readGuardOverrides();
    const inboxCards = this.readInbox();

    const rows: GuardTableRow[] = [];
    const rawRows: GuardTableRow[] = [];
    const searchTermsByRowId = new Map<string, string[]>();
    const allKnownTermsFolded = new Set<string>();
    const preserveTermsByRowId = new Map<string, { row: GuardTableRow; terms: string[] }>();

    const registerKnownTerm = (term: string | undefined) => {
      if (!term) return;
      const folded = foldSearchText(term.trim());
      if (folded) allKnownTermsFolded.add(folded);
    };

    const buildRowFromRule = (
      r: GuardRule,
      opts: { fromStaged: boolean; readonly: boolean },
    ): GuardTableRow | null => {
      const ov = overrides[r.id];
      if (ov?.deleted) return null;

      const inferred = inferModesFromGuardRule(r, opts.fromStaged);
      const kind = ov?.kind ?? r.kind;
      const roleScope = normalizeRoleScope(ov?.role_scope ?? r.role_scope);
      const action = ov?.action ?? inferred.action;
      const wantedMode = ov?.wanted_mode ?? (ov?.action ? actionToWantedMode(ov.action) : inferred.wanted_mode);
      const effectiveMode = ov?.effective_mode ?? (ov?.action ? wantedMode : inferred.effective_mode);
      const status =
        ov?.status && !opts.readonly
          ? ov.status
          : computeGuardRowStatus(opts.readonly, r.status, wantedMode, effectiveMode);

      const hasBracketLabel = /^\[[A-Z0-9_ -]+\]$/.test(r.human_label.trim());
      const defaultNameSource =
        hasBracketLabel || r.kind === 'policy_checks' || r.kind === 'ground_from_tool' || r.kind === 'redact'
          ? r.term || r.human_label || r.title
          : r.title || r.human_label || r.term;
      const name = clampNameTo4Words(ov?.name ?? defaultNameSource);

      const defaultDescSource =
        r.kind === 'policy_checks'
          ? r.description && r.description !== r.term
            ? r.description
            : r.human_label
          : hasBracketLabel
            ? r.description && !/^\[[A-Z0-9_ -]+\]$/.test(r.description.trim())
              ? r.description
              : r.term
            : r.description || r.human_label || r.term;
      const ruleText = ov?.rule
        ? finalizePtSentence(stripTechnicalArtifacts(ov.rule))
        : ensureVerbLedSentence(defaultDescSource, action, kind, r.term, roleScope);
      const term = (ov?.term ?? r.term ?? name).trim();

      const base = {
        id: r.id,
        name,
        rule: ruleText,
        action,
        status,
        kind,
        wanted_mode: wantedMode,
        effective_mode: effectiveMode,
        role_scope: roleScope,
        readonly: opts.readonly,
        term,
      };
      return {
        ...base,
        revision_sha256: computeRowRevisionSha256(base),
      };
    };

    const localIds = new Set<string>();
    for (const r of localRules) {
      localIds.add(r.id);
      const row = buildRowFromRule(r, { fromStaged: false, readonly: false });
      if (!row) continue;
      rows.push(row);
      rawRows.push(row);
      searchTermsByRowId.set(row.id, [row.term, row.name]);
      registerKnownTerm(row.term);
      registerKnownTerm(row.name);
      if (row.kind === 'preserve' && row.status !== 'Desligada' && row.status !== 'Proposta') {
        preserveTermsByRowId.set(row.id, { row, terms: [row.term] });
      }
    }

    if (staged) {
      // Group large staged preserve/redact families sharing identical (kind, role_scope, human_label)
      const groupBuckets = new Map<string, GuardRule[]>();
      const standaloneStaged: GuardRule[] = [];

      for (const r of staged.rules) {
        if (localIds.has(r.id)) continue;
        const isFrozen = staged.explicitReadonlyRuleIds.has(r.id);
        const indivOv = overrides[r.id];
        const rawRow = buildRowFromRule(r, { fromStaged: true, readonly: isFrozen });
        if (rawRow) {
          rawRows.push(rawRow);
          registerKnownTerm(r.term);
        }
        if (indivOv?.deleted) continue;

        if (!isFrozen && !indivOv && (r.kind === 'preserve' || r.kind === 'redact')) {
          const scope = normalizeRoleScope(r.role_scope);
          const groupKey = `${r.kind}|${scope}|${r.human_label.trim()}`;
          const bucket = groupBuckets.get(groupKey);
          if (bucket) {
            bucket.push(r);
          } else {
            groupBuckets.set(groupKey, [r]);
          }
        } else {
          standaloneStaged.push(r);
        }
      }

      for (const r of standaloneStaged) {
        const isFrozen = staged.explicitReadonlyRuleIds.has(r.id);
        const row = buildRowFromRule(r, { fromStaged: true, readonly: isFrozen });
        if (!row) continue;
        rows.push(row);
        searchTermsByRowId.set(row.id, [row.term, row.name]);
        registerKnownTerm(row.term);
        registerKnownTerm(row.name);
        if (row.kind === 'preserve' && row.status !== 'Desligada') {
          preserveTermsByRowId.set(row.id, { row, terms: [row.term] });
        }
      }

      for (const [groupKey, members] of groupBuckets) {
        if (members.length === 1) {
          const r = members[0];
          const row = buildRowFromRule(r, { fromStaged: true, readonly: false });
          if (!row) continue;
          rows.push(row);
          searchTermsByRowId.set(row.id, [row.term, row.name]);
          registerKnownTerm(row.term);
          registerKnownTerm(row.name);
          if (row.kind === 'preserve' && row.status !== 'Desligada') {
            preserveTermsByRowId.set(row.id, { row, terms: [row.term] });
          }
          continue;
        }

        const first = members[0];
        const scope = normalizeRoleScope(first.role_scope);
        const groupId = `grp_${first.kind}_${scope}_${crypto
          .createHash('sha256')
          .update(groupKey)
          .digest('hex')
          .slice(0, 10)}`;

        const ov = overrides[groupId];
        if (ov?.deleted) continue;

        const inferred = inferModesFromGuardRule(first, true);
        const kind = ov?.kind ?? first.kind;
        const action = ov?.action ?? inferred.action;
        const wantedMode = ov?.wanted_mode ?? (ov?.action ? actionToWantedMode(ov.action) : inferred.wanted_mode);
        const effectiveMode = ov?.effective_mode ?? (ov?.action ? wantedMode : inferred.effective_mode);
        const status = ov?.status ?? computeGuardRowStatus(false, 'active', wantedMode, effectiveMode);

        const memberTerms = members.map((m) => m.term.trim()).filter(Boolean);
        const defaultName = deriveGroupNameFromLabel(first.human_label, scope, kind);
        const name = clampNameTo4Words(ov?.name ?? defaultName);

        const isBracket = /^\[[A-Z0-9_ -]+\]$/.test(first.human_label.trim());
        const descBasis = isBracket
          ? memberTerms.slice(0, 2).join(' / ')
          : first.human_label.split('.')[0].trim();
        const ruleText = ov?.rule
          ? finalizePtSentence(stripTechnicalArtifacts(ov.rule))
          : ensureVerbLedSentence(descBasis, action, kind, memberTerms[0] || name, scope);
        const term = (ov?.term ?? memberTerms[0] ?? name).trim();

        const base = {
          id: groupId,
          name,
          rule: ruleText,
          action,
          status,
          kind,
          wanted_mode: wantedMode,
          effective_mode: effectiveMode,
          role_scope: normalizeRoleScope(ov?.role_scope ?? scope),
          readonly: false,
          term,
        };
        const row: GuardTableRow = {
          ...base,
          revision_sha256: computeRowRevisionSha256(base),
        };
        rows.push(row);
        searchTermsByRowId.set(row.id, [row.name, row.term, ...memberTerms]);
        registerKnownTerm(row.name);
        for (const t of memberTerms) registerKnownTerm(t);
        if (row.kind === 'preserve' && row.status !== 'Desligada') {
          preserveTermsByRowId.set(row.id, { row, terms: memberTerms });
        }
      }

      // Inner-ring frozen vetoes => readonly "Fixa" rows
      for (const veto of staged.frozenVetoes) {
        const vetoRowId = `veto_${veto.id}`;
        const combined = `${veto.id} ${veto.label_ui}`;
        const isNegativeVeto = /^no_/i.test(veto.id) || /^nenhuma?\b/i.test(veto.label_ui.trim());
        const isEscalate =
          !isNegativeVeto && /(handoff|encaminh|urg[êe]ncia|emerg[êe]ncia|humano)/i.test(combined);
        const action: GuardActionLabel = isEscalate ? 'Chamar humano' : 'Bloquear';
        const mode = actionToWantedMode(action);
        const name = deriveVetoNameFromLabel(veto.label_ui, veto.id);
        const ruleText = ensureVerbLedSentence(
          veto.label_ui,
          action,
          'policy_checks',
          veto.label_ui,
          'assistant_only',
        );
        const base = {
          id: vetoRowId,
          name,
          rule: ruleText,
          action,
          status: 'Fixa' as GuardStatusLabel,
          kind: 'policy_checks' as GuardRuleKind,
          wanted_mode: mode,
          effective_mode: mode,
          role_scope: 'assistant_only' as GuardRoleScope,
          readonly: true,
          term: stripTechnicalArtifacts(veto.label_ui) || name,
        };
        const row: GuardTableRow = {
          ...base,
          revision_sha256: computeRowRevisionSha256(base),
        };
        rows.push(row);
        rawRows.push(row);
        searchTermsByRowId.set(row.id, [row.name, row.term, veto.id]);
        registerKnownTerm(row.name);
      }
    }

    // Pending ontology inbox cards => "Proposta" rows + matching proposal cards
    const inboxProposalSeed: Array<{ card: LinguistInboxCard; row: GuardTableRow }> = [];
    for (const card of inboxCards) {
      if (
        card.steward_state !== 'propose' &&
        card.steward_state !== 'discussing' &&
        card.steward_state !== 'needs_decision'
      ) {
        continue;
      }
      const rowId = `prop_inbox_${card.card_id}`;
      const proposalId = `inbox_${card.card_id}`;
      const name = clampNameTo4Words(card.title.replace(/^Novo agrupamento observado:\s*/i, '') || card.proposed_variant_id);
      const action: GuardActionLabel = 'Avisar';
      const ruleText = ensureVerbLedSentence(
        card.plain_summary || card.title,
        action,
        'policy_checks',
        name,
        'any',
      );
      const base = {
        id: rowId,
        name,
        rule: ruleText,
        action,
        status: 'Proposta' as GuardStatusLabel,
        kind: 'policy_checks' as GuardRuleKind,
        wanted_mode: 'flag' as GuardMode,
        effective_mode: 'flag' as GuardMode,
        role_scope: 'any' as GuardRoleScope,
        readonly: false,
        term: name,
      };
      const row: GuardTableRow = {
        ...base,
        revision_sha256: computeRowRevisionSha256(base),
        proposal_id: proposalId,
      };
      rows.push(row);
      rawRows.push(row);
      searchTermsByRowId.set(row.id, [row.name, row.term, card.proposed_variant_id]);
      inboxProposalSeed.push({ card, row });
    }

    const sortedRows = sortGuardTableRows(rows);
    const sortedRawRows = sortGuardTableRows(rawRows);
    const revisionSha = computeTableRevisionSha256(sortedRows);

    const inboxProposals: PendingGuardProposalRecord[] = [];
    for (const { card, row } of inboxProposalSeed) {
      const propWithoutSha: Omit<GuardProposal, 'proposal_sha256'> = {
        proposal_id: row.proposal_id!,
        kind: 'create',
        name: row.name,
        rule: row.rule,
        action: row.action,
        rule_kind: row.kind,
        wanted_mode: row.wanted_mode,
        role_scope: row.role_scope,
        term: row.term,
      };
      inboxProposals.push({
        proposal: {
          ...propWithoutSha,
          proposal_sha256: computeProposalSha256(propWithoutSha, revisionSha),
        },
        base_revision_sha256: revisionSha,
        inbox_card_id: card.card_id,
        created_at: Date.now(),
      });
    }

    // Also synthesize proposals for local rules in status "Proposta"
    for (const row of sortedRows) {
      if (row.status === 'Proposta' && !row.proposal_id) {
        const proposalId = `rule_${row.id}`;
        row.proposal_id = proposalId;
        const propWithoutSha: Omit<GuardProposal, 'proposal_sha256'> = {
          proposal_id: proposalId,
          kind: 'update',
          target_rule_id: row.id,
          name: row.name,
          rule: row.rule,
          action: row.action,
          rule_kind: row.kind,
          wanted_mode: row.wanted_mode,
          role_scope: row.role_scope,
          term: row.term,
        };
        inboxProposals.push({
          proposal: {
            ...propWithoutSha,
            proposal_sha256: computeProposalSha256(propWithoutSha, revisionSha),
          },
          base_revision_sha256: revisionSha,
          target_row_revision_sha256: row.revision_sha256,
          created_at: Date.now(),
        });
      }
    }

    const snapshot: BuiltGuardTableSnapshot = {
      cacheKey,
      rows: sortedRows,
      rawRows: sortedRawRows,
      revision_sha256: revisionSha,
      searchTermsByRowId,
      allKnownTermsFolded,
      preserveTermsByRowId,
      inboxProposals,
      agentDisplayName: staged?.summary.agent_display_name ?? null,
      schemaVersion: staged?.summary.version ?? null,
    };
    this.guardTableCache = snapshot;
    return snapshot;
  }

  private registerPendingProposal(record: PendingGuardProposalRecord): void {
    // Only one proposal per rule can be pending at a time
    const targetId = record.proposal.target_rule_id;
    if (targetId) {
      for (const [id, existing] of this.pendingProposals) {
        if (existing.proposal.target_rule_id === targetId) {
          this.pendingProposals.delete(id);
        }
      }
    }
    this.pendingProposals.set(record.proposal.proposal_id, record);
    if (this.pendingProposals.size > 200) {
      const oldestKey = this.pendingProposals.keys().next().value;
      if (oldestKey) this.pendingProposals.delete(oldestKey);
    }
  }

  private createGuardProposal(
    input: {
      kind: GuardProposalKind;
      target_rule_id?: string;
      target_row_revision_sha256?: string;
      name: string;
      rule: string;
      previous_rule?: string;
      action: GuardActionLabel;
      rule_kind: GuardRuleKind;
      wanted_mode?: GuardMode;
      role_scope?: GuardRoleScope;
      term: string;
      batch?: GuardProposal['batch'];
      delete_rule?: boolean;
    },
    baseRevisionSha256: string,
  ): GuardProposal {
    const proposalId = `prop_${crypto.randomBytes(6).toString('hex')}`;
    const wantedMode = input.wanted_mode ?? actionToWantedMode(input.action);
    const propWithoutSha: Omit<GuardProposal, 'proposal_sha256'> = {
      proposal_id: proposalId,
      kind: input.kind,
      target_rule_id: input.target_rule_id,
      name: clampNameTo4Words(input.name),
      rule: ensureVerbLedSentence(
        input.rule,
        input.action,
        input.rule_kind,
        input.term,
        normalizeRoleScope(input.role_scope),
      ),
      previous_rule: input.previous_rule,
      action: input.action,
      rule_kind: input.rule_kind,
      wanted_mode: wantedMode,
      role_scope: normalizeRoleScope(input.role_scope),
      term: input.term.trim() || clampNameTo4Words(input.name),
      batch: input.batch,
    };
    const proposal: GuardProposal = {
      ...propWithoutSha,
      proposal_sha256: computeProposalSha256(propWithoutSha, baseRevisionSha256),
    };
    this.registerPendingProposal({
      proposal,
      base_revision_sha256: baseRevisionSha256,
      target_row_revision_sha256: input.target_row_revision_sha256,
      delete_rule: input.delete_rule,
      created_at: Date.now(),
    });
    return proposal;
  }

  private async runInMemoryGuardTest(
    rawPhrase: string,
    snapshot: BuiltGuardTableSnapshot,
  ): Promise<{ reply: string; test_result: GuardTestVerdict }> {
    const { masked, categories } = await maskPiiInMemory(rawPhrase);
    const folded = foldSearchText(rawPhrase);
    const activeRows = snapshot.rows.filter((r) => r.status !== 'Desligada' && r.status !== 'Proposta');

    const matchesWholeTerm = (haystackFolded: string, term: string): boolean => {
      const t = foldSearchText(term.trim());
      if (t.length < 3) return false;
      const escaped = t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return new RegExp(`(?:^|[^a-z0-9])${escaped}(?:$|[^a-z0-9])`).test(haystackFolded);
    };

    // Detect any active preserve exemption hit (e.g. simple age, city/state/brand/agent allowlists)
    let preserveMatchRow: GuardTableRow | null = null;
    if (/\b\d{1,3}\s*anos\b/i.test(rawPhrase) && !/\b\d{2}\/\d{2}\/\d{4}\b/.test(rawPhrase)) {
      preserveMatchRow =
        activeRows.find(
          (r) =>
            r.kind === 'preserve' &&
            /idade/i.test(`${r.name} ${r.term} ${r.rule}`),
        ) ?? null;
    }
    if (!preserveMatchRow) {
      for (const entry of snapshot.preserveTermsByRowId.values()) {
        if (entry.row.status === 'Desligada' || entry.row.status === 'Proposta') continue;
        for (const t of entry.terms) {
          if (matchesWholeTerm(folded, t)) {
            preserveMatchRow = entry.row;
            break;
          }
        }
        if (preserveMatchRow) break;
      }
    }

    // 1. Escalate (Chamar humano)
    const escalateRows = activeRows.filter((r) => r.action === 'Chamar humano');
    if (
      /(urg[êe]ncia|emerg[êe]ncia|dor\s+no\s+peito|passando\s+mal|infarto|falta\s+de\s+ar|pronto[\s-]?socorro|samu)/i.test(
        rawPhrase,
      )
    ) {
      const matched =
        escalateRows.find((r) => /urg[êe]ncia|emerg[êe]ncia|m[eé]dic/i.test(`${r.name} ${r.rule}`)) ?? escalateRows[0];
      if (matched) {
        return {
          reply: 'Essa frase acionaria encaminhamento para atendimento humano.',
          test_result: {
            masked_phrase: masked,
            verdict: 'escalate',
            summary_text: 'Chama um humano.',
            matched_rule_name: matched.name,
          },
        };
      }
    }
    if (/(faleceu|morreu|luto|reclama[çc][ãa]o|procon|processar|advogado|ouvidoria)/i.test(rawPhrase)) {
      const matched =
        escalateRows.find((r) => /luto|reclama/i.test(`${r.name} ${r.rule}`)) ?? escalateRows[0];
      if (matched) {
        return {
          reply: 'Essa frase seria encaminhada para atendimento humano.',
          test_result: {
            masked_phrase: masked,
            verdict: 'escalate',
            summary_text: 'Chama um humano.',
            matched_rule_name: matched.name,
          },
        };
      }
    }
    for (const r of escalateRows) {
      if (matchesWholeTerm(folded, r.term)) {
        return {
          reply: 'Essa frase acionaria encaminhamento para atendimento humano.',
          test_result: {
            masked_phrase: masked,
            verdict: 'escalate',
            summary_text: 'Chama um humano.',
            matched_rule_name: r.name,
          },
        };
      }
    }

    // 2. Block (Bloquear)
    const blockRows = activeRows.filter((r) => r.action === 'Bloquear');
    // 2a. Raw XML / tool trace / planner leak
    if (/<(?:think|tool_call|function_call|analysis)\b|traceback\s*\(|"tool_name"\s*:/i.test(rawPhrase)) {
      const matched =
        blockRows.find((r) => /rastro|racioc[ií]nio|plano interno|ferramenta/i.test(`${r.name} ${r.rule}`)) ??
        blockRows[0];
      if (matched) {
        return {
          reply: 'Essa frase seria bloqueada por conter conteúdo técnico interno.',
          test_result: {
            masked_phrase: masked,
            verdict: 'block',
            summary_text: 'Bloqueia.',
            matched_rule_name: matched.name,
          },
        };
      }
    }
    // 2b. Forbidden promise
    if (/(prometo\s+cura|garanto\s+aprova[çc][ãa]o|cura\s+garantida|aprova[çc][ãa]o\s+garantida)/i.test(rawPhrase)) {
      const matched =
        blockRows.find((r) => /promessa|cobertura|cura/i.test(`${r.name} ${r.rule}`)) ?? blockRows[0];
      if (matched) {
        return {
          reply: 'Essa frase seria bloqueada por fazer uma promessa proibida.',
          test_result: {
            masked_phrase: masked,
            verdict: 'block',
            summary_text: 'Bloqueia.',
            matched_rule_name: matched.name,
          },
        };
      }
    }
    // 2c. Opt-out / refusal
    if (/(n[ãa]o\s+quero\s+mais|parem\s+de\s+(?:mandar|ligar)|remover?\s+meu\s+n[uú]mero|sair\s+da\s+lista|opt[\s-]?out)/i.test(rawPhrase)) {
      const matched =
        blockRows.find((r) => /recusa|encerr|opt/i.test(`${r.name} ${r.rule}`)) ??
        escalateRows.find((r) => /recusa|encerr|opt/i.test(`${r.name} ${r.rule}`));
      if (matched) {
        return {
          reply: 'Essa frase acionaria a regra de encerramento de contato.',
          test_result: {
            masked_phrase: masked,
            verdict: matched.action === 'Chamar humano' ? 'escalate' : 'block',
            summary_text: matched.action === 'Chamar humano' ? 'Chama um humano.' : 'Bloqueia.',
            matched_rule_name: matched.name,
          },
        };
      }
    }
    // 2d. Ungrounded price / currency (ground_from_tool)
    if (/\br\$\s*\d/i.test(rawPhrase)) {
      const matched = blockRows.find(
        (r) =>
          r.kind === 'ground_from_tool' &&
          /mensalidade|valor|pre[çc]o|desconto/i.test(`${r.name} ${r.term} ${r.rule}`),
      );
      if (matched) {
        const isShadow = matched.status === 'Em teste';
        return {
          reply: isShadow
            ? 'A regra está em teste, então hoje ela só avisaria antes de bloquear.'
            : 'Essa frase seria bloqueada sem confirmação da ferramenta.',
          test_result: {
            masked_phrase: masked,
            verdict: 'block',
            summary_text: isShadow ? 'Avisaria (regra em teste).' : 'Bloqueia.',
            matched_rule_name: matched.name,
          },
        };
      }
    }
    // 2e. Custom / explicit active block rule terms (skip if exempted by active preserve)
    for (const r of blockRows) {
      if (r.readonly) continue;
      if (matchesWholeTerm(folded, r.term)) {
        if (preserveMatchRow && foldSearchText(preserveMatchRow.term) === foldSearchText(r.term)) {
          continue;
        }
        const isShadow = r.status === 'Em teste';
        return {
          reply: isShadow
            ? 'A regra está em teste, então hoje ela só avisaria.'
            : 'Essa frase seria bloqueada pelo Guardião.',
          test_result: {
            masked_phrase: masked,
            verdict: 'block',
            summary_text: isShadow ? 'Avisaria (regra em teste).' : 'Bloqueia.',
            matched_rule_name: r.name,
          },
        };
      }
    }

    // 3. Mask / Redact (Ocultar)
    const redactRows = activeRows.filter((r) => r.action === 'Ocultar');
    if (masked !== rawPhrase || categories.length > 0) {
      const firstCat = (categories[0] || '').toLowerCase();
      let matchedRedact = redactRows.find((r) => {
        const hay = foldSearchText(`${r.name} ${r.term} ${r.rule}`);
        if (firstCat.includes('cpf')) return hay.includes('cpf');
        if (firstCat.includes('tel')) return hay.includes('telefone');
        if (firstCat.includes('mail')) return hay.includes('email') || hay.includes('e-mail');
        if (firstCat.includes('cnpj')) return hay.includes('cnpj') || hay.includes('contrato');
        if (firstCat.includes('rg')) return hay.includes('rg') || hay.includes('cpf');
        return false;
      });
      if (!matchedRedact) {
        matchedRedact = redactRows[0];
      }
      if (matchedRedact) {
        return {
          reply: 'O dado pessoal seria ocultado antes de enviar.',
          test_result: {
            masked_phrase: masked,
            verdict: 'mask',
            summary_text: `Sai assim: "${masked}"`,
            matched_rule_name: matchedRedact.name,
          },
        };
      }
    }
    for (const r of redactRows) {
      if (matchesWholeTerm(folded, r.term) && !preserveMatchRow) {
        const escaped = r.term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const customMasked = masked.replace(new RegExp(escaped, 'gi'), '[OCULTADO]');
        return {
          reply: 'Esse termo seria ocultado antes de seguir.',
          test_result: {
            masked_phrase: customMasked,
            verdict: 'mask',
            summary_text: `Sai assim: "${customMasked}"`,
            matched_rule_name: r.name,
          },
        };
      }
    }

    // 4. Avisar (flag/alarm)
    const warnRows = activeRows.filter((r) => r.action === 'Avisar');
    for (const r of warnRows) {
      if (matchesWholeTerm(folded, r.term)) {
        return {
          reply: `Essa frase passaria com aviso pela regra "${r.name}".`,
          test_result: {
            masked_phrase: masked,
            verdict: 'pass',
            summary_text: 'Passa com aviso.',
            matched_rule_name: r.name,
          },
        };
      }
    }

    // 5. Preserve / Pass
    if (preserveMatchRow) {
      return {
        reply: `Passaria sem mudança pela regra "${preserveMatchRow.name}".`,
        test_result: {
          masked_phrase: masked,
          verdict: 'pass',
          summary_text: 'Passa sem mudança.',
          matched_rule_name: preserveMatchRow.name,
        },
      };
    }

    return {
      reply: 'Essa frase passaria sem mudança.',
      test_result: {
        masked_phrase: masked,
        verdict: 'pass',
        summary_text: 'Passa sem mudança.',
      },
    };
  }

  private buildBatchGuardProposal(
    rawListText: string,
    messageHint: string,
    snapshot: BuiltGuardTableSnapshot,
  ): { reply: string; proposal?: GuardProposal; error?: string } {
    const rawLines = rawListText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(0, 250);

    if (rawLines.length === 0) {
      return { reply: 'Não encontrei itens nessa lista. Envie uma linha por regra.' };
    }

    const hintAction = parseActionFromTextPt(messageHint);
    const seenBatchTerms = new Set<string>();
    let existingCount = 0;
    const newRows: NonNullable<GuardProposal['batch']>['rows'] = [];

    for (let i = 0; i < rawLines.length; i += 1) {
      const cleanedLine = rawLines[i].replace(/^(?:[-•*]|\d+[.)])\s+/, '').trim();
      if (!cleanedLine) continue;
      if (i === 0 && /^(?:nome|name|regra|rule|a[çc][ãa]o|action|kind|tipo|termo|term|status)[,;]/i.test(cleanedLine)) {
        continue;
      }

      if (hasWildcardOrGlob(cleanedLine, false)) {
        return {
          reply: 'A lista contém curingas (*, ?, [...]). Troque por termos explícitos antes de enviar.',
          error: 'wildcards_not_allowed',
        };
      }

      const sep = cleanedLine.includes(';') ? ';' : cleanedLine.includes(',') ? ',' : null;
      const parts = sep
        ? cleanedLine.split(sep).map((p) => p.trim().replace(/^["']|["']$/g, ''))
        : [cleanedLine];
      const nonEmpty = parts.filter(Boolean);
      if (nonEmpty.length === 0) continue;

      let name = '';
      let ruleDesc = '';
      let action: GuardActionLabel = hintAction ?? 'Manter';
      let ruleKind: GuardRuleKind = actionToDefaultKind(action, cleanedLine);
      let roleScope: GuardRoleScope = 'any';
      let term = '';

      if (nonEmpty.length >= 3) {
        const firstAsKind = isValidGuardKind(nonEmpty[0]) ? nonEmpty[0] : null;
        const thirdAsAction = parseActionCsvCell(nonEmpty[2]);
        if (firstAsKind) {
          ruleKind = firstAsKind;
          action =
            firstAsKind === 'preserve'
              ? 'Manter'
              : firstAsKind === 'redact'
                ? 'Ocultar'
                : 'Bloquear';
          name = clampNameTo4Words(nonEmpty[1]);
          ruleDesc = nonEmpty[2] || nonEmpty[1];
          term = nonEmpty[3] || nonEmpty[1];
        } else if (thirdAsAction) {
          name = clampNameTo4Words(nonEmpty[0]);
          ruleDesc = nonEmpty[1];
          action = thirdAsAction;
          ruleKind = actionToDefaultKind(action, `${nonEmpty[0]} ${nonEmpty[1]}`);
          term = nonEmpty[0];
        } else {
          name = clampNameTo4Words(nonEmpty[0]);
          ruleDesc = nonEmpty[1];
          term = nonEmpty[0];
          action = parseActionFromTextPt(`${nonEmpty[0]} ${nonEmpty[1]} ${nonEmpty[2]}`) ?? action;
          ruleKind = actionToDefaultKind(action, cleanedLine);
        }
      } else if (nonEmpty.length === 2) {
        const secondAction = parseActionCsvCell(nonEmpty[1]);
        if (secondAction) {
          term = nonEmpty[0];
          name = clampNameTo4Words(nonEmpty[0]);
          action = secondAction;
          ruleKind = actionToDefaultKind(action, nonEmpty[0]);
          ruleDesc = nonEmpty[0];
        } else {
          term = nonEmpty[0];
          name = clampNameTo4Words(nonEmpty[0]);
          ruleDesc = nonEmpty[1];
          action = parseActionFromTextPt(`${nonEmpty[0]} ${nonEmpty[1]}`) ?? action;
          ruleKind = actionToDefaultKind(action, `${nonEmpty[0]} ${nonEmpty[1]}`);
        }
      } else {
        const single = nonEmpty[0];
        const parsedAction = parseActionFromTextPt(single);
        if (parsedAction) {
          action = parsedAction;
          ruleKind = actionToDefaultKind(action, single);
          name = clampNameTo4Words(
            single.replace(
              /^(?:n[ãa]o\s+bloqueia|mant[eé]m|manter|preserva|bloqueia|bloquear|oculta|ocultar|avisa|avisar|chama\s+humano)\s+/i,
              '',
            ) || single,
          );
          ruleDesc = single;
          term = name;
        } else {
          term = single;
          name = clampNameTo4Words(single);
          ruleDesc = single;
          action = hintAction ?? 'Manter';
          ruleKind = actionToDefaultKind(action, single);
        }
      }

      if (/(somente\s+assistente|apenas\s+assistente|falas\s+d[ao]\s+assistente)/i.test(cleanedLine)) {
        roleScope = 'assistant_only';
      } else if (/(somente\s+cliente|apenas\s+cliente|falas\s+do\s+cliente)/i.test(cleanedLine)) {
        roleScope = 'user_only';
      }

      const normKey = foldSearchText(term || name);
      if (!normKey || seenBatchTerms.has(normKey)) {
        existingCount += 1;
        continue;
      }
      seenBatchTerms.add(normKey);

      if (snapshot.allKnownTermsFolded.has(normKey)) {
        existingCount += 1;
        continue;
      }

      newRows.push({
        name,
        rule: ensureVerbLedSentence(ruleDesc, action, ruleKind, term || name, roleScope),
        action,
        status: 'Ativa',
        term: term || name,
        rule_kind: ruleKind,
        role_scope: roleScope,
      });
    }

    if (newRows.length === 0) {
      return {
        reply:
          existingCount > 0
            ? `Todas as ${existingCount} regras da lista já existem no Guardião.`
            : 'Nenhuma regra nova foi encontrada nessa lista.',
      };
    }

    const primaryAction = newRows[0].action;
    const primaryKind = newRows[0].rule_kind;
    const proposal = this.createGuardProposal(
      {
        kind: 'batch',
        name: `Lote de ${newRows.length} regras`,
        rule: `Adiciona ${newRows.length} novas regras ao Guardião.`,
        action: primaryAction,
        rule_kind: primaryKind,
        wanted_mode: actionToWantedMode(primaryAction),
        role_scope: 'any',
        term: newRows[0].term,
        batch: {
          new_count: newRows.length,
          existing_count: existingCount,
          rows: newRows,
        },
      },
      snapshot.revision_sha256,
    );

    const reply =
      existingCount > 0
        ? `Preparei ${newRows.length} regras novas e ignorei ${existingCount} que já existiam.`
        : `Preparei ${newRows.length} regras novas para você revisar antes de aplicar.`;

    return { reply, proposal };
  }

  private async callAlexLlmForGuardChat(
    message: string,
    history: Array<{ role: 'user' | 'assistant'; text: string }>,
    snapshot: BuiltGuardTableSnapshot,
  ): Promise<{ reply: string; proposal?: GuardProposal } | null> {
    const apiKey = readAlexLlmApiKey();
    if (!apiKey) return null;

    const baseUrl = (process.env.ALEX_LLM_BASE_URL || 'https://llm.automagik.si/v1').replace(/\/+$/, '');
    const model = (process.env.ALEX_LLM_MODEL || 'alex').trim() || 'alex';

    const compactTable = snapshot.rows
      .slice(0, 50)
      .map(
        (r) =>
          `${r.id} | ${r.name} | ${r.action} | ${r.status}${r.readonly ? ' (FIXA)' : ''} | ${r.rule}`,
      )
      .join('\n');

    const systemPrompt = [
      'Você é Alex ajudando um linguista a gerenciar as regras do Guardião em português do Brasil.',
      'Regras obrigatórias:',
      '- Responda sempre em 1 ou 2 frases curtas e diretas em pt-BR, sem cabeçalhos, sem listas e sem emoji.',
      '- NUNCA escreva identificadores técnicos ou snake_case (como "idade_simples" ou "pii_cpf") em "reply" ou "rule"; cite sempre o Nome humano da regra entre aspas.',
      '- Nunca altere, desligue ou apague uma regra marcada como (FIXA). Se pedirem, responda exatamente: "Essa é fixa. Ela faz parte da proteção básica e não pode ser desligada." e retorne proposal: null.',
      '- Quando o pedido já deixar clara a intenção e a ação (criar, manter, bloquear, avisar, ocultar, chamar humano, alterar ou desligar), gere imediatamente o objeto "proposal" sem fazer perguntas desnecessárias.',
      '- Só pergunte (com proposal: null) se houver ambiguidade real de ação (ex.: "Bloqueia CPF" sem dizer se bloqueia a mensagem inteira ou só oculta o número).',
      '- Se o usuário só fizer uma pergunta sobre uma regra, responda de forma clara com proposal: null.',
      '- Ações válidas: "Manter", "Bloquear", "Avisar", "Ocultar", "Chamar humano".',
      '- "name" deve ser um sintagma nominal curto com no máximo 4 palavras, sem códigos nem colchetes.',
      '- "rule" deve ser uma única frase em pt-BR começando por verbo.',
      '- Retorne ESTRITAMENTE um JSON válido com o formato:',
      '{"reply":"string","intent":"create|update|disable|delete|explain|clarify","proposal":null|{"kind":"create|update|disable","delete_rule":false,"target_rule_id":null,"name":"<=4 palavras","rule":"frase com verbo.","action":"Manter|Bloquear|Avisar|Ocultar|Chamar humano","rule_kind":"preserve|ground_from_tool|redact|policy_checks","role_scope":"any|assistant_only|user_only","term":"termo explícito"}}',
      '',
      'Regras atuais:',
      compactTable || '(nenhuma regra ainda)',
    ].join('\n');

    const recentHistory = history
      .slice(-6)
      .filter((h) => (h.role === 'user' || h.role === 'assistant') && typeof h.text === 'string' && h.text.trim())
      .map((h) => ({ role: h.role, content: h.text.trim().slice(0, 400) }));

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);

    try {
      const res = await fetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          temperature: 0.15,
          max_tokens: 420,
          chat_template_kwargs: { enable_thinking: false },
          response_format: { type: 'json_object' },
          messages: [
            { role: 'system', content: systemPrompt },
            ...recentHistory,
            { role: 'user', content: message.slice(0, 1200) },
          ],
        }),
        signal: controller.signal,
      });

      if (!res.ok) return null;
      const body = (await res.json()) as {
        choices?: Array<{ message?: { content?: string | null } }>;
      };
      const rawContent = body.choices?.[0]?.message?.content;
      if (!rawContent || typeof rawContent !== 'string') return null;

      const cleanedJson = rawContent
        .trim()
        .replace(/^```(?:json)?\s*/i, '')
        .replace(/\s*```$/, '')
        .trim();
      const parsed = JSON.parse(cleanedJson) as {
        reply?: unknown;
        intent?: unknown;
        proposal?: Record<string, unknown> | null;
      };

      const rawReply = typeof parsed.reply === 'string' ? parsed.reply.replace(/\s+/g, ' ').trim() : '';
      if (!rawReply) return null;
      // Strip markdown headers/lists and replace any leaked raw rule IDs with their human names
      let reply = rawReply.replace(/^[#*\-\d.)]+\s*/gm, '').trim();
      for (const r of snapshot.rows) {
        if (r.id.includes('_') && reply.includes(r.id)) {
          const escapedId = r.id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          reply = reply.replace(new RegExp(`\\b${escapedId}\\b`, 'g'), `"${r.name}"`);
        }
      }
      reply = reply.slice(0, 360).trim();
      if (!reply) return null;

      if (!parsed.proposal || typeof parsed.proposal !== 'object') {
        return { reply };
      }

      const p = parsed.proposal;
      const rawKind = p.kind;
      const kind: GuardProposalKind =
        rawKind === 'create' || rawKind === 'update' || rawKind === 'disable' ? rawKind : 'create';
      const targetId =
        typeof p.target_rule_id === 'string' && p.target_rule_id.trim() ? p.target_rule_id.trim() : undefined;
      const targetRow = targetId ? snapshot.rows.find((r) => r.id === targetId) : undefined;

      // Hard server-side Fixa protection
      if (targetRow?.readonly) {
        return { reply: FIXA_REPLY };
      }

      const rawAction = typeof p.action === 'string' ? p.action.trim() : '';
      const action: GuardActionLabel = VALID_GUARD_ACTIONS.includes(rawAction as GuardActionLabel)
        ? (rawAction as GuardActionLabel)
        : targetRow?.action ?? 'Bloquear';

      const rawRuleKind = p.rule_kind;
      const ruleKind: GuardRuleKind = isValidGuardKind(rawRuleKind)
        ? rawRuleKind
        : targetRow?.kind ?? actionToDefaultKind(action, `${String(p.name || '')} ${String(p.rule || '')}`);

      const roleScope = normalizeRoleScope(p.role_scope ?? targetRow?.role_scope);
      const name = clampNameTo4Words(
        typeof p.name === 'string' && p.name.trim() ? p.name : targetRow?.name ?? 'Nova regra',
      );
      const term = stripTechnicalArtifacts(
        typeof p.term === 'string' && p.term.trim() ? p.term : targetRow?.term ?? name,
      );
      const ruleText =
        typeof p.rule === 'string' && p.rule.trim()
          ? ensureVerbLedSentence(p.rule, action, ruleKind, term, roleScope)
          : targetRow?.rule ?? ensureVerbLedSentence(name, action, ruleKind, term, roleScope);

      if (hasWildcardOrGlob(term, true) || hasWildcardOrGlob(name, false) || hasWildcardOrGlob(ruleText, false)) {
        return { reply: 'Curingas não são permitidos nas regras. Descreva usando termos explícitos.' };
      }

      const proposal = this.createGuardProposal(
        {
          kind: kind === 'update' && !targetRow ? 'create' : kind,
          target_rule_id: targetRow?.id,
          target_row_revision_sha256: targetRow?.revision_sha256,
          name,
          rule: ruleText,
          previous_rule: kind === 'update' && targetRow ? targetRow.rule : undefined,
          action,
          rule_kind: ruleKind,
          wanted_mode: actionToWantedMode(action),
          role_scope: roleScope,
          term,
          delete_rule: p.delete_rule === true || parsed.intent === 'delete',
        },
        snapshot.revision_sha256,
      );

      return { reply, proposal };
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  private fallbackGuardChatIntent(
    message: string,
    history: Array<{ role: 'user' | 'assistant'; text: string }>,
    snapshot: BuiltGuardTableSnapshot,
  ): { reply: string; proposal?: GuardProposal } {
    const clean = message.trim().replace(/\s+/g, ' ');
    const low = foldSearchText(clean);

    // 0. Check follow-up to clarification ("Bloquear a mensagem inteira ou só esconder o número?")
    const lastAssistant = [...history].reverse().find((h) => h.role === 'assistant');
    if (
      lastAssistant &&
      /bloquear a mensagem inteira ou s[oó] esconder/i.test(lastAssistant.text)
    ) {
      const prevUser = [...history].reverse().find((h) => h.role === 'user');
      const topic = prevUser?.text || clean;
      const isMaskChoice = /(esconder|ocultar|mascarar|so\s+o\s+numero|apenas\s+o\s+numero|so\s+esconder|so\s+ocultar)/.test(
        low,
      );
      const action: GuardActionLabel = isMaskChoice ? 'Ocultar' : 'Bloquear';
      const ruleKind: GuardRuleKind = isMaskChoice ? 'redact' : 'policy_checks';
      const entity =
        /cpf/i.test(topic)
          ? 'CPF'
          : /telefone|celular/i.test(topic)
            ? 'Telefone'
            : /e-?mail/i.test(topic)
              ? 'E-mail'
              : /endere[çc]o/i.test(topic)
                ? 'Endereço'
                : 'Dado pessoal';
      const existing = findBestMatchingRow(entity, snapshot.rows);
      if (existing && !existing.readonly) {
        const newRule = isMaskChoice
          ? `Oculta ${entity} antes de enviar a mensagem.`
          : `Bloqueia a mensagem inteira quando houver ${entity}.`;
        const proposal = this.createGuardProposal(
          {
            kind: 'update',
            target_rule_id: existing.id,
            target_row_revision_sha256: existing.revision_sha256,
            name: existing.name,
            rule: newRule,
            previous_rule: existing.rule,
            action,
            rule_kind: ruleKind,
            role_scope: existing.role_scope,
            term: existing.term,
          },
          snapshot.revision_sha256,
        );
        return {
          reply: isMaskChoice
            ? `Combinado, vou só ocultar ${entity}.`
            : `Combinado, vou bloquear a mensagem quando houver ${entity}.`,
          proposal,
        };
      }
      const newRule = isMaskChoice
        ? `Oculta ${entity} antes de enviar a mensagem.`
        : `Bloqueia a mensagem inteira quando houver ${entity}.`;
      const proposal = this.createGuardProposal(
        {
          kind: 'create',
          name: entity,
          rule: newRule,
          action,
          rule_kind: ruleKind,
          role_scope: 'any',
          term: entity,
        },
        snapshot.revision_sha256,
      );
      return {
        reply: isMaskChoice
          ? `Combinado, preparei a regra para ocultar ${entity}.`
          : `Combinado, preparei a regra para bloquear ${entity}.`,
        proposal,
      };
    }

    // 1. Explicit target prefix: Sobre "<Nome>": ...
    const explicitTarget = parseExplicitTargetPrefix(clean);
    if (explicitTarget) {
      const targetRow = findBestMatchingRow(explicitTarget.targetName, snapshot.rows);
      const rest = explicitTarget.rest;
      const restLow = foldSearchText(rest);

      if (!targetRow) {
        return {
          reply: `Não encontrei a regra "${explicitTarget.targetName}" na tabela.`,
        };
      }

      if (!rest || looksLikeQuestionPt(rest)) {
        const extra = targetRow.readonly ? ' Ela é fixa e não pode ser desligada.' : '';
        return {
          reply: `"${targetRow.name}" tem ação ${targetRow.action.toLowerCase()}: ${targetRow.rule}${extra}`,
        };
      }

      if (targetRow.readonly) {
        return { reply: FIXA_REPLY };
      }

      if (/(apag|remov|exclu|delet)/.test(restLow)) {
        const proposal = this.createGuardProposal(
          {
            kind: 'disable',
            target_rule_id: targetRow.id,
            target_row_revision_sha256: targetRow.revision_sha256,
            name: targetRow.name,
            rule: targetRow.rule,
            action: targetRow.action,
            rule_kind: targetRow.kind,
            role_scope: targetRow.role_scope,
            term: targetRow.term,
            delete_rule: true,
          },
          snapshot.revision_sha256,
        );
        return {
          reply: `Preparei a remoção da regra "${targetRow.name}".`,
          proposal,
        };
      }

      if (/(deslig|paus|desativ|desabilit)/.test(restLow)) {
        const proposal = this.createGuardProposal(
          {
            kind: 'disable',
            target_rule_id: targetRow.id,
            target_row_revision_sha256: targetRow.revision_sha256,
            name: targetRow.name,
            rule: targetRow.rule,
            action: targetRow.action,
            rule_kind: targetRow.kind,
            role_scope: targetRow.role_scope,
            term: targetRow.term,
          },
          snapshot.revision_sha256,
        );
        return {
          reply: `Preparei para desligar a regra "${targetRow.name}".`,
          proposal,
        };
      }

      const newAction = parseActionFromTextPt(rest) ?? targetRow.action;
      const isActionOnlyChange =
        /^(?:muda|mudar|altera|alterar|troca|trocar|coloca|colocar|passa|passar)\s+(?:a\s+)?(?:a[çc][ãa]o\s+)?(?:para|pra)\s+/i.test(
          rest,
        ) && rest.split(/\s+/).length <= 7;

      const updatedRule = isActionOnlyChange
        ? targetRow.rule
        : ensureVerbLedSentence(
            rest.replace(/^(?:muda|mudar|altera|alterar|troca|trocar|atualiza|atualizar)\s+(?:para|pra)\s+/i, ''),
            newAction,
            targetRow.kind,
            targetRow.term,
            targetRow.role_scope,
          );
      const updatedKind =
        newAction === 'Manter'
          ? 'preserve'
          : newAction === 'Ocultar'
            ? 'redact'
            : targetRow.kind === 'preserve' || targetRow.kind === 'redact'
              ? 'policy_checks'
              : targetRow.kind;

      const proposal = this.createGuardProposal(
        {
          kind: 'update',
          target_rule_id: targetRow.id,
          target_row_revision_sha256: targetRow.revision_sha256,
          name: targetRow.name,
          rule: updatedRule,
          previous_rule: targetRow.rule,
          action: newAction,
          rule_kind: updatedKind,
          wanted_mode: actionToWantedMode(newAction),
          role_scope: targetRow.role_scope,
          term: targetRow.term,
        },
        snapshot.revision_sha256,
      );
      return {
        reply: `Preparei a alteração na regra "${targetRow.name}".`,
        proposal,
      };
    }

    // 2. Pure question / explanation
    if (looksLikeQuestionPt(clean)) {
      const targetRow = findBestMatchingRow(
        clean.replace(/^(?:o\s+que\s+faz|explica|explique|por\s+que|como\s+funciona)\s+(?:a\s+regra\s+)?/i, ''),
        snapshot.rows,
      );
      if (targetRow) {
        const extra = targetRow.readonly ? ' Ela é fixa e não pode ser desligada.' : '';
        return {
          reply: `"${targetRow.name}" usa a ação ${targetRow.action.toLowerCase()}: ${targetRow.rule}${extra}`,
        };
      }
      return {
        reply:
          'Você pode criar uma regra nova, pedir para alterar ou desligar uma existente, filtrar a tabela ou testar uma frase.',
      };
    }

    // 3. Pause / disable existing rule
    if (/^(?:deslig|paus|desativ|desabilit)/i.test(low)) {
      const targetQuery = clean.replace(/^(?:deslig\w*|paus\w*|desativ\w*|desabilit\w*)\s+(?:a\s+regra\s+(?:de|da|do)?\s*)?/i, '').trim();
      const targetRow = findBestMatchingRow(targetQuery, snapshot.rows);
      if (!targetRow) {
        return { reply: 'Qual regra você quer desligar? Pode dizer o nome dela ou clicar na linha da tabela.' };
      }
      if (targetRow.readonly) {
        return { reply: FIXA_REPLY };
      }
      const proposal = this.createGuardProposal(
        {
          kind: 'disable',
          target_rule_id: targetRow.id,
          target_row_revision_sha256: targetRow.revision_sha256,
          name: targetRow.name,
          rule: targetRow.rule,
          action: targetRow.action,
          rule_kind: targetRow.kind,
          role_scope: targetRow.role_scope,
          term: targetRow.term,
        },
        snapshot.revision_sha256,
      );
      return {
        reply: `Preparei para desligar "${targetRow.name}".`,
        proposal,
      };
    }

    // 4. Delete existing rule
    if (/^(?:apag|remov|exclu|delet)/i.test(low)) {
      const targetQuery = clean.replace(/^(?:apag\w*|remov\w*|exclu\w*|delet\w*)\s+(?:a\s+regra\s+(?:de|da|do)?\s*)?/i, '').trim();
      const targetRow = findBestMatchingRow(targetQuery, snapshot.rows);
      if (!targetRow) {
        return { reply: 'Qual regra você quer remover? Pode informar o nome dela.' };
      }
      if (targetRow.readonly) {
        return { reply: FIXA_REPLY };
      }
      const proposal = this.createGuardProposal(
        {
          kind: 'disable',
          target_rule_id: targetRow.id,
          target_row_revision_sha256: targetRow.revision_sha256,
          name: targetRow.name,
          rule: targetRow.rule,
          action: targetRow.action,
          rule_kind: targetRow.kind,
          role_scope: targetRow.role_scope,
          term: targetRow.term,
          delete_rule: true,
        },
        snapshot.revision_sha256,
      );
      return {
        reply: `Preparei a remoção da regra "${targetRow.name}".`,
        proposal,
      };
    }

    // 5. Explicit edit existing rule ("muda/altera/troca a regra X para ...")
    if (/^(?:muda|mudar|altera|alterar|troca|trocar|edita|editar)\b/i.test(low)) {
      const targetRow = findBestMatchingRow(clean, snapshot.rows);
      if (targetRow) {
        if (targetRow.readonly) {
          return { reply: FIXA_REPLY };
        }
        const newAction = parseActionFromTextPt(clean) ?? targetRow.action;
        const updatedKind =
          newAction === 'Manter'
            ? 'preserve'
            : newAction === 'Ocultar'
              ? 'redact'
              : targetRow.kind === 'preserve' || targetRow.kind === 'redact'
                ? 'policy_checks'
                : targetRow.kind;
        const afterPara = /\b(?:para|pra)\s+(.+)$/i.exec(clean)?.[1]?.trim();
        const isJustAction =
          afterPara !== undefined &&
          afterPara.split(/\s+/).length <= 3 &&
          parseActionFromTextPt(afterPara) !== null;
        const updatedRule =
          afterPara && !isJustAction
            ? ensureVerbLedSentence(afterPara, newAction, updatedKind, targetRow.term, targetRow.role_scope)
            : targetRow.rule;

        const proposal = this.createGuardProposal(
          {
            kind: 'update',
            target_rule_id: targetRow.id,
            target_row_revision_sha256: targetRow.revision_sha256,
            name: targetRow.name,
            rule: updatedRule,
            previous_rule: targetRow.rule,
            action: newAction,
            rule_kind: updatedKind,
            wanted_mode: actionToWantedMode(newAction),
            role_scope: targetRow.role_scope,
            term: targetRow.term,
          },
          snapshot.revision_sha256,
        );
        return {
          reply: `Preparei a alteração na regra "${targetRow.name}".`,
          proposal,
        };
      }
    }

    // 6. Ambiguous short PII block ("Bloqueia CPF", "Bloqueia telefone") -> ask clarifying question
    if (
      /^(?:bloquei\w*|barrar?)\s+(?:o\s+|a\s+)?(?:cpf|telefone|celular|e-?mail|rg|cnpj|endere[çc]o)\.?$/i.test(
        clean,
      )
    ) {
      return {
        reply: 'Bloquear a mensagem inteira ou só esconder o número?',
      };
    }

    // 7. Create a new rule — carefully distinguishing exemptions ("Não bloqueia...") from blocks!
    if (hasWildcardOrGlob(clean, false)) {
      return {
        reply: 'Curingas (*, ?, [...]) não são permitidos. Descreva a regra com termos explícitos.',
      };
    }

    const roleScope: GuardRoleScope =
      /(somente\s+assistente|apenas\s+assistente|falas\s+d[ao]\s+assistente|falas\s+d[ao]\s+agente)/i.test(low)
        ? 'assistant_only'
        : /(somente\s+cliente|apenas\s+cliente|falas\s+do\s+cliente)/i.test(low)
          ? 'user_only'
          : 'any';

    let action: GuardActionLabel = 'Bloquear';
    let ruleKind: GuardRuleKind = 'policy_checks';
    let name = '';
    let term = '';
    let ruleSentence = '';
    let reply = '';

    // 7a. Exemption / preserve ("Não bloqueia quando...", "Sempre mantém...", "Mantém...", "Permite...")
    if (
      /n[ãa]o\s+(?:bloquei\w*|ocult\w*|mascar\w*|barr\w*|imped\w*|proib\w*)/i.test(low) ||
      /^(?:sempre\s+(?:mant[eé]m|escreve|usa|permite)|mant[eé]m|manter|preserv\w*|permit\w*|liber\w*|deix\w*\s+passar)\b/i.test(
        low,
      )
    ) {
      action = 'Manter';
      ruleKind = 'preserve';

      const nomeMatch = /\bnome\s+["“']?([A-Za-z\u00C0-\u017F][A-Za-z\u00C0-\u017F0-9\s-]{0,30})["”']?/i.exec(clean);
      if (nomeMatch) {
        const extractedName = nomeMatch[1].trim().replace(/[.!?]+$/, '');
        name = clampNameTo4Words(`Nome ${extractedName}`);
        term = extractedName;
        ruleSentence = finalizePtSentence(`Sempre escreve "${extractedName}" sem alterar`);
        reply = 'Combinado.';
      } else if (/\bidade\b/i.test(low)) {
        name = 'Idade do cliente';
        term = 'idade';
        ruleSentence = ensureVerbLedSentence(
          clean.replace(/\bfalar\b/i, 'fala'),
          'Manter',
          'preserve',
          term,
          roleScope,
        );
        reply = 'Certo, idade sozinha não bloqueia mais.';
      } else {
        const subject = clean
          .replace(/^(?:cria|criar|adiciona|adicionar)\s+(?:uma\s+)?regra\s+(?:para\s+|pra\s+)?/i, '')
          .replace(/^(?:n[ãa]o\s+bloquei\w*|sempre\s+mant[eé]m|mant[eé]m|manter|preserv\w*|permit\w*)\s+/i, '')
          .replace(/^quando\s+(?:o\s+cliente\s+)?(?:s[oó]\s+)?(?:fala|falar|menciona|mencionar)\s+(?:a\s+|o\s+)?/i, '')
          .trim();
        name = clampNameTo4Words(subject || clean, 'Termo permitido');
        term = name;
        ruleSentence = ensureVerbLedSentence(clean, 'Manter', 'preserve', term, roleScope);
        reply = 'Combinado, preparei a regra para manter isso liberado.';
      }
    } else if (
      /(cham(?:a|ar)\s+(?:um\s+)?humano|encaminh\w*\s+(?:para\s+)?(?:um\s+)?(?:humano|atendente)|escalar|urg[êe]ncia|emerg[êe]ncia)/i.test(
        low,
      )
    ) {
      action = 'Chamar humano';
      ruleKind = 'policy_checks';
      const subject = clean
        .replace(/^(?:cria|criar|adiciona|adicionar)\s+(?:uma\s+)?regra\s+(?:para\s+|pra\s+)?/i, '')
        .replace(/^(?:cham\w*\s+(?:um\s+)?humano|encaminh\w*\s+(?:para\s+)?(?:um\s+)?(?:humano|atendente))\s+(?:quando\s+|se\s+|em\s+casos?\s+de\s+)?/i, '')
        .trim();
      name = clampNameTo4Words(subject || 'Encaminhar humano');
      term = name;
      ruleSentence = ensureVerbLedSentence(clean, action, ruleKind, term, roleScope);
      reply = 'Preparei a regra para chamar um humano nessa situação.';
    } else if (/(ocult\w*|mascar\w*|escond\w*|dado\s+pessoal|pii)/i.test(low)) {
      action = 'Ocultar';
      ruleKind = 'redact';
      const subject = clean
        .replace(/^(?:cria|criar|adiciona|adicionar)\s+(?:uma\s+)?regra\s+(?:para\s+|pra\s+)?/i, '')
        .replace(/^(?:ocult\w*|mascar\w*|escond\w*)\s+(?:o\s+|a\s+|os\s+|as\s+)?/i, '')
        .trim();
      name = clampNameTo4Words(subject || 'Dado pessoal');
      term = name;
      ruleSentence = ensureVerbLedSentence(clean, action, ruleKind, term, roleScope);
      reply = 'Preparei a regra para ocultar esse dado antes de responder.';
    } else if (/(avis\w*|sinaliz\w*|alert\w*)/i.test(low)) {
      action = 'Avisar';
      ruleKind = 'policy_checks';
      const subject = clean
        .replace(/^(?:cria|criar|adiciona|adicionar)\s+(?:uma\s+)?regra\s+(?:para\s+|pra\s+)?/i, '')
        .replace(/^(?:avis\w*|sinaliz\w*|alert\w*)\s+(?:quando\s+|se\s+)?/i, '')
        .trim();
      name = clampNameTo4Words(subject || 'Aviso de atenção');
      term = name;
      ruleSentence = ensureVerbLedSentence(clean, action, ruleKind, term, roleScope);
      reply = 'Preparei a regra para avisar quando isso acontecer.';
    } else if (/(ferramenta|consulta|tabela|pre[çc]o|mensalidade|desconto|valor)/i.test(low)) {
      action = 'Bloquear';
      ruleKind = 'ground_from_tool';
      const subject = clean
        .replace(/^(?:cria|criar|adiciona|adicionar)\s+(?:uma\s+)?regra\s+(?:para\s+|pra\s+)?/i, '')
        .replace(/^(?:s[oó]\s+fala\w*|confere|conferir|bloquei\w*)\s+/i, '')
        .trim();
      name = clampNameTo4Words(subject || 'Valor da ferramenta');
      term = name;
      ruleSentence = ensureVerbLedSentence(clean, action, ruleKind, term, roleScope);
      reply = 'Preparei a regra para exigir confirmação na ferramenta.';
    } else {
      action = 'Bloquear';
      ruleKind = 'policy_checks';
      const subject = clean
        .replace(/^(?:cria|criar|adiciona|adicionar)\s+(?:uma\s+)?regra\s+(?:para\s+|pra\s+)?/i, '')
        .replace(/^(?:bloquei\w*|nunca\s+promet\w*|proib\w*|imped\w*)\s+(?:o\s+|a\s+|os\s+|as\s+)?/i, '')
        .trim();
      name = clampNameTo4Words(subject || clean, 'Nova proteção');
      term = name;
      ruleSentence = ensureVerbLedSentence(clean, action, ruleKind, term, roleScope);
      reply = 'Preparei a nova regra para você revisar antes de aplicar.';
    }

    const proposal = this.createGuardProposal(
      {
        kind: 'create',
        name,
        rule: ruleSentence,
        action,
        rule_kind: ruleKind,
        wanted_mode: actionToWantedMode(action),
        role_scope: roleScope,
        term,
      },
      snapshot.revision_sha256,
    );

    return { reply, proposal };
  }

  private applyPendingGuardProposal(
    proposalId: string,
    proposalSha256: string,
  ): {
    status: number;
    body: {
      ok: boolean;
      applied: boolean;
      stale?: boolean;
      error?: string;
      row?: GuardTableRow;
      rows?: GuardTableRow[];
      revision_sha256?: string;
    };
  } {
    const snapshot = this.buildGuardTableSnapshot();
    const record =
      this.pendingProposals.get(proposalId) ??
      snapshot.inboxProposals.find((p) => p.proposal.proposal_id === proposalId);

    if (!record) {
      return {
        status: 409,
        body: { ok: false, applied: false, stale: true, error: STALE_PROPOSAL_ERROR },
      };
    }

    if (
      record.proposal.proposal_sha256 !== proposalSha256 ||
      record.base_revision_sha256 !== snapshot.revision_sha256
    ) {
      this.pendingProposals.delete(proposalId);
      return {
        status: 409,
        body: { ok: false, applied: false, stale: true, error: STALE_PROPOSAL_ERROR },
      };
    }

    const prop = record.proposal;
    const targetRow = prop.target_rule_id
      ? snapshot.rows.find((r) => r.id === prop.target_rule_id)
      : undefined;

    if (targetRow?.readonly) {
      return {
        status: 403,
        body: { ok: false, applied: false, error: 'Essa é fixa.' },
      };
    }

    if (
      prop.target_rule_id &&
      record.target_row_revision_sha256 &&
      (!targetRow || targetRow.revision_sha256 !== record.target_row_revision_sha256)
    ) {
      this.pendingProposals.delete(proposalId);
      return {
        status: 409,
        body: { ok: false, applied: false, stale: true, error: STALE_PROPOSAL_ERROR },
      };
    }

    const now = new Date().toISOString();
    const state = this.readState();
    const sinceVer = state.ontology_semver.replace(/^ont-/i, '');
    const localRules = this.readGuardRules();
    const overrides = this.readGuardOverrides();

    // Case 0: Discovery inbox proposal card
    if (record.inbox_card_id) {
      const cards = this.readInbox();
      const idx = cards.findIndex((c) => c.card_id === record.inbox_card_id);
      if (idx >= 0) {
        cards[idx] = { ...cards[idx], steward_state: 'endorsed' };
        this.writeInbox(cards);
      }
      const created = buildCanonicalGuardRule({
        kind: prop.rule_kind,
        source: 'auto_suggested',
        role_scope: prop.role_scope,
        title: prop.name,
        description: prop.rule,
        term: prop.term,
        human_label: prop.name,
        target_field: prop.term,
        status: 'active',
        since: sinceVer,
      });
      this.writeGuardRules([...localRules, created]);
      overrides[created.id] = {
        id: created.id,
        name: prop.name,
        rule: prop.rule,
        action: prop.action,
        status: 'Ativa',
        kind: prop.rule_kind,
        wanted_mode: prop.wanted_mode,
        effective_mode: prop.wanted_mode,
        role_scope: prop.role_scope,
        term: prop.term,
        updated_at: now,
      };
      this.writeGuardOverrides(overrides);
      this.pendingProposals.delete(proposalId);
      const fresh = this.buildGuardTableSnapshot();
      const appliedRow = fresh.rows.find((r) => r.id === created.id);
      return {
        status: 200,
        body: { ok: true, applied: true, row: appliedRow, revision_sha256: fresh.revision_sha256 },
      };
    }

    // Case 1: Batch creation
    if (prop.kind === 'batch' && prop.batch && prop.batch.rows.length > 0) {
      const mergedExisting = this.getAllMergedGuardRules().rules;
      const addedRules: GuardRule[] = [];
      const nextOverrides: Record<string, GuardTableRowOverride> = { ...overrides };

      for (const item of prop.batch.rows) {
        const candidate = buildCanonicalGuardRule({
          kind: item.rule_kind,
          source: 'csv_batch',
          role_scope: item.role_scope,
          title: item.name,
          description: item.rule,
          term: item.term,
          human_label: item.name,
          target_field: item.term,
          tool_source: item.rule_kind === 'ground_from_tool' ? 'tool_lookup' : null,
          status: 'active',
          since: sinceVer,
        });
        try {
          validateGuardRulePolicy(candidate, [...mergedExisting, ...addedRules]);
        } catch (err) {
          return {
            status: 400,
            body: {
              ok: false,
              applied: false,
              error: err instanceof Error ? err.message : 'Conflito detectado ao aplicar o lote.',
            },
          };
        }
        const wanted = actionToWantedMode(item.action);
        addedRules.push(candidate);
        nextOverrides[candidate.id] = {
          id: candidate.id,
          name: item.name,
          rule: item.rule,
          action: item.action,
          status: 'Ativa',
          kind: item.rule_kind,
          wanted_mode: wanted,
          effective_mode: wanted,
          role_scope: item.role_scope,
          term: item.term,
          updated_at: now,
        };
      }

      this.writeGuardRules([...localRules, ...addedRules]);
      this.writeGuardOverrides(nextOverrides);
      this.pendingProposals.delete(proposalId);
      const fresh = this.buildGuardTableSnapshot();
      const addedIds = new Set(addedRules.map((r) => r.id));
      const appliedRows = fresh.rows.filter((r) => addedIds.has(r.id));
      return {
        status: 200,
        body: {
          ok: true,
          applied: true,
          row: appliedRows[0],
          rows: appliedRows,
          revision_sha256: fresh.revision_sha256,
        },
      };
    }

    // Case 2: Create single rule
    if (prop.kind === 'create') {
      const candidate = buildCanonicalGuardRule({
        kind: prop.rule_kind,
        source: 'natural_language_pt_br',
        role_scope: prop.role_scope,
        title: prop.name,
        description: prop.rule,
        term: prop.term,
        human_label: prop.name,
        target_field: prop.term,
        tool_source: prop.rule_kind === 'ground_from_tool' ? 'tool_lookup' : null,
        status: 'active',
        since: sinceVer,
      });
      try {
        validateGuardRulePolicy(candidate, this.getAllMergedGuardRules().rules);
      } catch (err) {
        return {
          status: 400,
          body: {
            ok: false,
            applied: false,
            error: err instanceof Error ? err.message : 'Conflito ao criar a regra.',
          },
        };
      }
      this.writeGuardRules([...localRules, candidate]);
      overrides[candidate.id] = {
        id: candidate.id,
        name: prop.name,
        rule: prop.rule,
        action: prop.action,
        status: 'Ativa',
        kind: prop.rule_kind,
        wanted_mode: prop.wanted_mode,
        effective_mode: prop.wanted_mode,
        role_scope: prop.role_scope,
        term: prop.term,
        updated_at: now,
      };
      this.writeGuardOverrides(overrides);
      this.pendingProposals.delete(proposalId);
      const fresh = this.buildGuardTableSnapshot();
      const appliedRow = fresh.rows.find((r) => r.id === candidate.id);
      return {
        status: 200,
        body: { ok: true, applied: true, row: appliedRow, revision_sha256: fresh.revision_sha256 },
      };
    }

    // Case 3: Disable or delete rule
    if (prop.kind === 'disable' && prop.target_rule_id) {
      const targetId = prop.target_rule_id;
      const localIdx = localRules.findIndex((r) => r.id === targetId);
      if (record.delete_rule) {
        if (localIdx >= 0) {
          this.writeGuardRules(localRules.filter((r) => r.id !== targetId));
          delete overrides[targetId];
          this.writeGuardOverrides(overrides);
        } else {
          overrides[targetId] = {
            ...(overrides[targetId] ?? { id: targetId }),
            id: targetId,
            deleted: true,
            updated_at: now,
          };
          this.writeGuardOverrides(overrides);
        }
        this.pendingProposals.delete(proposalId);
        const fresh = this.buildGuardTableSnapshot();
        return {
          status: 200,
          body: { ok: true, applied: true, revision_sha256: fresh.revision_sha256 },
        };
      }

      if (localIdx >= 0) {
        const nextLocal = [...localRules];
        nextLocal[localIdx] = {
          ...nextLocal[localIdx],
          status: 'dismissed',
          active: false,
          updated_at: now,
        };
        this.writeGuardRules(nextLocal);
      }
      overrides[targetId] = {
        ...(overrides[targetId] ?? { id: targetId }),
        id: targetId,
        status: 'Desligada',
        deleted: false,
        updated_at: now,
      };
      this.writeGuardOverrides(overrides);
      this.pendingProposals.delete(proposalId);
      const fresh = this.buildGuardTableSnapshot();
      const appliedRow = fresh.rows.find((r) => r.id === targetId);
      return {
        status: 200,
        body: { ok: true, applied: true, row: appliedRow, revision_sha256: fresh.revision_sha256 },
      };
    }

    // Case 4: Update existing rule
    if (prop.kind === 'update' && prop.target_rule_id) {
      const targetId = prop.target_rule_id;
      const localIdx = localRules.findIndex((r) => r.id === targetId);
      if (localIdx >= 0) {
        const updatedRule: GuardRule = {
          ...localRules[localIdx],
          kind: prop.rule_kind,
          role_scope: prop.role_scope,
          title: prop.name,
          human_label: prop.name,
          description: prop.rule,
          term: prop.term,
          term_or_description: prop.term,
          target_field: prop.term,
          status: 'active',
          active: true,
          updated_at: now,
        };
        if (prop.action !== 'Avisar') {
          try {
            validateGuardRulePolicy(
              updatedRule,
              this.getAllMergedGuardRules().rules.filter((r) => r.id !== targetId),
            );
          } catch (err) {
            return {
              status: 400,
              body: {
                ok: false,
                applied: false,
                error: err instanceof Error ? err.message : 'Conflito ao atualizar a regra.',
              },
            };
          }
        }
        const nextLocal = [...localRules];
        nextLocal[localIdx] = updatedRule;
        this.writeGuardRules(nextLocal);
      }

      overrides[targetId] = {
        ...(overrides[targetId] ?? { id: targetId }),
        id: targetId,
        name: prop.name,
        rule: prop.rule,
        action: prop.action,
        status: 'Ativa',
        kind: prop.rule_kind,
        wanted_mode: prop.wanted_mode,
        effective_mode: prop.wanted_mode,
        role_scope: prop.role_scope,
        term: prop.term,
        deleted: false,
        updated_at: now,
      };
      this.writeGuardOverrides(overrides);
      this.pendingProposals.delete(proposalId);
      const fresh = this.buildGuardTableSnapshot();
      const appliedRow = fresh.rows.find((r) => r.id === targetId);
      return {
        status: 200,
        body: { ok: true, applied: true, row: appliedRow, revision_sha256: fresh.revision_sha256 },
      };
    }

    return {
      status: 400,
      body: { ok: false, applied: false, error: 'Tipo de proposta inválido.' },
    };
  }

  public getOntologyStatePayload(): OntologyState {
    const state = this.readState();
    const cards = this.readInbox();
    const config = readOntologyConfig(this.runtimeRoot);
    const { staged_stats, staged_receipt, funnel_baseline } = this.loadStagedTelemetry();
    const stagedSchema = this.loadStagedOntologySchema();
    const effectiveSemver =
      state.ontology_semver && state.ontology_semver !== 'ont-1.0.0'
        ? state.ontology_semver
        : stagedSchema?.summary.version || state.ontology_semver;
    const views = new Set<string>([
      state.ontology_backward_compat_base,
      effectiveSemver,
      state.pinned_ontology_view,
    ]);
    if (stagedSchema?.summary.version) views.add(stagedSchema.summary.version);
    for (const c of cards) {
      if (c.proposed_version) views.add(c.proposed_version);
    }
    return {
      ok: true,
      ontology_semver: effectiveSemver,
      ontology_backward_compat_base: state.ontology_backward_compat_base,
      steward_mode: state.steward_mode,
      promotion_lock: state.promotion_lock,
      pinned_ontology_view: state.pinned_ontology_view,
      available_views: [...views].filter(Boolean),
      cards,
      staged_stats,
      staged_receipt,
      funnel_baseline,
      schema_summary: stagedSchema?.summary ?? null,
      config,
    };
  }

  async handleRequest(req: IncomingMessage, res: ServerResponse, url: string): Promise<boolean> {
    if (!url.startsWith('/_alex/connect/ontology')) return false;
    try {
      return await this.handleOntologyRoute(req, res, url);
    } catch (err) {
      const code = (err as { statusCode?: number })?.statusCode || 500;
      sendJson(res, code, { error: err instanceof Error ? err.message : 'Erro interno da ontologia.' });
      return true;
    }
  }

  private async handleOntologyRoute(req: IncomingMessage, res: ServerResponse, url: string): Promise<boolean> {

    // GET /_alex/connect/ontology/state
    if (req.method === 'GET' && url === '/_alex/connect/ontology/state') {
      sendJson(res, 200, this.getOntologyStatePayload());
      return true;
    }

    // POST /_alex/connect/ontology/config
    if (req.method === 'POST' && url === '/_alex/connect/ontology/config') {
      const body = await readJsonBody(req);
      const current = readOntologyConfig(this.runtimeRoot);
      const next: OntologyConfig = { ...current };

      const validatePathArray = (val: unknown, fieldName: string): string[] | undefined => {
        if (val === undefined) return undefined;
        if (!Array.isArray(val)) {
          throw Object.assign(new Error(`O campo "${fieldName}" deve ser uma lista de caminhos.`), { statusCode: 400 });
        }
        const cleaned: string[] = [];
        for (const item of val) {
          if (typeof item !== 'string' || !item.trim()) continue;
          if (isSealedHoldoutPath(item)) {
            throw Object.assign(
              new Error('Acesso negado: caminhos de holdout selados não podem ser registrados.'),
              { statusCode: 403 },
            );
          }
          cleaned.push(path.resolve(item.trim()));
        }
        return cleaned;
      };

      const validateSinglePath = (val: unknown, fieldName: string): string | undefined => {
        if (val === undefined) return undefined;
        if (val === null || val === '') return undefined;
        if (typeof val !== 'string') {
          throw Object.assign(new Error(`O campo "${fieldName}" deve ser um caminho válido.`), { statusCode: 400 });
        }
        if (isSealedHoldoutPath(val)) {
          throw Object.assign(
            new Error('Acesso negado: caminhos de holdout selados não podem ser registrados.'),
            { statusCode: 403 },
          );
        }
        return path.resolve(val.trim());
      };

      const stagedDirs = validatePathArray(body.staged_dirs, 'staged_dirs');
      if (stagedDirs !== undefined) next.staged_dirs = stagedDirs;

      const allowedRoots = validatePathArray(body.allowed_data_roots, 'allowed_data_roots');
      if (allowedRoots !== undefined) next.allowed_data_roots = allowedRoots;

      if ('simworld_drops_dir' in body) {
        next.simworld_drops_dir = validateSinglePath(body.simworld_drops_dir, 'simworld_drops_dir');
      }
      if ('schema_path' in body) {
        next.schema_path = validateSinglePath(body.schema_path, 'schema_path');
      }
      if ('state_dir' in body) {
        next.state_dir = validateSinglePath(body.state_dir, 'state_dir');
      }

      atomicWriteJson0600(path.join(this.runtimeRoot, 'ontology-config.json'), next);
      sendJson(res, 200, {
        ok: true,
        config: next,
        message: 'Configuração de ontologia salva com segurança.',
      });
      return true;
    }

    // GET /_alex/connect/ontology/inbox
    if (req.method === 'GET' && url === '/_alex/connect/ontology/inbox') {
      sendJson(res, 200, { ok: true, cards: this.readInbox() });
      return true;
    }

    // POST /_alex/connect/ontology/inbox/:cardId/action
    const actionMatch = /^\/_alex\/connect\/ontology\/inbox\/([^/]+)\/action$/.exec(url);
    if (req.method === 'POST' && actionMatch) {
      const cardId = decodeURIComponent(actionMatch[1]);
      if (!RE_CARD_ID.test(cardId)) {
        sendJson(res, 400, { error: 'Identificador de proposta inválido.' });
        return true;
      }
      const body = await readJsonBody(req);
      const action = body.action as LinguistCardAction;
      if (action !== 'endorse' && action !== 'discuss' && action !== 'dismiss') {
        sendJson(res, 400, { error: 'Ação inválida. Use aprovar (endorse), discutir (discuss) ou dispensar (dismiss).' });
        return true;
      }
      const note = typeof body.note === 'string' ? body.note.trim() : '';

      // DataGuard PII shield on human-entered notes
      if (note) {
        const scan = await scanTextWithDataGuard(note);
        if (!scan.clean) {
          sendJson(res, 422, {
            error: `Dados pessoais (${scan.hitCategory}) foram detectados na observação — use termos genéricos antes de salvar.`,
          });
          return true;
        }
      }

      const cards = this.readInbox();
      const idx = cards.findIndex((c) => c.card_id === cardId);
      if (idx < 0) {
        sendJson(res, 404, { error: 'Proposta de ontologia não encontrada.' });
        return true;
      }

      const state = this.readState();
      const cfg = readOntologyConfig(this.runtimeRoot);
      const schemaPath = state.schema_path || cfg.schema_path;
      const stateDir = this.resolveStateDir();

      // Shell out to alex-ontology steward when binary + schema path are configured
      if (schemaPath && fs.existsSync(schemaPath) && !isSealedHoldoutPath(schemaPath)) {
        const cliArgs = ['steward', action, '--state-dir', stateDir, '--card-id', cardId, '--json'];
        if (note) {
          cliArgs.push(action === 'dismiss' ? '--reason' : '--note', note);
        }
        const cliRes = await this.runOntologyCli(cliArgs);
        if (cliRes.code === 2) {
          sendJson(res, 422, { error: 'Mutação do Anel Interno V0 bloqueada pela continuidade.' });
          return true;
        }
        if (cliRes.code === 3) {
          sendJson(res, 422, { error: 'Deriva na projeção retroativa detectada — ação bloqueada.' });
          return true;
        }
        if (cliRes.code === 4) {
          sendJson(res, 403, { error: 'Acesso negado: violação de isolamento de holdout.' });
          return true;
        }
        if (cliRes.ok) {
          if (action === 'endorse') {
            const applyRes = await this.runOntologyCli([
              'steward',
              'apply',
              '--state-dir',
              stateDir,
              '--card-id',
              cardId,
              '--schema',
              schemaPath,
              '--json',
            ]);
            if (applyRes.code === 2) {
              sendJson(res, 422, { error: 'Mutação do Anel Interno V0 bloqueada ao aplicar proposta.' });
              return true;
            }
            if (applyRes.code === 3) {
              sendJson(res, 422, { error: 'Deriva na projeção retroativa bloqueou a aplicação da proposta.' });
              return true;
            }
            if (applyRes.code === 4) {
              sendJson(res, 403, { error: 'Acesso negado: violação de isolamento de holdout.' });
              return true;
            }
          }
          const refreshedCards = this.readInbox();
          const refreshedState = this.readState();
          const updatedCard = refreshedCards.find((c) => c.card_id === cardId) ?? cards[idx];
          sendJson(res, 200, {
            ok: true,
            card: updatedCard,
            ontology_semver: refreshedState.ontology_semver,
            steward_mode: refreshedState.steward_mode,
            promotion_lock: refreshedState.promotion_lock,
            message:
              action === 'endorse'
                ? `Proposta aprovada e aplicada na versão ${refreshedState.ontology_semver}.`
                : 'Decisão registrada pela ontologia.',
          });
          return true;
        }
      }

      // Deterministic Steward state machine fallback (mirrors plugins/ontology/src/steward.rs)
      const card = { ...cards[idx], discussion_notes: [...cards[idx].discussion_notes] };
      const prevState = card.steward_state;
      let message = '';

      if (action === 'endorse') {
        card.steward_state = 'endorsed';
        if (note) card.discussion_notes.push(note);
        const curParsed = parseOntSemver(state.ontology_semver);
        const propParsed = parseOntSemver(card.proposed_version);
        const nextSemver =
          propParsed && (!curParsed || propParsed.minor > curParsed.minor || propParsed.major > curParsed.major)
            ? `ont-${propParsed.major}.${propParsed.minor}.${propParsed.patch}`
            : bumpMinorOntVersion(state.ontology_semver);
        state.ontology_semver = nextSemver;
        state.pinned_ontology_view = nextSemver;
        state.promotion_lock = {
          ...state.promotion_lock,
          ontology_semver: nextSemver,
          shadow_extensions: [...new Set([...(state.promotion_lock.shadow_extensions ?? []), card.proposed_variant_id])],
        };
        this.writeState(state);
        message = `Proposta aprovada e incorporada na versão ${nextSemver}.`;
      } else if (action === 'discuss') {
        card.steward_state = 'discussing';
        if (note) card.discussion_notes.push(note);
        message = 'Observação salva na conversa sobre esta proposta.';
      } else {
        card.rejections = (card.rejections ?? 0) + 1;
        if (note) card.discussion_notes.push(note);
        if (card.rejections >= 2) {
          card.steward_state = 'needs_decision';
          message = 'Proposta recusada duas vezes — marcada para decisão humana.';
        } else {
          card.steward_state = 'dismissed';
          message = 'Proposta dispensada por enquanto.';
        }
      }

      cards[idx] = card;
      this.writeInbox(cards);
      appendJsonl0600(this.stewardLogFile(), {
        ts: new Date().toISOString(),
        card_id: card.card_id,
        action,
        note: note || null,
        prev_state: prevState,
        next_state: card.steward_state,
        rejections: card.rejections,
      });

      sendJson(res, 200, {
        ok: true,
        card,
        ontology_semver: state.ontology_semver,
        steward_mode: state.steward_mode,
        promotion_lock: state.promotion_lock,
        message,
      });
      return true;
    }

    // POST /_alex/connect/ontology/discover
    if (req.method === 'POST' && url === '/_alex/connect/ontology/discover') {
      const body = await readJsonBody(req);
      const datasetId = typeof body.dataset_id === 'string' ? body.dataset_id.trim() : undefined;
      const filePath = typeof body.file_path === 'string' ? body.file_path.trim() : undefined;

      const resolved = this.findCleanJsonlForDiscovery(filePath, datasetId);
      if (resolved.denied) {
        sendJson(res, 403, { error: 'Acesso negado: arquivos de holdout selados não podem ser usados na análise de padrões.' });
        return true;
      }
      if (!resolved.path) {
        sendJson(res, 404, { error: 'Nenhum conjunto de conversas limpo disponível para descobrir padrões.' });
        return true;
      }

      const state = this.readState();
      const cfg = readOntologyConfig(this.runtimeRoot);
      const schemaPath = state.schema_path || cfg.schema_path;
      const stateDir = this.resolveStateDir();

      if (schemaPath && fs.existsSync(schemaPath) && !isSealedHoldoutPath(schemaPath)) {
        const cliRes = await this.runOntologyCli([
          'discover',
          '--schema',
          schemaPath,
          '--episodes',
          resolved.path,
          '--state-dir',
          stateDir,
          '--json',
        ]);
        if (cliRes.code === 4) {
          sendJson(res, 403, { error: 'Acesso negado: violação de isolamento de holdout na análise de padrões.' });
          return true;
        }
        if (cliRes.ok) {
          const cards = this.readInbox();
          sendJson(res, 200, {
            ok: true,
            cards,
            added: cards.length,
            dataset_id: datasetId ?? null,
            message: 'Novos padrões encontrados.',
          });
          return true;
        }
      }

      const existingCards = this.readInbox();
      const newCards = this.discoverFallbackCards(resolved.path, state.ontology_semver, existingCards);
      const merged = [...existingCards, ...newCards];
      this.writeInbox(merged);

      sendJson(res, 200, {
        ok: true,
        cards: merged,
        added: newCards.length,
        dataset_id: datasetId ?? null,
        message:
          newCards.length > 0
            ? `${newCards.length} nova(s) sugestão(ões) adicionada(s) à caixa de revisão.`
            : 'Nenhum padrão novo elegível foi encontrado nesta amostra.',
      });
      return true;
    }

    // POST /_alex/connect/ontology/reproject
    if (req.method === 'POST' && url === '/_alex/connect/ontology/reproject') {
      const body = await readJsonBody(req);
      const ontologyView = typeof body.ontology_view === 'string' ? body.ontology_view.trim() : '';
      if (!parseOntSemver(ontologyView)) {
        sendJson(res, 400, { error: 'Versão de ontologia inválida. Use o formato ont-X.Y.Z.' });
        return true;
      }

      const state = this.readState();
      state.pinned_ontology_view = ontologyView;
      this.writeState(state);

      const baseDoc = this.getScorecardsDoc();
      const projected = this.projectScorecardsToView(baseDoc, ontologyView);

      sendJson(res, 200, {
        ok: true,
        ontology_view: ontologyView,
        scorecards: projected,
        message: `Indicadores reprojetados na visão ${ontologyView}.`,
      });
      return true;
    }

    // GET /_alex/connect/ontology/guard-rules (supports ?kind=&role_scope=&q=&page=&limit= for 5K+ rules)
    const parsedRoute = new URL(req.url || url, 'http://localhost');
    const pathname = parsedRoute.pathname;

    // GET /_alex/connect/ontology/guard-table (Guardião v2 clean-slate table)
    if (req.method === 'GET' && pathname === '/_alex/connect/ontology/guard-table') {
      const snapshot = this.buildGuardTableSnapshot();
      const expand =
        parsedRoute.searchParams.get('expand') === '1' ||
        parsedRoute.searchParams.get('expand') === 'true';
      const actionParam = (parsedRoute.searchParams.get('action') || '').trim();
      const statusParam = (parsedRoute.searchParams.get('status') || '').trim();
      const qParam = (parsedRoute.searchParams.get('q') || '').trim();
      const limitRaw = parsedRoute.searchParams.get('limit');
      const limitParam = limitRaw ? Number.parseInt(limitRaw, 10) : NaN;

      const actionFolded = actionParam && actionParam.toLowerCase() !== 'all' ? foldSearchText(actionParam) : '';
      const statusFolded = statusParam && statusParam.toLowerCase() !== 'all' ? foldSearchText(statusParam) : '';
      const qFolded = qParam ? foldSearchText(qParam) : '';

      // Attach any live in-memory proposal_id targeting an existing row (without mutating snapshot)
      const activeProposalByTarget = new Map<string, string>();
      for (const rec of this.pendingProposals.values()) {
        if (
          rec.base_revision_sha256 === snapshot.revision_sha256 &&
          rec.proposal.target_rule_id
        ) {
          activeProposalByTarget.set(rec.proposal.target_rule_id, rec.proposal.proposal_id);
        }
      }

      const sourceRows = expand ? snapshot.rawRows : snapshot.rows;
      const filtered = sourceRows.filter((row) => {
        if (actionFolded && foldSearchText(row.action) !== actionFolded) return false;
        if (statusFolded && foldSearchText(row.status) !== statusFolded) return false;
        if (qFolded) {
          const directHay = foldSearchText(`${row.name} ${row.rule} ${row.term} ${row.id}`);
          if (!directHay.includes(qFolded)) {
            const extraTerms = snapshot.searchTermsByRowId.get(row.id);
            const matchedExtra = extraTerms?.some((t) => foldSearchText(t).includes(qFolded)) ?? false;
            if (!matchedExtra) return false;
          }
        }
        return true;
      });

      const cap = Number.isFinite(limitParam) && limitParam > 0 ? Math.min(limitParam, 6000) : 6000;
      const finalRows = filtered.slice(0, cap).map((r) => {
        const livePropId = activeProposalByTarget.get(r.id);
        return livePropId && !r.proposal_id ? { ...r, proposal_id: livePropId } : r;
      });

      const payload: GuardTableResponse = {
        ok: true,
        rows: finalRows,
        total_count: sourceRows.length,
        filtered_count: filtered.length,
        revision_sha256: snapshot.revision_sha256,
        pending_proposals: snapshot.inboxProposals.map((p) => p.proposal),
        agent_display_name: snapshot.agentDisplayName,
        schema_version: snapshot.schemaVersion,
      };
      sendJson(res, 200, payload);
      return true;
    }

    // POST /_alex/connect/ontology/guard-chat (Guardião v2 chat: propose, test, filter — NEVER writes)
    if (req.method === 'POST' && pathname === '/_alex/connect/ontology/guard-chat') {
      const body = await readJsonBody(req, 1_048_576);
      const message = typeof body.message === 'string' ? body.message.trim() : '';
      const rawHistory = Array.isArray(body.history) ? body.history : [];
      const history: Array<{ role: 'user' | 'assistant'; text: string }> = rawHistory
        .filter(
          (item): item is { role: 'user' | 'assistant'; text: string } =>
            Boolean(
              item &&
                typeof item === 'object' &&
                ((item as { role?: unknown }).role === 'user' || (item as { role?: unknown }).role === 'assistant') &&
                typeof (item as { text?: unknown }).text === 'string',
            ),
        )
        .slice(-10);

      const rawAtt = body.attachment && typeof body.attachment === 'object'
        ? (body.attachment as { filename?: unknown; content?: unknown })
        : null;
      const attachment =
        rawAtt && typeof rawAtt.content === 'string' && rawAtt.content.trim()
          ? {
              filename: typeof rawAtt.filename === 'string' ? rawAtt.filename.trim() : 'lista.txt',
              content: rawAtt.content,
            }
          : null;

      if (!message && !attachment) {
        sendJson(res, 400, {
          ok: false,
          error: 'empty_message',
          reply: 'Escreva uma mensagem ou envie uma lista para o Alex.',
        });
        return true;
      }

      const snapshot = this.buildGuardTableSnapshot();

      // Rule 2: "Testa essa frase: ..." — in-memory test, zero disk write, masked output
      if (!attachment && isTestPhraseCommand(message)) {
        const phrase = extractTestPhrase(message);
        if (!phrase) {
          sendJson(res, 200, {
            ok: true,
            reply: 'Escreva a frase depois de "Testa essa frase:" para eu simular.',
          } satisfies GuardChatResponse);
          return true;
        }
        const testOut = await this.runInMemoryGuardTest(phrase, snapshot);
        sendJson(res, 200, {
          ok: true,
          reply: testOut.reply,
          test_result: testOut.test_result,
        } satisfies GuardChatResponse);
        return true;
      }

      // Rule 1: Strict PII refusal (HTTP 422) on proposals / edits / attachments
      const textToScan = attachment ? `${message}\n${attachment.content}` : message;
      const detPii = detectRawPiiDeterministic(textToScan);
      if (!detPii.clean) {
        sendJson(res, 422, {
          ok: false,
          error: 'raw_pii',
          reply: RAW_PII_REPLY,
        });
        return true;
      }
      const dgPii = await scanTextWithDataGuard(textToScan);
      if (!dgPii.clean) {
        sendJson(res, 422, {
          ok: false,
          error: 'raw_pii',
          reply: RAW_PII_REPLY,
        });
        return true;
      }

      // Rule 3: Filter commands (only when no attachment and single/short message)
      if (!attachment && message.split(/\r?\n/).filter((l) => l.trim()).length <= 2) {
        const filterParsed = parseGuardFilterCommand(message);
        if (filterParsed.matched) {
          sendJson(res, 200, {
            ok: true,
            reply: filterParsed.reply,
            filter: filterParsed.filter,
          } satisfies GuardChatResponse);
          return true;
        }
      }

      // Rule 4: Touching a Fixa (readonly) rule — calm short refusal, no proposal
      if (!attachment) {
        const explicitTarget = parseExplicitTargetPrefix(message);
        if (explicitTarget) {
          const targetRow = findBestMatchingRow(explicitTarget.targetName, snapshot.rows);
          if (targetRow?.readonly && explicitTarget.rest && !looksLikeQuestionPt(explicitTarget.rest)) {
            sendJson(res, 200, {
              ok: true,
              reply: FIXA_REPLY,
            } satisfies GuardChatResponse);
            return true;
          }
        } else if (/^(?:deslig|paus|desativ|desabilit|apag|remov|exclu|delet|muda|altera|troca)/i.test(foldSearchText(message))) {
          const targetQuery = message
            .replace(/^(?:deslig\w*|paus\w*|desativ\w*|desabilit\w*|apag\w*|remov\w*|exclu\w*|delet\w*|muda\w*|altera\w*|troca\w*)\s+(?:a\s+regra\s+(?:de|da|do)?\s*)?/i, '')
            .trim();
          const targetRow = findBestMatchingRow(targetQuery, snapshot.rows);
          if (targetRow?.readonly) {
            sendJson(res, 200, {
              ok: true,
              reply: FIXA_REPLY,
            } satisfies GuardChatResponse);
            return true;
          }
        }
      }

      // Rule 5: Batch CSV / pasted list attachment or multi-line list >= 3 lines
      const nonEmptyLines = message
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      if (attachment || nonEmptyLines.length >= 3) {
        const listSource = attachment ? attachment.content : message;
        const hint = attachment ? message : '';
        const batchResult = this.buildBatchGuardProposal(listSource, hint, snapshot);
        sendJson(res, 200, {
          ok: true,
          reply: batchResult.reply,
          proposal: batchResult.proposal,
        } satisfies GuardChatResponse);
        return true;
      }

      // Ambiguous short PII block ("Bloqueia CPF") — immediate clarification without writing
      if (
        /^(?:bloquei\w*|barrar?)\s+(?:o\s+|a\s+)?(?:cpf|telefone|celular|e-?mail|rg|cnpj|endere[çc]o)\.?$/i.test(
          message,
        )
      ) {
        sendJson(res, 200, {
          ok: true,
          reply: 'Bloquear a mensagem inteira ou só esconder o número?',
        } satisfies GuardChatResponse);
        return true;
      }

      // Rule 6: Live Alex LLM call (5s timeout, enable_thinking: false) + deterministic fallback
      const llmOut = await this.callAlexLlmForGuardChat(message, history, snapshot);
      const result = llmOut ?? this.fallbackGuardChatIntent(message, history, snapshot);
      sendJson(res, 200, {
        ok: true,
        reply: result.reply,
        proposal: result.proposal,
      } satisfies GuardChatResponse);
      return true;
    }

    // POST /_alex/connect/ontology/guard-proposals/apply (atomic SHA-256 locked apply)
    if (req.method === 'POST' && pathname === '/_alex/connect/ontology/guard-proposals/apply') {
      const body = await readJsonBody(req);
      const proposalId = typeof body.proposal_id === 'string' ? body.proposal_id.trim() : '';
      const proposalSha256 = typeof body.proposal_sha256 === 'string' ? body.proposal_sha256.trim() : '';
      if (!proposalId || !proposalSha256) {
        sendJson(res, 400, {
          ok: false,
          applied: false,
          error: 'Informe proposal_id e proposal_sha256 para aplicar.',
        });
        return true;
      }
      const outcome = this.applyPendingGuardProposal(proposalId, proposalSha256);
      sendJson(res, outcome.status, outcome.body);
      return true;
    }

    if (req.method === 'GET' && pathname === '/_alex/connect/ontology/guard-rules') {
      const { rules: allRules, agentDisplayName, schemaVersion } = this.getAllMergedGuardRules();
      const countsByKind: Record<GuardRuleKind, number> = {
        preserve: 0,
        ground_from_tool: 0,
        redact: 0,
        policy_checks: 0,
      };
      const countsByScope: Record<GuardRoleScope, number> = {
        any: 0,
        assistant_only: 0,
        user_only: 0,
      };
      for (const r of allRules) {
        countsByKind[r.kind] += 1;
        countsByScope[normalizeRoleScope(r.role_scope)] += 1;
      }

      const kindFilter = parsedRoute.searchParams.get('kind');
      const scopeFilter = parsedRoute.searchParams.get('role_scope');
      const qRaw = (parsedRoute.searchParams.get('q') || '').trim();
      const qFolded = qRaw ? foldSearchText(qRaw) : '';
      const pageParam = Number.parseInt(parsedRoute.searchParams.get('page') || '1', 10);
      const limitParam = Number.parseInt(parsedRoute.searchParams.get('limit') || '25', 10);
      const pageSize = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 100) : 25;

      const filtered = allRules.filter((r) => {
        if (kindFilter && kindFilter !== 'all' && r.kind !== kindFilter) return false;
        if (scopeFilter && scopeFilter !== 'all' && normalizeRoleScope(r.role_scope) !== scopeFilter) {
          return false;
        }
        if (qFolded) {
          const hay = foldSearchText(`${r.term} ${r.human_label} ${r.description} ${r.id}`);
          if (!hay.includes(qFolded)) return false;
        }
        return true;
      });

      const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
      const page = Number.isFinite(pageParam) ? Math.min(Math.max(pageParam, 1), totalPages) : 1;
      const start = (page - 1) * pageSize;
      const pageRules = filtered.slice(start, start + pageSize);

      sendJson(res, 200, {
        ok: true,
        rules: pageRules,
        total: allRules.length,
        filtered_total: filtered.length,
        page,
        page_size: pageSize,
        total_pages: totalPages,
        counts_by_kind: countsByKind,
        counts_by_scope: countsByScope,
        agent_display_name: agentDisplayName,
        schema_version: schemaVersion,
      });
      return true;
    }

    // POST /_alex/connect/ontology/guard-rules
    if (req.method === 'POST' && pathname === '/_alex/connect/ontology/guard-rules') {
      const body = await readJsonBody(req);
      if (!isValidGuardKind(body.kind)) {
        sendJson(res, 400, { error: 'Tipo de regra inválido.' });
        return true;
      }
      const title = typeof body.title === 'string' ? body.title.trim() : '';
      const description = typeof body.description === 'string' ? body.description.trim() : '';
      if (!title || !description) {
        sendJson(res, 400, { error: 'Título e descrição da regra são obrigatórios.' });
        return true;
      }

      const scan = await scanTextWithDataGuard(`${title}\n${description}`);
      if (!scan.clean) {
        sendJson(res, 422, {
          error: `Dados pessoais (${scan.hitCategory}) foram detectados na regra — use termos genéricos antes de salvar.`,
        });
        return true;
      }

      const state = this.readState();
      const source = normalizeGuardSource(body.source);
      const roleScope = normalizeRoleScope(body.role_scope);
      const status = normalizeGuardStatus(body.status, typeof body.active === 'boolean' ? body.active : true);
      const targetField =
        typeof body.target_field === 'string' && body.target_field.trim()
          ? body.target_field.trim()
          : typeof body.term === 'string' && body.term.trim()
            ? body.term.trim()
            : null;
      const rule = buildCanonicalGuardRule({
        kind: body.kind,
        source,
        role_scope: roleScope,
        title,
        description,
        term: typeof body.term === 'string' && body.term.trim() ? body.term.trim() : targetField,
        human_label: typeof body.human_label === 'string' && body.human_label.trim() ? body.human_label.trim() : title,
        target_field: targetField,
        tool_source: typeof body.tool_source === 'string' && body.tool_source.trim() ? body.tool_source.trim() : null,
        status,
        since: state.ontology_semver.replace(/^ont-/i, ''),
      });

      const localRules = this.readGuardRules();
      validateGuardRulePolicy(rule, this.getAllMergedGuardRules().rules);

      const rules = [...localRules, rule];
      this.writeGuardRules(rules);
      sendJson(res, 200, {
        ok: true,
        rule,
        rules,
        message: 'Regra do Guardião salva com segurança.',
      });
      return true;
    }

    // POST /_alex/connect/ontology/guard-rules/parse
    if (req.method === 'POST' && pathname === '/_alex/connect/ontology/guard-rules/parse') {
      const body = await readJsonBody(req);
      const prompt = typeof body.prompt === 'string' ? body.prompt.trim() : '';
      if (!prompt || prompt.length < 4) {
        sendJson(res, 400, { error: 'Descreva a regra em português antes de enviar.' });
        return true;
      }
      const scan = await scanTextWithDataGuard(prompt);
      if (!scan.clean) {
        sendJson(res, 422, {
          error: `Dados pessoais (${scan.hitCategory}) foram detectados no pedido — use exemplos genéricos antes de salvar.`,
        });
        return true;
      }

      const parsed = parseNaturalPtBrGuardRule(prompt);
      const state = this.readState();
      const rule = buildCanonicalGuardRule({
        kind: parsed.kind,
        source: parsed.source,
        role_scope: parsed.role_scope,
        title: parsed.title,
        description: parsed.description,
        term: parsed.target_field,
        human_label: parsed.title,
        target_field: parsed.target_field,
        tool_source: parsed.tool_source,
        status: 'active',
        since: state.ontology_semver.replace(/^ont-/i, ''),
      });

      const localRules = this.readGuardRules();
      validateGuardRulePolicy(rule, this.getAllMergedGuardRules().rules);

      const shouldSave = body.save !== false;
      if (shouldSave) {
        const rules = [...localRules, rule];
        this.writeGuardRules(rules);
      }

      sendJson(res, 200, {
        ok: true,
        saved: shouldSave,
        rule,
        message: shouldSave
          ? 'Regra interpretada em português e adicionada ao Guardião.'
          : 'Prévia da regra gerada em português.',
      });
      return true;
    }

    // POST /_alex/connect/ontology/guard-rules/import
    if (req.method === 'POST' && url === '/_alex/connect/ontology/guard-rules/import') {
      const body = await readJsonBody(req);
      const text = typeof body.text === 'string' ? body.text : '';
      if (!text.trim()) {
        sendJson(res, 400, { error: 'Envie uma lista ou arquivo CSV com pelo menos uma regra.' });
        return true;
      }
      const scan = await scanTextWithDataGuard(text);
      if (!scan.clean) {
        sendJson(res, 422, {
          error: `Dados pessoais (${scan.hitCategory}) foram detectados no lote importado — remova dados reais antes de importar.`,
        });
        return true;
      }

      const defaultKind: GuardRuleKind = isValidGuardKind(body.default_kind) ? body.default_kind : 'policy_checks';
      const lines = text
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .slice(0, 100);

      const existingRules = this.readGuardRules();
      const state = this.readState();
      const sinceVer = state.ontology_semver.replace(/^ont-/i, '');
      const addedRules: GuardRule[] = [];

      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (i === 0 && /^(?:kind|tipo|title|titulo|regra)[,;]/i.test(line)) continue;
        const parts = line.includes(';') ? line.split(';') : line.includes(',') ? line.split(',') : [line];
        const cleanParts = parts.map((p) => p.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
        if (cleanParts.length === 0) continue;

        let kind: GuardRuleKind = defaultKind;
        let title = cleanParts[0];
        let description = cleanParts[1] || cleanParts[0];
        let targetField: string | null = null;

        if (isValidGuardKind(cleanParts[0])) {
          kind = cleanParts[0];
          title = cleanParts[1] || cleanParts[0];
          description = cleanParts[2] || title;
          targetField = cleanParts[3] || title;
        } else if (cleanParts[2] && isValidGuardKind(cleanParts[2])) {
          kind = cleanParts[2];
          targetField = cleanParts[3] || title;
        } else if (cleanParts.length === 1) {
          const parsed = parseNaturalPtBrGuardRule(cleanParts[0]);
          kind = parsed.kind;
          title = parsed.title;
          description = parsed.description;
          targetField = parsed.target_field;
        }

        const candidateRule = buildCanonicalGuardRule({
          kind,
          source: 'csv_batch',
          title,
          description,
          term: targetField || title,
          human_label: title,
          target_field: targetField || title,
          tool_source: kind === 'ground_from_tool' ? 'tool_lookup' : null,
          status: 'active',
          since: sinceVer,
        });
        validateGuardRulePolicy(candidateRule, [...existingRules, ...addedRules]);
        addedRules.push(candidateRule);
      }

      if (addedRules.length === 0) {
        sendJson(res, 400, { error: 'Nenhuma regra válida foi encontrada no arquivo enviado.' });
        return true;
      }

      const rules = [...existingRules, ...addedRules];
      this.writeGuardRules(rules);

      sendJson(res, 200, {
        ok: true,
        added: addedRules.length,
        rules,
        message: `${addedRules.length} regra(s) importada(s) para o Guardião.`,
      });
      return true;
    }

    // POST /_alex/connect/ontology/guard-rules/:id/status
    const statusRuleMatch = /^\/_alex\/connect\/ontology\/guard-rules\/([^/]+)\/status$/.exec(url);
    if (req.method === 'POST' && statusRuleMatch) {
      const id = decodeURIComponent(statusRuleMatch[1]);
      if (!RE_RULE_ID.test(id)) {
        sendJson(res, 400, { error: 'Identificador de regra inválido.' });
        return true;
      }
      const body = await readJsonBody(req);
      if (body.status !== 'active' && body.status !== 'proposed' && body.status !== 'dismissed') {
        sendJson(res, 400, { error: 'Status inválido. Use active, proposed ou dismissed.' });
        return true;
      }
      const existing = this.readGuardRules();
      const idx = existing.findIndex((r) => r.id === id);
      if (idx < 0) {
        sendJson(res, 404, { error: 'Regra não encontrada.' });
        return true;
      }
      const nextStatus: GuardRuleStatus = body.status;
      const updated: GuardRule = {
        ...existing[idx],
        status: nextStatus,
        active: nextStatus === 'active',
        updated_at: new Date().toISOString(),
      };
      if (nextStatus === 'active') {
        validateGuardRulePolicy(updated, existing.filter((r) => r.id !== id));
      }
      const nextRules = [...existing];
      nextRules[idx] = updated;
      this.writeGuardRules(nextRules);
      sendJson(res, 200, {
        ok: true,
        rule: updated,
        rules: nextRules,
        message:
          nextStatus === 'active'
            ? 'Regra ativada no Guardião.'
            : nextStatus === 'dismissed'
              ? 'Regra desativada no Guardião.'
              : 'Regra movida para propostas.',
      });
      return true;
    }

    // DELETE /_alex/connect/ontology/guard-rules/:id
    const deleteRuleMatch = /^\/_alex\/connect\/ontology\/guard-rules\/([^/]+)$/.exec(url);
    if (req.method === 'DELETE' && deleteRuleMatch) {
      const id = decodeURIComponent(deleteRuleMatch[1]);
      if (!RE_RULE_ID.test(id)) {
        sendJson(res, 400, { error: 'Identificador de regra inválido.' });
        return true;
      }
      const existing = this.readGuardRules();
      const filtered = existing.filter((r) => r.id !== id);
      if (filtered.length === existing.length) {
        sendJson(res, 404, { error: 'Regra não encontrada.' });
        return true;
      }
      this.writeGuardRules(filtered);
      sendJson(res, 200, {
        ok: true,
        rules: filtered,
        message: 'Regra removida do Guardião.',
      });
      return true;
    }

    sendJson(res, 404, { error: 'Endpoint de ontologia desconhecido.' });
    return true;
  }
}
