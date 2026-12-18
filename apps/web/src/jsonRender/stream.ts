import {
  applySpecPatch,
  createSpecStreamCompiler,
  isNonEmptySpec,
  parseSpecStreamLine,
  type JsonPatch,
  type Spec,
} from '@json-render/core';
import type { CalloutTone, InfoCardField, InfoCardItem, MetricItem, StatusTone } from '../components/GenerativeCards';

/**
 * One spec per Alex turn, with two ways in:
 *   write() — the wire. JSONL text goes through json-render's SpecStream
 *             compiler exactly as a runtime stream would, partial lines and all.
 *   apply() — the hand. A local interaction patches the same spec in place.
 * Both return what was applied, so the JSON stream column can show it.
 */
export interface SpecChannel {
  spec: () => Spec;
  write: (jsonl: string) => JsonPatch[];
  apply: (patches: JsonPatch[]) => JsonPatch[];
}

export function createSpecChannel(initial?: Spec | null): SpecChannel {
  const seed: Spec = initial
    ? (JSON.parse(JSON.stringify(initial)) as Spec)
    : { root: '', elements: {} };
  const compiler = createSpecStreamCompiler<Spec>(seed);
  let current = compiler.getResult();
  return {
    spec: () => current,
    write(jsonl) {
      const { result, newPatches } = compiler.push(jsonl);
      current = result;
      return newPatches;
    },
    apply(patches) {
      // applySpecPatch mutates the compiler's own result, so later writes see it.
      // The shallow copy gives React a new reference; the renderer's structural
      // signatures decide which elements actually re-render.
      const spec = compiler.getResult();
      for (const patch of patches) applySpecPatch(spec, patch);
      current = { ...spec };
      return patches;
    },
  };
}

export const toJsonl = (patch: JsonPatch): string => `${JSON.stringify(patch)}\n`;

const VALID_PATCH_OPS = new Set<JsonPatch['op']>(['add', 'replace', 'remove', 'move', 'copy', 'test']);
const GENERATIVE_FENCE_TAGS = ['spec', 'json-render', 'card', 'metrics'] as const;
type GenerativeFenceTag = (typeof GENERATIVE_FENCE_TAGS)[number];

const GENERATIVE_FENCE_OPEN_RE = /^\s{0,3}(`{3,})\s*(spec|json-render|card|metrics)\s*$/i;
const BACKTICK_FENCE_OPEN_RE = /^\s{0,3}(`{3,})([^`]*)$/;
const TILDE_FENCE_OPEN_RE = /^\s{0,3}(~{3,})(.*)$/;

const VALID_STATUS_TONES = new Set<StatusTone>(['ok', 'warn', 'error', 'info', 'neutral']);
const VALID_CALLOUT_TONES = new Set<CalloutTone>(['neutral', 'note', 'tip', 'important', 'warning', 'caution']);

function normalizeStatusTone(raw: unknown): StatusTone | undefined {
  if (typeof raw !== 'string') return undefined;
  const v = raw.trim().toLowerCase();
  if (VALID_STATUS_TONES.has(v as StatusTone)) return v as StatusTone;
  if (v === 'success' || v === 'green' || v === 'good') return 'ok';
  if (v === 'warning' || v === 'amber' || v === 'yellow') return 'warn';
  if (v === 'danger' || v === 'red' || v === 'critical' || v === 'fail') return 'error';
  return undefined;
}

function normalizeCalloutTone(raw: unknown): CalloutTone | undefined {
  if (typeof raw !== 'string') return undefined;
  const v = raw.trim().toLowerCase();
  if (VALID_CALLOUT_TONES.has(v as CalloutTone)) return v as CalloutTone;
  if (v === 'ok' || v === 'success') return 'tip';
  if (v === 'warn') return 'warning';
  if (v === 'error' || v === 'danger') return 'caution';
  if (v === 'info') return 'note';
  return undefined;
}

function asString(v: unknown): string | null {
  if (typeof v === 'string') return v.trim();
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  return null;
}

/** Split compact numeric value + unit (e.g. "42 ms", "94%", "1.4 tok/s") for crisp metric typography. */
function splitMetricValueUnit(raw: string): { value: string; unit?: string } {
  const s = raw.trim();
  const m = /^([+-]?\d[\d.,]*)\s*(%|ms|s|m|h|tok\/s|req\/s|B|KB|MB|GB|TB|Hz|kHz|dB|dBFS)$/i.exec(s);
  if (m) return { value: m[1], unit: m[2] };
  return { value: s };
}

function parseMetricItemObj(obj: Record<string, unknown>): MetricItem | null {
  const label = asString(obj.label ?? obj.name ?? obj.key);
  const rawValue = asString(obj.value ?? obj.val);
  if (!label || rawValue === null) return null;
  const explicitUnit = asString(obj.unit);
  const split = explicitUnit ? { value: rawValue, unit: explicitUnit } : splitMetricValueUnit(rawValue);
  const delta = asString(obj.delta ?? obj.change ?? obj.note);
  const tone = normalizeStatusTone(obj.tone ?? obj.status);
  return {
    label,
    value: split.value,
    ...(split.unit ? { unit: split.unit } : {}),
    ...(delta ? { delta } : {}),
    ...(tone ? { tone } : {}),
  };
}

function parseInfoFieldObj(obj: Record<string, unknown>): InfoCardField | null {
  const label = asString(obj.label ?? obj.key ?? obj.name);
  const value = asString(obj.value ?? obj.val);
  if (!label || value === null) return null;
  const tone = normalizeStatusTone(obj.tone ?? obj.status);
  return { label, value, ...(tone ? { tone } : {}) };
}

function parseInfoItemObj(obj: Record<string, unknown>): InfoCardItem | null {
  const label = asString(obj.label ?? obj.text ?? obj.title);
  if (!label) return null;
  const done = typeof obj.done === 'boolean' ? obj.done : typeof obj.checked === 'boolean' ? obj.checked : undefined;
  const detail = asString(obj.detail ?? obj.note);
  return { label, ...(done !== undefined ? { done } : {}), ...(detail ? { detail } : {}) };
}

export interface ParsedMetricsData {
  title?: string | null;
  subtitle?: string | null;
  status?: StatusTone;
  badge?: string | null;
  items: MetricItem[];
}

export interface ParsedCardData {
  title: string;
  eyebrow?: string | null;
  subtitle?: string | null;
  tone?: CalloutTone;
  badge?: string | null;
  body?: string | null;
  fields: InfoCardField[];
  items: InfoCardItem[];
}

function mergeMetricsObject(target: ParsedMetricsData, obj: Record<string, unknown>): boolean {
  let changed = false;
  const title = asString(obj.title);
  const subtitle = asString(obj.subtitle);
  const badge = asString(obj.badge);
  const status = normalizeStatusTone(obj.status ?? obj.tone);

  if (title !== null) { target.title = title; changed = true; }
  if (subtitle !== null) { target.subtitle = subtitle; changed = true; }
  if (badge !== null) { target.badge = badge; changed = true; }
  if (status) { target.status = status; changed = true; }

  const list = obj.items ?? obj.metrics;
  if (Array.isArray(list)) {
    for (const entry of list) {
      if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
        const item = parseMetricItemObj(entry as Record<string, unknown>);
        if (item) { target.items.push(item); changed = true; }
      }
    }
    return changed;
  }

  const single = parseMetricItemObj(obj);
  if (single) {
    target.items.push(single);
    return true;
  }

  // Support flat key-value JSON objects like {"Exposed tools": 0, "Latency": "42 ms"}
  const metaKeys = new Set(['title', 'subtitle', 'badge', 'status', 'tone', 'items', 'metrics']);
  for (const [k, v] of Object.entries(obj)) {
    if (metaKeys.has(k.toLowerCase())) continue;
    const val = asString(v);
    if (val !== null) {
      const split = splitMetricValueUnit(val);
      target.items.push({ label: k, value: split.value, ...(split.unit ? { unit: split.unit } : {}) });
      changed = true;
    }
  }
  return changed;
}

function mergeMetricsLine(target: ParsedMetricsData, line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return mergeMetricsObject(target, parsed as Record<string, unknown>);
      }
    } catch {
      return false;
    }
  }
  // Key: Value syntax (e.g. "title: Runtime", "Latency: 42 ms")
  const kv = /^([^:]{1,64}):\s*(.+)$/.exec(trimmed.replace(/^[-*]\s+/, ''));
  if (!kv) return false;
  const key = kv[1].trim();
  const val = kv[2].trim();
  const lower = key.toLowerCase();
  if (lower === 'title' || lower === 'título') { target.title = val; return true; }
  if (lower === 'subtitle' || lower === 'subtítulo') { target.subtitle = val; return true; }
  if (lower === 'badge') { target.badge = val; return true; }
  if (lower === 'status' && normalizeStatusTone(val)) {
    target.status = normalizeStatusTone(val);
    if (!target.badge) target.badge = val;
    return true;
  }
  const split = splitMetricValueUnit(val);
  target.items.push({ label: key, value: split.value, ...(split.unit ? { unit: split.unit } : {}) });
  return true;
}

function mergeCardObject(target: ParsedCardData, obj: Record<string, unknown>): boolean {
  let changed = false;
  const title = asString(obj.title);
  const eyebrow = asString(obj.eyebrow ?? obj.kicker ?? obj.category);
  const subtitle = asString(obj.subtitle);
  const badge = asString(obj.badge ?? obj.status);
  const body = asString(obj.body ?? obj.description ?? obj.summary ?? obj.text);
  const tone = normalizeCalloutTone(obj.tone ?? obj.variant);

  if (title !== null) { target.title = title; changed = true; }
  if (eyebrow !== null) { target.eyebrow = eyebrow; changed = true; }
  if (subtitle !== null) { target.subtitle = subtitle; changed = true; }
  if (badge !== null) { target.badge = badge; changed = true; }
  if (body !== null) { target.body = body; changed = true; }
  if (tone) { target.tone = tone; changed = true; }

  if (Array.isArray(obj.fields)) {
    for (const f of obj.fields) {
      if (f && typeof f === 'object' && !Array.isArray(f)) {
        const parsed = parseInfoFieldObj(f as Record<string, unknown>);
        if (parsed) { target.fields.push(parsed); changed = true; }
      }
    }
  }
  if (Array.isArray(obj.items)) {
    for (const it of obj.items) {
      if (it && typeof it === 'object' && !Array.isArray(it)) {
        const parsed = parseInfoItemObj(it as Record<string, unknown>);
        if (parsed) { target.items.push(parsed); changed = true; }
      }
    }
  }
  // Single JSONL field or checklist item line
  if (!changed) {
    if ('done' in obj || 'checked' in obj) {
      const it = parseInfoItemObj(obj);
      if (it) { target.items.push(it); return true; }
    }
    const field = parseInfoFieldObj(obj);
    if (field) { target.fields.push(field); return true; }
  }
  return changed;
}

function mergeCardLine(target: ParsedCardData, line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return mergeCardObject(target, parsed as Record<string, unknown>);
      }
    } catch {
      return false;
    }
  }
  // Task item line inside ```card: "- [x] Done" or "- [ ] Pending"
  const task = /^[-*]\s+\[([ xX])\]\s+(.+)$/.exec(trimmed);
  if (task) {
    target.items.push({ label: task[2].trim(), done: task[1].toLowerCase() === 'x' });
    return true;
  }
  const kv = /^([^:]{1,64}):\s*(.+)$/.exec(trimmed.replace(/^[-*]\s+/, ''));
  if (!kv) return false;
  const key = kv[1].trim();
  const val = kv[2].trim();
  const lower = key.toLowerCase();
  if (lower === 'title' || lower === 'título') { target.title = val; return true; }
  if (lower === 'eyebrow' || lower === 'kicker') { target.eyebrow = val; return true; }
  if (lower === 'subtitle' || lower === 'subtítulo') { target.subtitle = val; return true; }
  if (lower === 'badge') { target.badge = val; return true; }
  if (lower === 'tone' || lower === 'variant') { target.tone = normalizeCalloutTone(val) ?? 'neutral'; return true; }
  if (lower === 'body' || lower === 'summary' || lower === 'description') { target.body = val; return true; }
  target.fields.push({ label: key, value: val });
  return true;
}

/** Parse a standalone ```metrics block (JSON, JSONL, or Key: Value lines). */
export function parseMetricsFenceBlock(code: string): ParsedMetricsData | null {
  const data: ParsedMetricsData = { items: [] };
  const trimmed = code.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (mergeMetricsObject(data, parsed as Record<string, unknown>)) return data;
      }
    } catch {
      // Fall through to line-by-line JSONL / Key: Value parsing
    }
  }
  let any = false;
  for (const line of trimmed.split('\n')) {
    if (mergeMetricsLine(data, line)) any = true;
  }
  return any ? data : null;
}

/** Parse a standalone ```card block (JSON, JSONL, or Key: Value lines). */
export function parseCardFenceBlock(code: string): ParsedCardData | null {
  const data: ParsedCardData = { title: '', fields: [], items: [] };
  const trimmed = code.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('{')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (mergeCardObject(data, parsed as Record<string, unknown>)) {
          if (!data.title) data.title = data.eyebrow || 'Resumo';
          return data;
        }
      }
    } catch {
      // Fall through to line-by-line parsing
    }
  }
  let any = false;
  for (const line of trimmed.split('\n')) {
    if (mergeCardLine(data, line)) any = true;
  }
  if (!any) return null;
  if (!data.title) data.title = data.eyebrow || 'Resumo';
  return data;
}

function parseRfc6902Patch(line: string): JsonPatch | null {
  const parsed = parseSpecStreamLine(line);
  if (!parsed) return null;
  if (!VALID_PATCH_OPS.has(parsed.op)) return null;
  if (typeof parsed.path !== 'string' || !parsed.path.startsWith('/')) return null;
  return parsed;
}

function isClosingFence(line: string, char: '`' | '~', minLen: number): boolean {
  const trimmed = line.trim();
  if (trimmed.length < minLen) return false;
  for (let i = 0; i < trimmed.length; i++) {
    if (trimmed[i] !== char) return false;
  }
  return true;
}

/**
 * While a line is still streaming (no trailing `\n` yet), hold it back only if
 * it could turn into a generative fence opener (```spec, ```json-render,
 * ```card, ```metrics) or a bare top-level RFC 6902 JSON patch (`{"op":...`),
 * so raw patch/card tokens never flash in prose.
 */
function shouldHoldPendingLine(rawLine: string): boolean {
  const trimmedStart = rawLine.trimStart();
  if (!trimmedStart) return false;
  const indent = rawLine.length - trimmedStart.length;
  if (indent > 3) return false;

  if (trimmedStart.startsWith('`')) {
    const m = /^(`+)(.*)$/.exec(trimmedStart);
    if (!m) return false;
    const [, ticks, rest] = m;
    if (ticks.length < 3) return rest.length === 0;
    const tag = rest.trimStart().toLowerCase();
    if (!tag) return true;
    const trimmedTag = tag.trimEnd();
    for (const candidate of GENERATIVE_FENCE_TAGS) {
      if (candidate.startsWith(trimmedTag)) {
        return tag === trimmedTag || trimmedTag === candidate;
      }
    }
    return false;
  }

  if (trimmedStart.startsWith('{')) {
    const afterBrace = trimmedStart.slice(1).trimStart();
    if (!afterBrace) return true;
    if ('"op"'.startsWith(afterBrace)) return true;
    return /^"op"\s*(?::|$)/.test(afterBrace);
  }

  return false;
}

export interface MixedResponseUpdate {
  /** Clean Markdown prose accumulated so far (zero leaked spec/card/metrics fences or RFC 6902 JSONL). */
  prose: string;
  /** Renderable @json-render Spec built incrementally from applied patches, or null until ready. */
  spec: Spec | null;
  /** Patches newly applied during this push/flush call (for PatchStream wire logging). */
  newPatches: JsonPatch[];
  /** True once at least one valid RFC 6902 patch has been applied on this turn. */
  hasPatches: boolean;
  /** True while currently inside a generative fence block (spec / json-render / card / metrics). */
  inSpecBlock: boolean;
}

export interface MixedResponseStream {
  push: (delta: string) => MixedResponseUpdate;
  flush: () => MixedResponseUpdate;
  snapshot: () => MixedResponseUpdate;
}

interface ActiveStructBlock {
  kind: 'metrics' | 'card';
  key: string;
  mounted: boolean;
  metricsData: ParsedMetricsData;
  cardData: ParsedCardData;
  multilineJson: string;
  braceDepth: number;
}

function updateBraceDepth(line: string, startDepth: number): number {
  let depth = startDepth;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) { escaped = false; continue; }
    if (ch === '\\' && inString) { escaped = true; continue; }
    if (ch === '"') { inString = !inString; continue; }
    if (inString) continue;
    if (ch === '{') depth++;
    else if (ch === '}') depth = Math.max(0, depth - 1);
  }
  return depth;
}

/**
 * Incrementally splits a streaming LLM response into:
 *   1) Markdown prose (for Streamdown), preserving blank lines, headings, tables,
 *      callouts, checklists, and normal fenced code blocks verbatim; and
 *   2) Live RFC 6902 JSON-Render patches from fenced ```json-render / ```spec /
 *      ```card / ```metrics blocks or bare top-level JSONL patch lines, applied
 *      live to `channel`.
 */
export function createMixedResponseStream(channel: SpecChannel = createSpecChannel()): MixedResponseStream {
  let committedProse = '';
  let lineBuf = '';
  let fenceState: 'none' | 'spec' | 'metrics' | 'card' | 'other' = 'none';
  let specFenceLen = 3;
  let otherFenceChar: '`' | '~' = '`';
  let otherFenceLen = 3;
  let appliedPatchCount = 0;
  let suppressLeadingBlank = false;
  let structSeq = 0;
  let activeStruct: ActiveStructBlock | null = null;

  const applyPatchSafely = (patch: JsonPatch, collector: JsonPatch[]) => {
    try {
      const applied = channel.write(toJsonl(patch));
      if (applied.length) {
        appliedPatchCount += applied.length;
        collector.push(...applied);
      }
    } catch {
      // Ignore malformed/out-of-order LLM patches so streaming prose never breaks.
    }
  };

  const ensureRootMounted = (collector: JsonPatch[]) => {
    const spec = channel.spec();
    if (!spec.root || !spec.elements[spec.root]) {
      applyPatchSafely(
        { op: 'add', path: '/elements/root', value: { type: 'Stack', props: {}, children: [] } },
        collector,
      );
      applyPatchSafely({ op: 'add', path: '/root', value: 'root' }, collector);
    }
  };

  const syncStructBlock = (block: ActiveStructBlock, collector: JsonPatch[]) => {
    const rootKey = channel.spec().root || 'root';
    if (block.kind === 'metrics') {
      const props = {
        title: block.metricsData.title ?? null,
        subtitle: block.metricsData.subtitle ?? null,
        status: block.metricsData.status ?? 'neutral',
        badge: block.metricsData.badge ?? null,
        items: [...block.metricsData.items],
      };
      if (!block.mounted) {
        ensureRootMounted(collector);
        applyPatchSafely(
          { op: 'add', path: `/elements/${block.key}`, value: { type: 'MetricGridCard', props, children: [] } },
          collector,
        );
        applyPatchSafely({ op: 'add', path: `/elements/${rootKey}/children/-`, value: block.key }, collector);
        block.mounted = true;
      } else {
        applyPatchSafely({ op: 'replace', path: `/elements/${block.key}/props`, value: props }, collector);
      }
      return;
    }

    const props = {
      title: block.cardData.title || block.cardData.eyebrow || 'Resumo',
      eyebrow: block.cardData.eyebrow ?? null,
      subtitle: block.cardData.subtitle ?? null,
      tone: block.cardData.tone ?? 'neutral',
      badge: block.cardData.badge ?? null,
      body: block.cardData.body ?? null,
      fields: [...block.cardData.fields],
      items: [...block.cardData.items],
    };
    if (!block.mounted) {
      ensureRootMounted(collector);
      applyPatchSafely(
        { op: 'add', path: `/elements/${block.key}`, value: { type: 'InfoCard', props, children: [] } },
        collector,
      );
      applyPatchSafely({ op: 'add', path: `/elements/${rootKey}/children/-`, value: block.key }, collector);
      block.mounted = true;
    } else {
      applyPatchSafely({ op: 'replace', path: `/elements/${block.key}/props`, value: props }, collector);
    }
  };

  const processStructLine = (block: ActiveStructBlock, line: string, collector: JsonPatch[]) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    // Allow raw RFC 6902 patches even if placed inside ```card / ```metrics
    if (!block.multilineJson) {
      const rfcPatch = parseRfc6902Patch(trimmed);
      if (rfcPatch) {
        applyPatchSafely(rfcPatch, collector);
        return;
      }
    }

    // Handle multi-line pretty-printed JSON objects cleanly without leaking raw tokens
    if (block.multilineJson || (trimmed.startsWith('{') && !trimmed.endsWith('}'))) {
      block.multilineJson = block.multilineJson ? `${block.multilineJson}\n${line}` : line;
      block.braceDepth = updateBraceDepth(line, block.braceDepth);
      if (block.braceDepth === 0) {
        try {
          const parsed: unknown = JSON.parse(block.multilineJson);
          block.multilineJson = '';
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            const changed =
              block.kind === 'metrics'
                ? mergeMetricsObject(block.metricsData, parsed as Record<string, unknown>)
                : mergeCardObject(block.cardData, parsed as Record<string, unknown>);
            if (changed) syncStructBlock(block, collector);
          }
        } catch {
          block.multilineJson = '';
        }
      }
      return;
    }

    const changed =
      block.kind === 'metrics'
        ? mergeMetricsLine(block.metricsData, trimmed)
        : mergeCardLine(block.cardData, trimmed);
    if (changed) syncStructBlock(block, collector);
  };

  const finalizeStructBlock = (collector: JsonPatch[]) => {
    if (!activeStruct) return;
    if (activeStruct.multilineJson.trim()) {
      try {
        const parsed: unknown = JSON.parse(activeStruct.multilineJson);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const changed =
            activeStruct.kind === 'metrics'
              ? mergeMetricsObject(activeStruct.metricsData, parsed as Record<string, unknown>)
              : mergeCardObject(activeStruct.cardData, parsed as Record<string, unknown>);
          if (changed) syncStructBlock(activeStruct, collector);
        }
      } catch {
        // Ignore incomplete/malformed JSON tail on stream close
      }
    }
    activeStruct = null;
  };

  const appendProseLine = (line: string, withNewline: boolean) => {
    if (suppressLeadingBlank) {
      if (!line.trim()) {
        if (!committedProse || committedProse.endsWith('\n\n')) return;
      }
      suppressLeadingBlank = false;
    }
    committedProse += withNewline ? `${line}\n` : line;
  };

  const processCompletedLine = (rawLine: string, withNewline: boolean, collector: JsonPatch[]) => {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    const trimmed = line.trim();

    if (fenceState === 'spec') {
      if (isClosingFence(line, '`', specFenceLen)) {
        fenceState = 'none';
        suppressLeadingBlank = true;
        return;
      }
      if (trimmed) {
        const patch = parseRfc6902Patch(trimmed);
        if (patch) applyPatchSafely(patch, collector);
      }
      return;
    }

    if (fenceState === 'metrics' || fenceState === 'card') {
      if (isClosingFence(line, '`', specFenceLen)) {
        finalizeStructBlock(collector);
        fenceState = 'none';
        suppressLeadingBlank = true;
        return;
      }
      if (activeStruct) processStructLine(activeStruct, line, collector);
      return;
    }

    if (fenceState === 'other') {
      appendProseLine(line, withNewline);
      if (isClosingFence(line, otherFenceChar, otherFenceLen)) {
        fenceState = 'none';
      }
      return;
    }

    // fenceState === 'none'
    const genOpen = GENERATIVE_FENCE_OPEN_RE.exec(line);
    if (genOpen) {
      specFenceLen = genOpen[1].length;
      const tag = genOpen[2].toLowerCase() as GenerativeFenceTag;
      suppressLeadingBlank = true;
      if (tag === 'metrics' || tag === 'card') {
        fenceState = tag;
        activeStruct = {
          kind: tag,
          key: `gen-${tag}-${++structSeq}`,
          mounted: false,
          metricsData: { items: [] },
          cardData: { title: '', fields: [], items: [] },
          multilineJson: '',
          braceDepth: 0,
        };
      } else {
        fenceState = 'spec';
      }
      return;
    }

    const backtickOpen = BACKTICK_FENCE_OPEN_RE.exec(line);
    if (backtickOpen) {
      fenceState = 'other';
      otherFenceChar = '`';
      otherFenceLen = backtickOpen[1].length;
      appendProseLine(line, withNewline);
      return;
    }

    const tildeOpen = TILDE_FENCE_OPEN_RE.exec(line);
    if (tildeOpen) {
      fenceState = 'other';
      otherFenceChar = '~';
      otherFenceLen = tildeOpen[1].length;
      appendProseLine(line, withNewline);
      return;
    }

    if (trimmed) {
      const patch = parseRfc6902Patch(trimmed);
      if (patch) {
        applyPatchSafely(patch, collector);
        suppressLeadingBlank = true;
        return;
      }
    }

    appendProseLine(line, withNewline);
  };

  const buildUpdate = (newPatches: JsonPatch[]): MixedResponseUpdate => {
    let visiblePending = '';
    if (lineBuf) {
      if (fenceState === 'other') {
        visiblePending = lineBuf;
      } else if (fenceState === 'none' && !shouldHoldPendingLine(lineBuf)) {
        visiblePending = lineBuf;
      }
    }
    const currentSpec = channel.spec();
    const renderableSpec =
      appliedPatchCount > 0 && isNonEmptySpec(currentSpec) && Boolean(currentSpec.elements[currentSpec.root])
        ? currentSpec
        : null;
    return {
      prose: `${committedProse}${visiblePending}`,
      spec: renderableSpec,
      newPatches,
      hasPatches: appliedPatchCount > 0,
      inSpecBlock: fenceState === 'spec' || fenceState === 'metrics' || fenceState === 'card',
    };
  };

  return {
    push(delta: string): MixedResponseUpdate {
      const newPatches: JsonPatch[] = [];
      if (delta) {
        lineBuf += delta;
        const lines = lineBuf.split('\n');
        lineBuf = lines.pop() ?? '';
        for (const line of lines) {
          processCompletedLine(line, true, newPatches);
        }
      }
      return buildUpdate(newPatches);
    },
    flush(): MixedResponseUpdate {
      const newPatches: JsonPatch[] = [];
      if (lineBuf) {
        const tail = lineBuf;
        lineBuf = '';
        processCompletedLine(tail, false, newPatches);
      }
      finalizeStructBlock(newPatches);
      fenceState = 'none';
      return buildUpdate(newPatches);
    },
    snapshot(): MixedResponseUpdate {
      return buildUpdate([]);
    },
  };
}
