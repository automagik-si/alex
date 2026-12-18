import {
  applySpecPatch,
  createSpecStreamCompiler,
  isNonEmptySpec,
  parseSpecStreamLine,
  type JsonPatch,
  type Spec,
} from '@json-render/core';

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
const SPEC_FENCE_OPEN_RE = /^\s{0,3}(`{3,})\s*(?:spec|json-render)\s*$/i;
const BACKTICK_FENCE_OPEN_RE = /^\s{0,3}(`{3,})([^`]*)$/;
const TILDE_FENCE_OPEN_RE = /^\s{0,3}(~{3,})(.*)$/;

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
 * it could turn into a ```spec / ```json-render fence opener or a bare top-level
 * RFC 6902 JSON patch (`{"op":...`), so raw patch tokens never flash in prose.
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
    if ('spec'.startsWith(trimmedTag) || 'json-render'.startsWith(trimmedTag)) {
      return tag === trimmedTag || trimmedTag === 'spec' || trimmedTag === 'json-render';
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
  /** Clean Markdown prose accumulated so far (zero leaked spec fences or RFC 6902 JSONL). */
  prose: string;
  /** Renderable @json-render Spec built incrementally from applied patches, or null until ready. */
  spec: Spec | null;
  /** Patches newly applied during this push/flush call (for PatchStream wire logging). */
  newPatches: JsonPatch[];
  /** True once at least one valid RFC 6902 patch has been applied on this turn. */
  hasPatches: boolean;
  /** True while currently inside a ```spec / ```json-render block. */
  inSpecBlock: boolean;
}

export interface MixedResponseStream {
  push: (delta: string) => MixedResponseUpdate;
  flush: () => MixedResponseUpdate;
  snapshot: () => MixedResponseUpdate;
}

/**
 * Incrementally splits a streaming LLM response into:
 *   1) Markdown prose (for Streamdown), preserving blank lines, headings, tables,
 *      and normal fenced code blocks verbatim; and
 *   2) Live RFC 6902 JSON-Render patches from fenced ```json-render / ```spec
 *      blocks or bare top-level JSONL patch lines, applied live to `channel`.
 */
export function createMixedResponseStream(channel: SpecChannel = createSpecChannel()): MixedResponseStream {
  let committedProse = '';
  let lineBuf = '';
  let fenceState: 'none' | 'spec' | 'other' = 'none';
  let specFenceLen = 3;
  let otherFenceChar: '`' | '~' = '`';
  let otherFenceLen = 3;
  let appliedPatchCount = 0;
  let suppressLeadingBlank = false;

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

    if (fenceState === 'other') {
      appendProseLine(line, withNewline);
      if (isClosingFence(line, otherFenceChar, otherFenceLen)) {
        fenceState = 'none';
      }
      return;
    }

    // fenceState === 'none'
    const specOpen = SPEC_FENCE_OPEN_RE.exec(line);
    if (specOpen) {
      fenceState = 'spec';
      specFenceLen = specOpen[1].length;
      suppressLeadingBlank = true;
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
      inSpecBlock: fenceState === 'spec',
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
      fenceState = 'none';
      return buildUpdate(newPatches);
    },
    snapshot(): MixedResponseUpdate {
      return buildUpdate([]);
    },
  };
}
