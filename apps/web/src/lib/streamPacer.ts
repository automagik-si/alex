/**
 * StreamPacer — live-switchable streaming animation & cadence controller.
 *
 * Powers the `experience.stream-animation` dynamic setting across BOTH live LLM
 * SSE turns (`streamChat`) and local scripted replies (`say`).
 *
 * Supported modes:
 * - `instant`:    emit tokens immediately with zero artificial pacing
 * - `fade`:       chunk/word pacing paired with CSS ink-fade (`--stream-fade-ms`)
 * - `word`:       word-by-word cadence (`\S+\s*`)
 * - `syllable`:   streaming-safe PT-BR & EN syllable-by-syllable cadence
 * - `typewriter`: grapheme-safe character-by-character cadence
 */

export type StreamAnimationMode = 'instant' | 'fade' | 'word' | 'syllable' | 'typewriter';

export interface StreamAnimationConfig {
  mode: StreamAnimationMode;
  fade: boolean;
  speedLimit: boolean;
  unitsPerSec: number;
  fadeMs: number;
}

export const DEFAULT_STREAM_ANIMATION: StreamAnimationConfig = {
  mode: 'word',
  fade: true,
  speedLimit: true,
  unitsPerSec: 48,
  fadeMs: 180,
};

const VOWEL_RE = /[aeiouáàâãéêíóôõúüAEIOUÁÀÂÃÉÊÍÓÔÕÚÜyY]/;
const INSEPARABLE_CLUSTER_RE =
  /^(?:ch|lh|nh|qu|gu|sh|th|ph|wh|ck|bl|br|cl|cr|dr|fl|fr|gl|gr|pl|pr|tl|tr|vr|sc|sp|st|sk|sm|sn|sw|tw)/i;

/**
 * Lightweight deterministic PT-BR & EN syllable splitter for a single word token.
 * Preserves whitespace/punctuation attached to the token so rejoining always equals input verbatim.
 */
export function splitWordIntoSyllables(token: string): string[] {
  if (!token) return [];
  const leadMatch = /^([^\p{L}]*)/u.exec(token);
  const trailMatch = /([^\p{L}]*)$/u.exec(token);
  const lead = leadMatch ? leadMatch[1] : '';
  const rest = token.slice(lead.length);
  const trail = trailMatch && rest.length >= trailMatch[1].length ? trailMatch[1] : '';
  const core = rest.slice(0, rest.length - trail.length);

  if (core.length <= 3) {
    return [token];
  }

  const chars = Array.from(core);
  const chunks: string[] = [];
  let start = 0;
  let i = 0;

  while (i < chars.length) {
    // Advance until we see a vowel nucleus
    while (i < chars.length && !VOWEL_RE.test(chars[i])) i++;
    if (i >= chars.length) break;
    // Consume vowel cluster / diphthong (up to 2 vowels)
    i++;
    if (i < chars.length && VOWEL_RE.test(chars[i])) {
      // Keep common diphthongs together (ai, ei, oi, ui, au, eu, ou, ão, õe, ie, ea, oo, ee)
      const pair = (chars[i - 1] + chars[i]).toLowerCase();
      if (/^(?:ai|ei|oi|ui|au|eu|ou|ão|õe|ãe|ie|ea|oo|ee|ia|io|ua|ue|uo)$/.test(pair)) {
        i++;
      }
    }

    // Count consonants until the next vowel
    const consStart = i;
    while (i < chars.length && !VOWEL_RE.test(chars[i])) i++;
    const consEnd = i;
    if (consEnd >= chars.length) {
      // Trailing consonants belong to the current final syllable
      break;
    }

    const consCount = consEnd - consStart;
    let splitAt = consStart;
    if (consCount === 0) {
      splitAt = consStart;
    } else if (consCount === 1) {
      // V-CV split
      splitAt = consStart;
    } else {
      const cluster = chars.slice(consStart, consEnd).join('');
      if (consCount === 2 && INSEPARABLE_CLUSTER_RE.test(cluster)) {
        splitAt = consStart;
      } else {
        // Keep last onset consonant (or inseparable digraph) with the next syllable
        const lastTwo = chars.slice(consEnd - 2, consEnd).join('');
        splitAt =
          consCount >= 3 && INSEPARABLE_CLUSTER_RE.test(lastTwo)
            ? consEnd - 2
            : consEnd - 1;
      }
    }

    if (splitAt > start) {
      chunks.push(chars.slice(start, splitAt).join(''));
      start = splitAt;
    }
    i = splitAt;
  }

  if (start < chars.length) {
    chunks.push(chars.slice(start).join(''));
  }

  if (!chunks.length) return [token];
  chunks[0] = lead + chunks[0];
  chunks[chunks.length - 1] = chunks[chunks.length - 1] + trail;
  return chunks;
}

/**
 * Split arbitrary prose into animation units for the selected mode.
 * Rejoining the returned array ALWAYS equals `text` byte-for-byte.
 */
export function splitIntoStreamUnits(text: string, mode: StreamAnimationMode): string[] {
  if (!text) return [];
  if (mode === 'instant') return [text];
  if (mode === 'typewriter') {
    if (typeof Intl !== 'undefined' && 'Segmenter' in Intl) {
      const seg = new Intl.Segmenter(undefined, { granularity: 'grapheme' });
      return Array.from(seg.segment(text), (s) => s.segment);
    }
    return Array.from(text);
  }
  const words = text.match(/\S+\s*|\s+/g) ?? [text];
  if (mode === 'word' || mode === 'fade') {
    return words;
  }
  // mode === 'syllable'
  const out: string[] = [];
  for (const w of words) {
    if (/^\s+$/.test(w)) {
      out.push(w);
    } else {
      out.push(...splitWordIntoSyllables(w));
    }
  }
  return out;
}

export interface StreamPacerOptions {
  getConfig: () => StreamAnimationConfig;
  isReducedMotion: () => boolean;
  onEmit: (visibleText: string) => void;
}

/**
 * Streaming-safe pacer that accepts cumulative text snapshots from SSE (`pushFullText`)
 * and emits paced prefixes to `onEmit` according to the LIVE `experience.stream-animation`
 * setting — so switching mode/speed mid-stream takes effect immediately!
 */
export class StreamPacer {
  private sourceText = '';
  private emittedLen = 0;
  private queue: string[] = [];
  private queuedLen = 0;
  private timer: number | null = null;
  private finished = false;
  private resolveDrain: (() => void) | null = null;
  private readonly opts: StreamPacerOptions;

  constructor(opts: StreamPacerOptions) {
    this.opts = opts;
  }

  /** Feed the latest cumulative text from `streamChat` or `say`. */
  pushFullText(fullText: string): void {
    if (fullText.length <= this.sourceText.length && fullText === this.sourceText) return;
    const prevSource = this.sourceText;
    this.sourceText = fullText;

    const cfg = this.opts.getConfig();
    if (this.opts.isReducedMotion() || cfg.mode === 'instant' || (!cfg.speedLimit && cfg.mode === 'fade')) {
      this.flushImmediate();
      return;
    }

    // Extract newly arrived suffix beyond what has already been queued.
    const alreadyQueuedEnd = Math.min(this.queuedLen, prevSource.length);
    const pendingRaw = fullText.slice(alreadyQueuedEnd);
    if (!pendingRaw) return;

    // For syllable & word modes during live streaming, hold back the trailing incomplete word
    // until whitespace arrives (or `finish()` flushes it) so syllables never split mid-token.
    let commitable = pendingRaw;
    if (!this.finished && (cfg.mode === 'syllable' || cfg.mode === 'word')) {
      const lastWs = Math.max(
        pendingRaw.lastIndexOf(' '),
        pendingRaw.lastIndexOf('\n'),
        pendingRaw.lastIndexOf('\t'),
      );
      if (lastWs >= 0) {
        commitable = pendingRaw.slice(0, lastWs + 1);
      } else {
        // Still mid-word; wait for next token or finish()
        commitable = '';
      }
    }

    if (commitable) {
      const units = splitIntoStreamUnits(commitable, cfg.mode);
      this.queue.push(...units);
      this.queuedLen += commitable.length;
      this.scheduleNext();
    }
  }

  /** Signal stream completion and wait until all remaining queued units drain cleanly. */
  async finish(finalText?: string): Promise<void> {
    this.finished = true;
    if (typeof finalText === 'string') {
      this.sourceText = finalText;
    }
    const cfg = this.opts.getConfig();
    if (this.opts.isReducedMotion() || cfg.mode === 'instant') {
      this.flushImmediate();
      return;
    }

    const tail = this.sourceText.slice(this.queuedLen);
    if (tail) {
      this.queue.push(...splitIntoStreamUnits(tail, cfg.mode));
      this.queuedLen = this.sourceText.length;
    }
    if (!this.queue.length && this.emittedLen >= this.sourceText.length) {
      return;
    }
    return new Promise<void>((resolve) => {
      this.resolveDrain = resolve;
      this.scheduleNext();
    });
  }

  /** Immediately cancel pacing (e.g. on user Stop or abort). */
  cancel(): void {
    if (this.timer !== null) {
      globalThis.clearTimeout(this.timer);
      this.timer = null;
    }
    this.queue = [];
    const done = this.resolveDrain;
    this.resolveDrain = null;
    done?.();
  }

  private flushImmediate(): void {
    if (this.timer !== null) {
      globalThis.clearTimeout(this.timer);
      this.timer = null;
    }
    const alreadyFlushed = this.queue.length === 0 && this.emittedLen === this.sourceText.length;
    this.queue = [];
    this.queuedLen = this.sourceText.length;
    this.emittedLen = this.sourceText.length;
    if (!alreadyFlushed) {
      this.opts.onEmit(this.sourceText);
    }
    const done = this.resolveDrain;
    this.resolveDrain = null;
    done?.();
  }

  private scheduleNext(): void {
    if (this.timer !== null) return;
    const step = () => {
      this.timer = null;
      const cfg = this.opts.getConfig();
      if (this.opts.isReducedMotion() || cfg.mode === 'instant') {
        this.flushImmediate();
        return;
      }
      if (!this.queue.length) {
        if (this.finished) {
          if (this.emittedLen < this.sourceText.length) {
            this.emittedLen = this.sourceText.length;
            this.opts.onEmit(this.sourceText);
          }
          const done = this.resolveDrain;
          this.resolveDrain = null;
          done?.();
        }
        return;
      }

      const ups = Math.max(6, Math.min(180, cfg.unitsPerSec || 48));
      const delayMs = cfg.speedLimit ? Math.max(8, Math.round(1000 / ups)) : 16;
      // When queue backs up far behind a fast stream with no speed limit, release in small bursts.
      const batchSize = !cfg.speedLimit && this.queue.length > 16 ? Math.ceil(this.queue.length / 8) : 1;
      for (let i = 0; i < batchSize && this.queue.length; i++) {
        const unit = this.queue.shift()!;
        this.emittedLen = Math.min(this.sourceText.length, this.emittedLen + unit.length);
      }
      this.opts.onEmit(this.sourceText.slice(0, this.emittedLen));

      if (this.queue.length || !this.finished) {
        this.timer = globalThis.setTimeout(step, delayMs) as unknown as number;
      } else {
        if (this.emittedLen < this.sourceText.length) {
          this.emittedLen = this.sourceText.length;
          this.opts.onEmit(this.sourceText);
        }
        const done = this.resolveDrain;
        this.resolveDrain = null;
        done?.();
      }
    };
    this.timer = globalThis.setTimeout(step, 0) as unknown as number;
  }
}
