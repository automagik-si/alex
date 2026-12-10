/**
 * The browser's own ears and voice: Web Speech recognition, a microphone level
 * meter, and speech synthesis. Every piece reports honestly when the browser
 * or the origin cannot provide it; nothing here pretends to listen.
 */

// ---------------------------------------------------------------------------
// Recognition (SpeechRecognition / webkitSpeechRecognition)
// ---------------------------------------------------------------------------
interface RecognitionAlternative { transcript: string }
interface RecognitionResult { readonly isFinal: boolean; readonly length: number; [index: number]: RecognitionAlternative }
interface RecognitionEvent { readonly resultIndex: number; readonly results: { readonly length: number; [index: number]: RecognitionResult } }
interface RecognitionErrorEvent { readonly error: string }
export interface Recognizer {
  lang: string;
  continuous: boolean;
  interimResults: boolean;
  onresult: ((event: RecognitionEvent) => void) | null;
  onerror: ((event: RecognitionErrorEvent) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
  abort: () => void;
}
type RecognizerCtor = new () => Recognizer;

const recognizerCtor = (): RecognizerCtor | undefined => {
  const w = window as unknown as { SpeechRecognition?: RecognizerCtor; webkitSpeechRecognition?: RecognizerCtor };
  return w.SpeechRecognition ?? w.webkitSpeechRecognition;
};

/** Browsers only hand out the microphone on HTTPS or localhost. */
export const micOrigin = (): boolean => window.isSecureContext && typeof navigator.mediaDevices?.getUserMedia === 'function';
export const canRecognize = (): boolean => micOrigin() && recognizerCtor() !== undefined;

/** Why listening is not possible here, in words a person can act on. `null` when it is. */
export function listeningBlocker(): string | null {
  if (!micOrigin()) return 'O microfone precisa de HTTPS ou localhost';
  if (!recognizerCtor()) return 'Este navegador não possui reconhecimento de voz';
  return null;
}

export interface Listening {
  stop: () => void;
  abort: () => void;
}

export interface ListenOptions {
  /** Keep listening across pauses until stopped. */
  continuous?: boolean;
  /** The words so far; `final` is true once the recognizer commits them. */
  onWords: (text: string, final: boolean) => void;
  /** Recognition ended. `problem` is set when it ended because something went wrong. */
  onEnd: (problem?: string) => void;
}

const PROBLEMS: Record<string, string> = {
  'not-allowed': 'Permissão do microfone negada',
  'service-not-allowed': 'Reconhecimento de voz bloqueado nesta origem',
  'audio-capture': 'Nenhum microfone encontrado',
  network: 'Serviço de voz inacessível',
};

/** Start one recognition session. Returns null when this browser or origin cannot listen. */
export function listen({ continuous = false, onWords, onEnd }: ListenOptions): Listening | null {
  const Ctor = recognizerCtor();
  if (!Ctor || !micOrigin()) return null;
  const rec = new Ctor();
  let problem: string | undefined;
  rec.lang = navigator.language || 'pt-BR';
  rec.continuous = continuous;
  rec.interimResults = true;
  rec.onresult = (event) => {
    for (let i = event.resultIndex; i < event.results.length; i++) {
      const result = event.results[i];
      const text = result[0]?.transcript ?? '';
      if (text) onWords(text, result.isFinal);
    }
  };
  rec.onerror = (event) => {
    // Silence and a deliberate stop are not problems.
    if (event.error !== 'no-speech' && event.error !== 'aborted') problem = PROBLEMS[event.error] ?? `Reconhecimento de voz encerrado (${event.error})`;
  };
  rec.onend = () => onEnd(problem);
  try { rec.start(); } catch { return null; }
  return { stop: () => rec.stop(), abort: () => rec.abort() };
}

// ---------------------------------------------------------------------------
// Microphone level (getUserMedia + AnalyserNode RMS)
// ---------------------------------------------------------------------------
export interface MicMeter {
  /** Current loudness, 0..1. */
  level: () => number;
  close: () => void;
}

export async function openMicMeter(): Promise<MicMeter> {
  const stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } });
  const AudioCtor = window.AudioContext ?? (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
  const context = new AudioCtor();
  const analyser = context.createAnalyser();
  analyser.fftSize = 512;
  context.createMediaStreamSource(stream).connect(analyser);
  const samples = new Uint8Array(analyser.fftSize);
  return {
    level() {
      analyser.getByteTimeDomainData(samples);
      let sum = 0;
      for (let i = 0; i < samples.length; i++) { const v = (samples[i] - 128) / 128; sum += v * v; }
      // Speech RMS sits around 0.02..0.25; lift it into a usable 0..1.
      return Math.min(1, Math.sqrt(sum / samples.length) * 4.2);
    },
    close() {
      stream.getTracks().forEach((track) => track.stop());
      void context.close().catch(() => undefined);
    },
  };
}

// ---------------------------------------------------------------------------
// Voice: Fish Audio Drama 3 streaming PCM16 (via internal `/_alex/voice/speak`)
// with graceful fallback to browser `speechSynthesis` and silent pacing.
// ---------------------------------------------------------------------------
export interface SpeakerEvents {
  /** A sentence starts: show it as the caption. */
  onSentence: (text: string) => void;
  /** The queue ran dry. */
  onIdle: () => void;
}

const VOICE_SPEAK_PATH = '/_alex/voice/speak';
const PTBR_HINT = /[ãõçáéíóúâêô]|(?:\b(?:oi|olá|tudo|você|não|quero|meu|minha|como|para|agente|aqui|agora)\b)/i;

function detectVoiceLang(text: string): 'en' | 'ptbr' {
  return PTBR_HINT.test(text) ? 'ptbr' : 'en';
}

let sharedAudio: AudioContext | null = null;
let sharedAnalyser: AnalyserNode | null = null;

function getAudioContext(): { ctx: AudioContext; analyser: AnalyserNode } | null {
  if (typeof window === 'undefined') return null;
  const AudioCtor = window.AudioContext ?? (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioCtor) return null;
  if (!sharedAudio || sharedAudio.state === 'closed') {
    sharedAudio = new AudioCtor();
    sharedAnalyser = sharedAudio.createAnalyser();
    sharedAnalyser.fftSize = 512;
    sharedAnalyser.connect(sharedAudio.destination);
  }
  return sharedAnalyser ? { ctx: sharedAudio, analyser: sharedAnalyser } : null;
}

/** Call inside a user click gesture (e.g. opening Audio Mode) to unlock Web Audio playback. */
export function unlockAudio(): void {
  const audio = getAudioContext();
  if (audio && audio.ctx.state === 'suspended') {
    void audio.ctx.resume().catch(() => undefined);
  }
}

/**
 * Speaks sentences in order and reports each as it starts, so captions stay in
 * step with the voice. Streams real 44.1 kHz PCM16 from Alex's internal Fish
 * Audio Drama 3 voice route with live Web Audio RMS metering and instant
 * barge-in cancellation; falls back to system speech or silent pacing if offline.
 */
export class Speaker {
  audible = typeof window !== 'undefined';
  engine: 'fish' | 'system' | 'silent' = 'fish';
  private queue: string[] = [];
  private busy = false;
  private epoch = 0;
  private beat = 0;
  private timer = 0;
  private abort: AbortController | null = null;
  private sources = new Set<AudioBufferSourceNode>();
  private pcmSamples = new Uint8Array(512);
  private fishPlaying = false;

  constructor(private events: SpeakerEvents) {}

  get speaking(): boolean { return this.busy; }

  /** Live 0..1 loudness: real AudioContext AnalyserNode RMS for Fish Audio, or synthetic wave for fallback. */
  level(now: number): number {
    if (!this.busy) return 0;
    if (this.fishPlaying && sharedAnalyser && sharedAudio?.state === 'running') {
      sharedAnalyser.getByteTimeDomainData(this.pcmSamples);
      let sum = 0;
      for (let i = 0; i < this.pcmSamples.length; i++) {
        const v = (this.pcmSamples[i] - 128) / 128;
        sum += v * v;
      }
      return Math.min(1, Math.sqrt(sum / this.pcmSamples.length) * 3.8);
    }
    this.beat = Math.max(0, this.beat - 0.045);
    const t = now / 1000;
    const carrier = 0.5 + 0.5 * Math.sin(t * 9.4) * Math.sin(t * 3.1 + 1.3);
    return Math.min(1, 0.16 + carrier * 0.34 + this.beat * 0.5);
  }

  say(text: string): void {
    const sentence = text.replace(/\s+/g, ' ').trim();
    if (!sentence) return;
    this.queue.push(sentence);
    if (!this.busy) this.next();
  }

  cancel(): void {
    this.epoch++;
    this.queue = [];
    this.busy = false;
    this.fishPlaying = false;
    window.clearTimeout(this.timer);
    this.abort?.abort();
    this.abort = null;
    for (const src of this.sources) {
      try { src.stop(); src.disconnect(); } catch { /* already ended */ }
    }
    this.sources.clear();
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) window.speechSynthesis.cancel();
  }

  private next(): void {
    const sentence = this.queue.shift();
    if (sentence === undefined) {
      this.busy = false;
      this.fishPlaying = false;
      this.events.onIdle();
      return;
    }
    this.busy = true;
    const epoch = ++this.epoch;
    const done = () => {
      if (epoch === this.epoch) {
        this.fishPlaying = false;
        window.clearTimeout(this.timer);
        this.next();
      }
    };
    const pace = () => {
      this.engine = 'silent';
      this.audible = false;
      this.events.onSentence(sentence);
      this.timer = window.setTimeout(done, Math.min(9000, Math.max(1400, sentence.split(' ').length * 290)));
    };

    const fallbackSystem = () => {
      if (epoch !== this.epoch) return;
      if (typeof window === 'undefined' || !('speechSynthesis' in window)) { pace(); return; }
      this.engine = 'system';
      this.audible = true;
      const giveUp = () => {
        if (epoch !== this.epoch) return;
        window.speechSynthesis.cancel();
        pace();
      };
      const utter = (retried: boolean) => {
        const utterance = new SpeechSynthesisUtterance(sentence);
        let started = false;
        utterance.rate = 0.98;
        utterance.onstart = () => {
          if (epoch !== this.epoch) return;
          started = true;
          window.clearTimeout(this.timer);
          this.events.onSentence(sentence);
        };
        utterance.onboundary = () => { this.beat = 1; };
        utterance.onend = () => { if (started) done(); };
        utterance.onerror = (event) => {
          if (epoch !== this.epoch) return;
          if (started) { done(); return; }
          window.clearTimeout(this.timer);
          if (!retried && (event.error === 'interrupted' || event.error === 'canceled')) {
            this.timer = window.setTimeout(() => { if (epoch === this.epoch) utter(true); }, 80);
          } else giveUp();
        };
        this.timer = window.setTimeout(() => { if (!started) { utterance.onstart = utterance.onend = utterance.onerror = null; giveUp(); } }, 1500);
        window.speechSynthesis.speak(utterance);
      };
      utter(false);
    };

    // Primary path: stream real Fish Audio Drama 3 PCM16 chunks into Web Audio.
    void this.playFishAudio(sentence, epoch, done, fallbackSystem);
  }

  private async playFishAudio(sentence: string, epoch: number, done: () => void, fallback: () => void): Promise<void> {
    const audio = getAudioContext();
    if (!audio) { fallback(); return; }
    const { ctx, analyser } = audio;
    if (ctx.state === 'suspended') {
      try { await ctx.resume(); } catch { /* will check state below */ }
    }
    const ac = new AbortController();
    this.abort = ac;
    try {
      const res = await fetch(VOICE_SPEAK_PATH, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ text: sentence, voice: detectVoiceLang(sentence) }),
        signal: ac.signal,
      });
      if (epoch !== this.epoch) return;
      if (!res.ok || !res.body) { fallback(); return; }

      const sampleRate = Number(res.headers.get('x-sample-rate')) || 44100;
      const reader = res.body.getReader();
      let carry: number | null = null;
      let nextTime = ctx.currentTime + 0.04;
      let announced = false;
      let totalDurationSec = 0;

      while (true) {
        const { done: eof, value } = await reader.read();
        if (epoch !== this.epoch) { void reader.cancel(); return; }
        if (eof) break;
        if (!value || value.length === 0) continue;

        let bytes = value;
        if (carry !== null) {
          const merged = new Uint8Array(value.length + 1);
          merged[0] = carry;
          merged.set(value, 1);
          bytes = merged;
          carry = null;
        }
        if (bytes.length % 2 === 1) {
          carry = bytes[bytes.length - 1];
          bytes = bytes.subarray(0, bytes.length - 1);
        }
        const frames = bytes.length / 2;
        if (frames === 0) continue;

        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        const buf = ctx.createBuffer(1, frames, sampleRate);
        const channel = buf.getChannelData(0);
        for (let i = 0; i < frames; i++) {
          channel[i] = view.getInt16(i * 2, true) / 32768;
        }

        if (!announced) {
          announced = true;
          this.engine = 'fish';
          this.audible = ctx.state === 'running';
          this.fishPlaying = true;
          this.events.onSentence(sentence);
        }

        const src = ctx.createBufferSource();
        src.buffer = buf;
        src.connect(analyser);
        const startAt = Math.max(ctx.currentTime + 0.015, nextTime);
        src.start(startAt);
        nextTime = startAt + buf.duration;
        totalDurationSec += buf.duration;
        this.sources.add(src);
        src.onended = () => { this.sources.delete(src); };
      }

      if (epoch !== this.epoch) return;
      if (!announced) { fallback(); return; }

      // Wait for scheduled playback tail to finish cleanly (or pace by duration if headless/suspended).
      const remainingMs = ctx.state === 'running'
        ? Math.max(40, (nextTime - ctx.currentTime) * 1000)
        : Math.max(1200, totalDurationSec * 1000);
      this.timer = window.setTimeout(done, remainingMs);
    } catch {
      if (epoch !== this.epoch) return;
      fallback();
    }
  }
}

/** Split off the complete sentences at the front of a streaming answer. */
export function takeSentences(text: string, from: number): { sentences: string[]; consumed: number } {
  const sentences: string[] = [];
  // A sentence ends at closing punctuation followed by space ("3.5" does not end one).
  const pattern = /[.!?…]+["’”)]*\s+/g;
  pattern.lastIndex = from;
  let consumed = from;
  while (pattern.exec(text)) {
    sentences.push(text.slice(consumed, pattern.lastIndex));
    consumed = pattern.lastIndex;
  }
  return { sentences, consumed };
}
