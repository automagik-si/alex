import { doubleTalkDetector, feedbackFence, speakerGuard, type Cue } from './voiceEcho';

const rate = 24_000;
export interface ReviewWindow {
  session: string;
  mode: 'local_check' | 'live';
  take: string;
  filters: { sample: number; echo: boolean }[];
  device: Record<string, boolean | null>;
  cues: {
    turn_id: string;
    cue_id: number;
    epoch: number;
    from_s: number;
    to_s: number;
    status: 'partial' | 'complete';
  }[];
  start: number;
  end: number;
  mic: Int16Array;
  routed: Int16Array;
  played: Int16Array;
}
export interface VoiceHooks {
  ready: (local: boolean) => void;
  started: (settings: MediaTrackSettings) => void;
  failure: (message: string) => void;
  playback: (text: string | null) => void;
  words: (text: string) => void;
  event: (stage: string, sample: number) => void;
  mouthReply?: (text: string, meta?: { expression?: string | null; jobId?: string | null; ack?: boolean }) => void;
  mouthSilence?: () => void;
  brainStarted?: (jobId: string, prompt: string) => void;
  brainTool?: (jobId: string, name: string, status: 'running' | 'done' | 'error') => void;
  brainDelta?: (jobId: string, delta: string) => void;
  brainDone?: (jobId: string, status: string, content: string, error?: string | null) => void;
  tap?: (event: Record<string, unknown>) => void;
}

export interface LiveVoiceOptions {
  mode?: 'studio.audio.v1' | 'studio.voice.v2';
  instructions?: string | null;
  history?: Array<{ role: 'user' | 'assistant'; content: string }>;
}

export class AudioSequence {
  private next = 0;
  private total = 0;
  accept(seq: number, samples: number) {
    if (seq !== this.next || !Number.isInteger(samples) || samples < 1 || samples > 2400) {
      throw new Error('Audio gap');
    }
    this.total += samples;
    this.next++;
  }
  finish(samples: number) {
    if (!this.total || samples !== this.total) throw new Error('Incomplete playback');
  }
}

export function reading(text: string) {
  // Match Studio's trimmed char limit and looks_unspeakable_raw_output before queuing a cue.
  // Rust trim uses Unicode White_Space, which differs from JavaScript trim for NEL and BOM.
  const cue = text.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '');
  if (!cue || Array.from(cue).length > 1200) return false;
  if (cue.startsWith('[') && cue.endsWith(']')) return false;
  if (cue.split('\n').filter((line) => line.includes(' | ')).length >= 2) return false;
  // Studio also skips inline code, links and pipe-prefixed table rows.
  return !/[`{}]|https?:\/\/|^\s*\||\[[^\]]+\]\(/m.test(cue);
}

function rms(pcm: Int16Array) {
  let power = 0;
  for (const sample of pcm) power += sample * sample;
  return Math.min(1, Math.sqrt(power / pcm.length) / 8192);
}

type Hop = { mic: Int16Array; ref: Int16Array; end: number };
type Spoken = { id: number; text: string; seq: AudioSequence; cue?: Cue; done: boolean; pendingSources?: number };

/** Own the devices only between the explicit start gesture and close. */
export class LiveVoice {
  readonly session = crypto.randomUUID();
  private ws?: WebSocket;
  private ctx?: AudioContext;
  private mic?: MediaStream;
  private work?: AudioWorkletNode;
  private bus?: GainNode;
  private sources = new Set<AudioBufferSourceNode>();
  private guard = speakerGuard();
  private doubleTalk = doubleTalkDetector();
  private fence = feedbackFence();
  /** Exact captured sample inside the confirmed near-end double-talk hop (invalidated on resync or consumption). */
  private bargeInSample: number | null = null;
  private studioStarted = false;
  private pending: string[] = [];
  private active?: Spoken;
  private v2Cues = new Map<number, Spoken>();
  private v2Queue: Spoken[] = [];
  private mode: 'studio.audio.v1' | 'studio.voice.v2';
  private replyId?: string;
  private completed: string[] = [];
  private device: ReviewWindow['device'] = {};
  private spans: {
    turn: string;
    cue: Spoken;
    epoch: number;
    start: number;
    end: number;
    complete: boolean;
  }[] = [];
  get hasPending() {
    return !!this.active;
  }
  get completedPrefix() {
    return this.completed.join('').trim();
  }
  beginReply(id: string) {
    this.replyId = id;
    this.completed = [];
  }
  private timer = 0;
  private cueId = 0;
  private epoch = 0;
  private nextAt = 0;
  private playbackTailUntil = 0;
  private closed = false;
  private muted = false;
  private pendingInstructions: string | null = null;
  private offset = 0;
  private origin = 0;
  private lastEnd = 0;
  private captures: { mic: Int16Array; routed: Int16Array; played: Int16Array; echo: boolean }[] = [];
  private review = false;
  private captured = 0;
  private local?: boolean;
  level = 0;
  echo = true;

  constructor(
    private hooks: VoiceHooks,
    private offline = false,
    options?: LiveVoiceOptions,
  ) {
    this.mode = options?.mode ?? 'studio.audio.v1';
    if (offline) {
      this.local = true;
      hooks.ready(true);
      return;
    }
    const url = new URL('/v1/live', location.href);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    this.ws = new WebSocket(url);
    this.ws.onopen = () => {
      const session: Record<string, unknown> = {
        mode: this.mode,
        sample_rate: rate,
        input_sample_rate: rate,
      };
      if (this.mode === 'studio.voice.v2') {
        if (options?.instructions?.trim()) session.instructions = options.instructions.trim();
        if (options?.history?.length) session.history = options.history.slice(-16);
      }
      this.send({ type: 'session.update', session });
    };
    this.ws.onmessage = ({ data }) => {
      if (this.closed) return;
      try {
        this.receive(JSON.parse(data));
      } catch {
        this.fail('Falha no fluxo de áudio.');
      }
    };
    this.ws.onclose = this.ws.onerror = () => this.fail('Conexão com o serviço de voz interrompida.');
    this.timeout(8000);
  }

  updateInstructions(instructions: string | null) {
    if (this.offline || this.closed || this.mode !== 'studio.voice.v2') return;
    const trimmed = instructions?.trim();
    if (!trimmed) return;
    // Queue updates while WebSocket is still CONNECTING or before `studio.started` so
    // early instruction syncs never trigger `send()` failure and tear down the call!
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN || !this.studioStarted) {
      this.pendingInstructions = trimmed;
      return;
    }
    this.pendingInstructions = null;
    this.send({ type: 'session.instructions', instructions: trimmed });
  }

  sendUtterance(text: string, candidateId?: string) {
    if (this.offline || this.closed || this.mode !== 'studio.voice.v2') return;
    const trimmed = text.trim();
    if (!trimmed) return;
    const epoch = this.epoch;
    this.clear();
    const payload: Record<string, unknown> = { type: 'voice.utterance', text: trimmed, epoch };
    if (candidateId) {
      payload.candidate_id = candidateId;
      payload.utterance_id = candidateId;
    } else {
      payload.utterance_id = crypto.randomUUID();
    }
    this.send(payload);
    this.hooks.event('Fala enviada', this.captured);
  }

  private timeout(ms: number) {
    clearTimeout(this.timer);
    this.timer = window.setTimeout(() => this.fail('O serviço de voz não respondeu.'), ms);
  }

  private send(value: object) {
    if (this.closed || !this.ws) return;
    if (this.ws.readyState !== WebSocket.OPEN || this.ws.bufferedAmount > 128_000) {
      this.fail('A transmissão de áudio ficou atrasada.');
      return;
    }
    this.ws.send(JSON.stringify(value));
  }

  async start(allowRemote: boolean, review: boolean) {
    if (this.closed || this.ctx || this.local === undefined || (!this.local && !allowRemote)) return;
    try {
      this.review = review;
      const ctx = (this.ctx = new AudioContext({ sampleRate: rate, latencyHint: 'interactive' }));
      await ctx.resume();
      if (ctx.state !== 'running' || ctx.sampleRate !== rate) throw new Error();
      await ctx.audioWorklet.addModule('/voice-capture.js');
      if (this.closed) return;
      const useBrowserAec = !review;
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          channelCount: 1,
          echoCancellation: useBrowserAec,
          noiseSuppression: useBrowserAec,
          autoGainControl: useBrowserAec,
        },
      });
      if (this.closed) {
        stream.getTracks().forEach((t) => t.stop());
        return;
      }
      this.mic = stream;
      const track = stream.getAudioTracks()[0];
      const settings = track.getSettings();
      this.device = {
        echoCancellation: settings.echoCancellation ?? null,
        autoGainControl: settings.autoGainControl ?? null,
        noiseSuppression: settings.noiseSuppression ?? null,
      };
      track.onended = () => this.fail('O microfone foi desconectado.');
      ctx.onstatechange = () => {
        if (ctx.state !== 'running') this.fail('O dispositivo de áudio foi suspenso.');
      };
      const tap = (this.work = new AudioWorkletNode(ctx, 'alex-voice-capture', {
        numberOfInputs: 2,
        numberOfOutputs: 1,
        outputChannelCount: [1],
      }));
      tap.onprocessorerror = () => this.fail('A captura de áudio parou.');
      const bus = (this.bus = ctx.createGain());
      bus.connect(ctx.destination);
      bus.connect(tap, 0, 1);
      ctx.createMediaStreamSource(stream).connect(tap, 0, 0);
      tap.port.onmessage = (e: MessageEvent<Hop>) => this.hop(e.data);
      if (this.offline) {
        this.receive({ type: 'studio.started' });
        return;
      }
      this.send({ type: 'studio.start', allow_remote: allowRemote });
      this.timeout(6000);
    } catch {
      this.fail('Não foi possível abrir o microfone e a saída de áudio a 24 kHz.');
    }
  }

  private hop({ mic, ref, end }: Hop) {
    if (this.closed || this.muted) return;
    if (mic.length !== 400 || ref.length !== 400) {
      if (this.review) this.fail('Houve uma lacuna na captura.');
      return;
    }
    if (this.lastEnd && end !== this.lastEnd + 400) {
      if (this.review) {
        this.fail('Houve uma lacuna na captura.');
        return;
      }
      // Live call resilience: resync echo guard & sample clock cleanly on AudioWorklet
      // jitter or mute/unmute instead of fatally terminating the voice session.
      this.guard = speakerGuard();
      this.doubleTalk.reset();
      this.bargeInSample = null;
      this.lastEnd = end;
      if (!this.offline) {
        // Server resets its capture offset to 0 on `input_audio.resync`, so anchor `this.origin`
        // directly to the current AudioContext time `(end - 400) / rate` (NOT minus cumulative
        // `this.captured`!) so `this.origin + s_start/rate` stays locked to live playback spans!
        this.offset = 0;
        this.origin = (end - 400) / rate;
        this.send({ type: 'input_audio.resync' });
      } else {
        this.origin = (end - 400) / rate - this.captured / rate;
      }
      this.hooks.event('Ressincronizado', this.captured);
    } else {
      if (!this.lastEnd) {
        this.origin = (end - 400) / rate - (this.offline ? this.captured : this.offset) / rate;
      }
      this.lastEnd = end;
    }
    const residual = mic.slice();
    const estimate = this.guard(residual, ref);
    const routed = this.echo ? residual : mic;
    this.level = rms(this.sources.size ? ref : routed);
    if (this.review) {
      this.captures.push({ mic, routed, played: ref, echo: this.echo });
      if (this.captures.length > 60 * 30) this.captures.shift();
      while (this.spans.length && this.spans[0].end <= this.captured + 400 - 30 * rate) this.spans.shift();
    }
    const now = this.ctx?.currentTime ?? 0;
    const nowMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const playbackActive =
      this.sources.size > 0 || (this.mode === 'studio.voice.v2' && !this.review && now < this.playbackTailUntil);
    let suppressed = !!estimate?.suppressed;
    let vadTriggerSource: 'near_end' | 'self_echo' | 'silence' = suppressed ? 'self_echo' : 'near_end';

    if (this.mode === 'studio.voice.v2' && !this.review) {
      const dt = this.doubleTalk.step({
        residual: routed,
        rendered: ref,
        estimate,
        playbackActive,
        nowMs,
      });
      suppressed = dt.suppressed;
      vadTriggerSource = dt.vadTriggerSource;
      if (dt.bargeIn) {
        const detectedMs = nowMs;
        // Anchor confirmation strictly to an actual confirmed double-talk sample (`this.offset`,
        // inside the confirming hop) so a delayed `[0, onset)` transcript can NEVER consume it!
        this.bargeInSample = this.offset;
        this.clear();
        const stoppedMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
        const canNotifyServer =
          this.offline || !this.ws || (this.studioStarted && this.ws.readyState === WebSocket.OPEN);
        if (canNotifyServer) {
          this.epoch++;
          if (!this.offline) {
            this.send({
              type: 'response.cancel',
              reset_input: false,
              cancel_brain: false,
              barge_in: true,
              barge_in_detected_ms: Math.round(detectedMs),
              local_audio_stopped_ms: Math.round(stoppedMs),
              vad_trigger_source: 'near_end',
            });
          }
        }
        this.hooks.playback(null);
        this.hooks.event('Interrupção por voz', this.captured);
        this.hooks.tap?.({
          type: 'voice.tap.barge_in_local',
          epoch: this.epoch,
          barge_in_detected_ms: Math.round(detectedMs),
          local_audio_stopped_ms: Math.round(stoppedMs),
          vad_trigger_source: 'near_end',
        });
      }
    }
    this.captured += 400;
    if (!this.offline)
      this.send({
        type: 'input_audio.append',
        offset: this.offset,
        overlap: playbackActive,
        suppressed,
        vad_trigger_source: vadTriggerSource,
        audio: btoa(String.fromCharCode(...new Uint8Array(routed.buffer))),
      });
    this.offset += 400;
    if (this.offset % rate === 0)
      this.hooks.event(estimate?.removed && this.echo ? 'Eco subtraído' : 'Microfone', this.captured);
  }

  private receive(event: Record<string, unknown>) {
    if (typeof event.type === 'string' && event.type.startsWith('voice.tap.')) {
      this.hooks.tap?.(event);
      return;
    }
    if (event.type === 'studio.ready' && event.sample_rate === rate && typeof event.local === 'boolean') {
      window.clearTimeout(this.timer);
      this.local = event.local;
      this.hooks.ready(event.local);
    } else if (event.type === 'studio.started') {
      this.studioStarted = true;
      if (
        this.pendingInstructions &&
        !this.offline &&
        this.ws &&
        this.ws.readyState === WebSocket.OPEN
      ) {
        const nextInst = this.pendingInstructions;
        this.pendingInstructions = null;
        this.send({ type: 'session.instructions', instructions: nextInst });
      }
      if (this.mic) {
        window.clearTimeout(this.timer);
        this.work!.connect(this.ctx!.destination);
        this.hooks.started(this.mic.getAudioTracks()[0].getSettings());
      }
    } else if (event.type === 'output_audio.cleared') {
      if (typeof event.epoch === 'number' && event.epoch > this.epoch) {
        this.epoch = event.epoch;
        this.clear();
        this.hooks.playback(null);
      }
      return;
    } else if (event.type === 'brain.started') {
      this.hooks.brainStarted?.(String(event.job_id ?? ''), String(event.prompt ?? ''));
    } else if (event.type === 'brain.tool') {
      const status = event.status === 'done' ? 'done' : event.status === 'error' ? 'error' : 'running';
      this.hooks.brainTool?.(String(event.job_id ?? ''), String(event.name ?? ''), status);
    } else if (event.type === 'brain.delta') {
      this.hooks.brainDelta?.(String(event.job_id ?? ''), String(event.delta ?? ''));
    } else if (event.type === 'brain.done') {
      this.hooks.brainDone?.(
        String(event.job_id ?? ''),
        String(event.status ?? 'completed'),
        String(event.content ?? ''),
        typeof event.error === 'string' ? event.error : null,
      );
    } else if (event.epoch !== undefined && event.epoch !== this.epoch) {
      return;
    } else if (event.type === 'voice.mouth.reply' || event.type === 'voice.mouth.ack') {
      const text = typeof event.text === 'string' ? event.text.trim() : '';
      if (text) {
        this.hooks.mouthReply?.(text, {
          expression: typeof event.expression === 'string' ? event.expression : null,
          jobId: typeof event.job_id === 'string' ? event.job_id : null,
          ack: event.type === 'voice.mouth.ack',
        });
      }
    } else if (event.type === 'voice.mouth.silence') {
      this.hooks.mouthSilence?.();
    } else if (event.type === 'turn.start' && this.mode === 'studio.voice.v2') {
      const id = Number(event.turn_id);
      const text = typeof event.text === 'string' ? event.text : '';
      if (!Number.isInteger(id) || id <= 0) return;
      const cue: Spoken = { id, text, seq: new AudioSequence(), done: false, pendingSources: 0 };
      this.v2Cues.set(id, cue);
      this.v2Queue.push(cue);
      // Do NOT clobber `this.active` if an earlier sentence is still playing; advance cleanly on end!
      if (!this.active) {
        this.active = cue;
      }
      clearTimeout(this.timer);
    } else if (event.type === 'error') {
      if (this.mode === 'studio.voice.v2' && (event.code === 'asr_failed' || event.code === 'mouth_failed' || event.code === 'tts_failed')) {
        // Recoverable per-turn errors in studio.voice.v2 should notify without tearing down the live call.
        this.clear();
        this.hooks.playback(null);
        this.hooks.event('Turno falhou', this.captured);
        return;
      }
      this.fail(
        event.code === 'audio_unconfigured'
          ? 'Voz ou transcrição sem configuração.'
          : event.code === 'asr_failed'
            ? 'A transcrição falhou.'
            : 'O serviço de áudio não concluiu o turno.',
      );
    } else if (event.type === 'input_transcript.added' && !this.muted) {
      if (typeof event.text !== 'string' || !event.text.trim()) return;
      // Acknowledgements are not interruptions and must not arm the feedback-loop guard.
      if (event.overlap && /^(uhum|aham|hum|hmm+)[.!… ]*$/i.test(event.text.trim())) {
        this.hooks.event('Acompanhamento', this.captured);
        return;
      }
      const onset = this.fence.onset(this.origin + Number(event.s_start) / rate + 0.25);
      const until = this.origin + Number(event.s_end) / rate;
      const sStart = Number(event.s_start);
      const sEnd = Number(event.s_end);
      // Server transcript end `s_end` is exclusive (`[s_start, s_end)`): require the confirmed
      // double-talk sample to lie strictly inside the transcript span!
      const bargeInConfirmed =
        this.bargeInSample !== null &&
        Number.isFinite(sStart) &&
        Number.isFinite(sEnd) &&
        sStart <= this.bargeInSample &&
        this.bargeInSample < sEnd;
      const verdict = this.fence.assess(onset, until, event.text, true, until - 0.56, bargeInConfirmed);
      if (bargeInConfirmed) this.bargeInSample = null;
      if (verdict !== 'caller') {
        this.hooks.event('Retorno ignorado', this.captured);
        return;
      }
      this.hooks.event('Transcrição', this.captured);
      if (this.mode === 'studio.voice.v2') {
        const candidateId = typeof event.candidate_id === 'string' ? event.candidate_id : undefined;
        // Local barge-in clears playback locally without speculatively bumping epoch;
        // `sendUtterance` sends `voice.utterance` at the server-matched candidate epoch and
        // the server atomically runs `cancel_mouth` + emits `output_audio.cleared` (E -> E+1).
        if (this.active || this.sources.size > 0) {
          this.clear();
          this.hooks.playback(null);
        }
        this.hooks.words(event.text);
        this.sendUtterance(event.text, candidateId);
      } else {
        this.hooks.words(event.text);
      }
    } else if (event.type === 'output_audio.delta' || event.type === 'turn.done') {
      const cueId = Number(event.turn_id);
      const active = this.mode === 'studio.voice.v2' ? this.v2Cues.get(cueId) : this.active;
      if (!active || cueId !== active.id || event.epoch !== this.epoch) return;
      if (event.type === 'turn.done') {
        active.seq.finish(Number(event.samples));
        active.done = true;
        clearTimeout(this.timer);
        if (this.mode === 'studio.voice.v2') {
          this.completed.push(active.text);
          if (!active.pendingSources) {
            this.finishV2Cue(active);
          }
        } else if (!this.sources.size) {
          this.advance();
        }
      } else {
        if (event.sample_rate !== rate || typeof event.audio !== 'string' || active.done) throw new Error();
        const bytes = Uint8Array.from(atob(event.audio), (c) => c.charCodeAt(0));
        const pcm = new Int16Array(bytes.buffer);
        const seqNum = Number(event.seq);
        active.seq.accept(seqNum, pcm.length);
        this.schedule(active, pcm, seqNum === 0);
      }
    }
  }

  private schedule(active: Spoken, pcm: Int16Array, isFirstChunk = false) {
    const ctx = this.ctx!;
    if (ctx.state !== 'running') throw new Error('Audio suspended');
    const buffer = ctx.createBuffer(1, pcm.length, rate);
    const data = buffer.getChannelData(0);
    for (let i = 0; i < pcm.length; i++) data[i] = pcm[i] / 32768;
    // Apply a subtle 6ms half-cosine fade-in ONLY on the opening chunk of a live v2 cue
    // (never mid-stream, so consecutive 100ms PCM frames remain sample-continuous!).
    if (this.mode === 'studio.voice.v2' && isFirstChunk && pcm.length >= 64) {
      const fade = Math.min(144, Math.floor(pcm.length / 4));
      for (let i = 0; i < fade; i++) {
        data[i] *= 0.5 * (1 - Math.cos((Math.PI * i) / fade));
      }
    }
    const source = ctx.createBufferSource();
    source.buffer = buffer;
    source.connect(this.bus!);
    const leadIn = this.mode === 'studio.voice.v2' && !this.sources.size ? 0.045 : 0.016;
    const start = Math.max(this.nextAt, ctx.currentTime + leadIn);
    this.nextAt = start + buffer.duration;
    if (this.mode === 'studio.voice.v2' && !this.review) {
      // Hold half-duplex echo gate through speaker playback + 300ms room-reverb tail;
      // explicit Interrupt resets `playbackTailUntil` immediately in `clear()`.
      this.playbackTailUntil = Math.max(this.playbackTailUntil, this.nextAt + 0.3);
    }
    if (!active.cue) {
      active.cue = { text: active.text, start, end: this.nextAt };
      this.fence.schedule(active.cue);
      if (this.mode !== 'studio.voice.v2' || this.active === active) {
        this.hooks.playback(active.text);
      }
      this.hooks.event('Saída agendada', this.captured);
    }
    active.cue.end = this.nextAt;
    if (this.review && this.replyId && this.lastEnd) {
      // Map each scheduled buffer to the same sample clock as the worklet tap.
      const from = this.captured + Math.round(start * rate) - this.lastEnd;
      const prior = this.spans.at(-1);
      if (prior && prior.cue === active && prior.end === from) prior.end += pcm.length;
      else
        this.spans.push({
          turn: this.replyId,
          cue: active,
          epoch: this.epoch,
          start: from,
          end: from + pcm.length,
          complete: false,
        });
    }
    if (this.mode === 'studio.voice.v2') {
      active.pendingSources = (active.pendingSources ?? 0) + 1;
    }
    this.sources.add(source);
    source.onended = () => {
      source.disconnect();
      this.sources.delete(source);
      if (this.mode === 'studio.voice.v2') {
        active.pendingSources = Math.max(0, (active.pendingSources ?? 1) - 1);
        if (active.done && active.pendingSources === 0) {
          this.finishV2Cue(active);
        }
      } else if (this.active === active && active.done && !this.sources.size) {
        this.advance();
      }
    };
    source.start(start);
  }

  private finishV2Cue(cue: Spoken) {
    this.v2Cues.delete(cue.id);
    const idx = this.v2Queue.indexOf(cue);
    if (idx !== -1) this.v2Queue.splice(idx, 1);
    if (this.active === cue) {
      const next = this.v2Queue[0];
      this.active = next;
      this.hooks.playback(next?.cue ? next.text : null);
    }
  }

  /** A single, explicitly requested playback, never a live monitor. */
  checkEcho() {
    if (!this.offline || this.muted || this.active || this.closed || !this.captures.length) return;
    const recent = this.captures.slice(-5 * 60);
    const pcm = new Int16Array(recent.length * 400);
    recent.forEach((hop, i) => pcm.set(hop.mic, i * 400));
    this.beginReply('check-' + (this.cueId + 1));
    const active: Spoken = { text: 'Sua gravação', id: ++this.cueId, seq: new AudioSequence(), done: true };
    this.active = active;
    try {
      this.schedule(active, pcm);
    } catch {
      this.fail('A reprodução foi interrompida.');
    }
  }

  say(text: string) {
    if (this.offline || !reading(text) || this.closed || this.muted) return;
    this.pending.push(text);
    if (!this.active) this.advance();
  }

  private advance() {
    if (this.active?.done) {
      this.completed.push(this.active.text);
      for (const span of this.spans) if (span.cue === this.active) span.complete = true;
    }
    const text = this.pending.shift();
    if (!text) {
      this.active = undefined;
      this.hooks.playback(null);
      return;
    }
    this.active = { text, id: ++this.cueId, seq: new AudioSequence(), done: false };
    this.timeout(30_000);
    this.send({ type: 'studio.speak', turn_id: this.cueId, epoch: this.epoch, text });
  }

  private clear() {
    clearTimeout(this.timer);
    if (this.active?.cue && this.ctx)
      this.active.cue.end = Math.min(this.active.cue.end, this.ctx.currentTime);
    if (this.ctx && this.lastEnd) {
      const stop = this.captured + Math.floor(this.ctx.currentTime * rate) - this.lastEnd;
      for (const span of this.spans) if (span.cue === this.active) span.end = Math.min(span.end, stop);
    }
    this.active = undefined;
    this.v2Cues.clear();
    this.v2Queue = [];
    this.pending = [];
    for (const source of this.sources) {
      source.onended = null;
      source.stop();
      source.disconnect();
    }
    this.sources.clear();
    this.nextAt = this.playbackTailUntil = this.level = 0;
  }

  cancel(reset = false, cancelBrain = false, jobId?: string | null) {
    if (!this.active && !this.sources.size && !this.playbackTailUntil && !reset && !cancelBrain) return;
    if (cancelBrain) {
      // Explicit stop-work is gated by exact server `job_id` match AND Studio readiness:
      // never speculatively bump `this.epoch` or send cancel before `studio.started`.
      if (!jobId) return;
      if (!this.offline && (!this.ws || (this.studioStarted && this.ws.readyState === WebSocket.OPEN))) {
        this.send({
          type: 'response.cancel',
          reset_input: reset,
          cancel_brain: true,
          job_id: jobId,
        });
      }
      this.hooks.event('Parada solicitada', this.captured);
      return;
    }
    this.clear();
    if (reset) {
      this.offset = this.lastEnd = 0;
      this.bargeInSample = null;
    }
    const canNotifyServer =
      this.offline || !this.ws || (this.studioStarted && this.ws.readyState === WebSocket.OPEN);
    if (canNotifyServer) {
      // Only advance client epoch once Studio is started and WS is OPEN (matching server `enabled`),
      // preventing epoch desync during CONNECTING or OPEN-before-studio.started!
      this.epoch++;
      if (!this.offline) {
        this.send({
          type: 'response.cancel',
          reset_input: reset,
          cancel_brain: false,
        });
      }
    }
    this.hooks.playback(null);
    this.hooks.event('Interrupção', this.captured);
  }

  mute(muted: boolean) {
    this.muted = muted;
    this.lastEnd = 0;
    this.doubleTalk.reset();
    this.mic?.getTracks().forEach((track) => {
      track.enabled = !muted;
    });
    const tsMs = Date.now();
    this.hooks.tap?.({ type: 'voice.tap.mute_state', muted, ts_ms: tsMs });
    if (muted) {
      this.cancel(true, false);
      this.spans = [];
      this.captures = [];
    } else if (
      !this.offline &&
      this.mode === 'studio.voice.v2' &&
      (!this.ws || (this.studioStarted && this.ws.readyState === WebSocket.OPEN))
    ) {
      this.offset = 0;
      this.send({ type: 'input_audio.resync' });
    }
    if (!this.offline && this.mode === 'studio.voice.v2' && this.ws?.readyState === WebSocket.OPEN) {
      this.send({ type: 'voice.mute_state', muted, ts_ms: tsMs });
    }
  }

  canReplay(turn: string) {
    const start = this.captured - this.captures.length * 400;
    return this.review && this.spans.some((s) => s.turn === turn && s.end > start && s.start < this.captured);
  }

  window(): ReviewWindow | null {
    if (!this.captures.length) return null;
    const size = this.captures.length * 400;
    const track = (key: 'mic' | 'routed' | 'played') => {
      const samples = new Int16Array(size);
      this.captures.forEach((hop, i) => samples.set(hop[key], i * 400));
      return samples;
    };
    const start = this.captured - size;
    const filters: ReviewWindow['filters'] = [];
    this.captures.forEach((hop, i) => {
      if (hop.echo !== filters.at(-1)?.echo) filters.push({ sample: start + i * 400, echo: hop.echo });
    });
    const cues: ReviewWindow['cues'] = this.spans
      .map((span) => ({
        turn_id: span.turn,
        cue_id: span.cue.id,
        epoch: span.epoch,
        from_s: Math.max(start, span.start),
        to_s: Math.min(this.captured, span.end),
        status:
          span.complete && span.start >= start && span.end <= this.captured
            ? ('complete' as const)
            : ('partial' as const),
      }))
      .filter((c) => c.to_s > c.from_s);
    return {
      session: this.session,
      mode: this.offline ? 'local_check' : 'live',
      take: crypto.randomUUID(),
      device: this.device,
      filters,
      cues,
      start,
      end: this.captured,
      mic: track('mic'),
      routed: track('routed'),
      played: track('played'),
    };
  }

  private fail(message: string) {
    if (this.closed) return;
    this.hooks.failure(message);
    this.close();
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.clear();
    this.doubleTalk.reset();
    this.work?.disconnect();
    this.work?.port.close();
    this.mic?.getTracks().forEach((track) => track.stop());
    void this.ctx?.close();
    if (this.ws) {
      const ws = this.ws;
      this.ws = undefined;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      if (ws.readyState === WebSocket.CONNECTING) {
        // Avoid browser console error "WebSocket is closed before the connection is established"
        // when closing during React StrictMode remounts or early teardown.
        ws.onopen = () => {
          try {
            ws.close();
          } catch {
            /* ignore */
          }
        };
      } else {
        ws.onopen = null;
        if (ws.readyState === WebSocket.OPEN) {
          try {
            ws.close();
          } catch {
            /* ignore */
          }
        }
      }
    }
    this.spans = [];
    this.captures = [];
  }
}
