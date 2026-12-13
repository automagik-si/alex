import { feedbackFence, speakerGuard, type Cue } from './voiceEcho';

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
type Spoken = { id: number; text: string; seq: AudioSequence; cue?: Cue; done: boolean };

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
  private fence = feedbackFence();
  private pending: string[] = [];
  private active?: Spoken;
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
  private closed = false;
  private muted = false;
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
  ) {
    if (offline) {
      this.local = true;
      hooks.ready(true);
      return;
    }
    const url = new URL('/v1/live', location.href);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    this.ws = new WebSocket(url);
    this.ws.onopen = () =>
      this.send({
        type: 'session.update',
        session: { mode: 'studio.audio.v1', sample_rate: rate, input_sample_rate: rate },
      });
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
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: {
          channelCount: 1,
          echoCancellation: false,
          noiseSuppression: false,
          autoGainControl: false,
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
    if (mic.length !== 400 || ref.length !== 400 || (this.lastEnd && end !== this.lastEnd + 400)) {
      this.fail('Houve uma lacuna na captura.');
      return;
    }
    if (!this.lastEnd) this.origin = (end - 400) / rate;
    this.lastEnd = end;
    const residual = mic.slice();
    const estimate = this.guard(residual, ref);
    const routed = this.echo ? residual : mic;
    this.level = rms(this.sources.size ? ref : routed);
    if (this.review) {
      this.captures.push({ mic, routed, played: ref, echo: this.echo });
      if (this.captures.length > 60 * 30) this.captures.shift();
      while (this.spans.length && this.spans[0].end <= this.captured + 400 - 30 * rate) this.spans.shift();
    }
    this.captured += 400;
    if (!this.offline)
      this.send({
        type: 'input_audio.append',
        offset: this.offset,
        overlap: this.sources.size > 0,
        suppressed: !!estimate?.suppressed,
        audio: btoa(String.fromCharCode(...new Uint8Array(routed.buffer))),
      });
    this.offset += 400;
    if (this.offset % rate === 0)
      this.hooks.event(estimate?.removed && this.echo ? 'Eco subtraído' : 'Microfone', this.captured);
  }

  private receive(event: Record<string, unknown>) {
    if (event.type === 'studio.ready' && event.sample_rate === rate && typeof event.local === 'boolean') {
      window.clearTimeout(this.timer);
      this.local = event.local;
      this.hooks.ready(event.local);
    } else if (event.type === 'studio.started' && this.mic) {
      window.clearTimeout(this.timer);
      this.work!.connect(this.ctx!.destination);
      this.hooks.started(this.mic.getAudioTracks()[0].getSettings());
    } else if (event.epoch !== undefined && event.epoch !== this.epoch) {
      return;
    } else if (event.type === 'error') {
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
      const verdict = this.fence.assess(onset, until, event.text, true, until - 0.56);
      if (verdict !== 'caller') {
        this.hooks.event('Retorno ignorado', this.captured);
        return;
      }
      this.hooks.event('Transcrição', this.captured);
      this.hooks.words(event.text);
    } else if (event.type === 'output_audio.delta' || event.type === 'turn.done') {
      const active = this.active;
      if (!active || event.turn_id !== active.id || event.epoch !== this.epoch) return;
      if (event.type === 'turn.done') {
        active.seq.finish(Number(event.samples));
        active.done = true;
        clearTimeout(this.timer);
        if (!this.sources.size) this.advance();
      } else {
        if (event.sample_rate !== rate || typeof event.audio !== 'string' || active.done) throw new Error();
        const bytes = Uint8Array.from(atob(event.audio), (c) => c.charCodeAt(0));
        const pcm = new Int16Array(bytes.buffer);
        active.seq.accept(Number(event.seq), pcm.length);
        this.schedule(active, pcm);
      }
    }
  }

  private schedule(active: Spoken, pcm: Int16Array) {
    const ctx = this.ctx!;
    if (ctx.state !== 'running') throw new Error('Audio suspended');
    const buffer = ctx.createBuffer(1, pcm.length, rate);
    const data = buffer.getChannelData(0);
    for (let i = 0; i < pcm.length; i++) data[i] = pcm[i] / 32768;
    const source = ctx.createBufferSource();
    source.buffer = buffer;
    source.connect(this.bus!);
    const start = Math.max(this.nextAt, ctx.currentTime + 0.016);
    this.nextAt = start + buffer.duration;
    if (!active.cue) {
      active.cue = { text: active.text, start, end: this.nextAt };
      this.fence.schedule(active.cue);
      this.hooks.playback(active.text);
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
    this.sources.add(source);
    source.onended = () => {
      source.disconnect();
      this.sources.delete(source);
      if (this.active === active && active.done && !this.sources.size) this.advance();
    };
    source.start(start);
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
    this.pending = [];
    for (const source of this.sources) {
      source.onended = null;
      source.stop();
      source.disconnect();
    }
    this.sources.clear();
    this.nextAt = this.level = 0;
  }

  cancel(reset = false) {
    if (!this.active && !reset) return;
    this.clear();
    if (reset) this.offset = this.lastEnd = 0;
    this.epoch++;
    this.send({ type: 'response.cancel', reset_input: reset });
    this.hooks.playback(null);
    this.hooks.event('Interrupção', this.captured);
  }

  mute(muted: boolean) {
    this.muted = muted;
    this.mic?.getTracks().forEach((track) => {
      track.enabled = !muted;
    });
    if (muted) {
      this.cancel(true);
      this.spans = [];
      this.captures = [];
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
    this.work?.disconnect();
    this.work?.port.close();
    this.mic?.getTracks().forEach((track) => track.stop());
    void this.ctx?.close();
    this.ws?.close();
    this.spans = [];
    this.captures = [];
  }
}
