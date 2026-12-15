import { expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { renderToStaticMarkup } from 'react-dom/server';
import { unzipSync, strFromU8 } from 'fflate';
import { InlineOwlBar } from '../src/components/InlineOwlBar';
import { VoiceFeedback } from '../src/components/VoiceFeedback';
import { AudioSequence, LiveVoice, reading, type ReviewWindow } from '../src/lib/liveVoice';
import { doubleTalkDetector, feedbackFence, speakerGuard } from '../src/lib/voiceEcho';
import { buildArchive, replySpan } from '../src/lib/voiceExport';
import { takeSentences } from '../src/lib/speech';

test('capture joins render quanta without sending any microphone audio to the output', () => {
  const hops: any[] = [];
  let processor: any;
  const context = {
    AudioWorkletProcessor: class {
      port = { postMessage: (x: any) => hops.push(x) };
    },
    registerProcessor: (_: string, ctor: any) => (processor = new ctor()),
    currentFrame: 0,
  };
  runInNewContext(readFileSync(new URL('../public/voice-capture.js', import.meta.url), 'utf8'), context);
  for (let i = 0; i < 7; i++) {
    context.currentFrame = i * 128;
    const output = new Float32Array(128);
    processor.process([[new Float32Array(128).fill(0.75)], [new Float32Array(128).fill(-0.25)]], [[output]]);
    expect(output.some(Boolean)).toBe(false);
  }
  expect(hops.map((h) => h.end)).toEqual([400, 800]);
  expect(hops[1].mic[0]).toBe(24576);
  expect(hops[1].ref[0]).toBe(-8192);
});

test('sequencing rejects gaps, duplicates, missing and excess playback', () => {
  const seq = new AudioSequence();
  expect(() => seq.finish(0)).toThrow();
  expect(() => seq.accept(1, 10)).toThrow();
  expect(() => seq.accept(0, 0)).toThrow();
  seq.accept(0, 2400);
  expect(() => seq.accept(0, 2400)).toThrow();
  seq.accept(1, 200);
  expect(() => seq.finish(2400)).toThrow();
  seq.finish(2600);
});

test('a complete sentence is submitted once and code is never read aloud', () => {
  const text = 'Preço de 3.5. Tudo bem? Aqui';
  const first = takeSentences(text, 0);
  expect(first.sentences).toEqual(['Preço de 3.5. ', 'Tudo bem? ']);
  expect(takeSentences(text + ' vai. ', first.consumed).sentences).toEqual(['Aqui vai. ']);
  expect(reading('Olá.')).toBe(true);
  expect(reading('{"id":2}')).toBe(false);
  expect(reading('https://example.com')).toBe(false);
});

test('Studio filters standalone arrays and structured rows without blocking the next sentence', () => {
  for (const text of ['[]', ' [1, 2, 3] \n', '[\n[1], [2]\n]', '\u0085[]', 'A | B\r\n1 | 2', '   ']) {
    expect(reading(text)).toBe(false);
  }
  expect(reading('O item [2] está disponível.')).toBe(true);
  expect(reading('A | B | C')).toBe(true);
  expect(reading('Tudo certo.')).toBe(true);
});

test('Studio counts Unicode characters after trimming just like the server', () => {
  expect(reading(' ' + '🙂'.repeat(1200) + '\n')).toBe(true);
  expect(reading('🙂'.repeat(1201))).toBe(false);
  expect(reading('\ufeff' + 'a'.repeat(1200))).toBe(false);
});

test('feedback guard rejects playback, permits corrections and double-talk barge-in without 1.2s chain drops', () => {
  const f = feedbackFence();
  f.schedule({ text: 'Tudo certo para continuar?', start: 1, end: 4 });
  const check = (t: number, text: string, bargeInConfirmed = false) =>
    f.assess(f.onset(t), t + 0.4, text, true, t, bargeInConfirmed);
  expect(check(2, 'Tudo certo para continuar')).toBe('playback');
  expect(check(2.2, 'Uhum, não, pera.')).toBe('caller');
  // Unrelated caller speech during/after playback is no longer dropped as a 1.2s 'chain'
  expect(check(2.7, 'outra transcrição')).toBe('caller');
  // Confirmed near-end double-talk barge-in is ALWAYS accepted as caller speech
  expect(check(2.1, 'Tudo certo para continuar', true)).toBe('caller');
  expect(check(5.5, 'Tudo certo para continuar')).toBe('caller');
  expect(check(2.3, 'Para!')).toBe('caller');
});

test('echo subtraction preserves the source tap and the untouched mic', () => {
  const guard = speakerGuard();
  const mic = Int16Array.from({ length: 400 }, (_, i) => Math.sin(i * i) * 11000);
  const ref = mic.slice(),
    routed = mic.slice();
  expect(guard(routed, ref)?.removed).toBe(true);
  expect(ref).toEqual(mic);
  expect(routed.some(Boolean)).toBe(false);
});

test('local review never opens a socket, bounds the window, wipes on mute and rejects gaps', () => {
  const failures: string[] = [];
  const call = new LiveVoice(
    {
      ready: (local) => expect(local).toBe(true),
      failure: (m) => failures.push(m),
      started() {},
      playback() {},
      words() {
        throw Error('network');
      },
      event() {},
    },
    true,
  );
  const audio = call as any;
  expect(audio.ws).toBeUndefined();
  audio.review = true;
  const mic = new Int16Array(400),
    ref = mic.slice();
  for (let i = 1; i <= 1801; i++) {
    if (i === 1800) call.echo = false;
    audio.hop({ mic, ref, end: i * 400 });
  }
  expect(call.window()?.start).toBe(400);
  expect(call.window()?.filters).toEqual([
    { sample: 400, echo: true },
    { sample: 719600, echo: false },
  ]);
  call.mute(true);
  expect(call.window()).toBeNull();
  call.mute(false);
  audio.hop({ mic, ref, end: 400 });
  audio.hop({ mic, ref, end: 1200 });
  expect(failures).toHaveLength(1);
  expect(call.window()).toBeNull();
});

test('review contains aligned independently verifiable WAVs and scoped ratings with no reuse', async () => {
  const audio: ReviewWindow = {
    mode: 'live',
    session: 's',
    take: 't',
    start: 400,
    end: 404,
    filters: [{ sample: 400, echo: true }],
    device: {},
    cues: [{ turn_id: 'a', cue_id: 1, epoch: 2, from_s: 401, to_s: 403, status: 'partial' }],
    mic: new Int16Array([0, 3, 2, 1]),
    routed: new Int16Array([0, -7, 2, 1]),
    played: new Int16Array([0, 1, -1, 0]),
  };
  expect(replySpan(audio, 'b')).toBeNull();
  expect(replySpan(audio, 'a')).toEqual({ from_s: 401, to_s: 403, partial: true });
  const files = unzipSync(
    await buildArchive(audio, {
      a: { label: 'Cortou', correction: '' },
      b: { label: 'Erro', correction: 'outside' },
    }),
  );
  const manifest = JSON.parse(strFromU8(files['manifest.jsonl']));
  expect(manifest.ratings).toHaveLength(1);
  expect(manifest.ratings[0].epoch).toBe(2);
  expect(Object.keys(manifest.rights).filter((k) => manifest.rights[k])).toEqual(['local_review']);
  expect(manifest.tracks).toHaveLength(3);
  for (const track of manifest.tracks) {
    const bytes = files[track.file];
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(track.sha256);
    expect(strFromU8(bytes.slice(0, 4))).toBe('RIFF');
    const header = new DataView(bytes.buffer, bytes.byteOffset);
    expect(header.getUint32(24, true)).toBe(24000);
    expect(header.getUint32(40, true)).toBe(8);
  }
  expect(new Int16Array(files['routed.wav'].slice(44).buffer)).toEqual(audio.routed);
  await expect(buildArchive({ ...audio, routed: new Int16Array() }, {})).rejects.toThrow('Unaligned');
});

test('feedback is inline and reserves the one-line correction for faults', () => {
  const render = (label: string) =>
    renderToStaticMarkup(<VoiceFeedback vote={{ label, correction: '' }} change={() => {}} />);
  expect(render('Natural')).not.toContain('<input');
  expect(render('Natural')).toContain('aria-pressed="true"');
  expect(render('Pronúncia')).toContain('Correção opcional');
  expect(render('Erro')).not.toContain('<details');
});

test('an overlapping acknowledgment never eats the following interruption or commits stale ASR', () => {
  const words: string[] = [];
  const voice = new LiveVoice(
    {
      ready() {},
      failure() {},
      started() {},
      playback() {},
      event() {},
      words: (text) => words.push(text),
    },
    true,
  );
  const driver = voice as any;
  driver.fence.schedule({ text: 'Tudo certo para continuar?', start: 1, end: 4 });
  const incoming = (text: string) =>
    driver.receive({
      type: 'input_transcript.added',
      epoch: 0,
      s_start: 24000,
      s_end: 60000,
      overlap: true,
      text,
    });
  incoming('Tudo certo para continuar');
  incoming('Uhum.');
  incoming('Uhum, não, pera.');
  voice.cancel(true);
  incoming('Chegou tarde.');
  expect(words).toEqual(['Uhum, não, pera.']);
  voice.close();
});

test('completed synthesis cannot establish playback; stopping drops the queued suffix and late audio', () => {
  const voice = new LiveVoice(
    { ready() {}, failure() {}, started() {}, playback() {}, event() {}, words() {} },
    true,
  );
  const driver = voice as any;
  voice.beginReply('reply');
  let scheduled = 0,
    stopped = 0;
  driver.ctx = {
    currentTime: 0,
    state: 'running',
    close() {},
    createBuffer: () => ({ duration: 0.1, getChannelData: () => new Float32Array(2400) }),
    createBufferSource: () => ({
      connect() {},
      disconnect() {},
      start() {
        scheduled++;
      },
      stop() {
        stopped++;
      },
    }),
  };
  const chunk = (id: number, text: string) => {
    driver.active = { text, id, seq: new AudioSequence(), done: false };
    driver.receive({
      type: 'output_audio.delta',
      epoch: 0,
      turn_id: id,
      sample_rate: 24000,
      audio: btoa('aa'),
      seq: 0,
    });
    driver.receive({ type: 'turn.done', epoch: 0, turn_id: id, samples: 1 });
  };
  chunk(1, 'Primeira. ');
  expect(voice.completedPrefix).toBe('');
  [...driver.sources][0].onended();
  chunk(2, 'Segunda.');
  driver.pending.push('Terceira.');
  voice.cancel();
  driver.receive({
    type: 'output_audio.delta',
    epoch: 0,
    turn_id: 2,
    sample_rate: 24000,
    audio: btoa('aa'),
    seq: 1,
  });
  expect([voice.completedPrefix, stopped, scheduled, driver.pending.length]).toEqual(['Primeira.', 1, 2, 0]);
  voice.close();
});

test('live call resyncs cleanly on mute/unmute and AudioWorklet hop gaps without failing', () => {
  const failures: string[] = [];
  const events: string[] = [];
  const call = new LiveVoice(
    {
      ready() {},
      failure: (m) => failures.push(m),
      started() {},
      playback() {},
      words() {},
      event: (stage) => events.push(stage),
    },
    true,
    { mode: 'studio.voice.v2' },
  );
  const driver = call as any;
  const mic = new Int16Array(400);
  const ref = new Int16Array(400);
  // Normal hops
  driver.hop({ mic, ref, end: 400 });
  driver.hop({ mic, ref, end: 800 });
  // Simulate 16ms Chrome AudioWorklet jitter / dropped hop (800 -> 1600)
  driver.hop({ mic, ref, end: 1600 });
  // Simulate mute -> unmute with advancing worklet frame clock
  call.mute(true);
  call.mute(false);
  driver.hop({ mic, ref, end: 4400 });
  driver.hop({ mic, ref, end: 4800 });
  expect(failures).toHaveLength(0);
  expect(events).toContain('Ressincronizado');
  call.close();
});

test('studio.voice.v2 handles server-pushed Mouth/Brain events and separates barge-in from stop-work', () => {
  const sent: any[] = [];
  const mouthReplies: string[] = [];
  const brainEvents: string[] = [];
  const call = new LiveVoice(
    {
      ready() {},
      failure() {},
      started() {},
      playback() {},
      words() {},
      event() {},
      mouthReply: (text, meta) => mouthReplies.push(`${meta?.ack ? 'ack:' : ''}${text}`),
      brainStarted: (id) => brainEvents.push(`start:${id}`),
      brainTool: (id, name, status) => brainEvents.push(`tool:${id}:${name}:${status}`),
      brainDelta: (id, delta) => brainEvents.push(`delta:${id}:${delta}`),
      brainDone: (id, status) => brainEvents.push(`done:${id}:${status}`),
    },
    true,
    { mode: 'studio.voice.v2' },
  );
  const driver = call as any;
  driver.offline = false;
  driver.ws = {
    readyState: 1,
    bufferedAmount: 0,
    send: (raw: string) => sent.push(JSON.parse(raw)),
    close() {},
  };
  (globalThis as any).WebSocket = { OPEN: 1 };
  driver.ctx = {
    currentTime: 0,
    state: 'running',
    close() {},
    createBuffer: () => ({ duration: 0.1, getChannelData: () => new Float32Array(2400) }),
    createBufferSource: () => ({ connect() {}, disconnect() {}, start() {}, stop() {} }),
  };

  driver.receive({ type: 'studio.started' });
  driver.receive({ type: 'brain.started', job_id: 'j1', prompt: 'inspect' });
  driver.receive({ type: 'voice.mouth.ack', epoch: 0, job_id: 'j1', text: 'Já estou olhando.' });
  driver.receive({ type: 'turn.start', epoch: 0, turn_id: 1, text: 'Já estou olhando.' });
  driver.receive({ type: 'output_audio.delta', epoch: 0, turn_id: 1, sample_rate: 24000, audio: btoa('aa'), seq: 0 });
  driver.receive({ type: 'turn.done', epoch: 0, turn_id: 1, samples: 1 });

  // Local barge-in cancels Mouth ONLY (`cancel_brain: false`)
  call.cancel(false, false);
  expect(sent.at(-1)).toEqual({ type: 'response.cancel', reset_input: false, cancel_brain: false });

  // Brain continues streaming redacted tool progress & result
  driver.receive({ type: 'brain.tool', job_id: 'j1', name: 'git_status', status: 'running' });
  driver.receive({ type: 'brain.tool', job_id: 'j1', name: 'git_status', status: 'done' });
  driver.receive({ type: 'brain.delta', job_id: 'j1', delta: 'Clean.' });
  driver.receive({ type: 'brain.done', job_id: 'j1', status: 'completed', content: 'Clean.' });

  // Explicit stop-work without job_id MUST be ignored (no wildcard cancel, no epoch bump)
  const sentBeforeBlankStop = sent.length;
  call.cancel(false, true);
  expect(sent.length).toBe(sentBeforeBlankStop);

  // Explicit stop-work WITH job_id sends scoped `cancel_brain: true` WITHOUT speculative epoch bump
  const epochBeforeStop = driver.epoch;
  call.cancel(false, true, 'j1');
  expect(sent.at(-1)).toEqual({ type: 'response.cancel', reset_input: false, cancel_brain: true, job_id: 'j1' });
  expect(driver.epoch).toBe(epochBeforeStop);

  // Server confirmation via `output_audio.cleared` advances client epoch cleanly
  driver.receive({ type: 'output_audio.cleared', epoch: epochBeforeStop + 1, turn_id: 1 });
  expect(driver.epoch).toBe(epochBeforeStop + 1);

  // Barge-in on `input_transcript.added` during active playback sends `voice.utterance` at
  // the server-matched candidate epoch (never pre-bumping epoch before sendUtterance!)
  driver.receive({ type: 'turn.start', epoch: driver.epoch, turn_id: 2, text: 'Ainda falando.' });
  const bargeEpoch = driver.epoch;
  driver.receive({
    type: 'input_transcript.added',
    candidate_id: 'cand-barge-1',
    text: 'Pode parar e olhar isso.',
    epoch: bargeEpoch,
    s_start: 0,
    s_end: 24000,
    overlap: false,
  });
  expect(sent.at(-1)).toEqual({
    type: 'voice.utterance',
    text: 'Pode parar e olhar isso.',
    epoch: bargeEpoch,
    candidate_id: 'cand-barge-1',
    utterance_id: 'cand-barge-1',
  });
  expect(mouthReplies).toEqual(['ack:Já estou olhando.']);
  expect(brainEvents).toEqual([
    'start:j1',
    'tool:j1:git_status:running',
    'tool:j1:git_status:done',
    'delta:j1:Clean.',
    'done:j1:completed',
  ]);
  call.close();
});

test('InlineOwlBar renders minimal single-screen live controls without pre-call or rating bureaucracy', () => {
  const html = renderToStaticMarkup(
    <InlineOwlBar
      identityName="Alex"
      voice={{
        open: true,
        status: 'live',
        phase: 'speaking',
        muted: false,
        spoken: 'Estou acompanhando.',
        brainRunning: true,
        error: null,
        barRef: { current: null },
        start() {},
        end() {},
        retry() {},
        toggleMute() {},
        interrupt() {},
        stopBrain() {},
      }}
    />,
  );
  expect(html).toContain('Silenciar');
  expect(html).toContain('Interromper');
  expect(html).toContain('Parar tarefa');
  expect(html).toContain('Encerrar');
  expect(html).not.toContain('Testar microfone');
  expect(html).not.toContain('Guardar os últimos 30');
  expect(html).not.toContain('Microfone fechado');
});

test('studio.voice.v2 multi-sentence queue preserves active caption and drains v2Cues cleanly', () => {
  const captions: Array<string | null> = [];
  const call = new LiveVoice(
    {
      ready() {},
      failure() {},
      started() {},
      playback: (text) => captions.push(text),
      words() {},
      event() {},
    },
    true,
    { mode: 'studio.voice.v2' },
  );
  const driver = call as any;
  const sources: Array<{ onended: (() => void) | null }> = [];
  driver.ctx = {
    currentTime: 0,
    state: 'running',
    close() {},
    createBuffer: () => ({ duration: 0.1, getChannelData: () => new Float32Array(2400) }),
    createBufferSource: () => {
      const s = { onended: null as (() => void) | null, connect() {}, disconnect() {}, start() {}, stop() {} };
      sources.push(s);
      return s;
    },
  };

  driver.receive({ type: 'turn.start', epoch: 0, turn_id: 1, text: 'Primeira frase.' });
  driver.receive({ type: 'output_audio.delta', epoch: 0, turn_id: 1, sample_rate: 24000, audio: btoa('aa'), seq: 0 });
  driver.receive({ type: 'turn.done', epoch: 0, turn_id: 1, samples: 1 });

  // Prefetched sentence 2 arrives while sentence 1 is still playing — must NOT overwrite caption!
  driver.receive({ type: 'turn.start', epoch: 0, turn_id: 2, text: 'Segunda frase.' });
  driver.receive({ type: 'output_audio.delta', epoch: 0, turn_id: 2, sample_rate: 24000, audio: btoa('aa'), seq: 0 });
  driver.receive({ type: 'turn.done', epoch: 0, turn_id: 2, samples: 1 });
  expect(captions).toEqual(['Primeira frase.']);

  // Sentence 1 finishes -> cleanly advances caption to Sentence 2 and removes cue 1 from v2Cues!
  sources[0].onended?.();
  expect(captions).toEqual(['Primeira frase.', 'Segunda frase.']);
  expect(driver.v2Cues.size).toBe(1);

  // Sentence 2 finishes -> drains queue & clears caption!
  sources[1].onended?.();
  expect(captions).toEqual(['Primeira frase.', 'Segunda frase.', null]);
  expect(driver.v2Cues.size).toBe(0);
  call.close();
});

test('studio.voice.v2 enforces half-duplex playback echo gate + 300ms tail and releases on explicit interrupt', () => {
  const sent: Array<Record<string, unknown>> = [];
  const call = new LiveVoice(
    {
      ready() {},
      failure() {},
      started() {},
      playback() {},
      words() {},
      event() {},
    },
    true,
    { mode: 'studio.voice.v2' },
  );
  const driver = call as any;
  driver.offline = false;
  driver.send = (v: Record<string, unknown>) => sent.push(v);
  let nowSec = 1.0;
  const sources: Array<{ onended: (() => void) | null }> = [];
  driver.ctx = {
    get currentTime() {
      return nowSec;
    },
    state: 'running',
    close() {},
    createBuffer: () => ({ duration: 0.2, getChannelData: () => new Float32Array(4800) }),
    createBufferSource: () => {
      const s = { onended: null as (() => void) | null, connect() {}, disconnect() {}, start() {}, stop() {} };
      sources.push(s);
      return s;
    },
  };

  // Schedule a 200ms cue at t=1.0 -> plays 1.045..1.245, echo tail holds until 1.545s.
  driver.receive({ type: 'turn.start', epoch: 0, turn_id: 1, text: 'Olá!' });
  driver.receive({ type: 'output_audio.delta', epoch: 0, turn_id: 1, sample_rate: 24000, audio: btoa('aa'), seq: 0 });
  driver.receive({ type: 'turn.done', epoch: 0, turn_id: 1, samples: 1 });

  const mic = new Int16Array(400);
  const ref = new Int16Array(400);
  // During active playback: suppressed MUST be true!
  driver.hop({ mic, ref, end: 400 });
  expect(sent.at(-1)?.suppressed).toBe(true);
  expect(sent.at(-1)?.overlap).toBe(true);

  // Immediately after audio finishes (t=1.30s, inside 300ms tail): suppressed MUST stay true!
  sources[0].onended?.();
  nowSec = 1.3;
  driver.hop({ mic, ref, end: 800 });
  expect(sent.at(-1)?.suppressed).toBe(true);

  // Explicit Interrupt clears tail immediately -> next hop is unsuppressed!
  call.cancel(false, false);
  driver.hop({ mic, ref, end: 1200 });
  expect(sent.at(-1)?.suppressed).toBe(false);
  expect(sent.at(-1)?.overlap).toBe(false);

  call.close();
});

test('DoubleTalkDetector achieves 0/20 self-echo triggers and <300ms immediate local barge-in on near-end speech', () => {
  const sent: Array<Record<string, unknown>> = [];
  const taps: Array<Record<string, unknown>> = [];
  const playbacks: Array<string | null> = [];
  const call = new LiveVoice(
    {
      ready() {},
      failure() {},
      started() {},
      playback: (t) => playbacks.push(t),
      words() {},
      event() {},
      tap: (ev) => taps.push(ev),
    },
    true,
    { mode: 'studio.voice.v2' },
  );
  const driver = call as any;
  driver.offline = false;
  driver.send = (v: Record<string, unknown>) => sent.push(v);
  let stoppedCount = 0;
  driver.ctx = {
    currentTime: 1.0,
    state: 'running',
    close() {},
    createBuffer: () => ({ duration: 0.5, getChannelData: () => new Float32Array(12000) }),
    createBufferSource: () => ({
      onended: null,
      connect() {},
      disconnect() {},
      start() {},
      stop() {
        stoppedCount++;
      },
    }),
  };

  driver.receive({ type: 'turn.start', epoch: 0, turn_id: 1, text: 'Falando uma resposta longa.' });
  driver.receive({ type: 'output_audio.delta', epoch: 0, turn_id: 1, sample_rate: 24000, audio: btoa('aa'), seq: 0 });

  // 1. 20 correlated self-echo hops during playback -> 0/20 false barge-in triggers!
  let end = 400;
  for (let i = 0; i < 20; i++) {
    const ref = Int16Array.from({ length: 400 }, (_, j) => Math.round(Math.sin((i * 400 + j) * 0.13) * 9000));
    const mic = Int16Array.from({ length: 400 }, (_, j) => Math.round(ref[j] * 0.45));
    driver.hop({ mic, ref, end });
    end += 400;
  }
  expect(stoppedCount).toBe(0);
  expect(sent.filter((m) => m.type === 'response.cancel').length).toBe(0);
  expect(sent.every((m) => m.type !== 'input_audio.append' || m.suppressed === true)).toBe(true);

  // 2. Near-end human speech (uncorrelated, strong energy above echo floor) for 4 hops (~67ms):
  //    MUST stop local playback immediately (<300ms) and send response.cancel(cancel_brain:false)!
  const dtStandalone = doubleTalkDetector();
  expect(dtStandalone).toBeTruthy();
  for (let i = 0; i < 4; i++) {
    const ref = Int16Array.from({ length: 400 }, (_, j) => Math.round(Math.sin((i * 400 + j) * 0.09) * 3000));
    const mic = Int16Array.from({ length: 400 }, (_, j) =>
      Math.round(Math.cos((i * 400 + j) * 0.37 + j * 0.01) * 14000),
    );
    driver.hop({ mic, ref, end });
    end += 400;
  }
  expect(stoppedCount).toBe(1);
  const cancelMsg = sent.find((m) => m.type === 'response.cancel');
  expect(cancelMsg).toBeTruthy();
  expect(cancelMsg?.cancel_brain).toBe(false);
  expect(cancelMsg?.barge_in).toBe(true);
  expect(cancelMsg?.vad_trigger_source).toBe('near_end');
  const localTap = taps.find((t) => t.type === 'voice.tap.barge_in_local');
  expect(localTap).toBeTruthy();
  expect(Number(localTap!.local_audio_stopped_ms) - Number(localTap!.barge_in_detected_ms)).toBeLessThan(100);
  expect(playbacks.at(-1)).toBeNull();
  call.close();
});

test('LiveVoice close() on CONNECTING WebSocket defers close cleanly without error and mute emits tap', () => {
  const failures: string[] = [];
  const taps: Array<Record<string, unknown>> = [];
  const call = new LiveVoice(
    {
      ready() {},
      failure: (m) => failures.push(m),
      started() {},
      playback() {},
      words() {},
      event() {},
      tap: (ev) => taps.push(ev),
    },
    true,
    { mode: 'studio.voice.v2' },
  );
  const driver = call as any;
  let closedEarly = false;
  let closedOnOpen = false;
  const sentFrames: Array<Record<string, unknown>> = [];
  const fakeWs: any = {
    readyState: 0, // WebSocket.CONNECTING
    bufferedAmount: 0,
    onopen: null,
    onmessage: null,
    onerror: null,
    onclose: null,
    send(raw: string) {
      sentFrames.push(JSON.parse(raw));
    },
    close() {
      if (this.readyState === 0) closedEarly = true;
      else closedOnOpen = true;
    },
  };
  (globalThis as any).WebSocket = { CONNECTING: 0, OPEN: 1 };
  driver.offline = false;
  driver.ws = fakeWs;

  call.mute(true);
  expect(taps.some((t) => t.type === 'voice.tap.mute_state' && t.muted === true)).toBe(true);
  // 1) CONNECTING mute MUST NOT advance client epoch or send response.cancel!
  expect(driver.epoch).toBe(0);
  expect(sentFrames.length).toBe(0);

  // 2) OPEN before `studio.started` MUST ALSO NOT advance client epoch or send response.cancel (incl. stop-work)!
  call.mute(false);
  fakeWs.readyState = 1; // WebSocket.OPEN (before studio.started)
  call.mute(true);
  call.cancel(false, true, 'j-early');
  expect(driver.epoch).toBe(0);
  expect(sentFrames.some((f) => f.type === 'response.cancel')).toBe(false);
  expect(sentFrames.some((f) => f.type === 'input_audio.resync')).toBe(false);

  // 3) Once `studio.started` arrives, mute cleanly advances epoch in lockstep with server!
  call.mute(false);
  driver.receive({ type: 'studio.started' });
  call.mute(true);
  expect(driver.epoch).toBe(1);
  expect(sentFrames.some((f) => f.type === 'response.cancel')).toBe(true);

  fakeWs.readyState = 0; // test deferred close on CONNECTING too
  call.close();
  expect(closedEarly).toBe(false);
  expect(failures).toEqual([]);
  // When handshake finishes later, deferred onopen closes it cleanly
  fakeWs.readyState = 1;
  fakeWs.onopen?.();
  expect(closedOnOpen).toBe(true);
});

test('DoubleTalkDetector triggers 20/20 <300ms on -22dBFS caller mixed with 5% render echo and 0/20 on echo-only', () => {
  let mixedFired = 0;
  let maxLatencyMs = 0;
  for (let offset = 0; offset < 20; offset++) {
    const guard = speakerGuard();
    const dt = doubleTalkDetector();
    // 10 hops (~167ms) of loud render (-12 dBFS) with 5% acoustic echo only -> MUST NOT fire!
    for (let h = 0; h < 10; h++) {
      const ref = Int16Array.from({ length: 400 }, (_, j) =>
        Math.round(Math.sin((h * 400 + j + offset * 37) * 0.11) * 11500),
      );
      const mic = Int16Array.from({ length: 400 }, (_, j) => Math.round(ref[j] * 0.05));
      const res = mic.slice();
      const est = guard(res, ref);
      const dec = dt.step({ residual: res, rendered: ref, estimate: est, playbackActive: true, nowMs: h * 16.67 });
      expect(dec.bargeIn).toBe(false);
    }
    // Caller speaks crisp -22 dBFS voice mixed with 5% echo across up to 12 hops (200ms < 300ms)!
    for (let h = 0; h < 12; h++) {
      const ref = Int16Array.from({ length: 400 }, (_, j) =>
        Math.round(Math.sin(((10 + h) * 400 + j + offset * 37) * 0.11) * 11500),
      );
      // Simulated voiced caller burst around -22 dBFS (~2600 RMS)
      const caller = Int16Array.from({ length: 400 }, (_, j) =>
        Math.round(
          (Math.sin((h * 400 + j + offset * 13) * 0.043) + 0.5 * Math.cos((h * 400 + j) * 0.19)) * 2500,
        ),
      );
      const mic = Int16Array.from({ length: 400 }, (_, j) =>
        Math.max(-32768, Math.min(32767, Math.round(ref[j] * 0.05) + caller[j])),
      );
      const res = mic.slice();
      const est = guard(res, ref);
      const dec = dt.step({
        residual: res,
        rendered: ref,
        estimate: est,
        playbackActive: true,
        nowMs: (10 + h) * 16.67,
      });
      if (dec.bargeIn) {
        mixedFired++;
        const latencyMs = (h + 1) * 16.67;
        if (latencyMs > maxLatencyMs) maxLatencyMs = latencyMs;
        break;
      }
    }
  }
  expect(mixedFired).toBe(20);
  expect(maxLatencyMs).toBeLessThan(300);
});

test('stale pre-barge-in transcript at onset boundary does not consume hop-confirmed barge-in bypass', () => {
  const words: string[] = [];
  const call = new LiveVoice(
    {
      ready() {},
      failure() {},
      started() {},
      playback() {},
      words: (w) => words.push(w),
      event() {},
    },
    true,
    { mode: 'studio.voice.v2' },
  );
  const driver = call as any;
  driver.offline = false;
  driver.send = () => {};
  driver.origin = 0;
  driver.ctx = { currentTime: 2.0, close() {} };
  driver.sources.add({ stop() {}, disconnect() {}, onended: null });
  // Schedule playback cue from 0..4s matching the text
  driver.fence.schedule({ text: 'Pode continuar falando', start: 0, end: 4 });

  // Drive real `hop()` calls: 10 echo-only hops calibrating floor, then 3 caller double-talk hops
  // starting at sample offset 48,000 -> confirmed sample lands strictly inside `[48000, 64000)`!
  driver.offset = 44000;
  driver.lastEnd = 44000;
  for (let h = 0; h < 10; h++) {
    const ref = Int16Array.from({ length: 400 }, (_, j) => Math.round(Math.sin((h * 400 + j) * 0.11) * 11500));
    const mic = Int16Array.from({ length: 400 }, (_, j) => Math.round(ref[j] * 0.05));
    driver.hop({ mic, ref, end: 44000 + (h + 1) * 400 });
  }
  expect(driver.offset).toBe(48000);
  for (let h = 0; h < 3; h++) {
    const ref = Int16Array.from({ length: 400 }, (_, j) => Math.round(Math.sin(((10 + h) * 400 + j) * 0.11) * 11500));
    const caller = Int16Array.from({ length: 400 }, (_, j) =>
      Math.round((Math.sin((h * 400 + j) * 0.043) + 0.5 * Math.cos((h * 400 + j) * 0.19)) * 2600),
    );
    const mic = Int16Array.from({ length: 400 }, (_, j) =>
      Math.max(-32768, Math.min(32767, Math.round(ref[j] * 0.05) + caller[j])),
    );
    driver.hop({ mic, ref, end: 48000 + (h + 1) * 400 });
  }
  expect(driver.bargeInSample).toBe(48800);

  // 1. Stale pre-barge-in transcript `[0, 48000)` right at onset boundary MUST NOT consume bypass!
  driver.receive({
    type: 'input_transcript.added',
    candidate_id: 'cand-stale-boundary',
    text: 'Pode continuar falando',
    epoch: driver.epoch,
    s_start: 0,
    s_end: 48000,
    overlap: true,
  });
  expect(words).toEqual([]);
  expect(driver.bargeInSample).toBe(48800);

  // 2. Real post-barge-in transcript `[48000, 64000)` containing confirmed sample 48800 uses & consumes it!
  driver.receive({
    type: 'input_transcript.added',
    candidate_id: 'cand-real',
    text: 'Pode continuar falando',
    epoch: driver.epoch,
    s_start: 48000,
    s_end: 64000,
    overlap: true,
  });
  expect(words).toEqual(['Pode continuar falando']);
  expect(driver.bargeInSample).toBeNull();
  call.close();
});

test('R5 regressions: 45% render coupling still triggers 20/20 -22dBFS barge-ins (0/20 echo-only), CONNECTING updateInstructions defers cleanly, and resync keeps feedback clock locked', () => {
  // 1. HIGH 3: -22 dBFS caller with 45% render coupling MUST trigger 20/20 barge-ins AND 0/20 echo-only!
  let highCouplingBargeIns = 0;
  let highCouplingEchoFalse = 0;
  for (let trial = 0; trial < 20; trial++) {
    const guard1 = speakerGuard();
    const dt1 = doubleTalkDetector();
    let fired = false;
    for (let h = 0; h < 24; h++) {
      const ref = Int16Array.from({ length: 400 }, (_, j) =>
        Math.round(Math.sin((trial * 17 + h * 400 + j) * 0.11) * 11500),
      );
      const caller =
        h >= 12
          ? Int16Array.from({ length: 400 }, (_, j) =>
              Math.round(
                (Math.sin((h * 400 + j) * 0.043 + trial) + 0.5 * Math.cos((h * 400 + j) * 0.19)) * 2600,
              ),
            )
          : new Int16Array(400);
      const mic = Int16Array.from({ length: 400 }, (_, j) =>
        Math.max(-32768, Math.min(32767, Math.round(ref[j] * 0.45) + caller[j])),
      );
      const residual = mic.slice();
      const estimate = guard1(residual, ref);
      const dec = dt1.step({ residual, rendered: ref, estimate, playbackActive: true, nowMs: h * 16.67 });
      if (h < 12 && dec.bargeIn) highCouplingEchoFalse++;
      if (h >= 12 && dec.bargeIn) {
        fired = true;
        break;
      }
    }
    if (fired) highCouplingBargeIns++;
  }
  expect(highCouplingEchoFalse).toBe(0);
  expect(highCouplingBargeIns).toBe(20);

  // 2. HIGH 4a: updateInstructions() during CONNECTING MUST queue & flush on studio.started without failing!
  const failures: string[] = [];
  const words: string[] = [];
  const sent: Array<Record<string, unknown>> = [];
  const call = new LiveVoice(
    {
      ready() {},
      failure: (m) => failures.push(m),
      started() {},
      playback() {},
      words: (w) => words.push(w),
      event() {},
    },
    true,
    { mode: 'studio.voice.v2' },
  );
  const driver = call as any;
  (globalThis as any).WebSocket = { CONNECTING: 0, OPEN: 1 };
  driver.offline = false;
  driver.ws = {
    readyState: 0, // CONNECTING
    bufferedAmount: 0,
    send(raw: string) {
      sent.push(JSON.parse(raw));
    },
    close() {},
  };
  call.updateInstructions('Fale em português claro.');
  expect(failures).toEqual([]);
  expect(sent.length).toBe(0);

  driver.ws.readyState = 1; // OPEN
  driver.receive({ type: 'studio.started' });
  expect(sent.some((m) => m.type === 'session.instructions' && m.instructions === 'Fale em português claro.')).toBe(true);

  // 3. HIGH 4b: After capture resync, `this.origin` MUST anchor to `(end - 400) / rate` (server offset=0),
  //    NOT subtract cumulative `this.captured`, so playback audio stays rejected by `this.fence`!
  driver.ctx = { currentTime: 10.0, close() {} };
  driver.captured = 10 * 24000; // 10 seconds previously captured!
  driver.offset = 10 * 24000;
  driver.lastEnd = 10 * 24000;
  // Trigger a resync gap at AudioContext t=12s (end = 12 * 24000 + 400)
  const silence = new Int16Array(400);
  driver.hop({ mic: silence, ref: silence, end: 12 * 24000 + 400 });
  expect(driver.offset).toBe(400);
  expect(driver.origin).toBeCloseTo(12.0, 2);

  // Playback cue scheduled at t=12.0..15.0s; server returns transcript spanning [0, 24000) (= t=12.0..13.0s)
  driver.fence.schedule({ text: 'Vou verificar agora mesmo', start: 12.0, end: 15.0 });
  driver.receive({
    type: 'input_transcript.added',
    candidate_id: 'cand-echo-post-resync',
    text: 'Vou verificar agora mesmo',
    epoch: driver.epoch,
    s_start: 0,
    s_end: 24000,
    overlap: true,
  });
  expect(words).toEqual([]);
  call.close();
});

test('R6 doubleTalkDetector catches -3 dB quiet near-end barge-in (<100ms) with 0/20 pure-echo false triggers', () => {
  // Pure echo trials (rho >= 0.96, cancelled residual around -72..-58 dBFS): MUST produce 0/20 triggers.
  let echoFalse = 0;
  for (let trial = 0; trial < 20; trial++) {
    const dt = doubleTalkDetector();
    const render = new Int16Array(400).fill(3200); // ~ -20 dBFS render
    const cancelledResidual = new Int16Array(400);
    for (let i = 0; i < 400; i++) {
      cancelledResidual[i] = Math.round(Math.sin(i * 0.2 + trial) * 16); // ~ -69 dBFS
    }
    for (let h = 0; h < 20; h++) {
      const d = dt.step({
        residual: cancelledResidual,
        rendered: render,
        estimate: { correlation: 0.985, suppressed: true, removed: true },
        playbackActive: true,
        nowMs: h * 16.67,
      });
      if (d.bargeIn) {
        echoFalse++;
        break;
      }
    }
  }
  expect(echoFalse).toBe(0);

  // Quiet -3 dB double-talk trials (-42 dBFS residual over -74 dBFS cancelled echo):
  // MUST trigger 20/20 within 3 hops (~50 ms) without floor poisoning!
  let triggers = 0;
  for (let trial = 0; trial < 20; trial++) {
    const dt = doubleTalkDetector();
    const render = new Int16Array(400).fill(3200);
    const echoOnly = new Int16Array(400).fill(8); // ~ -72 dBFS
    const quietNearEnd = new Int16Array(400);
    for (let i = 0; i < 400; i++) {
      quietNearEnd[i] = Math.round(Math.sin(i * 0.13 + trial) * 360); // ~ -42 dBFS
    }
    // Warm up 6 hops on pure echo
    for (let h = 0; h < 6; h++) {
      const d = dt.step({
        residual: echoOnly,
        rendered: render,
        estimate: { correlation: 0.99, suppressed: true, removed: true },
        playbackActive: true,
        nowMs: h * 16.67,
      });
      expect(d.bargeIn).toBe(false);
    }
    // Inject quiet -3 dB double-talk (rho drops to ~0.82)
    let hitHop = -1;
    for (let h = 6; h < 16; h++) {
      const d = dt.step({
        residual: quietNearEnd,
        rendered: render,
        estimate: { correlation: 0.82, suppressed: true, removed: true },
        playbackActive: true,
        nowMs: h * 16.67,
      });
      if (d.bargeIn) {
        hitHop = h - 6;
        triggers++;
        break;
      }
    }
    expect(hitHop).toBeGreaterThanOrEqual(0);
    expect(hitHop).toBeLessThanOrEqual(3);
  }
  expect(triggers).toBe(20);

  // R7: Real `speakerGuard()` at 45% render coupling with loud render peaks (32000 & 11500)
  // MUST trigger 20/20 on BOTH -22 dBFS and -32 dBFS callers and 0/20 on pure echo!
  for (const [renderPeak, callerPeak] of [
    [32000, 3600], // ~ -22 dBFS near-end against full-scale 45% render
    [11500, 1150], // ~ -32 dBFS near-end against moderate 45% render
    [32000, 1150], // ~ -32 dBFS near-end against full-scale 32000 45% render (rho ~ 0.9968!)
  ] as const) {
    let echoFalseReal = 0;
    let dtHitsReal = 0;
    for (let trial = 0; trial < 20; trial++) {
      const guard = speakerGuard();
      const dt = doubleTalkDetector();
      const delay = 200 + (trial % 5) * 20;
      const ring = new Float32Array(delay + 400);
      for (let h = 0; h < 20; h++) {
        const ref = new Int16Array(400);
        for (let i = 0; i < 400; i++) {
          const t = h * 400 + i;
          ref[i] = Math.round(
            (Math.sin(t * 0.041 + trial) * 0.6 + Math.sin(t * 0.113 + trial * 2) * 0.4) * renderPeak,
          );
        }
        ring.copyWithin(0, 400);
        for (let i = 0; i < 400; i++) ring[delay + i] = ref[i];
        const mic = new Int16Array(400);
        for (let i = 0; i < 400; i++) {
          const echo = ring[i] * 0.45;
          mic[i] = Math.max(-32768, Math.min(32767, Math.round(echo)));
        }
        const est = guard(mic, ref);
        const d = dt.step({ residual: mic, rendered: ref, estimate: est, playbackActive: true, nowMs: h * 16.67 });
        if (d.bargeIn) {
          echoFalseReal++;
          break;
        }
      }

      // Now inject near-end caller after 6 echo warmup hops
      const guard2 = speakerGuard();
      const dt2 = doubleTalkDetector();
      const ring2 = new Float32Array(delay + 400);
      for (let h = 0; h < 20; h++) {
        const ref = new Int16Array(400);
        for (let i = 0; i < 400; i++) {
          const t = h * 400 + i;
          ref[i] = Math.round(
            (Math.sin(t * 0.041 + trial) * 0.6 + Math.sin(t * 0.113 + trial * 2) * 0.4) * renderPeak,
          );
        }
        ring2.copyWithin(0, 400);
        for (let i = 0; i < 400; i++) ring2[delay + i] = ref[i];
        const mic = new Int16Array(400);
        for (let i = 0; i < 400; i++) {
          const echo = ring2[i] * 0.45;
          const near =
            h >= 6
              ? Math.round(
                  (Math.sin((h * 400 + i) * 0.077 + trial) * 0.7 +
                    Math.cos((h * 400 + i) * 0.191) * 0.3) *
                    callerPeak,
                )
              : 0;
          mic[i] = Math.max(-32768, Math.min(32767, Math.round(echo + near)));
        }
        const est = guard2(mic, ref);
        const d = dt2.step({ residual: mic, rendered: ref, estimate: est, playbackActive: true, nowMs: h * 16.67 });
        if (d.bargeIn) {
          if (h >= 6) dtHitsReal++;
          break;
        }
      }
    }
    expect(echoFalseReal).toBe(0);
    expect(dtHitsReal).toBe(20);
  }
}, 20000);

test('R8 multipath room echo (40% direct + 5% +48-sample reflection) yields 0/20 false triggers and 20/20 double-talk', () => {
  let multipathEchoFalse = 0;
  let multipathCallerHits = 0;
  for (let trial = 0; trial < 20; trial++) {
    const renderPeak = 11500 + trial * 1000;
    const guard = speakerGuard();
    const dt = doubleTalkDetector();
    const delayRing = new Int16Array(48);
    let echoTrig = false;
    let callerTrig = false;
    for (let h = 0; h < 45; h++) {
      const ref = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const t = (h * 400 + i) / 24000;
        const v =
          0.5 * Math.sin(2 * Math.PI * 260 * t + trial) +
          0.3 * Math.sin(2 * Math.PI * 590 * t) +
          0.2 * Math.sin(2 * Math.PI * 1140 * t);
        ref[i] = Math.max(-32768, Math.min(32767, Math.round(v * renderPeak)));
      }
      const mic = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const delayed = i < 48 ? delayRing[i] : ref[i - 48];
        const near =
          h >= 24
            ? Math.round(
                (0.55 * Math.sin(2 * Math.PI * 337 * ((h * 400 + i) / 24000) + trial) +
                  0.45 * Math.sin(2 * Math.PI * 821 * ((h * 400 + i) / 24000))) *
                  3200,
              )
            : 0;
        mic[i] = Math.max(-32768, Math.min(32767, Math.round(ref[i] * 0.4 + delayed * 0.05 + near)));
      }
      delayRing.set(ref.subarray(400 - 48));
      const est = guard(mic, ref);
      const d = dt.step({
        residual: mic,
        rendered: ref,
        estimate: est,
        playbackActive: true,
        nowMs: h * 16.67,
      });
      if (d.bargeIn) {
        if (h < 24) echoTrig = true;
        else callerTrig = true;
      }
    }
    if (echoTrig) multipathEchoFalse++;
    if (callerTrig) multipathCallerHits++;
  }
  expect(multipathEchoFalse).toBe(0);
  expect(multipathCallerHits).toBe(20);
}, 20000);

test('R10 render volume jump 20% -> 100% (+14 dB) on 3-tone multipath yields 0/20 false triggers and 20/20 callers', () => {
  // R10: Render volume jump 20% -> 100% (+14 dB) on multipath echo-only MUST yield 0/20 false
  // triggers via ERLE coupling tracking (`refDb + echoCouplingDb`), and still detect 20/20 callers!
  let jumpEchoFalse = 0;
  let jumpCallerHits = 0;
  for (let trial = 0; trial < 20; trial++) {
    const guard = speakerGuard();
    const dt = doubleTalkDetector();
    const delayRing = new Int16Array(48);
    let echoTrig = false;
    let callerTrig = false;
    for (let h = 0; h < 50; h++) {
      // Hops 0..9 at 20% volume (6400 peak), hops 10..49 jump +14 dB to 100% volume (32000 peak)!
      const renderPeak = h < 10 ? 6400 : 32000;
      const ref = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const t = (h * 400 + i) / 24000;
        const v =
          0.5 * Math.sin(2 * Math.PI * 260 * t + trial) +
          0.3 * Math.sin(2 * Math.PI * 590 * t) +
          0.2 * Math.sin(2 * Math.PI * 1140 * t);
        ref[i] = Math.max(-32768, Math.min(32767, Math.round(v * renderPeak)));
      }
      const mic = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const delayed = i < 48 ? delayRing[i] : ref[i - 48];
        const near =
          h >= 30
            ? Math.round(
                (0.55 * Math.sin(2 * Math.PI * 337 * ((h * 400 + i) / 24000) + trial) +
                  0.45 * Math.sin(2 * Math.PI * 821 * ((h * 400 + i) / 24000))) *
                  3600,
              )
            : 0;
        mic[i] = Math.max(-32768, Math.min(32767, Math.round(ref[i] * 0.4 + delayed * 0.05 + near)));
      }
      delayRing.set(ref.subarray(400 - 48));
      const est = guard(mic, ref);
      const d = dt.step({
        residual: mic,
        rendered: ref,
        estimate: est,
        playbackActive: true,
        nowMs: h * 16.67,
      });
      if (d.bargeIn) {
        if (h < 30) echoTrig = true;
        else callerTrig = true;
      }
    }
    if (echoTrig) jumpEchoFalse++;
    if (callerTrig) jumpCallerHits++;
  }
  expect(jumpEchoFalse).toBe(0);
  expect(jumpCallerHits).toBe(20);
}, 20000);

test('R11 volume jump with -49.2 dBFS stationary noise (45% single-path, 6 hops @ 20% -> 100%) detects 20/20 -32 dBFS callers with 0/20 false triggers', () => {
  // R11: Volume jump (6 hops @ 20% playback -> 100% playback) on 45% single-path coupling with
  // constant -49.2 dBFS stationary background noise and calibrated -32 dBFS caller starting at
  // hop 10 MUST yield 0/20 echo false triggers AND 20/20 quiet caller detections!
  let noiseJumpEchoFalse = 0;
  let noiseJumpCallerHits = 0;
  for (let trial = 0; trial < 20; trial++) {
    const delay = 200 + (trial % 5) * 20;
    const makeNoise = (seedInit: number) => {
      let s = (seedInit * 2654435761 + 1013904223) >>> 0;
      return () => {
        s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
        // Uniform [-1, 1] scaled so RMS ~= -49.2 dBFS (rms ~= 114 / 32768 ~= 0.00348)
        return ((s / 0xffffffff) * 2 - 1) * 198;
      };
    };

    // Echo-only control with stationary -49.2 dBFS noise + 20% -> 100% jump
    const guardEcho = speakerGuard();
    const dtEcho = doubleTalkDetector();
    const ringEcho = new Float32Array(delay + 400);
    const nextNoiseEcho = makeNoise(trial + 1);
    for (let h = 0; h < 24; h++) {
      const renderPeak = h < 6 ? 6400 : 32000;
      const ref = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const t = h * 400 + i;
        ref[i] = Math.round(
          (Math.sin(t * 0.041 + trial) * 0.6 + Math.sin(t * 0.113 + trial * 2) * 0.4) * renderPeak,
        );
      }
      ringEcho.copyWithin(0, 400);
      for (let i = 0; i < 400; i++) ringEcho[delay + i] = ref[i];
      const mic = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const v = ringEcho[i] * 0.45 + nextNoiseEcho();
        mic[i] = Math.max(-32768, Math.min(32767, Math.round(v)));
      }
      const est = guardEcho(mic, ref);
      const d = dtEcho.step({
        residual: mic,
        rendered: ref,
        estimate: est,
        playbackActive: true,
        nowMs: h * 16.67,
      });
      if (d.bargeIn) {
        noiseJumpEchoFalse++;
        break;
      }
    }

    // Quiet -32 dBFS caller starting at hop 10 (4 hops after 20% -> 100% playback jump)
    const guardCaller = speakerGuard();
    const dtCaller = doubleTalkDetector();
    const ringCaller = new Float32Array(delay + 400);
    const nextNoiseCaller = makeNoise(trial + 101);
    for (let h = 0; h < 24; h++) {
      const renderPeak = h < 6 ? 6400 : 32000;
      const ref = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const t = h * 400 + i;
        ref[i] = Math.round(
          (Math.sin(t * 0.041 + trial) * 0.6 + Math.sin(t * 0.113 + trial * 2) * 0.4) * renderPeak,
        );
      }
      ringCaller.copyWithin(0, 400);
      for (let i = 0; i < 400; i++) ringCaller[delay + i] = ref[i];
      const mic = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const echo = ringCaller[i] * 0.45;
        const near =
          h >= 10
            ? Math.round(
                (Math.sin((h * 400 + i) * 0.077 + trial) * 0.7 +
                  Math.cos((h * 400 + i) * 0.191) * 0.3) *
                  1530, // calibrated exact -32.0 dBFS RMS for the 2-tone sum
              )
            : 0;
        const v = echo + near + nextNoiseCaller();
        mic[i] = Math.max(-32768, Math.min(32767, Math.round(v)));
      }
      const est = guardCaller(mic, ref);
      const d = dtCaller.step({
        residual: mic,
        rendered: ref,
        estimate: est,
        playbackActive: true,
        nowMs: h * 16.67,
      });
      if (d.bargeIn) {
        if (h >= 10) noiseJumpCallerHits++;
        break;
      }
    }
  }
  expect(noiseJumpEchoFalse).toBe(0);
  expect(noiseJumpCallerHits).toBe(20);
}, 20000);

test('R12 multipath volume jump (R7 waveform, 40% direct + 5% +48-sample reflection, 6 hops @ 20% -> 100%) yields 0/20 false triggers and 20/20 callers', () => {
  // R12: Multipath volume jump using R7 waveform (40% direct + 5% +48-sample reflection,
  // 6 hops @ 20% -> 100% playback) MUST yield 0/20 echo-only false triggers (stabilizing
  // echoCouplingRatio across transient LMS cancellation dips) AND 20/20 caller detections!
  let r7MpJumpEchoFalse = 0;
  let r7MpJumpCallerHits = 0;
  for (let trial = 0; trial < 20; trial++) {
    const delay = 200 + (trial % 5) * 20;
    const guardEcho = speakerGuard();
    const dtEcho = doubleTalkDetector();
    const ringEcho = new Float32Array(delay + 48 + 400);
    for (let h = 0; h < 24; h++) {
      const renderPeak = h < 6 ? 6400 : 32000;
      const ref = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const t = h * 400 + i;
        ref[i] = Math.round(
          (Math.sin(t * 0.041 + trial) * 0.6 + Math.sin(t * 0.113 + trial * 2) * 0.4) * renderPeak,
        );
      }
      ringEcho.copyWithin(0, 400);
      for (let i = 0; i < 400; i++) ringEcho[delay + 48 + i] = ref[i];
      const mic = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const v = ringEcho[48 + i] * 0.4 + ringEcho[i] * 0.05;
        mic[i] = Math.max(-32768, Math.min(32767, Math.round(v)));
      }
      const est = guardEcho(mic, ref);
      const d = dtEcho.step({
        residual: mic,
        rendered: ref,
        estimate: est,
        playbackActive: true,
        nowMs: h * 16.67,
      });
      if (d.bargeIn) {
        r7MpJumpEchoFalse++;
        break;
      }
    }

    const guardCaller = speakerGuard();
    const dtCaller = doubleTalkDetector();
    const ringCaller = new Float32Array(delay + 48 + 400);
    for (let h = 0; h < 30; h++) {
      const renderPeak = h < 6 ? 6400 : 32000;
      const ref = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const t = h * 400 + i;
        ref[i] = Math.round(
          (Math.sin(t * 0.041 + trial) * 0.6 + Math.sin(t * 0.113 + trial * 2) * 0.4) * renderPeak,
        );
      }
      ringCaller.copyWithin(0, 400);
      for (let i = 0; i < 400; i++) ringCaller[delay + 48 + i] = ref[i];
      const mic = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const echo = ringCaller[48 + i] * 0.4 + ringCaller[i] * 0.05;
        const near =
          h >= 16
            ? Math.round(
                (Math.sin((h * 400 + i) * 0.077 + trial) * 0.7 +
                  Math.cos((h * 400 + i) * 0.191) * 0.3) *
                  3600,
              )
            : 0;
        mic[i] = Math.max(-32768, Math.min(32767, Math.round(echo + near)));
      }
      const est = guardCaller(mic, ref);
      const d = dtCaller.step({
        residual: mic,
        rendered: ref,
        estimate: est,
        playbackActive: true,
        nowMs: h * 16.67,
      });
      if (d.bargeIn) {
        if (h >= 16) r7MpJumpCallerHits++;
        break;
      }
    }
  }
  expect(r7MpJumpEchoFalse).toBe(0);
  expect(r7MpJumpCallerHits).toBe(20);
}, 20000);

test('R13 combined multipath volume jump (6 hops @ 20% -> 100%) + quiet -32 dBFS (1530) hop-10 caller yields 0/20 false and 20/20 <300ms', () => {
  let combinedEchoFalse = 0;
  let combinedQuietHits = 0;
  for (let trial = 0; trial < 20; trial++) {
    const delay = 200 + (trial % 5) * 20;
    const guard = speakerGuard();
    const dt = doubleTalkDetector();
    const ring = new Float32Array(delay + 48 + 400);
    for (let h = 0; h < 28; h++) {
      const renderPeak = h < 6 ? 6400 : 32000;
      const ref = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const t = h * 400 + i;
        ref[i] = Math.round(
          (Math.sin(t * 0.041 + trial) * 0.6 + Math.sin(t * 0.113 + trial * 2) * 0.4) * renderPeak,
        );
      }
      ring.copyWithin(0, 400);
      for (let i = 0; i < 400; i++) ring[delay + 48 + i] = ref[i];
      const mic = new Int16Array(400);
      for (let i = 0; i < 400; i++) {
        const echo = ring[48 + i] * 0.4 + ring[i] * 0.05;
        const near =
          h >= 10
            ? Math.round(
                (Math.sin((h * 400 + i) * 0.077 + trial) * 0.7 +
                  Math.cos((h * 400 + i) * 0.191) * 0.3) *
                  1530, // calibrated -32.0 dBFS quiet caller starting at hop 10!
              )
            : 0;
        mic[i] = Math.max(-32768, Math.min(32767, Math.round(echo + near)));
      }
      const est = guard(mic, ref);
      const d = dt.step({
        residual: mic,
        rendered: ref,
        estimate: est,
        playbackActive: true,
        nowMs: h * 16.67,
      });
      if (d.bargeIn) {
        if (h < 10) {
          combinedEchoFalse++;
        } else if ((h - 10) * 16.67 < 300) {
          combinedQuietHits++;
        }
        break;
      }
    }
  }
  expect(combinedEchoFalse).toBe(0);
  expect(combinedQuietHits).toBe(20);
}, 20000);
