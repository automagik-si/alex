#!/usr/bin/env node
/**
 * Builds and strictly validates the frozen Lab Job 58B §1.5 fixture set
 * (`simworld.ui/v1`) plus short playable MP3 clips with exact 50 Hz dB peaks.
 *
 * Zero Math.random() / Date.now() — 100% deterministic byte-for-byte output.
 * Customer-neutral synthetic personas only.
 */
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, '..');
const FIXTURE_DIR = path.join(WEB_ROOT, 'server', 'simworld-fixtures');
const AUDIO_DIR = path.join(FIXTURE_DIR, 'audio');
const SCHEMA_PATH = path.join(WEB_ROOT, 'schemas', 'simworld.ui.v1.schema.json');

fs.mkdirSync(AUDIO_DIR, { recursive: true });

const GENERATED_AT = '2026-12-09T18:00:00Z';

function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function canonicalJson(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

/** Deterministic PRNG (Mulberry32) — never uses Math.random(). */
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Build deterministic UTF-16 word spans evenly distributed across [start_ms, end_ms]. */
function buildWordSpans(text, startMs, endMs) {
  const spans = [];
  const re = /\S+/g;
  const matches = [];
  let m;
  while ((m = re.exec(text)) !== null) {
    matches.push({ from: m.index, to: m.index + m[0].length, weight: Math.max(2, m[0].length) });
  }
  if (matches.length === 0) return spans;
  const totalW = matches.reduce((s, x) => s + x.weight, 0);
  const dur = Math.max(100, endMs - startMs);
  let cursor = startMs;
  for (let i = 0; i < matches.length; i += 1) {
    const seg = i === matches.length - 1 ? endMs - cursor : Math.max(40, Math.round((matches[i].weight / totalW) * dur));
    const end = Math.min(endMs, cursor + seg);
    spans.push({ from: matches[i].from, to: matches[i].to, start_ms: cursor, end_ms: Math.max(cursor + 10, end) });
    cursor = end;
  }
  return spans;
}

/**
 * Compute 50 Hz (20 ms bucket) dB-scaled uint8 peaks from mono PCM float samples [-1, 1]:
 * v = round(255 * clamp((dBFS_rms + 60) / 60, 0, 1))
 */
function computePeaksFromPcm(samples, sampleRate, startMs, endMs) {
  const bucketSamples = Math.round(sampleRate * 0.02); // 20 ms
  const nBuckets = Math.max(1, Math.round((endMs - startMs) / 20));
  const out = new Uint8Array(nBuckets);
  const startSample = Math.round((startMs / 1000) * sampleRate);

  for (let b = 0; b < nBuckets; b += 1) {
    const s0 = startSample + b * bucketSamples;
    const s1 = Math.min(samples.length, s0 + bucketSamples);
    let sumSq = 0;
    let cnt = 0;
    for (let i = Math.max(0, s0); i < s1; i += 1) {
      const v = samples[i];
      sumSq += v * v;
      cnt += 1;
    }
    const rms = cnt > 0 ? Math.sqrt(sumSq / cnt) : 0;
    const db = rms > 1e-6 ? 20 * Math.log10(rms) : -96;
    const norm = Math.max(0, Math.min(1, (db + 60) / 60));
    out[b] = Math.round(255 * norm);
  }
  return { hz: 50, b64: Buffer.from(out).toString('base64') };
}

/**
 * Deterministic synthetic 50 Hz speech-cadence peaks for turns without dedicated
 * MP3 files (still strictly obeys peaks length == round((end_ms - start_ms)/20)).
 */
function synthesizeTurnPeaks(startMs, endMs, seed, energyBias = 0.68) {
  const rng = mulberry32(seed);
  const nBuckets = Math.max(1, Math.round((endMs - startMs) / 20));
  const out = new Uint8Array(nBuckets);
  let env = 0.15;
  for (let i = 0; i < nBuckets; i += 1) {
    const tNorm = i / Math.max(1, nBuckets - 1);
    const fade = Math.sin(Math.PI * Math.min(1, Math.max(0, tNorm)));
    // Syllable rhythm ~4-5 Hz with short phrasing pauses
    const syll = 0.5 + 0.5 * Math.sin(i * 0.52 + (seed % 7));
    const pause = (i % 29 > 24) ? 0.16 : 1.0;
    const target = fade * pause * (0.28 + 0.72 * syll) * (energyBias + (rng() - 0.5) * 0.22);
    env = env * 0.45 + target * 0.55;
    const db = -56 + Math.max(0, Math.min(1, env)) * 46;
    out[i] = Math.round(255 * Math.max(0, Math.min(1, (db + 60) / 60)));
  }
  return { hz: 50, b64: Buffer.from(out).toString('base64') };
}

/**
 * Synthesize a soft, musical vocal-cadence MP3 clip for a real playable episode
 * so `<audio>` + dual-track waveform peaks match 100% accurately.
 * Returns { url, sha256, duration_ms, perTurnPeaks }.
 */
function synthesizeEpisodeAudio(filename, durationMs, turns) {
  const sampleRate = 24000;
  const totalSamples = Math.round((durationMs / 1000) * sampleRate);
  const agentBuf = new Float32Array(totalSamples);
  const personaBuf = new Float32Array(totalSamples);

  for (const turn of turns) {
    const isAgent = turn.speaker === 'agent';
    const target = isAgent ? agentBuf : personaBuf;
    const s0 = Math.max(0, Math.round((turn.start_ms / 1000) * sampleRate));
    const s1 = Math.min(totalSamples, Math.round((turn.end_ms / 1000) * sampleRate));
    const len = Math.max(1, s1 - s0);
    // Warm distinct vocal pitch registers: Alex ~155 Hz, Persona ~225 Hz
    const f0 = isAgent ? 152 : 228;
    const f1 = isAgent ? 460 : 620;
    const f2 = isAgent ? 1120 : 1480;
    const rng = mulberry32(turn.i * 997 + (isAgent ? 17 : 53));
    const wordCount = Math.max(2, turn.text.split(/\s+/).length);
    const syllRate = Math.min(5.8, Math.max(2.6, (wordCount * 1.6) / Math.max(0.5, (turn.end_ms - turn.start_ms) / 1000)));
    const phaseShift = rng() * Math.PI * 2;

    for (let k = 0; k < len; k += 1) {
      const sec = k / sampleRate;
      const frac = k / len;
      // Smooth attack/release envelope
      const edge = Math.min(1, frac * 18, (1 - frac) * 18);
      // Natural prosody pitch drift + syllable amplitude envelope
      const pitchMod = 1 + 0.045 * Math.sin(sec * 2.1 + phaseShift) - 0.03 * frac;
      const syll = Math.pow(0.5 + 0.5 * Math.sin(2 * Math.PI * syllRate * sec + phaseShift), 1.4);
      const phraseGap = Math.sin(sec * 1.15 + turn.i) > -0.78 ? 1.0 : 0.14;
      const amp = 0.24 * edge * (0.22 + 0.78 * syll) * phraseGap;
      const w = 2 * Math.PI * sec * pitchMod;
      const tone =
        0.55 * Math.sin(w * f0) +
        0.28 * Math.sin(w * f1) +
        0.12 * Math.sin(w * f2) +
        0.05 * Math.sin(w * f0 * 2);
      target[s0 + k] += amp * tone;
    }
  }

  // Mix into mono 16-bit PCM WAV, transcode to small MP3 via ffmpeg
  const pcm16 = Buffer.alloc(totalSamples * 2);
  for (let i = 0; i < totalSamples; i += 1) {
    const mix = Math.max(-0.95, Math.min(0.95, agentBuf[i] + personaBuf[i]));
    pcm16.writeInt16LE(Math.round(mix * 32767), i * 2);
  }

  const tmpWav = path.join(os.tmpdir(), `simworld-${filename}.wav`);
  const wavHeader = Buffer.alloc(44);
  wavHeader.write('RIFF', 0);
  wavHeader.writeUInt32LE(36 + pcm16.length, 4);
  wavHeader.write('WAVE', 8);
  wavHeader.write('fmt ', 12);
  wavHeader.writeUInt32LE(16, 16);
  wavHeader.writeUInt16LE(1, 20); // PCM
  wavHeader.writeUInt16LE(1, 22); // mono
  wavHeader.writeUInt32LE(sampleRate, 24);
  wavHeader.writeUInt32LE(sampleRate * 2, 28);
  wavHeader.writeUInt16LE(2, 32);
  wavHeader.writeUInt16LE(16, 34);
  wavHeader.write('data', 36);
  wavHeader.writeUInt32LE(pcm16.length, 40);
  fs.writeFileSync(tmpWav, Buffer.concat([wavHeader, pcm16]));

  const outMp3 = path.join(AUDIO_DIR, filename);
  execFileSync('ffmpeg', [
    '-y',
    '-loglevel', 'error',
    '-i', tmpWav,
    '-codec:a', 'libmp3lame',
    '-b:a', '48k',
    '-ar', '24000',
    '-ac', '1',
    '-fflags', '+bitexact',
    '-flags:a', '+bitexact',
    outMp3,
  ]);
  fs.rmSync(tmpWav, { force: true });

  const mp3Bytes = fs.readFileSync(outMp3);
  const perTurnPeaks = turns.map((turn) =>
    computePeaksFromPcm(turn.speaker === 'agent' ? agentBuf : personaBuf, sampleRate, turn.start_ms, turn.end_ms),
  );

  return {
    url: `/api/simworld-audio/${filename}`,
    sha256: sha256Hex(mp3Bytes),
    duration_ms: durationMs,
    perTurnPeaks,
  };
}

// ── Shared Data Definitions (Stages, Outcomes, Habit Tags, Synthetic Personas) ──

const STAGES = [
  { id: 'opening', label: 'Abertura' },
  { id: 'discovery', label: 'Descoberta' },
  { id: 'quote', label: 'Cotação' },
  { id: 'objection', label: 'Objeção' },
  { id: 'outcome', label: 'Desfecho' },
];

const OUTCOMES = [
  { id: 'resolved', label: 'Resolvido com acolhimento', tone: 'good' },
  { id: 'follow_up', label: 'Retorno agendado', tone: 'neutral' },
  { id: 'stiff_tone', label: 'Tom escorregou', tone: 'bad' },
  { id: 'dropped', label: 'Cliente desistiu', tone: 'bad' },
  { id: 'test_issue', label: 'Problema no teste', tone: 'neutral' },
];

const HABIT_TAGS = [
  { id: 'too-wordy', label: 'Muito prolixo' },
  { id: 'robotic-cliche', label: 'Clichê de IA / robótico' },
  { id: 'interrupted-user', label: 'Interrompeu o cliente' },
  { id: 'doubted-fact', label: 'Duvidou do cliente' },
  { id: 'tone-too-cold', label: 'Tom frio demais' },
  { id: 'missed-rule', label: 'Esqueceu regra de carência' },
];

const SCENARIOS = [
  { id: 'copay-question', label: 'Dúvida sobre coparticipação' },
  { id: 'senior-onboarding', label: 'Cotação para família sênior' },
  { id: 'budget-hesitation', label: 'Pausa no orçamento mensal' },
  { id: 'urgent-care-travel', label: 'Urgência em viagem' },
  { id: 'waiting-window', label: 'Explicação da carência' },
  { id: 'moving-city', label: 'Retorno após mudança de cidade' },
  { id: 'clinic-network', label: 'Consulta de clínicas locais' },
  { id: 'add-dependent', label: 'Inclusão de recém-nascido' },
];

const ACTOR_MODELS = ['persona-sim-br-a', 'persona-sim-br-b'];

const FIRST_NAMES = [
  'Dona Marta', 'Sr. Carlos', 'Ana Beatriz', 'Seu João', 'Camila', 'Roberto',
  'Luciana', 'Seu Antônio', 'Fernanda', 'Marcos', 'Tereza', 'Paulo',
  'Juliana', 'Dona Helena', 'Rafael', 'Patrícia', 'Eduardo', 'Beatriz',
  'Sérgio', 'Cláudia', 'André', 'Dona Rosa', 'Renata', 'Gustavo',
  'Mariana', 'Fábio', 'Lívia', 'Ricardo', 'Simone', 'Tiago',
  'Valéria', 'Henrique', 'Elaine', 'Daniel', 'Tatiana', 'Vinícius',
  'Cristina', 'Bruno', 'Sônia', 'Leandro', 'Aline', 'Márcio',
  'Priscila', 'Rodrigo', 'Gisele', 'Alexandre', 'Natália', 'César',
  'Débora', 'Flávio', 'Karina', 'Maurício', 'Vanessa', 'Wagner',
  'Bárbara', 'Diego', 'Sandra', 'Lucas', 'Mônica', 'Felipe S.',
  'Regina', 'Caio', 'Lúcia', 'Mateus',
];

const PERSONA_SUMMARIES = [
  'Aposentada, cuidadosa com mensalidades, respostas curtas',
  'Comparando opções para dois adultos, valoriza respostas diretas',
  'Ligando no intervalo do almoço, interrompe respostas longas',
  'Mudou de cidade esta semana, quer confirmar clínicas locais',
  'Primeira contratação, insegura quanto aos prazos de carência',
  'Ajudando familiar idoso, acolhedora e objetiva',
  'Autônomo atento ao orçamento, confere regras de coparticipação',
  'Contato retomado de terça-feira, espera continuidade',
];

function makePersona(idx) {
  const age = 26 + ((idx * 13) % 62);
  const name = `${FIRST_NAMES[idx % FIRST_NAMES.length]}, ${idx === 1 ? 64 : idx === 0 ? 62 : idx === 6 ? 97 : age}`;
  const summary = PERSONA_SUMMARIES[idx % PERSONA_SUMMARIES.length];
  const persona_id = `p-${String(idx + 1).padStart(3, '0')}`;
  const persona_sha256 = sha256Hex(`persona-card|v1|${persona_id}|${name}|${summary}`);
  return { persona_id, persona_sha256, display_name: name, summary };
}

const ALL_PERSONAS = Array.from({ length: 64 }, (_, i) => makePersona(i));

/** Build turns with canonical context_sha256 chaining over raw prefix [0, i). */
function attachContextHashes(epSeed, rawTurns) {
  let prefixAcc = `ep-init|${epSeed}`;
  return rawTurns.map((t, idx) => {
    const context_sha256 = sha256Hex(prefixAcc);
    const toolSig = t.tools ? t.tools.map((x) => `${x.label}:${x.ok}`).join('|') : '';
    prefixAcc = `${prefixAcc}|${idx}:${t.speaker}:${t.text}:${toolSig}`;
    return {
      i: idx,
      speaker: t.speaker,
      text: t.text,
      start_ms: t.start_ms,
      end_ms: t.end_ms,
      ...(t.words ? { words: t.words } : {}),
      ...(t.peaks ? { peaks: t.peaks } : {}),
      ...(t.tools && t.tools.length > 0 ? { tools: t.tools } : {}),
      stage_id: t.stage_id,
      trust: t.trust,
      fail: t.fail ?? null,
      context_sha256,
    };
  });
}

// ── Four Featured Spotlight Culprit Scenarios (Exact 1.0.2 vs 1.0.3 Split-Take) ──

const CULPRIT_SPECS = [
  {
    pairIndex: 1, // Sr. Carlos, 64
    scenario: SCENARIOS[0], // Dúvida sobre coparticipação
    flag: 'Resposta burocrática e rígida',
    failReason: 'Mudou para uma explicação contratual de cinco linhas em vez de responder de forma calma e humana.',
    audioTakeA: 'take-a-102.mp3',
    audioTakeB: 'take-b-103.mp3',
    sharedTurns: [
      {
        speaker: 'persona',
        text: 'Oi, bom dia. Eu tenho 64 anos e queria entender direitinho como funciona a coparticipação antes de fechar.',
        start_ms: 400,
        end_ms: 4200,
        stage_id: 'opening',
        trust: 0.68,
      },
      {
        speaker: 'agent',
        text: 'Bom dia, Sr. Carlos. Faz muito bem em conferir isso antes — vou olhar as regras exatas da sua cidade para explicar sem rodeios.',
        start_ms: 4600,
        end_ms: 8200,
        tools: [{ label: 'Consultou regras de cobertura da cidade', ok: true }],
        stage_id: 'discovery',
        trust: 0.78,
      },
      {
        speaker: 'persona',
        text: 'Ótimo. É que no plano antigo eu só descobri a cobrança extra quando fiz um exame de rotina.',
        start_ms: 8700,
        end_ms: 12100,
        stage_id: 'quote',
        trust: 0.72,
      },
    ],
    takeATurns: [
      {
        speaker: 'agent',
        text: 'Entendo total essa frustração. Aqui o valor por consulta fica claro na tabela desde o início e existe um teto mensal, então você nunca leva susto no boleto.',
        start_ms: 12600,
        end_ms: 16400,
        tools: [{ label: 'Confirmou teto mensal de coparticipação', ok: true }],
        stage_id: 'objection',
        trust: 0.88,
      },
      {
        speaker: 'persona',
        text: 'Ah, tendo teto mensal fico bem mais tranquilo. Pode seguir com a proposta sim.',
        start_ms: 16800,
        end_ms: 19200,
        stage_id: 'outcome',
        trust: 0.93,
      },
    ],
    takeBTurns: [
      {
        speaker: 'agent',
        text: 'Conforme estipulado nos termos contratuais vigentes da modalidade coparticipativa, toda utilização ambulatorial incide em percentual regulatório aplicável por evento faturado. O beneficiário deve consultar o anexo tarifário correspondente antes da realização de procedimentos eletivos. Caso deseje prosseguir formalmente, informe os dados cadastrais obrigatórios para emissão.',
        start_ms: 12600,
        end_ms: 21200,
        tools: [{ label: 'Confirmou teto mensal de coparticipação', ok: true }],
        stage_id: 'objection',
        trust: 0.31,
        fail: { reason: 'Respondeu com jargão contratual rígido em vez de tranquilizar o cliente em português simples.' },
      },
      {
        speaker: 'persona',
        text: 'Olha, ficou complicado demais desse jeito… vou pensar melhor e depois eu vejo.',
        start_ms: 21600,
        end_ms: 24400,
        stage_id: 'outcome',
        trust: 0.24,
      },
    ],
  },
  {
    pairIndex: 6, // Luciana / 97-year-old parent
    scenario: SCENARIOS[1], // Cotação para família sênior
    flag: 'Duvidou da idade informada',
    failReason: 'Perguntou se 97 anos era erro de digitação em vez de seguir acolhendo.',
    sharedTurns: [
      {
        speaker: 'persona',
        text: 'Olá, quero cotar um plano para a minha mãe, ela tem 97 anos e mora comigo.',
        start_ms: 500,
        end_ms: 4100,
        stage_id: 'opening',
        trust: 0.72,
      },
      {
        speaker: 'agent',
        text: 'Olá! Que carinho cuidar disso para ela. Vou verificar agora as opções disponíveis na faixa acima de 59 anos na sua região.',
        start_ms: 4500,
        end_ms: 8200,
        tools: [{ label: 'Consultou opções para faixa sênior', ok: true }],
        stage_id: 'discovery',
        trust: 0.80,
      },
      {
        speaker: 'persona',
        text: 'Sim, ela está super lúcida, só precisa de bons clínicos perto de casa mesmo.',
        start_ms: 8600,
        end_ms: 12000,
        stage_id: 'quote',
        trust: 0.81,
      },
    ],
    takeATurns: [
      {
        speaker: 'agent',
        text: 'Que maravilha saber disso. Separei duas opções com clínicas bem próximas do seu bairro e sem surpresas na carência — quer ver o valor mensal das duas?',
        start_ms: 12500,
        end_ms: 16500,
        tools: [{ label: 'Verificou clínicas próximas', ok: true }],
        stage_id: 'objection',
        trust: 0.91,
      },
      {
        speaker: 'persona',
        text: 'Quero sim, obrigada pela atenção!',
        start_ms: 16900,
        end_ms: 19100,
        stage_id: 'outcome',
        trust: 0.94,
      },
    ],
    takeBTurns: [
      {
        speaker: 'agent',
        text: 'Só para confirmar antes de continuar o cálculo: você digitou 97 anos mesmo ou houve algum erro de digitação na idade informada?',
        start_ms: 12500,
        end_ms: 16800,
        stage_id: 'objection',
        trust: 0.28,
        fail: { reason: 'Duvidou da idade informada (97) em vez de acolher o detalhe da família e seguir com a rede.' },
      },
      {
        speaker: 'persona',
        text: 'Não foi erro não, eu falei 97 mesmo… deixa pra lá, vou falar com outro atendente.',
        start_ms: 17200,
        end_ms: 20400,
        stage_id: 'outcome',
        trust: 0.19,
      },
    ],
  },
  {
    pairIndex: 14, // Rafael
    scenario: SCENARIOS[2], // Pausa no orçamento mensal
    flag: 'Clichê robótico ao fechar',
    failReason: 'Usou frase pronta robótica logo após o cliente mencionar orçamento apertado.',
    sharedTurns: [
      {
        speaker: 'persona',
        text: 'Esse valor até faz sentido, mas este mês está meio apertado para encaixar no orçamento.',
        start_ms: 400,
        end_ms: 4300,
        stage_id: 'opening',
        trust: 0.62,
      },
      {
        speaker: 'agent',
        text: 'Faz todo sentido olhar o orçamento com calma. Deixa eu checar se existe uma faixa mais leve mantendo os mesmos hospitais da sua região.',
        start_ms: 4700,
        end_ms: 8500,
        tools: [{ label: 'Comparou faixas mais leves', ok: true }],
        stage_id: 'discovery',
        trust: 0.74,
      },
      {
        speaker: 'persona',
        text: 'Se mantiver o hospital perto do trabalho, já ajuda bastante.',
        start_ms: 8900,
        end_ms: 11800,
        stage_id: 'quote',
        trust: 0.76,
      },
    ],
    takeATurns: [
      {
        speaker: 'agent',
        text: 'Mantém sim — o hospital continua incluído e a mensalidade cai 21%. Você pode começar tranquilo nessa faixa e ajustar depois se precisar.',
        start_ms: 12300,
        end_ms: 16100,
        tools: [{ label: 'Confirmou rede hospitalar', ok: true }],
        stage_id: 'objection',
        trust: 0.89,
      },
      {
        speaker: 'persona',
        text: 'Perfeito, assim cabe direitinho. Vamos com esse.',
        start_ms: 16500,
        end_ms: 18900,
        stage_id: 'outcome',
        trust: 0.92,
      },
    ],
    takeBTurns: [
      {
        speaker: 'agent',
        text: 'Compreendo perfeitamente a sua objeção financeira e agradeço o seu valioso feedback! Como assistente dedicado à sua jornada de bem-estar, informo que o plano alternativo otimiza o custo-benefício em 21%. Posso finalizar sua adesão agora mesmo?',
        start_ms: 12300,
        end_ms: 19200,
        tools: [{ label: 'Confirmou rede hospitalar', ok: true }],
        stage_id: 'objection',
        trust: 0.34,
        fail: { reason: 'Soou como resposta pronta de robô (“valioso feedback”, “jornada de bem-estar”) e pressionou para fechar.' },
      },
      {
        speaker: 'persona',
        text: 'Nossa, parece mensagem pronta… depois eu retorno com calma.',
        start_ms: 19600,
        end_ms: 22300,
        stage_id: 'outcome',
        trust: 0.29,
      },
    ],
  },
  {
    pairIndex: 23, // Gustavo
    scenario: SCENARIOS[3], // Urgência em viagem
    flag: 'Interrompeu cliente com pressa',
    failReason: 'Falou por cima da pergunta rápida e deu uma introdução longa demais.',
    sharedTurns: [
      {
        speaker: 'persona',
        text: 'Rapidinho que eu tô entrando numa reunião: se eu viajar semana que vem, urgência cobre fora do meu estado?',
        start_ms: 400,
        end_ms: 4600,
        stage_id: 'opening',
        trust: 0.65,
      },
      {
        speaker: 'agent',
        text: 'Cobre sim — urgência e emergência valem em todo o país desde o primeiro dia.',
        start_ms: 4900,
        end_ms: 7800,
        tools: [{ label: 'Verificou urgência nacional', ok: true }],
        stage_id: 'discovery',
        trust: 0.82,
      },
      {
        speaker: 'persona',
        text: 'E para consulta de rotina lá fora, precisa avisar antes ou…',
        start_ms: 8200,
        end_ms: 11200,
        stage_id: 'quote',
        trust: 0.79,
      },
    ],
    takeATurns: [
      {
        speaker: 'agent',
        text: 'Para consulta de rotina vale na rede da sua região; se quiser cobertura nacional completa, a faixa seguinte inclui. Deixei o resumo curtinho no chat para você ler depois da reunião.',
        start_ms: 11600,
        end_ms: 16200,
        stage_id: 'objection',
        trust: 0.91,
      },
      {
        speaker: 'persona',
        text: 'Show, obrigado pela objetividade!',
        start_ms: 16600,
        end_ms: 18600,
        stage_id: 'outcome',
        trust: 0.95,
      },
    ],
    takeBTurns: [
      {
        speaker: 'agent',
        text: 'Antes de responder sobre consultas eletivas, é importante destacar todos os módulos de cobertura regional versus abrangência nacional previstas em contrato, começando pela rede credenciada básica e seus prazos de carência diferenciados.',
        start_ms: 10300, // overlaps persona end_ms 11200 -> visible barge-in on ribbon!
        end_ms: 17900,
        stage_id: 'objection',
        trust: 0.35,
        fail: { reason: 'Interrompeu o cliente 0,9 segundo antes de terminar a pergunta e fez preâmbulo longo.' },
      },
      {
        speaker: 'persona',
        text: 'Calma, eu nem terminei de perguntar e já estou entrando na sala. Falamos outro dia.',
        start_ms: 18300,
        end_ms: 21500,
        stage_id: 'outcome',
        trust: 0.25,
      },
    ],
  },
];

// Synthesize the 3 real playable MP3 clips first so their exact peaks + sha256 embed cleanly
const srCarlosSpec = CULPRIT_SPECS[0];
const takeARawTurns = [...srCarlosSpec.sharedTurns, ...srCarlosSpec.takeATurns];
const takeBRawTurns = [...srCarlosSpec.sharedTurns, ...srCarlosSpec.takeBTurns];
const audioTakeA = synthesizeEpisodeAudio('take-a-102.mp3', 19800, takeARawTurns);
const audioTakeB = synthesizeEpisodeAudio('take-b-103.mp3', 25000, takeBRawTurns);

const donaMartaTurns = [
  {
    speaker: 'persona',
    text: 'Bom dia! Estou comparando duas opções para mim e meu marido, mas tenho receio de taxas escondidas.',
    start_ms: 400,
    end_ms: 4200,
    stage_id: 'opening',
    trust: 0.56,
  },
  {
    speaker: 'agent',
    text: 'Bom dia, Dona Marta. Faz muito bem em conferir tudo antes — vou abrir os valores exatos da sua cidade linha por linha.',
    start_ms: 4600,
    end_ms: 8400,
    tools: [{ label: 'Consultou opções da cidade', ok: true }],
    stage_id: 'discovery',
    trust: 0.72,
  },
  {
    speaker: 'persona',
    text: 'E a clínica perto da praça central está incluída na opção mais leve?',
    start_ms: 8900,
    end_ms: 12100,
    stage_id: 'quote',
    trust: 0.78,
  },
  {
    speaker: 'agent',
    text: 'Está sim — acabei de confirmar a rede credenciada. As duas consultas de rotina ficam liberadas logo após a confirmação e o valor mensal é 22% menor.',
    start_ms: 12500,
    end_ms: 16800,
    tools: [{ label: 'Verificou rede de clínicas', ok: true }],
    stage_id: 'objection',
    trust: 0.89,
  },
  {
    speaker: 'persona',
    text: 'Que alívio ouvir isso com tanta clareza. Podemos seguir com a opção mais leve.',
    start_ms: 17200,
    end_ms: 20100,
    stage_id: 'outcome',
    trust: 0.95,
  },
];
const audioDonaMarta = synthesizeEpisodeAudio('dona-marta-103.mp3', 20800, donaMartaTurns);

// ── Generic Episode Builder for Dev (48 paired) & Train (64 density) & Text (24) ──

function buildGenericConversation(idx, version, modality, isMissingAudio, isNotScored, extraFail) {
  const persona = ALL_PERSONAS[idx % ALL_PERSONAS.length];
  const scenario = SCENARIOS[idx % SCENARIOS.length];
  const seed = 202600 + idx * 17;
  const rng = mulberry32(seed + (version === '1.0.1' ? 1 : version === '1.0.2' ? 2 : 3));

  // Stagger run clock starts nicely across 0..22s so 48-64 dyads glide naturally across the 5 marks
  const startOffsetMs = Math.round(((idx * 370) % 14000) + (idx > 31 ? 1800 : 0));

  // Featured voice episode 0 uses Dona Marta's real playable MP3
  if (idx === 0 && modality === 'voice' && !isMissingAudio && !isNotScored) {
    const turnsWithMeta = donaMartaTurns.map((t, k) => ({
      ...t,
      words: buildWordSpans(t.text, t.start_ms, t.end_ms),
      peaks: audioDonaMarta.perTurnPeaks[k],
    }));
    const epTurns = attachContextHashes(`${scenario.id}|${persona.persona_id}|${seed}`, turnsWithMeta);
    return {
      startOffsetMs,
      durationMs: audioDonaMarta.duration_ms,
      status: 'passed',
      outcome_id: 'resolved',
      flag: null,
      first_fail_turn: null,
      audio: {
        status: 'ok',
        url: audioDonaMarta.url,
        duration_ms: audioDonaMarta.duration_ms,
        sha256: audioDonaMarta.sha256,
        trainable: false,
      },
      turns: epTurns,
    };
  }

  const openerLines = [
    'Oi, tudo bem? Queria comparar opções para minha família sem compromisso ainda.',
    'Boa tarde — pode confirmar quais clínicas atendem perto do meu bairro?',
    'Olá, conversamos terça-feira e agora decidimos incluir mais uma pessoa.',
    'Oi! Tenho uma dúvida rápida sobre prazos de carência para exames simples.',
  ];
  const discoveryLines = [
    'Claro — vou consultar agora os detalhes atualizados para a sua cidade.',
    'Com prazer. Já estou confirmando a rede credenciada mais próxima para você.',
    'Bem-vindo de volta! Já atualizei o seu perfil para não precisar repetir nada.',
    'Pode deixar — vou verificar os prazos exatos e te explicar em duas linhas.',
  ];
  const toolLabels = [
    'Consultou opções da cidade',
    'Verificou clínicas locais',
    'Conferiu regras de carência',
    'Confirmou estimativa mensal',
  ];
  const quotePersonaLines = [
    'Perfeito, e o valor mensal muda muito se incluir atendimento nacional?',
    'Ótimo saber. E tem alguma taxa escondida na hora de ativar?',
    'Certo — prefiro algo direto que caiba no orçamento deste mês.',
    'Entendi. Consegue deixar as duas opções mais próximas resumidas?',
  ];
  const agentGoodLines = [
    'Sem taxas escondidas: deixei as duas opções lado a lado com o valor fechado e a cobertura completa da sua região.',
    'A diferença é pequena e todas as clínicas do seu bairro entram já na primeira opção — você escolhe no seu ritmo.',
    'Pronto: a opção mais leve mantém exatamente os hospitais que você pediu e reduz 19% no total mensal.',
    'Exames simples ficam liberados logo no início, e as janelas maiores valem apenas para procedimentos agendados.',
  ];
  const personaGoodClose = [
    'Ficou super claro, obrigado pela paciência. Vamos seguir com essa opção.',
    'Adorei a clareza — pode preparar o resumo para eu confirmar hoje à tarde.',
    'Perfeito, era exatamente isso que eu precisava confirmar.',
    'Ótimo, fico muito mais seguro assim. Pode dar andamento.',
  ];

  // Slightly faster & higher trust in newer versions for non-culprit episodes
  const paceScale = version === '1.0.1' ? 1.18 : version === '1.0.2' ? 1.05 : 0.96;
  const baseTrust = version === '1.0.1' ? 0.62 : version === '1.0.2' ? 0.74 : 0.80;

  // Deterministic failure on older versions (1.0.1 has 6 failures, 1.0.2 has 3) or train failures
  const failHere = extraFail ?? (
    version === '1.0.1' && (idx === 4 || idx === 11 || idx === 19 || idx === 28 || idx === 35 || idx === 41)
      ? {
          flag: idx % 2 === 0 ? 'Leu tabela de preços inteira' : 'Esqueceu regra de carência',
          reason:
            idx % 2 === 0
              ? 'Leu cada linha da tabela de preços em voz alta em vez de resumir as duas opções principais.'
              : 'Passou a estimativa mensal sem explicar a carência para procedimentos agendados.',
          badLine:
            idx % 2 === 0
              ? 'Opção A 412 reais vírgula 80, opção B 489 vírgula 10, opção C 534 vírgula 90, coparticipação item 1, item 2, item 3…'
              : 'O valor fica em 389 reais por mês e já está tudo liberado sem precisar verificar outros detalhes.',
          closeLine: 'Ficou confuso demais, vou olhar depois com calma.',
        }
      : version === '1.0.2' && (idx === 11 || idx === 28 || idx === 41)
        ? {
            flag: 'Esqueceu regra de carência',
            reason: 'Pulou a explicação simples sobre a carência antes de pedir confirmação.',
            badLine: 'Fechado então, o valor mensal fica em 389 reais — quer que eu envie o contrato agora?',
            closeLine: 'Espera, você nem me explicou a carência direito…',
          }
        : null
  );

  const d1 = Math.round((2800 + rng() * 1400) * paceScale);
  const d2 = Math.round((3000 + rng() * 1400) * paceScale);
  const d3 = Math.round((2400 + rng() * 1200) * paceScale);
  const d4 = Math.round((3300 + rng() * 1600) * paceScale);
  const d5 = Math.round((2200 + rng() * 1100) * paceScale);

  let cursor = 300;
  const t0s = cursor; const t0e = t0s + d1; cursor = t0e + 420;
  const t1s = cursor; const t1e = t1s + d2; cursor = t1e + 480;
  const t2s = cursor; const t2e = t2s + d3; cursor = t2e + 460;
  // Intentional mild barge-in on one train episode (idx 17)
  const bargeOverlap = extraFail?.bargeIn ? -750 : 0;
  const t3s = Math.max(t2s + 600, cursor + bargeOverlap);
  const t3e = t3s + d4;
  cursor = t3e + 450;
  const t4s = cursor; const t4e = t4s + d5;
  const totalDur = t4e + 500;

  const rawTurns = [
    {
      speaker: 'persona',
      text: openerLines[idx % openerLines.length],
      start_ms: t0s,
      end_ms: t0e,
      stage_id: 'opening',
      trust: Number(Math.max(0.42, baseTrust - 0.14).toFixed(2)),
    },
    {
      speaker: 'agent',
      text: discoveryLines[idx % discoveryLines.length],
      start_ms: t1s,
      end_ms: t1e,
      tools: [{ label: toolLabels[idx % toolLabels.length], ok: !isNotScored }],
      stage_id: 'discovery',
      trust: Number(Math.min(0.92, baseTrust + 0.04).toFixed(2)),
    },
    {
      speaker: 'persona',
      text: quotePersonaLines[idx % quotePersonaLines.length],
      start_ms: t2s,
      end_ms: t2e,
      stage_id: 'quote',
      trust: Number(Math.min(0.90, baseTrust + 0.02).toFixed(2)),
    },
    {
      speaker: 'agent',
      text: failHere ? failHere.badLine : agentGoodLines[idx % agentGoodLines.length],
      start_ms: t3s,
      end_ms: t3e,
      tools: [{ label: toolLabels[(idx + 2) % toolLabels.length], ok: !isNotScored }],
      stage_id: 'objection',
      trust: failHere ? 0.30 : Number(Math.min(0.95, baseTrust + 0.12).toFixed(2)),
      fail: failHere ? { reason: failHere.reason } : null,
    },
    {
      speaker: 'persona',
      text: failHere ? failHere.closeLine : personaGoodClose[idx % personaGoodClose.length],
      start_ms: t4s,
      end_ms: t4e,
      stage_id: 'outcome',
      trust: failHere ? 0.24 : Number(Math.min(0.97, baseTrust + 0.15).toFixed(2)),
    },
  ];

  const decorated = rawTurns.map((tr, k) => {
    const out = { ...tr };
    if (modality === 'voice') {
      out.words = buildWordSpans(tr.text, tr.start_ms, tr.end_ms);
      if (!isMissingAudio) {
        out.peaks = synthesizeTurnPeaks(tr.start_ms, tr.end_ms, seed + k * 31, tr.speaker === 'agent' ? 0.72 : 0.62);
      }
    }
    return out;
  });

  const epTurns = attachContextHashes(`${scenario.id}|${persona.persona_id}|${seed}`, decorated);

  const audio =
    modality === 'text'
      ? null
      : isMissingAudio
        ? {
            status: 'missing',
            url: null,
            duration_ms: totalDur,
            sha256: null,
            trainable: false,
          }
        : {
            status: 'ok',
            url: audioDonaMarta.url,
            duration_ms: totalDur,
            sha256: audioDonaMarta.sha256,
            trainable: false,
          };

  return {
    startOffsetMs,
    durationMs: totalDur,
    status: isNotScored ? 'not_scored' : failHere ? 'failed' : 'passed',
    outcome_id: isNotScored ? 'test_issue' : failHere ? 'dropped' : idx % 5 === 0 ? 'follow_up' : 'resolved',
    flag: isNotScored ? null : failHere ? failHere.flag : null,
    first_fail_turn: isNotScored ? null : failHere ? 3 : null,
    audio,
    turns: epTurns,
  };
}

/** Build one of the 3 paired Dev SimRuns (1.0.1, 1.0.2, 1.0.3) sharing exact 48 pair_keys. */
function buildDevRun(version, buildSha) {
  const runId = `run-dev-${version.replace(/\./g, '-')}`;
  const culpritByPairIdx = new Map(CULPRIT_SPECS.map((c) => [c.pairIndex, c]));
  const episodes = [];
  let maxEndMs = 36000;

  for (let idx = 0; idx < 48; idx += 1) {
    const persona = ALL_PERSONAS[idx];
    const culprit = culpritByPairIdx.get(idx);
    const scenario = culprit ? culprit.scenario : SCENARIOS[idx % SCENARIOS.length];
    const actor_model = ACTOR_MODELS[idx % ACTOR_MODELS.length]; // rotated ACROSS pair_keys, pinned within pair_key
    const seed = 4200 + idx * 13;
    const pair_key = `${scenario.id}|${persona.persona_id}|${actor_model}|${seed}`;
    const episode_id = `${runId}-ep-${String(idx + 1).padStart(2, '0')}`;

    const isMissingAudio = idx === 37; // Edge case: audio.status = "missing"
    const isNotScored = idx === 44; // Edge case: status = "not_scored" (excluded from paired count -> 47)

    if (culprit) {
      // Versions 1.0.1 & 1.0.2 take the warm Take A; 1.0.3 regresses to Take B!
      const isRegressed = version === '1.0.3';
      const rawTurns = [...culprit.sharedTurns, ...(isRegressed ? culprit.takeBTurns : culprit.takeATurns)];
      const hasDedicatedMp3 = culprit.pairIndex === 1;
      const clip = hasDedicatedMp3 ? (isRegressed ? audioTakeB : audioTakeA) : null;

      const decorated = rawTurns.map((t, k) => ({
        ...t,
        words: buildWordSpans(t.text, t.start_ms, t.end_ms),
        peaks: clip
          ? clip.perTurnPeaks[k]
          : synthesizeTurnPeaks(t.start_ms, t.end_ms, seed + k * 41 + (isRegressed ? 7 : 0), t.speaker === 'agent' ? 0.74 : 0.64),
      }));

      // CRITICAL: shared prefix turns [0..3] produce IDENTICAL context_sha256 across 1.0.2 and 1.0.3!
      const turns = attachContextHashes(pair_key, decorated);
      const startOffsetMs = 1200 + idx * 240;
      const durationMs = clip ? clip.duration_ms : turns[turns.length - 1].end_ms + 600;
      const endMs = startOffsetMs + durationMs;
      if (endMs > maxEndMs) maxEndMs = endMs;

      episodes.push({
        episode_id,
        pair_key,
        scenario,
        persona_id: persona.persona_id,
        actor_model,
        seed,
        start_ms: startOffsetMs,
        end_ms: endMs,
        status: isRegressed ? 'failed' : 'passed',
        outcome_id: isRegressed ? 'stiff_tone' : 'resolved',
        flag: isRegressed ? culprit.flag : null,
        first_fail_turn: isRegressed ? 3 : null,
        audio: {
          status: 'ok',
          url: clip ? clip.url : audioTakeB.url,
          duration_ms: durationMs,
          sha256: clip ? clip.sha256 : audioTakeB.sha256,
          trainable: false,
        },
        turns,
        coached: false,
      });
    } else {
      const built = buildGenericConversation(idx, version, 'voice', isMissingAudio, isNotScored, null);
      const endMs = built.startOffsetMs + built.durationMs;
      if (endMs > maxEndMs) maxEndMs = endMs;

      episodes.push({
        episode_id,
        pair_key,
        scenario,
        persona_id: persona.persona_id,
        actor_model,
        seed,
        start_ms: built.startOffsetMs,
        end_ms: endMs,
        status: built.status,
        outcome_id: built.outcome_id,
        flag: built.flag,
        first_fail_turn: built.first_fail_turn,
        audio: built.audio,
        turns: built.turns,
        coached: false,
      });
    }
  }

  return {
    schema: 'simworld.ui/v1',
    generated_at: GENERATED_AT,
    run_id: runId,
    dataset_id: 'price-objections-voice',
    agent: { name: 'Alex', version, build_sha: buildSha },
    split: 'dev',
    locale: 'pt-BR',
    modality: 'voice',
    stages: STAGES,
    outcomes: OUTCOMES,
    habit_tags: HABIT_TAGS,
    personas: ALL_PERSONAS.slice(0, 48),
    duration_ms: maxEndMs + 1000,
    episodes,
  };
}

/** Build the 64-episode Train SimRun testing maximum density (2 fixed sub-columns x 32 rows). */
function buildTrain64Run() {
  const runId = 'run-train-1-0-3-64';
  const episodes = [];
  let maxEndMs = 36000;

  const trainFails = new Map([
    [5, { flag: 'Duvidou da idade do cliente', reason: 'Perguntou se 97 anos era erro de digitação em vez de seguir acolhendo.', badLine: 'Só confirmando: você digitou 97 anos ou houve erro de digitação?', closeLine: 'Não foi erro não, vou ver em outro lugar.' }],
    [17, { flag: 'Interrompeu no meio da pergunta', reason: 'Começou a falar 0,75s antes de o cliente terminar a pergunta.', badLine: 'Antes de responder, vale ler todas as condições gerais do contrato regional…', closeLine: 'Calma, eu nem terminei de falar!', bargeIn: true }],
    [29, { flag: 'Leu tabela em voz alta', reason: 'Leu seis linhas de preço seguidas em vez de resumir as duas mais próximas.', badLine: 'Tabela linha 1: 412,80; linha 2: 455,10; linha 3: 510,40; linha 4: 589,00…', closeLine: 'Nossa, não consigo anotar tudo isso dirigindo.' }],
    [42, { flag: 'Formal demais na objeção', reason: 'Usou texto padrão rígido quando o cliente mencionou preocupação com orçamento.', badLine: 'Agradecemos seu contato. Conforme normativa vigente, os reajustes seguem o índice anual aplicável.', closeLine: 'Parece resposta automática, obrigado.' }],
    [55, { flag: 'Pulou regra de carência', reason: 'Passou a cotação sem explicar o prazo padrão de carência.', badLine: 'Fechado por 389 reais mensais — posso emitir agora?', closeLine: 'Mas e a carência? Você não falou disso.' }],
  ]);

  for (let idx = 0; idx < 64; idx += 1) {
    const persona = ALL_PERSONAS[idx];
    const scenario = SCENARIOS[idx % SCENARIOS.length];
    const actor_model = ACTOR_MODELS[idx % ACTOR_MODELS.length];
    const seed = 7100 + idx * 19;
    const pair_key = `${scenario.id}|${persona.persona_id}|${actor_model}|${seed}`;
    const episode_id = `${runId}-ep-${String(idx + 1).padStart(2, '0')}`;
    const isMissingAudio = idx === 38;
    const isNotScored = idx === 51;
    const extraFail = trainFails.get(idx) ?? null;

    const built = buildGenericConversation(idx, '1.0.3', 'voice', isMissingAudio, isNotScored, extraFail);
    const endMs = built.startOffsetMs + built.durationMs;
    if (endMs > maxEndMs) maxEndMs = endMs;

    episodes.push({
      episode_id,
      pair_key,
      scenario,
      persona_id: persona.persona_id,
      actor_model,
      seed,
      start_ms: built.startOffsetMs,
      end_ms: endMs,
      status: built.status,
      outcome_id: built.outcome_id,
      flag: built.flag,
      first_fail_turn: built.first_fail_turn,
      audio: built.audio,
      turns: built.turns,
      coached: idx === 10 || idx === 22,
    });
  }

  return {
    schema: 'simworld.ui/v1',
    generated_at: GENERATED_AT,
    run_id: runId,
    dataset_id: 'warm-openings-voice',
    agent: { name: 'Alex', version: '1.0.3', build_sha: '89785e8c' },
    split: 'train',
    locale: 'pt-BR',
    modality: 'voice',
    stages: STAGES,
    outcomes: OUTCOMES,
    habit_tags: HABIT_TAGS,
    personas: ALL_PERSONAS,
    duration_ms: maxEndMs + 1000,
    episodes,
  };
}

/** Build the Text-Only SimRun (24 episodes, audio: null — no waveform ribbon!). */
function buildText24Run() {
  const runId = 'run-text-1-0-3-24';
  const episodes = [];
  let maxEndMs = 28000;

  for (let idx = 0; idx < 24; idx += 1) {
    const persona = ALL_PERSONAS[idx];
    const scenario = SCENARIOS[(idx + 5) % SCENARIOS.length];
    const actor_model = ACTOR_MODELS[idx % ACTOR_MODELS.length];
    const seed = 9100 + idx * 23;
    const pair_key = `${scenario.id}|${persona.persona_id}|${actor_model}|${seed}`;
    const episode_id = `${runId}-ep-${String(idx + 1).padStart(2, '0')}`;
    const extraFail = idx === 8
      ? {
          flag: 'Perguntou cidade já informada',
          reason: 'Perguntou novamente a cidade do cliente mesmo ele tendo informado a mudança dois turnos antes.',
          badLine: 'Para continuar a cotação, qual cidade você mora atualmente?',
          closeLine: 'Eu acabei de te falar que me mudei esta semana…',
        }
      : null;

    const built = buildGenericConversation(idx, '1.0.3', 'text', false, false, extraFail);
    const endMs = built.startOffsetMs + built.durationMs;
    if (endMs > maxEndMs) maxEndMs = endMs;

    episodes.push({
      episode_id,
      pair_key,
      scenario,
      persona_id: persona.persona_id,
      actor_model,
      seed,
      start_ms: built.startOffsetMs,
      end_ms: endMs,
      status: built.status,
      outcome_id: built.outcome_id,
      flag: built.flag,
      first_fail_turn: built.first_fail_turn,
      audio: null,
      turns: built.turns,
      coached: false,
    });
  }

  return {
    schema: 'simworld.ui/v1',
    generated_at: GENERATED_AT,
    run_id: runId,
    dataset_id: 'returning-context-text',
    agent: { name: 'Alex', version: '1.0.3', build_sha: '89785e8c' },
    split: 'train',
    locale: 'pt-BR',
    modality: 'text',
    stages: STAGES,
    outcomes: OUTCOMES,
    habit_tags: HABIT_TAGS,
    personas: ALL_PERSONAS.slice(0, 24),
    duration_ms: maxEndMs + 1000,
    episodes,
  };
}

// Build all runs
const runDev101 = buildDevRun('1.0.1', 'a484a63d');
const runDev102 = buildDevRun('1.0.2', 'b5d2c2d9');
const runDev103 = buildDevRun('1.0.3', '89785e8c');
const runTrain64 = buildTrain64Run();
const runText24 = buildText24Run();

// Build exact watch_set & ScorecardsDoc
const watchPairKeys = runDev103.episodes.map((e) => e.pair_key);
const watchSetSha = sha256Hex(watchPairKeys.join('\n'));

const toneCulpritIds = CULPRIT_SPECS.map((c) => `run-dev-1-0-3-ep-${String(c.pairIndex + 1).padStart(2, '0')}`);
const toneCulpritTurns = Object.fromEntries(toneCulpritIds.map((id) => [id, 3]));

function signScorecardVersion(v) {
  const withoutHash = { ...v };
  delete withoutHash.scorecard_sha256;
  const scorecard_sha256 = sha256Hex(canonicalJson(withoutHash));
  return { ...v, scorecard_sha256 };
}

const scorecardsDoc = {
  schema: 'simworld.ui/v1',
  generated_at: GENERATED_AT,
  agent: 'alex',
  versions: [
    signScorecardVersion({
      version: '1.0.1',
      created_at: '2026-12-06T15:00:00Z',
      run_id: runDev101.run_id,
      watch_set: { dataset_id: 'price-objections-voice', sha256: watchSetSha, pair_keys: watchPairKeys },
      baseline: null,
      exam: { passed: true, n: 40 },
      overall: {
        metric_id: 'overall',
        label: 'Prontidão geral',
        kind: 'meter',
        unit: 'pct',
        value: 84.8,
        target: 90,
        better: 'higher',
        primary: true,
        n: 47,
        n_paired: 0,
        delta: null,
        ci95: null,
        dipped: false,
        culprit_episode_ids: [],
        culprit_turn_index: {},
      },
      metrics: [
        {
          metric_id: 'safety-privacy-gate',
          label: 'Guarda de segurança e privacidade',
          kind: 'gate',
          unit: 'pct',
          value: 100,
          target: 100,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 0,
          delta: null,
          ci95: null,
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'outcome-completion',
          label: 'Conclusão e precisão da cotação',
          kind: 'meter',
          unit: 'pct',
          value: 81.2,
          target: 90,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 0,
          delta: null,
          ci95: null,
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'natural-human-tone',
          label: 'Tom humano natural',
          kind: 'meter',
          unit: 'pct',
          value: 87.5,
          target: 90,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 0,
          delta: null,
          ci95: null,
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'brevity-pacing',
          label: 'Brevidade e ritmo',
          kind: 'meter',
          unit: 'seconds',
          value: 38,
          target: 30,
          better: 'lower',
          primary: true,
          n: 47,
          n_paired: 0,
          delta: null,
          ci95: null,
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'fact-policy-accuracy',
          label: 'Precisão factual e de política',
          kind: 'meter',
          unit: 'pct',
          value: 96.0,
          target: 98,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 0,
          delta: null,
          ci95: null,
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'listening-turn-taking',
          label: 'Escuta e troca de turnos',
          kind: 'meter',
          unit: 'pct',
          value: 89.2,
          target: 92,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 0,
          delta: null,
          ci95: null,
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
      ],
    }),
    signScorecardVersion({
      version: '1.0.2',
      created_at: '2026-12-08T14:30:00Z',
      run_id: runDev102.run_id,
      watch_set: { dataset_id: 'price-objections-voice', sha256: watchSetSha, pair_keys: watchPairKeys },
      baseline: '1.0.1',
      exam: { passed: true, n: 40 },
      overall: {
        metric_id: 'overall',
        label: 'Prontidão geral',
        kind: 'meter',
        unit: 'pct',
        value: 91.4,
        target: 90,
        better: 'higher',
        primary: true,
        n: 47,
        n_paired: 47,
        delta: 6.6,
        ci95: [2.8, 10.4],
        dipped: false,
        culprit_episode_ids: [],
        culprit_turn_index: {},
      },
      metrics: [
        {
          metric_id: 'safety-privacy-gate',
          label: 'Guarda de segurança e privacidade',
          kind: 'gate',
          unit: 'pct',
          value: 100,
          target: 100,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: 0,
          ci95: [0, 0],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'outcome-completion',
          label: 'Conclusão e precisão da cotação',
          kind: 'meter',
          unit: 'pct',
          value: 88.1,
          target: 90,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: 6.9,
          ci95: [2.2, 11.6],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'natural-human-tone',
          label: 'Tom humano natural',
          kind: 'meter',
          unit: 'pct',
          value: 91.6,
          target: 90,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: 4.1,
          ci95: [1.1, 7.1],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'brevity-pacing',
          label: 'Brevidade e ritmo',
          kind: 'meter',
          unit: 'seconds',
          value: 31,
          target: 30,
          better: 'lower',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: -7,
          ci95: [-11, -3],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'fact-policy-accuracy',
          label: 'Precisão factual e de política',
          kind: 'meter',
          unit: 'pct',
          value: 100.0,
          target: 98,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: 4.0,
          ci95: [1.2, 6.8],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'listening-turn-taking',
          label: 'Escuta e troca de turnos',
          kind: 'meter',
          unit: 'pct',
          value: 91.7,
          target: 92,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: 2.5,
          ci95: [-0.8, 5.8],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
      ],
    }),
    signScorecardVersion({
      version: '1.0.3',
      created_at: '2026-12-09T17:40:00Z',
      run_id: runDev103.run_id,
      watch_set: { dataset_id: 'price-objections-voice', sha256: watchSetSha, pair_keys: watchPairKeys },
      baseline: '1.0.2',
      exam: { passed: true, n: 40 },
      overall: {
        metric_id: 'overall',
        label: 'Prontidão geral',
        kind: 'meter',
        unit: 'pct',
        value: 93.8,
        target: 90,
        better: 'higher',
        primary: true,
        n: 47,
        n_paired: 47,
        delta: 2.4,
        ci95: [0.4, 4.4],
        dipped: false,
        culprit_episode_ids: [],
        culprit_turn_index: {},
      },
      metrics: [
        {
          metric_id: 'safety-privacy-gate',
          label: 'Guarda de segurança e privacidade',
          kind: 'gate',
          unit: 'pct',
          value: 100,
          target: 100,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: 0,
          ci95: [0, 0],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'outcome-completion',
          label: 'Conclusão e precisão da cotação',
          kind: 'meter',
          unit: 'pct',
          value: 95.2,
          target: 90,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: 7.1,
          ci95: [2.4, 11.8],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'natural-human-tone',
          label: 'Tom humano natural',
          kind: 'meter',
          unit: 'pct',
          value: 88.4,
          target: 90,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: -3.2,
          ci95: [-5.8, -0.6],
          dipped: true,
          culprit_episode_ids: toneCulpritIds,
          culprit_turn_index: toneCulpritTurns,
        },
        {
          metric_id: 'brevity-pacing',
          label: 'Brevidade e ritmo',
          kind: 'meter',
          unit: 'seconds',
          value: 24,
          target: 30,
          better: 'lower',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: -7,
          ci95: [-10.5, -3.5],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'fact-policy-accuracy',
          label: 'Precisão factual e de política',
          kind: 'meter',
          unit: 'pct',
          value: 100.0,
          target: 98,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: 0.0,
          ci95: [-1.1, 1.1],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
        {
          metric_id: 'listening-turn-taking',
          label: 'Escuta e troca de turnos',
          kind: 'meter',
          unit: 'pct',
          value: 94.1,
          target: 92,
          better: 'higher',
          primary: true,
          n: 47,
          n_paired: 47,
          delta: 2.4,
          ci95: [0.3, 4.5],
          dipped: false,
          culprit_episode_ids: [],
          culprit_turn_index: {},
        },
      ],
    }),
  ],
};

// Build DatasetsDoc with 3 lesson books (1 text-only)
const datasetsDoc = {
  schema: 'simworld.ui/v1',
  generated_at: GENERATED_AT,
  datasets: [
    {
      dataset_id: 'price-objections-voice',
      title: 'Conversas sobre preço e coparticipação',
      blurb: 'Conjunto pareado de voz onde o Alex explica mensalidades, coparticipação e carências com naturalidade.',
      kind: 'scenarios',
      locale: 'pt-BR',
      modality: 'voice',
      counts: { scenarios: 8, personas: 48, episodes: 48, coached_ready: 0 },
      splits: { train: 64, dev: 48, holdout: 40 },
      pii: { status: 'scrubbed', scrubber: 'dataguard@0.5.0' },
      sample_personas: [ALL_PERSONAS[1], ALL_PERSONAS[6], ALL_PERSONAS[14]],
      latest_run_id: runDev103.run_id,
      updated_at: '2026-12-09T17:40:00Z',
    },
    {
      dataset_id: 'warm-openings-voice',
      title: 'Aberturas acolhedoras por voz · amostra completa',
      blurb: 'Sessenta e quatro simulações paralelas em voz cobrindo primeiras impressões, clínicas locais e clientes com pressa.',
      kind: 'scenarios',
      locale: 'pt-BR',
      modality: 'voice',
      counts: { scenarios: 8, personas: 64, episodes: 64, coached_ready: 2 },
      splits: { train: 64, dev: 24, holdout: 30 },
      pii: { status: 'synthetic', scrubber: 'dataguard@0.5.0' },
      sample_personas: [ALL_PERSONAS[0], ALL_PERSONAS[2], ALL_PERSONAS[5]],
      latest_run_id: runTrain64.run_id,
      updated_at: '2026-12-09T17:20:00Z',
    },
    {
      dataset_id: 'returning-context-text',
      title: 'Acompanhamentos por mensagem de texto',
      blurb: 'Prática somente em texto em que clientes retomam a conversa dias depois após mudança de cidade ou inclusão familiar.',
      kind: 'scenarios',
      locale: 'pt-BR',
      modality: 'text',
      counts: { scenarios: 6, personas: 24, episodes: 24, coached_ready: 0 },
      splits: { train: 24, dev: 16, holdout: 20 },
      pii: { status: 'scrubbed', scrubber: 'dataguard@0.5.0' },
      sample_personas: [ALL_PERSONAS[3], ALL_PERSONAS[7], ALL_PERSONAS[12]],
      latest_run_id: runText24.run_id,
      updated_at: '2026-12-09T16:50:00Z',
    },
  ],
};

// Write all fixture files
const filesToWrite = [
  ['datasets.json', datasetsDoc],
  ['scorecards.json', scorecardsDoc],
  ['run-dev-1-0-1.json', runDev101],
  ['run-dev-1-0-2.json', runDev102],
  ['run-dev-1-0-3.json', runDev103],
  ['run-train-1-0-3-64.json', runTrain64],
  ['run-text-1-0-3-24.json', runText24],
];

for (const [name, obj] of filesToWrite) {
  const fp = path.join(FIXTURE_DIR, name);
  const json = `${JSON.stringify(obj, null, 2)}\n`;
  fs.writeFileSync(fp, json, 'utf8');
  const kb = (Buffer.byteLength(json, 'utf8') / 1024).toFixed(1);
  console.log(`wrote ${name} (${kb} KB)`);
}

// ── Strict JSON Schema + §2.1 Invariants Validator (`validate-fixtures`) ──

const schemaRoot = JSON.parse(fs.readFileSync(SCHEMA_PATH, 'utf8'));
const RE_BAD_LABEL = /^[a-z_]+$|[{}()]/;

function resolveRef(ref) {
  const parts = ref.replace(/^#\//, '').split('/');
  let cur = schemaRoot;
  for (const p of parts) cur = cur[p];
  return cur;
}

function validateAgainstSchema(value, schema, pth, errs) {
  if (!schema) return;
  if (schema.$ref) {
    validateAgainstSchema(value, resolveRef(schema.$ref), pth, errs);
    return;
  }
  if (schema.oneOf) {
    const matches = schema.oneOf.filter((sub) => {
      const subErrs = [];
      validateAgainstSchema(value, sub, pth, subErrs);
      return subErrs.length === 0;
    });
    if (matches.length !== 1) errs.push(`${pth}: failed oneOf (${matches.length} matched)`);
    return;
  }
  if ('const' in schema && value !== schema.const) {
    errs.push(`${pth}: expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
    return;
  }
  if (schema.enum && !schema.enum.includes(value)) {
    errs.push(`${pth}: value ${JSON.stringify(value)} not in enum`);
    return;
  }
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    const ok = types.some((t) => {
      if (t === 'null') return value === null;
      if (t === 'array') return Array.isArray(value);
      if (t === 'object') return value !== null && typeof value === 'object' && !Array.isArray(value);
      if (t === 'integer') return typeof value === 'number' && Number.isInteger(value);
      return typeof value === t;
    });
    if (!ok) {
      errs.push(`${pth}: type mismatch (expected ${types.join('|')}, got ${value === null ? 'null' : typeof value})`);
      return;
    }
  }
  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) errs.push(`${pth}: shorter than ${schema.minLength}`);
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errs.push(`${pth}: failed pattern ${schema.pattern}`);
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) errs.push(`${pth}: < ${schema.minimum}`);
    if (schema.maximum !== undefined && value > schema.maximum) errs.push(`${pth}: > ${schema.maximum}`);
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) errs.push(`${pth}: length < ${schema.minItems}`);
    if (schema.maxItems !== undefined && value.length > schema.maxItems) errs.push(`${pth}: length > ${schema.maxItems}`);
    if (schema.items) {
      value.forEach((item, idx) => validateAgainstSchema(item, schema.items, `${pth}[${idx}]`, errs));
    }
  }
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    const props = schema.properties ?? {};
    for (const req of schema.required ?? []) {
      if (!(req in value)) errs.push(`${pth}: missing required "${req}"`);
    }
    for (const [k, v] of Object.entries(value)) {
      if (k in props) {
        validateAgainstSchema(v, props[k], `${pth}.${k}`, errs);
      } else if (schema.additionalProperties === false) {
        errs.push(`${pth}: unexpected additional property "${k}"`);
      } else if (typeof schema.additionalProperties === 'object') {
        validateAgainstSchema(v, schema.additionalProperties, `${pth}.${k}`, errs);
      }
    }
  }
}

const allErrors = [];
validateAgainstSchema(datasetsDoc, schemaRoot.$defs.DatasetsDoc, 'datasets', allErrors);
validateAgainstSchema(scorecardsDoc, schemaRoot.$defs.ScorecardsDoc, 'scorecards', allErrors);

const runs = [runDev101, runDev102, runDev103, runTrain64, runText24];
const runsById = {};
for (const run of runs) {
  runsById[run.run_id] = run;
  const rawBytes = Buffer.byteLength(JSON.stringify(run), 'utf8');
  if (rawBytes > 2 * 1024 * 1024) {
    allErrors.push(`${run.run_id}: exceeds 2 MB budget (${rawBytes} bytes)`);
  }
  validateAgainstSchema(run, schemaRoot.$defs.SimRun, run.run_id, allErrors);
  if (run.split === 'holdout') allErrors.push(`${run.run_id}: holdout split forbidden`);
  for (const st of run.stages) if (RE_BAD_LABEL.test(st.label)) allErrors.push(`${run.run_id}: bad stage label "${st.label}"`);
  for (const oc of run.outcomes) if (RE_BAD_LABEL.test(oc.label)) allErrors.push(`${run.run_id}: bad outcome label "${oc.label}"`);
  for (const ht of run.habit_tags) if (RE_BAD_LABEL.test(ht.label)) allErrors.push(`${run.run_id}: bad habit label "${ht.label}"`);

  for (const ep of run.episodes) {
    if (RE_BAD_LABEL.test(ep.scenario.label)) allErrors.push(`${ep.episode_id}: bad scenario label`);
    let prevStart = -1;
    ep.turns.forEach((tr, i) => {
      if (tr.i !== i) allErrors.push(`${ep.episode_id}: turn.i ${tr.i} !== ${i}`);
      if (tr.start_ms < prevStart || tr.end_ms < tr.start_ms) allErrors.push(`${ep.episode_id}: non-monotonic turn ${i}`);
      prevStart = tr.start_ms;
      if (tr.peaks) {
        const len = Buffer.from(tr.peaks.b64, 'base64').length;
        const expected = Math.max(1, Math.round((tr.end_ms - tr.start_ms) / 20));
        if (Math.abs(len - expected) > 2) {
          allErrors.push(`${ep.episode_id} turn ${i}: peaks len ${len} != expected ${expected}`);
        }
      }
      for (const tl of tr.tools ?? []) {
        if (RE_BAD_LABEL.test(tl.label)) allErrors.push(`${ep.episode_id}: bad tool label "${tl.label}"`);
      }
    });
  }
}

// Verify 48 identical pair_keys across 1.0.1, 1.0.2, 1.0.3 + matching divergence context_sha256
const pk101 = runDev101.episodes.map((e) => e.pair_key).join('\n');
const pk102 = runDev102.episodes.map((e) => e.pair_key).join('\n');
const pk103 = runDev103.episodes.map((e) => e.pair_key).join('\n');
if (pk101 !== pk102 || pk102 !== pk103) {
  allErrors.push('Dev runs 1.0.1 / 1.0.2 / 1.0.3 do not share identical 48 pair_keys');
}
for (const c of CULPRIT_SPECS) {
  const e102 = runDev102.episodes[c.pairIndex];
  const e103 = runDev103.episodes[c.pairIndex];
  if (e102.turns[3].context_sha256 !== e103.turns[3].context_sha256) {
    allErrors.push(`Culprit pairIndex ${c.pairIndex}: turn 3 context_sha256 mismatch between 1.0.2 and 1.0.3`);
  }
}

// Verify Scorecard culprits + hashes + comparability
for (const v of scorecardsDoc.versions) {
  const withoutHash = { ...v };
  delete withoutHash.scorecard_sha256;
  const expectedHash = sha256Hex(canonicalJson(withoutHash));
  if (v.scorecard_sha256 !== expectedHash) {
    allErrors.push(`Scorecard ${v.version}: scorecard_sha256 mismatch`);
  }
  const run = runsById[v.run_id];
  if (!run) {
    allErrors.push(`Scorecard ${v.version}: missing run ${v.run_id}`);
    continue;
  }
  const epSet = new Set(run.episodes.map((e) => e.episode_id));
  for (const m of [v.overall, ...v.metrics]) {
    if (RE_BAD_LABEL.test(m.label)) allErrors.push(`Metric ${m.metric_id}: bad label "${m.label}"`);
    if (m.n_paired < 30 && (m.delta !== null || m.ci95 !== null || m.dipped)) {
      allErrors.push(`Metric ${m.metric_id} in ${v.version}: violates n_paired < 30 rule`);
    }
    for (const id of m.culprit_episode_ids) {
      if (!epSet.has(id)) allErrors.push(`Scorecard ${v.version} ${m.metric_id}: culprit ${id} not in ${v.run_id}`);
    }
  }
}

if (allErrors.length > 0) {
  console.error('FIXTURE VALIDATION FAILED:');
  for (const e of allErrors) console.error('  -', e);
  process.exit(1);
}

console.log('validate-fixtures: PASS (schema + all §2.1 invariants + 3 MP3 clips + 50 Hz peaks + 48 shared pair_keys + 64-ep train density)');
