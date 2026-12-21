import { zipSync, strToU8 } from 'fflate';
import type { ReviewWindow } from './liveVoice';
import type { Vote } from '../components/VoiceFeedback';

export function wave(samples: Int16Array) {
  const bytes = new Uint8Array(44 + samples.byteLength);
  const view = new DataView(bytes.buffer);
  const text = (offset: number, s: string) => bytes.set(new TextEncoder().encode(s), offset);
  text(0, 'RIFF');
  view.setUint32(4, bytes.length - 8, true);
  text(8, 'WAVEfmt ');
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true);
  view.setUint16(22, 1, true);
  view.setUint32(24, 24000, true);
  view.setUint32(28, 48000, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  text(36, 'data');
  view.setUint32(40, samples.byteLength, true);
  bytes.set(new Uint8Array(samples.buffer, samples.byteOffset, samples.byteLength), 44);
  return bytes;
}

export function replySpan(audio: ReviewWindow, turn: string | null) {
  const cues = audio.cues.filter((c) => c.turn_id === turn);
  if (!cues.length) return null;
  return {
    from_s: cues[0].from_s,
    to_s: cues[cues.length - 1].to_s,
    partial: cues.some((c) => c.status === 'partial'),
  };
}

const names = { mic: 'mic_mix.wav', routed: 'routed.wav', played: 'alex_played_ref.wav' } as const;
export async function buildArchive(audio: ReviewWindow, votes: Record<string, Vote>) {
  const files: Record<string, Uint8Array> = {};
  const tracks = [];
  for (const key of ['mic', 'routed', 'played'] as const) {
    if (!audio[key]?.length || audio[key].length !== audio.end - audio.start)
      throw Error('Unaligned capture');
    const wav = wave(audio[key]);
    files[names[key]] = wav;
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', wav));
    tracks.push({
      file: names[key],
      sha256: Array.from(digest, (x) => x.toString(16).padStart(2, '0')).join(''),
      from_s: audio.start,
      to_s: audio.end,
      valid_samples: audio[key].length,
      gaps: [],
    });
  }
  const ratings = audio.cues.flatMap((cue) => {
    const vote = votes[cue.turn_id];
    return vote?.label ? [{ ...cue, ...vote }] : [];
  });
  const manifest = {
    schema: 'alex.voice.review.v1',
    mode: audio.mode,
    session_id: audio.session,
    take_id: audio.take,
    sample_rate: 24000,
    channels: 1,
    format: 'pcm_s16le',
    s_start: audio.start,
    s_end: audio.end,
    device: audio.device,
    filters: audio.filters,
    tracks,
    cues: audio.cues,
    ratings,
    rights: {
      local_review: true,
      acoustic_training: false,
      duplex_training: false,
      brain_training: false,
      timbre_clone_allowed: false,
      publication: false,
      redistribution: false,
    },
  };
  files['manifest.jsonl'] = strToU8(JSON.stringify(manifest) + '\n');
  return zipSync(files, { level: 0 });
}
