import { useEffect, useRef, useState } from 'react';
import { wave, buildArchive, replySpan } from '../lib/voiceExport';
import type { ReviewWindow } from '../lib/liveVoice';

const marks = ['Natural', 'Estranho', 'Cortou', 'Demorou', 'Pronúncia', 'Erro', 'Eco', 'Ruído'];
export interface Vote {
  label: string;
  correction: string;
}
export function VoiceFeedback({
  vote,
  change,
  replay,
}: {
  replay?: () => void;
  vote?: Vote;
  change: (vote: Vote) => void;
}) {
  return (
    <div className="owl-vote" role="group" aria-label="Avaliar a resposta">
      {replay && (
        <button type="button" onClick={replay}>
          Ouvir
        </button>
      )}
      {marks.map((label) => (
        <button
          type="button"
          key={label}
          aria-pressed={vote?.label === label}
          onClick={() => change({ label: vote?.label === label ? '' : label, correction: '' })}
        >
          {label}
        </button>
      ))}
      {vote && ['Pronúncia', 'Erro'].includes(vote.label) && (
        <input
          aria-label="Correção opcional"
          maxLength={240}
          placeholder="Qual palavra ou correção?"
          value={vote.correction}
          onChange={(e) => change({ ...vote, correction: e.target.value })}
        />
      )}
    </div>
  );
}

const tracks = [
  ['mic', 'Microfone'],
  ['routed', 'Para transcrição'],
  ['played', 'Alex'],
] as const;
export function Review({
  audio,
  votes,
  turn,
  discard,
  replay,
}: {
  audio: ReviewWindow;
  votes: Record<string, Vote>;
  replay: boolean;
  turn: string | null;
  discard: () => void;
}) {
  const player = useRef<HTMLAudioElement | null>(null);
  const [playing, setPlaying] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(false);
  const span = replySpan(audio, turn);
  const mounted = useRef(true);
  const stop = () => {
    const current = player.current;
    if (current) {
      current.pause();
      URL.revokeObjectURL(current.src);
      player.current = null;
    }
  };
  useEffect(() => {
    mounted.current = true;
    if (replay && span) play('reply');
    return () => {
      mounted.current = false;
      stop();
    };
  }, [audio]);
  function play(key: 'mic' | 'routed' | 'played' | 'reply') {
    stop();
    if (playing === key) {
      setPlaying('');
      return;
    }
    const pcm =
      key === 'reply'
        ? span && audio.played.subarray(span.from_s - audio.start, span.to_s - audio.start)
        : audio[key];
    if (!pcm) return;
    const url = URL.createObjectURL(new Blob([wave(pcm)], { type: 'audio/wav' }));
    const clip = (player.current = new Audio(url));
    setPlaying(key);
    const end = () => {
      if (player.current === clip) {
        stop();
        setPlaying('');
      }
    };
    clip.onended = end;
    void clip.play().catch(() => {
      if (player.current === clip) setError(true);
      end();
    });
  }
  async function save() {
    setSaving(true);
    try {
      const bytes = await buildArchive(audio, votes);
      if (!mounted.current) return;
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type: 'application/zip' }));
      link.download = 'alex-' + audio.take + '.zip';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } catch {
      setError(true);
    } finally {
      if (mounted.current) setSaving(false);
    }
  }
  return (
    <div className="owl-controls">
      <p>Mesmo trecho de {((audio.end - audio.start) / 24000).toFixed(1)} s · Microfone pausado</p>
      {span && (
        <button
          type="button"
          className="bt-voice-pill"
          onClick={() => play('reply')}
          aria-pressed={playing === 'reply'}
        >
          {playing === 'reply' ? 'Pausar' : 'Ouvir resposta'}
          {span.partial ? ' · trecho parcial' : ''}
        </button>
      )}
      {error && <span role="alert">Não foi possível reproduzir ou salvar o trecho.</span>}
      {tracks.map(([key, label]) => (
        <button
          type="button"
          className="bt-voice-pill"
          key={key}
          onClick={() => play(key)}
          aria-pressed={playing === key}
        >
          {playing === key ? 'Parar' : 'Ouvir'}{' '}
          {audio.mode === 'local_check'
            ? key === 'played'
              ? 'Referência'
              : key === 'routed'
                ? 'Após filtro'
                : label
            : label}
        </button>
      ))}
      <button type="button" className="bt-voice-pill" disabled={saving} onClick={save}>
        Salvar no dispositivo
      </button>
      <button
        type="button"
        className="bt-voice-pill"
        onClick={() => {
          stop();
          discard();
        }}
      >
        Descartar e voltar
      </button>
    </div>
  );
}
