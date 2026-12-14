import { useEffect, useRef, useState, type RefObject } from 'react';
import type { Turn } from '../flow/useAlex';
import { LiveVoice, type ReviewWindow } from '../lib/liveVoice';
import { micOrigin, takeSentences } from '../lib/speech';
import { Review, VoiceFeedback, type Vote } from './VoiceFeedback';
import { CloseIcon, MicIcon } from './icons';
import '../styles/voice.css';

export type VoicePhase = 'ready' | 'listening' | 'thinking' | 'speaking' | 'paused';

interface VoiceStageProps {
  initialCheck: boolean;
  turns: Turn[];
  busy: boolean;
  level: RefObject<number>;
  onPhase: (phase: VoicePhase) => void;
  onSay: (text: string) => boolean;
  onStop: (id: string | undefined, prefix: string) => void;
  onClose: () => void;
  votes: Record<string, Vote>;
  onVote: (id: string, vote: Vote) => void;
}

export function VoiceStage(props: VoiceStageProps) {
  const { turns, busy, level, onPhase, onClose, onVote, votes } = props;
  const [offline, setOffline] = useState(props.initialCheck);
  const [attempt, retry] = useState(0);
  const [state, setState] = useState<'connecting' | 'ready' | 'starting' | 'live' | 'failed'>('connecting');
  const [local, setLocal] = useState(false);
  const [muted, setMuted] = useState(false);
  const [spoken, setSpoken] = useState<string | null>(null);
  const [heard, setHeard] = useState('');
  const [note, setNote] = useState('');
  const [review, setReview] = useState(props.initialCheck);
  const [replay, setReplay] = useState(false);
  const [audio, setAudio] = useState<ReviewWindow | null>(null);
  const [advanced, setAdvanced] = useState(false);
  const [echo, setEcho] = useState(true);
  const [device, setDevice] = useState('');
  const [timeline, setTimeline] = useState<string[]>([]);
  const [answer, setAnswer] = useState<string | null>(null);
  const voiceCredit = offline ? 'Microfone local' : 'Voz do servidor (/_alex/voice/speak)';
  const stage = useRef<HTMLDivElement>(null);
  const voice = useRef<LiveVoice | null>(null);
  const latest = useRef(props);
  latest.current = props;
  const tracking = useRef<{ after?: string; id?: string; consumed: number } | null>(null);
  const phase: VoicePhase =
    state !== 'live' ? 'ready' : muted ? 'paused' : spoken ? 'speaking' : busy ? 'thinking' : 'listening';
  useEffect(() => onPhase(phase), [phase, onPhase]);

  const reply = useRef<string | undefined>(undefined);
  function interrupt(reset = false) {
    const call = voice.current;
    const ownsReply = tracking.current || call?.hasPending;
    tracking.current = null;
    if (!offline && ownsReply) latest.current.onStop(reply.current, call?.completedPrefix ?? '');
    reply.current = undefined;
    call?.cancel(reset);
  }

  useEffect(() => {
    stage.current?.focus();
    setNote('');
    setState('connecting');
    setMuted(false);
    setSpoken(null);
    setAnswer(null);
    setAudio(null);
    setHeard('');
    setTimeline([]);
    setDevice('');
    setEcho(true);
    tracking.current = null;
    if (!micOrigin() || !window.AudioWorkletNode) {
      setState('failed');
      setNote('Use um navegador com microfone e áudio seguro em localhost ou HTTPS.');
      return;
    }
    const call = new LiveVoice(
      {
        ready(local) {
          setLocal(local);
          setState('ready');
        },
        started(s) {
          setDevice(
            [
              ['Eco', s.echoCancellation],
              ['Ruído', s.noiseSuppression],
              ['Ganho', s.autoGainControl],
            ]
              .map(([k, v]) => k + ' ' + (v === undefined ? 'desconhecido' : v ? 'ligado' : 'desligado'))
              .join(' · '),
          );
          setState('live');
        },
        failure(message) {
          if (!offline && (tracking.current || call.hasPending))
            latest.current.onStop(reply.current, call.completedPrefix);
          tracking.current = null;
          reply.current = undefined;
          setState('failed');
          setNote(message);
          setSpoken(null);
          setAudio(null);
        },
        playback(text) {
          setSpoken(text);
          const id = reply.current;
          if (text && id && !latest.current.votes[id])
            latest.current.onVote(id, { label: '', correction: '' });
        },
        event(stage, sample) {
          setTimeline((t) => [...t.slice(-4), (sample / 24000).toFixed(2) + ' s · ' + stage]);
        },
        words(text) {
          setHeard(text);
          interrupt();
          const current = latest.current;
          if (!current.onSay(text)) {
            setNote('A transcrição não foi enviada.');
            return;
          }
          tracking.current = { after: current.turns.at(-1)?.id, consumed: 0 };
          setAnswer(null);
          setNote('');
        },
      },
      offline,
    );
    voice.current = call;
    let frame = 0;
    const draw = () => {
      level.current = call.level;
      stage.current?.style.setProperty('--bt-level', String(call.level));
      stage.current?.style.setProperty(
        '--owl-frame',
        (Math.min(3, Math.floor(call.level * 5)) * 100) / 3 + '%',
      );
      frame = requestAnimationFrame(draw);
    };
    frame = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(frame);
      interrupt();
      call.close();
      voice.current = null;
      level.current = 0;
    };
  }, [attempt, level, offline]);

  useEffect(() => {
    const cursor = tracking.current;
    const last = turns.at(-1);
    if (!cursor || !last || last.role !== 'alex' || last.id === cursor.after || muted || state !== 'live')
      return;
    if (!cursor.id) {
      cursor.id = last.id;
      reply.current = last.id;
      voice.current?.beginReply(last.id);
      setAnswer(last.id);
    }
    if (last.id !== cursor.id) return;
    const { sentences, consumed } = takeSentences(last.prose, cursor.consumed);
    cursor.consumed = consumed;
    for (const text of sentences) voice.current?.say(text);
    if (!busy && !last.typing && !last.wait) {
      voice.current?.say(last.prose.slice(consumed));
      tracking.current = null;
    }
  }, [turns, busy, state, muted]);

  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', key, true);
    return () => window.removeEventListener('keydown', key, true);
  }, [onClose]);

  function mute(value: boolean) {
    if (value && !offline && (tracking.current || voice.current?.hasPending)) {
      latest.current.onStop(reply.current, voice.current?.completedPrefix ?? '');
      tracking.current = null;
      reply.current = undefined;
    }
    voice.current?.mute(value);
    setMuted(value);
  }
  function listen(replyOnly: boolean) {
    const captured = voice.current?.window();
    if (!captured) return;
    setReplay(replyOnly);
    setAudio(captured);
    mute(true);
  }
  const active = state === 'live';
  const status =
    state === 'connecting'
      ? 'Conectando…'
      : state === 'starting'
        ? 'Abrindo o microfone…'
        : state === 'failed'
          ? 'Áudio indisponível'
          : state === 'ready'
            ? 'Microfone fechado'
            : muted
              ? 'Pausado'
              : offline
                ? spoken
                  ? 'Reproduzindo sua gravação'
                  : 'Teste local'
                : spoken
                  ? 'Falando'
                  : busy
                    ? 'Pensando…'
                    : 'Ouvindo';
  const response = turns.find((t) => t.id === answer);
  return (
    <div className="bt-pane bt-voice-pane">
      <div
        ref={stage}
        className="bt-voice-stage owl-stage"
        role="dialog"
        aria-modal="true"
        aria-label="Conversar com Alex"
        data-phase={phase}
        tabIndex={-1}
      >
        <div className="bt-voice-orb">
          <span className="bt-voice-ring" aria-hidden="true" />
          <span className="owl-sprite" aria-hidden="true" />
        </div>
        <div className="bt-voice-name">{offline ? 'Teste de microfone' : 'Alex'}</div>
        <div role="status" className="bt-voice-status">
          {status}
          {review && active && !muted ? ' · Revisão em memória' : ''}
        </div>
        {(state === 'ready' || state === 'failed') && (
          <button
            type="button"
            className="bt-voice-pill"
            onClick={() => {
              setReview(!offline);
              setOffline(!offline);
            }}
          >
            {offline ? 'Voltar à conversa por voz' : 'Testar microfone sem enviar áudio'}
          </button>
        )}
        {state === 'ready' && offline && (
          <>
            <p>
              O navegador guarda até 30 segundos em memória. Fale uma frase e reproduza os últimos 5 segundos
              para testar o eco. A gravação fica neste navegador.
            </p>
            <button
              type="button"
              className="bt-voice-pill"
              disabled={busy}
              onClick={() => {
                setState('starting');
                void voice.current?.start(false, true);
              }}
            >
              Gravar teste local
            </button>
          </>
        )}
        {state === 'ready' && !offline && (
          <>
            <p>
              {local
                ? 'Conexão local. O serviço pode encaminhar o áudio.'
                : 'O áudio será enviado ao serviço remoto.'}{' '}
              A transcrição entra no histórico do chat.
            </p>
            <label>
              <input type="checkbox" checked={review} onChange={(e) => setReview(e.target.checked)} /> Guardar
              os últimos 30 s em memória para ouvir
            </label>
            <button
              className="bt-voice-pill"
              type="button"
              disabled={busy}
              onClick={() => {
                setState('starting');
                void voice.current?.start(!local, review);
              }}
            >
              {local ? 'Iniciar conversa' : 'Permitir envio e iniciar'}
            </button>
          </>
        )}
        {state === 'failed' && (
          <button className="bt-voice-pill" type="button" onClick={() => retry((a) => a + 1)}>
            Tentar novamente
          </button>
        )}
        {active && offline && !muted && (
          <p>
            {spoken
              ? 'Fale junto ou deixe o microfone aberto.'
              : 'Fale por alguns segundos e toque em “Testar eco”. Depois, ouça o trecho para comparar.'}
          </p>
        )}
        {heard && <p className="owl-heard">{heard}</p>}
        {response?.role === 'alex' && (
          <div className="owl-reply" aria-live="polite">
            {spoken ?? response.prose}
          </div>
        )}
        {answer && votes[answer] && (
          <VoiceFeedback
            vote={votes[answer]}
            replay={
              review && active && !muted && voice.current?.canReplay(answer) ? () => listen(true) : undefined
            }
            change={(v) => onVote(answer, v)}
          />
        )}
        {note && (
          <div role="alert" className="bt-voice-note">
            {note}
          </div>
        )}
        {audio && (
          <Review
            audio={audio}
            turn={answer}
            votes={votes}
            replay={replay}
            discard={() => {
              setAudio(null);
              mute(false);
            }}
          />
        )}
        {active && !audio && (
          <div className="owl-controls">
            <button type="button" className="bt-voice-pill" aria-pressed={muted} onClick={() => mute(!muted)}>
              <MicIcon size={15} />
              {muted ? 'Retomar' : 'Silenciar'}
            </button>
            {offline && !spoken && !muted && (
              <button type="button" className="bt-voice-pill" onClick={() => voice.current?.checkEcho()}>
                Testar eco · 5 s
              </button>
            )}
            {!muted && (!offline || spoken) && (
              <button type="button" className="bt-voice-pill" onClick={() => interrupt(true)}>
                Interromper
              </button>
            )}
            {review && !muted && (
              <button type="button" className="bt-voice-pill" onClick={() => listen(false)}>
                Ouvir trecho
              </button>
            )}
            <button
              type="button"
              className="bt-voice-pill"
              aria-pressed={advanced}
              onClick={() => setAdvanced(!advanced)}
            >
              Avançado
            </button>
          </div>
        )}
        {advanced && active && (
          <div className="owl-diagnostics">
            <label>
              <input
                type="checkbox"
                checked={echo}
                onChange={(e) => {
                  setEcho(e.target.checked);
                  if (voice.current) voice.current.echo = e.target.checked;
                }}
              />{' '}
              Subtrair eco do Alex
            </label>
            <p>Dispositivo · {device}</p>
            <p>Captura 24 kHz · Eco 60 Hz{!offline && ' · Detecção 50 Hz · Transcrição 16 kHz'}</p>
            {timeline.map((t, i) => (
              <div key={i}>{t}</div>
            ))}
          </div>
        )}
        <button type="button" className="bt-voice-pill" onClick={onClose}>
          <CloseIcon size={14} /> Voltar ao chat
        </button>
      </div>
      <div className="bt-voice-credit">{voiceCredit}</div>
    </div>
  );
}
