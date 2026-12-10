import { useCallback, useEffect, useRef, useState, type CSSProperties, type FormEvent, type RefObject } from 'react';
import type { Turn } from '../flow/useAlex';
import { canRecognize, listen, micOrigin, openMicMeter, Speaker, takeSentences, type Listening, type MicMeter } from '../lib/speech';
import { CloseIcon, MicIcon, SendIcon } from './icons';

export type VoicePhase = 'ready' | 'listening' | 'thinking' | 'speaking' | 'paused';

const WELCOME = 'Oi, eu sou o Alex. Me conte o que você gostaria de construir comigo — código, atendimento ao cliente, colega de equipe ou assistente pessoal?';
const QUICK = ['Vamos montar um agente de atendimento', 'Me ajude com código', 'Seja meu colega de equipe'];
const NO_MIC = 'O microfone precisa de HTTPS ou localhost — você ainda pode conversar tocando em uma frase ou digitando aqui';

const typingTarget = (target: EventTarget | null): boolean =>
  target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLButtonElement;

interface VoiceStageProps {
  turns: Turn[];
  busy: boolean;
  level: RefObject<number>;
  onPhase: (phase: VoicePhase) => void;
  onSay: (text: string) => boolean;
  onClose: () => void;
}

export function VoiceStage({ turns, busy, level, onPhase, onSay, onClose }: VoiceStageProps) {
  const [muted, setMuted] = useState(false);
  const [speaking, setSpeaking] = useState(true);
  const [awaiting, setAwaiting] = useState(false);
  const [hearing, setHearing] = useState(false);
  const [micReady, setMicReady] = useState(false);
  const [canHear, setCanHear] = useState(canRecognize);
  const [heard, setHeard] = useState('');
  const [said, setSaid] = useState(WELCOME);
  const [silent, setSilent] = useState(false);
  const [note, setNote] = useState(() => (micOrigin() ? '' : NO_MIC));
  const [draft, setDraft] = useState('');
  const [listenTick, setListenTick] = useState(0);

  const stage = useRef<HTMLDivElement>(null);
  const typeField = useRef<HTMLInputElement>(null);
  const speaker = useRef<Speaker | null>(null);
  const meter = useRef<MicMeter | null>(null);
  const reply = useRef<{ after: string | null; id: string | null; consumed: number }>({ after: null, id: null, consumed: 0 });

  const phase: VoicePhase = muted ? 'paused' : speaking ? 'speaking' : awaiting ? 'thinking' : hearing ? 'listening' : 'ready';
  const phaseRef = useRef(phase);
  phaseRef.current = phase;
  useEffect(() => { onPhase(phase); }, [phase, onPhase]);

  const speak = useCallback((text: string) => {
    if (!text.trim() || !speaker.current) return;
    setSpeaking(true);
    speaker.current.say(text);
  }, []);

  useEffect(() => {
    let gone = false;
    const voice = new Speaker({
      onSentence: (text) => { if (!gone) { setSaid(text); setSilent(!voice.audible); } },
      onIdle: () => { if (!gone) setSpeaking(false); },
    });
    speaker.current = voice;
    const hello = window.setTimeout(() => voice.say(WELCOME), 420);

    if (micOrigin()) {
      openMicMeter().then(
        (opened) => {
          if (gone) { opened.close(); return; }
          meter.current = opened;
          setMicReady(true);
        },
        () => {
          if (gone) return;
          setCanHear(false);
          setNote('Não consegui abrir o microfone aqui — você ainda pode conversar tocando em uma frase ou digitando');
        },
      );
    }
    stage.current?.focus();
    return () => {
      gone = true;
      window.clearTimeout(hello);
      voice.cancel();
      speaker.current = null;
      meter.current?.close();
      meter.current = null;
      level.current = 0;
    };
  }, [level]);

  const submit = useCallback((text: string) => {
    const words = text.trim();
    if (!words) return;
    const lastTurn = turns[turns.length - 1];
    if (!onSay(words)) { setNote('Ainda estou respondendo — só um instante'); return; }
    speaker.current?.cancel();
    setSpeaking(false);
    reply.current = { after: lastTurn?.id ?? null, id: null, consumed: 0 };
    setHeard(words);
    setAwaiting(true);
    setMuted(false);
  }, [onSay, turns]);

  const wantEars = canHear && micReady && !muted && !speaking && !awaiting;
  const submitRef = useRef(submit);
  submitRef.current = submit;
  useEffect(() => {
    if (!wantEars) return;
    let live = true;
    let retry = 0;
    const session: Listening | null = listen({
      onWords: (text, final) => {
        if (!live) return;
        setHeard(text);
        if (final) submitRef.current(text);
      },
      onEnd: (problem) => {
        if (!live) return;
        setHearing(false);
        if (problem) { setCanHear(false); setNote(`${problem} — você ainda pode conversar tocando em uma frase ou digitando`); return; }
        retry = window.setTimeout(() => setListenTick((n) => n + 1), 280);
      },
    });
    if (!session) { setCanHear(false); return; }
    setHearing(true);
    return () => {
      live = false;
      window.clearTimeout(retry);
      session.abort();
      setHearing(false);
    };
  }, [wantEars, listenTick]);

  useEffect(() => {
    if (!awaiting) return;
    const track = reply.current;
    const last = turns[turns.length - 1];
    if (!last || last.role !== 'alex' || last.id === track.after) {
      if (!busy && last && last.id !== track.after) setAwaiting(false);
      return;
    }
    if (track.id !== last.id) { track.id = last.id; track.consumed = 0; }
    const { sentences, consumed } = takeSentences(last.prose, track.consumed);
    track.consumed = consumed;
    sentences.forEach(speak);
    if (!busy && !last.typing && !last.wait) {
      speak(last.prose.slice(track.consumed));
      track.consumed = last.prose.length;
      setAwaiting(false);
    }
  }, [awaiting, turns, busy, speak]);

  useEffect(() => {
    let raf = 0;
    let shown = 0;
    const tick = (now: number) => {
      raf = requestAnimationFrame(tick);
      const at = phaseRef.current;
      const target = at === 'speaking' ? speaker.current?.level(now) ?? 0 : at === 'listening' ? meter.current?.level() ?? 0 : 0;
      shown += (target - shown) * (target > shown ? 0.5 : 0.16);
      if (shown < 0.004) shown = 0;
      level.current = shown;
      stage.current?.style.setProperty('--bt-level', shown.toFixed(3));
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [level]);

  const mutedRef = useRef(muted);
  mutedRef.current = muted;
  const toggleMute = useCallback(() => {
    if (!mutedRef.current) {
      speaker.current?.cancel();
      setSpeaking(false);
      setAwaiting(false);
    }
    setMuted(!mutedRef.current);
  }, []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { event.stopPropagation(); onClose(); return; }
      if (event.code !== 'Space' || typingTarget(event.target) || event.repeat) return;
      event.preventDefault();
      if (canHear && micReady) toggleMute(); else typeField.current?.focus();
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [onClose, canHear, micReady, toggleMute]);

  const sendDraft = (event: FormEvent) => {
    event.preventDefault();
    if (!draft.trim()) return;
    submit(draft);
    setDraft('');
  };

  const liveMic = canHear && micReady;
  const status =
    phase === 'paused' ? 'Silenciado'
    : phase === 'speaking' ? (silent ? 'Falando… apenas legendas' : 'Falando…')
    : phase === 'thinking' ? 'Pensando…'
    : phase === 'listening' ? 'Ouvindo…'
    : liveMic ? 'Pronto — pode falar'
    : canHear && micOrigin() ? 'Ativando o microfone…'
    : 'Pronto — toque em uma frase ou pressione Espaço para digitar';
  const fromAlex = phase === 'speaking' || !heard;
  const caption = fromAlex ? said : heard;

  return (
    <div className="bt-pane bt-voice-pane">
      <div ref={stage} className="bt-voice-stage" role="dialog" aria-modal="true" aria-label="Conversa por voz com o Alex" data-phase={phase} tabIndex={-1} style={{ '--bt-level': 0 } as CSSProperties}>
        <div className="bt-voice-orb">
          <span className="bt-voice-ring" aria-hidden="true" />
          <span className="bt-voice-ring bt-voice-ring-2" aria-hidden="true" />
          <span className="bt-voice-seat" data-orb-anchor="voice" aria-hidden="true" />
        </div>
        <div className="bt-voice-name">Alex<span>alex-talk</span></div>
        <div className="bt-voice-status" role="status">
          {phase === 'thinking' ? <span className="bt-shimmer">{status}</span> : status}
        </div>
        <div className="bt-voice-caption" key={`${fromAlex ? 'alex' : 'you'}:${caption.slice(0, 12)}`} data-from={fromAlex ? 'alex' : 'you'} data-quiet={phase !== 'speaking' && fromAlex ? '' : undefined} aria-live="polite">
          {caption}
        </div>

        <div className="bt-voice-quick" role="group" aria-label="Dizer uma frase">
          {QUICK.map((phrase) => (
            <button key={phrase} type="button" className="bt-voice-pill" disabled={phase === 'thinking'} onClick={() => submit(phrase)}>
              <i aria-hidden="true" />{phrase}
            </button>
          ))}
        </div>
        {!liveMic && (
          <form className="bt-voice-type" onSubmit={sendDraft}>
            <input ref={typeField} type="text" value={draft} onChange={(event) => setDraft(event.target.value)} placeholder="Ou digite o que gostaria de dizer…" aria-label="Digite o que gostaria de dizer" enterKeyHint="send" autoComplete="off" />
            <button type="submit" aria-label="Falar" disabled={!draft.trim() || phase === 'thinking'}><SendIcon size={14} /></button>
          </form>
        )}
        {note && <div className="bt-voice-note">{note}</div>}
      </div>

      <div className="bt-voice-bar">
        <button type="button" className="bt-voice-btn" aria-pressed={phase === 'paused'} aria-label={phase === 'paused' ? 'Ativar áudio' : 'Silenciar'} title={phase === 'paused' ? 'Ativar áudio' : 'Silenciar'} onClick={toggleMute}>
          <MicIcon size={20} />
          {phase === 'paused' ? <span className="bt-voice-slash" aria-hidden="true" /> : null}
        </button>
        <button type="button" className="bt-voice-btn bt-voice-end" aria-label="Encerrar conversa por voz" title="Encerrar conversa por voz (Esc)" onClick={onClose}>
          <CloseIcon size={20} />
        </button>
      </div>
      <div className="bt-voice-credit">Com voz Fish Audio</div>
    </div>
  );
}
