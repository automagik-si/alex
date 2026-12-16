import { useCallback, useEffect, useLayoutEffect, useRef, useState, type FormEvent, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent as ReactMouseEvent } from 'react';
import { MODEL_CHOICES } from '../lib/runtime';
import { listen, listeningBlocker, type Listening } from '../lib/speech';
import { MicIcon, PlusIcon, SendIcon, StopIcon, WaveIcon } from './icons';
import { useGlide, useMorph } from '../lib/springs';

const MAX_INPUT_HEIGHT = 160;
const keepComposerFocus = (event: ReactMouseEvent) => event.preventDefault();

function useLinger<T>(value: T | null, ms: number): [T | null, boolean] {
  const [shown, setShown] = useState(value);
  useEffect(() => {
    if (value !== null) { setShown(value); return; }
    const timer = window.setTimeout(() => setShown(null), ms);
    return () => window.clearTimeout(timer);
  }, [value, ms]);
  return [value ?? shown, value === null && shown !== null];
}

function useDictation(onWords: (text: string, final: boolean) => void) {
  const [listening, setListening] = useState(false);
  const [note, setNote] = useState('');
  const session = useRef<Listening | null>(null);
  const noteTimer = useRef(0);
  const words = useRef(onWords);
  words.current = onWords;

  const flash = useCallback((text: string) => {
    window.clearTimeout(noteTimer.current);
    setNote(text);
    noteTimer.current = window.setTimeout(() => setNote(''), 4200);
  }, []);

  const stop = useCallback(() => { session.current?.stop(); }, []);
  const start = useCallback(() => {
    const blocker = listeningBlocker();
    if (blocker) { flash(`${blocker} — digite e eu respondo`); return; }
    const started = listen({
      continuous: true,
      onWords: (text, final) => words.current(text, final),
      onEnd: (problem) => {
        session.current = null;
        setListening(false);
        if (problem) flash(problem); else setNote('');
      },
    });
    if (!started) { flash('Não foi possível iniciar o ditado — digite e eu respondo'); return; }
    session.current = started;
    window.clearTimeout(noteTimer.current);
    setNote('Ouvindo…');
    setListening(true);
  }, [flash]);

  useEffect(() => () => { window.clearTimeout(noteTimer.current); session.current?.abort(); }, []);
  return { listening, note, start, stop };
}

interface MenuItem { id: string; label: string; hint?: string; tone?: 'danger'; run: () => void }

function ModelPick({ model, onModel }: { model: string; onModel: (id: string) => void }) {
  const [open, setOpen] = useState<true | null>(null);
  const [shown, leaving] = useLinger(open, 120);
  const [active, setActive] = useState(-1);
  const pill = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const focusOnOpen = useRef(-1);

  const close = useCallback((refocus: boolean) => {
    setOpen(null);
    setActive(-1);
    if (refocus) pill.current?.focus();
  }, []);
  const openAt = (row: number) => { focusOnOpen.current = row; setOpen(true); };
  const selected = Math.max(0, MODEL_CHOICES.findIndex((m) => m.id === model));

  useEffect(() => {
    if (!open) return;
    const rows = list.current?.querySelectorAll<HTMLButtonElement>('[role=menuitemradio]');
    if (focusOnOpen.current >= 0) rows?.[focusOnOpen.current]?.focus();
    focusOnOpen.current = -1;
    const onDown = (event: MouseEvent) => {
      if (![pill.current, list.current].some((node) => node?.contains(event.target as Node))) close(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { event.stopPropagation(); close(true); }
    };
    window.addEventListener('mousedown', onDown, true);
    window.addEventListener('keydown', onKey, true);
    return () => {
      window.removeEventListener('mousedown', onDown, true);
      window.removeEventListener('keydown', onKey, true);
    };
  }, [open, close]);
  useGlide(list, '[data-active]', shown ? active : null);

  const onPillKey = (event: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (event.key === 'ArrowUp' || event.key === 'ArrowDown') { event.preventDefault(); openAt(selected); }
  };
  const onListKey = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    const rows = [...(list.current?.querySelectorAll<HTMLButtonElement>('[role=menuitemradio]') ?? [])];
    const at = active < 0 ? selected : active;
    const next =
      event.key === 'ArrowDown' ? (at + 1) % rows.length
      : event.key === 'ArrowUp' ? (at - 1 + rows.length) % rows.length
      : event.key === 'Home' ? 0
      : event.key === 'End' ? rows.length - 1
      : null;
    if (next === null) { if (event.key === 'Tab') close(false); return; }
    event.preventDefault();
    rows[next]?.focus();
  };

  return (
    <span className="model-pick">
      {shown && (
        <div ref={list} className="bt-menu bt-menu-up model-menu" role="menu" aria-label="Modelo" data-leaving={leaving || undefined} onKeyDown={onListKey} onPointerLeave={() => setActive(-1)}>
          <span className="bt-thumb" aria-hidden="true" />
          {MODEL_CHOICES.map((m, i) => (
            <button
              key={m.id}
              type="button"
              role="menuitemradio"
              aria-checked={m.id === model}
              data-active={active === i ? '' : undefined}
              onPointerEnter={() => setActive(i)}
              onFocus={() => setActive(i)}
              onClick={() => { onModel(m.id); close(true); }}
            >
              <span className="model-menu-name">{m.id}</span>
              <span className="bt-menu-hint">{m.hint}</span>
              <i className="model-menu-check" aria-hidden="true" />
            </button>
          ))}
        </div>
      )}
      <button
        ref={pill}
        type="button"
        className="model-pill"
        aria-haspopup="menu"
        aria-expanded={Boolean(open)}
        aria-label={`Modelo: ${model}`}
        title="Escolher modelo"
        onMouseDown={keepComposerFocus}
        onKeyDown={onPillKey}
        onClick={(event) => (open ? close(false) : openAt(event.detail === 0 ? selected : -1))}
      >
        <span>{model}</span>
        <svg className="model-chev" viewBox="0 0 10 10" aria-hidden="true"><path d="M2.5 6.25 5 3.75l2.5 2.5" /></svg>
      </button>
    </span>
  );
}

interface ComposerProps {
  started: boolean;
  streaming: boolean;
  usage?: { input: number; output: number; replies: number };
  generation: string | null;
  model: string;
  onModel: (id: string) => void;
  onSend: (text: string) => boolean;
  onStop: () => void;
  onVoice: () => void;
  onDictating: (listening: boolean) => void;
  onStartCx: () => void;
  onOpenConnect: () => void;
  onToggleStream?: () => void;
  onReset: () => void;
}

export function Composer({ started, streaming, generation, usage, model, onModel, onSend, onStop, onVoice, onDictating, onStartCx, onOpenConnect, onToggleStream, onReset }: ComposerProps) {
  const [text, setText] = useState('');
  const [inputHeight, setInputHeight] = useState(0);
  const [menu, setMenu] = useState<true | null>(null);
  const [menuShown, menuLeaving] = useLinger(menu, 120);
  const [active, setActive] = useState(-1);

  const card = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const plus = useRef<HTMLButtonElement>(null);
  const menuList = useRef<HTMLDivElement>(null);
  const dictated = useRef('');

  const dictation = useDictation((heard, final) => {
    const base = dictated.current;
    const joined = `${base}${base && !/\s$/.test(base) ? ' ' : ''}${heard.trim()}`;
    if (final) dictated.current = joined;
    setText(joined);
  });
  useEffect(() => { onDictating(dictation.listening); }, [dictation.listening, onDictating]);

  useLayoutEffect(() => {
    const el = input.current;
    if (!el) return;
    el.style.height = 'auto';
    const next = Math.min(el.scrollHeight, MAX_INPUT_HEIGHT);
    el.style.height = `${next}px`;
    el.style.overflowY = el.scrollHeight > MAX_INPUT_HEIGHT ? 'auto' : 'hidden';
    setInputHeight(next);
  }, [text]);
  useMorph(card, inputHeight);

  const hasText = text.trim().length > 0;
  const multiline = inputHeight > 36;

  const submit = (event?: FormEvent) => {
    event?.preventDefault();
    if (!hasText || streaming) return;
    if (dictation.listening) dictation.stop();
    if (onSend(text)) { setText(''); dictated.current = ''; }
  };
  const onKeyDown = (event: ReactKeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) { event.preventDefault(); submit(); }
  };
  const toggleDictation = () => {
    if (dictation.listening) { dictation.stop(); return; }
    dictated.current = text;
    dictation.start();
  };

  const items: MenuItem[] = [
    { id: 'cx', label: 'Iniciar pelo atendimento (CX)', run: onStartCx },
    { id: 'connect', label: 'Abrir Etapa II · Conectar', run: onOpenConnect },
    ...(onToggleStream ? [{ id: 'stream', label: 'Ver fluxo JSON', hint: 'J', run: onToggleStream }] : []),
    { id: 'voice', label: 'Conversa por voz', hint: 'Alt V', run: onVoice },
    ...(started ? [{ id: 'reset', label: 'Recomeçar conversa', tone: 'danger' as const, run: onReset }] : []),
  ];
  const closeMenu = useCallback(() => { setMenu(null); setActive(-1); }, []);
  useEffect(() => {
    if (!menu) return;
    const onDown = (event: MouseEvent) => {
      if (![plus.current, menuList.current].some((node) => node?.contains(event.target as Node))) closeMenu();
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { event.stopPropagation(); closeMenu(); input.current?.focus(); }
    };
    window.addEventListener('mousedown', onDown, true);
    window.addEventListener('keydown', onKey, true);
    return () => {
      window.removeEventListener('mousedown', onDown, true);
      window.removeEventListener('keydown', onKey, true);
    };
  }, [menu, closeMenu]);
  useGlide(menuList, '[data-active]', menuShown ? active : null);

  const onMenuKey = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    event.preventDefault();
    const rows = [...(menuList.current?.querySelectorAll<HTMLButtonElement>('[role=menuitem]') ?? [])];
    const next = (active + (event.key === 'ArrowDown' ? 1 : -1) + rows.length) % rows.length;
    rows[next]?.focus();
  };

  return (
    <form className="composer" autoComplete="off" onSubmit={submit}>
      {menuShown && (
        <div ref={menuList} className="bt-menu bt-menu-up bt-plus-menu" role="menu" aria-label="Adicionar" data-leaving={menuLeaving || undefined} onKeyDown={onMenuKey} onPointerLeave={() => setActive(-1)}>
          <span className="bt-thumb" aria-hidden="true" />
          {items.map((item, i) => (
            <button
              key={item.id}
              type="button"
              role="menuitem"
              className={item.tone === 'danger' ? 'bt-danger' : undefined}
              data-active={active === i ? '' : undefined}
              onPointerEnter={() => setActive(i)}
              onFocus={() => setActive(i)}
              onClick={() => { closeMenu(); item.run(); }}
            >
              <span className="bt-menu-label">{item.label}</span>
              {item.hint && <span className="bt-menu-hint">{item.hint}</span>}
            </button>
          ))}
        </div>
      )}
      {dictation.note && <span className="bt-mic-note" role="status" key={dictation.note}>{dictation.note}</span>}

      <div ref={card} data-composer-card="" data-multiline={multiline || menu ? '' : undefined} onClick={(event) => { if (event.target === event.currentTarget) input.current?.focus(); }}>
        <button
          ref={plus}
          type="button"
          className="bt-plus"
          aria-label="Ações"
          title="Ações"
          aria-haspopup="menu"
          aria-expanded={Boolean(menu)}
          onMouseDown={keepComposerFocus}
          onClick={() => (menu ? closeMenu() : setMenu(true))}
        >
          <PlusIcon />
        </button>

        <textarea
          ref={input}
          data-composer-input=""
          rows={1}
          value={text}
          onChange={(event) => { setText(event.target.value); if (!dictation.listening) dictated.current = event.target.value; }}
          onKeyDown={onKeyDown}
          placeholder={started ? 'Conte mais…' : 'Ou me diga com as suas palavras…'}
          aria-label="Mensagem para o Alex"
          enterKeyHint="send"
        />

        <div className="bt-trailing">
          <button
            type="button"
            className="bt-mic"
            aria-label={dictation.listening ? 'Parar ditado' : 'Ditar'}
            aria-pressed={dictation.listening}
            title={dictation.listening ? 'Parar ditado' : 'Ditar'}
            onMouseDown={keepComposerFocus}
            onClick={toggleDictation}
          >
            <MicIcon />
          </button>
          {streaming ? (
            <button key="stop" type="button" className="bt-primary bt-stop" aria-label="Parar resposta" title="Parar resposta" onMouseDown={keepComposerFocus} onClick={onStop}>
              <StopIcon />
            </button>
          ) : hasText ? (
            <button key="send" type="submit" className="bt-primary bt-send" aria-label="Enviar" title="Enviar" onMouseDown={keepComposerFocus}>
              <SendIcon />
            </button>
          ) : (
            <button key="voice" type="button" className="bt-voice" aria-label="Iniciar conversa por voz" title="Conversa por voz (alex-talk)" onMouseDown={keepComposerFocus} onClick={onVoice}>
              <WaveIcon />
            </button>
          )}
        </div>
      </div>

      <div className="composer-foot">
        <span className="composer-model"><span className="wide">No seu ritmo · </span><ModelPick model={model} onModel={onModel} /></span>
        {usage && <>
          <button type="button" className="usage-toggle" popoverTarget="alex-usage">Uso</button>
          <section id="alex-usage" popover="auto" aria-label="Uso da conversa">
            <b>Uso nesta conversa</b>
            {usage.replies ? <>
              <p>Entrada <strong>{usage.input.toLocaleString('pt-BR')} tokens</strong></p>
              <p>Saída <strong>{usage.output.toLocaleString('pt-BR')} tokens</strong></p>
              <small>Somente respostas com contagem informada no histórico atual.</small>
            </> : <p>Sem respostas com uso medido.</p>}
            <p>Cota da conta <strong>Indisponível</strong></p>
          </section>
        </>}
        <span><span className="wide">Motor permanente · </span>{generation ?? 'motor desconectado'}</span>
      </div>
    </form>
  );
}
