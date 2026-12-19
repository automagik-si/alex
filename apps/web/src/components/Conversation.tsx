import { memo, useEffect, useRef, type ReactNode } from 'react';
import { Renderer, type ComponentRegistry } from '@json-render/react';
import { Streamdown, type ControlsConfig, type LinkSafetyConfig } from 'streamdown';
import type { AlexTurn, Turn, UserTurn } from '../flow/useAlex';
import { reduceMotion } from '../lib/motion';
import { telemetryFields, type TurnTelemetry } from '../lib/telemetry';
import { CardProseBlocks, type DynamicCardActionPayload } from './DynamicCardView';
import { Mark } from './Mark';
import { ALEX_STREAMDOWN_COMPONENTS } from './StreamdownCards';

const STREAMDOWN_CONTROLS: ControlsConfig = false;

const STREAMDOWN_LINK_SAFETY: LinkSafetyConfig = {
  enabled: false,
};

/** Renderiza prosa Markdown/GFM de Alex com Streamdown e cartões generativos sem piscar. */
export const AlexProse = memo(function AlexProse({ text, typing }: { text: string; typing: boolean }) {
  return (
    <div className={typing ? 'prose is-typing' : 'prose'} data-bt-enter="after-collapse">
      <Streamdown
        className="alex-streamdown"
        isAnimating={typing}
        components={ALEX_STREAMDOWN_COMPONENTS}
        lineNumbers={false}
        controls={STREAMDOWN_CONTROLS}
        linkSafety={STREAMDOWN_LINK_SAFETY}
      >
        {text}
      </Streamdown>
    </div>
  );
});

const renderStreamdownProse = (text: string, typing: boolean) => (
  <AlexProse text={text} typing={typing} />
);


/** A pessoa: uma bolha serena à direita. */
const UserLine = memo(function UserLine({ turn }: { turn: UserTurn }) {
  const lead = turn.mark ? <Mark id={turn.mark} /> : turn.purpose || turn.seed ? <i className="seed" aria-hidden="true" /> : null;
  return (
    <article className="turn turn-user" data-bt-enter="new">
      <p className={lead ? 'bubble has-lead' : 'bubble'}>
        {lead}
        <span>{turn.text}</span>
      </p>
    </article>
  );
});

/** Sob uma resposta em fluxo: custo, velocidade, latência e a frase do próprio Alex sobre isso. */
function TurnEnergy({ telemetry, note }: { telemetry: TurnTelemetry; note?: string | null }) {
  return (
    <aside className="turn-energy" aria-label="Telemetria do turno">
      <p className="energy-strip">
        {telemetryFields(telemetry).map((f) => <span key={f.key} data-field={f.key} title={f.title}>{f.text}</span>)}
      </p>
      {note && <p className="energy-note" lang={telemetry.locale}>{note}</p>}
    </aside>
  );
}

const AlexLine = memo(function AlexLine({
  turn,
  registry,
  identityName = 'Alex',
  feedback,
  onCardAction,
}: {
  turn: AlexTurn;
  registry: ComponentRegistry;
  identityName?: string;
  feedback?: ReactNode;
  onCardAction?: (payload: DynamicCardActionPayload) => void;
}) {
  return (
    <article className="turn turn-alex" data-bt-enter="new">
      <p className="turn-author">
        <span>{identityName}</span>
        {turn.act && <span className="act">{turn.act.numeral}<i aria-hidden="true" />{turn.act.title}</span>}
      </p>
      {turn.wait && (
        <div className="bt-typing" role="status">
          <span className="bt-typing-label"><span className="bt-shimmer">{turn.wait}…</span></span>
        </div>
      )}
      {((turn.toolCalls && turn.toolCalls.length > 0) || (turn.children && turn.children.length > 0)) && (
        <div className="turn-activity-row" aria-label="Atividade do turno">
          {turn.toolCalls?.map((tc) => (
            <span
              key={tc.call_id}
              className={`turn-tool-pill is-${tc.status}`}
              title={tc.output_preview ? `${tc.name}(${tc.args_summary}): ${tc.output_preview}` : `${tc.name}(${tc.args_summary})`}
            >
              <i className="turn-pill-dot" aria-hidden="true" />
              <span className="turn-pill-name">{tc.name}</span>
              {tc.args_summary && <span className="turn-pill-arg">{tc.args_summary}</span>}
            </span>
          ))}
          {turn.children?.map((ch) => (
            <span
              key={ch.child_id}
              className={`turn-child-pill is-${ch.status}`}
              title={ch.detail || ch.label}
            >
              <i className="turn-pill-dot" aria-hidden="true" />
              <span className="turn-pill-name">{ch.label}</span>
              <span className="turn-pill-arg">{ch.status}</span>
            </span>
          ))}
        </div>
      )}
      {turn.prose && (
        <CardProseBlocks
          text={turn.prose}
          typing={turn.typing}
          onAction={onCardAction}
          renderProse={renderStreamdownProse}
        />
      )}
      {feedback}
      {turn.telemetry && !turn.typing && <TurnEnergy telemetry={turn.telemetry} note={turn.energyNote} />}
      {turn.spec && <div className="jr"><Renderer spec={turn.spec} registry={registry} loading={turn.drawing} /></div>}
      {turn.meta.length > 0 && (
        <p className="turn-meta">{turn.meta.map((m) => <span key={m}>{m}</span>)}</p>
      )}
    </article>
  );
});

function useFollow() {
  const log = useRef<HTMLDivElement>(null);
  const inner = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = log.current, content = inner.current;
    if (!el || !content) return;
    let stick = true, gliding = false, touchY = 0, raf = 0;
    const foot = () => el.scrollHeight - el.clientHeight - el.scrollTop;
    const glide = () => {
      if (!stick) { gliding = false; return; }
      const gap = foot();
      if (Math.abs(gap) < 1 || reduceMotion()) { el.scrollTop = el.scrollHeight; gliding = false; return; }
      el.scrollTop += Math.sign(gap) * Math.max(1, Math.abs(gap) * 0.2);
      raf = requestAnimationFrame(glide);
    };
    const follow = () => { if (stick && !gliding) { gliding = true; raf = requestAnimationFrame(glide); } };
    const release = () => { stick = false; };

    const onWheel = (e: WheelEvent) => { if (e.deltaY < 0) release(); };
    const onTouchStart = (e: TouchEvent) => { touchY = e.touches[0].clientY; };
    const onTouchMove = (e: TouchEvent) => { if (e.touches[0].clientY - touchY > 5) release(); };
    const onKey = (e: KeyboardEvent) => { if (e.target === el && ['ArrowUp', 'PageUp', 'Home'].includes(e.key)) release(); };
    const onScroll = () => { if (!stick && foot() < 2) stick = true; };

    el.addEventListener('wheel', onWheel, { passive: true });
    el.addEventListener('touchstart', onTouchStart, { passive: true });
    el.addEventListener('touchmove', onTouchMove, { passive: true });
    el.addEventListener('keydown', onKey);
    el.addEventListener('scroll', onScroll, { passive: true });
    const observer = new ResizeObserver(follow);
    observer.observe(content);
    observer.observe(el);
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      el.removeEventListener('wheel', onWheel);
      el.removeEventListener('touchstart', onTouchStart);
      el.removeEventListener('touchmove', onTouchMove);
      el.removeEventListener('keydown', onKey);
      el.removeEventListener('scroll', onScroll);
    };
  }, []);

  return { log, inner };
}

/** Uma coluna medida (720px, entrelinha 1.75): bolhas serenas para a pessoa, texto aberto para o Alex. */
export function Conversation({
  turns,
  registry,
  identityName = 'Alex',
  feedback,
  onCardAction,
}: {
  turns: Turn[];
  registry: ComponentRegistry;
  identityName?: string;
  feedback?: (id: string) => ReactNode;
  onCardAction?: (payload: DynamicCardActionPayload) => void;
}) {
  const { log, inner } = useFollow();
  return (
    <div ref={log} className="log" role="log" aria-live="polite" aria-label="Conversa com o Alex" tabIndex={turns.length ? 0 : -1}>
      <div ref={inner} className="log-in">
        {turns.map((turn) =>
          turn.role === 'user'
            ? <UserLine key={turn.id} turn={turn} />
            : <AlexLine key={turn.id} turn={turn} registry={registry} identityName={identityName} feedback={feedback?.(turn.id)} onCardAction={onCardAction} />,
        )}
      </div>
    </div>
  );
}
