import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { fmtMicrosCost, type NamedLabel, type TurnTrace, type TurnTraceTool } from '../lib/job60Contract';
import {
  fetchBlindReviewItem,
  fetchFailureModes,
  fetchRunLabels,
  fetchSimRun,
  fetchToolDetail,
  patchCalibrationLabel,
  submitCalibrationLabel,
} from '../lib/simworldApi';
import {
  diffWords,
  type AlexLabelRecord,
  type BlindReviewItem,
  type SimRun,
  type TurnToolDetailResponse,
} from '../lib/simworldContract';

/**
 * Raio-X de uma conversa: painel deslizante à direita, com bolhas na paleta
 * Alexandria. Em `mode="trace"` cada resposta do agente traz o rastro da decisão;
 * em `mode="blind"` nada além da conversa e da classificação humana aparece.
 */
export interface XRayDrawerProps {
  mode: 'trace' | 'blind';
  /** trace: execução já carregada, ou apenas `runId` para o painel carregar sozinho. */
  run?: SimRun | null;
  runId?: string | null;
  episodeId?: string | null;
  /** Turno a destacar ao abrir. */
  turnIndex?: number | null;
  /** blind: item da fila de revisão (`GET /api/review/:item_id`). */
  reviewItemId?: string | null;
  /** Contexto curto no cabeçalho, por exemplo o indicador que levou até aqui. */
  contextLabel?: string | null;
  /** Navegação entre irmãos (lista de conversas de um indicador, fila de revisão). */
  position?: { index: number; total: number } | null;
  onPrev?: () => void;
  onNext?: () => void;
  onClose: () => void;
}

const DAY_GAP_S = 6 * 3600;

const GUARD_VERB: Record<NonNullable<TurnTrace['guard']>['action'], string> = {
  allow: 'liberou',
  mask: 'ocultou um dado',
  rewrite: 'reescreveu',
  block: 'bloqueou',
  escalate: 'chamou um humano',
};

const TIER_LABEL: Record<NonNullable<TurnTrace['model_tier']>['tier'], string> = {
  fast: 'Modelo rápido',
  specialist: 'Modelo especialista',
  escalation: 'Modelo de revisão',
};

interface ViewTurn {
  index: number;
  speaker: 'persona' | 'agent';
  text: string;
  day: number | null;
  failReason: string | null;
  trace: TurnTrace | null;
  contextSha: string | null;
}

interface Conversation {
  title: string;
  subtitle: string | null;
  flag: string | null;
  runId: string | null;
  episodeId: string;
  itemId: string | null;
  contextSha: string;
  turns: ViewTurn[];
  firstFailTurn: number | null;
}

function withDays<T extends { offset_s?: number; day_gap_label?: string }>(turns: T[]): Array<number | null> {
  let day = 1;
  let prev: number | null = null;
  const marks: Array<number | null> = turns.map((tr, i) => {
    const off = typeof tr.offset_s === 'number' ? tr.offset_s : null;
    const gap = i > 0 && ((off !== null && prev !== null && off - prev >= DAY_GAP_S) || Boolean(tr.day_gap_label));
    if (off !== null) prev = off;
    if (gap) {
      day += 1;
      return day;
    }
    return null;
  });
  if (day > 1 && marks.length > 0) marks[0] = 1;
  return marks;
}

/** Até 3 segmentos: o que mais importa primeiro. */
function microSegments(trace: TurnTrace): Array<{ text: string; warn: boolean }> {
  const out: Array<{ text: string; warn: boolean }> = [];
  const guard = trace.guard;
  if (guard && guard.action !== 'allow') out.push({ text: `Guarda ${GUARD_VERB[guard.action]}`, warn: true });
  if (trace.delegation) out.push({ text: `Passou para ${trace.delegation.to.label}`, warn: false });
  const tools = trace.tools ?? [];
  if (tools.length > 0) {
    const failed = tools.filter((t) => !t.ok).length;
    out.push({
      text: tools.length === 1 ? tools[0].label : `${tools.length} ferramentas`,
      warn: failed > 0,
    });
  }
  if (trace.model_tier) out.push({ text: TIER_LABEL[trace.model_tier.tier], warn: false });
  if (guard && guard.action === 'allow') out.push({ text: 'Guarda liberou', warn: false });
  return out.slice(0, 3);
}

function fmtMs(ms: number | undefined): string | null {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return null;
  return ms >= 1000 ? `${(ms / 1000).toFixed(1).replace('.', ',')} s` : `${Math.round(ms)} ms`;
}

function fmtMaskedValue(v: unknown): string {
  if (v === null || v === undefined) return '—';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return JSON.stringify(v);
}

function humanizeKey(k: string): string {
  const s = k.replace(/[_-]+/g, ' ').trim();
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : k;
}

function ToolRow({ tool }: { tool: TurnTraceTool }) {
  const [open, setOpen] = useState(false);
  const [detail, setDetail] = useState<TurnToolDetailResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const toggle = () => {
    const next = !open;
    setOpen(next);
    if (next && !detail && tool.detail_ref) {
      setError(null);
      void fetchToolDetail(tool.detail_ref)
        .then(setDetail)
        .catch((err) => setError(err instanceof Error ? err.message : 'Não foi possível carregar.'));
    }
  };

  const meta = [tool.ok ? 'concluída' : 'falhou', fmtMs(tool.ms)].filter(Boolean).join(' · ');

  return (
    <div className="xr-tool" data-ok={tool.ok ? '' : undefined}>
      {tool.detail_ref ? (
        <button type="button" className="xr-tool-head" aria-expanded={open} onClick={toggle}>
          <span data-content="">{tool.label}</span>
          <em>{meta}</em>
        </button>
      ) : (
        <p className="xr-tool-head">
          <span data-content="">{tool.label}</span>
          <em>{meta}</em>
        </p>
      )}
      {open && (
        <div className="xr-tool-body" data-content="">
          {error && <p className="xr-inline-error">{error}</p>}
          {!error && !detail && <p className="xr-quiet">Carregando…</p>}
          {detail && (
            <>
              <dl>
                {Object.entries(detail.args_masked).map(([k, v]) => (
                  <div key={`a-${k}`}>
                    <dt>{humanizeKey(k)}</dt>
                    <dd>{fmtMaskedValue(v)}</dd>
                  </div>
                ))}
              </dl>
              <dl className="is-result">
                {Object.entries(detail.result_masked).map(([k, v]) => (
                  <div key={`r-${k}`}>
                    <dt>{humanizeKey(k)}</dt>
                    <dd>{fmtMaskedValue(v)}</dd>
                  </div>
                ))}
              </dl>
              <p className="xr-quiet">Dados pessoais ocultados pelo Guardião.</p>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function TraceBlock({ trace, text }: { trace: TurnTrace; text: string }) {
  const [open, setOpen] = useState(false);
  const [showBefore, setShowBefore] = useState(false);
  const segments = microSegments(trace);
  const diff = useMemo(
    () => (showBefore && trace.guard?.before_text ? diffWords(trace.guard.before_text, text) : null),
    [showBefore, trace.guard?.before_text, text],
  );
  if (segments.length === 0) return null;

  const { guard, router, model_tier: tier, delegation, tools } = trace;

  return (
    <div className="xr-trace" data-open={open ? '' : undefined}>
      <button type="button" className="xr-trace-line" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <i aria-hidden="true">{open ? '−' : '+'}</i>
        {segments.map((s, i) => (
          <span key={i} data-trace-pill="" data-warn={s.warn ? '' : undefined} data-content="">
            {s.text}
          </span>
        ))}
      </button>

      {open && (
        <dl className="xr-trace-rows">
          {guard && (
            <div>
              <dt>Guarda</dt>
              <dd>
                <span data-content="">
                  {[
                    `${guard.engine.label} ${GUARD_VERB[guard.action]}`,
                    guard.rule?.label,
                    fmtMs(guard.ms),
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </span>
                {guard.before_text && (
                  <>
                    <button
                      type="button"
                      className="xr-link"
                      aria-expanded={showBefore}
                      onClick={() => setShowBefore((v) => !v)}
                    >
                      {showBefore ? 'Ocultar antes' : 'Ver antes'}
                    </button>
                    {diff && (
                      <p className="xr-diff" data-content="">
                        {diff.takeA.map((span, i) => (
                          <span key={i} data-kind={span.kind}>
                            {span.text}
                          </span>
                        ))}
                      </p>
                    )}
                  </>
                )}
              </dd>
            </div>
          )}
          {router && (
            <div>
              <dt>Caminho</dt>
              <dd data-content="">
                {[router.path.map((p) => p.label).join(' → '), router.reason?.label, fmtMs(router.ms)]
                  .filter(Boolean)
                  .join(' · ')}
              </dd>
            </div>
          )}
          {tier && (
            <div>
              <dt>Modelo</dt>
              <dd data-content="">
                {[
                  TIER_LABEL[tier.tier],
                  tier.model,
                  typeof tier.tokens_in === 'number' && typeof tier.tokens_out === 'number'
                    ? `${tier.tokens_in.toLocaleString('pt-BR')} → ${tier.tokens_out.toLocaleString('pt-BR')} tokens`
                    : null,
                  tier.cost ? fmtMicrosCost(tier.cost.amount_micros, tier.cost.currency) : null,
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </dd>
            </div>
          )}
          {delegation && (
            <div>
              <dt>Delegação</dt>
              <dd data-content="">
                {[`${delegation.from.label} → ${delegation.to.label}`, delegation.reason?.label].filter(Boolean).join(' · ')}
              </dd>
            </div>
          )}
          {tools && tools.length > 0 && (
            <div>
              <dt>Ferramenta</dt>
              <dd>
                {tools.map((tool, i) => (
                  <ToolRow key={`${tool.id}-${i}`} tool={tool} />
                ))}
              </dd>
            </div>
          )}
        </dl>
      )}
    </div>
  );
}

function ThumbIcon({ down }: { down?: boolean }) {
  return (
    <svg viewBox="0 0 20 20" aria-hidden="true" style={down ? { transform: 'rotate(180deg)' } : undefined}>
      <path d="M6.5 9 9.6 3.2c1.1 0 2 .9 2 2V8h3.6c.9 0 1.6.8 1.4 1.7l-1 5c-.2.8-.8 1.3-1.6 1.3H6.5M6.5 9v7M6.5 9H3.6v7h2.9" />
    </svg>
  );
}

export function XRayDrawer({
  mode,
  run,
  runId,
  episodeId,
  turnIndex,
  reviewItemId,
  contextLabel,
  position,
  onPrev,
  onNext,
  onClose,
}: XRayDrawerProps) {
  const blind = mode === 'blind';
  const [advanced, setAdvanced] = useState(false);
  useEffect(() => setAdvanced(false), [mode, runId, episodeId, reviewItemId]);
  const [loadedRun, setLoadedRun] = useState<SimRun | null>(null);
  const [item, setItem] = useState<BlindReviewItem | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [modes, setModes] = useState<NamedLabel[]>([]);
  const [labels, setLabels] = useState<Map<string, AlexLabelRecord>>(() => new Map());
  const [target, setTarget] = useState<number | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveNote, setSaveNote] = useState<{ tone: 'ok' | 'bad'; text: string } | null>(null);
  const [writing, setWriting] = useState(false);
  const [draft, setDraft] = useState('');

  const panelRef = useRef<HTMLElement>(null);
  const turnRefs = useRef(new Map<number, HTMLElement>());
  const openedAt = useRef(performance.now());

  const activeRun = blind ? null : run ?? loadedRun;

  // Fonte da conversa: execução carregada, execução por id, ou item da fila às cegas.
  useEffect(() => {
    let alive = true;
    setLoadError(null);
    if (blind) {
      setItem(null);
      if (!reviewItemId) return;
      void fetchBlindReviewItem(reviewItemId)
        .then((doc) => alive && setItem(doc))
        .catch((err) => alive && setLoadError(err instanceof Error ? err.message : 'Não foi possível carregar a conversa.'));
    } else if (!run && runId) {
      setLoadedRun(null);
      void fetchSimRun(runId)
        .then((doc) => alive && setLoadedRun(doc))
        .catch((err) => alive && setLoadError(err instanceof Error ? err.message : 'Não foi possível carregar a conversa.'));
    }
    return () => {
      alive = false;
    };
  }, [blind, reviewItemId, run, runId]);

  const convo = useMemo<Conversation | null>(() => {
    if (blind) {
      if (!item) return null;
      const days = withDays(item.turns);
      return {
        title: 'Conversa para revisar',
        subtitle: null,
        flag: null,
        runId: null,
        episodeId: item.episode_id,
        itemId: item.item_id,
        contextSha: item.context_sha256,
        firstFailTurn: null,
        turns: item.turns.map((tr, i) => ({
          index: tr.turn_index,
          speaker: tr.speaker,
          text: tr.text,
          day: days[i],
          failReason: null,
          trace: null,
          contextSha: null,
        })),
      };
    }
    const ep = activeRun?.episodes.find((e) => e.episode_id === episodeId);
    if (!activeRun || !ep) return null;
    const days = withDays(ep.turns);
    const persona = activeRun.personas.find((p) => p.persona_id === ep.persona_id);
    return {
      title: persona?.display_name ?? ep.scenario.label,
      subtitle: persona ? ep.scenario.label : null,
      flag: ep.flag,
      runId: activeRun.run_id,
      episodeId: ep.episode_id,
      itemId: null,
      contextSha: ep.turns[ep.turns.length - 1]?.context_sha256 ?? '',
      firstFailTurn: ep.first_fail_turn,
      turns: ep.turns.map((tr, i) => ({
        index: tr.i,
        speaker: tr.speaker,
        text: tr.text,
        day: days[i],
        failReason: tr.fail?.reason ?? null,
        trace: tr.speaker === 'agent' ? tr.trace ?? null : null,
        contextSha: tr.context_sha256,
      })),
    };
  }, [blind, item, activeRun, episodeId]);

  // Alvo da classificação: às cegas, a conversa inteira; com rastro, uma resposta do agente.
  useEffect(() => {
    openedAt.current = performance.now();
    setSaveNote(null);
    setWriting(false);
    setDraft('');
    if (!convo || blind) {
      setTarget(null);
      return;
    }
    const agentTurns = convo.turns.filter((tr) => tr.speaker === 'agent');
    const wanted =
      typeof turnIndex === 'number' && agentTurns.some((tr) => tr.index === turnIndex)
        ? turnIndex
        : convo.firstFailTurn !== null && agentTurns.some((tr) => tr.index === convo.firstFailTurn)
          ? convo.firstFailTurn
          : agentTurns[agentTurns.length - 1]?.index ?? null;
    setTarget(wanted);
  }, [convo, blind, turnIndex]);

  useEffect(() => {
    if (target === null) return;
    const wantsScroll = typeof turnIndex === 'number' || (convo?.firstFailTurn ?? null) !== null;
    if (wantsScroll) turnRefs.current.get(target)?.scrollIntoView({ block: 'center' });
    // Só ao abrir uma conversa, não a cada troca de alvo.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [convo]);

  // Modos de falha e classificações já salvas.
  useEffect(() => {
    let alive = true;
    if (blind) {
      if (!item) return;
      if (item.failure_modes.length > 0) setModes(item.failure_modes);
      else void fetchFailureModes().then((doc) => alive && setModes(doc.modes)).catch(() => undefined);
      setLabels(item.existing_label ? new Map([['all', item.existing_label]]) : new Map());
      return () => {
        alive = false;
      };
    }
    const fixture = new URLSearchParams(window.location.search).get('fixture') || undefined;
    void fetchFailureModes(undefined, fixture).then((doc) => alive && setModes(doc.modes)).catch(() => undefined);
    return () => {
      alive = false;
    };
  }, [blind, item]);

  useEffect(() => {
    if (blind || !convo?.runId) return;
    let alive = true;
    void fetchRunLabels(convo.runId)
      .then((all) => {
        if (!alive) return;
        const next = new Map<string, AlexLabelRecord>();
        for (const rec of all) {
          if (rec.episode_id !== convo.episodeId) continue;
          const key = rec.turn_index === null ? 'all' : String(rec.turn_index);
          const cur = next.get(key);
          if (!cur || cur.created_at <= rec.created_at) next.set(key, rec);
        }
        setLabels(next);
      })
      .catch(() => alive && setLabels(new Map()));
    return () => {
      alive = false;
    };
  }, [blind, convo?.runId, convo?.episodeId]);

  // Teclado e foco: Esc fecha, o foco entra no painel e volta ao sair.
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    panelRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        closeRef.current();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      previous?.focus?.();
    };
  }, []);

  const labelKey = blind ? 'all' : target === null ? null : String(target);
  const label = labelKey ? labels.get(labelKey) ?? null : null;
  const targetTurn = !blind && target !== null ? convo?.turns.find((tr) => tr.index === target) ?? null : null;

  const remember = useCallback(
    (rec: AlexLabelRecord) => {
      if (!labelKey) return;
      setLabels((prev) => new Map(prev).set(labelKey, rec));
    },
    [labelKey],
  );

  const run_ = useCallback(async (work: () => Promise<AlexLabelRecord>, okText: string) => {
    setSaving(true);
    setSaveNote(null);
    try {
      remember(await work());
      setSaveNote({ tone: 'ok', text: okText });
      return true;
    } catch (err) {
      setSaveNote({ tone: 'bad', text: err instanceof Error ? err.message : 'Não foi possível salvar.' });
      return false;
    } finally {
      setSaving(false);
    }
  }, [remember]);

  const vote = (value: 'up' | 'down') => {
    if (!convo || saving || (label && label.vote === value)) return;
    void run_(
      () =>
        submitCalibrationLabel({
          ...(convo.itemId ? { item_id: convo.itemId } : {}),
          run_id: convo.runId,
          episode_id: convo.episodeId,
          turn_index: blind ? null : target,
          vote: value,
          tag_id: value === 'down' ? label?.tag_id ?? null : null,
          promote_to_bench: Boolean(label?.promote_to_bench),
          ms_to_vote: Math.round(performance.now() - openedAt.current),
          context_sha256: blind ? convo.contextSha : targetTurn?.contextSha ?? convo.contextSha,
        }),
      'Salvo',
    );
  };

  const patch = (change: Parameters<typeof patchCalibrationLabel>[1], okText: string) => {
    if (!label || saving) return Promise.resolve(false);
    return run_(() => patchCalibrationLabel(label.label_id, change), okText);
  };

  const idealReply = (label as (AlexLabelRecord & { ideal_reply?: string | null }) | null)?.ideal_reply ?? null;

  // No corpo do documento: o painel cobre também a linha do topo.
  return createPortal(
    <div className="xr-layer" data-xray-drawer="" data-mode={mode}>
      <button type="button" className="xr-scrim" aria-label="Fechar conversa" tabIndex={-1} onClick={onClose} />
      <aside
        ref={panelRef}
        className="xr-panel"
        role="dialog"
        aria-modal="true"
        aria-label={blind ? 'Conversa para revisar' : 'Raio-X da conversa'}
        tabIndex={-1}
      >
        <header className="xr-head">
          <div className="xr-head-copy">
            <h2 data-content={blind ? undefined : ''}>{convo?.title ?? (blind ? 'Conversa para revisar' : 'Conversa')}</h2>
            {(convo?.subtitle || convo?.flag || contextLabel) && (
              <p>
                {convo?.subtitle && <span data-content="">{convo.subtitle}</span>}
                {convo?.flag && (
                  <span className="xr-flag" data-content="">
                    {convo.flag}
                  </span>
                )}
                {contextLabel && (
                  <span className="xr-context" data-content="">
                    {contextLabel}
                  </span>
                )}
              </p>
            )}
          </div>
          <div className="xr-head-tools">
            {!blind && convo?.turns.some(tr => tr.trace) && (
              <button type="button" className="st-seg-btn" aria-pressed={advanced}
                onClick={() => setAdvanced(value => !value)}>Avançado</button>
            )}
            {position && position.total > 1 && (
              <div className="xr-nav">
                <button type="button" aria-label="Conversa anterior" disabled={!onPrev} onClick={onPrev}>
                  ‹
                </button>
                <span className="st-num">
                  {position.index + 1} / {position.total}
                </span>
                <button type="button" aria-label="Próxima conversa" disabled={!onNext} onClick={onNext}>
                  ›
                </button>
              </div>
            )}
            <button type="button" className="xr-close" aria-label="Fechar" onClick={onClose}>
              ✕
            </button>
          </div>
        </header>

        <div className="xr-thread">
          {loadError && (
            <div className="st-state">
              <b>Conversa indisponível</b>
              <span>{loadError}</span>
            </div>
          )}
          {!loadError && !convo && <p className="xr-quiet xr-loading">Abrindo a conversa…</p>}
          {convo?.turns.map((tr) => {
            const selectable = !blind && tr.speaker === 'agent';
            const selected = selectable && target === tr.index;
            const voted = !blind ? labels.get(String(tr.index))?.vote : undefined;
            return (
              <div key={tr.index} className="xr-turn-wrap">
                {tr.day !== null && (
                  <p className="xr-day">
                    <span>Dia {tr.day}</span>
                  </p>
                )}
                <div
                  className="xr-turn"
                  data-speaker={tr.speaker}
                  data-selected={selected ? '' : undefined}
                  data-failed={tr.failReason ? '' : undefined}
                  ref={(el) => {
                    if (el) turnRefs.current.set(tr.index, el);
                    else turnRefs.current.delete(tr.index);
                  }}
                >
                  <div className="xr-bubble-row">
                    {voted && (
                      <span className="xr-voted" data-vote={voted} role="img" aria-label={voted === 'up' ? 'Aprovada' : 'Reprovada'}>
                        <ThumbIcon down={voted === 'down'} />
                      </span>
                    )}
                    {selectable ? (
                      <button
                        type="button"
                        className="xr-bubble"
                        aria-pressed={selected}
                        aria-label={`Resposta do agente, turno ${tr.index + 1}. Selecionar para classificar.`}
                        onClick={() => setTarget(tr.index)}
                      >
                        <span data-content="">{tr.text}</span>
                      </button>
                    ) : (
                      <p className="xr-bubble">
                        <span data-content="">{tr.text}</span>
                      </p>
                    )}
                  </div>
                  {tr.failReason && (
                    <p className="xr-fail">
                      <i aria-hidden="true">✕</i>
                      <span data-content="">{tr.failReason}</span>
                    </p>
                  )}
                  {!blind && advanced && tr.trace && <TraceBlock trace={tr.trace} text={tr.text} />}
                </div>
              </div>
            );
          })}
        </div>

        {convo && (blind || target !== null) && (
          <footer className="xr-label">
            <div className="xr-label-main">
              <span className="xr-label-target">{blind ? 'Esta conversa' : `Resposta ${target! + 1}`}</span>
              <button
                type="button"
                className="xr-thumb"
                data-vote="up"
                aria-pressed={label?.vote === 'up'}
                aria-label="Boa resposta"
                disabled={saving}
                onClick={() => vote('up')}
              >
                <ThumbIcon />
              </button>
              <button
                type="button"
                className="xr-thumb"
                data-vote="down"
                aria-pressed={label?.vote === 'down'}
                aria-label="Resposta ruim"
                disabled={saving}
                onClick={() => vote('down')}
              >
                <ThumbIcon down />
              </button>
              <span className="xr-save-note" data-tone={saveNote?.tone} role="status">
                {saveNote?.text ?? ''}
              </span>
            </div>

            {label?.vote === 'down' && modes.length > 0 && (
              <div className="xr-tags" role="group" aria-label="O que deu errado">
                {modes.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    className="st-chip"
                    aria-pressed={label.tag_id === m.id}
                    disabled={saving}
                    onClick={() => void patch({ tag_id: label.tag_id === m.id ? null : m.id }, 'Salvo')}
                  >
                    <span data-content="">{m.label}</span>
                  </button>
                ))}
              </div>
            )}

            {label && (
              <div className="xr-actions">
                <button
                  type="button"
                  className="st-btn"
                  aria-pressed={Boolean(label.promote_to_bench)}
                  disabled={saving}
                  onClick={() =>
                    void patch(
                      { promote_to_bench: !label.promote_to_bench },
                      label.promote_to_bench ? 'Caso de teste removido' : 'Virou caso de teste',
                    )
                  }
                >
                  {label.promote_to_bench ? 'Caso de teste ✓' : 'Virar caso de teste'}
                </button>
                {!blind && (
                  <button
                    type="button"
                    className="st-btn"
                    aria-expanded={writing}
                    disabled={saving}
                    onClick={() => {
                      setDraft(idealReply ?? '');
                      setWriting((v) => !v);
                    }}
                  >
                    {idealReply ? 'Resposta certa ✓' : 'Escrever resposta certa'}
                  </button>
                )}
              </div>
            )}

            {writing && label && (
              <form
                className="xr-write"
                onSubmit={(e) => {
                  e.preventDefault();
                  void patch({ ideal_reply: draft.trim() || null }, 'Resposta salva').then((ok) => ok && setWriting(false));
                }}
              >
                <textarea
                  aria-label="A resposta certa para este turno"
                  rows={3}
                  value={draft}
                  placeholder="Como o agente deveria ter respondido"
                  onChange={(e) => setDraft(e.target.value)}
                />
                <div>
                  <button type="button" className="st-btn is-ghost" onClick={() => setWriting(false)}>
                    Cancelar
                  </button>
                  <button type="submit" className="st-btn is-primary" disabled={saving}>
                    Salvar
                  </button>
                </div>
              </form>
            )}
          </footer>
        )}
      </aside>
    </div>,
    document.body,
  );
}
