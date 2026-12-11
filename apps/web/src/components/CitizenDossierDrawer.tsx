import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import {
  CityOfflineError,
  VERBOSITY_STEPS,
  archetypeLabel,
  currentPlanLabel,
  edgeLabel,
  fetchCitizenDossier,
  fmtBrl,
  fmtDate,
  fmtDateTime,
  fmtDecimal,
  fmtInt,
  fmtPct,
  fmtProb,
  healthLabel,
  householdLabel,
  monogram,
  monogramTone,
  objectionLabel,
  outcomeLabel,
  outcomeTone,
  planPreferenceLabel,
  quoteStatusLabel,
  quoteStatusTone,
  relationLabel,
  splitLabel,
  ufName,
  verbosityLabel,
  type CitizenDossier,
  type CitizenEpisode,
  type CitizenProfile,
  type GenStats,
} from '../lib/cityApi';
import { LockIcon, TickIcon } from './icons';

/**
 * Dossiê de um habitante: painel deslizante à direita, irmão do Raio-X.
 * Identidade sintética, domicílio, comportamento e, quando existe, tudo o que
 * o SimWorld já viveu com ele. Habitantes do holdout ficam selados.
 */
export interface CitizenDossierDrawerProps {
  citizenId: string;
  zeroPiiVerified: boolean;
  position?: { index: number; total: number } | null;
  onPrev?: () => void;
  onNext?: () => void;
  onClose: () => void;
}

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** Teto da escala de paciência que o gerador da população usa. */
const PATIENCE_SCALE = 7;
/** Eixo do medidor de erro de digitação: a taxa fica sempre bem abaixo disso. */
const TYPO_AXIS = 0.15;

export function CitizenDossierDrawer({
  citizenId,
  zeroPiiVerified,
  position,
  onPrev,
  onNext,
  onClose,
}: CitizenDossierDrawerProps) {
  const [dossier, setDossier] = useState<CitizenDossier | null>(null);
  const [error, setError] = useState<{ title: string; text: string } | null>(null);
  const panelRef = useRef<HTMLElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const ctl = new AbortController();
    setDossier(null);
    setError(null);
    fetchCitizenDossier(citizenId, ctl.signal)
      .then((doc) => {
        setDossier(doc);
        bodyRef.current?.scrollTo({ top: 0 });
      })
      .catch((err) => {
        if (ctl.signal.aborted) return;
        setError(
          err instanceof CityOfflineError
            ? { title: 'A cidade está fora do ar', text: 'O serviço da cidade não respondeu. Tente de novo em instantes.' }
            : { title: 'Habitante não encontrado', text: `Não há ninguém com o identificador ${citizenId} nesta população.` },
        );
      });
    return () => ctl.abort();
  }, [citizenId]);

  // Teclado e foco: Esc fecha, Tab/Shift+Tab permanece preso no painel modal e o foco volta ao sair.
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    panelRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        closeRef.current();
        return;
      }
      if (e.key === 'Tab' && panelRef.current) {
        const focusables = Array.from(panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
          (el) => el.offsetParent !== null,
        );
        if (focusables.length === 0) {
          e.preventDefault();
          panelRef.current.focus();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement as HTMLElement | null;
        if (e.shiftKey) {
          if (!active || active === panelRef.current || active === first || !panelRef.current.contains(active)) {
            e.preventDefault();
            last.focus();
          }
        } else if (!active || active === last || !panelRef.current.contains(active)) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      previous?.focus?.();
    };
  }, []);

  const citizen = dossier?.citizen ?? null;

  return createPortal(
    <div className="xr-layer cd-layer" data-citizen-dossier="">
      <button type="button" className="xr-scrim" aria-label="Fechar dossiê" tabIndex={-1} onClick={onClose} />
      <aside
        ref={panelRef}
        className="xr-panel cd-panel"
        role="dialog"
        aria-modal="true"
        aria-label={citizen ? `Dossiê de ${citizen.full_name}` : 'Dossiê do habitante'}
        tabIndex={-1}
      >
        <header className="xr-head cd-head">
          <div className="cd-head-id">
            {citizen && (
              <span className="cv-mono" data-tone={monogramTone(citizen.citizen_id)} data-size="lg" aria-hidden="true">
                {monogram(citizen.full_name)}
              </span>
            )}
            <div className="xr-head-copy">
              <h2>{citizen?.full_name ?? 'Dossiê do habitante'}</h2>
              <p>
                <span className="st-num">{citizenId}</span>
                {citizen && <SplitBadge split={citizen.split} />}
                <span className={`st-pill ${zeroPiiVerified ? 'is-ok' : 'is-warn'} cd-seal`}>
                  {zeroPiiVerified ? 'Sintético · Zero PII' : 'Sintético · verificação pendente'}
                </span>
              </p>
            </div>
          </div>
          <div className="xr-head-tools">
            {position && position.total > 1 && (
              <div className="xr-nav">
                <button type="button" aria-label="Habitante anterior" disabled={!onPrev} onClick={onPrev}>
                  ‹
                </button>
                <span className="st-num">
                  {position.index + 1} / {position.total}
                </span>
                <button type="button" aria-label="Próximo habitante" disabled={!onNext} onClick={onNext}>
                  ›
                </button>
              </div>
            )}
            <button type="button" className="xr-close" aria-label="Fechar" onClick={onClose}>
              ✕
            </button>
          </div>
        </header>

        <div className="cd-body" ref={bodyRef}>
          {error && (
            <div className="st-state">
              <b>{error.title}</b>
              <span>{error.text}</span>
            </div>
          )}
          {!error && !dossier && <p className="xr-quiet xr-loading">Abrindo o dossiê…</p>}
          {dossier && citizen && (
            <>
              <IdentitySection citizen={citizen} zeroPiiVerified={zeroPiiVerified} />
              <HouseholdSection citizen={citizen} />
              <BehaviorSection citizen={citizen} />
              <PlanSection citizen={citizen} />
              <HistorySection dossier={dossier} />
            </>
          )}
        </div>
      </aside>
    </div>,
    document.body,
  );
}

export function SplitBadge({ split }: { split: string }) {
  const sealed = split === 'holdout';
  return (
    <span className="cv-split" data-split={split}>
      {sealed && <LockIcon size={12} />}
      {splitLabel(split)}
    </span>
  );
}

function Section({ title, note, children }: { title: string; note?: string; children: ReactNode }) {
  return (
    <section className="cd-section">
      <header>
        <h3>{title}</h3>
        {note && <p>{note}</p>}
      </header>
      {children}
    </section>
  );
}

function Chips({ items, tone, empty }: { items: string[]; tone?: 'warn' | 'amber'; empty: string }) {
  if (items.length === 0) return <span className="cd-none">{empty}</span>;
  return (
    <span className="cd-chips">
      {items.map((text, idx) => (
        <span key={`${text}-${idx}`} className={`st-pill${tone ? ` is-${tone}` : ''}`}>
          {text}
        </span>
      ))}
    </span>
  );
}

/* ── Identidade ────────────────────────────────────────────────────────── */

function IdentitySection({ citizen, zeroPiiVerified }: { citizen: CitizenProfile; zeroPiiVerified: boolean }) {
  // [rótulo, valor, numérico, linha inteira]
  const rows: Array<[string, string, boolean, boolean]> = [
    ['CPF sintético', citizen.tax_id, true, false],
    ['Nascimento', `${fmtDate(citizen.birth_date)} · ${citizen.age} anos`, true, false],
    ['E-mail', citizen.email, true, true],
    ['Telefone', citizen.phone, true, false],
    ['CEP', citizen.postal_code, true, false],
    ['Local', `${citizen.city} · ${citizen.region} · ${citizen.neighborhood}`, false, true],
    ['Filial', citizen.branch_id, true, false],
    ['Partição', splitLabel(citizen.split), false, false],
  ];
  return (
    <Section
      title={zeroPiiVerified ? 'Identidade sintética verificada' : 'Identidade sintética (verificação pendente)'}
      note={
        zeroPiiVerified
          ? 'Gerada para simulação. O CPF começa em 000 e o e-mail usa um domínio .invalid: nada disto existe fora da cidade.'
          : 'Identidade de simulação ainda sem selo de sala limpa verificado pelo serviço.'
      }
    >
      <dl className="cd-facts">
        {rows.map(([label, value, mono, wide]) => (
          <div key={label} data-wide={wide ? '' : undefined}>
            <dt>{label}</dt>
            <dd className={mono ? 'st-num' : undefined} title={label === 'Local' ? ufName(citizen.region) : undefined}>
              {value}
            </dd>
          </div>
        ))}
      </dl>
    </Section>
  );
}

/* ── Domicílio ─────────────────────────────────────────────────────────── */

function HouseholdSection({ citizen }: { citizen: CitizenProfile }) {
  const deps = citizen.dependents;
  return (
    <Section
      title="Domicílio"
      note={`${householdLabel(citizen.household_shape)} · ${
        deps.length === 0 ? 'sem dependentes' : `${deps.length} ${deps.length === 1 ? 'dependente' : 'dependentes'}`
      }`}
    >
      <div className="cd-tree">
        <div className="cd-node is-root">
          <span className="cv-mono" data-tone={monogramTone(citizen.citizen_id)} aria-hidden="true">
            {monogram(citizen.full_name)}
          </span>
          <span className="cd-node-copy">
            <b>{citizen.full_name}</b>
            <span>Titular · {citizen.age} anos</span>
          </span>
          <span className="cd-node-doc st-num">{citizen.tax_id}</span>
        </div>
        {deps.length > 0 && (
          <ul className="cd-branches">
            {deps.map((dep) => (
              <li key={`${dep.relation}-${dep.tax_id}`} className="cd-node">
                <span className="cv-mono" data-tone="quiet" aria-hidden="true">
                  {monogram(dep.full_name)}
                </span>
                <span className="cd-node-copy">
                  <b>{dep.full_name}</b>
                  <span>
                    {relationLabel(dep.relation)} · {dep.age} anos · {fmtDate(dep.birth_date)}
                  </span>
                </span>
                <span className="cd-node-doc st-num">{dep.tax_id}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Section>
  );
}

/* ── Comportamento ─────────────────────────────────────────────────────── */

function Meter({ label, value, fraction, tone }: { label: string; value: string; fraction: number; tone?: 'terra' }) {
  const width = Math.max(0, Math.min(100, fraction * 100));
  return (
    <div className="cd-meter" data-tone={tone}>
      <span className="cd-meter-label">{label}</span>
      <svg width="100%" height="8" role="img" aria-label={`${label}: ${value}`}>
        <rect className="cv-bar-track" x="0" y="3" width="100%" height="2" rx="1" />
        <rect className="cd-meter-fill" x="0" y="1" width={`${Math.max(1.5, width)}%`} height="6" rx="3" />
      </svg>
      <b className="st-num">{value}</b>
    </div>
  );
}

function Pips({ label, value, of, text }: { label: string; value: number; of: number; text: string }) {
  return (
    <div className="cd-meter">
      <span className="cd-meter-label">{label}</span>
      <span className="cd-pips" role="img" aria-label={`${label}: ${text}`}>
        {Array.from({ length: of }, (_, i) => (
          <i key={i} data-on={i < value ? '' : undefined} />
        ))}
      </span>
      <b className="st-num">{text}</b>
    </div>
  );
}

function BehaviorSection({ citizen }: { citizen: CitizenProfile }) {
  const { temperament: t, channel_habits: h } = citizen;
  const patienceScale = Math.max(PATIENCE_SCALE, t.patience);
  const verbosityStep = VERBOSITY_STEPS.indexOf(t.verbosity);
  const habits: Array<[string, number]> = [
    ['Rajadas', h.burst_prob],
    ['Reativação > 2 h', h.reactivation_gt2h_prob],
    ['Reativação > 24 h', h.reactivation_gt24h_prob],
    ['Áudio', h.audio_prob],
    ['Imagem', h.image_prob],
    ['Documento', h.doc_prob],
  ];
  return (
    <Section title="DNA comportamental" note={archetypeLabel(citizen.buyer_archetype)}>
      <div className="cd-dna">
        <div className="cd-dna-col">
          <p className="cv-eyebrow">Temperamento</p>
          <Pips label="Paciência" value={t.patience} of={patienceScale} text={`${t.patience} de ${patienceScale}`} />
          <Meter label="Ceticismo" value={fmtPct(t.skepticism, 0)} fraction={t.skepticism} />
          <Meter label="Erro de digitação" value={fmtPct(t.typo_rate)} fraction={t.typo_rate / TYPO_AXIS} tone="terra" />
          {verbosityStep >= 0 ? (
            <Pips label="Verbosidade" value={verbosityStep + 1} of={VERBOSITY_STEPS.length} text={verbosityLabel(t.verbosity)} />
          ) : (
            <div className="cd-meter">
              <span className="cd-meter-label">Verbosidade</span>
              <b>{verbosityLabel(t.verbosity)}</b>
            </div>
          )}
        </div>
        <div className="cd-dna-col">
          <p className="cv-eyebrow">Hábitos de canal</p>
          {habits.map(([label, prob]) => (
            // Raiz quadrada: probabilidades de décimos de ponto continuam visíveis ao lado das de dezenas.
            <Meter key={label} label={label} value={fmtProb(prob)} fraction={Math.sqrt(Math.max(0, prob))} />
          ))}
          <div className="cd-meter is-plain">
            <span className="cd-meter-label">Latência p50</span>
            <b className="st-num">{fmtDecimal(h.reply_latency_p50_sec)} s</b>
          </div>
        </div>
      </div>
      <p className="xr-quiet">Barras de canal em escala comprimida (raiz quadrada); o número ao lado é a probabilidade exata.</p>
    </Section>
  );
}

/* ── Orçamento e plano ─────────────────────────────────────────────────── */

function PlanSection({ citizen }: { citizen: CitizenProfile }) {
  return (
    <Section title="Orçamento e plano">
      <div className="cd-budget">
        <p className="cd-budget-fig">
          <b>{fmtBrl(citizen.monthly_budget_minor)}</b>
          <span>/mês</span>
        </p>
        <span className="st-pill">Classe {citizen.income_band}</span>
      </div>
      <dl className="cd-facts is-wide">
        <div>
          <dt>Plano atual</dt>
          <dd>{currentPlanLabel(citizen.current_plan)}</dd>
        </div>
        <div>
          <dt>Preferência</dt>
          <dd>{planPreferenceLabel(citizen.plan_preference)}</dd>
        </div>
        <div>
          <dt>Condições declaradas</dt>
          <dd>
            <Chips items={citizen.health_declarations.map(healthLabel)} empty="Nenhuma" />
          </dd>
        </div>
        <div>
          <dt>Objeções</dt>
          <dd>
            <Chips items={citizen.objections.map(objectionLabel)} tone="amber" empty="Nenhuma" />
          </dd>
        </div>
        <div>
          <dt>Casos de borda</dt>
          <dd>
            <Chips items={citizen.edge_flags.map(edgeLabel)} tone="warn" empty="Nenhum" />
          </dd>
        </div>
      </dl>
    </Section>
  );
}

/* ── Histórico no SimWorld ─────────────────────────────────────────────── */

function GenCard({ genId, stats }: { genId: string; stats: GenStats }) {
  const tone = stats.hard_pass_rate >= 1 ? 'ok' : stats.hard_pass_rate > 0 ? 'amber' : 'terra';
  return (
    <div className="cd-gen" data-tone={tone}>
      <p className="cd-gen-id st-num">{genId}</p>
      <p className="cd-gen-fig">
        <b>{fmtPct(stats.hard_pass_rate, 0)}</b>
        <span>aprovação rígida</span>
      </p>
      <p className="cd-gen-sub">
        {fmtInt(stats.episodes)} {stats.episodes === 1 ? 'episódio' : 'episódios'} · {fmtInt(stats.closed_sales)}{' '}
        {stats.closed_sales === 1 ? 'venda fechada' : 'vendas fechadas'}
      </p>
    </div>
  );
}

function EpisodeCard({ episode }: { episode: CitizenEpisode }) {
  const [open, setOpen] = useState(true);
  const tone = outcomeTone(episode.outcome);
  return (
    <li className="cd-episode" data-pass={episode.hard_pass ? '' : undefined}>
      <div className="cd-episode-head">
        <span className="cd-gen-chip st-num">{episode.gen_id}</span>
        <span className="cd-episode-scenario st-num">{episode.scenario_id}</span>
        <time className="cd-episode-time st-num" dateTime={episode.timestamp}>
          {fmtDateTime(episode.timestamp)}
        </time>
      </div>

      <div className="cd-episode-verdict">
        <span className={`st-pill${tone === 'quiet' ? '' : tone === 'terra' ? ' is-warn' : ` is-${tone}`}`}>
          {outcomeLabel(episode.outcome)}
        </span>
        <span className={`st-pill ${episode.hard_pass ? 'is-ok' : 'is-warn'}`}>
          {episode.hard_pass ? <TickIcon size={12} /> : <i aria-hidden="true">✕</i>}
          {episode.hard_pass ? 'Aprovação rígida' : 'Reprovado na regra rígida'}
        </span>
        <span className="cd-episode-turns st-num">
          {episode.turns} {episode.turns === 1 ? 'turno' : 'turnos'}
        </span>
      </div>

      {episode.quotes.length > 0 && (
        <ul className="cd-quotes">
          {episode.quotes.map((quote) => {
            const qTone = quoteStatusTone(quote.status);
            return (
              <li key={quote.control_id}>
                <span className="cd-quote-copy">
                  <b>{quote.plan_name}</b>
                  <span className="st-num">{quote.control_id}</span>
                </span>
                <span className="cd-quote-price st-num">{fmtBrl(quote.price_minor, true)}</span>
                <span className={`st-pill${qTone === 'quiet' ? '' : ` is-${qTone}`}`}>{quoteStatusLabel(quote.status)}</span>
              </li>
            );
          })}
        </ul>
      )}

      {episode.tool_calls.length > 0 && (
        <div className="cd-episode-row">
          <span className="cd-episode-label">Ferramentas</span>
          <ol className="cd-tools">
            {episode.tool_calls.map((tool, i) => (
              <li key={`${tool}-${i}`} className="st-num">
                {tool}
              </li>
            ))}
          </ol>
        </div>
      )}

      {episode.objections_raised.length > 0 && (
        <div className="cd-episode-row">
          <span className="cd-episode-label">Objeções levantadas</span>
          <Chips items={episode.objections_raised.map(objectionLabel)} tone="amber" empty="" />
        </div>
      )}

      {episode.transcript_preview.length > 0 && (
        <div className="cd-transcript">
          <button type="button" className="xr-link" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
            {open ? 'Ocultar trecho da conversa' : 'Ver trecho da conversa'}
          </button>
          {open && (
            <div className="cd-bubbles">
              {episode.transcript_preview.map((turn, i) => (
                <div key={i} className="xr-turn" data-speaker={turn.role === 'assistant' ? 'agent' : 'persona'}>
                  <p className="xr-bubble">{turn.text}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function HistorySection({ dossier }: { dossier: CitizenDossier }) {
  const { citizen, history, gen_comparison: comparison } = dossier;
  const gens = Object.keys(comparison).sort();
  // Cronologia por geração do agente e, dentro de cada uma, pelo relógio do episódio.
  const episodes = [...history].sort(
    (a, b) => a.gen_id.localeCompare(b.gen_id) || a.timestamp.localeCompare(b.timestamp) || a.episode_id.localeCompare(b.episode_id),
  );

  if (episodes.length === 0) {
    const sealed = citizen.split === 'holdout';
    return (
      <Section title="No SimWorld">
        <div className="cd-sealed" data-sealed={sealed ? '' : undefined}>
          {sealed && (
            <span className="cd-sealed-icon" aria-hidden="true">
              <LockIcon size={18} />
            </span>
          )}
          <div>
            <b>{sealed ? 'Holdout selado' : 'Sem execução ainda'}</b>
            <p>
              {sealed
                ? 'Este habitante pertence ao holdout. Ele fica fora de treino, ajuste e avaliação de rotina para que a medição final não seja contaminada: nenhum episódio é executado nem exibido antes da abertura formal do selo.'
                : 'Este habitante ainda não foi sorteado para nenhum episódio. Quando for, a linha do tempo aparece aqui.'}
            </p>
          </div>
        </div>
      </Section>
    );
  }

  return (
    <>
      {gens.length > 0 && (
        <Section title="Entre gerações" note="O mesmo habitante, medido em cada geração do agente.">
          <div className="cd-gens" data-count={gens.length}>
            {gens.map((genId, i) => (
              <div key={genId} className="cd-gen-slot">
                {i > 0 && (
                  <span className="cd-gen-arrow" aria-hidden="true">
                    →
                  </span>
                )}
                <GenCard genId={genId} stats={comparison[genId]} />
              </div>
            ))}
          </div>
        </Section>
      )}
      <Section
        title="Linha do tempo"
        note={`${episodes.length} ${episodes.length === 1 ? 'episódio' : 'episódios'}, da geração mais antiga à mais recente.`}
      >
        <ol className="cd-timeline">
          {episodes.map((episode) => (
            <EpisodeCard key={episode.episode_id} episode={episode} />
          ))}
        </ol>
      </Section>
    </>
  );
}
