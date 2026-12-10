import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  fmtMicrosCost,
  fmtPtMoneyMinor,
  fmtPtNumber,
  isBadUiLabel,
  validateBoletimDoc,
  type Attribution,
  type BoletimDoc,
  type BoletimMetricValue,
  type DropAction,
  type EndingSlice,
  type FunnelRow,
  type Population,
} from '../lib/job60Contract';
import { fetchBlindReviewItem, fetchBoletimDoc, fetchScorecardsDoc } from '../lib/simworldApi';
import {
  compareVersion,
  validateScorecardsInvariants,
  type Metric,
  type ScorecardsDoc,
  type ScorecardVersion,
} from '../lib/simworldContract';
import {
  ArcGauge,
  bandPosition,
  BoletimDefs,
  EndingsDonut,
  LinearBulletMeter,
  meterMax,
  MetricStepLine,
  NormalBandBullet,
  ProportionBar,
  RangeBar,
  share,
  ShareStack,
  StageBar,
  type Tone,
} from './BoletimCharts';
import { XRayDrawer } from './XRayDrawer';

export interface ScorecardViewProps {
  selectedVersionParam: string | null;
  highlightedMetricId: string | null;
  devMode: boolean;
  onVersionLoaded?: (version: string) => void;
  onSelectVersionUrl: (version: string) => void;
  onDrillDown: (runId: string, metricId: string | null) => void;
}

type BoletimMode = 'negocio' | 'simulacao';

type DrawerState =
  | { kind: 'review'; ids: string[]; index: number }
  | {
      kind: 'culprit';
      runId: string;
      metricLabel: string;
      ids: string[];
      turnIndex: Record<string, number>;
      index: number;
    };

/* ── Leitura da URL ─────────────────────────────────────────────────────── */

function readUrl(): { mode: BoletimMode | null; week: string | undefined; fixture: string | undefined } {
  const qs = new URLSearchParams(window.location.search);
  const raw = (qs.get('view') || qs.get('tab') || '').toLowerCase();
  const mode: BoletimMode | null = raw.startsWith('sim') ? 'simulacao' : raw.startsWith('neg') ? 'negocio' : null;
  return {
    mode,
    week: qs.get('week')?.trim() || undefined,
    fixture: qs.get('fixture')?.trim() || undefined,
  };
}

function writeUrlParam(key: string, value: string | null): void {
  const url = new URL(window.location.href);
  if (value === null) url.searchParams.delete(key);
  else url.searchParams.set(key, value);
  const next = `${url.pathname}${url.search}`;
  if (next !== `${window.location.pathname}${window.location.search}`) {
    window.history.replaceState(window.history.state, '', next);
  }
}

/* ── Formatação pt-BR ───────────────────────────────────────────────────── */

const MONTHS_PT = ['jan', 'fev', 'mar', 'abr', 'mai', 'jun', 'jul', 'ago', 'set', 'out', 'nov', 'dez'];

function fmtInt(n: number): string {
  return Math.round(n).toLocaleString('pt-BR');
}

function fmtCases(n: number): string {
  return `${fmtInt(n)} ${n === 1 ? 'caso' : 'casos'}`;
}

function fmtDecimal(n: number, decimals = 1): string {
  return Math.abs(n - Math.round(n)) < 0.05 ? fmtInt(n) : fmtPtNumber(n, decimals);
}

function fmtPct(pct: number): string {
  if (pct > 0 && pct < 0.05) return '<0,1%';
  return `${fmtDecimal(pct)}%`;
}

/** Valor monetário enxuto para legendas de faixa: a moeda já está no número principal. */
function fmtCompactAmount(minor: number): string {
  return (minor / 100).toLocaleString('pt-BR', { notation: 'compact', maximumFractionDigits: 1 });
}

/**
 * Data local literal do carimbo (a parte `AAAA-MM-DD` já está no fuso em que o
 * documento foi escrito). Um fim à meia-noite é exclusivo: recua um dia.
 */
function fmtWindow(win: { from: string; to: string }): string {
  const parse = (iso: string, isEnd: boolean): { d: number; m: number; y: number } | null => {
    const hit = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2}))?/.exec(iso);
    if (!hit) return null;
    const date = new Date(Date.UTC(Number(hit[1]), Number(hit[2]) - 1, Number(hit[3])));
    if (isEnd && hit[4] === '00' && hit[5] === '00') date.setUTCDate(date.getUTCDate() - 1);
    return { d: date.getUTCDate(), m: date.getUTCMonth(), y: date.getUTCFullYear() };
  };
  const a = parse(win.from, false);
  const b = parse(win.to, true);
  if (!a || !b) return '';
  if (a.y === b.y && a.m === b.m) {
    return a.d === b.d ? `${a.d} ${MONTHS_PT[a.m]}` : `${a.d}–${b.d} ${MONTHS_PT[a.m]}`;
  }
  return `${a.d} ${MONTHS_PT[a.m]} – ${b.d} ${MONTHS_PT[b.m]}`;
}

const ATTRIBUTION_PT: Record<Attribution, string | null> = {
  agent_gap: 'falha do agente',
  by_design: 'previsto',
  safety: 'segurança',
  customer: 'pedido do cliente',
  infra: 'serviço fora do ar',
  other: null,
};

const SERIES = ['var(--gold)', 'var(--lapis)', 'var(--rose)', 'var(--ok)'];

/* ── Negócio: regras de honestidade ─────────────────────────────────────── */

interface Honesty {
  min: number;
  currency: string;
  bandMinDays: number;
  minPrecision: number;
}

function canRate(pop: Population | undefined, rules: Honesty): boolean {
  return Boolean(pop && pop.matured && pop.n >= rules.min);
}

interface MetricReading {
  main: string;
  suffix?: string;
  note?: string;
  missing?: string;
}

function readMetric(m: BoletimMetricValue, pop: Population, rules: Honesty): MetricReading {
  if (m.value === null) {
    return { main: '—', missing: m.missing_reason || 'Sem medição nesta janela.' };
  }
  const isRate = m.unit === 'pct' || m.unit === 'one_in_n';
  if (isRate && (m.n < rules.min || !pop.matured)) {
    return { main: fmtCases(m.n), note: pop.matured ? 'poucos casos' : 'amadurecendo' };
  }
  switch (m.unit) {
    case 'count':
      return { main: fmtInt(m.value) };
    case 'pct':
      return { main: fmtPct(m.value) };
    case 'money':
      return { main: fmtPtMoneyMinor(m.value, rules.currency) };
    case 'money_per_month':
      return { main: fmtPtMoneyMinor(m.value, rules.currency), suffix: '/mês' };
    case 'seconds':
      return { main: `${fmtDecimal(m.value)} s` };
    case 'one_in_n':
      return { main: `1 em ${fmtDecimal(m.value)}` };
  }
}

function fmtBandValue(v: number, m: BoletimMetricValue, rules: Honesty): string {
  if (m.unit === 'money' || m.unit === 'money_per_month') return fmtCompactAmount(v);
  if (m.unit === 'pct') return fmtPct(v);
  if (m.unit === 'seconds') return `${fmtDecimal(v)} s`;
  return fmtDecimal(v);
}

function bandReading(
  m: BoletimMetricValue,
  rules: Honesty,
): { word: string; tone: Tone; caption: string; aria: string } | null {
  if (!m.band || m.value === null || m.band.days < rules.bandMinDays) return null;
  if (m.unit === 'pct' && m.n < rules.min) return null;
  const pos = bandPosition(m.value, m.band);
  const word = pos === 'within' ? 'normal' : pos === 'above' ? 'acima do normal' : 'abaixo do normal';
  let tone: Tone = 'calm';
  if (pos !== 'within') {
    if (m.better === 'neutral') tone = 'amber';
    else tone = (pos === 'above') === (m.better === 'more') ? 'ok' : 'dip';
  }
  const caption = `p10 ${fmtBandValue(m.band.p10, m, rules)} · p50 ${fmtBandValue(m.band.p50, m, rules)} · p90 ${fmtBandValue(m.band.p90, m, rules)}`;
  return {
    word,
    tone,
    caption,
    aria: `${m.label}: ${word}. Faixa dos últimos ${m.band.days} dias: ${caption}.`,
  };
}

/**
 * Cabeçalho visível de toda população: rótulo · janela · N casos. Quando o
 * rótulo da API já traz os dias da janela (ou o D+N), eles não são repetidos.
 */
function PopHeader({ pop, as = 'header' }: { pop: Population; as?: 'header' | 'p' }) {
  const Tag = as;
  const win = fmtWindow(pop.window);
  const days = win.match(/\d+/g) ?? [];
  const labelDays = new Set((pop.label.match(/\d+/g) ?? []).map((d) => String(Number(d))));
  const labelHasWindow = days.length > 0 && days.every((d) => labelDays.has(d));
  const labelHasMaturation =
    pop.maturation_days !== null && new RegExp(`[+]\\s?${pop.maturation_days}(?!\\d)`).test(pop.label);
  return (
    <Tag className="bo-pop-head" data-population-header="">
      <span className="bo-pop-label" data-content="">{pop.label}</span>
      {win && !labelHasWindow && <span className="bo-pop-meta st-num">{win}</span>}
      <span className="bo-pop-meta st-num">{fmtCases(pop.n)}</span>
      {pop.maturation_days !== null && !labelHasMaturation && <span className="st-pill">D+{pop.maturation_days}</span>}
      {!pop.matured && <span className="st-pill is-amber">amadurecendo</span>}
    </Tag>
  );
}

function BandStatus({ word, tone }: { word: string; tone: Tone }) {
  const cls = tone === 'ok' ? 'is-ok' : tone === 'dip' ? 'is-warn' : tone === 'amber' ? 'is-amber' : '';
  return <span className={`st-pill bo-band-word ${cls}`}>{word}</span>;
}

function HeroFigure({ m, pop, rules }: { m: BoletimMetricValue; pop: Population; rules: Honesty }) {
  const r = readMetric(m, pop, rules);
  const band = bandReading(m, rules);
  return (
    <div className="bo-fig" data-metric={m.id}>
      <span className="bo-fig-label" data-content="">{m.label}</span>
      <span className="bo-fig-value">
        <b className="st-figure">{r.main}</b>
        {r.suffix && <i>{r.suffix}</i>}
        {r.note && <em className="bo-quiet">{r.note}</em>}
      </span>
      {r.missing && <span className="bo-fig-missing" data-content="">{r.missing}</span>}
      {band && m.value !== null && m.band && (
        <div className="bo-fig-band">
          <NormalBandBullet value={m.value} band={m.band} tone={band.tone} label={band.aria} />
          <div className="bo-fig-band-foot">
            <span className="st-num">{band.caption}</span>
            <BandStatus word={band.word} tone={band.tone} />
          </div>
        </div>
      )}
    </div>
  );
}

function RelatedRow({ m, pop, rules }: { m: BoletimMetricValue; pop: Population; rules: Honesty }) {
  const r = readMetric(m, pop, rules);
  const band = bandReading(m, rules);
  return (
    <div className="bo-rel-row" data-metric={m.id}>
      <dt data-content="">{m.label}</dt>
      <dd className="bo-rel-value">
        <b className="st-num">
          {r.main}
          {r.suffix ?? ''}
        </b>
        {r.note && <em className="bo-quiet">{r.note}</em>}
      </dd>
      {band && m.value !== null && m.band && (
        <dd className="bo-rel-band">
          <NormalBandBullet value={m.value} band={m.band} tone={band.tone} label={band.aria} compact />
          <BandStatus word={band.word} tone={band.tone} />
        </dd>
      )}
      {r.missing && <dd className="bo-rel-missing" data-content="">{r.missing}</dd>}
    </div>
  );
}

interface NegocioProps {
  doc: BoletimDoc;
  onOpenReview: (ids: string[], index: number) => void;
}

function NegocioView({ doc, onOpenReview }: NegocioProps) {
  const rules: Honesty = useMemo(
    () => ({
      min: doc.config.small_sample_min,
      currency: doc.config.currency || 'BRL',
      bandMinDays: doc.config.band_min_days,
      minPrecision: doc.config.calibration_min_precision,
    }),
    [doc.config],
  );
  const popById = useMemo(() => new Map(doc.populations.map((p) => [p.id, p])), [doc.populations]);
  const [openSlice, setOpenSlice] = useState<string | null | undefined>(undefined);
  const [hoverSlice, setHoverSlice] = useState<string | null>(null);
  const [previews, setPreviews] = useState<Record<string, { line: string; turns: number; done: boolean }>>({});

  /* Hero: números de `doc.hero` agrupados pela própria população, mais os vizinhos de cada uma. */
  const hero = useMemo(() => {
    const usable = (m: BoletimMetricValue | undefined): m is BoletimMetricValue => {
      if (!m || m.source === 'classifier') return false;
      const pop = popById.get(m.population_id);
      if (!pop) return false;
      if (m.unit === 'one_in_n' && pop.kind !== 'anchor_cohort') return false;
      return true;
    };
    const heroIds = doc.hero.slice(0, 5).filter((id) => usable(doc.metrics[id]));
    const all = Object.values(doc.metrics);
    const cardFor = (pop: Population, withRelated: boolean) => {
      const figures = heroIds.map((id) => doc.metrics[id]).filter((m) => m.population_id === pop.id);
      const related = withRelated
        ? all.filter((m) => m.population_id === pop.id && usable(m) && !heroIds.includes(m.id)).slice(0, 6)
        : [];
      return { pop, figures, related };
    };
    const main = (['period_events', 'anchor_cohort'] as const)
      .map((kind) => doc.populations.find((p) => p.kind === kind))
      .filter((p): p is Population => Boolean(p))
      .map((p) => cardFor(p, true))
      .filter((c) => c.figures.length + c.related.length > 0);
    const slim = doc.populations
      .filter((p) => p.kind !== 'period_events' && p.kind !== 'anchor_cohort' && p.kind !== 'reversal_window')
      .map((p) => cardFor(p, false))
      .filter((c) => c.figures.length > 0);
    const reversalPop = doc.populations.find((p) => p.kind === 'reversal_window') ?? null;
    const reversal = reversalPop
      ? { pop: reversalPop, metrics: all.filter((m) => m.population_id === reversalPop.id && m.source !== 'classifier') }
      : null;
    return { main, slim, reversal };
  }, [doc, popById]);

  const nodeLabel = useMemo(() => {
    const map = new Map<string, string>();
    for (const row of doc.funnel?.rows ?? []) if (row.label) map.set(row.node, row.label);
    return map;
  }, [doc.funnel]);

  const actions = useMemo(() => {
    const out: Array<{ action: DropAction; pop: Population; from: string; to: string }> = [];
    for (const action of doc.weekly_actions ?? []) {
      const pop = popById.get(action.population_id);
      if (!pop || !canRate(pop, rules) || action.lost <= 0) continue;
      const from = action.from_label || nodeLabel.get(action.from) || '';
      const to = action.to_label || nodeLabel.get(action.to) || '';
      if (isBadUiLabel(from) || isBadUiLabel(to)) continue;
      out.push({ action, pop, from, to });
      if (out.length === 3) break;
    }
    return out;
  }, [doc.weekly_actions, popById, rules, nodeLabel]);
  const maxLost = Math.max(1, ...actions.map((a) => a.action.lost));

  /* Etapas: linhas consecutivas da mesma população formam um grupo com escala própria. */
  const stageGroups = useMemo(() => {
    const groups: Array<{ pop: Population; rows: FunnelRow[] }> = [];
    for (const row of doc.funnel?.rows ?? []) {
      const pop = popById.get(row.population_id);
      if (!pop) continue;
      const last = groups[groups.length - 1];
      if (last && last.pop.id === pop.id) last.rows.push(row);
      else groups.push({ pop, rows: [row] });
    }
    return groups;
  }, [doc.funnel, popById]);

  const endings = useMemo(() => {
    if (!doc.endings) return null;
    const pop = popById.get(doc.endings.population_id);
    if (!pop || doc.endings.slices.length === 0) return null;
    const pools = {
      less: ['var(--terra)', 'var(--amber)'],
      more: ['var(--ok)'],
      neutral: ['var(--lapis)', 'var(--gold)', 'var(--warm)', 'var(--rose)'],
    };
    const used = { less: 0, more: 0, neutral: 0 };
    const slices = doc.endings.slices.map((s) => {
      let color = 'var(--muted)';
      if (!s.excluded_from_conversion) {
        const key = s.better;
        const pool = pools[key];
        color = pool[used[key] % pool.length];
        used[key] += 1;
      }
      return { slice: s, color };
    });
    const total = doc.endings.slices.reduce((acc, s) => acc + s.n, 0);
    return { pop, slices, total };
  }, [doc.endings, popById]);

  const firstExpandable = endings?.slices.find(
    (s) => (s.slice.reasons?.length ?? 0) + (s.slice.origins?.length ?? 0) > 0,
  )?.slice.id;
  const expandedSlice = openSlice === undefined ? firstExpandable ?? null : openSlice;

  const roles = useMemo(() => {
    if (!doc.roles || doc.roles.rows.length === 0) return null;
    const pop = popById.get(doc.roles.population_id);
    if (!pop) return null;
    const rows = doc.roles.rows.map((row, i) => ({ row, color: SERIES[i % SERIES.length] }));
    const maxP90 = Math.max(1, ...rows.map((r) => Math.max(r.row.latency_ms.p90, r.row.latency_ms.avg)));
    const maxCost = Math.max(1, ...rows.map((r) => r.row.cost?.amount_micros ?? 0));
    const hasCost = rows.some((r) => r.row.cost);
    return { pop, rows, maxP90, maxCost, hasCost };
  }, [doc.roles, popById]);

  const review = useMemo(() => {
    if (!doc.review) return null;
    const ids = doc.review.items.map((it) => it.item_id);
    const satRaw = doc.review.satisfaction_metric_id ? doc.metrics[doc.review.satisfaction_metric_id] : undefined;
    const satPop = satRaw ? popById.get(satRaw.population_id) : undefined;
    const sat =
      satRaw &&
      satPop &&
      (satRaw.source !== 'classifier' ||
        (satRaw.calibration && satRaw.calibration.precision >= rules.minPrecision))
        ? { m: satRaw, pop: satPop }
        : null;
    return { ids, pending: doc.review.pending, sat };
  }, [doc.review, doc.metrics, popById, rules.minPrecision]);

  /* Prévia cega: só a primeira fala da pessoa, nunca um rótulo de classificador. */
  const previewIds = useMemo(() => (review?.ids ?? []).slice(0, 8).join('|'), [review]);
  useEffect(() => {
    if (!previewIds) return;
    let alive = true;
    for (const id of previewIds.split('|')) {
      void fetchBlindReviewItem(id)
        .then((item) => {
          if (!alive) return;
          const first = item.turns.find((t) => t.speaker === 'persona') ?? item.turns[0];
          setPreviews((prev) => ({
            ...prev,
            [id]: { line: first?.text ?? '', turns: item.turns.length, done: Boolean(item.existing_label) },
          }));
        })
        .catch(() => {});
    }
    return () => {
      alive = false;
    };
  }, [previewIds]);

  const heroCard = (
    card: { pop: Population; figures: BoletimMetricValue[]; related: BoletimMetricValue[] },
    slim: boolean,
  ) => (
    <article
      key={card.pop.id}
      className={slim ? 'st-card bo-hero-card is-slim' : 'st-card is-raised bo-hero-card'}
      data-population={card.pop.id}
      data-matured={card.pop.matured ? 'true' : 'false'}
    >
      <PopHeader pop={card.pop} />
      {card.figures.length > 0 && (
        <div className="bo-figs">
          {card.figures.map((m) => (
            <HeroFigure key={m.id} m={m} pop={card.pop} rules={rules} />
          ))}
        </div>
      )}
      {card.related.length > 0 && (
        <dl className="bo-rel">
          {card.related.map((m) => (
            <RelatedRow key={m.id} m={m} pop={card.pop} rules={rules} />
          ))}
        </dl>
      )}
    </article>
  );

  return (
    <>
      {(hero.main.length > 0 || hero.slim.length > 0) && (
        <section
          className="bo-hero"
          aria-label="Resultados da semana"
          data-split={
            hero.main.length === 2 && hero.main.every((c) => c.related.length === 0)
              ? `${Math.min(3, Math.max(2, hero.main[0].figures.length))}-${Math.min(3, Math.max(2, hero.main[1].figures.length))}`
              : undefined
          }
        >
          {hero.main.length === 2 && hero.slim.length > 0 ? (
            <>
              {heroCard(hero.main[0], false)}
              <div className="bo-hero-col">
                {heroCard(hero.main[1], false)}
                {hero.slim.map((c) => heroCard(c, true))}
              </div>
            </>
          ) : (
            <>
              {hero.main.map((c) => heroCard(c, false))}
              {hero.slim.map((c) => heroCard(c, true))}
            </>
          )}
        </section>
      )}

      {hero.reversal && (
        <section
          className="bo-reversal"
          aria-label="Estornos"
          data-population={hero.reversal.pop.id}
          data-matured={hero.reversal.pop.matured ? 'true' : 'false'}
        >
          <h2 className="bo-reversal-title">Estornos</h2>
          <PopHeader pop={hero.reversal.pop} as="p" />
          <dl className="bo-reversal-figs">
            {hero.reversal.metrics.map((m) => {
              const r = readMetric(m, hero.reversal!.pop, rules);
              return (
                <div key={m.id} data-metric={m.id}>
                  <dt data-content="">{m.label}</dt>
                  <dd className="st-num">
                    {r.main}
                    {r.suffix ?? ''}
                    {r.note && <em className="bo-quiet">{r.note}</em>}
                  </dd>
                </div>
              );
            })}
          </dl>
        </section>
      )}

      {actions.length > 0 && (
        <section className="bo-section" aria-labelledby="bo-actions-title">
          <h2 className="st-section-title" id="bo-actions-title">Ação da semana</h2>
          <ol className="bo-actions">
            {actions.map(({ action, pop, from, to }, i) => (
              <li key={`${action.from}-${action.to}`} className="st-card bo-action" data-population={pop.id}>
                <span className="bo-action-rank" aria-hidden="true">{i + 1}</span>
                <div className="bo-action-main">
                  <p className="bo-action-step" data-content="">
                    <span>{from}</span>
                    <i aria-hidden="true">→</i>
                    <span className="sr-only">para</span>
                    <span>{to}</span>
                  </p>
                  <PopHeader pop={pop} as="p" />
                </div>
                <div className="bo-action-impact">
                  <b className="st-num">−{fmtCases(action.lost)}</b>
                  <ProportionBar pct={share(action.lost, maxLost)} tone="terra" height={10} />
                </div>
              </li>
            ))}
          </ol>
        </section>
      )}

      {stageGroups.length > 0 && (
        <section className="bo-section" aria-labelledby="bo-stages-title">
          <h2 className="st-section-title" id="bo-stages-title">Etapas da jornada</h2>
          <div className="st-card bo-stages">
            {stageGroups.map(({ pop, rows }) => {
              const base = Math.max(pop.n, ...rows.map((r) => r.n), 1);
              const rate = canRate(pop, rules);
              return (
                <div
                  key={`${pop.id}-${rows[0].node}`}
                  className="bo-stage-group"
                  data-population={pop.id}
                  data-matured={pop.matured ? 'true' : 'false'}
                >
                  <PopHeader pop={pop} />
                  <ol className="bo-stage-list">
                    {rows.map((row, idx) => {
                      const next = rows[idx + 1];
                      const label = row.label || nodeLabel.get(row.node) || '';
                      return (
                        <li key={row.node} className="bo-stage" data-stage={row.node}>
                          <div className="bo-stage-name">
                            <span data-content="">{label}</span>
                            {row.skipped_in > 0 && (
                              <span className="bo-stage-skip-tag">
                                <i aria-hidden="true" />
                                {fmtInt(row.skipped_in)} {row.skipped_in === 1 ? 'pulou' : 'pularam'} etapa
                              </span>
                            )}
                          </div>
                          <StageBar
                            pct={share(row.n, base)}
                            skippedPct={share(row.skipped_in, base)}
                            nextPct={next ? share(next.n, base) : null}
                          />
                          <div className="bo-stage-nums">
                            <b className="st-num">{fmtInt(row.n)}</b>
                            {rate ? (
                              <span className="st-num">{fmtPct((row.n / pop.n) * 100)}</span>
                            ) : (
                              <span className="bo-quiet">{pop.matured ? 'poucos casos' : 'amadurecendo'}</span>
                            )}
                          </div>
                          {row.losses && row.losses.length > 0 && (
                            <ul className="bo-stage-losses" aria-label="Perdas antes desta etapa">
                              {row.losses.map((loss) => {
                                const attr = ATTRIBUTION_PT[loss.reason.attribution];
                                return (
                                  <li
                                    key={loss.reason.id}
                                    className={loss.reason.attribution === 'agent_gap' ? 'is-gap' : undefined}
                                  >
                                    <b className="st-num">−{fmtInt(loss.n)}</b>
                                    <span data-content="">{loss.reason.label}</span>
                                    {attr && <em>{attr}</em>}
                                  </li>
                                );
                              })}
                            </ul>
                          )}
                        </li>
                      );
                    })}
                  </ol>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {(endings || roles) && (
        <div className={endings && roles ? 'bo-duo' : 'bo-duo is-single'}>
          {endings && (
            <section
              className="st-card bo-panel"
              aria-labelledby="bo-endings-title"
              data-population={endings.pop.id}
              data-matured={endings.pop.matured ? 'true' : 'false'}
            >
              <h2 className="st-section-title" id="bo-endings-title">Como a conversa terminou?</h2>
              <PopHeader pop={endings.pop} as="p" />
              <div className="bo-endings">
                <EndingsDonut
                  slices={endings.slices.map((s) => ({
                    id: s.slice.id,
                    n: s.slice.n,
                    color: s.color,
                    muted: s.slice.excluded_from_conversion,
                  }))}
                  total={endings.total}
                  activeId={hoverSlice}
                >
                  <b className="st-figure">{fmtInt(endings.total)}</b>
                  <span>conversas</span>
                </EndingsDonut>
                <ul className="bo-legend">
                  {endings.slices.map(({ slice, color }) => (
                    <EndingRow
                      key={slice.id}
                      slice={slice}
                      color={color}
                      pop={endings.pop}
                      rules={rules}
                      open={expandedSlice === slice.id}
                      onToggle={() => setOpenSlice(expandedSlice === slice.id ? null : slice.id)}
                      onHover={setHoverSlice}
                    />
                  ))}
                </ul>
              </div>
            </section>
          )}

          {roles && (
            <section
              className="st-card bo-panel"
              aria-labelledby="bo-roles-title"
              data-population={roles.pop.id}
              data-matured={roles.pop.matured ? 'true' : 'false'}
            >
              <h2 className="st-section-title" id="bo-roles-title">Papéis</h2>
              <PopHeader pop={roles.pop} as="p" />

              <div className="bo-roles-block">
                <h3 className="bo-roles-cap">Participação nos tokens</h3>
                <ShareStack
                  parts={roles.rows.map((r) => ({ id: r.row.role.id, share: r.row.token_share, color: r.color }))}
                  label={`Participação nos tokens: ${roles.rows
                    .map((r) => `${r.row.role.label} ${Math.round(r.row.token_share * 100)} de 100`)
                    .join(', ')}`}
                />
                <ul className="bo-roles-key">
                  {roles.rows.map((r) => (
                    <li key={r.row.role.id}>
                      <i style={{ background: r.color }} aria-hidden="true" />
                      <span data-content="">{r.row.role.label}</span>
                      {canRate(roles.pop, rules) ? (
                        <b className="st-figure">{fmtPct(r.row.token_share * 100)}</b>
                      ) : (
                        <em className="bo-quiet">poucos casos</em>
                      )}
                    </li>
                  ))}
                </ul>
              </div>

              <div className="bo-roles-block">
                <h3 className="bo-roles-cap">Latência · média e p90</h3>
                <ul className="bo-roles-bars">
                  {roles.rows.map((r) => (
                    <li key={r.row.role.id}>
                      <span data-content="">{r.row.role.label}</span>
                      <RangeBar
                        innerPct={share(r.row.latency_ms.avg, roles.maxP90)}
                        outerPct={share(r.row.latency_ms.p90, roles.maxP90)}
                        color={r.color}
                      />
                      <b className="st-num">
                        {fmtPtNumber(r.row.latency_ms.avg / 1000, 1)} s
                        <i> · {fmtPtNumber(r.row.latency_ms.p90 / 1000, 1)} s</i>
                      </b>
                    </li>
                  ))}
                </ul>
              </div>

              {roles.hasCost && (
                <div className="bo-roles-block">
                  <h3 className="bo-roles-cap">Custo</h3>
                  <ul className="bo-roles-bars">
                    {roles.rows.map((r) => (
                      <li key={r.row.role.id}>
                        <span data-content="">{r.row.role.label}</span>
                        <ProportionBar
                          pct={share(r.row.cost?.amount_micros ?? 0, roles.maxCost)}
                          height={10}
                          color={r.color}
                        />
                        <b className="st-num">
                          {r.row.cost ? fmtMicrosCost(r.row.cost.amount_micros, r.row.cost.currency) : '—'}
                        </b>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </section>
          )}
        </div>
      )}

      {review && (review.ids.length > 0 || review.sat) && (
        <section className="bo-section" aria-labelledby="bo-review-title">
          <div className="bo-section-head">
            <h2 className="st-section-title" id="bo-review-title">Para revisar</h2>
            {review.pending > 0 && (
              <span className="st-pill is-gold st-num">
                {fmtInt(review.pending)} {review.pending === 1 ? 'pendente' : 'pendentes'}
              </span>
            )}
          </div>
          <div className={review.sat && review.ids.length > 0 ? 'bo-review' : 'bo-review is-single'}>
            {review.ids.length > 0 && (
              <ol className="st-card bo-queue">
                {review.ids.map((id, i) => {
                  const pv = previews[id];
                  return (
                    <li key={id}>
                      <button
                        type="button"
                        className="bo-queue-row"
                        data-review-item={id}
                        onClick={() => onOpenReview(review.ids, i)}
                      >
                        <span className="bo-queue-n st-num" aria-hidden="true">{String(i + 1).padStart(2, '0')}</span>
                        <span className="bo-queue-line">
                          {pv?.line ? (
                            <span data-content="">{pv.line}</span>
                          ) : (
                            <span>Conversa {i + 1}</span>
                          )}
                        </span>
                        <span className="bo-queue-meta">
                          {pv?.done && <span className="st-pill is-ok">revisada</span>}
                          {pv && <span className="st-num">{pv.turns} mensagens</span>}
                          <i aria-hidden="true">›</i>
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ol>
            )}

            {review.sat && (
              <aside
                className="st-card bo-sat"
                data-population={review.sat.pop.id}
                data-matured={review.sat.pop.matured ? 'true' : 'false'}
              >
                <PopHeader pop={review.sat.pop} />
                <SatisfactionSignal m={review.sat.m} pop={review.sat.pop} rules={rules} />
              </aside>
            )}
          </div>
        </section>
      )}
    </>
  );
}

function SatisfactionSignal({ m, pop, rules }: { m: BoletimMetricValue; pop: Population; rules: Honesty }) {
  const r = readMetric(m, pop, rules);
  const rated = m.unit === 'pct' && m.value !== null && m.n >= rules.min && pop.matured;
  const cal = m.calibration;
  return (
    <div className="bo-sat-body" data-metric={m.id}>
      <span className="bo-fig-label" data-content="">{m.label}</span>
      <span className="bo-fig-value">
        <b className="st-figure">{r.main}</b>
        {r.note && <em className="bo-quiet">{r.note}</em>}
      </span>
      {rated && m.value !== null && <ProportionBar pct={m.value} tone="ok" height={8} />}
      {r.missing && <span className="bo-fig-missing" data-content="">{r.missing}</span>}
      {rated && cal && cal.n_blind >= rules.min && (
        <p className="bo-sat-cal">
          Conferido às cegas em {fmtInt(cal.n_blind)} conversas: acerta {fmtPct(cal.precision * 100)} das vezes
          que aponta e encontra {fmtPct(cal.recall * 100)} dos casos.
        </p>
      )}
    </div>
  );
}

function EndingRow({
  slice,
  color,
  pop,
  rules,
  open,
  onToggle,
  onHover,
}: {
  slice: EndingSlice;
  color: string;
  pop: Population;
  rules: Honesty;
  open: boolean;
  onToggle: () => void;
  onHover: (id: string | null) => void;
}) {
  const reasons = slice.reasons ?? [];
  const origins = slice.origins ?? [];
  const expandable = reasons.length + origins.length > 0;
  const rate = canRate(pop, rules);
  const innerRate = rate && slice.n >= rules.min;
  const maxReason = Math.max(1, ...reasons.map((r) => r.n));
  const maxOrigin = Math.max(1, ...origins.map((o) => o.n));
  const panelId = `bo-slice-${slice.id}`;

  const face: ReactNode = (
    <>
      <i className={slice.excluded_from_conversion ? 'bo-swatch is-muted' : 'bo-swatch'} style={{ background: color }} aria-hidden="true" />
      <span className="bo-legend-name">
        <span data-content="">{slice.label}</span>
        {slice.better === 'less' && <em className="bo-tag">menor é melhor</em>}
        {slice.excluded_from_conversion && <em className="bo-tag">fora da conversão</em>}
      </span>
      <b className="st-num">{fmtInt(slice.n)}</b>
      {rate ? (
        <span className="bo-legend-pct st-num">{fmtPct((slice.n / pop.n) * 100)}</span>
      ) : (
        <span className="bo-legend-pct bo-quiet">{pop.matured ? 'poucos casos' : 'amadurecendo'}</span>
      )}
      <span className="bo-legend-chev" aria-hidden="true">{expandable ? (open ? '–' : '+') : ''}</span>
    </>
  );

  return (
    <li
      className={open ? 'bo-legend-item is-open' : 'bo-legend-item'}
      data-slice={slice.id}
      onPointerEnter={() => onHover(slice.id)}
      onPointerLeave={() => onHover(null)}
    >
      {expandable ? (
        <button type="button" className="bo-legend-row" aria-expanded={open} aria-controls={panelId} onClick={onToggle}>
          {face}
        </button>
      ) : (
        <div className="bo-legend-row">{face}</div>
      )}
      {expandable && open && (
        <div className="bo-legend-more" id={panelId}>
          {reasons.length > 0 && (
            <div>
              <h3 className="bo-roles-cap">Motivos</h3>
              <ul className="bo-mini">
                {reasons.map(({ reason, n }) => {
                  const attr = ATTRIBUTION_PT[reason.attribution];
                  const gap = reason.attribution === 'agent_gap';
                  return (
                    <li key={reason.id} className={gap ? 'is-gap' : undefined}>
                      <span className="bo-mini-name">
                        <span data-content="">{reason.label}</span>
                        {attr && <em>{attr}</em>}
                      </span>
                      <ProportionBar pct={share(n, maxReason)} tone={gap ? 'terra' : 'calm'} height={6} />
                      <b className="st-num">
                        {fmtInt(n)}
                        {innerRate && <i> · {fmtPct((n / slice.n) * 100)}</i>}
                      </b>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
          {origins.length > 0 && (
            <div>
              <h3 className="bo-roles-cap">De onde vieram</h3>
              <ul className="bo-mini">
                {origins.map(({ origin, n }) => (
                  <li key={origin.id}>
                    <span className="bo-mini-name">
                      <span data-content="">{origin.label}</span>
                    </span>
                    <ProportionBar pct={share(n, maxOrigin)} tone="calm" height={6} />
                    <b className="st-num">
                      {fmtInt(n)}
                      {innerRate && <i> · {fmtPct((n / slice.n) * 100)}</i>}
                    </b>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

/* ── Simulação ──────────────────────────────────────────────────────────── */

function fmtSim(value: number, unit: Metric['unit']): string {
  if (unit === 'pct') return fmtPct(value);
  if (unit === 'seconds') return `${fmtInt(value)}s`;
  return fmtInt(value);
}

function fmtTarget(m: Metric): string | null {
  if (m.target === null) return null;
  return `${m.better === 'lower' ? '≤' : '≥'} ${fmtSim(m.target, m.unit)}`;
}

interface DeltaDisplay {
  text: string;
  tone: 'good' | 'dip' | 'same';
}

function describeDelta(m: Metric, baseline: string | null): DeltaDisplay | null {
  if (m.value === null || m.delta === null) return null;
  const versus = baseline ? ` vs ${baseline}` : '';
  const magnitude = fmtSim(Math.abs(m.delta), m.unit);
  const signed = `${m.delta > 0 ? '+' : m.delta < 0 ? '−' : ''}${magnitude}`;
  const arrow = m.delta > 0 ? '↑' : m.delta < 0 ? '↓' : '=';
  if (m.dipped) return { text: `${arrow} ${signed}${versus}`, tone: 'dip' };
  if (m.delta === 0) return { text: `= igual${versus}`, tone: 'same' };
  if (m.ci95 && m.ci95[0] <= 0 && m.ci95[1] >= 0) return { text: `≈ igual${versus}`, tone: 'same' };
  const improved = m.better === 'higher' ? m.delta > 0 : m.delta < 0;
  return { text: `${arrow} ${signed}${versus}`, tone: improved ? 'good' : 'same' };
}

function LockGlyph() {
  return (
    <svg className="bo-lock" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" focusable="false">
      <rect x="3.5" y="7.2" width="9" height="6.2" rx="1.5" />
      <path d="M5.5 7.2V5.3a2.5 2.5 0 0 1 5 0v1.9" />
    </svg>
  );
}

interface SimulacaoProps {
  doc: ScorecardsDoc;
  current: ScorecardVersion;
  highlightedMetricId: string | null;
  onDrillDown: (runId: string, metricId: string | null) => void;
  onOpenCulprits: (version: ScorecardVersion, metric: Metric, index?: number) => void;
}

function SimulacaoView({ doc, current, highlightedMetricId, onDrillDown, onOpenCulprits }: SimulacaoProps) {
  const overall = current.overall;
  const overallDelta = describeDelta(overall, current.baseline);
  const dipped = current.metrics.filter((m) => m.dipped);
  const previous = overall.value !== null && overall.delta !== null ? overall.value - overall.delta : null;
  const pairs = overall.n_paired > 0 ? `${fmtInt(overall.n_paired)} pares` : `${fmtInt(overall.n)} conversas`;

  useEffect(() => {
    if (!highlightedMetricId) return;
    const el = document.querySelector(`[data-sim-metric="${CSS.escape(highlightedMetricId)}"]`);
    el?.scrollIntoView({ block: 'center' });
  }, [highlightedMetricId, current.version]);

  const metricIds = useMemo(() => {
    const seen = new Set<string>();
    const order: Array<{ id: string; label: string }> = [];
    for (const m of current.metrics) {
      seen.add(m.metric_id);
      order.push({ id: m.metric_id, label: m.label });
    }
    for (const v of doc.versions) {
      for (const m of v.metrics) {
        if (!seen.has(m.metric_id)) {
          seen.add(m.metric_id);
          order.push({ id: m.metric_id, label: m.label });
        }
      }
    }
    return order;
  }, [doc.versions, current.metrics]);

  const metricIn = (v: ScorecardVersion, id: string): Metric | null =>
    id === v.overall.metric_id ? v.overall : v.metrics.find((m) => m.metric_id === id) ?? null;

  const renderCard = (m: Metric) => {
    const isGate = m.kind === 'gate';
    const isNull = m.value === null;
    const gatePassed = isGate && !isNull && m.value! >= (m.target ?? 100);
    const delta = describeDelta(m, current.baseline);
    const target = fmtTarget(m);
    const culprits = m.culprit_episode_ids.length;
    const valueText = isNull ? '—' : fmtSim(m.value!, m.unit);

    return (
      <article
        key={m.metric_id}
        className={[
          'st-card',
          'bo-metric',
          m.dipped ? 'is-dip' : '',
          isGate ? 'is-gate' : '',
          highlightedMetricId === m.metric_id ? 'is-highlighted' : '',
        ]
          .filter(Boolean)
          .join(' ')}
        data-sim-metric={m.metric_id}
      >
        <header className="bo-metric-head">
          <div>
            <h3 data-content="">{m.label}</h3>
            <p className="bo-metric-sub">
              {isGate ? 'Trava de segurança' : target ? `Meta ${target}` : `${fmtInt(m.n)} conversas`}
              {m.stale && !isNull ? ' · desatualizado' : ''}
            </p>
          </div>
          {isGate ? (
            <span className={`st-pill bo-gate ${isNull ? '' : gatePassed ? 'is-ok' : 'is-warn'}`}>
              <LockGlyph />
              {isNull ? 'Sem medição' : gatePassed ? `${valueText} · Travada` : `${valueText} · Retida`}
            </span>
          ) : (
            <b className={`bo-metric-value st-figure${m.dipped ? ' is-dip' : ''}${isNull ? ' is-null' : ''}`}>
              {valueText}
            </b>
          )}
        </header>

        {isGate ? (
          <ul className="bo-gate-row" aria-label="Trava por versão">
            {doc.versions.map((v) => {
              const g = metricIn(v, m.metric_id);
              const ok = g && g.value !== null && g.value >= (g.target ?? 100);
              return (
                <li key={v.version} className={g && g.value !== null ? (ok ? 'is-ok' : 'is-bad') : 'is-null'}>
                  <i aria-hidden="true">{g && g.value !== null ? (ok ? '✓' : '✕') : '–'}</i>
                  <span className="st-num">{v.version}</span>
                  <span className="sr-only">{g && g.value !== null ? (ok ? 'travada' : 'retida') : 'sem medição'}</span>
                </li>
              );
            })}
          </ul>
        ) : (
          <>
            <MetricStepLine
              versions={doc.versions}
              metricId={m.metric_id}
              selectedVersion={current.version}
              format={(v) => fmtSim(v, m.unit)}
              label={`Evolução de ${m.label}`}
            />
            <LinearBulletMeter metric={m} valueText={valueText} />
          </>
        )}

        <footer className="bo-metric-foot">
          {isNull ? (
            <span className="bo-delta is-same" data-content="">{m.missing_reason || 'Sem medição nesta versão.'}</span>
          ) : isGate ? (
            <span className={gatePassed ? 'bo-delta is-good' : 'bo-delta is-dip'}>
              {gatePassed ? 'Nenhuma violação nas conversas avaliadas' : 'Violação encontrada: publicação retida'}
            </span>
          ) : delta ? (
            <span className={`bo-delta is-${delta.tone}`}>
              {delta.text}
              {m.dipped && culprits > 0 ? ` · ${culprits} ${culprits === 1 ? 'conversa caiu' : 'conversas caíram'}` : ''}
            </span>
          ) : (
            <span className="bo-delta is-same">Primeira medição</span>
          )}
          {culprits > 0 && (
            <span className="bo-metric-actions">
              <button type="button" className="bo-link" onClick={() => onOpenCulprits(current, m)}>
                Ver {culprits === 1 ? 'a conversa' : `as ${culprits} conversas`}
              </button>
              <button type="button" className="bo-link is-strong" onClick={() => onDrillDown(current.run_id, m.metric_id)}>
                Inspecionar no SimWorld →
              </button>
            </span>
          )}
        </footer>
      </article>
    );
  };

  const stripRows: Array<{ id: string; label: string; isOverall: boolean }> = [
    { id: overall.metric_id, label: overall.label, isOverall: true },
    ...metricIds.map((x) => ({ ...x, isOverall: false })),
  ];

  return (
    <>
      <section className={`st-card is-raised bo-sim-hero${dipped.length > 0 ? ' has-dip' : ''}`} aria-label="Prontidão da versão">
        <ArcGauge
          value={overall.value}
          previous={previous}
          target={overall.target}
          tone={overall.dipped ? 'dip' : 'calm'}
          label={overall.label}
        >
          <b className="st-figure">{overall.value !== null ? fmtPtNumber(overall.value, 1) : '—'}</b>
          <span className="st-num">{overall.value !== null ? '/ 100' : 'sem medição'}</span>
        </ArcGauge>

        <div className="bo-sim-hero-body">
          <p className="bo-sim-hero-tags">
            <span className="st-pill is-gold st-num">Versão {current.version}</span>
            {current.exam && (
              <span className={`st-pill ${current.exam.passed ? 'is-ok' : 'is-warn'}`}>
                {current.exam.passed ? 'Exame aprovado' : 'Exame retido'} · {fmtInt(current.exam.n)} testes
              </span>
            )}
            {overall.stale && <span className="st-pill is-amber">Desatualizado</span>}
          </p>
          <h2 className="bo-sim-hero-title" data-content="">{overall.label}</h2>
          <p className="bo-sim-hero-delta">
            {overallDelta ? (
              <b className={`bo-delta is-${overallDelta.tone}`}>{overallDelta.text}</b>
            ) : (
              <b className="bo-delta is-same">
                {overall.value === null ? overall.missing_reason || 'Sem medição' : 'Primeira medição'}
              </b>
            )}
            <span className="st-num"> · {pairs}</span>
          </p>
          <p className="st-note">
            {dipped.length > 0
              ? `${dipped.length} ${dipped.length === 1 ? 'indicador caiu' : 'indicadores caíram'}${current.baseline ? ` em relação à ${current.baseline}` : ''}.`
              : current.baseline
                ? `Nenhum indicador caiu em relação à ${current.baseline}.`
                : 'Primeira versão medida.'}
          </p>
        </div>

        <div className="bo-sim-hero-side">
          <MetricStepLine
            versions={doc.versions}
            metricId={overall.metric_id}
            selectedVersion={current.version}
            format={(v) => fmtPtNumber(v, 1)}
            label={`Evolução de ${overall.label}`}
          />
          <button type="button" className="st-btn is-primary" onClick={() => onDrillDown(current.run_id, null)}>
            Abrir no SimWorld →
          </button>
        </div>
      </section>

      <section className="bo-metrics" aria-label="Indicadores da versão">
        {current.metrics.map(renderCard)}
      </section>

      <section className="bo-section" aria-labelledby="bo-strip-title">
        <h2 className="st-section-title" id="bo-strip-title">Versão a versão</h2>
        <div className="st-card bo-strip-wrap">
          <table className="bo-strip">
            <thead>
              <tr>
                <th scope="col">Indicador</th>
                {doc.versions.map((v) => (
                  <th key={v.version} scope="col" className={v.version === current.version ? 'st-num is-on' : 'st-num'}>
                    {v.version}
                  </th>
                ))}
                <th scope="col">Meta</th>
              </tr>
            </thead>
            <tbody>
              {stripRows.map((row) => {
                const cells = doc.versions.map((v) => ({ v, m: metricIn(v, row.id) }));
                const ref = cells.map((c) => c.m).find((m): m is Metric => m !== null);
                if (!ref) return null;
                const max = Math.max(...cells.map((c) => (c.m ? meterMax(c.m) : 0)), 1);
                return (
                  <tr key={row.id} className={row.isOverall ? 'is-overall' : undefined}>
                    <th scope="row" data-content="">{row.label}</th>
                    {cells.map(({ v, m }) => {
                      const on = v.version === current.version;
                      if (!m || m.value === null) {
                        return (
                          <td key={v.version} data-v={v.version} className={on ? 'is-on' : undefined}>
                            <span className="bo-strip-val st-num is-null">—</span>
                          </td>
                        );
                      }
                      const text = fmtSim(m.value, m.unit);
                      const culprits = m.culprit_episode_ids.length;
                      return (
                        <td
                          key={v.version}
                          data-v={v.version}
                          className={[on ? 'is-on' : '', m.dipped ? 'is-dip' : ''].filter(Boolean).join(' ') || undefined}
                        >
                          {culprits > 0 ? (
                            <button
                              type="button"
                              className="bo-strip-val st-num is-link"
                              aria-label={`${row.label} na ${v.version}: ${text}. Ver ${culprits} ${culprits === 1 ? 'conversa' : 'conversas'}`}
                              onClick={() => onOpenCulprits(v, m)}
                            >
                              {text}
                              <i aria-hidden="true">↓ {culprits}</i>
                            </button>
                          ) : (
                            <span className="bo-strip-val st-num">{text}</span>
                          )}
                          <ProportionBar pct={share(m.value, max)} tone={m.dipped ? 'terra' : on ? 'gold' : 'calm'} height={5} />
                        </td>
                      );
                    })}
                    <td data-v="Meta" className="bo-strip-target st-num">{fmtTarget(ref) ?? '—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

/* ── Sala ───────────────────────────────────────────────────────────────── */

function BrokenState({ title, errors, devMode }: { title: string; errors: string[]; devMode: boolean }) {
  return (
    <div className="st-card bo-broken" role="alert">
      <b>{title}</b>
      <p>Os números não são exibidos porque uma verificação de integridade falhou.</p>
      {devMode && (
        <ul>
          {errors.map((e, i) => (
            <li key={i}>{e}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function ScorecardView({
  selectedVersionParam,
  highlightedMetricId,
  devMode,
  onVersionLoaded,
  onSelectVersionUrl,
  onDrillDown,
}: ScorecardViewProps) {
  const [initial] = useState(readUrl);
  const [mode, setMode] = useState<BoletimMode>(
    () => initial.mode ?? (selectedVersionParam || highlightedMetricId ? 'simulacao' : 'negocio'),
  );
  const [week, setWeek] = useState<string | undefined>(initial.week);

  const [boletim, setBoletim] = useState<BoletimDoc | null>(null);
  const [boletimErrors, setBoletimErrors] = useState<string[]>([]);
  const [boletimFail, setBoletimFail] = useState<string | null>(null);

  const [scores, setScores] = useState<ScorecardsDoc | null>(null);
  const [scoreErrors, setScoreErrors] = useState<string[]>([]);
  const [scoreFail, setScoreFail] = useState<string | null>(null);

  const [drawer, setDrawer] = useState<DrawerState | null>(null);

  useEffect(() => {
    let alive = true;
    setBoletimFail(null);
    void fetchBoletimDoc({ week, fixture: initial.fixture })
      .then((loaded) => {
        if (!alive) return;
        const errs = validateBoletimDoc(loaded);
        setBoletimErrors(errs);
        setBoletim(loaded);
      })
      .catch((err) => {
        if (!alive) return;
        setBoletimFail(err instanceof Error ? err.message : 'Não foi possível carregar o boletim.');
      });
    return () => {
      alive = false;
    };
  }, [week, initial.fixture]);

  useEffect(() => {
    let alive = true;
    void fetchScorecardsDoc('alex')
      .then((loaded) => {
        if (!alive) return;
        const errs = validateScorecardsInvariants(loaded);
        setScoreErrors(errs);
        if (errs.length > 0) return;
        const sorted: ScorecardsDoc = {
          ...loaded,
          versions: [...loaded.versions].sort((a, b) => compareVersion(a.version, b.version)),
        };
        setScores(sorted);
        const latest = sorted.versions[sorted.versions.length - 1];
        if (latest) onVersionLoaded?.(latest.version);
      })
      .catch((err) => {
        if (!alive) return;
        setScoreFail(err instanceof Error ? err.message : 'Não foi possível carregar a simulação.');
      });
    return () => {
      alive = false;
    };
  }, [onVersionLoaded]);

  /* A visão vive na URL; reaplica depois que o App troca de versão. */
  useEffect(() => {
    writeUrlParam('view', mode);
  }, [mode, selectedVersionParam]);

  const current = useMemo(() => {
    if (!scores || scores.versions.length === 0) return null;
    return (
      scores.versions.find((v) => v.version === selectedVersionParam) ??
      scores.versions[scores.versions.length - 1]
    );
  }, [scores, selectedVersionParam]);
  const latestVersion = scores?.versions[scores.versions.length - 1]?.version ?? null;

  const selectWeek = useCallback((next: string) => {
    setWeek(next);
    writeUrlParam('week', next);
  }, []);

  const openCulprits = useCallback((version: ScorecardVersion, metric: Metric, index = 0) => {
    if (metric.culprit_episode_ids.length === 0) return;
    setDrawer({
      kind: 'culprit',
      runId: version.run_id,
      metricLabel: metric.label,
      ids: metric.culprit_episode_ids,
      turnIndex: metric.culprit_turn_index,
      index,
    });
  }, []);

  const step = useCallback((delta: number) => {
    setDrawer((prev) => {
      if (!prev) return prev;
      const index = Math.max(0, Math.min(prev.ids.length - 1, prev.index + delta));
      return { ...prev, index };
    });
  }, []);

  const weeks = boletim?.available_weeks ?? [];
  const weekValue =
    week && weeks.some((w) => w.id === week)
      ? week
      : weeks.find((w) => w.label === boletim?.week_label)?.id ?? weeks[0]?.id ?? '';
  const title = boletim?.specialist_label?.trim() || '';

  return (
    <section className="st-page bo-page" aria-label="Boletim" data-view={mode}>
      <BoletimDefs />
      <div className="st-wrap">
        <header className="st-head bo-head">
          <div>
            {title ? (
              <>
                <p className="st-kicker">Boletim</p>
                <h1 className="st-title" data-content="">{title}</h1>
              </>
            ) : (
              <h1 className="st-title">Boletim</h1>
            )}
          </div>

          <div className="bo-head-ctl">
            <div className="st-seg" role="group" aria-label="Visão do boletim">
              <button
                type="button"
                className="st-seg-btn"
                aria-pressed={mode === 'negocio'}
                onClick={() => setMode('negocio')}
              >
                Negócio
              </button>
              <button
                type="button"
                className="st-seg-btn"
                aria-pressed={mode === 'simulacao'}
                onClick={() => setMode('simulacao')}
              >
                Simulação
              </button>
            </div>

            {mode === 'negocio' ? (
              weeks.length > 1 ? (
                <select
                  className="bo-week"
                  aria-label="Semana"
                  value={weekValue}
                  onChange={(e) => selectWeek(e.target.value)}
                >
                  {weeks.map((w) => (
                    <option key={w.id} value={w.id}>{w.label}</option>
                  ))}
                </select>
              ) : boletim?.week_label ? (
                <span className="bo-week is-static" data-content="">{boletim.week_label}</span>
              ) : null
            ) : scores && current ? (
              <nav className="st-seg" aria-label="Versões">
                {scores.versions.map((v) => (
                  <button
                    key={v.version}
                    type="button"
                    className="st-seg-btn st-num"
                    aria-current={v.version === current.version ? 'true' : undefined}
                    onClick={() => onSelectVersionUrl(v.version)}
                  >
                    {v.version}
                    {v.version === latestVersion && <em className="bo-ver-now">Atual</em>}
                  </button>
                ))}
              </nav>
            ) : null}
          </div>
        </header>

        {mode === 'negocio' ? (
          boletimFail ? (
            <p className="st-state">{boletimFail}</p>
          ) : !boletim ? (
            <p className="st-state">Lendo os números da semana…</p>
          ) : boletimErrors.length > 0 ? (
            <BrokenState title="Este boletim está inconsistente" errors={boletimErrors} devMode={devMode} />
          ) : (
            <NegocioView
              key={`${boletim.generated_at}-${weekValue}`}
              doc={boletim}
              onOpenReview={(ids, index) => setDrawer({ kind: 'review', ids, index })}
            />
          )
        ) : scoreErrors.length > 0 ? (
          <BrokenState title="Este histórico de versões está inconsistente" errors={scoreErrors} devMode={devMode} />
        ) : scoreFail ? (
          <p className="st-state">{scoreFail}</p>
        ) : !scores || !current ? (
          <p className="st-state">Lendo o histórico de versões…</p>
        ) : (
          <SimulacaoView
            doc={scores}
            current={current}
            highlightedMetricId={highlightedMetricId}
            onDrillDown={onDrillDown}
            onOpenCulprits={openCulprits}
          />
        )}
      </div>

      {drawer?.kind === 'review' && (
        <XRayDrawer
          mode="blind"
          reviewItemId={drawer.ids[drawer.index]}
          position={{ index: drawer.index, total: drawer.ids.length }}
          onPrev={drawer.index > 0 ? () => step(-1) : undefined}
          onNext={drawer.index < drawer.ids.length - 1 ? () => step(1) : undefined}
          onClose={() => setDrawer(null)}
        />
      )}
      {drawer?.kind === 'culprit' && (
        <XRayDrawer
          mode="trace"
          runId={drawer.runId}
          episodeId={drawer.ids[drawer.index]}
          turnIndex={drawer.turnIndex[drawer.ids[drawer.index]] ?? null}
          contextLabel={drawer.metricLabel}
          position={{ index: drawer.index, total: drawer.ids.length }}
          onPrev={drawer.index > 0 ? () => step(-1) : undefined}
          onNext={drawer.index < drawer.ids.length - 1 ? () => step(1) : undefined}
          onClose={() => setDrawer(null)}
        />
      )}
    </section>
  );
}
