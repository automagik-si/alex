import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  CityOfflineError,
  EMPTY_FILTERS,
  OUTCOMES,
  PAGE_SIZE,
  ageBandLabel,
  archetypeLabel,
  buildUfStats,
  currentPlanLabel,
  dependentsLabel,
  edgeLabel,
  fetchCitizens,
  fetchCitizensWithHistory,
  fetchCitySummary,
  fmtBrl,
  fmtInt,
  fmtPct,
  householdLabel,
  monogram,
  monogramTone,
  outcomeLabel,
  outcomeTone,
  readUrlParam,
  replaceUrlParams,
  shortSha,
  sortAgeBands,
  ufName,
  type CitizenRow,
  type CityFilterKey,
  type CityFilters,
  type CitySummary,
  type LensId,
} from '../lib/cityApi';
import { CitizenDossierDrawer, SplitBadge } from './CitizenDossierDrawer';
import { CityDistrictMap } from './CityDistrictMap';
import { AgePyramid, ArchetypeHouseholdChart, EdgeTensionChart } from './CityCharts';
import { LockIcon, TickIcon } from './icons';

/**
 * Cidade: a população sintética do SimWorld vista de cima. Um cabeçalho com a
 * identidade verificada, o mapa dos distritos, três recortes clicáveis e o
 * diretório de habitantes, sempre filtrado e paginado pelo serviço.
 */

type Load<T> = { state: 'loading' } | { state: 'ready'; data: T } | { state: 'offline' };

function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(value), ms);
    return () => window.clearTimeout(id);
  }, [value, ms]);
  return debounced;
}

export function SimCityView() {
  const [summary, setSummary] = useState<Load<CitySummary>>({ state: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const ctl = new AbortController();
    setSummary({ state: 'loading' });
    fetchCitySummary(ctl.signal)
      .then((data) => setSummary({ state: 'ready', data }))
      .catch(() => {
        if (!ctl.signal.aborted) setSummary({ state: 'offline' });
      });
    return () => ctl.abort();
  }, [attempt]);

  if (summary.state === 'loading') {
    return (
      <div className="cv-page">
        <div className="st-state">
          <span>Abrindo a cidade…</span>
        </div>
      </div>
    );
  }

  if (summary.state === 'offline') {
    return (
      <div className="cv-page">
        <div className="st-state cv-offline">
          <b>A cidade está fora do ar</b>
          <span>
            O serviço que guarda a população sintética não respondeu. Nenhum habitante é mostrado sem ele. Inicie o serviço
            da cidade e tente de novo.
          </span>
          <button type="button" className="st-btn" onClick={() => setAttempt((n) => n + 1)}>
            Tentar de novo
          </button>
        </div>
      </div>
    );
  }

  return <City summary={summary.data} />;
}

function City({ summary }: { summary: CitySummary }) {
  const stats = useMemo(() => buildUfStats(summary), [summary]);
  const [lens, setLens] = useState<LensId>('density');
  const [filters, setFilters] = useState<CityFilters>(EMPTY_FILTERS);
  const [historyOnly, setHistoryOnly] = useState(false);
  const [offset, setOffset] = useState(0);
  const [citizenId, setCitizenId] = useState<string | null>(() => readUrlParam('citizen'));
  const directoryRef = useRef<HTMLElement>(null);

  const patch = useCallback((change: Partial<CityFilters>) => {
    setFilters((cur) => ({ ...cur, ...change }));
    setOffset(0);
  }, []);

  const toggle = useCallback(
    (key: CityFilterKey, value: string) => {
      setFilters((cur) => ({ ...cur, [key]: cur[key] === value ? '' : value }));
      setOffset(0);
    },
    [],
  );

  const selectRegion = useCallback((uf: string) => {
    setFilters((cur) => (cur.region === uf ? { ...cur, region: '', city: '' } : { ...cur, region: uf, city: '' }));
    setOffset(0);
  }, []);

  const selectCity = useCallback((uf: string, city: string) => {
    setFilters((cur) => ({ ...cur, region: uf, city }));
    setOffset(0);
  }, []);

  const openCitizen = useCallback((id: string | null) => {
    setCitizenId(id);
    replaceUrlParams({ citizen: id });
  }, []);

  /* ── Diretório: uma página por vez, direto do serviço ── */
  const query = useDebounced(filters, 220);
  const [page, setPage] = useState<{ items: CitizenRow[]; total: number; offset: number } | null>(null);
  const [historyRows, setHistoryRows] = useState<CitizenRow[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [listAttempt, setListAttempt] = useState(0);

  // Só aciona a consulta de histórico quando o usuário pede "Somente com histórico"
  // e a população realmente possui episódios gravados.
  useEffect(() => {
    if (!historyOnly || summary.total_episodes === 0) {
      setHistoryRows(summary.total_episodes === 0 ? [] : null);
      setHistoryError(null);
      return;
    }
    const ctl = new AbortController();
    setHistoryRows(null);
    setHistoryError(null);
    fetchCitizensWithHistory(query, ctl.signal)
      .then((rows) => {
        setHistoryRows(rows);
        setHistoryError(null);
      })
      .catch((err) => {
        if (ctl.signal.aborted) return;
        setHistoryError(
          err instanceof CityOfflineError
            ? 'O serviço da cidade não respondeu.'
            : err instanceof Error
              ? err.message
              : 'Não foi possível carregar os habitantes com histórico.',
        );
      });
    return () => ctl.abort();
  }, [query, historyOnly, summary.total_episodes, listAttempt]);

  useEffect(() => {
    if (historyOnly) return;
    const ctl = new AbortController();
    setLoading(true);
    setListError(null);
    fetchCitizens(query, PAGE_SIZE, offset, ctl.signal)
      .then((doc) => {
        setPage({ items: doc.items, total: doc.total, offset: doc.offset });
        setListError(null);
        setLoading(false);
      })
      .catch((err) => {
        if (ctl.signal.aborted) return;
        setListError(
          err instanceof CityOfflineError
            ? 'O serviço da cidade não respondeu.'
            : err instanceof Error
              ? err.message
              : 'Não foi possível buscar os habitantes agora.',
        );
        setLoading(false);
      });
    return () => ctl.abort();
  }, [query, offset, historyOnly, listAttempt]);

  const view = historyOnly
    ? historyRows
      ? { items: historyRows.slice(offset, offset + PAGE_SIZE), total: historyRows.length, offset }
      : null
    : page;
  const dirError = historyOnly ? historyError : listError;
  const busy = !dirError && (historyOnly ? historyRows === null : loading);
  const displayedOffset = view?.offset ?? 0;
  const items = view?.items ?? [];
  const total = view?.total ?? 0;
  const from = total === 0 ? 0 : displayedOffset + 1;
  const to = Math.min(total, displayedOffset + items.length);
  const activeCount = (Object.keys(filters) as CityFilterKey[]).filter((k) => filters[k].trim()).length + (historyOnly ? 1 : 0);

  const goTo = (nextOffset: number) => {
    setOffset(nextOffset);
    directoryRef.current?.scrollIntoView({ block: 'start' });
  };

  const clearAll = () => {
    setFilters(EMPTY_FILTERS);
    setHistoryOnly(false);
    setOffset(0);
  };

  const idx = citizenId ? items.findIndex((c) => c.citizen_id === citizenId) : -1;

  return (
    <div className="cv-page">
      <CityHero summary={summary} ufCount={stats.size} />

      <div className="cv-overview">
        <CityDistrictMap
          summary={summary}
          stats={stats}
          lensId={lens}
          onLens={setLens}
          region={filters.region}
          city={filters.city}
          onSelectRegion={selectRegion}
          onSelectCity={selectCity}
        />
        <div className="cv-charts">
          <AgePyramid summary={summary} active={filters.age_band} onToggle={(v) => toggle('age_band', v)} />
          <ArchetypeHouseholdChart
            summary={summary}
            archetype={filters.archetype}
            household={filters.household}
            onArchetype={(v) => toggle('archetype', v)}
            onHousehold={(v) => toggle('household', v)}
          />
          <EdgeTensionChart summary={summary} active={filters.edge_flag} onToggle={(v) => toggle('edge_flag', v)} />
        </div>
      </div>

      <section className="cv-directory" ref={directoryRef} aria-label="Diretório de habitantes">
        <header className="cv-directory-head">
          <div>
            <p className="st-kicker">Diretório</p>
            <h2 className="st-section-title">Habitantes</h2>
          </div>
          <p className="cv-count" role="status">
            {busy && !view ? (
              'Buscando habitantes…'
            ) : total === 0 ? (
              'Nenhum habitante com estes filtros'
            ) : (
              <>
                Mostrando{' '}
                <b className="st-num">
                  {fmtInt(from)}–{fmtInt(to)}
                </b>{' '}
                de <b className="st-num">{fmtInt(total)}</b> {total === 1 ? 'habitante' : 'habitantes'}
                {historyOnly ? ' com histórico' : ''}
              </>
            )}
          </p>
        </header>

        <CityFilterBar
          summary={summary}
          filters={filters}
          historyOnly={historyOnly}
          historyCount={historyOnly ? (historyRows?.length ?? null) : null}
          activeCount={activeCount}
          onPatch={patch}
          onHistoryOnly={(next) => {
            setHistoryOnly(next);
            setOffset(0);
          }}
          onClear={clearAll}
        />

        {dirError ? (
          <div className="st-state">
            <b>Não foi possível carregar os habitantes</b>
            <span>{dirError} Os filtros continuam como estão.</span>
            <button type="button" className="st-btn" onClick={() => setListAttempt((n) => n + 1)}>
              Tentar de novo
            </button>
          </div>
        ) : filters.split === 'holdout' && items.length === 0 && !busy ? (
          <div className="st-state">
            <b>Partição de holdout selada</b>
            <span>
              Os {fmtInt(summary.split_counts.holdout ?? 0)} habitantes de holdout ficam fora de treino, ajuste e inspeção
              individual para preservar a avaliação independente.
            </span>
            <button type="button" className="st-btn" onClick={() => patch({ split: '' })}>
              Voltar às partições visíveis
            </button>
          </div>
        ) : items.length === 0 && !busy ? (
          <div className="st-state">
            <b>Ninguém mora neste recorte</b>
            <span>Nenhum habitante combina todos os filtros ao mesmo tempo.</span>
            {activeCount > 0 && (
              <button type="button" className="st-btn" onClick={clearAll}>
                Limpar filtros
              </button>
            )}
          </div>
        ) : (
          <ul className="cv-grid" data-busy={busy ? '' : undefined} aria-busy={busy}>
            {items.map((citizen) => (
              <li key={citizen.citizen_id}>
                <CitizenCard citizen={citizen} onOpen={() => openCitizen(citizen.citizen_id)} />
              </li>
            ))}
          </ul>
        )}

        {total > PAGE_SIZE && (
          <nav className="cv-pager" aria-label="Paginação">
            <button
              type="button"
              className="st-btn"
              disabled={busy || displayedOffset === 0}
              onClick={() => goTo(Math.max(0, displayedOffset - PAGE_SIZE))}
            >
              <span aria-hidden="true">‹</span> Anterior
            </button>
            <span className="cv-pager-pos st-num">
              Página {fmtInt(Math.floor(displayedOffset / PAGE_SIZE) + 1)} de {fmtInt(Math.ceil(total / PAGE_SIZE))}
            </span>
            <button
              type="button"
              className="st-btn"
              disabled={busy || displayedOffset + PAGE_SIZE >= total}
              onClick={() => goTo(displayedOffset + PAGE_SIZE)}
            >
              Próxima <span aria-hidden="true">›</span>
            </button>
          </nav>
        )}
      </section>

      {citizenId && (
        <CitizenDossierDrawer
          citizenId={citizenId}
          zeroPiiVerified={summary.zero_pii_verified}
          position={idx >= 0 ? { index: idx, total: items.length } : null}
          onPrev={idx > 0 ? () => openCitizen(items[idx - 1].citizen_id) : undefined}
          onNext={idx >= 0 && idx < items.length - 1 ? () => openCitizen(items[idx + 1].citizen_id) : undefined}
          onClose={() => openCitizen(null)}
        />
      )}
    </div>
  );
}

/* ── Cabeçalho ─────────────────────────────────────────────────────────── */

const SPLIT_ORDER = ['train', 'eval', 'holdout'];
const SPLIT_SHORT: Record<string, string> = { train: 'treino', eval: 'eval', holdout: 'holdout selado' };

function CityHero({ summary, ufCount }: { summary: CitySummary; ufCount: number }) {
  const splits = [
    ...SPLIT_ORDER.filter((s) => s in summary.split_counts),
    ...Object.keys(summary.split_counts).filter((s) => !SPLIT_ORDER.includes(s)),
  ];
  const splitTotal = splits.reduce((n, s) => n + summary.split_counts[s], 0);
  const passPct = Math.max(0, Math.min(100, summary.overall_hard_pass_rate * 100));
  const verified = summary.zero_pii_verified;
  let cursor = 0;

  const seal = (
    <div className="cv-seal">
      <button
        type="button"
        className={`st-pill cv-seal-pill ${verified ? 'is-ok' : 'is-warn'}`}
        aria-describedby="cv-seal-tip"
      >
        {verified ? <TickIcon size={13} /> : <i aria-hidden="true">!</i>}
        {verified ? 'Zero PII' : 'PII não verificada'} · k ≥ {fmtInt(summary.k_anonymity_min)}
      </button>
      <span className="cv-seal-tip" id="cv-seal-tip" role="tooltip">
        <b>{verified ? 'Sala limpa verificada' : 'Verificação pendente'}</b>
        <span>
          Nenhum dado pessoal real. A população nasce só de agregados, e nenhum agregado com menos de{' '}
          {fmtInt(summary.k_anonymity_min)} casos entra na geração.
        </span>
        <span className="cv-seal-row">
          <i>População</i>
          <code title={summary.population_sha256}>{shortSha(summary.population_sha256)}</code>
        </span>
        <span className="cv-seal-row">
          <i>Distribuição</i>
          <code title={summary.distribution_sha256}>{shortSha(summary.distribution_sha256)}</code>
        </span>
        <span className="cv-seal-row">
          <i>Semente</i>
          <code>{summary.seed}</code>
        </span>
      </span>
    </div>
  );

  return (
    <header className="cv-hero">
      <div className="cv-hero-top">
        <p className="st-kicker">Cidade · população sintética verificada</p>
        {seal}
      </div>

      <div className="cv-hero-main">
        <h2 className="cv-hero-title">
          <span className="st-figure">{fmtInt(summary.size)}</span> habitantes sintéticos
        </h2>

        <dl className="cv-ledger">
          <div>
            <dt>Território</dt>
            <dd>
              <span>
                <b className="st-num">{fmtInt(ufCount)}</b> UFs · <b className="st-num">{fmtInt(summary.districts.length)}</b> distritos
              </span>
            </dd>
          </div>

          <div className="is-splits">
            <dt>Partições</dt>
            <dd>
              <svg className="cv-split-bar" width="100%" height="6" aria-hidden="true" focusable="false">
                {splits.map((s) => {
                  const start = cursor;
                  const width = splitTotal > 0 ? (summary.split_counts[s] / splitTotal) * 100 : 0;
                  cursor += width;
                  return <rect key={s} data-split={s} x={`${start}%`} y="0" width={`${Math.max(0.5, width - 0.6)}%`} height="6" rx="3" />;
                })}
              </svg>
              <span className="cv-split-list">
                {splits.map((s) => (
                  <span key={s} data-split={s}>
                    {s === 'holdout' && <LockIcon size={12} />}
                    <b className="st-num">{fmtInt(summary.split_counts[s])}</b> {SPLIT_SHORT[s] ?? s}
                  </span>
                ))}
              </span>
            </dd>
          </div>

          <div>
            <dt>Episódios</dt>
            <dd>
              <span>
                <b className="st-num">{fmtInt(summary.total_episodes)}</b> episódios ·{' '}
                <b className="st-num">{fmtPct(summary.overall_hard_pass_rate)}</b> aprovação rígida
              </span>
              <svg className="cv-pass-bar" width="100%" height="6" role="img" aria-label={`Aprovação rígida: ${fmtPct(summary.overall_hard_pass_rate)}`}>
                <rect className="cv-bar-track" x="0" y="2" width="100%" height="2" rx="1" />
                <rect className="cv-pass-fill" x="0" y="0" width={`${passPct}%`} height="6" rx="3" />
              </svg>
            </dd>
          </div>
        </dl>
      </div>
    </header>
  );
}

/* ── Filtros ───────────────────────────────────────────────────────────── */

interface Option {
  value: string;
  label: string;
}

function FilterSelect({
  label,
  value,
  options,
  disabled,
  onChange,
}: {
  label: string;
  value: string;
  options: Option[];
  disabled?: boolean;
  onChange: (value: string) => void;
}) {
  return (
    <label className="cv-select" data-on={value ? '' : undefined}>
      <span className="sr-only">{label}</span>
      <select value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
        <option value="">{label}</option>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

const facetOptions = (counts: Record<string, number>, label: (key: string) => string, keys?: string[]): Option[] =>
  (keys ?? Object.keys(counts).sort((a, b) => counts[b] - counts[a])).map((key) => ({
    value: key,
    label: `${label(key)} (${fmtInt(counts[key] ?? 0)})`,
  }));

function CityFilterBar({
  summary,
  filters,
  historyOnly,
  historyCount,
  activeCount,
  onPatch,
  onHistoryOnly,
  onClear,
}: {
  summary: CitySummary;
  filters: CityFilters;
  historyOnly: boolean;
  historyCount: number | null;
  activeCount: number;
  onPatch: (change: Partial<CityFilters>) => void;
  onHistoryOnly: (next: boolean) => void;
  onClear: () => void;
}) {
  const [open, setOpen] = useState(false);
  const { facets } = summary;

  const ufOptions = useMemo(
    () =>
      Object.keys(facets.regions)
        .sort()
        .map((uf) => ({ value: uf, label: `${uf} · ${ufName(uf)} (${fmtInt(facets.regions[uf])})` })),
    [facets.regions],
  );
  const cityOptions = useMemo(
    () =>
      summary.districts
        .filter((d) => !filters.region || d.region === filters.region)
        .sort((a, b) => a.city.localeCompare(b.city, 'pt-BR') || a.region.localeCompare(b.region, 'pt-BR'))
        .map((d) => ({ value: `${d.region}::${d.city}`, label: `${d.city} · ${d.region} (${fmtInt(d.citizens)})` })),
    [summary.districts, filters.region],
  );
  const selectedCityKey = useMemo(() => {
    if (!filters.city) return '';
    if (filters.region) return `${filters.region}::${filters.city}`;
    const match = summary.districts.find((d) => d.city === filters.city);
    return match ? `${match.region}::${match.city}` : '';
  }, [filters.city, filters.region, summary.districts]);

  return (
    <div className="cv-filters" data-open={open ? '' : undefined}>
      <div className="cv-filters-lead">
        <label className="cv-search">
          <span className="sr-only">Buscar habitante</span>
          <svg viewBox="0 0 20 20" aria-hidden="true">
            <circle cx="9" cy="9" r="5.25" />
            <path d="M13 13l3.75 3.75" />
          </svg>
          <input
            type="search"
            value={filters.q}
            placeholder="Nome, ID ou bairro…"
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => onPatch({ q: e.target.value })}
          />
        </label>

        <div className="st-seg cv-splits" role="group" aria-label="Partição">
          {[{ value: '', label: 'Todas' }, ...Object.keys(summary.split_counts)
            .sort((a, b) => SPLIT_ORDER.indexOf(a) - SPLIT_ORDER.indexOf(b))
            .map((s) => ({ value: s, label: s === 'holdout' ? 'Holdout' : s === 'train' ? 'Treino' : s === 'eval' ? 'Eval' : s }))].map((o) => (
            <button
              key={o.value || 'all'}
              type="button"
              className="st-seg-btn"
              aria-pressed={filters.split === o.value}
              onClick={() => onPatch({ split: o.value })}
            >
              {o.value === 'holdout' && <LockIcon size={12} />}
              {o.label}
            </button>
          ))}
        </div>

        <button type="button" className="st-chip cv-history" aria-pressed={historyOnly} onClick={() => onHistoryOnly(!historyOnly)}>
          <i aria-hidden="true" />
          Somente com histórico
          {historyCount !== null && <span className="st-num">({fmtInt(historyCount)})</span>}
        </button>

        <button type="button" className="st-chip cv-filters-toggle" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
          Filtros
          {activeCount > 0 && <span className="st-num">{activeCount}</span>}
        </button>

        {activeCount > 0 && (
          <button type="button" className="st-chip cv-clear" onClick={onClear}>
            <span aria-hidden="true">✕</span> Limpar filtros
          </button>
        )}
      </div>

      <div className="cv-filters-row">
        <FilterSelect label="UF" value={filters.region} options={ufOptions} onChange={(v) => onPatch({ region: v, city: '' })} />
        <FilterSelect
          label="Cidade"
          value={selectedCityKey}
          options={cityOptions}
          onChange={(v) => {
            if (!v) {
              onPatch({ city: '' });
              return;
            }
            const sep = v.indexOf('::');
            if (sep > 0) {
              onPatch({ region: v.slice(0, sep), city: v.slice(sep + 2) });
            } else {
              onPatch({ city: v });
            }
          }}
        />
        <FilterSelect
          label="Faixa etária"
          value={filters.age_band}
          options={facetOptions(facets.age_bands, (k) => `${ageBandLabel(k)} anos`, sortAgeBands(Object.keys(facets.age_bands)))}
          onChange={(v) => onPatch({ age_band: v })}
        />
        <FilterSelect
          label="Domicílio"
          value={filters.household}
          options={facetOptions(facets.household_shapes, householdLabel)}
          onChange={(v) => onPatch({ household: v })}
        />
        <FilterSelect
          label="Plano atual"
          value={filters.current_plan}
          options={facetOptions(facets.current_plans, currentPlanLabel)}
          onChange={(v) => onPatch({ current_plan: v })}
        />
        <FilterSelect
          label="Arquétipo"
          value={filters.archetype}
          options={facetOptions(facets.buyer_archetypes, archetypeLabel)}
          onChange={(v) => onPatch({ archetype: v })}
        />
        <FilterSelect
          label="Caso de borda"
          value={filters.edge_flag}
          options={facetOptions(facets.edge_flags, edgeLabel)}
          onChange={(v) => onPatch({ edge_flag: v })}
        />
        <FilterSelect
          label="Desfecho"
          value={filters.outcome}
          options={OUTCOMES.map((o) => ({ value: o, label: outcomeLabel(o) }))}
          onChange={(v) => onPatch({ outcome: v })}
        />
      </div>
    </div>
  );
}

/* ── Cartão do habitante ───────────────────────────────────────────────── */

function CitizenCard({ citizen, onOpen }: { citizen: CitizenRow; onOpen: () => void }) {
  const hasHistory = citizen.episodes_count > 0;
  const sealed = citizen.split === 'holdout';
  const passRate = hasHistory ? citizen.hard_passes / citizen.episodes_count : 0;

  return (
    <button type="button" className="st-card cv-citizen" onClick={onOpen} aria-label={`Abrir dossiê de ${citizen.full_name}`}>
      <span className="cv-citizen-head">
        <span className="cv-mono" data-tone={monogramTone(citizen.citizen_id)} aria-hidden="true">
          {monogram(citizen.full_name)}
        </span>
        <span className="cv-citizen-name">
          <b>{citizen.full_name}</b>
          <span className="cv-citizen-id">
            <span className="st-num">{citizen.citizen_id}</span>
            <SplitBadge split={citizen.split} />
          </span>
        </span>
      </span>

      <span className="cv-citizen-lines">
        <span>
          {citizen.city} · {citizen.region} · {citizen.neighborhood}
        </span>
        <span>
          {citizen.age} anos · {householdLabel(citizen.household_shape)} · {dependentsLabel(citizen.dependents_count)}
        </span>
        <span>
          <b className="st-num">{fmtBrl(citizen.monthly_budget_minor)}/mês</b> · Classe {citizen.income_band} ·{' '}
          {archetypeLabel(citizen.buyer_archetype)}
        </span>
      </span>

      {citizen.edge_flags.length > 0 && (
        <span className="cv-citizen-flags">
          {citizen.edge_flags.map((flag) => (
            <span key={flag} className="st-pill is-warn">
              {edgeLabel(flag)}
            </span>
          ))}
        </span>
      )}

      <span className="cv-citizen-foot" data-tone={hasHistory ? outcomeTone(citizen.last_outcome) : 'none'}>
        {hasHistory ? (
          <>
            <i aria-hidden="true" />
            <span title={citizen.last_outcome ? `Último desfecho: ${outcomeLabel(citizen.last_outcome)}` : undefined}>
              {citizen.episodes_count} {citizen.episodes_count === 1 ? 'episódio' : 'episódios'} · {fmtPct(passRate, 0)} aprovação
            </span>
            {citizen.last_gen_id && <span className="cv-citizen-gen st-num">{citizen.last_gen_id}</span>}
          </>
        ) : sealed ? (
          <span>Selado: fora de treino e ajuste</span>
        ) : (
          <span>Sem execução ainda</span>
        )}
      </span>
    </button>
  );
}
