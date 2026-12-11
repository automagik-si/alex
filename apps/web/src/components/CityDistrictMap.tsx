import { useEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type RefObject } from 'react';
import {
  LENSES,
  fmtDecimal,
  fmtInt,
  fmtPct,
  objectionLabel,
  ufName,
  type CityDistrict,
  type CitySummary,
  type Lens,
  type LensId,
  type UfStats,
} from '../lib/cityApi';

/**
 * Mapa dos distritos: o Brasil em ladrilhos, uma UF por peça, na posição
 * geográfica aproximada (Norte no alto, Nordeste à direita, Sul em coluna).
 * A cor do ladrilho é a lente escolhida; a contagem é sempre de habitantes.
 * O SVG é desenhado em pixels reais do contêiner, então nenhum rótulo encolhe.
 */

const COLS = 6;
const ROWS = 8;

/** [linha, coluna] de cada UF na grade. */
const TILE_GRID: Record<string, [number, number]> = {
  RR: [0, 1], AP: [0, 2],
  AM: [1, 0], PA: [1, 1], MA: [1, 2], PI: [1, 3], CE: [1, 4], RN: [1, 5],
  AC: [2, 0], RO: [2, 1], TO: [2, 2], BA: [2, 3], PE: [2, 4], PB: [2, 5],
  MT: [3, 0], GO: [3, 1], DF: [3, 2], MG: [3, 3], SE: [3, 4], AL: [3, 5],
  MS: [4, 1], SP: [4, 2], RJ: [4, 3], ES: [4, 4],
  PR: [5, 2],
  SC: [6, 2],
  RS: [7, 2],
};

/** Inscrições de região: [texto, linha, coluna, âncora]. Só aparecem com ladrilho largo. */
const REGION_MARKS: Array<[string, number, number, 'start' | 'end']> = [
  ['Norte', 0, 0, 'start'],
  ['Nordeste', 0, 3, 'start'],
  ['Centro-Oeste', 5, 1, 'end'],
  ['Sudeste', 4, 5, 'start'],
  ['Sul', 7, 1, 'end'],
];

const DEPTH = 5;
const MIX_MIN = 9;
const MIX_MAX = 48;

interface Geometry {
  w: number;
  h: number;
  gap: number;
  width: number;
  height: number;
}

function geometryFor(containerWidth: number): Geometry {
  const gap = containerWidth < 400 ? 5 : 7;
  const w = Math.max(42, Math.min(86, Math.floor((containerWidth - gap * (COLS - 1)) / COLS)));
  const h = Math.round(Math.max(44, Math.min(74, w * 0.87)));
  return { w, h, gap, width: w * COLS + gap * (COLS - 1), height: h * ROWS + gap * (ROWS - 1) + DEPTH + 1 };
}

function useWidth<T extends HTMLElement>(): [RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => setWidth(Math.floor(el.getBoundingClientRect().width));
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

interface Scale {
  min: number;
  max: number;
  /** 0..1 dentro da faixa observada. */
  at: (v: number) => number;
}

function scaleOf(values: number[], curve: Lens['curve']): Scale {
  const min = values.length ? Math.min(...values) : 0;
  const max = values.length ? Math.max(...values) : 0;
  const bend = (v: number) => (curve === 'sqrt' ? Math.sqrt(Math.max(0, v)) : v);
  const span = bend(max) - bend(min);
  return { min, max, at: (v) => (span > 0 ? (bend(v) - bend(min)) / span : 0.5) };
}

export interface CityDistrictMapProps {
  summary: CitySummary;
  stats: Map<string, UfStats>;
  lensId: LensId;
  onLens: (id: LensId) => void;
  region: string;
  city: string;
  onSelectRegion: (uf: string) => void;
  onSelectCity: (uf: string, city: string) => void;
}

export function CityDistrictMap({ summary, stats, lensId, onLens, region, city, onSelectRegion, onSelectCity }: CityDistrictMapProps) {
  const lens = LENSES.find((l) => l.id === lensId) ?? LENSES[0];
  const [mapRef, mapWidth] = useWidth<HTMLDivElement>();
  const [hovered, setHovered] = useState<string | null>(null);
  const geo = useMemo(() => geometryFor(mapWidth || 480), [mapWidth]);
  const roomy = geo.w >= 62;

  const scale = useMemo(() => {
    const values: number[] = [];
    stats.forEach((s) => {
      const v = lens.uf(s);
      if (v !== null) values.push(v);
    });
    return scaleOf(values, lens.curve);
  }, [stats, lens]);

  // Extremos da lente entre as UFs: o rodapé do mapa.
  const extremes = useMemo(() => {
    const rows: Array<{ uf: string; v: number }> = [];
    stats.forEach((s) => {
      const v = lens.uf(s);
      if (v !== null) rows.push({ uf: s.uf, v });
    });
    rows.sort((a, b) => b.v - a.v);
    const mid = rows.length ? rows[Math.floor((rows.length - 1) / 2)] : null;
    return rows.length ? { top: rows[0], mid, bottom: rows[rows.length - 1] } : null;
  }, [stats, lens]);

  const x = (col: number) => col * (geo.w + geo.gap);
  const y = (row: number) => row * (geo.h + geo.gap);

  const focusUf = hovered ?? (region || null);
  const focus = focusUf ? stats.get(focusUf) ?? null : null;
  const focusValue = focus ? lens.uf(focus) : null;
  const selected = region ? stats.get(region) ?? null : null;

  const onTileKey = (e: KeyboardEvent<SVGGElement>, uf: string) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onSelectRegion(uf);
    }
  };

  const activeUfs = stats.size;
  const districtCount = summary.districts.length;

  return (
    <section className="st-card cv-carta" aria-label="Mapa dos distritos" data-lens={lens.id}>
      <header className="cv-card-head">
        <div>
          <h2 className="cv-card-title">Mapa dos distritos</h2>
          <p className="cv-card-note">
            {activeUfs} de {Object.keys(TILE_GRID).length} UFs habitadas. Toque em uma UF para filtrar a cidade.
          </p>
        </div>
        <div className="st-seg cv-lens" role="group" aria-label="Lente do mapa">
          {LENSES.map((l) => (
            <button key={l.id} type="button" className="st-seg-btn" aria-pressed={l.id === lens.id} onClick={() => onLens(l.id)}>
              <span className="cv-lens-long">{l.label}</span>
              <span className="cv-lens-short">{l.short}</span>
            </button>
          ))}
        </div>
      </header>

      <div className="cv-carta-body">
        <div className="cv-map-col">
          <div className="cv-map" ref={mapRef}>
            <svg width={geo.width} height={geo.height} role="group" aria-label={`Mapa do Brasil em ladrilhos, lente ${lens.label}`}>
              {roomy &&
                REGION_MARKS.map(([text, row, col, anchor]) => (
                  <text
                    key={text}
                    className="cv-region-mark"
                    x={anchor === 'start' ? x(col) + 2 : x(col) + geo.w - 2}
                    y={row === 0 ? y(row) + geo.h - 8 : y(row) + 20}
                    textAnchor={anchor}
                    aria-hidden="true"
                  >
                    {text}
                  </text>
                ))}

              {Object.entries(TILE_GRID).map(([uf, [row, col]]) => {
                const s = stats.get(uf);
                if (!s) {
                  return (
                    <g key={uf} className="cv-tile is-empty" transform={`translate(${x(col)} ${y(row)})`} aria-hidden="true">
                      <rect className="cv-tile-top" width={geo.w} height={geo.h} rx="8" />
                      <text className="cv-tile-uf" x={geo.w / 2} y={geo.h / 2 + 4.5} textAnchor="middle">
                        {uf}
                      </text>
                    </g>
                  );
                }
                const value = lens.uf(s);
                const mix = value === null ? null : MIX_MIN + scale.at(value) * (MIX_MAX - MIX_MIN);
                const isSelected = region === uf;
                const style = (mix === null
                  ? undefined
                  : { '--cv-mix': `${mix.toFixed(1)}%`, '--cv-mix-side': `${Math.min(92, mix + 26).toFixed(1)}%` }) as CSSProperties | undefined;
                return (
                  <g
                    key={uf}
                    className="cv-tile"
                    transform={`translate(${x(col)} ${y(row)})`}
                    role="button"
                    tabIndex={0}
                    aria-pressed={isSelected}
                    aria-label={`${ufName(uf)}: ${fmtInt(s.citizens)} habitantes, ${lens.caption.toLowerCase()} ${
                      value === null ? 'sem medição' : lens.format(value)
                    }`}
                    data-selected={isSelected ? '' : undefined}
                    data-dim={region && !isSelected ? '' : undefined}
                    data-null={mix === null ? '' : undefined}
                    data-uf={uf}
                    style={style}
                    onClick={() => onSelectRegion(uf)}
                    onKeyDown={(e) => onTileKey(e, uf)}
                    onPointerEnter={() => setHovered(uf)}
                    onPointerLeave={() => setHovered((cur) => (cur === uf ? null : cur))}
                    onFocus={() => setHovered(uf)}
                    onBlur={() => setHovered((cur) => (cur === uf ? null : cur))}
                  >
                    <rect className="cv-tile-side" y={DEPTH} width={geo.w} height={geo.h} rx="8" />
                    <g className="cv-tile-lift">
                      <rect className="cv-tile-top" width={geo.w} height={geo.h} rx="8" />
                      <text className="cv-tile-uf" x={geo.w / 2} y={geo.h / 2 - 2} textAnchor="middle">
                        {uf}
                      </text>
                      <text className="cv-tile-count" x={geo.w / 2} y={geo.h / 2 + 15} textAnchor="middle">
                        {fmtInt(s.citizens)}
                      </text>
                    </g>
                  </g>
                );
              })}
            </svg>

            <div
              className="cv-readout"
              data-floating={roomy ? '' : undefined}
              style={roomy ? { left: x(3), top: y(5) + 6, width: geo.w * 3 + geo.gap * 2 } : undefined}
              aria-live="polite"
            >
              {/* Em tela estreita o inspetor logo abaixo já nomeia a UF escolhida. */}
              {(roomy || !selected) && (
                <>
                  <p className="cv-readout-name">{focus ? ufName(focus.uf) : 'Brasil'}</p>
                  <p className="cv-readout-sub">
                    {focus
                      ? `${fmtInt(focus.citizens)} habitantes · ${focus.districts.length} ${focus.districts.length === 1 ? 'distrito' : 'distritos'}`
                      : `${fmtInt(summary.size)} habitantes · ${districtCount} distritos`}
                  </p>
                </>
              )}
              <LensLegend lens={lens} scale={scale} marker={focusValue} />
            </div>
          </div>
        </div>

        <div className="cv-inspector">
          {selected ? (
            <UfInspector stats={selected} city={city} onClear={() => onSelectRegion(selected.uf)} onSelectCity={onSelectCity} />
          ) : (
            <DistrictRanking summary={summary} lens={lens} onSelectCity={onSelectCity} />
          )}
        </div>
      </div>

      {extremes && (
        <dl className="cv-carta-foot">
          {(
            [
              ['Maior', extremes.top],
              ['Mediana', extremes.mid],
              ['Menor', extremes.bottom],
            ] as const
          ).map(([label, row]) =>
            row ? (
              <div key={label}>
                <dt>{label}</dt>
                <dd>
                  <button type="button" onClick={() => region !== row.uf && onSelectRegion(row.uf)}>
                    {ufName(row.uf)}
                  </button>
                  <b className="st-num">{lens.format(row.v)}</b>
                </dd>
              </div>
            ) : null,
          )}
        </dl>
      )}
    </section>
  );
}

function LensLegend({ lens, scale, marker }: { lens: Lens; scale: Scale; marker: number | null }) {
  const markerPct = marker === null ? null : Math.max(0, Math.min(100, scale.at(marker) * 100));
  return (
    <div className="cv-legend">
      <p className="cv-legend-title">
        <span>{lens.caption}</span>
        {marker !== null && <b className="st-num">{lens.format(marker)}</b>}
      </p>
      <div className="cv-legend-ramp" aria-hidden="true">
        {markerPct !== null && <i style={{ left: `${markerPct}%` }} />}
      </div>
      <p className="cv-legend-ends st-num" aria-hidden="true">
        <span>{lens.format(scale.min)}</span>
        <span>{lens.format(scale.max)}</span>
      </p>
    </div>
  );
}

function NeighborhoodBar({ neighborhoods }: { neighborhoods: Record<string, number> }) {
  const parts = Object.entries(neighborhoods).sort((a, b) => b[1] - a[1]);
  const total = parts.reduce((n, [, v]) => n + v, 0);
  if (total === 0) return null;
  let cursor = 0;
  return (
    <div className="cv-hood">
      <svg width="100%" height="8" role="img" aria-label={`Bairros: ${parts.map(([name, n]) => `${name} ${n}`).join(', ')}`}>
        {parts.map(([name, n], i) => {
          const start = cursor;
          const width = (n / total) * 100;
          cursor += width;
          return (
            <rect
              key={name}
              className="cv-hood-seg"
              data-step={i % 3}
              x={`${start}%`}
              y="0"
              width={`${Math.max(0.5, width - 0.9)}%`}
              height="8"
              rx="2"
            >
              <title>{`${name}: ${n}`}</title>
            </rect>
          );
        })}
      </svg>
      <p className="cv-hood-names">{parts.map(([name, n]) => `${name} ${n}`).join(' · ')}</p>
    </div>
  );
}

function DistrictCard({
  district,
  active,
  onToggle,
}: {
  district: CityDistrict;
  active: boolean;
  onToggle: () => void;
}) {
  const hasEpisodes = district.episodes > 0;
  return (
    <button type="button" className="cv-district" aria-pressed={active} onClick={onToggle}>
      <span className="cv-district-head">
        <b>{district.city}</b>
        <span className="st-num">{fmtInt(district.citizens)} hab.</span>
      </span>
      <span className="cv-district-sub">
        Filial {district.branch_id} · {fmtDecimal(district.avg_age)} anos em média
        {district.top_objection ? ` · objeção nº 1: ${objectionLabel(district.top_objection).toLowerCase()}` : ''}
      </span>
      <NeighborhoodBar neighborhoods={district.neighborhoods} />
      <span className="cv-district-figs">
        <span>
          <i>Conversão</i>
          <b className="st-num">{hasEpisodes ? fmtPct(district.conversion_rate) : '—'}</b>
        </span>
        <span>
          <i>Aprovação</i>
          <b className="st-num">{hasEpisodes ? fmtPct(district.hard_pass_rate) : '—'}</b>
        </span>
        <span>
          <i>Casos de borda</i>
          <b className="st-num">{fmtInt(district.edge_citizens)}</b>
        </span>
      </span>
    </button>
  );
}

function UfInspector({
  stats,
  city,
  onClear,
  onSelectCity,
}: {
  stats: UfStats;
  city: string;
  onClear: () => void;
  onSelectCity: (uf: string, city: string) => void;
}) {
  return (
    <>
      <div className="cv-inspector-head">
        <div>
          <p className="cv-eyebrow">Distritos · {stats.uf}</p>
          <h3 className="cv-inspector-title">{ufName(stats.uf)}</h3>
        </div>
        <button type="button" className="st-chip" onClick={onClear}>
          Ver o país
        </button>
      </div>
      <p className="cv-inspector-sub">
        {fmtInt(stats.citizens)} habitantes · {fmtInt(stats.episodes)} episódios
        {stats.hardPassRate !== null ? ` · ${fmtPct(stats.hardPassRate)} de aprovação rígida` : ''}
      </p>
      <div className="cv-districts">
        {stats.districts.map((d) => (
          <DistrictCard
            key={`${d.region}-${d.city}`}
            district={d}
            active={city === d.city}
            onToggle={() => onSelectCity(d.region, city === d.city ? '' : d.city)}
          />
        ))}
      </div>
    </>
  );
}

const RANK_ROWS = 10;

function DistrictRanking({
  summary,
  lens,
  onSelectCity,
}: {
  summary: CitySummary;
  lens: Lens;
  onSelectCity: (uf: string, city: string) => void;
}) {
  const ranked = useMemo(() => {
    const rows = summary.districts
      .map((d) => ({ d, v: lens.district(d) }))
      .filter((r): r is { d: CityDistrict; v: number } => r.v !== null)
      .sort((a, b) => b.v - a.v);
    return rows.slice(0, RANK_ROWS);
  }, [summary, lens]);
  const max = ranked.reduce((m, r) => Math.max(m, r.v), 0);

  return (
    <>
      <div className="cv-inspector-head">
        <div>
          <p className="cv-eyebrow">Distritos em destaque</p>
          <h3 className="cv-inspector-title">{lens.rankTitle}</h3>
        </div>
      </div>
      <p className="cv-inspector-sub">
        {ranked.length} de {summary.districts.length} distritos, pela lente atual. Toque para abrir.
      </p>
      <ol className="cv-rank">
        {ranked.map(({ d, v }, i) => (
          <li key={`${d.region}-${d.city}`}>
            <button type="button" className="cv-rank-row" onClick={() => onSelectCity(d.region, d.city)}>
              <span className="cv-rank-pos st-num">{i + 1}</span>
              <span className="cv-rank-name">
                {d.city} <em>{d.region}</em>
              </span>
              <b className="st-num">{lens.format(v)}</b>
              <svg className="cv-rank-bar" width="100%" height="4" aria-hidden="true" focusable="false">
                <rect className="cv-bar-track" x="0" y="1.5" width="100%" height="1" />
                <rect className="cv-bar-fill" x="0" y="0" width={`${max > 0 ? Math.max(2, (v / max) * 100) : 0}%`} height="4" rx="2" />
              </svg>
            </button>
          </li>
        ))}
      </ol>
    </>
  );
}
