import {
  ageBandLabel,
  archetypeLabel,
  edgeLabel,
  fmtInt,
  fmtPct,
  householdLabel,
  sortAgeBands,
  type CitySummary,
} from '../lib/cityApi';

/**
 * Gráficos da cidade. Como no Boletim: SVG com coordenadas percentuais, traços
 * que não escalam com o cartão e rótulos sempre em HTML. Cada marca é um botão
 * que liga ou desliga o filtro correspondente no diretório.
 */

const pct = (part: number, whole: number): number => (whole > 0 ? (part / whole) * 100 : 0);

interface FacetChartProps {
  summary: CitySummary;
  active: string;
  onToggle: (value: string) => void;
}

/* ── Pirâmide etária ───────────────────────────────────────────────────── */

/** Faixas empilhadas da mais velha (topo) à mais nova (base), com barras centradas no eixo. */
export function AgePyramid({ summary, active, onToggle }: FacetChartProps) {
  const bands = sortAgeBands(Object.keys(summary.facets.age_bands)).reverse();
  const counts = summary.facets.age_bands;
  const max = Math.max(1, ...Object.values(counts));
  const total = Object.values(counts).reduce((n, v) => n + v, 0);

  return (
    <section className="st-card cv-chart" aria-label="Pirâmide etária">
      <header className="cv-card-head">
        <div>
          <h2 className="cv-card-title">Pirâmide etária</h2>
          <p className="cv-card-note">Habitantes por faixa de idade do titular.</p>
        </div>
      </header>
      <ul className="cv-pyramid" data-filtered={active ? '' : undefined}>
        {bands.map((band) => {
          const n = counts[band] ?? 0;
          const half = (n / max) * 50;
          const share = total > 0 ? n / total : 0;
          return (
            <li key={band}>
              <button
                type="button"
                className="cv-pyramid-row"
                aria-pressed={active === band}
                aria-label={`${ageBandLabel(band)} anos: ${fmtInt(n)} habitantes, ${fmtPct(share)}`}
                onClick={() => onToggle(band)}
              >
                <span className="cv-pyramid-band st-num">{ageBandLabel(band)}</span>
                <svg width="100%" height="16" aria-hidden="true" focusable="false">
                  <line className="cv-axis" x1="50%" y1="0" x2="50%" y2="16" />
                  <rect
                    className="cv-pyramid-bar"
                    x={`${50 - half}%`}
                    y="2"
                    width={`${Math.max(1, half * 2)}%`}
                    height="12"
                    rx="3"
                  />
                </svg>
                <span className="cv-pyramid-n st-num">{fmtInt(n)}</span>
                <span className="cv-pyramid-share st-num">{fmtPct(share)}</span>
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/* ── Arquétipos e domicílios ───────────────────────────────────────────── */

function StackBlock({
  title,
  counts,
  label,
  palette,
  active,
  onToggle,
}: {
  title: string;
  counts: Record<string, number>;
  label: (key: string) => string;
  palette: 'hue' | 'ink';
  active: string;
  onToggle: (value: string) => void;
}) {
  const parts = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const total = parts.reduce((n, [, v]) => n + v, 0);
  let cursor = 0;

  return (
    <div className="cv-stack" data-palette={palette} data-filtered={active ? '' : undefined}>
      <p className="cv-eyebrow">{title}</p>
      <svg className="cv-stack-bar" width="100%" height="12" aria-hidden="true" focusable="false">
        {parts.map(([key, n], i) => {
          const start = cursor;
          const width = pct(n, total);
          cursor += width;
          return (
            <rect
              key={key}
              className="cv-stack-seg"
              data-i={i}
              data-on={active === key ? '' : undefined}
              x={`${start}%`}
              y="0"
              width={`${Math.max(0.5, width - 0.7)}%`}
              height="12"
              rx="3"
              onClick={() => onToggle(key)}
            />
          );
        })}
      </svg>
      <ul className="cv-stack-list">
        {parts.map(([key, n], i) => (
          <li key={key}>
            <button
              type="button"
              className="cv-stack-row"
              aria-pressed={active === key}
              aria-label={`${label(key)}: ${fmtInt(n)} habitantes, ${fmtPct(n / total)}`}
              title={fmtPct(n / total)}
              onClick={() => onToggle(key)}
            >
              <i className="cv-swatch" data-i={i} aria-hidden="true" />
              <span>{label(key)}</span>
              <b className="st-num">{fmtInt(n)}</b>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ArchetypeHouseholdChart({
  summary,
  archetype,
  household,
  onArchetype,
  onHousehold,
}: {
  summary: CitySummary;
  archetype: string;
  household: string;
  onArchetype: (value: string) => void;
  onHousehold: (value: string) => void;
}) {
  return (
    <section className="st-card cv-chart" aria-label="Arquétipos e domicílios">
      <header className="cv-card-head">
        <div>
          <h2 className="cv-card-title">Arquétipos e domicílios</h2>
          <p className="cv-card-note">Como decidem e com quem moram.</p>
        </div>
      </header>
      <div className="cv-stacks">
        <StackBlock
          title="Arquétipo de compra"
          counts={summary.facets.buyer_archetypes}
          label={archetypeLabel}
          palette="hue"
          active={archetype}
          onToggle={onArchetype}
        />
        <StackBlock
          title="Domicílio"
          counts={summary.facets.household_shapes}
          label={householdLabel}
          palette="ink"
          active={household}
          onToggle={onHousehold}
        />
      </div>
    </section>
  );
}

/* ── Pontos de tensão ──────────────────────────────────────────────────── */

export function EdgeTensionChart({ summary, active, onToggle }: FacetChartProps) {
  const flags = Object.entries(summary.facets.edge_flags).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...flags.map(([, n]) => n));
  const carriers = summary.districts.reduce((n, d) => n + d.edge_citizens, 0);
  const visibleTotal = summary.districts.reduce((n, d) => n + d.citizens, 0);
  const carrierShare = visibleTotal > 0 ? carriers / visibleTotal : 0;

  return (
    <section className="st-card cv-chart" aria-label="Pontos de tensão">
      <header className="cv-card-head">
        <div>
          <h2 className="cv-card-title">Pontos de tensão</h2>
          <p className="cv-card-note">
            <b className="st-num">{fmtInt(carriers)}</b> habitantes ({fmtPct(carrierShare)}) carregam ao menos um caso
            de borda.
          </p>
        </div>
      </header>
      <ul className="cv-lolli" data-filtered={active ? '' : undefined}>
        {flags.map(([flag, n]) => {
          const end = (n / max) * 100;
          return (
            <li key={flag}>
              <button
                type="button"
                className="cv-lolli-row"
                aria-pressed={active === flag}
                aria-label={`${edgeLabel(flag)}: ${fmtInt(n)} habitantes`}
                onClick={() => onToggle(flag)}
              >
                <span className="cv-lolli-label">{edgeLabel(flag)}</span>
                <svg width="100%" height="16" aria-hidden="true" focusable="false">
                  <line className="cv-bar-track" x1="0" y1="8" x2="100%" y2="8" />
                  <svg x="0" y="0" width={`${Math.max(4, end)}%`} height="16" overflow="visible">
                    <line className="cv-lolli-stem" x1="0" y1="8" x2="100%" y2="8" />
                    <circle className="cv-lolli-dot" cx="100%" cy="8" r="5" />
                  </svg>
                </svg>
                <b className="st-num">{fmtInt(n)}</b>
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
