import type { ReactNode } from 'react';
import {
  computeStepLineSegments,
  type Metric,
  type ScorecardVersion,
} from '../lib/simworldContract';

/**
 * Gráficos do Boletim. Todos em SVG; os lineares usam coordenadas em
 * porcentagem (sem viewBox) para que traços e marcas nunca escalem com a
 * largura do cartão. Nenhum deles carrega texto: os rótulos ficam em HTML.
 */

export type Tone = 'ok' | 'dip' | 'calm' | 'amber';

const clampPct = (v: number): number => Math.max(0, Math.min(100, v));

export function share(part: number, whole: number): number {
  return whole > 0 ? clampPct((part / whole) * 100) : 0;
}

/** Padrões compartilhados (hachura dos trechos que pularam etapa). Renderize uma vez por página. */
export function BoletimDefs() {
  return (
    <svg className="bo-defs" width="0" height="0" aria-hidden="true" focusable="false">
      <defs>
        <pattern id="bo-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <rect className="bo-hatch-ground" width="6" height="6" />
          <line className="bo-hatch-line" x1="0" y1="0" x2="0" y2="6" />
        </pattern>
        <linearGradient id="bo-grad-warm" x1="0" y1="0" x2="0" y2="1">
          <stop className="bo-grad-a" offset="0" />
          <stop className="bo-grad-b" offset="1" />
        </linearGradient>
      </defs>
    </svg>
  );
}

/* ── Simulação ─────────────────────────────────────────────────────────── */

const ARC = { cx: 110, cy: 104, r: 88, from: 210, sweep: 240 };

function arcPoint(fraction: number, radius = ARC.r): { x: number; y: number } {
  const theta = ((ARC.from - ARC.sweep * fraction) * Math.PI) / 180;
  return { x: ARC.cx + radius * Math.cos(theta), y: ARC.cy - radius * Math.sin(theta) };
}

/** Medidor em arco de 240°: trilha, preenchimento, marca de meta e marca fantasma da versão anterior. */
export function ArcGauge({
  value,
  previous,
  target,
  tone,
  label,
  children,
}: {
  value: number | null;
  previous: number | null;
  target: number | null;
  tone: Tone;
  label: string;
  children: ReactNode;
}) {
  const start = arcPoint(0);
  const end = arcPoint(1);
  const d = `M ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${ARC.r} ${ARC.r} 0 1 1 ${end.x.toFixed(2)} ${end.y.toFixed(2)}`;
  const fill = value === null ? 0 : clampPct(value);
  // Meta: risco que atravessa a trilha. Versão anterior: entalhe curto dentro da trilha.
  const ghostIn = previous === null ? null : arcPoint(clampPct(previous) / 100, ARC.r - 5);
  const ghostOut = previous === null ? null : arcPoint(clampPct(previous) / 100, ARC.r + 5);
  const targetIn = target === null ? null : arcPoint(clampPct(target) / 100, ARC.r - 10);
  const targetOut = target === null ? null : arcPoint(clampPct(target) / 100, ARC.r + 10);

  return (
    <div
      className={`bo-gauge is-${tone}`}
      role="meter"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={value ?? undefined}
      aria-valuetext={value === null ? 'sem medição' : undefined}
    >
      <svg viewBox="-6 -6 232 172" width="220" height="163" aria-hidden="true" focusable="false">
        {Array.from({ length: 21 }, (_, i) => {
          const a = arcPoint(i / 20, ARC.r - 14);
          const b = arcPoint(i / 20, ARC.r - (i % 5 === 0 ? 22 : 18));
          return (
            <line
              key={i}
              className={i % 5 === 0 ? 'bo-gauge-tick is-major' : 'bo-gauge-tick'}
              x1={a.x}
              y1={a.y}
              x2={b.x}
              y2={b.y}
            />
          );
        })}
        <path className="bo-gauge-track" d={d} />
        {value !== null && (
          <path className="bo-gauge-fill" d={d} pathLength={100} strokeDasharray={`${fill} 100`} />
        )}
        {ghostIn && ghostOut && (
          <line className="bo-gauge-ghost" x1={ghostIn.x} y1={ghostIn.y} x2={ghostOut.x} y2={ghostOut.y} />
        )}
        {targetIn && targetOut && (
          <line className="bo-gauge-target" x1={targetIn.x} y1={targetIn.y} x2={targetOut.x} y2={targetOut.y} />
        )}
      </svg>
      <div className="bo-gauge-read">{children}</div>
    </div>
  );
}

/**
 * Linha de evolução entre versões (`computeStepLineSegments`): nunca liga
 * pontos através de bases de comparação diferentes ou valores ausentes.
 * Trechos que caíram saem em terracota.
 */
export function MetricStepLine({
  versions,
  metricId,
  selectedVersion,
  format,
  label,
}: {
  versions: ScorecardVersion[];
  metricId: string;
  selectedVersion: string;
  format: (value: number) => string;
  label: string;
}) {
  const { points, segments } = computeStepLineSegments(versions, metricId);
  const vals = points.map((p) => p.value).filter((v): v is number => v !== null);
  if (vals.length < 2) return null;

  const minV = Math.min(...vals);
  const maxV = Math.max(...vals);
  const span = Math.max(1e-6, maxV - minV);
  const H = 44;
  const padY = 9;
  const xOf = (i: number) => 9 + (i / Math.max(1, points.length - 1)) * 82;
  const yOf = (v: number | null) =>
    v === null ? H / 2 : maxV === minV ? H / 2 : H - padY - ((v - minV) / span) * (H - padY * 2);
  const coords = points.map((p, i) => ({ ...p, x: xOf(i), y: yOf(p.value) }));
  const dense = points.length > 5;
  const summary = points
    .map((p) => `${p.version} ${p.value === null ? 'sem medição' : format(p.value)}`)
    .join(', ');

  return (
    <div className="bo-step" role="img" aria-label={`${label}: ${summary}`}>
      <svg width="100%" height={H} aria-hidden="true" focusable="false">
        <line className="bo-step-base" x1="0" y1={H - 1} x2="100%" y2={H - 1} />
        {segments.map((seg) => {
          const a = coords[seg.fromIdx];
          const b = coords[seg.toIdx];
          if (!a || !b) return null;
          return (
            <line
              key={`${seg.fromVersion}-${seg.toVersion}`}
              className={seg.dipped ? 'bo-step-seg is-dip' : 'bo-step-seg'}
              x1={`${a.x}%`}
              y1={a.y}
              x2={`${b.x}%`}
              y2={b.y}
            />
          );
        })}
        {coords.map((pt) =>
          pt.value === null ? null : (
            <circle
              key={pt.version}
              className={[
                'bo-step-pt',
                pt.dipped ? 'is-dip' : '',
                pt.version === selectedVersion ? 'is-on' : '',
              ]
                .filter(Boolean)
                .join(' ')}
              cx={`${pt.x}%`}
              cy={pt.y}
              r={pt.version === selectedVersion ? 4.5 : 3.25}
            />
          ),
        )}
      </svg>
      <div className="bo-step-labels" aria-hidden="true">
        {coords.map((pt, i) => {
          if (dense && i !== 0 && i !== coords.length - 1 && pt.version !== selectedVersion) return null;
          return (
            <span
              key={pt.version}
              className={[
                'bo-step-label',
                pt.version === selectedVersion ? 'is-on' : '',
                pt.dipped ? 'is-dip' : '',
              ]
                .filter(Boolean)
                .join(' ')}
              style={{ left: `${pt.x}%` }}
            >
              <b>{pt.value === null ? '—' : format(pt.value)}</b>
              <i>{pt.version}</i>
            </span>
          );
        })}
      </div>
    </div>
  );
}

/** Escala dinâmica do medidor linear: nunca presa a 100% ou a 60s. */
export function meterMax(metric: Metric): number {
  const ghost = metric.value !== null && metric.delta !== null ? metric.value - metric.delta : 0;
  const base = metric.unit === 'pct' ? 100 : 0;
  const top = Math.max(base, metric.value ?? 0, metric.target ?? 0, ghost);
  if (metric.unit === 'pct') return top;
  return top <= 0 ? 1 : top * 1.15;
}

/** Medidor linear de precisão: trilha, zona de meta, barra do valor, marca de meta e fantasma da versão anterior. */
export function LinearBulletMeter({ metric, valueText }: { metric: Metric; valueText: string }) {
  const max = meterMax(metric);
  const targetPct = metric.target !== null ? share(metric.target, max) : null;
  const isNull = metric.value === null;
  const ghostVal = !isNull && metric.delta !== null ? Math.max(0, metric.value! - metric.delta) : null;
  const ghostPct = ghostVal !== null ? share(ghostVal, max) : null;
  const fillPct = isNull ? 0 : share(metric.value!, max);
  const zone =
    targetPct === null
      ? null
      : metric.better === 'higher'
        ? { x: targetPct, w: 100 - targetPct }
        : { x: 0, w: targetPct };

  return (
    <svg
      className={`bo-meter ${isNull ? 'is-null' : metric.dipped ? 'is-dip' : 'is-ok'}`}
      width="100%"
      height="26"
      role="meter"
      aria-label={metric.label}
      aria-valuemin={0}
      aria-valuemax={Math.round(max * 10) / 10}
      aria-valuenow={metric.value ?? undefined}
      aria-valuetext={isNull ? 'sem medição' : valueText}
    >
      <rect className="bo-meter-track" x="0" y="9" width="100%" height="8" rx="4" />
      {zone && zone.w > 0 && (
        <rect className="bo-meter-zone" x={`${zone.x}%`} y="9" width={`${zone.w}%`} height="8" rx="4" />
      )}
      {!isNull && (
        <rect className="bo-meter-fill" x="0" y="9" width={`${Math.max(1.5, fillPct)}%`} height="8" rx="4" />
      )}
      {targetPct !== null && (
        <line className="bo-meter-target" x1={`${targetPct}%`} y1="3" x2={`${targetPct}%`} y2="23" />
      )}
      {ghostPct !== null && <circle className="bo-meter-ghost" cx={`${ghostPct}%`} cy="13" r="4" />}
    </svg>
  );
}

/* ── Negócio ───────────────────────────────────────────────────────────── */

export type BandPosition = 'below' | 'within' | 'above';

export function bandPosition(value: number, band: { p10: number; p90: number }): BandPosition {
  if (value < band.p10) return 'below';
  if (value > band.p90) return 'above';
  return 'within';
}

/** Faixa normal (p10 — p50 — p90) com o valor atual marcado sobre ela. */
export function NormalBandBullet({
  value,
  band,
  tone,
  label,
  compact = false,
}: {
  value: number;
  band: { p10: number; p50: number; p90: number };
  tone: Tone;
  label: string;
  compact?: boolean;
}) {
  const lo = Math.min(band.p10, value);
  const hi = Math.max(band.p90, value);
  const pad = Math.max((hi - lo) * 0.16, Math.abs(hi) * 0.02, 1e-6);
  const d0 = Math.max(0, lo - pad);
  const d1 = hi + pad;
  const at = (v: number) => clampPct(((v - d0) / Math.max(1e-6, d1 - d0)) * 100);
  const h = compact ? 18 : 26;
  const mid = h / 2;
  const bandH = compact ? 8 : 12;

  return (
    <svg
      className={`bo-band is-${tone}${compact ? ' is-compact' : ''}`}
      width="100%"
      height={h}
      role="img"
      aria-label={label}
    >
      <line className="bo-band-axis" x1="0" y1={mid} x2="100%" y2={mid} />
      <rect
        className="bo-band-range"
        x={`${at(band.p10)}%`}
        y={mid - bandH / 2}
        width={`${Math.max(0.5, at(band.p90) - at(band.p10))}%`}
        height={bandH}
        rx={bandH / 2}
      />
      <line className="bo-band-mid" x1={`${at(band.p50)}%`} y1={mid - bandH / 2 - 2} x2={`${at(band.p50)}%`} y2={mid + bandH / 2 + 2} />
      <circle className="bo-band-dot" cx={`${at(value)}%`} cy={mid} r={compact ? 4.5 : 6} />
    </svg>
  );
}

/** Barra horizontal proporcional (impacto, motivos, custo). */
export function ProportionBar({
  pct,
  tone = 'calm',
  height = 8,
  color,
}: {
  pct: number;
  tone?: Tone | 'terra' | 'gold';
  height?: number;
  color?: string;
}) {
  return (
    <svg className={`bo-bar is-${tone}`} width="100%" height={height} aria-hidden="true" focusable="false">
      <rect className="bo-bar-track" x="0" y="0" width="100%" height={height} rx={height / 2} />
      <rect
        className="bo-bar-fill"
        x="0"
        y="0"
        width={`${Math.max(pct > 0 ? 1.2 : 0, clampPct(pct))}%`}
        height={height}
        rx={height / 2}
        style={color ? { fill: color } : undefined}
      />
    </svg>
  );
}

/** Barra com dois alcances sobre a mesma escala (média e p90). */
export function RangeBar({ innerPct, outerPct, color }: { innerPct: number; outerPct: number; color: string }) {
  return (
    <svg className="bo-bar" width="100%" height="10" aria-hidden="true" focusable="false">
      <rect className="bo-bar-track" x="0" y="0" width="100%" height="10" rx="5" />
      <rect x="0" y="0" width={`${clampPct(outerPct)}%`} height="10" rx="5" style={{ fill: color, opacity: 0.32 }} />
      <rect x="0" y="0" width={`${clampPct(innerPct)}%`} height="10" rx="5" style={{ fill: color }} />
    </svg>
  );
}

/**
 * Uma etapa da jornada: barra proporcional à base da própria população (nunca
 * à etapa anterior), trecho hachurado para quem chegou pulando etapa e um
 * afunilamento suave até a etapa seguinte da mesma população.
 */
export function StageBar({
  pct,
  skippedPct,
  nextPct,
}: {
  pct: number;
  skippedPct: number;
  nextPct: number | null;
}) {
  const w = Math.max(pct > 0 ? 0.8 : 0, clampPct(pct));
  const skip = Math.min(w, clampPct(skippedPct));
  return (
    <div className="bo-stage-bar" aria-hidden="true">
      <svg className="bo-stage-fill" width="100%" height="30" focusable="false">
        <rect className="bo-stage-track" x="0" y="0" width="100%" height="30" rx="5" />
        <rect className="bo-stage-solid" x="0" y="0" width={`${w}%`} height="30" rx="5" />
        {skip > 0 && (
          <rect className="bo-stage-skip" x={`${w - skip}%`} y="0" width={`${skip}%`} height="30" rx="5" fill="url(#bo-hatch)" />
        )}
      </svg>
      {nextPct !== null && (
        <svg className="bo-stage-taper" viewBox="0 0 100 10" preserveAspectRatio="none" focusable="false">
          <polygon points={`0,0 ${w},0 ${Math.max(nextPct > 0 ? 0.8 : 0, clampPct(nextPct))},10 0,10`} />
        </svg>
      )}
    </div>
  );
}

export interface DonutSlice {
  id: string;
  n: number;
  color: string;
  muted?: boolean;
}

/** Rosca das fatias mutuamente exclusivas: a soma é sempre a população inteira. */
export function EndingsDonut({
  slices,
  total,
  activeId,
  children,
}: {
  slices: DonutSlice[];
  total: number;
  activeId: string | null;
  children: ReactNode;
}) {
  let cursor = 0;
  return (
    <div className="bo-donut">
      <svg viewBox="0 0 120 120" aria-hidden="true" focusable="false">
        <circle className="bo-donut-ground" cx="60" cy="60" r="46" />
        {slices.map((s) => {
          const len = total > 0 ? (s.n / total) * 100 : 0;
          const startAt = cursor;
          cursor += len;
          if (len <= 0) return null;
          const drawn = len > 1.4 ? len - 0.7 : len;
          return (
            <circle
              key={s.id}
              className={[
                'bo-donut-arc',
                s.muted ? 'is-muted' : '',
                activeId && activeId !== s.id ? 'is-dim' : '',
              ]
                .filter(Boolean)
                .join(' ')}
              cx="60"
              cy="60"
              r="46"
              pathLength={100}
              strokeDasharray={`${drawn} ${100 - drawn}`}
              strokeDashoffset={-startAt}
              style={{ stroke: s.color }}
            />
          );
        })}
      </svg>
      <div className="bo-donut-read">{children}</div>
    </div>
  );
}

/** Barra empilhada de participação (soma 100%). */
export function ShareStack({ parts, label }: { parts: Array<{ id: string; share: number; color: string }>; label: string }) {
  let cursor = 0;
  const total = parts.reduce((acc, p) => acc + Math.max(0, p.share), 0) || 1;
  return (
    <svg className="bo-stack" width="100%" height="22" role="img" aria-label={label}>
      {parts.map((p, i) => {
        const w = (Math.max(0, p.share) / total) * 100;
        const x = cursor;
        cursor += w;
        const gap = i < parts.length - 1 ? 0.35 : 0;
        return (
          <rect
            key={p.id}
            x={`${x}%`}
            y="0"
            width={`${Math.max(0, w - gap)}%`}
            height="22"
            rx="5"
            style={{ fill: p.color }}
          />
        );
      })}
    </svg>
  );
}
