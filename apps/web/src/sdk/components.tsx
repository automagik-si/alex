/**
 * Alexandria-tokenized UI primitives exported by `@alex/sdk`.
 *
 * Uses CSS custom properties from `tokens.css` (`--ground`, `--surface`, `--text`,
 * `--gold`, `--verified`, `--warning`, `--danger`, `--card`, `--radius-card`, etc.)
 * with clean obsidian fallbacks so live `.tsx` pages look like native SaaS out of the box.
 */

import React from 'react';

export type SignalTone = 'neutral' | 'gold' | 'ok' | 'warn' | 'danger' | 'info';

const TONE_COLOR: Record<SignalTone, string> = {
  neutral: 'var(--text-muted, #b1a899)',
  gold: 'var(--gold, #d9b45a)',
  ok: 'var(--verified, #9cc5a1)',
  warn: 'var(--warning, #e08a72)',
  danger: 'var(--danger, #ff3e51)',
  info: 'var(--aegean, #9bbcc4)',
};

const TONE_BG: Record<SignalTone, string> = {
  neutral: 'rgb(var(--text-rgb, 235 230 218) / 0.08)',
  gold: 'rgb(var(--gold-rgb, 217 180 90) / 0.14)',
  ok: 'rgb(var(--verified-rgb, 156 197 161) / 0.15)',
  warn: 'rgb(var(--terra-rgb, 224 138 114) / 0.16)',
  danger: 'rgba(255, 62, 81, 0.16)',
  info: 'rgba(155, 188, 196, 0.16)',
};

// ---------------------------------------------------------------------------
// Stack
// ---------------------------------------------------------------------------

export interface StackProps {
  direction?: 'row' | 'column';
  gap?: number | string;
  align?: React.CSSProperties['alignItems'];
  justify?: React.CSSProperties['justifyContent'];
  wrap?: boolean;
  className?: string;
  style?: React.CSSProperties;
  children?: React.ReactNode;
}

export const Stack: React.FC<StackProps> = ({
  direction = 'column',
  gap = 'var(--s13, 13px)',
  align,
  justify,
  wrap = false,
  className,
  style,
  children,
}) => (
  <div
    className={className}
    style={{
      display: 'flex',
      flexDirection: direction,
      gap: typeof gap === 'number' ? `${gap}px` : gap,
      alignItems: align,
      justifyContent: justify,
      flexWrap: wrap ? 'wrap' : undefined,
      ...style,
    }}
  >
    {children}
  </div>
);

// ---------------------------------------------------------------------------
// Card
// ---------------------------------------------------------------------------

export interface CardProps {
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  actions?: React.ReactNode;
  className?: string;
  style?: React.CSSProperties;
  children?: React.ReactNode;
}

export const Card: React.FC<CardProps> = ({
  title,
  subtitle,
  actions,
  className,
  style,
  children,
}) => (
  <section
    className={className}
    style={{
      background: 'var(--card, linear-gradient(180deg, #1d1a17 0%, #181614 100%))',
      border: '1px solid var(--card-edge, rgba(235, 230, 218, 0.1))',
      borderRadius: 'var(--radius-card, 16px)',
      boxShadow:
        'var(--card-shadow, inset 0 1px 0 rgba(255, 244, 222, 0.045), 0 1px 2px rgba(0, 0, 0, 0.4))',
      padding: 'var(--s21, 21px)',
      color: 'var(--text, #ebe6da)',
      fontFamily: 'var(--interface, system-ui, sans-serif)',
      ...style,
    }}
  >
    {(title || subtitle || actions) && (
      <header
        style={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 'var(--s13, 13px)',
          marginBottom: children ? 'var(--s13, 13px)' : 0,
        }}
      >
        <div style={{ minWidth: 0 }}>
          {title && (
            <h3
              style={{
                margin: 0,
                fontSize: '15px',
                fontWeight: 600,
                letterSpacing: '-0.01em',
                color: 'var(--text, #ebe6da)',
              }}
            >
              {title}
            </h3>
          )}
          {subtitle && (
            <div
              style={{
                marginTop: '3px',
                fontSize: '12px',
                color: 'var(--text-muted, #b1a899)',
              }}
            >
              {subtitle}
            </div>
          )}
        </div>
        {actions && <div style={{ flexShrink: 0 }}>{actions}</div>}
      </header>
    )}
    {children}
  </section>
);

// ---------------------------------------------------------------------------
// Metric
// ---------------------------------------------------------------------------

export interface MetricProps {
  label: string;
  value: React.ReactNode;
  delta?: string;
  tone?: SignalTone;
  hint?: string;
  style?: React.CSSProperties;
}

export const Metric: React.FC<MetricProps> = ({
  label,
  value,
  delta,
  tone = 'neutral',
  hint,
  style,
}) => (
  <div
    style={{
      display: 'flex',
      flexDirection: 'column',
      gap: '4px',
      padding: 'var(--s13, 13px)',
      borderRadius: 'var(--radius-ctl, 10px)',
      background: 'var(--well, rgba(0, 0, 0, 0.22))',
      border: '1px solid var(--bt-line, rgba(235, 230, 218, 0.08))',
      ...style,
    }}
  >
    <span
      style={{
        fontSize: '11px',
        textTransform: 'uppercase',
        letterSpacing: '0.06em',
        color: 'var(--text-faint, #857c6f)',
      }}
    >
      {label}
    </span>
    <div style={{ display: 'flex', alignItems: 'baseline', gap: '8px' }}>
      <span
        style={{
          fontSize: '24px',
          fontWeight: 600,
          fontVariantNumeric: 'tabular-nums',
          fontFamily: 'var(--mono, ui-monospace, monospace)',
          color: tone === 'neutral' ? 'var(--text, #ebe6da)' : TONE_COLOR[tone],
        }}
      >
        {value}
      </span>
      {delta && (
        <span
          style={{
            fontSize: '12px',
            fontFamily: 'var(--mono, ui-monospace, monospace)',
            color: TONE_COLOR[tone],
          }}
        >
          {delta}
        </span>
      )}
    </div>
    {hint && (
      <span style={{ fontSize: '11px', color: 'var(--text-muted, #b1a899)' }}>{hint}</span>
    )}
  </div>
);

// ---------------------------------------------------------------------------
// Badge
// ---------------------------------------------------------------------------

export interface BadgeProps {
  tone?: SignalTone;
  children?: React.ReactNode;
  style?: React.CSSProperties;
}

export const Badge: React.FC<BadgeProps> = ({ tone = 'neutral', children, style }) => (
  <span
    style={{
      display: 'inline-flex',
      alignItems: 'center',
      gap: '5px',
      padding: '2px 9px',
      borderRadius: 'var(--radius-pill, 9999px)',
      fontSize: '11px',
      fontWeight: 500,
      letterSpacing: '0.02em',
      color: TONE_COLOR[tone],
      background: TONE_BG[tone],
      border: `1px solid ${TONE_COLOR[tone]}`,
      lineHeight: 1.5,
      whiteSpace: 'nowrap',
      ...style,
    }}
  >
    {children}
  </span>
);

// ---------------------------------------------------------------------------
// Button
// ---------------------------------------------------------------------------

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger';
  size?: 'sm' | 'md';
}

export const Button: React.FC<ButtonProps> = ({
  variant = 'secondary',
  size = 'md',
  disabled,
  style,
  type = 'button',
  children,
  ...rest
}) => {
  const variantStyles: Record<NonNullable<ButtonProps['variant']>, React.CSSProperties> = {
    primary: {
      background: 'var(--accent, #e3c88f)',
      color: 'var(--accent-ink, #171209)',
      border: '1px solid var(--gold-line, rgba(217, 180, 90, 0.42))',
    },
    secondary: {
      background: 'var(--surface-2, #1f1c19)',
      color: 'var(--text, #ebe6da)',
      border: '1px solid var(--line-strong, #3b352f)',
    },
    ghost: {
      background: 'transparent',
      color: 'var(--text-muted, #b1a899)',
      border: '1px solid transparent',
    },
    danger: {
      background: 'rgba(255, 62, 81, 0.16)',
      color: 'var(--danger, #ff3e51)',
      border: '1px solid rgba(255, 62, 81, 0.4)',
    },
  };

  return (
    <button
      type={type}
      disabled={disabled}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        gap: '6px',
        padding: size === 'sm' ? '5px 10px' : '8px 14px',
        borderRadius: 'var(--radius-ctl, 10px)',
        fontSize: size === 'sm' ? '12px' : '13px',
        fontWeight: 500,
        fontFamily: 'var(--interface, system-ui, sans-serif)',
        cursor: disabled ? 'not-allowed' : 'pointer',
        opacity: disabled ? 0.5 : 1,
        transition: 'opacity var(--duration-fast, 200ms) ease',
        ...variantStyles[variant],
        ...style,
      }}
      {...rest}
    >
      {children}
    </button>
  );
};

// ---------------------------------------------------------------------------
// DataTable
// ---------------------------------------------------------------------------

export interface DataTableColumn<T> {
  key: keyof T | string;
  header: React.ReactNode;
  align?: 'left' | 'center' | 'right';
  render?: (row: T, index: number) => React.ReactNode;
}

export interface DataTableProps<T extends Record<string, unknown>> {
  columns: DataTableColumn<T>[];
  rows: T[];
  rowKey?: (row: T, index: number) => string;
  emptyMessage?: string;
  onRowClick?: (row: T, index: number) => void;
}

export function DataTable<T extends Record<string, unknown>>({
  columns,
  rows,
  rowKey,
  emptyMessage = 'No records yet.',
  onRowClick,
}: DataTableProps<T>): React.ReactElement {
  return (
    <div style={{ width: '100%', overflowX: 'auto' }}>
      <table
        style={{
          width: '100%',
          borderCollapse: 'collapse',
          fontSize: '13px',
          fontFamily: 'var(--interface, system-ui, sans-serif)',
        }}
      >
        <thead>
          <tr>
            {columns.map((col, idx) => (
              <th
                key={String(col.key) + '_' + idx}
                style={{
                  textAlign: col.align ?? 'left',
                  padding: '8px 10px',
                  fontSize: '11px',
                  fontWeight: 600,
                  textTransform: 'uppercase',
                  letterSpacing: '0.05em',
                  color: 'var(--text-faint, #857c6f)',
                  borderBottom: '1px solid var(--line-strong, #3b352f)',
                }}
              >
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td
                colSpan={Math.max(1, columns.length)}
                style={{
                  padding: '20px 10px',
                  textAlign: 'center',
                  color: 'var(--text-muted, #b1a899)',
                }}
              >
                {emptyMessage}
              </td>
            </tr>
          ) : (
            rows.map((row, rowIdx) => (
              <tr
                key={rowKey ? rowKey(row, rowIdx) : String(rowIdx)}
                onClick={onRowClick ? () => onRowClick(row, rowIdx) : undefined}
                style={{
                  cursor: onRowClick ? 'pointer' : undefined,
                  borderBottom: '1px solid var(--bt-line, rgba(235, 230, 218, 0.08))',
                }}
              >
                {columns.map((col, colIdx) => (
                  <td
                    key={String(col.key) + '_' + colIdx}
                    style={{
                      textAlign: col.align ?? 'left',
                      padding: '9px 10px',
                      color: 'var(--text, #ebe6da)',
                      fontVariantNumeric: 'tabular-nums',
                    }}
                  >
                    {col.render
                      ? col.render(row, rowIdx)
                      : String(row[col.key as keyof T] ?? '')}
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------------------
// SimpleChart (zero-dependency SVG bar / line / sparkline chart)
// ---------------------------------------------------------------------------

export interface ChartDatum {
  label: string;
  value: number;
  color?: string;
}

export interface SimpleChartProps {
  data: ChartDatum[];
  type?: 'bar' | 'line' | 'sparkline';
  height?: number;
  unit?: string;
  title?: string;
}

export const SimpleChart: React.FC<SimpleChartProps> = ({
  data,
  type = 'bar',
  height = 140,
  unit = '',
  title,
}) => {
  if (data.length === 0) {
    return (
      <div
        style={{
          height,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: 'var(--text-faint, #857c6f)',
          fontSize: '12px',
        }}
      >
        No chart data
      </div>
    );
  }

  const width = 420;
  const padX = type === 'sparkline' ? 4 : 18;
  const padTop = type === 'sparkline' ? 6 : 16;
  const padBottom = type === 'sparkline' ? 6 : 26;
  const plotW = width - padX * 2;
  const plotH = Math.max(24, height - padTop - padBottom);
  const maxVal = Math.max(...data.map((d) => Math.abs(d.value)), 1);

  return (
    <figure style={{ margin: 0, width: '100%' }}>
      {title && (
        <figcaption
          style={{
            fontSize: '12px',
            color: 'var(--text-muted, #b1a899)',
            marginBottom: '6px',
          }}
        >
          {title}
        </figcaption>
      )}
      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        height={height}
        role="img"
        aria-label={title ?? 'Chart'}
        style={{ display: 'block', overflow: 'visible' }}
      >
        {type !== 'sparkline' && (
          <line
            x1={padX}
            y1={padTop + plotH}
            x2={padX + plotW}
            y2={padTop + plotH}
            stroke="var(--line-strong, #3b352f)"
            strokeWidth={1}
          />
        )}

        {type === 'bar' ? (
          data.map((d, i) => {
            const slot = plotW / data.length;
            const barW = Math.max(6, slot * 0.62);
            const x = padX + i * slot + (slot - barW) / 2;
            const barH = Math.max(2, (Math.max(0, d.value) / maxVal) * plotH);
            const y = padTop + plotH - barH;
            return (
              <g key={d.label + '_' + i}>
                <rect
                  x={x}
                  y={y}
                  width={barW}
                  height={barH}
                  rx={4}
                  fill={d.color ?? 'var(--gold, #d9b45a)'}
                >
                  <title>{`${d.label}: ${d.value}${unit}`}</title>
                </rect>
                <text
                  x={x + barW / 2}
                  y={padTop + plotH + 16}
                  textAnchor="middle"
                  fill="var(--text-faint, #857c6f)"
                  fontSize={10}
                >
                  {d.label}
                </text>
              </g>
            );
          })
        ) : (
          (() => {
            const points = data.map((d, i) => {
              const x =
                data.length === 1
                  ? padX + plotW / 2
                  : padX + (i / (data.length - 1)) * plotW;
              const y = padTop + plotH - (Math.max(0, d.value) / maxVal) * plotH;
              return { x, y, d };
            });
            const poly = points.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
            return (
              <>
                <polyline
                  fill="none"
                  stroke={data[0]?.color ?? 'var(--gold, #d9b45a)'}
                  strokeWidth={2}
                  strokeLinejoin="round"
                  strokeLinecap="round"
                  points={poly}
                />
                {type === 'line' &&
                  points.map((p, i) => (
                    <g key={p.d.label + '_' + i}>
                      <circle
                        cx={p.x}
                        cy={p.y}
                        r={3.5}
                        fill={p.d.color ?? 'var(--gold, #d9b45a)'}
                      >
                        <title>{`${p.d.label}: ${p.d.value}${unit}`}</title>
                      </circle>
                      <text
                        x={p.x}
                        y={padTop + plotH + 16}
                        textAnchor="middle"
                        fill="var(--text-faint, #857c6f)"
                        fontSize={10}
                      >
                        {p.d.label}
                      </text>
                    </g>
                  ))}
              </>
            );
          })()
        )}
      </svg>
    </figure>
  );
};
