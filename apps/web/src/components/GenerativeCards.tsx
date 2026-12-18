import { memo } from 'react';

export type StatusTone = 'ok' | 'warn' | 'error' | 'info' | 'neutral';
export type CalloutTone = 'neutral' | 'note' | 'tip' | 'important' | 'warning' | 'caution';

export interface MetricItem {
  label: string;
  value: string;
  unit?: string | null;
  delta?: string | null;
  tone?: StatusTone;
}

export interface InfoCardField {
  label: string;
  value: string;
  tone?: StatusTone;
}

export interface InfoCardItem {
  label: string;
  done?: boolean;
  detail?: string | null;
}

const OK_STATUS_RE = /^(?:ok|ready|active|pass(?:ed)?|online|live|healthy|verified|done|enabled|connected|pronto|ativo|aprovado|conclu[íi]do|ok\s*✓|✓)$/i;
const WARN_STATUS_RE = /^(?:warn(?:ing)?|degraded|pending|running|in\s+progress|throttled|paused|partial|waiting|aten[çc][ãa]o|aviso|pendente|em\s+andamento|aguardando)$/i;
const ERROR_STATUS_RE = /^(?:err(?:or)?|fail(?:ed)?|blocked|offline|denied|critical|down|falha|falhou|bloqueado|erro|indispon[íi]vel)$/i;
const INFO_STATUS_RE = /^(?:info|read[\s-]?only|somente\s+leitura|beta|preview|draft|local|sandbox)$/i;

/** Detect canonical short status tokens for crisp inline status badges. */
export function detectStatusTone(raw: string): StatusTone | null {
  const s = raw.trim();
  if (!s || s.length > 24) return null;
  if (OK_STATUS_RE.test(s)) return 'ok';
  if (WARN_STATUS_RE.test(s)) return 'warn';
  if (ERROR_STATUS_RE.test(s)) return 'error';
  if (INFO_STATUS_RE.test(s)) return 'info';
  return null;
}

export const StatusBadgeView = memo(function StatusBadgeView({
  label,
  tone,
}: {
  label: string;
  tone?: StatusTone;
}) {
  const resolved = tone ?? detectStatusTone(label) ?? 'neutral';
  return (
    <span className={`sd-badge sd-badge--${resolved}`} data-alex-badge="true" data-tone={resolved}>
      <i className="sd-badge-dot" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
});

export const SectionDividerView = memo(function SectionDividerView({ label }: { label?: string | null }) {
  return (
    <div className={label ? 'sd-divider has-label' : 'sd-divider'} role="separator" data-alex-divider="true">
      {label ? <span className="sd-divider-label">{label}</span> : <span className="sd-divider-mark" aria-hidden="true" />}
    </div>
  );
});

const CheckMark = () => (
  <svg className="sd-check-svg" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M2.8 7.3l2.9 2.9 5.6-6.2" />
  </svg>
);

export const MetricGridCardView = memo(function MetricGridCardView({
  title,
  subtitle,
  status,
  badge,
  items,
  streaming,
}: {
  title?: string | null;
  subtitle?: string | null;
  status?: StatusTone;
  badge?: string | null;
  items: MetricItem[];
  streaming?: boolean;
}) {
  const hasHeader = Boolean(title || subtitle || badge);
  return (
    <section
      className={streaming ? 'sd-card sd-metrics-card is-streaming' : 'sd-card sd-metrics-card'}
      data-alex-card="metrics"
      aria-label={title || 'Métricas'}
    >
      {hasHeader && (
        <header className="sd-card-head">
          <div className="sd-card-head-text">
            {title && <h4 className="sd-card-title">{title}</h4>}
            {subtitle && <p className="sd-card-sub">{subtitle}</p>}
          </div>
          {badge && <StatusBadgeView label={badge} tone={status} />}
        </header>
      )}
      {items.length > 0 ? (
        <div className="sd-metrics-grid">
          {items.map((item, idx) => {
            const valTone = item.tone ?? detectStatusTone(item.value) ?? 'neutral';
            return (
              <div
                key={`${item.label}-${idx}`}
                className={`sd-metric-tile sd-metric-tile--${valTone}`}
                data-alex-metric="true"
              >
                <span className="sd-metric-label">{item.label}</span>
                <div className="sd-metric-val-row">
                  <span className="sd-metric-value">{item.value}</span>
                  {item.unit && <span className="sd-metric-unit">{item.unit}</span>}
                </div>
                {item.delta && <span className={`sd-metric-delta sd-metric-delta--${valTone}`}>{item.delta}</span>}
              </div>
            );
          })}
        </div>
      ) : (
        <div className="sd-card-placeholder" aria-busy="true">
          <span className="sd-shimmer-bar" />
          <span className="sd-shimmer-bar is-short" />
        </div>
      )}
    </section>
  );
});

export const InfoCardView = memo(function InfoCardView({
  title,
  eyebrow,
  subtitle,
  tone = 'neutral',
  badge,
  body,
  fields = [],
  items = [],
  streaming,
}: {
  title: string;
  eyebrow?: string | null;
  subtitle?: string | null;
  tone?: CalloutTone;
  badge?: string | null;
  body?: string | null;
  fields?: InfoCardField[];
  items?: InfoCardItem[];
  streaming?: boolean;
}) {
  const badgeTone: StatusTone =
    tone === 'tip' ? 'ok'
    : tone === 'warning' ? 'warn'
    : tone === 'caution' ? 'error'
    : tone === 'note' || tone === 'important' ? 'info'
    : detectStatusTone(badge ?? '') ?? 'neutral';

  return (
    <section
      className={`sd-card sd-info-card sd-info-card--${tone}${streaming ? ' is-streaming' : ''}`}
      data-alex-card="info"
      data-tone={tone}
      aria-label={title}
    >
      <header className="sd-card-head">
        <div className="sd-card-head-text">
          {eyebrow && <span className="sd-card-eyebrow">{eyebrow}</span>}
          <h4 className="sd-card-title">{title}</h4>
          {subtitle && <p className="sd-card-sub">{subtitle}</p>}
        </div>
        {badge && <StatusBadgeView label={badge} tone={badgeTone} />}
      </header>

      {body && <p className="sd-info-body">{body}</p>}

      {fields.length > 0 && (
        <dl className="sd-kv-grid">
          {fields.map((field, idx) => {
            const detected = field.tone ?? detectStatusTone(field.value);
            return (
              <div key={`${field.label}-${idx}`} className="sd-kv-row">
                <dt className="sd-kv-key">{field.label}</dt>
                <dd className="sd-kv-val">
                  {detected ? <StatusBadgeView label={field.value} tone={detected} /> : field.value}
                </dd>
              </div>
            );
          })}
        </dl>
      )}

      {items.length > 0 && (
        <ul className="sd-info-items">
          {items.map((item, idx) => (
            <li key={`${item.label}-${idx}`} className="sd-info-item" data-checked={item.done ? 'true' : 'false'}>
              <span className={item.done ? 'sd-check-box is-checked' : 'sd-check-box'} aria-hidden="true">
                {item.done ? <CheckMark /> : null}
              </span>
              <span className="sd-info-item-text">
                <span>{item.label}</span>
                {item.detail && <span className="sd-info-item-detail">{item.detail}</span>}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
});
