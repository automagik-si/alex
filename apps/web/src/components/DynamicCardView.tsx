import { Fragment, memo, type ReactNode } from 'react';
import {
  evaluateChecklistChecked,
  formatScalarValue,
  interpolateTemplate,
  lookupCardEntry,
  normalizeTone,
  parseCardFences,
  resolveDataPath,
  useCardTemplates,
  type CardAction,
  type CardBadgeItem,
  type CardChecklistItem,
  type CardEntry,
  type CardLayoutBlock,
  type CardSource,
  type CardTemplate,
  type CardTone,
} from '../lib/cardsApi';

export interface DynamicCardActionPayload {
  templateId: string;
  label: string;
  prompt: string | null;
  intent: string | null;
}

export interface DynamicCardViewProps {
  templateId: string;
  data?: Record<string, unknown>;
  /** Optional explicit template override (useful for previews and SSR tests). */
  template?: CardTemplate | null;
  /** Optional template map/list override (useful for isolated tests). */
  templates?: ReadonlyMap<string, CardTemplate> | readonly CardEntry[];
  titleOverride?: string | null;
  toneOverride?: CardTone | null;
  compact?: boolean;
  onAction?: (payload: DynamicCardActionPayload) => void;
}

function resolveDynamicBadges(
  block: Extract<CardLayoutBlock, { type: 'badges' }>,
  data?: Record<string, unknown>,
): Array<{ label: string; tone: CardTone }> {
  const out: Array<{ label: string; tone: CardTone }> = [];
  if (Array.isArray(block.items)) {
    for (const item of block.items) {
      const label = interpolateTemplate(item.label, data).trim();
      if (label) {
        out.push({ label, tone: normalizeTone(item.tone, 'neutral') });
      }
    }
  }
  if (block.items_key) {
    const raw = resolveDataPath(data, block.items_key);
    if (Array.isArray(raw)) {
      for (const entry of raw.slice(0, 24)) {
        if (typeof entry === 'string') {
          const label = entry.trim();
          if (label) out.push({ label, tone: 'neutral' });
        } else if (entry && typeof entry === 'object') {
          const obj = entry as Partial<CardBadgeItem>;
          const label = formatScalarValue(obj.label).trim();
          if (label) out.push({ label, tone: normalizeTone(obj.tone, 'neutral') });
        }
      }
    }
  }
  return out;
}

function resolveDynamicChecklist(
  block: Extract<CardLayoutBlock, { type: 'checklist' }>,
  data?: Record<string, unknown>,
): Array<{ label: string; checked: boolean; detail: string }> {
  const out: Array<{ label: string; checked: boolean; detail: string }> = [];
  if (Array.isArray(block.items)) {
    for (const item of block.items) {
      const label = interpolateTemplate(item.label, data).trim();
      if (!label) continue;
      const detail = item.detail ? interpolateTemplate(item.detail, data).trim() : '';
      out.push({
        label,
        checked: evaluateChecklistChecked(item.checked, data),
        detail,
      });
    }
  }
  if (block.items_key) {
    const raw = resolveDataPath(data, block.items_key);
    if (Array.isArray(raw)) {
      for (const entry of raw.slice(0, 32)) {
        if (typeof entry === 'string') {
          const label = entry.trim();
          if (label) out.push({ label, checked: false, detail: '' });
        } else if (entry && typeof entry === 'object') {
          const obj = entry as Partial<CardChecklistItem> & { done?: boolean };
          const label = formatScalarValue(obj.label).trim();
          if (!label) continue;
          const checkedVal = obj.checked !== undefined ? obj.checked : obj.done;
          const detail = obj.detail ? formatScalarValue(obj.detail).trim() : '';
          out.push({
            label,
            checked: evaluateChecklistChecked(checkedVal, data),
            detail,
          });
        }
      }
    }
  }
  return out;
}

function resolveTableRows(
  block: Extract<CardLayoutBlock, { type: 'table' }>,
  data?: Record<string, unknown>,
): Array<Record<string, string>> {
  const rows: Array<Record<string, string>> = [];
  if (block.rows_key) {
    const raw = resolveDataPath(data, block.rows_key);
    if (Array.isArray(raw)) {
      for (const entry of raw.slice(0, 64)) {
        if (!entry || typeof entry !== 'object') continue;
        const rowObj = entry as Record<string, unknown>;
        const mapped: Record<string, string> = {};
        for (const col of block.columns) {
          const cellVal = resolveDataPath(rowObj, col.key);
          mapped[col.key] = formatScalarValue(cellVal);
        }
        rows.push(mapped);
      }
    }
  }
  if (rows.length === 0 && Array.isArray(block.rows)) {
    for (const staticRow of block.rows.slice(0, 64)) {
      const mapped: Record<string, string> = {};
      for (const col of block.columns) {
        const rawCell = Object.prototype.hasOwnProperty.call(staticRow, col.key)
          ? staticRow[col.key]
          : '';
        mapped[col.key] = interpolateTemplate(rawCell ?? '', data);
      }
      rows.push(mapped);
    }
  }
  return rows;
}

function ActionButtonsRow({
  templateId,
  actions,
  data,
  onAction,
}: {
  templateId: string;
  actions: readonly CardAction[];
  data?: Record<string, unknown>;
  onAction?: (payload: DynamicCardActionPayload) => void;
}) {
  if (actions.length === 0) return null;
  return (
    <div className="dc-actions" role="group" aria-label="Card actions">
      {actions.map((action, idx) => {
        const label = interpolateTemplate(action.label, data).trim();
        if (!label) return null;
        const prompt = action.prompt ? interpolateTemplate(action.prompt, data).trim() : null;
        const intent = action.intent ? interpolateTemplate(action.intent, data).trim() : null;
        const tone = normalizeTone(action.tone, 'neutral');
        return (
          <button
            key={`${label}-${idx}`}
            type="button"
            className="dc-action-btn"
            data-tone={tone}
            onClick={() =>
              onAction?.({
                templateId,
                label,
                prompt: prompt || null,
                intent: intent || null,
              })
            }
          >
            {label}
          </button>
        );
      })}
    </div>
  );
}

function LayoutBlockView({
  templateId,
  block,
  data,
  onAction,
}: {
  templateId: string;
  block: CardLayoutBlock;
  data?: Record<string, unknown>;
  onAction?: (payload: DynamicCardActionPayload) => void;
}) {
  const sectionTitle = block.title ? interpolateTemplate(block.title, data).trim() : '';

  switch (block.type) {
    case 'metrics': {
      const items = block.items
        .map((m) => ({
          label: interpolateTemplate(m.label, data).trim(),
          value: interpolateTemplate(m.value, data).trim() || '—',
          unit: m.unit ? interpolateTemplate(m.unit, data).trim() : '',
          delta: m.delta ? interpolateTemplate(m.delta, data).trim() : '',
          tone: normalizeTone(m.tone, 'neutral'),
        }))
        .filter((m) => m.label.length > 0);
      if (items.length === 0) return null;
      return (
        <section className="dc-block dc-metrics-block">
          {sectionTitle && <h4 className="dc-block-title">{sectionTitle}</h4>}
          <div className="dc-metrics-grid">
            {items.map((m, idx) => (
              <div key={`${m.label}-${idx}`} className="dc-metric" data-tone={m.tone}>
                <span className="dc-metric-label">{m.label}</span>
                <div className="dc-metric-val-row">
                  <span className="dc-metric-value">{m.value}</span>
                  {m.unit && <span className="dc-metric-unit">{m.unit}</span>}
                </div>
                {m.delta && <span className="dc-metric-delta">{m.delta}</span>}
              </div>
            ))}
          </div>
        </section>
      );
    }

    case 'fields': {
      const items = block.items
        .map((f) => ({
          label: interpolateTemplate(f.label, data).trim(),
          value: interpolateTemplate(f.value, data).trim() || '—',
          mono: Boolean(f.mono),
        }))
        .filter((f) => f.label.length > 0);
      if (items.length === 0) return null;
      return (
        <section className="dc-block dc-fields-block">
          {sectionTitle && <h4 className="dc-block-title">{sectionTitle}</h4>}
          <dl className="dc-fields">
            {items.map((f, idx) => (
              <div key={`${f.label}-${idx}`} className="dc-field-row">
                <dt className="dc-field-label">{f.label}</dt>
                <dd className={f.mono ? 'dc-field-value is-mono' : 'dc-field-value'}>{f.value}</dd>
              </div>
            ))}
          </dl>
        </section>
      );
    }

    case 'badges': {
      const badges = resolveDynamicBadges(block, data);
      if (badges.length === 0) return null;
      return (
        <section className="dc-block dc-badges-block">
          {sectionTitle && <h4 className="dc-block-title">{sectionTitle}</h4>}
          <div className="dc-badges">
            {badges.map((b, idx) => (
              <span key={`${b.label}-${idx}`} className="dc-badge" data-tone={b.tone}>
                {b.label}
              </span>
            ))}
          </div>
        </section>
      );
    }

    case 'checklist': {
      const items = resolveDynamicChecklist(block, data);
      if (items.length === 0) return null;
      return (
        <section className="dc-block dc-checklist-block">
          {sectionTitle && <h4 className="dc-block-title">{sectionTitle}</h4>}
          <ul className="dc-checklist">
            {items.map((item, idx) => (
              <li
                key={`${item.label}-${idx}`}
                className={item.checked ? 'dc-check-item is-checked' : 'dc-check-item'}
              >
                <span
                  className="dc-check-mark"
                  aria-label={item.checked ? 'Complete' : 'Pending'}
                >
                  {item.checked ? '✓' : '○'}
                </span>
                <span className="dc-check-body">
                  <span className="dc-check-label">{item.label}</span>
                  {item.detail && <span className="dc-check-detail">{item.detail}</span>}
                </span>
              </li>
            ))}
          </ul>
        </section>
      );
    }

    case 'table': {
      const rows = resolveTableRows(block, data);
      if (block.columns.length === 0 || rows.length === 0) return null;
      return (
        <section className="dc-block dc-table-block">
          {sectionTitle && <h4 className="dc-block-title">{sectionTitle}</h4>}
          <div className="dc-table-wrap">
            <table className="dc-table">
              <thead>
                <tr>
                  {block.columns.map((col) => (
                    <th key={col.key} scope="col" data-align={col.align ?? 'left'}>
                      {interpolateTemplate(col.label, data)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((row, rIdx) => (
                  <tr key={rIdx}>
                    {block.columns.map((col) => (
                      <td key={col.key} data-align={col.align ?? 'left'}>
                        {row[col.key] || '—'}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      );
    }

    case 'actions': {
      if (block.items.length === 0) return null;
      return (
        <section className="dc-block dc-actions-block">
          {sectionTitle && <h4 className="dc-block-title">{sectionTitle}</h4>}
          <ActionButtonsRow
            templateId={templateId}
            actions={block.items}
            data={data}
            onAction={onAction}
          />
        </section>
      );
    }
  }
}

/**
 * Strictly declarative `alex.card.v1` renderer.
 * Every interpolated `{{key}}` value is rendered as a plain React text node — ZERO HTML injection.
 */
export const DynamicCardView = memo(function DynamicCardView({
  templateId,
  data,
  template: explicitTemplate,
  templates,
  titleOverride,
  toneOverride,
  compact = false,
  onAction,
}: DynamicCardViewProps) {
  // Subscribe to live store updates from `GET /_alex/cards`.
  const store = useCardTemplates();

  let resolvedTemplate: CardTemplate | null = explicitTemplate ?? null;
  let source: CardSource | null = explicitTemplate ? 'repo' : null;
  if (!resolvedTemplate) {
    const entry = lookupCardEntry(templateId, templates) ?? store.byId.get(templateId) ?? null;
    if (entry) {
      resolvedTemplate = entry.template;
      source = entry.source;
    }
  }

  if (!resolvedTemplate) {
    const previewEntries = data
      ? Object.entries(data)
          .filter(([, v]) => v !== undefined && v !== null)
          .slice(0, 8)
          .map(([k, v]) => [k, formatScalarValue(v)] as const)
          .filter(([, v]) => v.length > 0)
      : [];
    return (
      <article
        className={compact ? 'dc-card is-compact is-fallback' : 'dc-card is-fallback'}
        data-card-id={templateId}
        data-tone="neutral"
        aria-label={`Card ${templateId}`}
      >
        <header className="dc-header">
          <div className="dc-title-row">
            <span className="dc-tone-dot" aria-hidden="true" />
            <h3 className="dc-title">{titleOverride?.trim() || templateId}</h3>
          </div>
          <span className="dc-source-pill">unknown template</span>
        </header>
        {previewEntries.length > 0 && (
          <dl className="dc-fields">
            {previewEntries.map(([k, v]) => (
              <div key={k} className="dc-field-row">
                <dt className="dc-field-label">{k}</dt>
                <dd className="dc-field-value">{v}</dd>
              </div>
            ))}
          </dl>
        )}
      </article>
    );
  }

  const tone = normalizeTone(toneOverride ?? resolvedTemplate.tone, 'neutral');
  const titleText =
    (titleOverride && interpolateTemplate(titleOverride, data).trim()) ||
    interpolateTemplate(resolvedTemplate.title, data).trim() ||
    resolvedTemplate.id;
  const descriptionText = resolvedTemplate.description
    ? interpolateTemplate(resolvedTemplate.description, data).trim()
    : '';
  const footerActions = resolvedTemplate.actions ?? [];

  return (
    <article
      className={compact ? 'dc-card is-compact jr-in' : 'dc-card jr-in'}
      data-card-id={resolvedTemplate.id}
      data-card-source={source ?? 'builtin'}
      data-tone={tone}
      aria-label={titleText}
    >
      <header className="dc-header">
        <div className="dc-title-group">
          <div className="dc-title-row">
            <span className="dc-tone-dot" aria-hidden="true" />
            <h3 className="dc-title">{titleText}</h3>
          </div>
          {descriptionText && <p className="dc-description">{descriptionText}</p>}
        </div>
        <span className="dc-source-pill" data-source={source ?? 'builtin'}>
          {source === 'repo' ? 'repo' : 'card'}
        </span>
      </header>

      <div className="dc-body">
        {resolvedTemplate.layout.map((block, idx) => (
          <LayoutBlockView
            key={`${block.type}-${idx}`}
            templateId={resolvedTemplate.id}
            block={block}
            data={data}
            onAction={onAction}
          />
        ))}
      </div>

      {footerActions.length > 0 && (
        <footer className="dc-footer">
          <ActionButtonsRow
            templateId={resolvedTemplate.id}
            actions={footerActions}
            data={data}
            onAction={onAction}
          />
        </footer>
      )}
    </article>
  );
});

/** Render inline prose (`code` spans only) without HTML parsing. */
function renderInlineCode(text: string): ReactNode[] {
  return text.split(/(`[^`]+`)/).map((part, i) =>
    part.startsWith('`') && part.length > 2 ? <code key={i}>{part.slice(1, -1)}</code> : part,
  );
}

/**
 * Renders assistant prose with embedded ```` ```card:<template-id>\n{...}\n``` ```` blocks
 * seamlessly upgraded into live declarative `<DynamicCardView />` components.
 */
export const CardProseBlocks = memo(function CardProseBlocks({
  text,
  typing,
  templates,
  onAction,
  renderProse,
}: {
  text: string;
  typing?: boolean;
  templates?: ReadonlyMap<string, CardTemplate> | readonly CardEntry[];
  onAction?: (payload: DynamicCardActionPayload) => void;
  renderProse?: (text: string, typing: boolean) => ReactNode;
}) {
  const segments = parseCardFences(text);
  const hasCards = segments.some((s) => s.type === 'card');

  if (!hasCards) {
    if (renderProse) {
      return <>{renderProse(text, Boolean(typing))}</>;
    }
    return (
      <p className={typing ? 'prose is-typing' : 'prose'} data-bt-enter="after-collapse">
        {renderInlineCode(text)}
      </p>
    );
  }

  return (
    <div className={typing ? 'prose-cards is-typing' : 'prose-cards'} data-bt-enter="after-collapse">
      {segments.map((seg, idx) => {
        if (seg.type === 'card') {
          return (
            <DynamicCardView
              key={`card-${seg.templateId}-${idx}`}
              templateId={seg.templateId}
              data={seg.data}
              templates={templates}
              onAction={onAction}
            />
          );
        }
        const trimmed = seg.text.trim();
        if (!trimmed) return null;
        if (renderProse) {
          const segmentTyping = Boolean(typing) && idx === segments.length - 1;
          return <Fragment key={`text-${idx}`}>{renderProse(trimmed, segmentTyping)}</Fragment>;
        }
        return (
          <p key={`text-${idx}`} className="prose">
            {renderInlineCode(trimmed)}
          </p>
        );
      })}
    </div>
  );
});
