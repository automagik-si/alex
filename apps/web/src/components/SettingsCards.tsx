import { useEffect, useId, useMemo, useState } from 'react';
import { contrastRatio } from '../lib/identityApi';
import type { SettingEntry, SettingFieldControl } from '../lib/settingsApi';
import {
  useSettingsStore,
  type SettingsDerivedState,
} from '../lib/settingsRuntime';
import { StreamPacer, type StreamAnimationConfig } from '../lib/streamPacer';
import { ArrowIcon, TickIcon, TuneIcon } from './icons';

const CATEGORY_LABELS: Record<string, string> = {
  appearance: 'Aparência',
  experience: 'Experiência',
  observability: 'Observabilidade',
  runtime: 'Motor',
  custom: 'Personalizadas',
};

const STREAM_PREVIEW_SAMPLE =
  'Cada palavra flui no seu ritmo — mude o modo ou a velocidade acima para sentir ao vivo.';

function LiveStreamAnimationPreview({ config }: { config: StreamAnimationConfig }) {
  const [shown, setShown] = useState(STREAM_PREVIEW_SAMPLE);
  const [replayKey, setReplayKey] = useState(0);

  useEffect(() => {
    setShown('');
    const pacer = new StreamPacer({
      getConfig: () => config,
      isReducedMotion: () => false,
      onEmit: (txt) => setShown(txt),
    });
    pacer.pushFullText(STREAM_PREVIEW_SAMPLE);
    void pacer.finish(STREAM_PREVIEW_SAMPLE);
    return () => pacer.cancel();
  }, [config.mode, config.fade, config.speedLimit, config.unitsPerSec, config.fadeMs, replayKey]);

  return (
    <div className="dyn-stream-preview" aria-live="polite">
      <div className="dyn-stream-preview-head">
        <span className="rfc7-eyebrow">Prévia ao vivo · {config.mode}</span>
        <button
          type="button"
          className="link"
          onClick={() => setReplayKey((k) => k + 1)}
        >
          Repetir
        </button>
      </div>
      <p
        className={config.fade ? 'dyn-stream-preview-text is-fade' : 'dyn-stream-preview-text'}
        style={{ '--stream-fade-ms': `${config.fadeMs}ms` } as React.CSSProperties}
      >
        {shown || '\u00A0'}
      </p>
    </div>
  );
}

export interface SettingControlCardProps {
  turn: string;
  settingId: string;
  folded: boolean;
  onChangeValue: (settingId: string, value: unknown) => void;
  onRevert: (settingId: string) => void;
  onOpenOverview?: () => void;
  /** Optional explicit entry override (e.g. SSR unit tests). */
  entryOverride?: SettingEntry;
}

export function SettingControlCardView({
  settingId,
  folded,
  onChangeValue,
  onRevert,
  onOpenOverview,
  entryOverride,
}: SettingControlCardProps) {
  const store = useSettingsStore();
  const entry = useMemo(
    () =>
      entryOverride ??
      store.snapshot.settings.find((s) => s.definition.id === settingId) ??
      null,
    [entryOverride, store.snapshot.settings, settingId],
  );
  const fieldPrefix = useId();
  const [localError, setLocalError] = useState<string | null>(null);

  if (!entry) {
    return (
      <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
        <div className="fold-in">
          <div className="fold-pad">
            <section className="wz id-onb-card dyn-setting-card" aria-label="Configuração não encontrada">
              <p className="rfc7-eyebrow">Ontologia de configurações</p>
              <h3 className="id-onb-heading">Configuração `{settingId}` não existe ainda</h3>
              <p className="rfc7-muted-note">
                Peça ao Alex para criar esta configuração — ela será validada, gravada em <code>.alex/settings/</code> e aplicada ao vivo.
              </p>
            </section>
          </div>
        </div>
      </div>
    );
  }

  const { definition, value, source } = entry;
  const ctrl = definition.control;

  const updateCompoundField = (key: string, nextFieldVal: unknown) => {
    const base =
      value && typeof value === 'object' && !Array.isArray(value)
        ? { ...(value as Record<string, unknown>) }
        : {};
    const nextObj = { ...base, [key]: nextFieldVal };

    // Client-side WCAG AA pre-check for color fields referencing contrast_against
    if (ctrl.kind === 'compound') {
      for (const f of ctrl.fields) {
        if (f.kind === 'color' && f.contrast_against) {
          const fg = String(nextObj[f.key] ?? '');
          const bg = String(nextObj[f.contrast_against] ?? '');
          const ratio = contrastRatio(fg, bg);
          const req = f.min_ratio ?? 4.5;
          if (ratio !== null && ratio < req) {
            setLocalError(
              `Contraste WCAG 2.2 AA insuficiente em "${f.label}" (${ratio.toFixed(2)}:1 < ${req.toFixed(1)}:1).`,
            );
            return;
          }
        }
      }
    }
    setLocalError(null);
    onChangeValue(definition.id, nextObj);
  };

  const renderField = (field: SettingFieldControl, obj: Record<string, unknown>) => {
    const val = obj[field.key];
    const htmlId = `${fieldPrefix}-${field.key}`;

    if (field.kind === 'boolean') {
      const checked = Boolean(val);
      return (
        <label key={field.key} className="dyn-bool-row" htmlFor={htmlId}>
          <span className="dyn-bool-text">
            <strong>{field.label}</strong>
            {field.hint && <span>{field.hint}</span>}
          </span>
          <input
            id={htmlId}
            type="checkbox"
            checked={checked}
            disabled={folded}
            onChange={(e) => updateCompoundField(field.key, e.target.checked)}
          />
        </label>
      );
    }

    if (field.kind === 'enum') {
      return (
        <div key={field.key} className="dyn-field-block">
          <p className="dyn-field-label">{field.label}</p>
          <div className="dyn-enum-grid" role="radiogroup" aria-label={field.label}>
            {field.options.map((opt) => {
              const active = String(val) === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  className={active ? 'id-onb-preset is-selected' : 'id-onb-preset'}
                  disabled={folded}
                  onClick={() => updateCompoundField(field.key, opt.value)}
                >
                  <strong>{opt.label}</strong>
                  {opt.hint && <span>{opt.hint}</span>}
                </button>
              );
            })}
          </div>
        </div>
      );
    }

    if (field.kind === 'range') {
      const num = typeof val === 'number' && Number.isFinite(val) ? val : field.min;
      return (
        <label key={field.key} className="dyn-range-row" htmlFor={htmlId}>
          <span className="dyn-range-head">
            <strong>{field.label}</strong>
            <span className="dyn-range-val">
              {num}
              {field.unit ? ` ${field.unit}` : ''}
            </span>
          </span>
          <input
            id={htmlId}
            type="range"
            min={field.min}
            max={field.max}
            step={field.step ?? 1}
            value={num}
            disabled={folded}
            onChange={(e) => updateCompoundField(field.key, Number(e.target.value))}
          />
        </label>
      );
    }

    if (field.kind === 'color') {
      const hex = typeof val === 'string' ? val : '#0f0d0c';
      const ratio =
        field.contrast_against && typeof obj[field.contrast_against] === 'string'
          ? contrastRatio(hex, String(obj[field.contrast_against]))
          : null;
      return (
        <label key={field.key} className="dyn-color-row" htmlFor={htmlId}>
          <span className="dyn-color-meta">
            <strong>{field.label}</strong>
            <span className="dyn-mono">
              {hex}
              {ratio !== null ? ` · ${ratio.toFixed(1)}:1` : ''}
            </span>
          </span>
          <input
            id={htmlId}
            type="color"
            value={hex}
            disabled={folded}
            onChange={(e) => updateCompoundField(field.key, e.target.value)}
          />
        </label>
      );
    }

    return (
      <label key={field.key} className="id-onb-field" htmlFor={htmlId}>
        <span>{field.label}</span>
        <input
          id={htmlId}
          type="text"
          maxLength={field.max_len ?? 256}
          placeholder={field.placeholder}
          value={typeof val === 'string' ? val : ''}
          disabled={folded}
          onChange={(e) => updateCompoundField(field.key, e.target.value)}
        />
      </label>
    );
  };

  const streamPreviewConfig: StreamAnimationConfig | null =
    definition.id === 'experience.stream-animation' && value && typeof value === 'object'
      ? {
          mode: String((value as Record<string, unknown>).mode ?? 'word') as StreamAnimationConfig['mode'],
          fade: Boolean((value as Record<string, unknown>).fade),
          speedLimit: Boolean((value as Record<string, unknown>).speed_limit),
          unitsPerSec: Number((value as Record<string, unknown>).units_per_sec ?? 48),
          fadeMs: Number((value as Record<string, unknown>).fade_ms ?? 180),
        }
      : null;

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <section
            className="wz id-onb-card dyn-setting-card"
            aria-label={`Configuração: ${definition.label}`}
          >
            <header className="id-onb-head">
              <div className="id-onb-title-group">
                <span className="id-onb-mark" aria-hidden="true">
                  <TuneIcon size={15} />
                </span>
                <div>
                  <p className="rfc7-eyebrow">
                    {CATEGORY_LABELS[definition.category] ?? definition.category} · {definition.id}
                  </p>
                  <h3 className="id-onb-heading">{definition.label}</h3>
                  <p className="rfc7-muted-note">{definition.description}</p>
                </div>
              </div>
              <div className="id-onb-head-right">
                <span
                  className="rfc7-badge"
                  data-tone={source === 'repo' ? 'ok' : 'gold'}
                  role="status"
                >
                  {source === 'repo' ? 'Personalizada' : 'Ao vivo'}
                </span>
              </div>
            </header>

            <div className="dyn-control-body">
              {ctrl.kind === 'boolean' && (
                <label className="dyn-bool-row" htmlFor={`${fieldPrefix}-root`}>
                  <span className="dyn-bool-text">
                    <strong>{Boolean(value) ? 'Ativado' : 'Desativado'}</strong>
                    <span>Alteração aplicada imediatamente em toda a interface</span>
                  </span>
                  <input
                    id={`${fieldPrefix}-root`}
                    type="checkbox"
                    checked={Boolean(value)}
                    disabled={folded}
                    onChange={(e) => onChangeValue(definition.id, e.target.checked)}
                  />
                </label>
              )}

              {ctrl.kind === 'enum' && (
                <div className="dyn-enum-grid" role="radiogroup" aria-label={definition.label}>
                  {ctrl.options.map((opt) => {
                    const active = String(value) === opt.value;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        role="radio"
                        aria-checked={active}
                        className={active ? 'id-onb-preset is-selected' : 'id-onb-preset'}
                        disabled={folded}
                        onClick={() => onChangeValue(definition.id, opt.value)}
                      >
                        <strong>{opt.label}</strong>
                        {opt.hint && <span>{opt.hint}</span>}
                      </button>
                    );
                  })}
                </div>
              )}

              {ctrl.kind === 'range' && (
                <label className="dyn-range-row" htmlFor={`${fieldPrefix}-range`}>
                  <span className="dyn-range-head">
                    <strong>Valor</strong>
                    <span className="dyn-range-val">
                      {typeof value === 'number' ? value : ctrl.min}
                      {ctrl.unit ? ` ${ctrl.unit}` : ''}
                    </span>
                  </span>
                  <input
                    id={`${fieldPrefix}-range`}
                    type="range"
                    min={ctrl.min}
                    max={ctrl.max}
                    step={ctrl.step ?? 1}
                    value={typeof value === 'number' ? value : ctrl.min}
                    disabled={folded}
                    onChange={(e) => onChangeValue(definition.id, Number(e.target.value))}
                  />
                </label>
              )}

              {ctrl.kind === 'color' && (
                <label className="dyn-color-row" htmlFor={`${fieldPrefix}-color`}>
                  <span className="dyn-color-meta">
                    <strong>Cor</strong>
                    <span className="dyn-mono">{typeof value === 'string' ? value : '#d9b45a'}</span>
                  </span>
                  <input
                    id={`${fieldPrefix}-color`}
                    type="color"
                    value={typeof value === 'string' ? value : '#d9b45a'}
                    disabled={folded}
                    onChange={(e) => onChangeValue(definition.id, e.target.value)}
                  />
                </label>
              )}

              {ctrl.kind === 'text' && (
                <label className="id-onb-field" htmlFor={`${fieldPrefix}-text`}>
                  <span>Valor</span>
                  <input
                    id={`${fieldPrefix}-text`}
                    type="text"
                    maxLength={ctrl.max_len ?? 256}
                    placeholder={ctrl.placeholder}
                    value={typeof value === 'string' ? value : ''}
                    disabled={folded}
                    onChange={(e) => onChangeValue(definition.id, e.target.value)}
                  />
                </label>
              )}

              {ctrl.kind === 'compound' && (
                <div className="dyn-compound-stack">
                  {ctrl.fields.map((f) =>
                    renderField(
                      f,
                      value && typeof value === 'object' && !Array.isArray(value)
                        ? (value as Record<string, unknown>)
                        : {},
                    ),
                  )}
                </div>
              )}

              {streamPreviewConfig && <LiveStreamAnimationPreview config={streamPreviewConfig} />}
              {localError && (
                <p className="rfc7-error" role="alert">
                  {localError}
                </p>
              )}
            </div>

            <footer className="id-onb-foot">
              <span className="id-onb-commit-note">
                Salvo em .alex/settings · sincronizado ao vivo
              </span>
              <div className="id-onb-foot-links">
                <button
                  type="button"
                  className="link"
                  disabled={folded}
                  onClick={() => onRevert(definition.id)}
                >
                  Desfazer / padrão
                </button>
                {onOpenOverview && (
                  <button
                    type="button"
                    className="link"
                    disabled={folded}
                    onClick={onOpenOverview}
                  >
                    Ver todas (⌘,)
                  </button>
                )}
              </div>
            </footer>
          </section>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Settings Overview Card (opened by asking "settings" or pressing Cmd/Ctrl+,)
// ---------------------------------------------------------------------------

function summarizeValue(entry: SettingEntry): string {
  const v = entry.value;
  if (typeof v === 'boolean') return v ? 'Ativo' : 'Desativado';
  if (typeof v === 'string' || typeof v === 'number') return String(v);
  if (v && typeof v === 'object' && !Array.isArray(v)) {
    const o = v as Record<string, unknown>;
    if (entry.definition.id === 'experience.stream-animation') {
      return `${String(o.mode ?? 'word')}${o.speed_limit ? ` · ${String(o.units_per_sec ?? 48)} un/s` : ' · livre'}`;
    }
    if ('visible' in o) {
      return o.visible ? 'Visível' : 'Oculto';
    }
    if ('enabled' in o) {
      return o.enabled ? 'Personalizado' : 'Tema padrão';
    }
    return Object.entries(o)
      .slice(0, 2)
      .map(([k, val]) => `${k}=${String(val)}`)
      .join(' · ');
  }
  return 'Configurado';
}

export interface SettingsOverviewCardProps {
  turn: string;
  folded: boolean;
  onSelectSetting: (settingId: string) => void;
  onRequestForge: () => void;
  /** Optional explicit snapshot override (e.g. SSR tests). */
  snapshotOverride?: SettingEntry[];
  derivedOverride?: SettingsDerivedState;
}

export function SettingsOverviewCardView({
  folded,
  onSelectSetting,
  onRequestForge,
  snapshotOverride,
}: SettingsOverviewCardProps) {
  const store = useSettingsStore();
  const settings = snapshotOverride ?? store.snapshot.settings;

  const grouped = useMemo(() => {
    const map = new Map<string, SettingEntry[]>();
    for (const entry of settings) {
      const cat = entry.definition.category || 'custom';
      const arr = map.get(cat) ?? [];
      arr.push(entry);
      map.set(cat, arr);
    }
    return [...map.entries()];
  }, [settings]);

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <section
            className="wz id-onb-card dyn-overview-card"
            aria-label="Configurações dinâmicas do Alex"
          >
            <header className="id-onb-head">
              <div className="id-onb-title-group">
                <span className="id-onb-mark" aria-hidden="true">
                  <TuneIcon size={15} />
                </span>
                <div>
                  <p className="rfc7-eyebrow">Ontologia de configurações · Cmd/Ctrl+,</p>
                  <h3 className="id-onb-heading">Tudo é ajustável na conversa</h3>
                  <p className="rfc7-muted-note">
                    Toque em qualquer configuração para ajustar ao vivo — ou peça uma nova que o Alex cria para você.
                  </p>
                </div>
              </div>
              <div className="id-onb-head-right">
                <span className="rfc7-badge" data-tone="gold">
                  {settings.length} ativas
                </span>
              </div>
            </header>

            <div className="dyn-overview-groups">
              {grouped.map(([cat, entries]) => (
                <div key={cat} className="dyn-overview-group">
                  <p className="trainer-section-label">{CATEGORY_LABELS[cat] ?? cat}</p>
                  <ul className="dyn-overview-list">
                    {entries.map((entry) => (
                      <li key={entry.definition.id}>
                        <button
                          type="button"
                          className="id-onb-step-btn dyn-overview-row"
                          disabled={folded}
                          onClick={() => onSelectSetting(entry.definition.id)}
                        >
                          <span className="id-onb-step-indicator" aria-hidden="true">
                            <TickIcon size={11} />
                          </span>
                          <span className="id-onb-step-label">
                            {entry.definition.label}
                            {entry.source === 'repo' && (
                              <em className="dyn-custom-tag">repo</em>
                            )}
                          </span>
                          <span className="id-onb-step-summary">{summarizeValue(entry)}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>

            <footer className="id-onb-foot">
              <span className="id-onb-commit-note">Zero menus fixos · .alex/settings/*.json</span>
              <button
                type="button"
                className="rfc7-btn-gold trainer-submit-btn"
                disabled={folded}
                onClick={onRequestForge}
              >
                <span>Criar nova configuração</span>
                <ArrowIcon size={14} />
              </button>
            </footer>
          </section>
        </div>
      </div>
    </div>
  );
}
