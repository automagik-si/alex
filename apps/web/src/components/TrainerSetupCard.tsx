import { useEffect, useId, useState, type FormEvent } from 'react';
import {
  TRAINER_LOOP_MODES,
  TRAINER_PLUGIN_PRESETS,
  findTrainerLoopMode,
  findTrainerPluginPreset,
  normalizePluginSlug,
  resolveTrainerPlugin,
  type TrainerLoopMode,
} from '../lib/trainerPurpose';
import { ArrowIcon, TickIcon, TuneIcon } from './icons';

export interface TrainerSetupCardProps {
  turn: string;
  pluginSlug: string;
  customPluginSlug: string;
  loopMode: TrainerLoopMode;
  settled: 'open' | 'confirmed';
  folded: boolean;
  onConfirm: (payload: { pluginSlug: string; loopMode: TrainerLoopMode }) => void;
  onChangeDraft?: (payload: { pluginSlug: string; loopMode: TrainerLoopMode }) => void;
}

export function TrainerSetupCardView({
  pluginSlug,
  customPluginSlug,
  loopMode,
  settled,
  folded,
  onConfirm,
  onChangeDraft,
}: TrainerSetupCardProps) {
  const customInputId = useId();
  const [selectedSlug, setSelectedSlug] = useState(pluginSlug || 'hands');
  const [customDraft, setCustomDraft] = useState(customPluginSlug);
  const [selectedMode, setSelectedMode] = useState<TrainerLoopMode>(loopMode);

  useEffect(() => {
    setSelectedSlug(pluginSlug || 'hands');
    setCustomDraft(customPluginSlug);
    setSelectedMode(loopMode);
  }, [pluginSlug, customPluginSlug, loopMode]);

  const normalizedCustom = normalizePluginSlug(customDraft);
  const effectiveSlug = normalizedCustom || selectedSlug || 'hands';
  const resolved = resolveTrainerPlugin(effectiveSlug);
  const activeMode = findTrainerLoopMode(selectedMode);
  const matchedPreset = findTrainerPluginPreset(effectiveSlug);
  const disabled = folded || settled === 'confirmed';

  const emitDraft = (nextSlug: string, nextMode: TrainerLoopMode) => {
    onChangeDraft?.({ pluginSlug: nextSlug, loopMode: nextMode });
  };

  const handleSelectPreset = (slug: string) => {
    if (disabled) return;
    setCustomDraft('');
    setSelectedSlug(slug);
    emitDraft(slug, selectedMode);
  };

  const handleCustomChange = (raw: string) => {
    setCustomDraft(raw);
    const nextSlug = normalizePluginSlug(raw) || selectedSlug || 'hands';
    emitDraft(nextSlug, selectedMode);
  };

  const handleSelectMode = (mode: TrainerLoopMode) => {
    if (disabled) return;
    setSelectedMode(mode);
    emitDraft(effectiveSlug, mode);
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (disabled) return;
    onConfirm({ pluginSlug: resolved.pluginSlug, loopMode: selectedMode });
  };

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <form
            className="wz id-onb-card trainer-card"
            onSubmit={handleSubmit}
            aria-label="Configuração do modo Trainer"
          >
            <header className="id-onb-head">
              <div className="id-onb-title-group">
                <span className="id-onb-mark" aria-hidden="true">
                  <TuneIcon size={15} />
                </span>
                <div>
                  <p className="rfc7-eyebrow">Modo Trainer · Calibração</p>
                  <h3 className="id-onb-heading">Plugin alvo e ciclo de treino</h3>
                </div>
              </div>
              <div className="id-onb-head-right">
                <span
                  className="rfc7-badge"
                  data-tone={settled === 'confirmed' ? 'ok' : 'gold'}
                  role="status"
                >
                  {settled === 'confirmed' ? 'Calibrado' : 'Pronto para iniciar'}
                </span>
              </div>
            </header>

            <div className="trainer-section">
              <p className="trainer-section-label">1. Plugin ou especialista alvo</p>
              <div
                className="id-onb-preset-row trainer-plugin-grid"
                role="group"
                aria-label="Selecionar plugin ou especialista alvo"
              >
                {TRAINER_PLUGIN_PRESETS.map((preset) => {
                  const isSelected = !normalizedCustom && matchedPreset?.id === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      className={isSelected ? 'id-onb-preset is-selected' : 'id-onb-preset'}
                      aria-pressed={isSelected}
                      disabled={disabled}
                      onClick={() => handleSelectPreset(preset.slug)}
                    >
                      <span className="trainer-preset-head">
                        <strong>{preset.label}</strong>
                        <code className="trainer-slug-chip">{preset.slug}</code>
                      </span>
                      <span>{preset.hint}</span>
                    </button>
                  );
                })}
              </div>

              <label className="id-onb-field trainer-custom-field" htmlFor={customInputId}>
                <span>Ou informe um slug de plugin customizado</span>
                <input
                  id={customInputId}
                  type="text"
                  maxLength={48}
                  value={customDraft}
                  disabled={disabled}
                  placeholder="Ex.: browser-use, mail-triage, my-plugin"
                  onChange={(e) => handleCustomChange(e.target.value)}
                />
              </label>
            </div>

            <div className="trainer-section">
              <p className="trainer-section-label">2. Modo do ciclo de treino</p>
              <div
                className="trainer-mode-list"
                role="radiogroup"
                aria-label="Selecionar modo do ciclo de treino"
              >
                {TRAINER_LOOP_MODES.map((mode) => {
                  const isSelected = selectedMode === mode.id;
                  return (
                    <button
                      key={mode.id}
                      type="button"
                      role="radio"
                      aria-checked={isSelected}
                      className={isSelected ? 'trainer-mode-btn is-selected' : 'trainer-mode-btn'}
                      disabled={disabled}
                      onClick={() => handleSelectMode(mode.id)}
                    >
                      <span className="trainer-mode-dot" aria-hidden="true">
                        {isSelected ? <TickIcon size={12} /> : null}
                      </span>
                      <span className="trainer-mode-body">
                        <strong>{mode.label}</strong>
                        <span className="trainer-mode-sub">{mode.subtitle}</span>
                        <span className="trainer-mode-detail">{mode.detail}</span>
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            <aside className="trainer-hygiene" aria-label="Regras de higiene de benchmark">
              <p className="trainer-hygiene-title">Higiene de benchmark ativa no contexto</p>
              <ul className="trainer-hygiene-list">
                <li>Nunca misturar <code>gui_only</code> / <code>gui_ax</code> com <code>hybrid</code></li>
                <li>Apenas oráculos externos independentes (sem auto-avaliação)</li>
                <li>Firewall de heldout + trajetórias verificadas com economia Wh/token</li>
              </ul>
            </aside>

            <footer className="id-onb-foot">
              <span className="id-onb-commit-note">
                {resolved.pluginSlug} · {activeMode.shortLabel}
              </span>
              <button
                type="submit"
                className="rfc7-btn-gold trainer-submit-btn"
                disabled={disabled}
              >
                <span>Iniciar ciclo · {resolved.pluginSlug}</span>
                <ArrowIcon size={14} />
              </button>
            </footer>
          </form>
        </div>
      </div>
    </div>
  );
}
