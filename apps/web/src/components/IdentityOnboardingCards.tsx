import { useEffect, useId, useState, type FormEvent } from 'react';
import {
  CURATED_PALETTES,
  CURATED_PETS,
  DEFAULT_VOICE_CONFIG,
  type IdentityManifest,
} from '../lib/identityApi';
import {
  IDENTITY_PRESETS,
  applyPaletteToManifest,
  evaluatePaletteWcag,
  findCuratedPalette,
  findCuratedPet,
  type OnboardingChecklistItem,
  type OnboardingStepId,
} from '../lib/identityOnboarding';
import { ArrowIcon, MicIcon, TickIcon, TuneIcon } from './icons';

// ---------------------------------------------------------------------------
// 1. Live Self-Tuning Checklist Card (OnboardingChecklistCard)
// ---------------------------------------------------------------------------

export interface OnboardingChecklistCardProps {
  turn: string;
  activeStep: OnboardingStepId;
  steps: OnboardingChecklistItem[];
  identityName: string;
  commitCount: number;
  headSha: string | null;
  saving: boolean;
  folded: boolean;
  onSelectStep: (step: OnboardingStepId) => void;
  onOpenAdvanced: (beat?: 1 | 2 | 3) => void;
}

export function OnboardingChecklistCardView({
  activeStep,
  steps,
  identityName,
  commitCount,
  headSha,
  saving,
  folded,
  onSelectStep,
  onOpenAdvanced,
}: OnboardingChecklistCardProps) {
  const doneCount = steps.filter((s) => s.status === 'done').length;

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <section
            className="wz id-onb-card id-onb-checklist"
            aria-label="Lista de autoajuste de identidade"
          >
            <header className="id-onb-head">
              <div className="id-onb-title-group">
                <span className="id-onb-mark" aria-hidden="true">
                  <TuneIcon size={15} />
                </span>
                <div>
                  <p className="rfc7-eyebrow">Autoajuste conversacional · alex.identity.v1</p>
                  <h3 className="id-onb-heading">Identidade de {identityName || 'Alex'}</h3>
                </div>
              </div>
              <div className="id-onb-head-right">
                <span
                  className="rfc7-badge"
                  data-tone={doneCount === steps.length ? 'ok' : 'gold'}
                  role="status"
                >
                  {saving ? 'Salvando…' : `${doneCount}/${steps.length} marcos`}
                </span>
              </div>
            </header>

            <ol className="id-onb-steps" aria-label="Etapas da identidade">
              {steps.map((step, index) => {
                const isActive = step.id === activeStep;
                const isDone = step.status === 'done';
                return (
                  <li key={step.id} className="id-onb-step-item">
                    <button
                      type="button"
                      className={
                        isActive
                          ? 'id-onb-step-btn is-active'
                          : isDone
                            ? 'id-onb-step-btn is-done'
                            : 'id-onb-step-btn'
                      }
                      aria-current={isActive ? 'step' : undefined}
                      disabled={folded}
                      onClick={() => onSelectStep(step.id)}
                    >
                      <span className="id-onb-step-indicator" aria-hidden="true">
                        {isDone ? <TickIcon size={12} /> : <span>{index + 1}</span>}
                      </span>
                      <span className="id-onb-step-label">{step.label}</span>
                      <span className="id-onb-step-summary">
                        {step.summary ?? (isActive ? 'Em ajuste' : 'Pendente')}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ol>

            <footer className="id-onb-foot">
              <span className="id-onb-commit-note">
                {headSha
                  ? `Salvo progressivamente · ${headSha.slice(0, 8)} · commit #${commitCount}`
                  : 'Cada passo salva progressivamente via PUT /_alex/identity'}
              </span>
              <button
                type="button"
                className="link"
                disabled={folded}
                onClick={() => onOpenAdvanced(1)}
              >
                Editor avançado
              </button>
            </footer>
          </section>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2. Step 1 · Name, Tagline & Purpose Presets Card (IdentityNameCard)
// ---------------------------------------------------------------------------

export interface IdentityNameCardProps {
  turn: string;
  name: string;
  tagline: string;
  creatorHandle: string;
  saving: boolean;
  error: string | null;
  folded: boolean;
  onApply: (payload: { name: string; tagline: string; creatorHandle: string }) => void;
  onSkip: () => void;
}

export function IdentityNameCardView({
  name,
  tagline,
  creatorHandle,
  saving,
  error,
  folded,
  onApply,
  onSkip,
}: IdentityNameCardProps) {
  const nameId = useId();
  const taglineId = useId();
  const creatorId = useId();
  const [draftName, setDraftName] = useState(name);
  const [draftTagline, setDraftTagline] = useState(tagline);
  const [draftCreator, setDraftCreator] = useState(creatorHandle);

  useEffect(() => {
    setDraftName(name);
    setDraftTagline(tagline);
    setDraftCreator(creatorHandle);
  }, [name, tagline, creatorHandle]);

  const canSubmit = draftName.trim().length > 0 && !saving && !folded;

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    onApply({
      name: draftName.trim(),
      tagline: draftTagline.trim() || 'Inteligência aberta, moldada por você',
      creatorHandle: draftCreator.trim() || 'owner',
    });
  };

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <form
            className="wz id-onb-card"
            onSubmit={handleSubmit}
            aria-label="Passo 1: Nome e propósito"
          >
            <header className="id-onb-step-head">
              <p className="rfc7-eyebrow">Passo 1 de 5 · Nome e propósito</p>
              <h3 className="id-onb-heading">Como você quer me chamar?</h3>
              <p className="rfc7-muted-note">
                Escolha um ponto de partida abaixo, edite os campos ou me diga livremente no chat.
              </p>
            </header>

            <div className="id-onb-preset-row" role="group" aria-label="Sugestões rápidas de nome">
              {IDENTITY_PRESETS.map((preset) => {
                const selected =
                  draftName.trim().toLowerCase() === preset.name.toLowerCase();
                return (
                  <button
                    key={preset.id}
                    type="button"
                    className={selected ? 'id-onb-preset is-selected' : 'id-onb-preset'}
                    aria-pressed={selected}
                    disabled={folded || saving}
                    onClick={() => {
                      setDraftName(preset.name);
                      setDraftTagline(preset.tagline);
                    }}
                  >
                    <strong>{preset.name}</strong>
                    <span>{preset.hint}</span>
                  </button>
                );
              })}
            </div>

            <div className="id-onb-fields">
              <label className="id-onb-field" htmlFor={nameId}>
                <span>Nome</span>
                <input
                  id={nameId}
                  type="text"
                  maxLength={64}
                  value={draftName}
                  disabled={folded || saving}
                  placeholder="Ex.: Alex Hands"
                  onChange={(e) => setDraftName(e.target.value)}
                />
              </label>

              <label className="id-onb-field" htmlFor={taglineId}>
                <span>Frase de propósito (tagline)</span>
                <input
                  id={taglineId}
                  type="text"
                  maxLength={160}
                  value={draftTagline}
                  disabled={folded || saving}
                  placeholder="Ex.: Parceiro de engenharia e automação local"
                  onChange={(e) => setDraftTagline(e.target.value)}
                />
              </label>

              <label className="id-onb-field" htmlFor={creatorId}>
                <span>Seu nome ou handle</span>
                <input
                  id={creatorId}
                  type="text"
                  maxLength={64}
                  value={draftCreator}
                  disabled={folded || saving}
                  placeholder="owner"
                  onChange={(e) => setDraftCreator(e.target.value)}
                />
              </label>
            </div>

            {error && (
              <p className="rfc7-error" role="alert">
                {error}
              </p>
            )}

            <footer className="wz-foot">
              <button type="button" className="link" disabled={folded || saving} onClick={onSkip}>
                Pular para paleta
              </button>
              <div className="wz-acts">
                <button type="submit" className="rfc7-btn-gold" disabled={!canSubmit}>
                  <span>{saving ? 'Salvando…' : 'Salvar nome e continuar'}</span>
                  {!saving && <ArrowIcon size={13} />}
                </button>
              </div>
            </footer>
          </form>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 3. Step 2 · Curated WCAG 2.2 AA Palettes with Live Preview (IdentityPaletteCard)
// ---------------------------------------------------------------------------

export interface IdentityPaletteCardProps {
  turn: string;
  selectedPaletteId: string | null;
  draft: IdentityManifest;
  saving: boolean;
  error: string | null;
  folded: boolean;
  onPreviewPalette: (paletteId: string) => void;
  onApplyPalette: (paletteId: string) => void;
  onSkip: () => void;
}

export function IdentityPaletteCardView({
  selectedPaletteId,
  draft,
  saving,
  error,
  folded,
  onPreviewPalette,
  onApplyPalette,
  onSkip,
}: IdentityPaletteCardProps) {
  const [chosenId, setChosenId] = useState<string>(selectedPaletteId ?? CURATED_PALETTES[0].id);

  useEffect(() => {
    if (selectedPaletteId) setChosenId(selectedPaletteId);
  }, [selectedPaletteId]);

  const activePalette = findCuratedPalette(chosenId) ?? CURATED_PALETTES[0];
  const previewManifest = applyPaletteToManifest(draft, activePalette);
  const wcag = evaluatePaletteWcag(previewManifest);

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <section className="wz id-onb-card" aria-label="Passo 2: Paleta e presença">
            <header className="id-onb-step-head">
              <p className="rfc7-eyebrow">Passo 2 de 5 · Paleta e presença</p>
              <h3 className="id-onb-heading">Escolha a atmosfera visual</h3>
              <p className="rfc7-muted-note">
                Toque em uma paleta para pré-visualizar na hora — todas respeitam contraste WCAG 2.2 AA em noite e dia.
              </p>
            </header>

            <div className="id-onb-palette-grid" role="group" aria-label="Paletas curadas WCAG AA">
              {CURATED_PALETTES.map((palette) => {
                const isSelected = palette.id === chosenId;
                return (
                  <button
                    key={palette.id}
                    type="button"
                    className={isSelected ? 'rfc7-swatch id-onb-swatch is-selected' : 'rfc7-swatch id-onb-swatch'}
                    aria-pressed={isSelected}
                    disabled={folded || saving}
                    onClick={() => {
                      setChosenId(palette.id);
                      onPreviewPalette(palette.id);
                    }}
                  >
                    <span className="rfc7-swatch-dots" aria-hidden="true">
                      <i style={{ background: palette.night.bg }} />
                      <i style={{ background: palette.night.accent }} />
                      <i style={{ background: palette.orb[0] }} />
                      <i style={{ background: palette.day.bg }} />
                    </span>
                    <strong>{palette.label}</strong>
                    <span className="id-onb-swatch-sub">
                      Noite {palette.night.accent} · Dia {palette.day.accent}
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="rfc7-contrast-card" aria-label="Verificação WCAG 2.2 AA">
              <div>
                <strong>Noite AA</strong>
                <span>
                  Texto {wcag.nightText.toFixed(1)}:1 · Destaque {wcag.nightAccent.toFixed(1)}:1 · Botão {wcag.nightButton.toFixed(1)}:1
                </span>
              </div>
              <div>
                <strong>Dia AA</strong>
                <span>
                  Texto {wcag.dayText.toFixed(1)}:1 · Destaque {wcag.dayAccent.toFixed(1)}:1 · Botão {wcag.dayButton.toFixed(1)}:1
                </span>
              </div>
              <span className="rfc7-badge" data-tone={wcag.valid ? 'ok' : 'warn'}>
                {wcag.valid ? 'WCAG 2.2 AA PASS' : 'Contraste insuficiente'}
              </span>
            </div>

            {error && (
              <p className="rfc7-error" role="alert">
                {error}
              </p>
            )}

            <footer className="wz-foot">
              <button type="button" className="link" disabled={folded || saving} onClick={onSkip}>
                Manter atual e avançar
              </button>
              <div className="wz-acts">
                <button
                  type="button"
                  className="rfc7-btn-gold"
                  disabled={folded || saving || !wcag.valid}
                  onClick={() => onApplyPalette(chosenId)}
                >
                  <span>{saving ? 'Salvando…' : `Aplicar ${activePalette.label}`}</span>
                  {!saving && <ArrowIcon size={13} />}
                </button>
              </div>
            </footer>
          </section>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 4. Step 3 · Living Pet Card (IdentityPetCard)
// ---------------------------------------------------------------------------

export interface IdentityPetCardProps {
  turn: string;
  selectedPetId: string;
  customBrief: string;
  saving: boolean;
  error: string | null;
  folded: boolean;
  onApplyPet: (payload: { petId: string; customBrief: string }) => void;
  onSkip: () => void;
}

export function IdentityPetCardView({
  selectedPetId,
  customBrief,
  saving,
  error,
  folded,
  onApplyPet,
  onSkip,
}: IdentityPetCardProps) {
  const briefId = useId();
  const [petId, setPetId] = useState(selectedPetId || CURATED_PETS[0].id);
  const [brief, setBrief] = useState(customBrief);

  useEffect(() => {
    setPetId(selectedPetId || CURATED_PETS[0].id);
    setBrief(customBrief);
  }, [selectedPetId, customBrief]);

  const activePet = findCuratedPet(petId) ?? CURATED_PETS[0];
  const hasCustomBrief = brief.trim().length > 0;

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <section className="wz id-onb-card" aria-label="Passo 3: Pet vivo">
            <header className="id-onb-step-head">
              <p className="rfc7-eyebrow">Passo 3 de 5 · Pet vivo</p>
              <h3 className="id-onb-heading">Qual presença acompanha nossa conversa?</h3>
              <p className="rfc7-muted-note">
                Mantenha a coruja padrão Alex Owl, escolha um preset de <code>automagik-pets</code> ou descreva um companheiro sob medida.
              </p>
            </header>

            <div className="rfc7-pet-grid" role="group" aria-label="Presets de pet vivo">
              {CURATED_PETS.map((pet) => {
                const isSelected = !hasCustomBrief && petId === pet.id;
                return (
                  <button
                    key={pet.id}
                    type="button"
                    className={isSelected ? 'rfc7-pet-card is-selected' : 'rfc7-pet-card'}
                    aria-pressed={isSelected}
                    disabled={folded || saving}
                    onClick={() => {
                      setPetId(pet.id);
                      setBrief('');
                    }}
                  >
                    <span className="rfc7-pet-glyph" aria-hidden="true">
                      {pet.glyph}
                    </span>
                    <div>
                      <strong>{pet.name}</strong>
                      <span>{pet.note}</span>
                    </div>
                  </button>
                );
              })}
            </div>

            <label className="id-onb-field" htmlFor={briefId}>
              <span>Ou descreva um pet personalizado (enfileira Pet Studio em segundo plano)</span>
              <input
                id={briefId}
                type="text"
                maxLength={500}
                value={brief}
                disabled={folded || saving}
                placeholder="Ex.: Uma pequena coruja de latão com óculos marfim serenos…"
                onChange={(e) => setBrief(e.target.value)}
              />
            </label>

            {error && (
              <p className="rfc7-error" role="alert">
                {error}
              </p>
            )}

            <footer className="wz-foot">
              <button type="button" className="link" disabled={folded || saving} onClick={onSkip}>
                Pular para voz
              </button>
              <div className="wz-acts">
                <button
                  type="button"
                  className="rfc7-btn-gold"
                  disabled={folded || saving}
                  onClick={() => onApplyPet({ petId, customBrief: brief.trim() })}
                >
                  <span>
                    {saving
                      ? 'Salvando…'
                      : hasCustomBrief
                        ? 'Enfileirar pet personalizado'
                        : `Escolher ${activePet.name}`}
                  </span>
                  {!saving && <ArrowIcon size={13} />}
                </button>
              </div>
            </footer>
          </section>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 5. Step 4 · Voice Profile Card (IdentityVoiceCard)
// ---------------------------------------------------------------------------

export interface IdentityVoiceCardProps {
  turn: string;
  voiceMode: 'default' | 'studio';
  provider: string;
  sampleRateHz: number;
  hasAdapter: boolean;
  saving: boolean;
  error: string | null;
  folded: boolean;
  onApplyVoice: (mode: 'default' | 'studio') => void;
  onOpenVoiceStudio: () => void;
  onSkip: () => void;
}

export function IdentityVoiceCardView({
  voiceMode,
  provider,
  sampleRateHz,
  hasAdapter,
  saving,
  error,
  folded,
  onApplyVoice,
  onOpenVoiceStudio,
  onSkip,
}: IdentityVoiceCardProps) {
  const [mode, setMode] = useState<'default' | 'studio'>(voiceMode);

  useEffect(() => {
    setMode(voiceMode);
  }, [voiceMode]);

  const khz = Math.round((sampleRateHz || DEFAULT_VOICE_CONFIG.sample_rate_hz) / 1000);

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <section className="wz id-onb-card" aria-label="Passo 4: Perfil de voz">
            <header className="id-onb-step-head">
              <p className="rfc7-eyebrow">Passo 4 de 5 · Voz</p>
              <h3 className="id-onb-heading">Como você quer me ouvir falar?</h3>
              <p className="rfc7-muted-note">
                Use a voz padrão instantânea ({provider || DEFAULT_VOICE_CONFIG.provider} · {khz} kHz) ou abra o estúdio guiado para treinar sua própria voz com consentimento revogável.
              </p>
            </header>

            <div className="rfc7-voice-modes" role="group" aria-label="Opções de perfil de voz">
              <button
                type="button"
                className={mode === 'default' ? 'rfc7-pet-card is-selected' : 'rfc7-pet-card'}
                aria-pressed={mode === 'default'}
                disabled={folded || saving}
                onClick={() => setMode('default')}
              >
                <span className="rfc7-pet-glyph" aria-hidden="true">
                  <MicIcon size={18} />
                </span>
                <div>
                  <strong>Voz padrão do Alex</strong>
                  <span>{provider || DEFAULT_VOICE_CONFIG.provider} · {khz} kHz · imediato</span>
                </div>
              </button>

              <button
                type="button"
                className={mode === 'studio' ? 'rfc7-pet-card is-selected' : 'rfc7-pet-card'}
                aria-pressed={mode === 'studio'}
                disabled={folded || saving}
                onClick={() => setMode('studio')}
              >
                <span className="rfc7-pet-glyph" aria-hidden="true">
                  <TuneIcon size={18} />
                </span>
                <div>
                  <strong>Estúdio guiado (50–70 frases)</strong>
                  <span>
                    {hasAdapter
                      ? 'Adaptador personalizado ativo · revogável'
                      : 'Treino VoxCPM2 LoRA no editor avançado'}
                  </span>
                </div>
              </button>
            </div>

            {error && (
              <p className="rfc7-error" role="alert">
                {error}
              </p>
            )}

            <footer className="wz-foot">
              <button type="button" className="link" disabled={folded || saving} onClick={onSkip}>
                Pular para revisão final
              </button>
              <div className="wz-acts">
                {mode === 'studio' ? (
                  <>
                    <button
                      type="button"
                      className="rfc7-btn-ghost"
                      disabled={folded || saving}
                      onClick={() => onApplyVoice('default')}
                    >
                      Usar padrão por enquanto
                    </button>
                    <button
                      type="button"
                      className="rfc7-btn-gold"
                      disabled={folded || saving}
                      onClick={onOpenVoiceStudio}
                    >
                      <span>Abrir estúdio de voz</span>
                      <ArrowIcon size={13} />
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    className="rfc7-btn-gold"
                    disabled={folded || saving}
                    onClick={() => onApplyVoice('default')}
                  >
                    <span>{saving ? 'Salvando…' : 'Confirmar voz padrão'}</span>
                    {!saving && <ArrowIcon size={13} />}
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
// 6. Step 5 · Soul & One-Click Commit Card (IdentityCommitCard)
// ---------------------------------------------------------------------------

export interface IdentityCommitCardProps {
  turn: string;
  draft: IdentityManifest;
  soul: string;
  paletteLabel: string;
  petLabel: string;
  voiceLabel: string;
  commitCount: number;
  headSha: string | null;
  saving: boolean;
  committed: boolean;
  error: string | null;
  folded: boolean;
  onCommit: (payload: { soul: string; commitMessage: string }) => void;
  onRevert: () => void;
  onOpenAdvanced: () => void;
}

export function IdentityCommitCardView({
  draft,
  soul,
  paletteLabel,
  petLabel,
  voiceLabel,
  commitCount,
  headSha,
  saving,
  committed,
  error,
  folded,
  onCommit,
  onRevert,
  onOpenAdvanced,
}: IdentityCommitCardProps) {
  const soulId = useId();
  const [draftSoul, setDraftSoul] = useState(soul);

  useEffect(() => {
    setDraftSoul(soul);
  }, [soul]);

  const wcag = evaluatePaletteWcag(draft);

  return (
    <div className={folded ? 'fold is-closed' : 'fold'} inert={folded}>
      <div className="fold-in">
        <div className="fold-pad">
          <section className="wz id-onb-card" aria-label="Passo 5: Alma e gravação da identidade">
            <header className="id-onb-step-head">
              <p className="rfc7-eyebrow">Passo 5 de 5 · Alma e gravar</p>
              <h3 className="id-onb-heading">
                {committed ? 'Identidade gravada com sucesso' : 'Revise sua alma e grave a identidade'}
              </h3>
              <p className="rfc7-muted-note">
                Cada gravação cria um commit Git reversível em <code>/_alex/identity</code> (sem nunca guardar segredos no repositório).
              </p>
            </header>

            <dl className="id-onb-summary" aria-label="Resumo da identidade">
              <div>
                <dt>Nome</dt>
                <dd>{draft.name}</dd>
              </div>
              <div>
                <dt>Propósito</dt>
                <dd>{draft.tagline}</dd>
              </div>
              <div>
                <dt>Paleta</dt>
                <dd>
                  <span>{paletteLabel}</span>{' '}
                  <span className="rfc7-badge" data-tone={wcag.valid ? 'ok' : 'warn'}>
                    {wcag.valid ? 'AA PASS' : 'AA FAIL'}
                  </span>
                </dd>
              </div>
              <div>
                <dt>Pet vivo</dt>
                <dd>{petLabel}</dd>
              </div>
              <div>
                <dt>Voz</dt>
                <dd>{voiceLabel}</dd>
              </div>
            </dl>

            <label className="id-onb-field" htmlFor={soulId}>
              <span>SOUL.md (persona, tom e princípios portáveis)</span>
              <textarea
                id={soulId}
                rows={4}
                value={draftSoul}
                disabled={folded || saving}
                placeholder="Ex.: Fale em português natural, direto e sereno. Sempre priorize evidências reais antes de agir."
                onChange={(e) => setDraftSoul(e.target.value)}
              />
            </label>

            {headSha && (
              <p className="rfc7-notice" role="status">
                Último commit em /alex/repo: <code>{headSha.slice(0, 8)}</code> · commit #{commitCount}
              </p>
            )}

            {error && (
              <p className="rfc7-error" role="alert">
                {error}
              </p>
            )}

            <footer className="wz-foot">
              <div className="id-onb-foot-links">
                <button
                  type="button"
                  className="link"
                  disabled={folded || saving}
                  onClick={onOpenAdvanced}
                >
                  Editor avançado
                </button>
                {commitCount > 1 && (
                  <>
                    <span className="ssh-start-sep" aria-hidden="true">
                      ·
                    </span>
                    <button
                      type="button"
                      className="link"
                      disabled={folded || saving}
                      onClick={onRevert}
                    >
                      Reverter último commit
                    </button>
                  </>
                )}
              </div>

              <div className="wz-acts">
                <button
                  type="button"
                  className="rfc7-btn-gold"
                  disabled={folded || saving || !wcag.valid}
                  onClick={() =>
                    onCommit({
                      soul: draftSoul,
                      commitMessage: `identity: shape ${draft.name.trim() || 'Alex'} via conversational onboarding`,
                    })
                  }
                >
                  {committed && !saving ? <TickIcon size={13} /> : null}
                  <span>
                    {saving
                      ? 'Gravando…'
                      : committed
                        ? 'Gravar nova revisão'
                        : 'Gravar identidade'}
                  </span>
                  {!saving && <ArrowIcon size={13} />}
                </button>
              </div>
            </footer>
          </section>
        </div>
      </div>
    </div>
  );
}
