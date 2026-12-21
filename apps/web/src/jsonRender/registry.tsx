import { defineRegistry } from '@json-render/react';
import { ConnectWizardView, SourceTileView, type WizardOutcome } from '../components/ConnectWizard';
import { DiagnosticRunCard } from '../components/diagnostics/DiagnosticRunCard';
import { DiagnosticWaterfallCard } from '../components/diagnostics/DiagnosticWaterfallCard';
import { GitHubIssueCard } from '../components/diagnostics/GitHubIssueCard';
import { DiscoveredSelectCardView } from '../components/DiscoveredSelectCard';
import { DynamicCardView, type DynamicCardActionPayload } from '../components/DynamicCardView';
import { ExploreTaskCardView } from '../components/ExploreTaskCard';
import { ExtractProgressCardView } from '../components/ExtractProgressCard';
import {
  InfoCardView,
  MetricGridCardView,
  SectionDividerView,
  StatusBadgeView,
} from '../components/GenerativeCards';
import { ArrowIcon } from '../components/icons';
import {
  IdentityCommitCardView,
  IdentityNameCardView,
  IdentityPaletteCardView,
  IdentityPetCardView,
  IdentityVoiceCardView,
  OnboardingChecklistCardView,
} from '../components/IdentityOnboardingCards';
import { Mark } from '../components/Mark';
import { SettingControlCardView, SettingsOverviewCardView } from '../components/SettingsCards';
import { SshStartCardView } from '../components/SshStartCard';
import { ToolCallCardView } from '../components/ToolCallCard';
import { TrainerSetupCardView } from '../components/TrainerSetupCard';
import { VaultSealCardView } from '../components/VaultSealCard';
import type { PurposeId } from '../data/purposes';
import type { SourceId } from '../data/sources';
import type { OnboardingStepId } from '../lib/identityOnboarding';
import type { TrainerLoopMode } from '../lib/trainerPurpose';
import { catalog } from './catalog';

/** What the host app does when a streamed element emits an action. */
export interface AlexActions {
  choosePurpose: (params: { purpose: PurposeId }) => void;
  chooseOrigin: (params: { turn: string; purpose: PurposeId; origin: string }) => void;
  startOver: () => void;
  openConnect: (params: { from: string }) => void;
  runExplore: (params?: { target?: string; depth?: 'standard' | 'deep'; turn?: string }) => void;
  finishConnect: (params: { turn: string } & WizardOutcome) => void;
  tunePlugins: (params: { turn: string; sources: SourceId[] }) => Promise<void>;
  /** Beat 1 -> Beat 2: start SSH connect + delegated Explore from SshStartCard. */
  startSshExplore: (params: { turn: string; target: string }) => void;
  /** Beat 3 -> Beat 4: user picked discovered services -> unlock plugins + reveal VaultSealCard. */
  confirmDiscovered: (params: { turn: string; services: SourceId[] }) => void;
  /** Beat 4: explicit user consent on VaultSealCard -> seal selected services into alex-vault. */
  sealIntoVault: (params: { turn: string; services: SourceId[] }) => void;
  /** Fallback to slidy manual ConnectWizard (all or remaining services). */
  openManualWizard: (params: { turn?: string; origin?: string; preselected?: SourceId[] }) => void;
  /** Skip progressive Connect card cleanly. */
  skipConnectCard: (params: { turn: string }) => void;
  /** Conversational identity onboarding actions. */
  selectOnboardingStep: (params: { turn: string; step: OnboardingStepId }) => void;
  applyOnboardingName: (params: { turn: string; name: string; tagline: string; creatorHandle: string }) => void;
  previewOnboardingPalette: (params: { paletteId: string }) => void;
  applyOnboardingPalette: (params: { turn: string; paletteId: string }) => void;
  applyOnboardingPet: (params: { turn: string; petId: string; customBrief: string }) => void;
  applyOnboardingVoice: (params: { turn: string; mode: 'default' | 'studio' }) => void;
  commitOnboardingIdentity: (params: { turn: string; soul: string; commitMessage: string }) => void;
  revertOnboardingIdentity: (params: { turn: string }) => void;
  skipOnboardingStep: (params: { turn: string; step: OnboardingStepId }) => void;
  openAdvancedIdentity: (params?: { beat?: 1 | 2 | 3 }) => void;
  /** Declarative `alex.card.v1` card action callback (e.g. submit prompt template to chat). */
  triggerCardAction?: (params: DynamicCardActionPayload) => void;
  /** Trainer purpose setup card actions. */
  updateTrainerDraft: (params: { turn: string; pluginSlug: string; loopMode: TrainerLoopMode }) => void;
  confirmTrainerSetup: (params: { turn: string; pluginSlug: string; loopMode: TrainerLoopMode }) => void;
  reopenTrainerSetup: () => void;
  /** Dynamic Settings Ontology inline actions. */
  openSettingsOverview: () => void;
  openSettingControl: (params: { settingId: string }) => void;
  updateSettingValue: (params: { settingId: string; value: unknown }) => void;
  revertSettingValue: (params: { settingId: string }) => void;
  requestForgeSetting: () => void;
}

const Tick = () => (
  <svg className="tick" viewBox="0 0 13 13" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M2.5 6.9l2.6 2.6 5.4-5.9" />
  </svg>
);

/**
 * The React side of the catalog. Elements are keyed by the renderer: an `add`
 * patch mounts a component once and later `replace` patches update that same
 * instance, so CSS transitions (the fold, the receipt) run on live nodes.
 * Stateful elements return a real component, so their hooks belong to it.
 */
export function createAlexRegistry(actions: AlexActions) {
  return defineRegistry(catalog, {
    components: {
      Stack: ({ children }) => <div className="jr-stack">{children}</div>,

      OriginPicker: ({ props, children }) => (
        <div className={props.folded ? 'fold is-closed' : 'fold'} inert={props.folded}>
          <div className="fold-in">
            <div className="fold-pad">
              <section className="picker" aria-label="Onde começar">{children}</section>
            </div>
          </div>
        </div>
      ),

      Kicker: ({ props }) => <p className={props.tone === 'soon' ? 'kicker is-soon jr-in' : 'kicker jr-in'}>{props.label}</p>,

      TileRow: ({ props, children }) => <div className={props.locked ? 'tiles is-locked' : 'tiles'}>{children}</div>,

      OriginTile: ({ props, emit }) => (
        <button type="button" className={props.chosen ? 'tile is-chosen jr-in' : 'tile jr-in'} aria-pressed={props.chosen} onClick={() => emit('press')}>
          <Mark id={props.mark} />
          <span className="tile-name">{props.name}</span>
          <ArrowIcon />
        </button>
      ),

      SoonRow: ({ children }) => <ul className="soon">{children}</ul>,

      SoonMark: ({ props }) => (
        <li className="jr-in" title={`${props.name} · em breve`}>
          <Mark id={props.mark} />
          <span>{props.name}</span>
        </li>
      ),

      RuntimeReceipt: ({ props }) => (
        <p className={props.open ? 'receipt is-open' : 'receipt'}>
          <span>
            <Tick />
            {props.label}
            <i className="sep" aria-hidden="true">·</i>
            {props.mark ? <Mark id={props.mark} /> : null}
            <b>{props.value}</b>
          </span>
        </p>
      ),

      NextStepHint: ({ props, emit }) => (
        <div className={props.cta ? 'next is-invite jr-in' : 'next jr-in'}>
          <span className="next-n">{props.numeral}</span>
          <span className="next-t">{props.title}</span>
          {props.cta ? (
            <button type="button" className="next-go" onClick={() => emit('press')}>
              <span>{props.cta}</span>
              <ArrowIcon />
            </button>
          ) : (
            <span className="next-s"><i aria-hidden="true" />{props.status}</span>
          )}
          {props.note && <span className="next-note">{props.note}</span>}
        </div>
      ),

      ActionRow: ({ children }) => <div className="jr-row jr-in">{children}</div>,

      LinkAction: ({ props, emit }) => (
        <button type="button" className="link" onClick={() => emit('press')}>{props.label}</button>
      ),

      PurposeChoices: ({ children }) => <div className="choices" role="group" aria-label="Escolha um propósito">{children}</div>,

      PurposeChip: ({ props, emit }) => (
        <button type="button" className="chip jr-in" onClick={() => emit('press')}>
          <i className="seed" aria-hidden="true" />
          <span>{props.label}</span>
          <ArrowIcon />
        </button>
      ),

      ActionChip: ({ props, emit }) => (
        <button type="button" className={props.done ? 'chip jr-in is-done' : 'chip jr-in'} disabled={props.done} onClick={() => emit('press')}>
          <i className="seed" aria-hidden="true" />
          <span>{props.label}</span>
          <ArrowIcon />
        </button>
      ),

      ConnectWizard: ({ props, children }) => (
        <ConnectWizardView
          origin={props.origin}
          purpose={props.purpose}
          folded={props.folded}
          settled={props.settled}
          onBegin={(sources) => actions.tunePlugins({ turn: props.turn, sources })}
          onFinish={(outcome) => actions.finishConnect({ turn: props.turn, ...outcome })}
        >
          {children}
        </ConnectWizardView>
      ),

      SourceTile: ({ props }) => <SourceTileView id={props.source} />,

      ToolCallCard: ({ props }) => <ToolCallCardView {...props} />,

      SshStartCard: ({ props }) => (
        <SshStartCardView
          turn={props.turn}
          origin={props.origin}
          folded={props.folded}
          onExplore={(target) => actions.startSshExplore({ turn: props.turn, target })}
          onManual={() => actions.openManualWizard({ turn: props.turn, origin: props.origin })}
          onSkip={() => actions.skipConnectCard({ turn: props.turn })}
        />
      ),

      ExploreTaskCard: ({ props }) => (
        <ExploreTaskCardView
          {...props}
          onDigDeeper={() => actions.runExplore({ target: props.target, depth: 'deep', turn: props.turn })}
        />
      ),

      DiscoveredSelectCard: ({ props }) => (
        <DiscoveredSelectCardView
          turn={props.turn}
          hostname={props.hostname}
          preselected={props.preselected}
          folded={props.folded}
          settled={props.settled}
          onContinue={(services) => actions.confirmDiscovered({ turn: props.turn, services })}
          onReExplore={() => actions.runExplore({ depth: 'standard' })}
          onAddManual={() => actions.openManualWizard({ turn: props.turn })}
          onSkip={() => actions.skipConnectCard({ turn: props.turn })}
        />
      ),

      VaultSealCard: ({ props }) => (
        <VaultSealCardView
          turn={props.turn}
          hostname={props.hostname}
          services={props.services}
          status={props.status}
          sealed={props.sealed}
          needsManual={props.needsManual}
          error={props.error}
          folded={props.folded}
          onSeal={() => actions.sealIntoVault({ turn: props.turn, services: props.services })}
          onManual={(services) => actions.openManualWizard({ turn: props.turn, preselected: services })}
        />
      ),

      ExtractProgressCard: ({ props }) => <ExtractProgressCardView {...props} />,

      DiagnosticWaterfallCard: ({ props }) => {
        const parsed = catalog.data.components.DiagnosticWaterfallCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <DiagnosticWaterfallCard
            turn={parsed.data.turn}
            incident={parsed.data.incident ?? null}
            canDiagnose={Boolean(parsed.data.canDiagnose)}
          />
        );
      },

      DiagnosticRunCard: ({ props }) => {
        const parsed = catalog.data.components.DiagnosticRunCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <DiagnosticRunCard
            job={parsed.data.job}
            previewLogLines={parsed.data.previewLogLines}
          />
        );
      },

      GitHubIssueCard: ({ props }) => {
        const parsed = catalog.data.components.GitHubIssueCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <GitHubIssueCard
            job={parsed.data.job}
            allowApprove={false}
            initialApprovalPreview={parsed.data.initialApprovalPreview ?? null}
          />
        );
      },

      OnboardingChecklistCard: ({ props }) => {
        const parsed = catalog.data.components.OnboardingChecklistCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <OnboardingChecklistCardView
            {...parsed.data}
            onSelectStep={(step) => actions.selectOnboardingStep({ turn: parsed.data.turn, step })}
            onOpenAdvanced={(beat) => actions.openAdvancedIdentity({ beat })}
          />
        );
      },

      IdentityNameCard: ({ props }) => {
        const parsed = catalog.data.components.IdentityNameCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <IdentityNameCardView
            {...parsed.data}
            onApply={(payload) => actions.applyOnboardingName({ turn: parsed.data.turn, ...payload })}
            onSkip={() => actions.skipOnboardingStep({ turn: parsed.data.turn, step: 'identity' })}
          />
        );
      },

      IdentityPaletteCard: ({ props }) => {
        const parsed = catalog.data.components.IdentityPaletteCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <IdentityPaletteCardView
            {...parsed.data}
            onPreviewPalette={(paletteId) => actions.previewOnboardingPalette({ paletteId })}
            onApplyPalette={(paletteId) => actions.applyOnboardingPalette({ turn: parsed.data.turn, paletteId })}
            onSkip={() => actions.skipOnboardingStep({ turn: parsed.data.turn, step: 'palette' })}
          />
        );
      },

      IdentityPetCard: ({ props }) => {
        const parsed = catalog.data.components.IdentityPetCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <IdentityPetCardView
            {...parsed.data}
            onApplyPet={(payload) => actions.applyOnboardingPet({ turn: parsed.data.turn, ...payload })}
            onSkip={() => actions.skipOnboardingStep({ turn: parsed.data.turn, step: 'pet' })}
          />
        );
      },

      IdentityVoiceCard: ({ props }) => {
        const parsed = catalog.data.components.IdentityVoiceCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <IdentityVoiceCardView
            {...parsed.data}
            onApplyVoice={(mode) => actions.applyOnboardingVoice({ turn: parsed.data.turn, mode })}
            onOpenVoiceStudio={() => actions.openAdvancedIdentity({ beat: 3 })}
            onSkip={() => actions.skipOnboardingStep({ turn: parsed.data.turn, step: 'voice' })}
          />
        );
      },

      IdentityCommitCard: ({ props }) => {
        const parsed = catalog.data.components.IdentityCommitCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <IdentityCommitCardView
            {...parsed.data}
            onCommit={(payload) => actions.commitOnboardingIdentity({ turn: parsed.data.turn, ...payload })}
            onRevert={() => actions.revertOnboardingIdentity({ turn: parsed.data.turn })}
            onOpenAdvanced={() => actions.openAdvancedIdentity({ beat: 1 })}
          />
        );
      },

      StatusBadge: ({ props }) => {
        const parsed = catalog.data.components.StatusBadge.props.safeParse(props);
        if (!parsed.success) return null;
        return <StatusBadgeView {...parsed.data} />;
      },

      SectionDivider: ({ props }) => {
        const parsed = catalog.data.components.SectionDivider.props.safeParse(props);
        if (!parsed.success) return null;
        return <SectionDividerView {...parsed.data} />;
      },

      MetricGridCard: ({ props, loading }) => {
        const parsed = catalog.data.components.MetricGridCard.props.safeParse(props);
        if (!parsed.success) return null;
        return <MetricGridCardView {...parsed.data} streaming={Boolean(loading)} />;
      },

      InfoCard: ({ props, loading }) => {
        const parsed = catalog.data.components.InfoCard.props.safeParse(props);
        if (!parsed.success) return null;
        return <InfoCardView {...parsed.data} streaming={Boolean(loading)} />;
      },

      DynamicCard: ({ props }) => {
        const parsed = catalog.data.components.DynamicCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <DynamicCardView
            templateId={parsed.data.templateId}
            data={parsed.data.data}
            titleOverride={parsed.data.title ?? null}
            toneOverride={parsed.data.tone ?? null}
            compact={Boolean(parsed.data.compact)}
            onAction={(payload) => actions.triggerCardAction?.(payload)}
          />
        );
      },

      TrainerSetupCard: ({ props }) => {
        const parsed = catalog.data.components.TrainerSetupCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <TrainerSetupCardView
            {...parsed.data}
            onChangeDraft={(payload) => actions.updateTrainerDraft({ turn: parsed.data.turn, ...payload })}
            onConfirm={(payload) => actions.confirmTrainerSetup({ turn: parsed.data.turn, ...payload })}
          />
        );
      },

      SettingControlCard: ({ props }) => {
        const parsed = catalog.data.components.SettingControlCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <SettingControlCardView
            {...parsed.data}
            onChangeValue={(settingId, value) => actions.updateSettingValue({ settingId, value })}
            onRevert={(settingId) => actions.revertSettingValue({ settingId })}
            onOpenOverview={() => actions.openSettingsOverview()}
          />
        );
      },

      SettingsOverviewCard: ({ props }) => {
        const parsed = catalog.data.components.SettingsOverviewCard.props.safeParse(props);
        if (!parsed.success) return null;
        return (
          <SettingsOverviewCardView
            {...parsed.data}
            onSelectSetting={(settingId) => actions.openSettingControl({ settingId })}
            onRequestForge={() => actions.requestForgeSetting()}
          />
        );
      },
    },
    actions: {
      choosePurpose: async (params) => { if (params) actions.choosePurpose(params); },
      chooseOrigin: async (params) => { if (params) actions.chooseOrigin(params); },
      startOver: async () => { actions.startOver(); },
      openConnect: async (params) => { actions.openConnect({ from: params?.from ?? '' }); },
      runExplore: async () => { actions.runExplore({ depth: 'standard' }); },
      openAdvancedIdentity: async (params) => { actions.openAdvancedIdentity(params ?? {}); },
      reopenTrainerSetup: async () => { actions.reopenTrainerSetup(); },
      openSettingsOverview: async () => { actions.openSettingsOverview(); },
    },
  });
}
