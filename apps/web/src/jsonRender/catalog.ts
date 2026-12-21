import { defineCatalog } from '@json-render/core';
import { schema } from '@json-render/react/schema';
import { z } from 'zod';
import { PURPOSE_IDS } from '../data/purposes';
import { SOURCE_IDS } from '../data/sources';
import { ONBOARDING_STEPS } from '../lib/identityOnboarding';
import { TRAINER_LOOP_MODE_IDS } from '../lib/trainerPurpose';

const paletteSeedSchema = z.object({
  bg: z.string(),
  fg: z.string(),
  accent: z.string(),
});

const identityManifestSchema = z.object({
  schema: z.string(),
  name: z.string(),
  tagline: z.string(),
  creator: z.object({ handle: z.string() }),
  night: paletteSeedSchema,
  day: paletteSeedSchema,
  orb: z.tuple([z.string(), z.string()]),
  tui: z.string(),
});

/**
 * Everything Alex may draw inside a chat turn. The runtime streams RFC 6902
 * patches against a flat spec ({ root, elements }); each element's `type` must
 * be one of these components, and each `on.press` one of these actions.
 */
export const catalog = defineCatalog(schema, {
  components: {
    Stack: {
      props: z.object({}),
      slots: ['default'],
      description: 'Vertical container. The root of every turn.',
    },
    OriginPicker: {
      props: z.object({ folded: z.boolean() }),
      slots: ['default'],
      description: 'Holds the start tiles and coming-soon marks. Folds shut once an origin is chosen.',
    },
    Kicker: {
      props: z.object({ label: z.string(), tone: z.enum(['start', 'soon']) }),
      description: 'A small ruled caption over a group.',
    },
    TileRow: {
      props: z.object({ locked: z.boolean() }),
      slots: ['default'],
      description: 'Row of OriginTile. Locked once one is chosen.',
    },
    OriginTile: {
      props: z.object({ name: z.string(), mark: z.string(), chosen: z.boolean() }),
      description: 'A live origin: brand mark and name. Emits press.',
    },
    SoonRow: {
      props: z.object({}),
      slots: ['default'],
      description: 'Row of quiet SoonMark items.',
    },
    SoonMark: {
      props: z.object({ name: z.string(), mark: z.string() }),
      description: 'An origin that is not wired yet. Not interactive.',
    },
    RuntimeReceipt: {
      props: z.object({ label: z.string(), value: z.string(), mark: z.string().nullable(), open: z.boolean() }),
      description: 'One verified line a finished step folds into, e.g. "Origin · KHAL".',
    },
    NextStepHint: {
      props: z.object({ numeral: z.string(), title: z.string(), status: z.string(), note: z.string().nullable(), cta: z.string().nullable() }),
      description: 'Names the next step and its state. With a cta it becomes an invitation that emits press.',
    },
    ActionRow: {
      props: z.object({}),
      slots: ['default'],
      description: 'Row of quiet actions under a turn.',
    },
    LinkAction: {
      props: z.object({ label: z.string() }),
      description: 'A quiet text action. Emits press.',
    },
    PurposeChoices: {
      props: z.object({}),
      slots: ['default'],
      description: 'Row of PurposeChip, offered in chat when no purpose is chosen yet.',
    },
    PurposeChip: {
      props: z.object({ purpose: z.enum(PURPOSE_IDS), label: z.string() }),
      description: 'One purpose as a quiet pill. Emits press.',
    },
    ActionChip: {
      props: z.object({ label: z.string(), done: z.boolean() }),
      description: 'A quiet pill that opens something, e.g. Step II. Dims once taken. Emits press.',
    },

    // Step II · Connect. Live facts come from the host's ConnectContext, never
    // from props: a spec carries the origin, the purpose and source ids only.
    ConnectWizard: {
      props: z.object({
        turn: z.string(),
        origin: z.string(),
        purpose: z.enum(PURPOSE_IDS).nullable(),
        folded: z.boolean(),
        settled: z.enum(['open', 'done', 'skipped']),
      }),
      slots: ['default'],
      description:
        'The Step II card. Stage A: a multi-select grid of its SourceTile children. Stage B: one slide per selected source, ' +
        'sealed into the local vault or skipped. Reports its outcome to the host, then folds shut once settled.',
    },
    SourceTile: {
      props: z.object({ source: z.enum(SOURCE_IDS) }),
      description: 'One connectable data point (Omni, Agno, Postgres, NATS, SSH, GitHub, LangWatch or Linear), toggled for selection.',
    },

    // A live tool call Alex makes on himself. Plugin names, sizes, reasons and
    // timings only: a tool card never carries a credential, a preview or a value.
    ToolCallCard: {
      props: z.object({
        tool: z.string(),
        status: z.enum(['running', 'done', 'error']),
        title: z.string(),
        args: z.object({ plugins: z.array(z.string()), origin: z.string().nullable(), sources: z.array(z.string()) }),
        plugins: z.array(z.object({
          id: z.string(),
          name: z.string(),
          kind: z.enum(['plugin', 'skill']),
          sizeLabel: z.string(),
          reason: z.string(),
          status: z.enum(['active', 'ready']),
          elapsedMs: z.number(),
          detail: z.string(),
        })),
        elapsedMs: z.number().nullable(),
        error: z.string().nullable(),
        collapsed: z.boolean(),
      }),
      description:
        'A tool call drawn in the conversation: running with a pulse, then one ruled row per result (rows stream in through `plugins/-`). ' +
        'Inspect folds open the structured call; it collapses into a one-line receipt once its step is finished.',
    },

    // Beat 1: sandbox-native SSH first card (progressive disclosure).
    SshStartCard: {
      props: z.object({
        turn: z.string(),
        origin: z.string(),
        folded: z.boolean(),
      }),
      description: 'Focused read-only SSH onboarding card with one-click key grant and manual fallback.',
    },

    // Beat 2: First delegated task inline in chat (`task.explore`). Metadata only, zero secret values.
    ExploreTaskCard: {
      props: z.object({
        turn: z.string(),
        target: z.string(),
        hostname: z.string().nullable(),
        status: z.enum(['running', 'done', 'error']),
        depth: z.enum(['standard', 'deep']),
        steps: z.array(z.object({
          id: z.string(),
          label: z.string(),
          status: z.enum(['running', 'done', 'error']),
          detail: z.string(),
          elapsedMs: z.number().optional(),
        })),
        elapsedMs: z.number().nullable(),
        error: z.string().nullable(),
        collapsed: z.boolean(),
      }),
      description: 'Live delegated read-only SSH Explore task streaming real inspection steps inline in chat.',
    },

    // Beat 3: Pick services actually discovered by Explore.
    DiscoveredSelectCard: {
      props: z.object({
        turn: z.string(),
        hostname: z.string(),
        preselected: z.array(z.enum(SOURCE_IDS)),
        folded: z.boolean(),
        settled: z.enum(['open', 'done', 'skipped']),
      }),
      description: 'Multi-select grid populated from live Explore findings, leading into plugin unlock & Vault.',
    },

    // Beat 4: First-time Post-Quantum Alex Vault disclosure & explicit-consent sealing.
    VaultSealCard: {
      props: z.object({
        turn: z.string(),
        hostname: z.string(),
        services: z.array(z.enum(SOURCE_IDS)),
        status: z.enum(['ready', 'sealing', 'done', 'error']),
        sealed: z.array(z.object({
          id: z.string(),
          label: z.string(),
          host: z.string().nullable(),
          refCount: z.number(),
          refs: z.array(z.string()),
          maskedPreviews: z.record(z.string(), z.string()),
        })),
        needsManual: z.array(z.enum(SOURCE_IDS)),
        error: z.string().nullable(),
        folded: z.boolean(),
      }),
      description: 'Post-Quantum Alex Vault disclosure and one-click server-to-vault sealing card (masked receipts only).',
    },

    // Step III: Live zero-PII JSON-stream (`event: progress` + `event: summary`) extraction card.
    ExtractProgressCard: {
      props: z.object({
        jobId: z.string(),
        label: z.string().nullable(),
        progress: z.object({
          jobId: z.string(),
          tier: z.enum(['tier_a_replica_or_snapshot', 'tier_b_courteous_keyset']),
          cursor: z.string(),
          rowsStreamed: z.number(),
          rowsTotalEst: z.number().nullable(),
          cleanWritten: z.number(),
          piiMasked: z.number(),
          canaryBlocked: z.number(),
          headroomPct: z.number(),
          aimdBatchSize: z.number(),
          rateRowsPerSec: z.number(),
          etaSec: z.number().nullable(),
          status: z.enum(['GREEN', 'THROTTLED', 'PAUSED_PROTECTING_VM', 'COMPLETED', 'FAILED']),
        }),
        summary: z.object({
          conversations_found: z.number(),
          unique_leads: z.number(),
          closed_deals: z.number(),
          clean_written: z.number(),
          pii_masked: z.number(),
          canary_blocked: z.number(),
        }).nullable(),
        collapsed: z.boolean(),
      }),
      description: 'Live zero-PII extraction progress & summary card streamed directly from the in-RAM cleaner.',
    },

    // RFC 0008 PR 8C — First-class Diagnostic UI Cards rendered inline via @json-render.
    DiagnosticWaterfallCard: {
      props: z.object({
        turn: z.object({
          seq: z.number().finite().default(0),
          ts_ms: z.number().finite().default(0),
          turn_t0_monotonic_ms: z.number().finite().default(0),
          principal_id: z.string().default(''),
          session_id: z.string().default(''),
          turn_id: z.string(),
          mic_vad: z
            .object({
              start_ms: z.number().finite().nullable().default(null),
              end_ms: z.number().finite().nullable().default(null),
              rms_dbfs: z.number().finite().nullable().optional(),
              snr_db: z.number().finite().nullable().optional(),
              clip_pct: z.number().finite().nullable().optional(),
              echo_gate_drops: z.number().finite().nullable().optional(),
              vad_eos_wait_ms: z.number().finite().nullable().optional(),
              false_barge_ins: z.number().finite().nullable().optional(),
              measurement_source: z.string().nullable().optional(),
            })
            .default({ start_ms: null, end_ms: null }),
          stt: z
            .object({
              start_ms: z.number().finite().nullable().default(null),
              end_ms: z.number().finite().nullable().default(null),
              audio_ms: z.number().finite().nullable().optional(),
              stt_ms: z.number().finite().nullable().optional(),
              http_status: z.number().finite().nullable().optional(),
              retries: z.number().finite().nullable().optional(),
              empty_transcript: z.boolean().nullable().optional(),
              model_alias: z.string().nullable().optional(),
            })
            .default({ start_ms: null, end_ms: null }),
          dataguard: z
            .object({
              start_ms: z.number().finite().nullable().default(null),
              end_ms: z.number().finite().nullable().default(null),
              system1_ms: z.number().finite().nullable().optional(),
              verdict: z.string().nullable().optional(),
              blocked: z.boolean().nullable().optional(),
            })
            .default({ start_ms: null, end_ms: null }),
          llm: z
            .object({
              start_ms: z.number().finite().nullable().default(null),
              end_ms: z.number().finite().nullable().default(null),
              ttft_ms: z.number().finite().nullable().optional(),
              llm_ms: z.number().finite().nullable().optional(),
              decode_tok_s: z.number().finite().nullable().optional(),
              reasoning_tokens: z.number().finite().nullable().optional(),
              kv_hit_rate: z.number().finite().nullable().optional(),
              base_model: z.string().nullable().optional(),
              route_tier: z.string().nullable().optional(),
              http_status: z.number().finite().nullable().optional(),
              retries: z.number().finite().nullable().optional(),
            })
            .default({ start_ms: null, end_ms: null }),
          tts: z
            .object({
              start_ms: z.number().finite().nullable().default(null),
              end_ms: z.number().finite().nullable().default(null),
              tts_ttfb_ms: z.number().finite().nullable().optional(),
              tts_total_ms: z.number().finite().nullable().optional(),
              audio_duration_ms: z.number().finite().nullable().optional(),
              rtf: z.number().finite().nullable().optional(),
              sample_rate_hz: z.number().finite().nullable().optional(),
              model_alias: z.string().nullable().optional(),
              http_status: z.number().finite().nullable().optional(),
              chunks_dropped: z.number().finite().nullable().optional(),
              retries: z.number().finite().nullable().optional(),
            })
            .default({ start_ms: null, end_ms: null }),
          transport: z
            .object({
              ws_rtt_ms: z.number().finite().nullable().optional(),
              playback_underruns: z.number().finite().nullable().optional(),
              reconnects: z.number().finite().nullable().optional(),
            })
            .default({}),
          late_fault: z.boolean().optional(),
          late_fault_code: z.string().nullable().optional(),
        }),
        incident: z
          .object({
            incident_id: z.string(),
            fault_fingerprint: z.string().default(''),
            seq: z.number().finite().default(0),
            ts_ms: z.number().finite().default(0),
            principal_id: z.string().default(''),
            session_id: z.string().default(''),
            turn_id: z.string().nullable().optional(),
            subsystem: z.string().default('voice'),
            primary_code: z.string().default('fault'),
            http_status: z.number().finite().nullable().optional(),
            model_route: z.string().nullable().optional(),
            metrics_summary: z.string().default(''),
            late_fault: z.boolean().default(false),
          })
          .nullable()
          .optional(),
        canDiagnose: z.boolean().optional(),
      }),
      description: 'Six-stage overlapping voice waterfall card with n/a chips and deep diagnosis trigger.',
    },
    DiagnosticRunCard: {
      props: z.object({
        job: z.object({
          id: z.string(),
          kind: z
            .enum([
              'agent.install',
              'pet.studio',
              'voice.train',
              'code.delegate',
              'simworld.eval',
              'diagnose.incident',
            ])
            .default('diagnose.incident'),
          status: z.enum(['queued', 'running', 'succeeded', 'failed', 'cancelled']),
          title: z.string(),
          stage: z.string().nullable().optional(),
          progress_pct: z.number().finite().nullable().optional(),
          external_job_id: z.string().nullable().optional(),
          terminal_id: z.string().nullable().optional(),
          error: z.string().nullable().optional(),
          created_at_ms: z.number().finite().default(0),
          updated_at_ms: z.number().finite().default(0),
          finished_at_ms: z.number().finite().nullable().optional(),
          metadata: z.record(z.string(), z.unknown()).optional(),
        }),
        previewLogLines: z.array(z.string()).optional(),
      }),
      description: 'Autonomous self-diagnose state machine card with embedded themed observe-only terminal.',
    },
    GitHubIssueCard: {
      props: z.object({
        job: z.object({
          id: z.string(),
          kind: z
            .enum([
              'agent.install',
              'pet.studio',
              'voice.train',
              'code.delegate',
              'simworld.eval',
              'diagnose.incident',
            ])
            .default('diagnose.incident'),
          status: z.enum(['queued', 'running', 'succeeded', 'failed', 'cancelled']),
          title: z.string(),
          stage: z.string().nullable().optional(),
          progress_pct: z.number().finite().nullable().optional(),
          external_job_id: z.string().nullable().optional(),
          terminal_id: z.string().nullable().optional(),
          error: z.string().nullable().optional(),
          created_at_ms: z.number().finite().default(0),
          updated_at_ms: z.number().finite().default(0),
          finished_at_ms: z.number().finite().nullable().optional(),
          metadata: z.record(z.string(), z.unknown()).optional(),
        }),
        initialApprovalPreview: z
          .object({
            job_id: z.string(),
            incident_id: z.string(),
            fault_fingerprint: z.string(),
            approval_token: z.string(),
            payload_sha256: z.string(),
            target_repo: z.string(),
            target_repo_class: z.enum(['harness', 'agent_repo']),
            operation: z.string(),
            sanitized_title: z.string(),
            sanitized_body: z.string(),
            has_proposed_diff: z.boolean(),
            expires_at_ms: z.number().finite(),
          })
          .nullable()
          .optional(),
      }),
      description: 'Host-controlled GitHub issue dispatch preview card (preview-only inline; Owner approval via Jobs drawer).',
    },

    // Conversational Identity Onboarding (Her-style self-tuning inline cards)
    OnboardingChecklistCard: {
      props: z.object({
        turn: z.string(),
        activeStep: z.enum(ONBOARDING_STEPS),
        steps: z.array(
          z.object({
            id: z.enum(ONBOARDING_STEPS),
            label: z.string(),
            status: z.enum(['pending', 'active', 'done']),
            summary: z.string().nullable(),
          }),
        ),
        identityName: z.string(),
        commitCount: z.number().finite(),
        headSha: z.string().nullable(),
        saving: z.boolean(),
        folded: z.boolean(),
      }),
      description: 'Live conversational self-tuning checklist with milestones, checkmarks, and direct step jump.',
    },
    IdentityNameCard: {
      props: z.object({
        turn: z.string(),
        name: z.string(),
        tagline: z.string(),
        creatorHandle: z.string(),
        saving: z.boolean(),
        error: z.string().nullable(),
        folded: z.boolean(),
      }),
      description: 'Inline card for tuning Alex name, tagline, creator handle, and quick identity presets.',
    },
    IdentityPaletteCard: {
      props: z.object({
        turn: z.string(),
        selectedPaletteId: z.string().nullable(),
        draft: identityManifestSchema,
        saving: z.boolean(),
        error: z.string().nullable(),
        folded: z.boolean(),
      }),
      description: 'Inline card for picking WCAG 2.2 AA curated palettes with live theme & orb preview.',
    },
    IdentityPetCard: {
      props: z.object({
        turn: z.string(),
        selectedPetId: z.string(),
        customBrief: z.string(),
        saving: z.boolean(),
        error: z.string().nullable(),
        folded: z.boolean(),
      }),
      description: 'Inline card for picking a Living Pet preset or queueing a custom Pet Studio job.',
    },
    IdentityVoiceCard: {
      props: z.object({
        turn: z.string(),
        voiceMode: z.enum(['default', 'studio']),
        provider: z.string(),
        sampleRateHz: z.number().finite(),
        hasAdapter: z.boolean(),
        saving: z.boolean(),
        error: z.string().nullable(),
        folded: z.boolean(),
      }),
      description: 'Inline card for selecting Default Alex Voice (VoxCPM2 48 kHz) or launching the Voice Studio.',
    },
    IdentityCommitCard: {
      props: z.object({
        turn: z.string(),
        draft: identityManifestSchema,
        soul: z.string(),
        paletteLabel: z.string(),
        petLabel: z.string(),
        voiceLabel: z.string(),
        commitCount: z.number().finite(),
        headSha: z.string().nullable(),
        saving: z.boolean(),
        committed: z.boolean(),
        error: z.string().nullable(),
        folded: z.boolean(),
      }),
      description: 'Inline card for editing SOUL.md and committing identity via PUT /_alex/identity.',
    },

    // Smart Generative UI Cards (streamable via ```json-render, ```spec, ```card, ```metrics)
    StatusBadge: {
      props: z.object({
        label: z.string(),
        tone: z.enum(['ok', 'warn', 'error', 'info', 'neutral']).optional(),
      }),
      description: 'Crisp WCAG 2.2 AA semantic status badge pill.',
    },
    SectionDivider: {
      props: z.object({
        label: z.string().nullable().optional(),
      }),
      description: 'Clean editorial hairline section divider with optional centered kicker label.',
    },
    MetricGridCard: {
      props: z.object({
        title: z.string().nullable().optional(),
        subtitle: z.string().nullable().optional(),
        status: z.enum(['ok', 'warn', 'error', 'info', 'neutral']).optional(),
        badge: z.string().nullable().optional(),
        items: z
          .array(
            z.object({
              label: z.string(),
              value: z.string(),
              unit: z.string().nullable().optional(),
              delta: z.string().nullable().optional(),
              tone: z.enum(['ok', 'warn', 'error', 'info', 'neutral']).optional(),
            }),
          )
          .default([]),
      }),
      description: 'Live streaming key-value metric grid card in Alexandria Night/Day styling.',
    },
    InfoCard: {
      props: z.object({
        title: z.string(),
        eyebrow: z.string().nullable().optional(),
        subtitle: z.string().nullable().optional(),
        tone: z.enum(['neutral', 'note', 'tip', 'important', 'warning', 'caution']).optional(),
        badge: z.string().nullable().optional(),
        body: z.string().nullable().optional(),
        fields: z
          .array(
            z.object({
              label: z.string(),
              value: z.string(),
              tone: z.enum(['ok', 'warn', 'error', 'info', 'neutral']).optional(),
            }),
          )
          .optional(),
        items: z
          .array(
            z.object({
              label: z.string(),
              done: z.boolean().optional(),
              detail: z.string().nullable().optional(),
            }),
          )
          .optional(),
      }),
      description: 'Tactile Alexandria structured info, status, and checklist summary card.',
    },
    // Declarative repo-backed Generative UI Cards (`alex.card.v1`)
    DynamicCard: {
      props: z.object({
        templateId: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,47}$/),
        data: z.record(z.string(), z.unknown()).optional(),
        title: z.string().nullable().optional(),
        tone: z.enum(['neutral', 'info', 'success', 'warning', 'danger']).nullable().optional(),
        compact: z.boolean().optional(),
      }),
      description:
        'Declarative repo-backed Generative UI card (`alex.card.v1`) rendered from built-in defaults or `.alex/cards/<id>.json`.',
    },
    TrainerSetupCard: {
      props: z.object({
        turn: z.string(),
        pluginSlug: z.string(),
        customPluginSlug: z.string(),
        loopMode: z.enum(TRAINER_LOOP_MODE_IDS),
        settled: z.enum(['open', 'confirmed']),
        folded: z.boolean(),
      }),
      description: 'Her-style conversational Trainer setup card for selecting target plugin/specialist and training loop mode.',
    },
    SettingControlCard: {
      props: z.object({
        turn: z.string(),
        settingId: z.string(),
        folded: z.boolean(),
      }),
      description: 'Her-style inline control card rendered dynamically from any alex.setting.v1 ontology definition.',
    },
    SettingsOverviewCard: {
      props: z.object({
        turn: z.string(),
        folded: z.boolean(),
      }),
      description: 'Conversational settings overview card summoned by asking or Cmd/Ctrl+, (zero permanent UI chrome).',
    },
  },
  actions: {
    choosePurpose: {
      params: z.object({ purpose: z.enum(PURPOSE_IDS) }),
      description: 'Choose the role Alex grows into.',
    },
    chooseOrigin: {
      params: z.object({ turn: z.string(), purpose: z.enum(PURPOSE_IDS), origin: z.string() }),
      description: 'Choose where Alex starts for the given purpose.',
    },
    startOver: {
      params: z.object({}),
      description: 'Clear the conversation and return to the index.',
    },
    openConnect: {
      params: z.object({ from: z.string() }),
      description: 'Open Act II · Connect (or edit connections). `from` is the turn whose invitation was taken, or empty.',
    },
    runExplore: {
      params: z.object({ from: z.string().optional() }),
      description: 'Run a live read-only SSH Explore task against the connected host.',
    },
    openAdvancedIdentity: {
      params: z.object({ beat: z.union([z.literal(1), z.literal(2), z.literal(3)]).optional() }),
      description: 'Open MetamorphosisModal as the secondary advanced identity editor.',
    },
    reopenTrainerSetup: {
      params: z.object({}),
      description: 'Open the Trainer setup card to adjust target plugin or training loop mode.',
    },
    openSettingsOverview: {
      params: z.object({}),
      description: 'Open the inline dynamic settings overview card in chat.',
    },
  },
});

export type AlexCatalog = typeof catalog;
