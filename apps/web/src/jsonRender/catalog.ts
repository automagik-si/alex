import { defineCatalog } from '@json-render/core';
import { schema } from '@json-render/react/schema';
import { z } from 'zod';
import { PURPOSE_IDS } from '../data/purposes';
import { SOURCE_IDS } from '../data/sources';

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
        turn: z
          .object({
            turn_id: z.string(),
            seq: z.number().optional(),
            ts_ms: z.number().optional(),
            turn_t0_monotonic_ms: z.number().optional(),
            principal_id: z.string().optional(),
            session_id: z.string().optional(),
            mic_vad: z.record(z.string(), z.any()).optional(),
            stt: z.record(z.string(), z.any()).optional(),
            dataguard: z.record(z.string(), z.any()).optional(),
            llm: z.record(z.string(), z.any()).optional(),
            tts: z.record(z.string(), z.any()).optional(),
            transport: z.record(z.string(), z.any()).optional(),
            late_fault: z.boolean().optional(),
            late_fault_code: z.string().nullable().optional(),
          })
          .passthrough(),
        incident: z
          .object({
            incident_id: z.string(),
            fault_fingerprint: z.string().optional(),
            subsystem: z.string().optional(),
            primary_code: z.string().optional(),
          })
          .passthrough()
          .nullable()
          .optional(),
        canDiagnose: z.boolean().optional(),
      }),
      description: 'Six-stage overlapping voice waterfall card with n/a chips and deep diagnosis trigger.',
    },
    DiagnosticRunCard: {
      props: z.object({
        job: z
          .object({
            id: z.string(),
            title: z.string(),
            status: z.enum(['queued', 'running', 'succeeded', 'failed', 'cancelled']),
            created_at_ms: z.number().optional(),
            updated_at_ms: z.number().optional(),
            metadata: z.record(z.string(), z.any()).optional(),
          })
          .passthrough(),
        previewLogLines: z.array(z.string()).optional(),
      }),
      description: 'Autonomous self-diagnose state machine card with embedded themed observe-only terminal.',
    },
    GitHubIssueCard: {
      props: z.object({
        job: z
          .object({
            id: z.string(),
            title: z.string(),
            status: z.enum(['queued', 'running', 'succeeded', 'failed', 'cancelled']),
            metadata: z.record(z.string(), z.any()).optional(),
          })
          .passthrough(),
        initialApprovalPreview: z.any().nullable().optional(),
      }),
      description: 'Host-controlled GitHub issue dispatch preview card (preview-only inline; Owner approval via Jobs drawer).',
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
  },
});

export type AlexCatalog = typeof catalog;
