import { describe, expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { DiagnosticRunCard } from '../src/components/diagnostics/DiagnosticRunCard';
import { DiagnosticWaterfallCard } from '../src/components/diagnostics/DiagnosticWaterfallCard';
import {
  applyApprovalPreviewFetchResult,
  createResetIssueCardPreviewState,
  GitHubIssueCard,
} from '../src/components/diagnostics/GitHubIssueCard';
import {
  applyFlightEvent,
  applyFlightSnapshot,
  applyJobEvent,
  applyJobsSnapshot,
  computeWaterfallLayout,
  createDiagnosticsState,
  deriveDiagnosePhase,
  markDiagnosticsDisconnected,
  recoverDiagnosticsAfterDisconnect,
  type ApprovalPreview,
  type IncidentSnapshot,
  type VoiceTurnRecord,
} from '../src/lib/diagnoseApi';
import type { AlexJob } from '../src/lib/identityApi';

function mkVoiceTurn(overrides: Partial<VoiceTurnRecord> = {}): VoiceTurnRecord {
  return {
    seq: 10,
    ts_ms: 1_765_000_000_000,
    turn_t0_monotonic_ms: 1000,
    principal_id: 'owner:primary',
    session_id: 'sess:main',
    turn_id: 'vt_overlap_01',
    mic_vad: {
      start_ms: 0,
      end_ms: 420,
      rms_dbfs: -21.4,
      echo_gate_drops: 0,
      measurement_source: 'server',
    },
    stt: {
      start_ms: 420,
      end_ms: 710,
      audio_ms: 420,
      stt_ms: 290,
      http_status: 200,
      retries: 0,
    },
    // Intentionally unmeasured DataGuard stage -> MUST render explicit `n/a`, never synthetic 0 ms!
    dataguard: {
      start_ms: null,
      end_ms: null,
      system1_ms: null,
      verdict: null,
      blocked: null,
    },
    // Overlapping LLM (710..1850) and TTS (1250..2100)!
    llm: {
      start_ms: 710,
      end_ms: 1850,
      ttft_ms: 540,
      llm_ms: 1140,
      decode_tok_s: 68.4,
      kv_hit_rate: 0.92,
      http_status: 200,
      retries: 0,
    },
    tts: {
      start_ms: 1250,
      end_ms: 2100,
      tts_ttfb_ms: 310,
      tts_total_ms: 850,
      rtf: 0.31,
      http_status: 200,
      retries: 0,
    },
    transport: {
      ws_rtt_ms: 42,
      playback_underruns: 0,
    },
    ...overrides,
  };
}

function mkDiagnoseJob(overrides: Partial<AlexJob> = {}): AlexJob {
  return {
    id: 'job-diag-01',
    kind: 'diagnose.incident',
    status: 'running',
    title: 'Diagnose voice (tts_http_error)',
    stage: 'Analyzing (codex)',
    progress_pct: 40,
    external_job_id: 'inc-7f3a',
    terminal_id: 'term-diag-01',
    created_at_ms: 1_765_000_000_000,
    updated_at_ms: 1_765_000_015_000,
    metadata: {
      incident_id: 'inc-7f3a',
      fault_fingerprint: 'a1b2c3d4e5f6',
      engine: 'codex',
      mode: 'confirm',
      observe_only: true,
      max_wall_s: 120,
    },
    ...overrides,
  };
}

describe('RFC 0008 PR 8C — Diagnostic state machine, replay cursors & UI cards', () => {
  test('state machine maps all 7 explicit RFC 0008 outcomes cleanly', () => {
    const cases: Array<{ job: AlexJob; expectedOutcome: string; expectedTerminal: boolean }> = [
      {
        job: mkDiagnoseJob({ status: 'running', stage: 'Awaiting approval', metadata: { outcome: 'awaiting_approval', engine: 'claude' } }),
        expectedOutcome: 'awaiting_approval',
        expectedTerminal: false,
      },
      {
        job: mkDiagnoseJob({ status: 'succeeded', metadata: { outcome: 'completed', local_only: false } }),
        expectedOutcome: 'completed',
        expectedTerminal: true,
      },
      {
        job: mkDiagnoseJob({ status: 'cancelled', metadata: { outcome: 'cancelled' } }),
        expectedOutcome: 'cancelled',
        expectedTerminal: true,
      },
      {
        job: mkDiagnoseJob({ status: 'failed', metadata: { outcome: 'timed_out' } }),
        expectedOutcome: 'timed_out',
        expectedTerminal: true,
      },
      {
        job: mkDiagnoseJob({ status: 'failed', metadata: { outcome: 'privacy_blocked' } }),
        expectedOutcome: 'privacy_blocked',
        expectedTerminal: true,
      },
      {
        job: mkDiagnoseJob({ status: 'failed', metadata: { outcome: 'approval_expired' } }),
        expectedOutcome: 'approval_expired',
        expectedTerminal: true,
      },
      {
        job: mkDiagnoseJob({ status: 'failed', metadata: { outcome: 'publish_failed' } }),
        expectedOutcome: 'publish_failed',
        expectedTerminal: true,
      },
    ];

    for (const c of cases) {
      const phase = deriveDiagnosePhase(c.job);
      expect(phase.outcome).toBe(c.expectedOutcome as any);
      expect(phase.isTerminal).toBe(c.expectedTerminal);
    }
  });

  test('replay-cursor dedup ignores stale/duplicate SSE frames and recovers cleanly after disconnect', () => {
    let state = createDiagnosticsState();
    const t1 = mkVoiceTurn({ seq: 5, turn_id: 'vt_turn_1' });
    const t2 = mkVoiceTurn({ seq: 8, turn_id: 'vt_turn_2' });

    state = applyFlightSnapshot(state, {
      snapshot_max_incident_seq: 8,
      voice_turns: [t2, t1],
      incidents: [],
    });
    expect(state.lastFlightSeq).toBe(8);
    expect(state.voiceTurns.length).toBe(2);

    // Stale replay (seq <= 8) MUST be ignored!
    const afterStale = applyFlightEvent(state, {
      seq: 7,
      ts_ms: 1_765_000_001_000,
      event: 'voice.turn',
      payload: { turn: mkVoiceTurn({ seq: 7, turn_id: 'vt_stale_ghost' }) },
    });
    expect(afterStale.voiceTurns.some((v) => v.turn_id === 'vt_stale_ghost')).toBe(false);
    expect(afterStale.lastFlightSeq).toBe(8);

    // Simulate SSE disconnect -> snapshot recovery -> live `fault.late` event (seq 12)
    state = markDiagnosticsDisconnected(state);
    expect(state.connected).toBe(false);
    expect(state.disconnectedCount).toBe(1);

    const jobA = mkDiagnoseJob({ id: 'job-a', status: 'running' });
    state = recoverDiagnosticsAfterDisconnect(
      state,
      { snapshot_max_incident_seq: 10, voice_turns: [t2, t1], incidents: [] },
      { seq: 4, jobs: [jobA], reconciled_on_boot: 0 },
    );
    expect(state.connected).toBe(true);
    expect(state.lastFlightSeq).toBe(10);
    expect(state.lastJobSeq).toBe(4);
    expect(state.diagnoseJobs.length).toBe(1);

    // Duplicate job seq (<= 4) ignored; newer seq 5 updates cleanly.
    state = applyJobEvent(state, {
      seq: 4,
      event: 'job.updated',
      ts_utc_ms: 1_765_000_020_000,
      job: mkDiagnoseJob({ id: 'job-a', status: 'cancelled' }),
    });
    expect(state.diagnoseJobs[0].status).toBe('running');

    state = applyJobEvent(state, {
      seq: 5,
      event: 'job.updated',
      ts_utc_ms: 1_765_000_025_000,
      job: mkDiagnoseJob({ id: 'job-a', status: 'succeeded', metadata: { outcome: 'completed' } }),
    });
    expect(state.diagnoseJobs[0].status).toBe('succeeded');

    // Late post-turn playback fault updates ONLY matching turn `vt_turn_2` without touching `vt_turn_1`!
    const lateInc: IncidentSnapshot = {
      incident_id: 'inc-late-2',
      fault_fingerprint: 'fp-late-2',
      seq: 12,
      ts_ms: 1_765_000_030_000,
      principal_id: 'owner:primary',
      session_id: 'sess:main',
      turn_id: 'vt_turn_2',
      subsystem: 'voice',
      primary_code: 'playback_underruns',
      metrics_summary: 'underruns=3',
      late_fault: true,
    };
    state = applyFlightEvent(state, {
      seq: 12,
      ts_ms: 1_765_000_030_000,
      event: 'fault.late',
      payload: { incident: lateInc, playback_underruns: 3 },
    });
    const updatedT2 = state.voiceTurns.find((t) => t.turn_id === 'vt_turn_2')!;
    const untouchedT1 = state.voiceTurns.find((t) => t.turn_id === 'vt_turn_1')!;
    expect(updatedT2.late_fault).toBe(true);
    expect(updatedT2.transport.playback_underruns).toBe(3);
    expect(untouchedT1.late_fault).toBeUndefined();
    expect(untouchedT1.transport.playback_underruns).toBe(0);
  });

  test('DiagnosticWaterfallCard renders overlapping Gantt bars, explicit n/a chips, and role-gated button', () => {
    const turn = mkVoiceTurn();
    const layout = computeWaterfallLayout(turn);
    const llmBar = layout.stages.find((s) => s.id === 'llm')!;
    const ttsBar = layout.stages.find((s) => s.id === 'tts')!;
    const dgBar = layout.stages.find((s) => s.id === 'dataguard')!;

    // Verify true overlapping intervals (TTS starts at 1250ms while LLM runs 710..1850ms!)
    expect(ttsBar.leftPct).toBeLessThan(llmBar.leftPct + llmBar.widthPct);
    expect(dgBar.measured).toBe(false);
    expect(dgBar.durationMs).toBeNull();

    const matchingInc: IncidentSnapshot = {
      incident_id: 'inc-wf-1',
      fault_fingerprint: 'fp-wf-1',
      seq: 1,
      ts_ms: 1_765_000_000_000,
      principal_id: 'owner:primary',
      session_id: 'sess:main',
      turn_id: 'vt_overlap_01',
      subsystem: 'voice',
      primary_code: 'tts_http_error',
      metrics_summary: 'tts_http=503',
      late_fault: false,
    };
    const ownerHtml = renderToStaticMarkup(
      <DiagnosticWaterfallCard
        turn={turn}
        incident={matchingInc}
        canDiagnose
        onRunDeepDiagnosis={() => {}}
      />,
    );
    expect(ownerHtml).toContain('vt_overlap_01');
    expect(ownerHtml).toContain('Run Deep Diagnosis');
    expect(ownerHtml).toContain('diag-na-chip">n/a</span>');

    // Without an explicit matching incident, Run Deep Diagnosis MUST NOT render (never target unrelated latest incident)!
    const noIncHtml = renderToStaticMarkup(
      <DiagnosticWaterfallCard turn={turn} canDiagnose onRunDeepDiagnosis={() => {}} />,
    );
    expect(noIncHtml).not.toContain('Run Deep Diagnosis');

    const endUserHtml = renderToStaticMarkup(
      <DiagnosticWaterfallCard turn={turn} incident={matchingInc} canDiagnose={false} />,
    );
    expect(endUserHtml).not.toContain('Run Deep Diagnosis');
  });

  test('DiagnosticRunCard renders 5-step state machine, budget bar, and observe-only sandbox without Take Over', () => {
    const html = renderToStaticMarkup(
      <DiagnosticRunCard
        job={mkDiagnoseJob()}
        previewLogLines={[
          '$ alex-diagnose --read-only --snapshot runtime/incidents/inc-7f3a/snapshot.json',
          '[ok] inspecting plugins/serve/src/live_voice/studio.rs:748',
        ]}
        onCancel={() => {}}
        onOpenSplitTerminal={() => {}}
      />,
    );
    expect(html).toContain('Analyzing (codex)');
    expect(html).toContain('Observe-Only');
    expect(html).toContain('Wall-clock budget');
    expect(html).toContain('Open Split Terminal');
    expect(html).not.toContain('Take over');
  });

  test('GitHubIssueCard displays honest Automated Sanitization Passed, target repo/visibility, diff toggle & confirm gate', () => {
    const approval: ApprovalPreview = {
      job_id: 'job-diag-confirm',
      incident_id: 'inc-7f3a',
      fault_fingerprint: 'a1b2c3d4e5f6',
      approval_token: 'tok-single-use',
      payload_sha256: 'deadbeef',
      target_repo: 'automagik-si/alex',
      target_repo_class: 'harness',
      operation: 'publish',
      sanitized_title: 'TTS synthesis HTTP 503 retry exhaustion',
      sanitized_body: 'Summary\n\n```diff\n- old()\n+ new()\n```',
      has_proposed_diff: true,
      expires_at_ms: Date.now() + 600_000,
    };
    const job = mkDiagnoseJob({
      id: 'job-diag-confirm',
      status: 'running',
      stage: 'Awaiting approval',
      metadata: {
        outcome: 'awaiting_approval',
        engine: 'codex',
        mode: 'confirm',
        sanitization_passed: true,
        target_repo: 'automagik-si/alex',
        target_repo_class: 'harness',
        visibility: 'public',
        title: approval.sanitized_title,
        suspected_locations: [{ file: 'plugins/serve/src/live_voice/studio.rs', line: 748 }],
        local_report_path: 'runtime/incidents/inc-7f3a/report.md',
      },
    });
    const html = renderToStaticMarkup(
      <GitHubIssueCard job={job} initialApprovalPreview={approval} />,
    );
    expect(html).toContain('Automated Sanitization Passed');
    expect(html).not.toContain('Zero-Leak Verified');
    expect(html).toContain('harness · public');
    expect(html).toContain('automagik-si/alex');
    expect(html).toContain('plugins/serve/src/live_voice/studio.rs:748');
    expect(html).toContain('Show Proposed Diff');
    expect(html).toContain('Approve &amp; Publish to automagik-si/alex');

    // Inline @json-render mode (`allowApprove={false}`) MUST NOT render an active Approve button.
    const inlineHtml = renderToStaticMarkup(
      <GitHubIssueCard job={job} allowApprove={false} initialApprovalPreview={approval} />,
    );
    expect(inlineHtml).not.toContain('Approve &amp; Publish');
    expect(inlineHtml).toContain('Preview only');
  });

  test('snapshot_max_incident_seq ignores vt.seq and preserves late_fault across reconnect snapshots', () => {
    let state = createDiagnosticsState();
    // Voice turn has higher `vt.seq = 50`, while `snapshot_max_incident_seq = 4`!
    const highTurn = mkVoiceTurn({ seq: 50, turn_id: 'vt_high_seq' });
    state = applyFlightSnapshot(state, {
      snapshot_max_incident_seq: 4,
      voice_turns: [highTurn],
      incidents: [],
    });
    // Cursor MUST stay at 4 (NOT 50!), so live incident seq=5 is NEVER dropped!
    expect(state.lastFlightSeq).toBe(4);

    const lateIncident: IncidentSnapshot = {
      incident_id: 'inc-late-5',
      fault_fingerprint: 'fp-late-5',
      seq: 5,
      ts_ms: 1_765_000_050_000,
      principal_id: 'owner:primary',
      session_id: 'sess:main',
      turn_id: 'vt_high_seq',
      subsystem: 'voice',
      primary_code: 'playback_underruns',
      metrics_summary: 'playback_underruns=4 ws_rtt_ms=185',
      late_fault: true,
    };
    // Real wire payload from `flight_recorder.rs` puts ONLY `{ incident, notice }` (no top-level underruns!)
    state = applyFlightEvent(state, {
      seq: 5,
      ts_ms: 1_765_000_050_000,
      event: 'fault.late',
      payload: { incident: lateIncident, notice: '[runtime_fault]' },
    });
    expect(state.lastFlightSeq).toBe(5);
    let vt = state.voiceTurns.find((t) => t.turn_id === 'vt_high_seq')!;
    expect(vt.late_fault).toBe(true);
    expect(vt.late_fault_code).toBe('playback_underruns');
    expect(vt.transport.playback_underruns).toBe(4);
    expect(vt.transport.ws_rtt_ms).toBe(185);

    // Reconnect snapshot delivers a fresh wire VoiceTurnRecord (which omits `late_fault`) plus
    // `incidents: [lateIncident]` -> MUST reconcile and preserve `late_fault` & `late_fault_code`!
    state = recoverDiagnosticsAfterDisconnect(
      markDiagnosticsDisconnected(state),
      {
        snapshot_max_incident_seq: 5,
        voice_turns: [
          mkVoiceTurn({
            seq: 50,
            turn_id: 'vt_high_seq',
            transport: { playback_underruns: 4, ws_rtt_ms: 185 },
          }),
        ],
        incidents: [lateIncident],
      },
      null,
    );
    vt = state.voiceTurns.find((t) => t.turn_id === 'vt_high_seq')!;
    expect(vt.late_fault).toBe(true);
    expect(vt.late_fault_code).toBe('playback_underruns');
    expect(vt.transport.playback_underruns).toBe(4);
  });

  test('GitHubIssueCard resets stale preview across job.id transitions, surfaces fetch errors, and guards partial @json-render props', () => {
    const approvalA: ApprovalPreview = {
      job_id: 'job-a',
      incident_id: 'inc-a',
      fault_fingerprint: 'fp-a',
      approval_token: 'tok-a',
      payload_sha256: 'hash-a',
      target_repo: 'automagik-si/alex',
      target_repo_class: 'harness',
      operation: 'publish',
      sanitized_title: 'Job A',
      sanitized_body: 'Body A',
      has_proposed_diff: false,
      expires_at_ms: Date.now() + 60_000,
    };
    let s = createResetIssueCardPreviewState('job-a', approvalA);
    expect(s.preview?.approval_token).toBe('tok-a');

    // Transition to `job-b` MUST clear stale `preview`, `diffOpen`, and `actionError`!
    s = createResetIssueCardPreviewState('job-b', null);
    expect(s.jobId).toBe('job-b');
    expect(s.preview).toBeNull();
    expect(s.diffOpen).toBe(false);
    expect(s.actionError).toBe('');

    // Late response for `job-a` MUST be ignored when state is already on `job-b`!
    s = applyApprovalPreviewFetchResult(s, 'job-a', { ok: true, data: { approval: approvalA } });
    expect(s.preview).toBeNull();

    // Error response for `job-b` MUST surface visibly in `actionError`!
    s = applyApprovalPreviewFetchResult(s, 'job-b', { ok: false, error: 'HTTP 410: approval expired' });
    expect(s.preview).toBeNull();
    expect(s.actionError).toBe('HTTP 410: approval expired');

    // Defensive @json-render props (missing fault_fingerprint, transport, created_at_ms) MUST NOT crash or emit NaN!
    const partialWfHtml = renderToStaticMarkup(
      <DiagnosticWaterfallCard
        turn={{ turn_id: 'vt_partial' } as unknown as VoiceTurnRecord}
        incident={{ incident_id: 'inc_partial' } as unknown as IncidentSnapshot}
      />,
    );
    expect(partialWfHtml).toContain('vt_partial');
    expect(partialWfHtml).not.toContain('NaN');

    const partialRunHtml = renderToStaticMarkup(
      <DiagnosticRunCard
        job={{ id: 'job-partial', kind: 'diagnose.incident', title: 'Partial', status: 'running', terminal_id: 'term-p' } as unknown as AlexJob}
        hideEmbeddedTerminal
      />,
    );
    expect(partialRunHtml).toContain('Partial');
    expect(partialRunHtml).not.toContain('NaN');
    expect(partialRunHtml).toContain('split pane');
  });

  test('R3 regressions: boot_utc_ms restart reset, cancelled job hides stale approval UI, unverified visibility label, and strict catalog schema rejects malformed nested props', async () => {
    const { catalog } = await import('../src/jsonRender/catalog');

    // 1. boot_utc_ms restart resets cursor & cached records so fresh low-seq events are NOT dropped!
    let state = createDiagnosticsState();
    state = applyFlightSnapshot(state, {
      boot_utc_ms: 1000,
      snapshot_max_incident_seq: 42,
      voice_turns: [mkVoiceTurn({ seq: 42, turn_id: 'vt_old_boot' })],
      incidents: [],
    });
    expect(state.bootUtcMs).toBe(1000);
    expect(state.lastFlightSeq).toBe(42);
    state = applyFlightSnapshot(state, {
      boot_utc_ms: 2000,
      snapshot_max_incident_seq: 1,
      voice_turns: [mkVoiceTurn({ seq: 1, turn_id: 'vt_new_boot' })],
      incidents: [],
    });
    expect(state.bootUtcMs).toBe(2000);
    expect(state.lastFlightSeq).toBe(1);
    expect(state.voiceTurns.map((t) => t.turn_id)).toEqual(['vt_new_boot']);
    // Fresh seq=2 incident after restart MUST be accepted!
    state = applyFlightEvent(state, {
      seq: 2,
      ts_ms: 2_000_001,
      event: 'fault.detected',
      payload: {
        incident: {
          incident_id: 'inc-new-2',
          fault_fingerprint: 'fp-new-2',
          seq: 2,
          ts_ms: 2_000_001,
          principal_id: 'owner:primary',
          session_id: 'sess:main',
          turn_id: 'vt_new_boot',
          subsystem: 'voice',
          primary_code: 'tts_http_error',
          metrics_summary: 'tts_http=503',
          late_fault: false,
        },
      },
    });
    expect(state.lastFlightSeq).toBe(2);
    expect(state.incidents.length).toBe(1);

    // 2. Cancelled job with stale `metadata.outcome === 'awaiting_approval'` MUST NOT show Approve UI!
    const cancelledStaleJob = mkDiagnoseJob({
      id: 'job-cancelled-stale',
      status: 'cancelled',
      metadata: {
        outcome: 'awaiting_approval',
        target_repo: 'automagik-si/alex',
        target_repo_class: 'harness',
      },
    });
    expect(deriveDiagnosePhase(cancelledStaleJob).outcome).toBe('cancelled');
    expect(deriveDiagnosePhase(cancelledStaleJob).isTerminal).toBe(true);
    const cancelledHtml = renderToStaticMarkup(<GitHubIssueCard job={cancelledStaleJob} />);
    expect(cancelledHtml).toContain('Cancelled');
    expect(cancelledHtml).not.toContain('Approve &amp; Publish');
    // Unverified pre-Gate-2 visibility must be labeled expected/unverified, not confirmed!
    expect(cancelledHtml).toContain('expected public (unverified)');

    // 3. Strict @json-render catalog schemas MUST reject malformed nested tts.rtf, stage, and sanitized_body!
    const wfProps = catalog.data.components.DiagnosticWaterfallCard.props;
    expect(wfProps.safeParse({ turn: { turn_id: 'vt_bad', tts: { rtf: 'not-a-number' } } }).success).toBe(false);
    const runProps = catalog.data.components.DiagnosticRunCard.props;
    expect(runProps.safeParse({ job: { id: 'j1', title: 't', status: 'running', stage: 123 } }).success).toBe(false);
    const ghProps = catalog.data.components.GitHubIssueCard.props;
    expect(
      ghProps.safeParse({
        job: { id: 'j1', title: 't', status: 'running' },
        initialApprovalPreview: {
          job_id: 'j1',
          incident_id: 'i1',
          fault_fingerprint: 'fp',
          approval_token: 'tok',
          payload_sha256: 'sha',
          target_repo: 'automagik-si/alex',
          target_repo_class: 'harness',
          operation: 'publish',
          sanitized_title: 'T',
          sanitized_body: 999,
          has_proposed_diff: false,
          expires_at_ms: 1000,
        },
      }).success,
    ).toBe(false);
  });

  test('R4 regressions: mismatched incident.turn_id hidden, registry safeParse fail-closed, and WCAG 2.2 AA contrast >= 4.5:1 on night & day', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const { createAlexRegistry } = await import('../src/jsonRender/registry');

    // 1. Mismatched `incident.turn_id !== turn.turn_id` MUST NOT render incident banner or Run Deep Diagnosis!
    const turn = mkVoiceTurn({ turn_id: 'vt_turn_A' });
    const wrongTurnIncident: IncidentSnapshot = {
      incident_id: 'inc-other-turn',
      fault_fingerprint: 'fp-other',
      seq: 2,
      ts_ms: 1_765_000_000_000,
      principal_id: 'owner:primary',
      session_id: 'sess:main',
      turn_id: 'vt_turn_B',
      subsystem: 'voice',
      primary_code: 'tts_http_error',
      metrics_summary: 'tts_http=503',
      late_fault: false,
    };
    const mismatchHtml = renderToStaticMarkup(
      <DiagnosticWaterfallCard
        turn={turn}
        incident={wrongTurnIncident}
        canDiagnose
        onRunDeepDiagnosis={() => {}}
      />,
    );
    expect(mismatchHtml).not.toContain('inc-other-turn');
    expect(mismatchHtml).not.toContain('Run Deep Diagnosis');

    // 2. Runtime @json-render registry boundary MUST validate via catalog safeParse and fail closed (null) on malformed props!
    const noop = () => {};
    const { registry } = createAlexRegistry({
      choosePurpose: noop,
      chooseOrigin: noop,
      startOver: noop,
      openConnect: noop,
      runExplore: noop,
      finishConnect: noop,
      tunePlugins: async () => {},
      startSshExplore: noop,
      confirmDiscovered: noop,
      sealIntoVault: noop,
      openManualWizard: noop,
      skipConnectCard: noop,
    });
    const RegWf = registry.DiagnosticWaterfallCard as (args: { element: { props: unknown } }) => JSX.Element | null;
    const RegRun = registry.DiagnosticRunCard as (args: { element: { props: unknown } }) => JSX.Element | null;
    const RegGh = registry.GitHubIssueCard as (args: { element: { props: unknown } }) => JSX.Element | null;

    expect(renderToStaticMarkup(<>{RegWf({ element: { props: { turn: { turn_id: 'vt_bad', tts: { rtf: 'NaN' } } } } })}</>)).toBe('');
    expect(renderToStaticMarkup(<>{RegRun({ element: { props: { job: { id: 'j1', title: 't', status: 'running', stage: 42 } } } })}</>)).toBe('');
    expect(renderToStaticMarkup(<>{RegGh({ element: { props: { job: { id: 'j1', title: 't', status: 'running', kind: 'invalid.kind' } } } })}</>)).toBe('');
    const validRegHtml = renderToStaticMarkup(<>{RegWf({ element: { props: { turn } } })}</>);
    expect(validRegHtml).toContain('vt_turn_A');

    // 3. WCAG 2.2 AA contrast verification (>= 4.5:1) on BOTH night & day themes + CSS source checks!
    const hexToRgb = (hex: string): [number, number, number] => {
      const n = parseInt(hex.replace('#', ''), 16);
      return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
    };
    const mix = (a: [number, number, number], pctA: number, b: [number, number, number]): [number, number, number] => [
      a[0] * pctA + b[0] * (1 - pctA),
      a[1] * pctA + b[1] * (1 - pctA),
      a[2] * pctA + b[2] * (1 - pctA),
    ];
    const relLum = ([r, g, b]: [number, number, number]): number => {
      const f = (c: number) => {
        const s = c / 255;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
      };
      return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
    };
    const contrast = (fg: [number, number, number], bg: [number, number, number]): number => {
      const l1 = relLum(fg);
      const l2 = relLum(bg);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    };

    const themes = [
      { name: 'night', ground: '#0f0d0c', surface: '#181614', text: '#ebe6da', gold: '#d9b45a' },
      { name: 'day', ground: '#efe6d5', surface: '#f8f1e3', text: '#221911', gold: '#b0882e' },
    ];
    for (const t of themes) {
      const ground = hexToRgb(t.ground);
      const surface = hexToRgb(t.surface);
      const text = hexToRgb(t.text);
      const gold = hexToRgb(t.gold);
      const cardBg = mix(surface, 0.94, text);
      const chipBg = mix(text, 0.07, cardBg);
      const mutedFg86 = mix(text, 0.86, ground);
      // 86% muted text on card and metric chip surfaces MUST be >= 4.5:1
      expect(contrast(mutedFg86, cardBg)).toBeGreaterThanOrEqual(4.5);
      expect(contrast(mutedFg86, chipBg)).toBeGreaterThanOrEqual(4.5);
      // Primary accent button (#171209 fallback ink on --gold) MUST be >= 4.5:1
      expect(contrast(hexToRgb('#171209'), gold)).toBeGreaterThanOrEqual(4.5);
      // Embedded terminal meta bar (--text on --surface) MUST be >= 4.5:1
      expect(contrast(text, surface)).toBeGreaterThanOrEqual(4.5);
    }

    const diagCss = fs.readFileSync(path.join(import.meta.dir, '../src/styles/diagnostics.css'), 'utf8');
    const rfc7Css = fs.readFileSync(path.join(import.meta.dir, '../src/styles/rfc0007.css'), 'utf8');
    expect(diagCss).not.toMatch(/\.diag-metric-chip\[data-muted='true'\]\s*\{[^}]*opacity:/);
    expect(rfc7Css).not.toMatch(/\.rfc7-terminal-meta\s*\{[^}]*rgb\(0 0 0 \/ 0\.25\)/);
  });

  test('R5 regressions: 401/403 revocation beats SSE reqGen race, diagAuthorized defaults false until verified, and object-valued job.stage never crashes', async () => {
    const {
      applyFlightFetchAuthTransition,
      applyFlightSseSnapshotAuthTransition,
      createInitialFlightAuthState,
    } = await import('../src/components/JobsDrawer');

    // 1. Auth gate defaults `authorized: false` until fetch or SSE confirms authorization.
    let auth = createInitialFlightAuthState();
    expect(auth.authorized).toBe(false);
    expect(auth.revoked).toBe(false);

    // Start HTTP fetch at reqGen=1; BEFORE it finishes, an SSE snapshot arrives & bumps reqGen -> 2.
    const inflightReqGen = 1;
    auth = { ...auth, reqGen: inflightReqGen };
    const sse1 = applyFlightSseSnapshotAuthTransition(auth);
    expect(sse1.accepted).toBe(true);
    auth = sse1.next;
    expect(auth.authorized).toBe(true);
    expect(auth.reqGen).toBe(2);

    // Delayed HTTP fetch (reqGen=1) returns 200 -> ignored as stale (never overwrites newer SSE snapshot).
    const staleOk = applyFlightFetchAuthTransition(auth, inflightReqGen, {
      ok: true,
      status: 200,
      hasData: true,
    });
    expect(staleOk.action).toBe('ignore');
    expect(staleOk.next.authorized).toBe(true);

    // Delayed HTTP fetch (reqGen=1) returns 401/403 -> MUST STILL REVOKE immediately even though reqGen advanced!
    const revoke = applyFlightFetchAuthTransition(auth, inflightReqGen, {
      ok: false,
      status: 403,
      hasData: false,
    });
    expect(revoke.action).toBe('revoke');
    expect(revoke.next.authorized).toBe(false);
    expect(revoke.next.revoked).toBe(true);
    auth = revoke.next;

    // Subsequent SSE snapshots after revocation MUST be rejected until drawer reopens fresh!
    const postRevokeSse = applyFlightSseSnapshotAuthTransition(auth);
    expect(postRevokeSse.accepted).toBe(false);

    // Reopening drawer resets auth state cleanly to `{ authorized: false, revoked: false }`!
    const reopened = createInitialFlightAuthState();
    expect(reopened.authorized).toBe(false);
    expect(reopened.revoked).toBe(false);

    // 2. Direct malformed job with object-valued `stage` and non-string `sanitization_hits` MUST NOT crash!
    const badStageJob = mkDiagnoseJob({
      id: 'job-bad-stage',
      status: 'running',
      stage: ({ nested: 'boom' } as unknown) as string,
      metadata: {
        outcome: 'running',
        engine: 'codex',
        sanitization_hits: [{ bad: 1 }, 'email'],
      },
    });
    const phase = deriveDiagnosePhase(badStageJob);
    expect(phase.label).toBe('Analyzing (codex)');
    const runHtml = renderToStaticMarkup(<DiagnosticRunCard job={badStageJob} />);
    expect(runHtml).toContain('Analyzing (codex)');
    expect(runHtml).not.toContain('[object Object]');

    const ghHtml = renderToStaticMarkup(
      <GitHubIssueCard
        job={mkDiagnoseJob({
          id: 'job-bad-hits',
          status: 'failed',
          metadata: { outcome: 'privacy_blocked', sanitization_hits: [{ bad: 1 }, 'secret_token'] },
        })}
      />,
    );
    expect(ghHtml).toContain('secret_token');
    expect(ghHtml).not.toContain('[object Object]');
  });
});
