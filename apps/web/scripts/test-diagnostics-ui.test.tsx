import { describe, expect, mock, test } from 'bun:test';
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

  test('R6 mounted React lifecycle: delayed 401/403 after SSE tears down cards & PTY, unauthorized reopen stays fail-closed, reauth clears stale notice, and GitHubIssueCard resets approving across job transitions', async () => {
    // Minimal zero-dependency DOM shim sufficient for real `react-dom/client` `createRoot` + `createPortal` + `act`!
    class MiniNode {
      nodeType: number;
      nodeName: string;
      tagName: string;
      ownerDocument: MiniDoc | null = null;
      parentNode: MiniNode | null = null;
      childNodes: MiniNode[] = [];
      attrs: Record<string, string> = {};
      style: Record<string, string> = {};
      listeners = new Map<string, Set<(ev: unknown) => void>>();
      private _text = '';
      namespaceURI = 'http://www.w3.org/1999/xhtml';
      constructor(nodeType: number, name: string, doc: MiniDoc | null) {
        this.nodeType = nodeType;
        this.nodeName = name;
        this.tagName = name;
        this.ownerDocument = doc;
      }
      get firstChild() { return this.childNodes[0] ?? null; }
      get lastChild() { return this.childNodes[this.childNodes.length - 1] ?? null; }
      get nextSibling() {
        if (!this.parentNode) return null;
        const i = this.parentNode.childNodes.indexOf(this);
        return i >= 0 ? (this.parentNode.childNodes[i + 1] ?? null) : null;
      }
      get textContent(): string {
        if (this.nodeType === 3) return this._text;
        return this.childNodes.map((c) => c.textContent).join('');
      }
      set textContent(v: string) {
        if (this.nodeType === 3) {
          this._text = String(v ?? '');
        } else {
          this.childNodes = [];
          if (v) {
            const t = new MiniNode(3, '#text', this.ownerDocument);
            t._text = String(v);
            t.parentNode = this;
            this.childNodes.push(t);
          }
        }
      }
      get nodeValue() { return this._text; }
      set nodeValue(v: string) { this._text = String(v ?? ''); }
      get className() { return this.attrs.class ?? ''; }
      set className(v: string) { this.attrs.class = String(v ?? ''); }
      get disabled() { return 'disabled' in this.attrs; }
      set disabled(v: boolean) {
        if (v) this.attrs.disabled = '';
        else delete this.attrs.disabled;
      }
      get value() { return this.attrs.value ?? ''; }
      set value(v: string) { this.attrs.value = String(v ?? ''); }
      setAttribute(k: string, v: string) { this.attrs[k] = String(v); }
      getAttribute(k: string) { return this.attrs[k] ?? null; }
      removeAttribute(k: string) { delete this.attrs[k]; }
      hasAttribute(k: string) { return k in this.attrs; }
      appendChild(child: MiniNode) {
        if (child.parentNode) child.parentNode.removeChild(child);
        child.parentNode = this;
        this.childNodes.push(child);
        return child;
      }
      insertBefore(child: MiniNode, ref: MiniNode | null) {
        if (child.parentNode) child.parentNode.removeChild(child);
        child.parentNode = this;
        const idx = ref ? this.childNodes.indexOf(ref) : -1;
        if (idx === -1) this.childNodes.push(child);
        else this.childNodes.splice(idx, 0, child);
        return child;
      }
      removeChild(child: MiniNode) {
        const idx = this.childNodes.indexOf(child);
        if (idx >= 0) this.childNodes.splice(idx, 1);
        child.parentNode = null;
        return child;
      }
      addEventListener(type: string, fn: (ev: unknown) => void) {
        let s = this.listeners.get(type);
        if (!s) {
          s = new Set();
          this.listeners.set(type, s);
        }
        s.add(fn);
      }
      removeEventListener(type: string, fn: (ev: unknown) => void) {
        this.listeners.get(type)?.delete(fn);
      }
      dispatchEvent(ev: { type: string; target?: unknown; currentTarget?: unknown; bubbles?: boolean; defaultPrevented?: boolean; preventDefault?: () => void; stopPropagation?: () => void }) {
        ev.target = ev.target ?? this;
        ev.preventDefault = ev.preventDefault ?? (() => { ev.defaultPrevented = true; });
        ev.stopPropagation = ev.stopPropagation ?? (() => {});
        let cur: MiniNode | null = this;
        while (cur) {
          ev.currentTarget = cur;
          for (const fn of cur.listeners.get(ev.type) ?? []) fn(ev);
          if (!ev.bubbles) break;
          cur = cur.parentNode;
        }
        return !ev.defaultPrevented;
      }
      closest(_sel: string) { return null; }
      focus() {}
      findAll(pred: (n: MiniNode) => boolean, out: MiniNode[] = []): MiniNode[] {
        if (pred(this)) out.push(this);
        for (const c of this.childNodes) c.findAll(pred, out);
        return out;
      }
    }
    class MiniDoc extends MiniNode {
      body: MiniNode;
      documentElement: MiniNode;
      defaultView: unknown = null;
      activeElement: MiniNode | null = null;
      constructor() {
        super(9, '#document', null);
        this.ownerDocument = this;
        this.documentElement = new MiniNode(1, 'HTML', this);
        this.body = new MiniNode(1, 'BODY', this);
        this.documentElement.appendChild(this.body);
        this.appendChild(this.documentElement);
      }
      createElement(tag: string) { return new MiniNode(1, tag.toUpperCase(), this); }
      createElementNS(_ns: string, tag: string) { return new MiniNode(1, tag.toUpperCase(), this); }
      createTextNode(text: string) {
        const n = new MiniNode(3, '#text', this);
        n.textContent = text;
        return n;
      }
      createComment(text: string) {
        const n = new MiniNode(8, '#comment', this);
        n.textContent = text;
        return n;
      }
    }

    const prevWindow = (globalThis as Record<string, unknown>).window;
    const prevDocument = (globalThis as Record<string, unknown>).document;
    const prevElement = (globalThis as Record<string, unknown>).Element;
    const prevHTMLElement = (globalThis as Record<string, unknown>).HTMLElement;
    const prevNode = (globalThis as Record<string, unknown>).Node;
    const prevEventSource = (globalThis as Record<string, unknown>).EventSource;
    const prevFetch = globalThis.fetch;
    const prevActEnv = (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT;
    const prevGetComputedStyle = (globalThis as Record<string, unknown>).getComputedStyle;
    const prevMutationObserver = (globalThis as Record<string, unknown>).MutationObserver;
    const prevResizeObserver = (globalThis as Record<string, unknown>).ResizeObserver;
    const prevWebSocket = (globalThis as Record<string, unknown>).WebSocket;

    const doc = new MiniDoc();
    const fakeGetComputedStyle = () => ({
      getPropertyValue: () => '',
    });
    class FakeObserver {
      observe() {}
      disconnect() {}
      unobserve() {}
    }
    const openSockets: Array<{ closed: boolean; close: () => void }> = [];
    class FakeWebSocket {
      readyState = 1;
      closed = false;
      onopen: (() => void) | null = null;
      onmessage: ((ev: unknown) => void) | null = null;
      onerror: (() => void) | null = null;
      onclose: (() => void) | null = null;
      constructor() { openSockets.push(this); }
      send() {}
      close() { this.closed = true; this.readyState = 3; }
    }
    const fakeWindow: Record<string, unknown> = {
      document: doc,
      addEventListener: () => {},
      removeEventListener: () => {},
      setTimeout,
      clearTimeout,
      setInterval,
      clearInterval,
      getComputedStyle: fakeGetComputedStyle,
      MutationObserver: FakeObserver,
      ResizeObserver: FakeObserver,
      WebSocket: FakeWebSocket,
      location: { protocol: 'http:', host: '127.0.0.1' },
      HTMLElement: MiniNode,
      HTMLIFrameElement: class {},
      SVGElement: MiniNode,
      Element: MiniNode,
      Node: MiniNode,
    };
    doc.defaultView = fakeWindow;

    type MockES = {
      url: string;
      closed: boolean;
      listeners: Map<string, Set<(ev: { data: string }) => void>>;
      addEventListener: (t: string, fn: (ev: { data: string }) => void) => void;
      close: () => void;
      emit: (t: string, data: unknown) => void;
    };
    const eventSources: MockES[] = [];
    class FakeEventSource implements MockES {
      url: string;
      closed = false;
      listeners = new Map<string, Set<(ev: { data: string }) => void>>();
      onerror: (() => void) | null = null;
      constructor(url: string) {
        this.url = url;
        eventSources.push(this);
      }
      addEventListener(t: string, fn: (ev: { data: string }) => void) {
        let s = this.listeners.get(t);
        if (!s) {
          s = new Set();
          this.listeners.set(t, s);
        }
        s.add(fn);
      }
      close() { this.closed = true; }
      emit(t: string, data: unknown) {
        if (this.closed) return;
        const payload = { data: JSON.stringify(data) };
        for (const fn of this.listeners.get(t) ?? []) fn(payload);
      }
    }

    (globalThis as Record<string, unknown>).window = fakeWindow;
    (globalThis as Record<string, unknown>).document = doc;
    (globalThis as Record<string, unknown>).Element = MiniNode;
    (globalThis as Record<string, unknown>).HTMLElement = MiniNode;
    (globalThis as Record<string, unknown>).Node = MiniNode;
    (globalThis as Record<string, unknown>).EventSource = FakeEventSource;
    (globalThis as Record<string, unknown>).getComputedStyle = fakeGetComputedStyle;
    (globalThis as Record<string, unknown>).MutationObserver = FakeObserver;
    (globalThis as Record<string, unknown>).ResizeObserver = FakeObserver;
    (globalThis as Record<string, unknown>).WebSocket = FakeWebSocket;
    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;

    let resolveFlightFetch: ((res: Response) => void) | null = null;
    let resolveApproveFetch: ((res: Response) => void) | null = null;
    let flightMode: 'defer-403' | '403' | '200' = 'defer-403';
    const sampleSnap = {
      schema: 'alex.flight_recorder.v1',
      snapshot_max_incident_seq: 1,
      recent_turns: [
        {
          turn_id: 'vt_1',
          started_at_ms: 1000,
          ended_at_ms: 2100,
          total_ms: 1100,
          waterfall: {
            vad: [0, 120],
            stt: [120, 340],
            mouth: [340, 620],
            tts: [620, 980],
            transport: [980, 1050],
            playback: [1050, 1100],
          },
          tts_http_status: 503,
        },
      ],
      incidents: [
        {
          incident_id: 'inc-mounted-1',
          seq: 1,
          turn_id: 'vt_1',
          primary_code: 'tts_http_error',
          category: 'tts',
          severity: 'high',
          first_seen_ms: 1000,
          last_seen_ms: 2100,
          occurrences: 1,
          fault_fingerprint: 'fp-m1',
          metrics_summary: 'tts=503',
        },
      ],
    };

    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/_alex/agents')) {
        return new Response(JSON.stringify({ agents: [] }), { status: 200 });
      }
      if (url.includes('/_alex/flight-recorder')) {
        if (flightMode === 'defer-403') {
          return await new Promise<Response>((resolve) => {
            resolveFlightFetch = resolve;
          });
        }
        if (flightMode === '403') {
          return new Response(JSON.stringify({ error: 'Forbidden diagnostics' }), { status: 403 });
        }
        return new Response(JSON.stringify(sampleSnap), { status: 200 });
      }
      if (url.includes('/cancel')) {
        return new Response(JSON.stringify({ error: 'Cancel failed: busy' }), { status: 409 });
      }
      if (url.includes('/approve')) {
        return await new Promise<Response>((resolve) => {
          resolveApproveFetch = resolve;
        });
      }
      if (url.includes('/approval')) {
        return new Response(
          JSON.stringify({
            approval: {
              job_id: url.includes('job-approve-B') ? 'job-approve-B' : 'job-approve-A',
              approval_token: 'tok-mounted-1',
              payload_sha256: 'sha256-mounted-1',
              target_repo: 'automagik-si/alex',
              target_repo_class: 'harness',
              visibility: 'public',
              sanitized_title: 'Bug preview',
              sanitized_body: 'Clean sanitized preview body',
              has_proposed_diff: false,
              expires_at_ms: Date.now() + 300_000,
            },
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as typeof fetch;

    mock.module('@xterm/xterm', () => ({
      Terminal: class FakeTerminal {
        options: Record<string, unknown> = {};
        cols = 80;
        rows = 24;
        loadAddon() {}
        open() {}
        write() {}
        onData() { return { dispose() {} }; }
        onResize() { return { dispose() {} }; }
        dispose() {}
      },
    }));
    mock.module('@xterm/addon-fit', () => ({
      FitAddon: class FakeFitAddon {
        fit() {}
      },
    }));

    const { act } = await import('react');
    const { createRoot } = await import('react-dom/client');
    const { JobsDrawer } = await import('../src/components/JobsDrawer');

    const container = doc.createElement('div');
    doc.body.appendChild(container);
    const root = createRoot(container as unknown as Element);

    try {
      const diagJob = mkDiagnoseJob({
        id: 'job-mounted-1',
        status: 'running',
        stage: 'Analyzing',
        metadata: { outcome: 'running', engine: 'codex', incident_id: 'inc-mounted-1' },
      });

      // 1. Mount JobsDrawer open: BEFORE auth resolves, diagnostic cards MUST NOT render (fail-closed)!
      await act(async () => {
        root.render(
          <JobsDrawer
            open={true}
            jobs={[diagJob]}
            sseConnected={true}
            reconciledOnBoot={0}
            csrfToken="csrf-1"
            onClose={() => {}}
            onRefreshJobs={() => {}}
          />,
        );
      });
      expect(doc.body.textContent).not.toContain('AUTONOMOUS DIAGNOSE');
      expect(eventSources.length).toBe(1);

      // 2. SSE snapshot arrives BEFORE deferred HTTP fetch -> authorizes & renders cards + embedded observe-only PTY!
      await act(async () => {
        eventSources[0].emit('snapshot', sampleSnap);
      });
      expect(doc.body.textContent).toContain('AUTONOMOUS DIAGNOSE');
      expect(openSockets.length).toBeGreaterThanOrEqual(1);
      expect(openSockets[0].closed).toBe(false);

      // 3. Delayed HTTP fetch returns 403 -> MUST close SSE, tear down diagnostic cards AND close embedded PTY WS, and show denial notice!
      await act(async () => {
        resolveFlightFetch?.(new Response(JSON.stringify({ error: 'Forbidden diagnostics' }), { status: 403 }));
        await Promise.resolve();
      });
      expect(eventSources[0].closed).toBe(true);
      expect(openSockets[0].closed).toBe(true);
      expect(doc.body.textContent).not.toContain('AUTONOMOUS DIAGNOSE');
      expect(doc.body.textContent).toContain('Forbidden diagnostics');

      // 4. Close & reopen with unauthorized 403 -> stays fail-closed (no diagnostic cards)!
      flightMode = '403';
      await act(async () => {
        root.render(
          <JobsDrawer
            open={false}
            jobs={[diagJob]}
            sseConnected={true}
            reconciledOnBoot={0}
            csrfToken="csrf-1"
            onClose={() => {}}
            onRefreshJobs={() => {}}
          />,
        );
      });
      await act(async () => {
        root.render(
          <JobsDrawer
            open={true}
            jobs={[diagJob]}
            sseConnected={true}
            reconciledOnBoot={0}
            csrfToken="csrf-1"
            onClose={() => {}}
            onRefreshJobs={() => {}}
          />,
        );
      });
      expect(doc.body.textContent).not.toContain('AUTONOMOUS DIAGNOSE');
      expect(doc.body.textContent).toContain('Forbidden diagnostics');

      // 5. Close & reopen after reauthorization (200 OK) -> stale 403 notice MUST be cleared and cards render!
      flightMode = '200';
      await act(async () => {
        root.render(
          <JobsDrawer
            open={false}
            jobs={[diagJob]}
            sseConnected={true}
            reconciledOnBoot={0}
            csrfToken="csrf-1"
            onClose={() => {}}
            onRefreshJobs={() => {}}
          />,
        );
      });
      await act(async () => {
        root.render(
          <JobsDrawer
            open={true}
            jobs={[diagJob]}
            sseConnected={true}
            reconciledOnBoot={0}
            csrfToken="csrf-1"
            onClose={() => {}}
            onRefreshJobs={() => {}}
          />,
        );
      });
      expect(doc.body.textContent).not.toContain('Forbidden diagnostics');
      expect(doc.body.textContent).toContain('AUTONOMOUS DIAGNOSE');

      // 5b. Unrelated action notice ('Cancel failed: busy') MUST survive a background SSE flight snapshot!
      const cancelBtn = doc.body.findAll(
        (n) => n.tagName === 'BUTTON' && n.textContent.trim() === 'Cancel',
      )[0];
      expect(cancelBtn).toBeDefined();
      const cancelPropsKey = Object.keys(cancelBtn).find((k) => k.startsWith('__reactProps$'));
      const onCancelClick = cancelPropsKey
        ? ((cancelBtn as unknown as Record<string, { onClick?: () => void }>)[cancelPropsKey]?.onClick)
        : undefined;
      await act(async () => {
        onCancelClick?.();
        await Promise.resolve();
      });
      expect(doc.body.textContent).toContain('Cancel failed: busy');
      await act(async () => {
        eventSources[eventSources.length - 1]?.emit('snapshot', {
          boot_utc_ms: 999,
          snapshot_max_incident_seq: 2,
          voice_turns: [],
          incidents: [],
        });
      });
      expect(doc.body.textContent).toContain('Cancel failed: busy');

      // 5c. #142+#145 integration: focused `diagnose.incident` job (even with metadata.auth_mode=true)
      //     MUST stay hidden & open ZERO PTY sockets when diagnostics auth is 403, and once authorized
      //     MUST render "Observe Live" and auto-open TerminalPane strictly in observeOnly mode (ZERO "Take Over")!
      const focusedDiagJob = mkDiagnoseJob({
        id: 'job-diag-focused-1',
        title: 'Diagnose voice stall',
        status: 'running',
        terminal_id: 'term-diag-focused-1',
        metadata: { auth_mode: true, agent: 'codex' },
      });
      flightMode = '403';
      const socketsBefore403 = openSockets.length;
      await act(async () => {
        root.render(
          <JobsDrawer
            open={false}
            jobs={[focusedDiagJob]}
            focusedJobId={focusedDiagJob.id}
            sseConnected={true}
            reconciledOnBoot={0}
            csrfToken="csrf-1"
            onClose={() => {}}
            onRefreshJobs={() => {}}
          />,
        );
      });
      await act(async () => {
        root.render(
          <JobsDrawer
            open={true}
            jobs={[focusedDiagJob]}
            focusedJobId={focusedDiagJob.id}
            sseConnected={true}
            reconciledOnBoot={0}
            csrfToken="csrf-1"
            onClose={() => {}}
            onRefreshJobs={() => {}}
          />,
        );
        await Promise.resolve();
      });
      expect(doc.body.findAll((n) => n.attrs?.['data-focused-job'] === '1').length).toBe(0);
      expect(openSockets.length).toBe(socketsBefore403);

      flightMode = '200';
      await act(async () => {
        root.render(
          <JobsDrawer
            open={false}
            jobs={[focusedDiagJob]}
            focusedJobId={focusedDiagJob.id}
            sseConnected={true}
            reconciledOnBoot={0}
            csrfToken="csrf-1"
            onClose={() => {}}
            onRefreshJobs={() => {}}
          />,
        );
      });
      await act(async () => {
        root.render(
          <JobsDrawer
            open={true}
            jobs={[focusedDiagJob]}
            focusedJobId={focusedDiagJob.id}
            sseConnected={true}
            reconciledOnBoot={0}
            csrfToken="csrf-1"
            onClose={() => {}}
            onRefreshJobs={() => {}}
          />,
        );
        await Promise.resolve();
      });
      const focusedCards = doc.body.findAll((n) => n.attrs?.['data-focused-job'] === '1');
      expect(focusedCards.length).toBe(1);
      expect(focusedCards[0].textContent).toContain('Observe Live');
      expect(openSockets.length).toBeGreaterThan(socketsBefore403);
      expect(doc.body.textContent).not.toContain('Take Over');

      // 6. Mounted GitHubIssueCard resets `approving` state across job.id transitions!
      const jobA = mkDiagnoseJob({
        id: 'job-approve-A',
        status: 'running',
        metadata: {
          outcome: 'awaiting_approval',
          target_repo: 'automagik-si/alex',
          title: 'Bug A',
          sanitization_passed: true,
        },
      });
      const jobB = mkDiagnoseJob({
        id: 'job-approve-B',
        status: 'running',
        metadata: {
          outcome: 'awaiting_approval',
          target_repo: 'automagik-si/alex',
          title: 'Bug B',
          sanitization_passed: true,
        },
      });

      await act(async () => {
        root.render(<GitHubIssueCard job={jobA} csrfToken="csrf-1" />);
      });
      const btnA = container
        .findAll((n) => n.tagName === 'BUTTON' && n.textContent.includes('Approve & Publish'))[0];
      expect(btnA).toBeDefined();
      const reactPropsKey = Object.keys(btnA).find((k) => k.startsWith('__reactProps$'));
      const onClick = reactPropsKey
        ? ((btnA as unknown as Record<string, { onClick?: () => void }>)[reactPropsKey]?.onClick)
        : undefined;
      expect(typeof onClick).toBe('function');
      await act(async () => {
        onClick?.();
      });
      expect(container.textContent).toContain('Publishing');

      // Transition to Job B while Job A approval POST is still in flight -> `approving` MUST reset!
      await act(async () => {
        root.render(<GitHubIssueCard job={jobB} csrfToken="csrf-1" />);
      });
      expect(container.textContent).toContain('Approve & Publish');
      expect(container.textContent).not.toContain('Publishing');
      await act(async () => {
        resolveApproveFetch?.(new Response(JSON.stringify({ ok: true, local_only: true }), { status: 200 }));
        await Promise.resolve();
      });
    } finally {
      await act(async () => {
        root.unmount();
      });
      (globalThis as Record<string, unknown>).window = prevWindow;
      (globalThis as Record<string, unknown>).document = prevDocument;
      (globalThis as Record<string, unknown>).Element = prevElement;
      (globalThis as Record<string, unknown>).HTMLElement = prevHTMLElement;
      (globalThis as Record<string, unknown>).Node = prevNode;
      (globalThis as Record<string, unknown>).EventSource = prevEventSource;
      (globalThis as Record<string, unknown>).getComputedStyle = prevGetComputedStyle;
      (globalThis as Record<string, unknown>).MutationObserver = prevMutationObserver;
      (globalThis as Record<string, unknown>).ResizeObserver = prevResizeObserver;
      (globalThis as Record<string, unknown>).WebSocket = prevWebSocket;
      globalThis.fetch = prevFetch;
      (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = prevActEnv;
    }
  });
});
