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

    const ownerHtml = renderToStaticMarkup(
      <DiagnosticWaterfallCard turn={turn} canDiagnose onRunDeepDiagnosis={() => {}} />,
    );
    expect(ownerHtml).toContain('vt_overlap_01');
    expect(ownerHtml).toContain('Run Deep Diagnosis');
    expect(ownerHtml).toContain('diag-na-chip">n/a</span>');

    const endUserHtml = renderToStaticMarkup(
      <DiagnosticWaterfallCard turn={turn} canDiagnose={false} />,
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
});
