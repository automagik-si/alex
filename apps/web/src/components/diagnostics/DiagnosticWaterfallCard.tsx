import {
  computeWaterfallLayout,
  type IncidentSnapshot,
  type VoiceTurnRecord,
} from '../../lib/diagnoseApi';

export interface DiagnosticWaterfallCardProps {
  turn: VoiceTurnRecord;
  incident?: IncidentSnapshot | null;
  canDiagnose?: boolean;
  diagnoseBusy?: boolean;
  onRunDeepDiagnosis?: (incidentId?: string) => void;
}

function fmtMs(v: number | null | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? `${Math.round(v)} ms` : 'n/a';
}

function fmtNum(v: number | null | undefined, digits = 1, suffix = ''): string {
  return typeof v === 'number' && Number.isFinite(v) ? `${v.toFixed(digits)}${suffix}` : 'n/a';
}

function fmtPct(v: number | null | undefined): string {
  if (typeof v !== 'number' || !Number.isFinite(v)) return 'n/a';
  const pct = v <= 1 ? v * 100 : v;
  return `${pct.toFixed(0)}%`;
}

export function DiagnosticWaterfallCard({
  turn,
  incident,
  canDiagnose = false,
  diagnoseBusy = false,
  onRunDeepDiagnosis,
}: DiagnosticWaterfallCardProps) {
  const layout = computeWaterfallLayout(turn);
  const totalRetries = (turn.stt?.retries ?? 0) + (turn.llm?.retries ?? 0) + (turn.tts?.retries ?? 0);

  const metricPills: Array<{ label: string; value: string; muted?: boolean }> = [
    { label: 'TTFT', value: fmtMs(turn.llm?.ttft_ms), muted: turn.llm?.ttft_ms == null },
    {
      label: 'tok/s',
      value: fmtNum(turn.llm?.decode_tok_s, 1),
      muted: turn.llm?.decode_tok_s == null,
    },
    { label: 'RTF', value: fmtNum(turn.tts?.rtf, 2), muted: turn.tts?.rtf == null },
    {
      label: 'KV hit',
      value: fmtPct(turn.llm?.kv_hit_rate),
      muted: turn.llm?.kv_hit_rate == null,
    },
    {
      label: 'Echo drops',
      value: turn.mic_vad?.echo_gate_drops != null ? String(turn.mic_vad.echo_gate_drops) : 'n/a',
      muted: turn.mic_vad?.echo_gate_drops == null,
    },
    {
      label: 'Retries',
      value: String(totalRetries),
      muted: totalRetries === 0,
    },
    {
      label: 'TTS HTTP',
      value: turn.tts?.http_status != null ? String(turn.tts.http_status) : 'n/a',
      muted: turn.tts?.http_status == null,
    },
  ];

  const bannerIncident =
    incident && (!incident.turn_id || incident.turn_id === turn.turn_id) ? incident : null;
  const diagnoseIncidentId =
    incident?.incident_id && incident.turn_id === turn.turn_id ? incident.incident_id : null;

  return (
    <article
      className="diag-card diag-waterfall-card"
      data-status={layout.overallStatus}
      aria-label={`Voice waterfall ${turn.turn_id}`}
    >
      <header className="diag-card-head">
        <div className="diag-head-left">
          <span className="diag-kicker">VOICE WATERFALL</span>
          <h3 className="diag-title">
            Turn <code>{turn.turn_id}</code>
          </h3>
        </div>
        <div className="diag-head-badges">
          <span className="diag-pill" data-tone={layout.overallStatus}>
            {layout.overallStatus}
          </span>
          {turn.late_fault && (
            <span className="diag-pill" data-tone="fault">
              Late fault{turn.late_fault_code ? ` · ${turn.late_fault_code}` : ''}
            </span>
          )}
          <span className="diag-pill" data-tone="neutral">
            {layout.hasMeasuredTimeline ? `Span ${layout.totalSpanMs} ms` : 'Span n/a'}
          </span>
        </div>
      </header>

      <div className="diag-gantt" role="list" aria-label="Six-stage overlapping voice timeline">
        {layout.stages.map((stage) => (
          <div key={stage.id} className="diag-gantt-row" role="listitem">
            <div className="diag-gantt-label">
              <span>{stage.label}</span>
              <span className="diag-gantt-meta">
                {stage.measured ? `${stage.startMs}–${stage.endMs} ms` : 'n/a'}
              </span>
            </div>
            <div className="diag-gantt-track" aria-hidden={!stage.measured}>
              {stage.measured ? (
                <div
                  className="diag-gantt-bar"
                  data-status={stage.status}
                  style={{
                    left: `${stage.leftPct.toFixed(2)}%`,
                    width: `${stage.widthPct.toFixed(2)}%`,
                  }}
                  title={`${stage.label}: ${stage.startMs}–${stage.endMs} ms (${stage.durationMs} ms) · ${stage.summary}`}
                />
              ) : (
                <span className="diag-na-chip">n/a</span>
              )}
            </div>
            <div className="diag-gantt-summary" data-status={stage.status}>
              {stage.summary}
            </div>
          </div>
        ))}
      </div>

      <div className="diag-metrics-strip" aria-label="Turn metrics">
        {metricPills.map((m) => (
          <span key={m.label} className="diag-metric-chip" data-muted={m.muted ? 'true' : 'false'}>
            <span className="diag-metric-key">{m.label}</span>
            <strong>{m.value}</strong>
          </span>
        ))}
      </div>

      {bannerIncident && (
        <div className="diag-incident-banner">
          <span>
            Incident <code>{bannerIncident.incident_id ?? 'unknown'}</code> ·{' '}
            <strong>{bannerIncident.primary_code ?? 'fault'}</strong>{' '}
            ({bannerIncident.subsystem ?? 'voice'})
          </span>
          {typeof bannerIncident.fault_fingerprint === 'string' &&
            bannerIncident.fault_fingerprint.length > 0 && (
              <span className="diag-fp-chip" title={bannerIncident.fault_fingerprint}>
                fp {bannerIncident.fault_fingerprint.slice(0, 8)}
              </span>
            )}
        </div>
      )}

      {canDiagnose && onRunDeepDiagnosis && diagnoseIncidentId && (
        <footer className="diag-card-foot">
          <span className="diag-foot-note">
            Read-only sandbox · zero raw audio or transcripts shared
          </span>
          <button
            type="button"
            className="diag-btn-accent"
            disabled={diagnoseBusy}
            onClick={() => onRunDeepDiagnosis(diagnoseIncidentId)}
          >
            {diagnoseBusy ? 'Starting…' : 'Run Deep Diagnosis'}
          </button>
        </footer>
      )}
    </article>
  );
}
