import { useEffect, useState } from 'react';
import {
  deriveDiagnosePhase,
  type DiagnoseStepId,
} from '../../lib/diagnoseApi';
import type { AlexJob } from '../../lib/identityApi';
import { TerminalPane } from '../TerminalPane';

export interface DiagnosticRunCardProps {
  job: AlexJob;
  csrfToken?: string;
  cancelBusy?: boolean;
  /** Collapse/unmount embedded live PTY when the same job is open in the split terminal pane. */
  hideEmbeddedTerminal?: boolean;
  /** Render a static preview transcript instead of opening a live WebSocket (used in visual snapshots/tests). */
  previewLogLines?: string[];
  onCancel?: (jobId: string) => void;
  onOpenSplitTerminal?: (job: AlexJob) => void;
}

const STEPS: Array<{ id: DiagnoseStepId; label: string }> = [
  { id: 'snapshot', label: 'Snapshot' },
  { id: 'analyzing', label: 'Analyzing' },
  { id: 'sanitization', label: 'Sanitization' },
  { id: 'publish', label: 'Approval / Filing' },
  { id: 'terminal', label: 'Outcome' },
];

export function DiagnosticRunCard({
  job,
  csrfToken,
  cancelBusy = false,
  hideEmbeddedTerminal = false,
  previewLogLines,
  onCancel,
  onOpenSplitTerminal,
}: DiagnosticRunCardProps) {
  const phase = deriveDiagnosePhase(job);
  const [terminalExpanded, setTerminalExpanded] = useState<boolean>(!phase.isTerminal);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  useEffect(() => {
    if (phase.isTerminal) return;
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [phase.isTerminal]);

  const createdMs =
    typeof job.created_at_ms === 'number' && Number.isFinite(job.created_at_ms)
      ? job.created_at_ms
      : nowMs;
  const endMs =
    phase.isTerminal &&
    typeof job.finished_at_ms === 'number' &&
    Number.isFinite(job.finished_at_ms)
      ? job.finished_at_ms
      : nowMs;
  const elapsedS = Math.max(0, Math.round((endMs - createdMs) / 1000));
  const budgetPct = Math.min(100, Math.round((elapsedS / Math.max(1, phase.maxWallS)) * 100));
  const activeStepIdx = STEPS.findIndex((s) => s.id === phase.activeStep);
  const hasTerminal = Boolean(job.terminal_id || previewLogLines);
  const incidentId =
    typeof job.metadata?.incident_id === 'string'
      ? job.metadata.incident_id
      : job.external_job_id ?? null;

  return (
    <article
      className="diag-card diag-run-card"
      data-outcome={phase.outcome}
      aria-label={`Diagnostic run ${job.id}`}
    >
      <header className="diag-card-head">
        <div className="diag-head-left">
          <span className="diag-kicker">AUTONOMOUS DIAGNOSE · {phase.engine.toUpperCase()}</span>
          <h3 className="diag-title">
            {typeof job.title === 'string' && job.title ? job.title : 'Diagnostic run'}
          </h3>
        </div>
        <div className="diag-head-badges">
          <span className="diag-pill" data-tone={
            phase.outcome === 'completed'
              ? 'healthy'
              : phase.outcome === 'awaiting_approval' || phase.outcome === 'running' || phase.outcome === 'queued'
                ? 'slow'
                : 'fault'
          }>
            {phase.label}
          </span>
          <span className="diag-pill" data-tone="neutral">
            mode: {phase.mode}
          </span>
        </div>
      </header>

      <ol className="diag-stepper" aria-label="Diagnostic pipeline stages">
        {STEPS.map((step, idx) => {
          const state =
            idx < activeStepIdx ? 'done' : idx === activeStepIdx ? 'active' : 'pending';
          const stepLabel =
            step.id === 'analyzing' ? `Analyzing (${phase.engine})` : step.label;
          return (
            <li key={step.id} className="diag-step" data-state={state}>
              <span className="diag-step-dot" aria-hidden="true" />
              <span>{stepLabel}</span>
            </li>
          );
        })}
      </ol>

      <div className="diag-budget-row">
        <div className="diag-budget-meta">
          <span>
            Wall-clock budget: <strong>{elapsedS}s</strong> / {phase.maxWallS}s
          </span>
          {incidentId && (
            <span>
              Incident <code>{incidentId}</code>
            </span>
          )}
        </div>
        <div
          className="diag-budget-bar"
          role="progressbar"
          aria-valuenow={elapsedS}
          aria-valuemin={0}
          aria-valuemax={phase.maxWallS}
          aria-label="Diagnostic wall-clock budget"
        >
          <div
            className="diag-budget-fill"
            data-warn={budgetPct >= 80 ? 'true' : 'false'}
            style={{ width: `${budgetPct}%` }}
          />
        </div>
      </div>

      {typeof job.error === 'string' && job.error && (
        <p className="diag-error-note" role="alert">
          {job.error}
        </p>
      )}

      {hasTerminal && (
        <div className="diag-terminal-wrap">
          <div className="diag-terminal-toolbar">
            <span className="diag-terminal-caption">
              Sandboxed Worker PTY · <strong>Observe-Only</strong> (no stdin / zero GH creds)
            </span>
            <div className="diag-terminal-toolbar-actions">
              <button
                type="button"
                className="diag-btn-ghost"
                onClick={() => setTerminalExpanded((v) => !v)}
              >
                {terminalExpanded ? 'Collapse Terminal' : 'Expand Terminal'}
              </button>
              {onOpenSplitTerminal && job.terminal_id && (
                <button
                  type="button"
                  className="diag-btn-ghost"
                  onClick={() => onOpenSplitTerminal(job)}
                >
                  Open Split Terminal
                </button>
              )}
            </div>
          </div>

          {terminalExpanded && (
            hideEmbeddedTerminal ? (
              <div className="diag-terminal-preview" role="status">
                <div className="diag-terminal-line">
                  Live observe-only terminal is open in the split pane →
                </div>
              </div>
            ) : previewLogLines ? (
              <div
                className="diag-terminal-preview"
                role="region"
                aria-label={`Sandboxed observe-only terminal ${job.title}`}
              >
                {previewLogLines.map((line, i) => (
                  <div key={i} className="diag-terminal-line">
                    {line}
                  </div>
                ))}
              </div>
            ) : (
              <TerminalPane
                targetId={job.id}
                title={`Diagnose · ${phase.engine}`}
                observeOnly
                embedded
                csrfToken={csrfToken}
                onOpenSplit={onOpenSplitTerminal ? () => onOpenSplitTerminal(job) : undefined}
              />
            )
          )}
        </div>
      )}

      <footer className="diag-card-foot">
        <span className="diag-foot-note">
          Job <code>{job.id}</code>
        </span>
        <div className="diag-foot-actions">
          {!phase.isTerminal && onCancel && (
            <button
              type="button"
              className="diag-btn-ghost"
              disabled={cancelBusy}
              onClick={() => onCancel(job.id)}
            >
              {cancelBusy ? 'Cancelling…' : 'Cancel'}
            </button>
          )}
        </div>
      </footer>
    </article>
  );
}
