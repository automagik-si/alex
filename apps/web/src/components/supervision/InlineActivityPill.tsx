import { useState } from 'react';
import type { InlineActivityPillData, WorkflowUiEntry } from '../../lib/supervisionApi';
import { iconForWorkflowKind, WorkflowIcon } from '../icons/workflowIcons';

export interface InlineActivityPillProps {
  pill: InlineActivityPillData;
  /** Optional workflow manifest entry resolved by `pill.kind` (supplies custom `icon_url` & label). */
  workflow?: WorkflowUiEntry | null;
  /** Authoritative Training X-Ray active flag (MUST be false for Curator / everyday mode). */
  trainingXray?: boolean;
  onInspectTechnical?: (pill: InlineActivityPillData) => void;
}

function plainLabelForKind(kind: string): string {
  switch (kind) {
    case 'diagnose.incident':
      return 'Health check';
    case 'voice.train':
      return 'Voice update';
    case 'pet.studio':
      return 'Appearance update';
    case 'simworld.eval':
      return 'Practice review';
    case 'agent.install':
      return 'Workspace setup';
    default:
      return 'Background check';
  }
}

/**
 * RFC 0009 §3 — Zero-emoji Inline Workflow Activity Pill (`[svg-icon] • • •` -> click to inspect).
 * Everyday mode renders plain-language status only; Training X-Ray unlocks technical inspector.
 */
export function InlineActivityPill({
  pill,
  workflow = null,
  trainingXray = false,
  onInspectTechnical,
}: InlineActivityPillProps) {
  const [expanded, setExpanded] = useState(false);
  const iconName = workflow?.icon || pill.icon || iconForWorkflowKind(pill.kind);
  const resolvedIconUrl = pill.icon_url ?? workflow?.icon_url ?? null;
  const resolvedLabel = workflow?.label || plainLabelForKind(pill.kind);
  const isRunning = pill.status === 'running' || pill.status === 'queued';
  const isAwaiting = pill.status === 'awaiting_approval';
  const isFailed = pill.status === 'failed' || pill.status === 'cancelled';

  const statusTone = isAwaiting
    ? 'review'
    : isFailed
      ? 'attention'
      : isRunning
        ? 'running'
        : 'done';

  const handleClick = () => {
    if (trainingXray && onInspectTechnical) {
      onInspectTechnical(pill);
      return;
    }
    setExpanded((v) => !v);
  };

  return (
    <div className="sup-pill-wrap">
      <button
        type="button"
        className="sup-activity-pill"
        data-tone={statusTone}
        aria-expanded={expanded}
        onClick={handleClick}
      >
        <WorkflowIcon name={iconName} customUrl={resolvedIconUrl} size={15} />
        {isRunning ? (
          <span className="sup-pill-dots" aria-label="Working">
            <span className="sup-dot" />
            <span className="sup-dot" />
            <span className="sup-dot" />
          </span>
        ) : isAwaiting ? (
          <span className="sup-pill-text">
            <span className="sup-gold-dot" aria-hidden="true" />
            Ready to review
          </span>
        ) : isFailed ? (
          <span className="sup-pill-text">Needs attention</span>
        ) : (
          <span className="sup-pill-text">Done · {Math.max(1, Math.round(pill.elapsed_s))}s</span>
        )}
      </button>

      {expanded && (
        <div className="sup-pill-summary" role="region" aria-label="Activity summary">
          <strong className="sup-pill-summary-title">{resolvedLabel}</strong>
          <p className="sup-pill-summary-body">
            {pill.summary ||
              (isRunning
                ? 'Alex is still working on this check in the background.'
                : isAwaiting
                  ? 'This update is ready for confirmation.'
                  : isFailed
                    ? 'This check could not finish automatically.'
                    : 'Completed cleanly.')}
          </p>
          {trainingXray && (
            <span className="sup-pill-xray-meta">
              {pill.kind} · {pill.job_id} · {pill.status}
            </span>
          )}
        </div>
      )}
    </div>
  );
}
