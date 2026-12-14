import { useEffect, useState } from 'react';
import {
  approveDiagnoseJob,
  fetchJobApprovalPreview,
  type ApprovalPreview,
  type ApprovalPublishResult,
  type RepoVisibility,
  type SuspectedLocation,
  type TargetRepoClass,
} from '../../lib/diagnoseApi';
import type { AlexJob } from '../../lib/identityApi';

export interface GitHubIssueCardProps {
  job: AlexJob;
  csrfToken?: string;
  /** Optional pre-loaded approval preview (for confirm-mode cards / tests). */
  initialApprovalPreview?: ApprovalPreview | null;
  onApproved?: (result: ApprovalPublishResult) => void;
}

function parseLocations(raw: unknown): SuspectedLocation[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === 'object'))
    .map((x) => ({
      file: typeof x.file === 'string' ? x.file : '',
      line: typeof x.line === 'number' ? x.line : null,
      reason: typeof x.reason === 'string' ? x.reason : undefined,
    }))
    .filter((x) => x.file.length > 0);
}

function extractDiffBlock(body: string): string | null {
  const match = body.match(/```diff\s*\n([\s\S]*?)```/);
  return match ? match[1].trim() : null;
}

function isSafeGithubUrl(url: string | null): url is string {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' && (parsed.hostname === 'github.com' || parsed.hostname.endsWith('.github.com'));
  } catch {
    return false;
  }
}

export function GitHubIssueCard({
  job,
  csrfToken,
  initialApprovalPreview = null,
  onApproved,
}: GitHubIssueCardProps) {
  const meta = job.metadata ?? {};
  const outcome = typeof meta.outcome === 'string' ? meta.outcome : job.status;
  const targetRepo = typeof meta.target_repo === 'string' ? meta.target_repo : null;
  const targetRepoClass: TargetRepoClass | null =
    meta.target_repo_class === 'harness' || meta.target_repo_class === 'agent_repo'
      ? meta.target_repo_class
      : null;
  const visibility: RepoVisibility | null =
    meta.visibility === 'public' || meta.visibility === 'private' || meta.visibility === 'unknown'
      ? meta.visibility
      : targetRepoClass === 'harness'
        ? 'public'
        : targetRepoClass === 'agent_repo'
          ? 'private'
          : null;
  const localOnly = meta.local_only === true;
  const issueNumber = typeof meta.issue_number === 'number' ? meta.issue_number : null;
  const issueUrl = typeof meta.issue_url === 'string' ? meta.issue_url : null;
  const occurrences = typeof meta.occurrences === 'number' ? meta.occurrences : 1;
  const deduped = meta.deduped_comment === true || meta.deduped_cooldown === true;
  const sanitizationPassed = meta.sanitization_passed === true;
  const sanitizationHits = Array.isArray(meta.sanitization_hits)
    ? meta.sanitization_hits.map(String)
    : [];
  const title = typeof meta.title === 'string' && meta.title ? meta.title : job.title;
  const localReportPath =
    typeof meta.local_report_path === 'string' ? meta.local_report_path : null;
  const localFallbackReason =
    typeof meta.local_fallback_reason === 'string' ? meta.local_fallback_reason : null;
  const locations = parseLocations(meta.suspected_locations);
  const awaitingApproval = outcome === 'awaiting_approval';

  const [preview, setPreview] = useState<ApprovalPreview | null>(initialApprovalPreview);
  const [loadingPreview, setLoadingPreview] = useState<boolean>(false);
  const [approving, setApproving] = useState<boolean>(false);
  const [diffOpen, setDiffOpen] = useState<boolean>(false);
  const [actionError, setActionError] = useState<string>('');
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  useEffect(() => {
    if (!awaitingApproval || initialApprovalPreview) return;
    let cancelled = false;
    setLoadingPreview(true);
    void fetchJobApprovalPreview(job.id).then((res) => {
      if (cancelled) return;
      setLoadingPreview(false);
      if (res.ok && res.data?.approval) {
        setPreview(res.data.approval);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [awaitingApproval, job.id, initialApprovalPreview]);

  useEffect(() => {
    if (!awaitingApproval) return;
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [awaitingApproval]);

  const expiresAtMs =
    preview?.expires_at_ms ??
    (typeof meta.approval_expires_at_ms === 'number' ? meta.approval_expires_at_ms : null);
  const remainingSec =
    expiresAtMs !== null ? Math.max(0, Math.round((expiresAtMs - nowMs) / 1000)) : null;
  const expiredLocally = remainingSec !== null && remainingSec <= 0;

  const diffPreview = preview?.sanitized_body ? extractDiffBlock(preview.sanitized_body) : null;

  const repoBadgeText = localOnly && !awaitingApproval
    ? 'local-only'
    : targetRepo
      ? `${targetRepoClass === 'agent_repo' ? 'agent-repo' : 'harness'} · ${visibility ?? 'unverified'}`
      : 'local-only';

  const stateBadge =
    outcome === 'privacy_blocked'
      ? { label: 'Privacy Blocked', tone: 'fault' as const }
      : outcome === 'publish_failed'
        ? { label: 'Publish Failed', tone: 'fault' as const }
        : outcome === 'approval_expired'
          ? { label: 'Approval Expired', tone: 'fault' as const }
          : awaitingApproval
            ? { label: 'Awaiting Approval', tone: 'slow' as const }
            : issueNumber !== null
              ? {
                  label: deduped
                    ? `Updated #${issueNumber} · ${occurrences} occurrence${occurrences === 1 ? '' : 's'}`
                    : `Opened #${issueNumber}`,
                  tone: 'healthy' as const,
                }
              : { label: 'Local Only', tone: 'neutral' as const };

  const handleApprove = async () => {
    if (!preview || approving || expiredLocally) return;
    setApproving(true);
    setActionError('');
    const res = await approveDiagnoseJob(
      job.id,
      {
        approval_token: preview.approval_token,
        payload_sha256: preview.payload_sha256,
        target_repo: preview.target_repo,
      },
      csrfToken,
    );
    setApproving(false);
    if (res.ok && res.data?.result) {
      onApproved?.(res.data.result);
    } else {
      setActionError(res.error ?? 'Approval failed');
    }
  };

  return (
    <article
      className="diag-card diag-issue-card"
      data-outcome={outcome}
      aria-label={`Diagnostic issue card ${job.id}`}
    >
      <header className="diag-card-head">
        <div className="diag-head-left">
          <span className="diag-kicker">GITHUB ISSUE DISPATCH</span>
          <h3 className="diag-title">{title}</h3>
        </div>
        <div className="diag-head-badges">
          <span className="diag-pill" data-tone={visibility === 'public' ? 'slow' : 'neutral'}>
            {repoBadgeText}
          </span>
          <span className="diag-pill" data-tone={stateBadge.tone}>
            {stateBadge.label}
          </span>
        </div>
      </header>

      <div className="diag-sanitization-row">
        {sanitizationPassed ? (
          <span className="diag-sanitization-badge" data-passed="true">
            Automated Sanitization Passed
          </span>
        ) : outcome === 'privacy_blocked' ? (
          <span className="diag-sanitization-badge" data-passed="false">
            Sanitization Blocked{sanitizationHits.length > 0 ? ` (${sanitizationHits.join(', ')})` : ''}
          </span>
        ) : (
          <span className="diag-sanitization-badge" data-passed="neutral">
            Local Sanitized Copy
          </span>
        )}
        {targetRepo && (
          <span className="diag-repo-slug">
            Target: <code>{targetRepo}</code>
          </span>
        )}
      </div>

      {locations.length > 0 && (
        <div className="diag-locations" aria-label="Suspected code locations">
          {locations.map((loc, idx) => (
            <span
              key={`${loc.file}:${loc.line ?? idx}`}
              className="diag-loc-chip"
              title={loc.reason}
            >
              <code>
                {loc.file}
                {loc.line != null ? `:${loc.line}` : ''}
              </code>
            </span>
          ))}
        </div>
      )}

      {diffPreview && (
        <div className="diag-diff-wrap">
          <button
            type="button"
            className="diag-btn-ghost"
            aria-expanded={diffOpen}
            onClick={() => setDiffOpen((v) => !v)}
          >
            {diffOpen ? 'Hide Proposed Diff' : 'Show Proposed Diff'}
          </button>
          {diffOpen && (
            <pre className="diag-diff-pre">
              <code>{diffPreview}</code>
            </pre>
          )}
        </div>
      )}

      {localReportPath && (
        <p className="diag-local-note">
          Local report: <code>{localReportPath}</code>
          {localFallbackReason ? ` · reason: ${localFallbackReason}` : ''}
        </p>
      )}

      {awaitingApproval && (
        <div className="diag-approval-box">
          <div className="diag-approval-meta">
            <strong>Owner confirmation required before any GitHub API call</strong>
            <span>
              Will publish to <code>{preview?.target_repo ?? targetRepo ?? 'unknown'}</code> (
              <strong>{visibility ?? 'unverified'}</strong>)
              {remainingSec !== null && (
                <>
                  {' '}
                  · {expiredLocally ? 'Approval token expired' : `expires in ${remainingSec}s`}
                </>
              )}
            </span>
          </div>
          {actionError && (
            <p className="diag-error-note" role="alert">
              {actionError}
            </p>
          )}
          <div className="diag-approval-actions">
            <button
              type="button"
              className="diag-btn-accent"
              disabled={loadingPreview || approving || !preview || expiredLocally}
              onClick={() => void handleApprove()}
            >
              {approving
                ? 'Publishing…'
                : loadingPreview
                  ? 'Loading token…'
                  : expiredLocally
                    ? 'Approval Expired'
                    : `Approve & Publish to ${preview?.target_repo ?? targetRepo ?? 'GitHub'}`}
            </button>
          </div>
        </div>
      )}

      {isSafeGithubUrl(issueUrl) && (
        <footer className="diag-card-foot">
          <span className="diag-foot-note">
            Published via host-only token · zero worker credentials
          </span>
          <a
            href={issueUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="diag-btn-accent"
          >
            View Issue #{issueNumber ?? ''} on GitHub
          </a>
        </footer>
      )}
    </article>
  );
}
